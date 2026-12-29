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

func runBenchStepWriteIndex(run string) int {
	teeIdx := strings.Index(run, `tee "${RUNNER_TEMP}/bench-head.txt"`)
	redirIdx := strings.Index(run, `> "${RUNNER_TEMP}/bench-head.txt"`)
	switch {
	case teeIdx < 0:
		return redirIdx
	case redirIdx < 0:
		return teeIdx
	case teeIdx < redirIdx:
		return teeIdx
	default:
		return redirIdx
	}
}

func runBenchStepExactWriteIndex(cmd string) int {
	blanked := blankQuotedShellSpans(cmd)
	for _, m := range benchFuzzHeadWriteRE.FindAllStringIndex(cmd, -1) {
		q := strings.IndexByte(cmd[m[0]:m[1]], '"')
		if blanked[m[0]:m[0]+q] == cmd[m[0]:m[0]+q] {
			return m[0]
		}
	}
	return -1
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

func yamlReplaceStepRunRegexpChecked(t *testing.T, step *yaml.Node, re *regexp.Regexp, replacement string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !re.MatchString(runNode.Value) {
		t.Fatalf("step run does not match %q", re.String())
	}
	next := re.ReplaceAllString(runNode.Value, replacement)
	if next == runNode.Value {
		t.Fatalf("replacing %q with %q produced a no-op mutation", re.String(), replacement)
	}
	runNode.Value = next
}

func yamlReplaceStepRunRegexpFuncChecked(t *testing.T, step *yaml.Node, re *regexp.Regexp, replace func(string) string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !re.MatchString(runNode.Value) {
		t.Fatalf("step run does not match %q", re.String())
	}
	next := re.ReplaceAllStringFunc(runNode.Value, replace)
	if next == runNode.Value {
		t.Fatalf("replacing %q produced a no-op mutation", re.String())
	}
	runNode.Value = next
}

func nextShellStatement(run string, offset int, followPipe bool) (start, end, next int, ok bool) {
	nextLine := func(pos int) (string, int) {
		if nl := strings.IndexByte(run[pos:], '\n'); nl >= 0 {
			return run[pos : pos+nl], pos + nl + 1
		}
		return run[pos:], len(run)
	}
	for offset < len(run) {
		line, curEnd := nextLine(offset)
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			offset = curEnd
			continue
		}
		for curEnd < len(run) {
			switch {
			case hasRawShellBackslashContinuation(line):
				line, curEnd = nextLine(curEnd)
				continue
			case followPipe && isTrailingShellPipe(line):
				for curEnd < len(run) {
					line, curEnd = nextLine(curEnd)
					if lt := strings.TrimSpace(line); lt != "" && !strings.HasPrefix(lt, "#") {
						break
					}
				}
				continue
			}
			break
		}
		return offset, offset + len(strings.TrimSuffix(run[offset:curEnd], "\n")), curEnd, true
	}
	return 0, 0, len(run), false
}

func splitFirstShellStatement(run string) (prefix, stmt, rest string, ok bool) {
	start, end, next, ok := nextShellStatement(run, 0, false)
	if !ok {
		return "", "", "", false
	}
	return run[:start], run[start:end], run[next:], true
}

func backgroundShellCommandLine(cmd string) string {
	sc := scanBenchFuzzShellLine(cmd)
	if !sc.hasComment {
		return cmd[:sc.codeEnd] + " &"
	}
	return cmd[:sc.codeEnd] + " &" + cmd[sc.codeEnd:]
}

func yamlWrapRunBenchCommandChecked(t *testing.T, step *yaml.Node, before, after string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	run := runNode.Value
	var matches [][2]int
	for offset := 0; offset < len(run); {
		start, end, nextOffset, ok := nextShellStatement(run, offset, true)
		if !ok {
			break
		}
		if cmds := benchFuzzLogicalShellCommands(run[start:end]); len(cmds) == 1 && isRunBenchStepRun(stripShellInlineComment(cmds[0])) {
			matches = append(matches, [2]int{start, end})
		}
		offset = nextOffset
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 benchmark command statement, got %d", len(matches))
	}
	rawStmt := run[matches[0][0]:matches[0][1]]
	indentLen := len(rawStmt) - len(strings.TrimLeft(rawStmt, " \t"))
	body := rawStmt[indentLen:]
	if nl := strings.LastIndexByte(body, '\n'); nl >= 0 {
		last := body[nl+1:]
		body = body[:nl+1] + last[:scanBenchFuzzShellLine(last).codeEnd]
	} else {
		body = stripShellInlineComment(body)
	}
	next := run[:matches[0][0]] + rawStmt[:indentLen] + before + body + after + run[matches[0][1]:]
	if next == run {
		t.Fatal("benchmark command wrapper mutation produced a no-op")
	}
	runNode.Value = next
}

func yamlReplaceBenchstatCSVRedirectChecked(t *testing.T, step *yaml.Node, newOp, newTarget string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	matches := benchFuzzCSVRedirectTokenRE.FindAllStringSubmatchIndex(runNode.Value, -1)
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 benchstat CSV stdout redirect, got %d", len(matches))
	}
	m := matches[0]
	op, sep, target := runNode.Value[m[4]:m[5]], runNode.Value[m[6]:m[7]], runNode.Value[m[8]:m[9]]
	if newOp == "toggle" {
		newOp = "1>"
		if op == "1>" {
			newOp = ">"
		}
	}
	if newOp != "" {
		op = newOp
	}
	if newTarget != "" {
		target = newTarget
	}
	next := runNode.Value[:m[4]] + op + sep + target + runNode.Value[m[9]:]
	if next == runNode.Value {
		t.Fatal("benchstat CSV redirect mutation produced a no-op")
	}
	runNode.Value = next
}

func yamlMutateFirstSetPipefailLineChecked(t *testing.T, step *yaml.Node, mutate func(firstLine, rest string) string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	prefix, stmt, rest, ok := splitFirstShellStatement(runNode.Value)
	if !ok {
		t.Fatalf("expected active set -o pipefail in run script, got %q", runNode.Value)
	}
	cmds := benchFuzzLogicalShellCommands(stmt)
	if len(cmds) != 1 || !isActiveSetPipefailCommand(cmds[0]) {
		t.Fatalf("expected active set -o pipefail as first statement of run script, got %q", stmt)
	}
	next := prefix + mutate(cmds[0], rest)
	if next == runNode.Value {
		t.Fatal("first-line pipefail mutation produced a no-op")
	}
	runNode.Value = next
}

func TestBenchFuzzWorkflowUploadsScheduledAndMainBenchmarks(t *testing.T) {
	raw := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
	if err := checkBenchFuzzBenchArtifactUpload(raw); err != nil {
		t.Fatal(err)
	}

	onRoot := func(mutate func(t *testing.T, root *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateWorkflowRootYAML(t, raw, mutate)
		}
	}
	onBench := func(mutate func(t *testing.T, jobNode *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateCIJobYAML(t, raw, "bench", mutate)
		}
	}
	onRunBench := func(mutate func(t *testing.T, step *yaml.Node)) func(t *testing.T) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
			mutate(t, step)
		})
	}
	onUpload := func(mutate func(t *testing.T, step *yaml.Node)) func(t *testing.T) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
			mutate(t, step)
		})
	}
	wrapBench := func(before, after string) func(t *testing.T) string {
		return onRunBench(func(t *testing.T, step *yaml.Node) { yamlWrapRunBenchCommandChecked(t, step, before, after) })
	}

	type benchMutant struct {
		name  string
		build func(t *testing.T) string
		want  string
	}
	mutants := []benchMutant{
		{
			name: "missing_upload_step",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			}),
			want: "missing actions/upload-artifact step",
		},
		{
			name: "upload_before_benchmarks",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, step, idx := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
				steps.Content = slices.Insert(steps.Content, 0, step)
			}),
			want: "must run after benchmark step",
		},
		{
			name: "floating_action_tag",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/upload-artifact@v7")
			}),
			want: "want full 40-char SHA pin",
		},
		{
			name: "mismatched_sha_vs_fuzz",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/upload-artifact@0000000000000000000000000000000000000000")
			}),
			want: "want same pin as jobs.fuzz",
		},
		{
			name: "missing_if_condition",
			build: onUpload(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "if")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "missing_benchmark_step_id",
			build: onRunBench(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "id")
			}),
			want: "benchmark step must set id",
		},
		{
			name: "run_benchmarks_missing_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_commented_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return "# " + firstLine + "\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_e_only",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set -e\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_foo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set foo -o pipefail\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_eu_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set eu -o pipefail\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_o_o_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set -o -o pipefail\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipefail_backgrounded",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return backgroundShellCommandLine(firstLine) + "\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_disables_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_ou_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +ou pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_o_quoted_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o \"pipefail\"\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_uo_quoted_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nshopt -uo \"pipefail\"\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_continue_on_error",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "run_benchmarks_or_true",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `tee "${RUNNER_TEMP}/bench-head.txt"`, `tee "${RUNNER_TEMP}/bench-head.txt" || true`)
			}),
			want: "must not suppress benchmark failure with ||",
		},
		{
			name: "run_benchmarks_early_exit_zero",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nexit 0\n" + rest
				})
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "run_benchmarks_set_plus_e",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +e\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_o_errexit",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o errexit\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_ou_errexit",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +ou errexit\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_o_quoted_errexit",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o 'errexit'\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_ue",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +ue\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_eo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +eo pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_euo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +euo pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_uo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nshopt -uo pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_u_o_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nshopt -u -o pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_commented_out_bench_command",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' -bench=.", "# go test -run='^$' -bench=.")
			}),
			want: "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt",
		},
		{
			name: "run_benchmarks_pipe_stderr_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|& tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_tight_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_double_space_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_tab_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|\ttee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_multiline_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipe_backslash_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n# comment\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipe_inline_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "| # comment\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_ansi_c_quote_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, `X=$'\'' `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_unsafe_pipe_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, "X=$(true)\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n# comment\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_blank_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#") `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n\ntee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#") `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n# comment\ntee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_unsafe_pipe_comment_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, "X=$(true)\n! ", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n# comment\n  tee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_blank_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#"); ! `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_comment_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#"); ! `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n# comment\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_bang_then_pipe_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, "X=$(echo \"#\"); ! \\\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_bang_then_pipe_comment_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, "X=$(echo \"#\"); ! \\\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n# comment\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_pipefail_only_in_pr_if_branch",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "COUNT=6", "set -o pipefail\n  COUNT=6")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "workflow_defaults_run_shell_sh",
			build: onRoot(func(t *testing.T, root *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, root, "shell", "!!str", "sh")
			}),
			want: "workflow defaults.run.shell",
		},
		{
			name: "job_defaults_run_shell_custom_bash",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash {0}")
			}),
			want: "jobs.bench defaults.run.shell",
		},
		{
			name: "run_benchmarks_pipefail_in_subshell",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return "(" + firstLine + ")\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipefail_after_tee",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return rest + "\n" + firstLine + "\n"
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_non_bash_shell",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "shell", "!!str", "sh")
			}),
			want: `want empty (default bash) or "bash"`,
		},
		{
			name: "allows_pull_request",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || github.event_name == 'pull_request')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "push_without_main_ref",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || github.event_name == 'push')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "drops_schedule",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'push' && github.ref == 'refs/heads/main')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "always_condition",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "always()")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "uses_always_instead_of_not_cancelled",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ always() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "drops_benchmark_outcome_guard",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ !cancelled() && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "wrong_benchmark_outcome_step_id",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ !cancelled() && steps.other-step.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "skips_on_gate_failure",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "continue_on_error",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "shell_env_runner_temp_path",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "path", "!!str", "${RUNNER_TEMP}/bench-head.txt")
			}),
			want: `want "${{ runner.temp }}/bench-head.txt"`,
		},
		{
			name: "interpolated_artifact_name",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "name", "!!str", "bench-${{ github.head_ref }}")
			}),
			want: "without expression interpolation",
		},
		{
			name: "retention_days_wrong",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "retention-days", "!!int", "7")
			}),
			want: "want integer 30",
		},
		{
			name: "retention_days_string",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "retention-days", "!!str", "30")
			}),
			want: "want integer 30",
		},
		{
			name: "if_no_files_found_warn",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "if-no-files-found", "!!str", "warn")
			}),
			want: `want "error"`,
		},
		{
			name: "write_permissions",
			build: onRoot(func(t *testing.T, root *yaml.Node) {
				perms := yamlMustMapValue(t, root, "permissions")
				yamlSetMapScalarChecked(t, perms, "contents", "!!str", "write")
			}),
			want: "want strictly contents: read",
		},
	}

	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"run_benchmarks_cmd_subst_hash_exit_zero", "X=$(true)#; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_param_hash_exit_zero", "X=${Y:- #}; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_backtick_hash_exit_zero", "X=`echo #`; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_hash_or_true", "", " $(true)# || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_wrapped_in_if_not", "if ! ", "; then echo warn; fi", ""},
		{"run_benchmarks_wrapped_in_if", "if ", "; then echo ok; fi", ""},
		{"run_benchmarks_negated_with_bang", "! ", "", ""},
		{"run_benchmarks_multiline_if_not", "if !\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_comment_then", "if true # then\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_test_arg_do", "if test x != do\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_bracket_arg_then", "if [ \"$v\" = then ] || true\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_while_comment_do", "while true # do\n  ", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_bang_unspaced_subshell", "!(", ")", ""},
		{"run_benchmarks_if_unspaced_subshell", "if(", "); then echo ok; fi", ""},
		{"run_benchmarks_closed_if_then_open_if", "if true; then :; fi; if\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_else_if_1line", "if false; then :; else if ", "; then :; fi; fi", ""},
		{"run_benchmarks_then_if_1line", "if true; then if ", "; then :; fi; fi", ""},
		{"run_benchmarks_brace_if_1line", "{ if ", "; then :; fi; }", ""},
		{"run_benchmarks_case_arm_if", "case x in x) if ", "; then :; fi ;; esac", ""},
		{"run_benchmarks_double_quoted_hash_before_if", "echo \"a #\"; if\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_single_quoted_hash_before_while", "echo ' #'; while\n  ", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_time_p_negated", "time -p ! ", "", ""},
		{"run_benchmarks_double_negated", "! ! ", "", ""},
		{"run_benchmarks_negated_env_cmd_subst", `! env X="$(echo ";")" `, "", ""},
		{"run_benchmarks_negated_unspaced_redir", "!>/dev/null ", "", ""},
		{"run_benchmarks_negated_case_arm", "case x in (x) ! ", ";; esac", ""},
		{"run_benchmarks_negated_subshell_case", "(case x in x) ! ", ";; esac)", ""},
		{"run_benchmarks_negated_func_body", "f() { ! ", "; }", ""},
		{"run_benchmarks_negated_if_compound", "! if true; then ", "; fi", ""},
		{"run_benchmarks_escaped_space_comment_then_negated", "true \\  # c\n! ", "", ""},
		{"run_benchmarks_even_backslash_then_negated", "cmd \\\\\n! ", "", ""},
		{"run_benchmarks_trailing_escaped_space_then_negated", "cmd \\ \n! ", "", ""},
		{"run_benchmarks_escaped_pipe_comment_then_negated", "cmd \\| # c\n! ", "", ""},
		{"run_benchmarks_regex_group_hash_exit_zero", "[[ \"x #\" =~ (x #) ]]; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_regex_group_hash_disables_pipefail", "[[ \"x #\" =~ (x #) ]]; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_assoc_subscript_hash_exit_zero", "declare -A a; a[ x #]=1; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_extglob_hash_exit_zero", "echo @( a #); exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_arith_hash_exit_zero", "(( 1 #)) || :; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bs_splice_hash_exit_zero", "echo a\\\n#b; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bs_splice_hash_disables_pipefail", "echo foo\\\n#bar; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_bs_splice_param_hash_exit_zero", "X=$\\\n{Y:- #}; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_multiline_squote_hash_exit_zero", "echo 'a\nb #'; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_multiline_dquote_hash_exit_zero", "echo \"multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_heredoc_quoted_hash_exit_zero", "cat <<'EOF'\n'\nEOF\necho ok #; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bracket_multiline_quote_exit_zero", "[ -n \"multi-line\nstring # \" ]; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_subscript_multiline_quote_pipefail", "a[0]=\"multi-line\nstring # \"; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_cmd_subst_dquote_multiline_exit_zero", "echo \"$(true) multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_param_dquote_multiline_exit_zero", "echo \"${Y:-x} multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_backtick_dquote_multiline_exit_zero", "echo \"`true` multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_squote_multiline_exit_zero", "echo $(true) 'multi-line\nstring # '; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_ansi_c_multiline_exit_zero", "X=$'multi-line\nstring # '; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_nested_multiline_exit_zero", "X=$(echo \"multi-line\nstring # \"); exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_multiline_hash_line_exit_zero", "X=$(echo \"a\n#\"; exit 0)\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_unsafe_pipe_hash_exit_zero", "X=$(echo \"a |\n#\"; exit 0)\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_unsafe_pipe_hash_bang_continuation", "X=$(true)\necho \"a |\n#\"; ! \\\n", "", ""},
		{"run_benchmarks_cmd_subst_pipe_hash_bang_continuation", "echo $(true) \"a |\n#\"; ! \\\n", "", ""},
		{"run_benchmarks_ambig_bs_pipe_hash_bang_continuation", "X=$(echo \"#\") | \\\n#\"; ! \\\n", "", ""},
		{"run_benchmarks_bracket_bs_then_multiline_exit_zero", "if [ -n \"a\\\nb\" ]; then :; fi\necho \"c\nd #\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bracket_event_name_bs_then_multiline_exit_zero", "if [ \"${{ github.event_name }}\" = \"pull_\\\nrequest\" ]; then :; fi\necho \"c\nd #\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_env_expr_hash_exit_zero", "echo ${{ env.Q }} #\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_comment_bs_exit_zero", "$(true) # comment\\\nexit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bracket_comment_bs_pipefail", "[ -n \"x\" ] # comment\\\nset +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_cmd_subst_comment_bs_if_bench", "$(true) # comment\\\nif ", "; then :; fi", ""},
		{"run_benchmarks_regex_group_bang_continuation", "[[ \"x #\" =~ (x #) ]] && ! \\\n", "", ""},
		{"run_benchmarks_multiline_squote_bang_continuation", "echo 'a\nb #'; ! \\\n", "", ""},
		{"run_benchmarks_bs_splice_bang_continuation", "echo a\\\n#b; ! \\\n", "", ""},
		{"run_benchmarks_negated_pipe_for_compound", "! true | for x in 1; do ", "; done", ""},
		{"run_benchmarks_if_bracket_hash_then", "if [ -n \"$COUNT\" ] #;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_while_bracket_hash_do", "while [ -n \"$COUNT\" ] #;do\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_until_bracket_hash_do", "until [ -n \"$COUNT\" ] #;do\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_if_double_bracket_hash_then", "if [[ -n \"$COUNT\" ]] #;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_cmd_subst_hash_then", "if [ -n \"$(echo 1)\" ] #;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_arith_hash_do", "if (( COUNT )) #;do\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_semicolon_hash_then", "if true;#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_bracket_trailing_comment_bench", "[ -n \"$COUNT\" ] # ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_commented_bench_after_cmd_subst", "X=$(true)\n# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_commented_bench_after_heredoc", "cat <<'EOF'\nhi\nEOF\n# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_commented_bench_after_arith", "(( COUNT ))\n# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_dquoted_cmd_subst_hash_exit_zero", "X=\"$(echo \" # \")\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_dquoted_cmd_subst_hash_disables_pipefail", "X=\"$(echo \" # \")\"; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_time_p_double_negated_pipe_for_compound", "time -p ! ! true | for x in 1; do ", "; done", ""},
		{"run_benchmarks_bracket_bang_hash_bench_shadow", "[ ! -f /tmp/skip ] # ! tee \"${RUNNER_TEMP}/bench-head.txt\"\n", "", ""},
		{"run_benchmarks_if_case_rparen_hash_then", "if case x in x)#;then\n", ";; esac\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_case_rparen_hash_bench", "case x in x)# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_if_redir_gt_hash_then", "if true >#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_amp_hash_then", "if true &#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_or_hash_then", "if false||#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_pipe_hash_then", "if true |#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_lt_amp_hash_exit_zero", "cmd <&#; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_if_bracket_semicolon_hash_then", "if [ -n \"$COUNT\" ];#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_bracket_amp_hash_then", "if [ -n \"$COUNT\" ]&#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_bracket_pipe_hash_then", "if [ -n \"$COUNT\" ]|#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_false_and_bench", "false && ", "", "must not chain benchmark command with &&"},
		{"run_benchmarks_false_and_newline_bench", "false &&\n", "", "must not chain benchmark command with &&"},
		{"run_benchmarks_false_and_backslash_comment_bench", "false && \\\n# comment\n", "", "must not chain benchmark command with &&"},
		{"run_benchmarks_bench_and_true", "", " && true", "must not chain benchmark command with &&"},
		{"run_benchmarks_true_or_newline_bench", "true ||\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_true_or_backslash_comment_bench", "true || \\\n# comment\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_true_or_inline_comment_bench", "true || # comment\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_backgrounded_bench", "", " &", "must not run benchmark command in background with &"},
		{"run_benchmarks_backgrounded_bench_wait", "", " & wait", "must not run benchmark command in background with &"},
		{"run_benchmarks_unanchored_tee_target_suffix", "", "x", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_unanchored_tee_target_squote_suffix", "", "'x'", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_unanchored_tee_target_dquote_suffix", "", `"x"`, "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_unanchored_tee_target_hash_suffix", "", "#suffix", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_multiline_brace_group_or_true", "{\n  ", "\n} || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_subshell_or_true", "(\n  ", "\n) || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_brace_group_and_true", "{\n  ", "\n} && true", "must not chain benchmark command with &&"},
		{"run_benchmarks_multiline_subshell_background", "(\n  ", "\n) &", "must not run benchmark command in background with &"},
		{"run_benchmarks_nested_multiline_group_or_true", "{\n  (\n    ", "\n  )\n} || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_subshell_case_or_true", "(\n  case x in\n    a) : ;;\n  esac\n  ", "\n) || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_subshell_array_comment_or_true", "START=\"$(date +%s)\"\n(\n  modes=(a b)\n  # close ) here\n  ", "\n) || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_param_default_quoted_hash_exit_zero", "echo ${x:-| #}; exit 0\necho next\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_backtick_quoted_hash_exit_zero", "true `echo 'a | #'`; exit 0\necho next\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_arith_shift_hides_pipefail_off", "(( x = 1 << true ))\nset +o pipefail\ntrue\n", "", "must not disable pipefail"},
		{"run_benchmarks_arith_shift_hides_exit_zero", "(( x = 1 << 2 ))\nexit 0\n2\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_dollar_bracket_arith_hides_exit_zero", "x=$[1<<2]\nexit 0\n2]\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_arith_glued_comment_heredoc_exit_zero", "(( x = 1 ))#note <<EOF\nexit 0\nEOF\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_group_arith_shift_or_true", "{\n  ", "\n  (( x = 1 << true ))\n} || true\ntrue", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_negated_multiline_brace_group", "! {\n  ", "\n}", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_negated_multiline_subshell", "! (\n  ", "\n)", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_awk_then_eval_exit_zero", "awk '{ print }' /dev/null; eval 'exit 0'\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_unclosed_cmd_subst_if", "mode=\"$(if true; then echo a; fi\n", "", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bench_inside_cmd_subst_if", "mode=\"$(if ", "; then :; fi)\"", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_awk_then_shell_exit_zero", "awk '{ print }'; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_awk_cmd_subst_exit_zero", "awk '{ print }' \"$(exit 0)\"\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_if_dquoted_then_closer", "if echo \"x; then \"\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_squoted_then_closer", "if echo 'x; then '\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_while_dquoted_do_closer", "while echo \"x; do \"\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_if_nested_cmd_subst_dquoted_then_closer", "if [ -n \"$(echo \"x; then \")\" ]\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_ansi_c_quoted_then_closer", "if echo $'x\\'; then '\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_backtick_then_closer", "if echo `echo \"x; then \"`\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_escaped_semicolon_then_closer", "if true \\; then\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_dquoted_param_expansion_then_closer", "if echo \"${COUNT:-\"; then \"}\"\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_unquoted_param_expansion_then_closer", "if echo ${COUNT:-; then }\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_while_unquoted_param_expansion_do_closer", "while echo ${COUNT:-; do }\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_bracket_or_inline_comment_bench", "[ -z \"\" ] || # c\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_bail_subshell_or_inline_comment_bench", "(true) || # c\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_if_redir_then", "if</dev/null ", "; then :; fi", ""},
		{"run_benchmarks_bash_s_heredoc", "bash -s <<EOF\n", "\nEOF", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_bare_exit", "exit\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_zero", "exit 00\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_plus_zero", "exit +0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_minus_zero", "exit -0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_zero", "exit -- 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_bare", "exit --\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_plus_zero", "exit -- +0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_minus_zero", "exit -- -0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_256", "exit 256\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_quoted_zero", "exit '00'\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_zero_err", "trap 'exit 0' ERR\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_plus_zero_err", "trap 'exit +0' ERR\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_zero_exit", "trap \"echo done; exit 0\" EXIT\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_double_zero_err", "trap 'exit 00' ERR\n", "", "must not short-circuit with exit 0"},
		// Defensive rejection: in bash, bare trap 'exit' ERR propagates rc 1 (whereas trap 'exit 0' / 'exit +0' ERR masks failure to 0).
		{"run_benchmarks_trap_bare_exit_err_defensive", "trap 'exit' ERR\n", "", "must not short-circuit with exit 0"},
	} {
		want := tc.want
		if want == "" {
			want = "must not suppress benchmark failure in conditional"
		}
		mutants = append(mutants, benchMutant{name: tc.name, build: wrapBench(tc.before, tc.after), want: want})
	}
	for _, tc := range []struct {
		name, firstLine string
	}{
		{"run_benchmarks_pipefail_bracket_hash_background", `set -o pipefail [ " # " ] &`},
		{"run_benchmarks_pipefail_bracket_hash_pipe", `set -o pipefail [ " # " ] | cat`},
		{"run_benchmarks_pipefail_bracket_escaped_space_hash_pipe", `set -o pipefail [ \ # | cat`},
		{"run_benchmarks_pipefail_bracket_escaped_gt_hash_pipe", `set -o pipefail [ \># | cat`},
		{"run_benchmarks_pipefail_double_bracket_hash_pipe", `set -o pipefail [[ \ # | cat`},
		{"run_benchmarks_pipefail_double_bracket_unsafe_first_cmd", `set -o pipefail [[ # note`},
	} {
		firstLine := tc.firstLine
		mutants = append(mutants, benchMutant{
			name: tc.name,
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return firstLine + "\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		})
	}
	for _, tc := range []struct {
		name, inject, want string
	}{
		{"run_benchmarks_cr_hash_exit_zero", "echo a\r#; exit 0\n", "must not short-circuit with exit 0"},
		{"run_benchmarks_leading_cr_hash_exit_zero", "\r#; exit 0\n", "must not short-circuit with exit 0"},
		{"run_benchmarks_cr_hash_disables_pipefail", "echo a\r#; set +o pipefail\n", "must not disable pipefail"},
	} {
		inject := tc.inject
		mutants = append(mutants, benchMutant{
			name: tc.name,
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, inject, "")
				yamlMustMapValue(t, step, "run").Style = yaml.DoubleQuotedStyle
			}),
			want: tc.want,
		})
	}
	wrapDQBench := func(before, after string) func(t *testing.T) string {
		return onRunBench(func(t *testing.T, step *yaml.Node) {
			yamlReplaceStepRunChecked(t, step, `-run='^$'`, `-run="^$"`)
			yamlWrapRunBenchCommandChecked(t, step, before, after)
		})
	}
	for _, tc := range []struct {
		name, before, after string
	}{
		{"run_benchmarks_bash_c_negated", "bash -c '! ", "'"},
		{"run_benchmarks_eval_negated", "eval '! ", "'"},
		{"run_benchmarks_quoted_eval_negated", `"eval" '! `, "'"},
		{"run_benchmarks_escaped_eval_negated", `\eval '! `, "'"},
		{"run_benchmarks_quoted_bash_negated", `"bash" -c '! `, "'"},
		{"run_benchmarks_dash_c_negated", "dash -c '! ", "'"},
		{"run_benchmarks_zsh_c_negated", "zsh -c '! ", "'"},
		{"run_benchmarks_ksh_c_negated", "ksh -c '! ", "'"},
		{"run_benchmarks_busybox_ash_negated", `busybox ash -c ' ! "$@"' _ `, ""},
		{"run_benchmarks_source_negated", "source /tmp/f '!'; ", ""},
		{"run_benchmarks_dot_negated", ". /tmp/f '!'; ", ""},
		{"run_benchmarks_builtin_dot_negated", "builtin . /tmp/f '!'; ", ""},
	} {
		mutants = append(mutants, benchMutant{name: tc.name, build: wrapDQBench(tc.before, tc.after), want: "must not suppress benchmark failure in conditional"})
	}
	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"run_benchmarks_multiline_bash_c_set_plus_e", "bash -c '\nset +e\n", "\n'", "must not disable errexit"},
		{"run_benchmarks_multiline_bash_c_set_plus_o_pipefail", "bash -c '\nset +o pipefail\n", "\n'", "must not disable pipefail"},
		{"run_benchmarks_multiline_bash_c_exit_zero", "bash -c '\nexit 0\n", "\n'", "must not short-circuit with exit 0"},
		{"run_benchmarks_multiline_bash_c_if_then", "bash -c '\nif ", "; then :; fi\n'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_leading_quote_set_plus_e", "bash -c 'set +e\n", "'", "must not disable errexit"},
		{"run_benchmarks_bash_c_trailing_quote_exit_zero", "bash -c '", "\nexit 0'", "must not short-circuit with exit 0"},
		{"run_benchmarks_bash_c_inline_if_then", "bash -c 'if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_time_if_then", "bash -c 'time if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_time_p_if_then", "bash -c 'time -p if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_ansic_if_then", "bash -c $'if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_timeout_bash_c_devnull", "timeout 30m bash -c '", " >/dev/null'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_abs_path_bash_c", "/bin/bash -c '", "'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_time_p_bash_c", "time -p bash -c '", "'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_sh_c_stderr_redir", "sh -c '", " 2>&1'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_env_bash_c", "env bash -c '", " '", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_multiline_bash_c_semicolon_true", "bash -c '\n", ";\ntrue\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_bash_c_trailing_hash", "bash -c '", " #'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_start_date_timeout_bash_c_multiline", "START=\"$(date +%s)\"\ntimeout 30m bash -c '\n  ", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_double_bracket_timeout_bash_c_multiline", "[[ \"x\" == \"x\" ]]\ntimeout 30m bash -c '\n  ", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_group_date_bash_c_multiline", "echo \"::group::bench $(date +%s)\"\nbash -c '\n", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_cmd_subst_bash_c_multiline_true", "X=$(true)\nbash -c '\n", " \ntrue\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_same_line_cmd_subst_bash_c_multiline", "X=$(true); bash -c '\n  ", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_dquote_backslash_hash_bash_c", "X=$(true)\nbash -c \" # \\\n\n", "\n\"", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_quoted_echo_not_active_write", "echo '", " #'", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
	} {
		mutants = append(mutants, benchMutant{name: tc.name, build: wrapDQBench(tc.before, tc.after), want: tc.want})
	}
	mutants = append(mutants, benchMutant{
		name: "run_benchmarks_unsafe_negated_pipe_inline_comment_tee",
		build: onRunBench(func(t *testing.T, step *yaml.Node) {
			yamlWrapRunBenchCommandChecked(t, step, "X=$(true)\n! ", "")
			yamlReplaceStepRunChecked(t, step, "| tee", "| # c\n  tee")
		}),
		want: "must not suppress benchmark failure in conditional",
	})
	for _, tc := range []struct {
		name, replacement string
	}{
		{"run_benchmarks_unanchored_redir_target_suffix", `> "${RUNNER_TEMP}/bench-head.txt"x`},
		{"run_benchmarks_unanchored_redir_target_squote_suffix", `> "${RUNNER_TEMP}/bench-head.txt"'x'`},
		{"run_benchmarks_unanchored_redir_target_hash_suffix", `> "${RUNNER_TEMP}/bench-head.txt"#suffix`},
		{"run_benchmarks_stderr_redir_target", `2> "${RUNNER_TEMP}/bench-head.txt"`},
		{"run_benchmarks_append_redir_target", `>> "${RUNNER_TEMP}/bench-head.txt"`},
	} {
		replacement := tc.replacement
		mutants = append(mutants, benchMutant{
			name: tc.name,
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `| tee "${RUNNER_TEMP}/bench-head.txt"`, replacement)
			}),
			want: "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt",
		})
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			err := checkBenchFuzzBenchArtifactUpload(wf)
			if err == nil {
				t.Fatalf("checkBenchFuzzBenchArtifactUpload accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name  string
		build func(t *testing.T) string
	}{
		{
			name: "if_without_expression_braces",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main'))")
			}),
		},
		{
			name: "if_reversed_operands",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "steps.run-benchmarks.outcome == 'success' && !cancelled() && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || github.event_name == 'schedule')")
			}),
		},
		{
			name: "run_benchmarks_alternate_pipefail_form",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					if stripShellInlineComment(firstLine) == "set -euo pipefail" {
						return "set -o pipefail\n" + rest
					}
					return "set -euo pipefail\n" + rest
				})
			}),
		},
		{
			name: "run_benchmarks_unrelated_set_and_shopt_commands",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset -euo pipefail; echo +e\nshopt -u -o histexpand; set -o pipefail\n" + rest
				})
			}),
		},
		{
			name:  "run_benchmarks_closed_if_before_bench_and_inline_comment",
			build: wrapBench("echo \"while\" if\nif true; then :; fi; ", " # fails if benchmark regresses"),
		},
		{
			name: "job_defaults_run_shell_bash",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash")
			}),
		},
		{name: "run_benchmarks_inline_comment_exit_zero", build: wrapBench("# exit 0\necho ok # exit 0\n# trailing pipe |\n", "")},
		{
			name: "run_benchmarks_trailing_pipe_inline_comment",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "| tee", "| # pipe to tee\n  tee")
			}),
		},
		{name: "run_benchmarks_negated_test_before_bench", build: wrapBench("if [ ! -f /tmp/skip ]; then :; fi; ", "")},
		{name: "run_benchmarks_quoted_bang_test_before_bench", build: wrapBench(`if [ "!" = "$x" ]; then :; fi; `, "")},
		{name: "run_benchmarks_negated_prior_semicolon_bench", build: wrapBench("! false; ", "")},
		{name: "run_benchmarks_bracket_if_trailing_comment", build: wrapBench("if [ -n \"$COUNT\" ]; then :; fi # comment\n", "")},
		{name: "run_benchmarks_exit_code_var_and_nonzero_exit", build: wrapBench("exit_code=1\nif false; then exit 1; fi\ntrap 'true' EXIT\n", "")},
		{name: "run_benchmarks_if_cmd_subst_with_real_then", build: wrapBench("if [ -n \"$(echo 1)\" ]; then :; fi\n", "")},
		{name: "run_benchmarks_top_level_unwrapped_control", build: wrapBench("true\n", "")},
		{name: "run_benchmarks_start_date_top_level_control", build: wrapBench("START=\"$(date +%s)\"\n# don't split quotes on comment\n", "")},
		{name: "run_benchmarks_arith_bitshift_not_heredoc", build: wrapBench("bash -c 'true' $((1 << 2))\n", "")},
		{name: "run_benchmarks_arith_shift_before_bench", build: wrapBench("(( x = 1 << 2 ))\n", "")},
		{name: "run_benchmarks_dollar_bracket_glued_hash_heredoc_apostrophe", build: wrapBench("x=$[1]#c <<EOF\nit's fine\nEOF\n", "")},
		{name: "run_benchmarks_cmd_subst_completed_if_before_bench", build: wrapBench("mode=\"$(if [ \"${{ github.event_name }}\" = \"pull_request\" ]; then echo pr; else echo main; fi)\"\n", "")},
		{name: "run_benchmarks_awk_exit_zero_before_bench", build: wrapBench("awk 'BEGIN { exit 0 }' /dev/null\ngawk -v x=1 '{ exit }' /dev/null\n", "")},
		{name: "run_benchmarks_heredoc_body_apostrophe_before_bench", build: wrapBench("cat <<'EOF' >/dev/null\ndon't open a shell quote\nEOF\n", "")},
		{name: "run_benchmarks_tabbed_heredoc_body_apostrophe", build: wrapBench("cat <<-'EOF' >/dev/null\n\tit's tabbed\n\tEOF\n", "")},
		{name: "run_benchmarks_unrelated_multiline_brace_group_or_true", build: wrapBench("{\n  echo ok\n} || true\n", "")},
		{name: "run_benchmarks_multiline_brace_group_no_suppress", build: wrapBench("{\n  ", "\n}")},
		{name: "run_benchmarks_tee_target_spaced_hash_comment", build: wrapBench("", " # keep")},
		{
			name: "run_benchmarks_stderr_to_stdout_redirect_before_pipe",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "| tee", "2>&1 | tee")
			}),
		},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			if err := checkBenchFuzzBenchArtifactUpload(wf); err != nil {
				t.Fatalf("checkBenchFuzzBenchArtifactUpload rejected variant %q: %v", tc.name, err)
			}
		})
	}

	// Ensure a malformed YAML fails closed.
	if err := checkBenchFuzzBenchArtifactUpload(":::invalid"); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

const (
	benchFuzzRoutingGateStepName = "Enforce routing-disabled benchmark budget"
	benchFuzzRoutingGateCSVPath  = "${RUNNER_TEMP}/bench-routing-gate.csv"
	benchstatPinnedVersionRE     = `^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`
)

var (
	benchstatVersionRE                = regexp.MustCompile(benchstatPinnedVersionRE)
	plainDecimalRE                    = regexp.MustCompile(`^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`)
	plainPosIntRE                     = regexp.MustCompile(`^[1-9][0-9]*$`)
	zeroDecimalRE                     = regexp.MustCompile(`^0(?:\.0+)?$`)
	benchFuzzHeadWriteRE              = regexp.MustCompile(`(?:(?:^|[ \t;|(&])tee|(?:^|[ \t;|()])(?:1)?>) "\$\{RUNNER_TEMP\}/bench-head\.txt"(?:$|[ \t;&|()])`)
	benchFuzzRoutingGateCSVRedirectRE = regexp.MustCompile(`(?:^|[ \t;|()])(?:1)?>[ \t]*"` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `"(?:$|[ \t;&|()])`)
	benchFuzzCSVRedirectTokenRE       = regexp.MustCompile(`(?m)(^|[ \t;|()])(1?>)([ \t]*)("` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `")($|[ \t;&|()])`)
	timingWarnOnlyFlagRE              = regexp.MustCompile(`-timing-warn-only=(?:true|false)`)
	timingWarnOnlyFlagLineRE          = regexp.MustCompile(`(?m)^[ \t]*-timing-warn-only=(?:true|false)[ \t]*\\\n`)
	inputFlagLineRE                   = regexp.MustCompile(`(?m)^[ \t]*-input="` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `"[ \t]*\\\n`)
	requireSignalsFlagRE              = regexp.MustCompile(`-require-signals=[^\s\\]+`)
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
	if hasRawBackgroundAmpersand(cmd) {
		return fmt.Errorf("benchgate command must not run in background with &: %s", cmd)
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

	cmds, unsafeFrom, ambiguousHeredoc := benchFuzzLogicalShellCommandsDetailed(gateStep.Run)
	if ambiguousHeredoc {
		return fmt.Errorf("%s jobs.bench %q contains ambiguous heredoc delimiter or syntax", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	var (
		hasStrictMode = len(cmds) > 0 && !cmds[0].heredocBody && unsafeFrom != 0 && stripShellInlineComment(cmds[0].text) == "set -euo pipefail"
		hasSixPasses  bool
		hasABBAOrder  bool
		hasBenchCmd   bool
		hasBenchstat  bool
		benchgateCmds []string
	)
	stripComments := true
	awkRedefined := stepDisablesAwkBlanking(cmds, unsafeFrom)
	for i, c := range cmds {
		cmd := c.text
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, allowView, nextStrip := benchFuzzShellCommandViews(cmd, stripComments)
		stripComments = nextStrip
		if shellOrOpRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not suppress errors with ||: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if hasShellExitZeroWithAwkBlanking(denyView, !awkRedefined) {
			return fmt.Errorf("%s jobs.bench %q must not short-circuit with exit 0: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisablePipefailRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not disable pipefail: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisableErrRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not disable errexit: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellCommandInvokesEval(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not use eval: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if c.heredocBody {
			continue
		}
		if strings.Contains(allowView, "for pass in 1 2 3 4 5 6;") {
			hasSixPasses = true
		}
		if strings.Contains(allowView, "modes=(routing_disabled direct)") {
			hasABBAOrder = true
		}
		if strings.Contains(allowView, "go test ") &&
			strings.Contains(allowView, "BenchmarkSingleDestinationRoutingDisabled") &&
			strings.Contains(allowView, "-benchmem") &&
			strings.Contains(allowView, "mode=${mode}") {
			hasBenchCmd = true
		}
		if strings.Contains(allowView, `golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}`) &&
			strings.Contains(allowView, "-col /mode") &&
			strings.Contains(allowView, "-filter '.name:SingleDestinationRoutingDisabled'") &&
			strings.Contains(allowView, "-format csv") &&
			benchFuzzRoutingGateCSVRedirectRE.MatchString(allowView) {
			hasBenchstat = true
		}
		if strings.HasPrefix(allowView, "go run ./tools/internal/benchgate") || strings.Contains(allowView, "tools/internal/benchgate") {
			benchgateCmds = append(benchgateCmds, denyView)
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

	onRoot := func(mutate func(t *testing.T, root *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateWorkflowRootYAML(t, raw, mutate)
		}
	}
	onBench := func(mutate func(t *testing.T, jobNode *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateCIJobYAML(t, raw, "bench", mutate)
		}
	}
	onGate := func(mutate func(t *testing.T, step *yaml.Node)) func(t *testing.T) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
			mutate(t, step)
		})
	}

	mutants := []struct {
		name  string
		build func(t *testing.T) string
		want  string
	}{
		{
			name: "missing_gate_step",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			}),
			want: "missing",
		},
		{
			name: "job_continue_on_error",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "continue-on-error", "!!bool", "true")
			}),
			want: "jobs.bench must not set continue-on-error",
		},
		{
			name: "job_if_false",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "if", "!!bool", "false")
			}),
			want: "jobs.bench must run unconditionally",
		},
		{
			name: "unpinned_benchstat_version_latest",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				env := yamlMustMapValue(t, jobNode, "env")
				yamlSetMapScalarChecked(t, env, "BENCHSTAT_VERSION", "!!str", "latest")
			}),
			want: "want pinned semver/pseudo-version",
		},
		{
			name: "inline_benchstat_at_latest",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "benchstat@${BENCHSTAT_VERSION}", "benchstat@latest")
			}),
			want: "must pin benchstat instead of @latest",
		},
		{
			name: "gate_continue_on_error",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "gate_conditional_on_pull_request",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'pull_request'")
			}),
			want: "must run unconditionally",
		},
		{
			name: "gate_missing_bash_shell",
			build: onGate(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "shell")
			}),
			want: `want "bash"`,
		},
		{
			name: "gate_interpolates_expression",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value += "\necho ${{ github.ref }}\n"
			}),
			want: "must not interpolate",
		},
		{
			name: "gate_strict_mode_not_first",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"set -euo pipefail\n: > \"${RUNNER_TEMP}/bench-routing-gate.txt\"\n",
					": > \"${RUNNER_TEMP}/bench-routing-gate.txt\"\nset -euo pipefail\n",
				)
			}),
			want: `missing active "set -euo pipefail"`,
		},
		{
			name: "gate_strict_mode_missing_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -eu\n")
			}),
			want: `missing active "set -euo pipefail"`,
		},
		{
			name: "gate_benchstat_redirected_elsewhere",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "", `"${RUNNER_TEMP}/other.csv"`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_stderr_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "2>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_append_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, ">>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_combined_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "&>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_fd12_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "12>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_appends_or_true",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`-summary="${GITHUB_STEP_SUMMARY}"`,
					`-summary="${GITHUB_STEP_SUMMARY}" || true`,
				)
			}),
			want: "must not suppress errors with ||",
		},
		{
			name: "gate_short_circuits_exit_0",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_weakens_ns_budget",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-ns-pct=2.0", "-max-ns-pct=5.0")
			}),
			want: "must be in (0, 2.0]",
		},
		{
			name: "gate_duplicate_max_ns_pct_override",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-ns-pct=2.0", "-max-ns-pct=2.0 -max-ns-pct=50")
			}),
			want: "duplicate benchgate flag -max-ns-pct",
		},
		{
			name: "gate_scientific_notation_max_ns_pct",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-ns-pct=2.0", "-max-ns-pct=2.0e3")
			}),
			want: "without scientific notation",
		},
		{
			name: "gate_leading_zero_max_extra_allocs",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-extra-allocs=0", "-max-extra-allocs=010")
			}),
			want: "must be strictly 0 without leading zeros",
		},
		{
			name: "gate_weakens_alloc_budget",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-extra-allocs=0", "-max-extra-allocs=1")
			}),
			want: "must be strictly 0",
		},
		{
			name: "gate_weakens_min_samples",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-min-samples=6", "-min-samples=3")
			}),
			want: "benchgate -min-samples=3, want >= 6",
		},
		{
			name: "gate_inverts_base_and_cand_cols",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-base-col=direct", "-base-col=routing_disabled")
			}),
			want: `benchgate -base-col="routing_disabled", want "direct"`,
		},
		{
			name: "gate_drops_six_samples",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "for pass in 1 2 3 4 5 6;", "for pass in 1 2;")
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_drops_abba_alternation",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "modes=(routing_disabled direct)", "modes=(direct routing_disabled)")
			}),
			want: "must alternate ABBA mode order",
		},
		{
			name: "gate_drops_timing_warn_only",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagLineRE, "")
			}),
			want: "missing -timing-warn-only",
		},
		{
			name: "gate_space_separated_timing_warn_only_true",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only true")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_space_separated_timing_warn_only_false",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only false")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_bare_timing_warn_only",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_invalid_timing_warn_only_value",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only=maybe")
			}),
			want: `benchgate -timing-warn-only="maybe", want "true" or "false"`,
		},
		{
			name: "gate_drops_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs")
			}),
			want: `missing required signal "metrics"`,
		},
		{
			name: "gate_duplicate_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs,metrics,traces")
			}),
			want: `contains duplicate signal "traces"`,
		},
		{
			name: "gate_empty_required_signal_middle",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,,logs,metrics")
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_empty_required_signal_trailing",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs,metrics,")
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_whitespace_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, `-require-signals="traces, ,logs,metrics"`)
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_unknown_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs,metrics,bogus")
			}),
			want: `contains unknown signal "bogus"`,
		},
		{
			name: "gate_disables_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_cmd_subst_hash_disables_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nX=$(true)#; set +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_regex_group_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n[[ \"x #\" =~ (x #) ]]; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_regex_group_hash_disables_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n[[ \"x #\" =~ (x #) ]]; set +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_multiline_quote_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho \"multi-line\nstring # \"; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_ambiguous_multiline_quote_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho \"$(true) multi-line\nstring # \"; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_cmd_subst_comment_bs_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n$(true) # comment\\\nexit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_bracket_bs_then_multiline_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nif [ -n \"a\\\nb\" ]; then :; fi\necho \"c\nd #\"; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_set_plus_ou_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +ou pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_o_quoted_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o \"pipefail\"\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_eo_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +eo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_shopt_uo_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nshopt -uo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_o_errexit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o errexit\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_set_plus_ou_errexit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +ou errexit\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_double_dash_terminator",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" -- extra_pos`)
			}),
			want: `unexpected flag terminator "--"`,
		},
		{
			name: "gate_bare_dash_token",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" - extra_pos`)
			}),
			want: `unexpected flag terminator "-"`,
		},
		{
			name: "gate_triple_dash_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" ---bogus=1`)
			}),
			want: `bad flag syntax "---bogus=1"`,
		},
		{
			name: "gate_unknown_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary-out="${GITHUB_STEP_SUMMARY}"`)
			}),
			want: "unknown benchgate flag -summary-out",
		},
		{
			name: "gate_missing_input_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, inputFlagLineRE, "")
			}),
			want: "benchgate command missing -input",
		},
		{
			name: "gate_wrong_input_path",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-input="${RUNNER_TEMP}/bench-routing-gate.csv"`, `-input="${RUNNER_TEMP}/other.csv"`)
			}),
			want: `benchgate -input="${RUNNER_TEMP}/other.csv", want "${RUNNER_TEMP}/bench-routing-gate.csv"`,
		},
		{
			name: "gate_empty_summary_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=""`)
			}),
			want: "benchgate -summary must not be empty when set",
		},
		{
			name: "gate_unterminated_quote",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}`)
			}),
			want: "unterminated quote in benchgate command",
		},
		{
			name: "workflow_defaults_run_shell_sh",
			build: onRoot(func(t *testing.T, root *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, root, "shell", "!!str", "sh")
			}),
			want: "workflow defaults.run.shell",
		},
		{
			name: "job_defaults_run_shell_sh",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "sh")
			}),
			want: "jobs.bench defaults.run.shell",
		},
		{
			name: "gate_commented_abba_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"modes=(routing_disabled direct)",
					"# modes=(routing_disabled direct)\n      modes=(direct routing_disabled)",
				)
			}),
			want: "must alternate ABBA mode order",
		},
		{
			name: "gate_commented_go_test_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' \\", "# go test -run='^$' \\")
			}),
			want: "missing go test -benchmem command for BenchmarkSingleDestinationRoutingDisabled",
		},
		{
			name: "gate_commented_benchstat_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go run "golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}" \`,
					`# go run "golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}" \`,
				)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_commented_six_passes_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "for pass in 1 2 3 4 5 6; do", "for pass in 1 2; do")
				yamlReplaceStepRunChecked(
					t,
					step,
					"if (( pass % 2 == 1 )); then",
					"if (( pass % 2 == 1 )); then\n      # for pass in 1 2 3 4 5 6;",
				)
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_commented_benchgate_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "# go run ./tools/internal/benchgate \\")
			}),
			want: "has 0 benchgate invocations, want exactly 1",
		},
		{
			name: "gate_benchgate_param_hash_background",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=${GITHUB_STEP_SUMMARY:- #} &`)
			}),
			want: "unexpected positional token",
		},
		{
			// Fail-closed: splitBenchgateCommandWords is intentionally stricter than bash double-quoting on escaped quotes.
			name: "gate_benchgate_dquoted_escaped_hash_background",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="\" # " &`)
			}),
			want: "unterminated quote in benchgate command",
		},
		{
			name: "gate_benchgate_param_hash_duplicate_allocs",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=${GITHUB_STEP_SUMMARY:- #} -max-extra-allocs=999999`)
			}),
			want: "unexpected positional token",
		},
		{
			name: "gate_benchgate_escaped_space_hash_background",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}"\ # &`)
			}),
			want: "unexpected positional token",
		},
		{
			name: "gate_benchgate_escaped_space_hash_duplicate_allocs",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}"\ # -max-extra-allocs=1000`)
			}),
			want: "unexpected positional token",
		},
		{
			name: "gate_cr_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho a\r#; exit 0\n")
				yamlMustMapValue(t, step, "run").Style = yaml.DoubleQuotedStyle
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_case_rparen_hash_six_passes",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"for pass in 1 2 3 4 5 6; do",
					"case x in x)# for pass in 1 2 3 4 5 6;\nfor pass in 1 2; do",
				)
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_case_rparen_hash_go_test",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"for pass in 1 2 3 4 5 6; do",
					"case x in x)# go test -bench=BenchmarkSingleDestinationRoutingDisabled -benchmem mode=${mode}\nfor pass in 1 2 3 4 5 6; do",
				)
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' \\", "# go test -run='^$' \\")
			}),
			want: "missing go test -benchmem command for BenchmarkSingleDestinationRoutingDisabled",
		},
		{
			name: "gate_bare_exit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_exit_double_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit 00\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_trap_exit_zero_err",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\ntrap 'exit 0' ERR\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_trap_exit_zero_exit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\ntrap \"exit 0\" EXIT\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_true_or_newline_benchgate",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "true ||\ngo run ./tools/internal/benchgate \\")
			}),
			want: "must not suppress errors with ||",
		},
		{
			name: "gate_false_and_newline_benchgate",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "false &&\ngo run ./tools/internal/benchgate \\")
			}),
			want: `must not chain or suppress exit status with "&&"`,
		},
		{
			name: "gate_multiline_bash_c_set_plus_e",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nbash -c '\nset +e\ntrue\n'\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_multiline_bash_c_set_plus_o_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nbash -c '\nset +o pipefail\ntrue\n'\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_multiline_bash_c_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nbash -c '\nexit 0\n'\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_benchgate_attached_background_ampersand",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}"&`)
			}),
			want: "benchgate command must not run in background with &",
		},
		{
			name: "gate_false_and_inline_comment_benchgate",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "false && # skip\ngo run ./tools/internal/benchgate \\")
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, "-summary=\"${GITHUB_STEP_SUMMARY}\"\ntrue")
			}),
			want: `must not chain or suppress exit status with "&&"`,
		},
		{
			name: "gate_csv_redir_attached_hash_suffix",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `> "${RUNNER_TEMP}/bench-routing-gate.csv"`, `> "${RUNNER_TEMP}/bench-routing-gate.csv"#suffix`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_exit_plus_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit +0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_exit_double_dash_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit -- -0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_exit_256",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit 256\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_param_default_quoted_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho ${x:-| #}; exit 0\necho next\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_arith_glued_comment_heredoc_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n(( x = 1 ))#note <<EOF\nexit 0\nEOF\n")
			}),
			want: "must not short-circuit with exit 0",
		},
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			err := checkBenchFuzzRoutingBenchmarkGate(wf)
			if err == nil {
				t.Fatalf("checkBenchFuzzRoutingBenchmarkGate accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name  string
		build func(t *testing.T) string
	}{
		{
			name: "timing_warn_only_toggled",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpFuncChecked(t, step, timingWarnOnlyFlagRE, func(match string) string {
					if match == "-timing-warn-only=true" {
						return "-timing-warn-only=false"
					}
					return "-timing-warn-only=true"
				})
			}),
		},
		{
			name: "require_signals_reordered",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpFuncChecked(t, step, requireSignalsFlagRE, func(match string) string {
					if match == "-require-signals=metrics,traces,logs" {
						return "-require-signals=traces,logs,metrics"
					}
					return "-require-signals=metrics,traces,logs"
				})
			}),
		},
		{
			name: "benchstat_explicit_stdout_fd_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "toggle", "")
			}),
		},
		{
			name: "unrelated_set_and_shopt_commands",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"set -euo pipefail\n",
					"set -euo pipefail\nset -euo pipefail; echo +e\nshopt -u -o histexpand; set -o pipefail\n",
				)
			}),
		},
		{
			name: "gate_inline_comment_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail # keep\necho ok # exit 0\n")
			}),
		},
		{
			name: "gate_comment_mentioning_benchgate_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"go run ./tools/internal/benchgate \\",
					"# Invoke tools/internal/benchgate to enforce the routing-disabled budget.\ngo run ./tools/internal/benchgate \\",
				)
			}),
		},
		{
			name: "gate_exit_code_var_and_nonzero_exit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"set -euo pipefail\n",
					"set -euo pipefail\nexit_code=1\nif false; then exit 1; fi\n",
				)
			}),
		},
		{
			name: "gate_trailing_pipe_inline_comment_before_tee",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, ". | tee -a", ". | # stream to tee\n        tee -a")
			}),
		},
		{
			name: "gate_awk_exit_zero_and_heredoc_apostrophe",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nawk '{ exit 0 }' /dev/null\ncat <<'EOF' >/dev/null\ndon't open quote\nEOF\n")
			}),
		},
		{
			name: "gate_arith_shift_before_bench",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n(( shift = 1 << 2 ))\n")
			}),
		},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			if err := checkBenchFuzzRoutingBenchmarkGate(wf); err != nil {
				t.Fatalf("checkBenchFuzzRoutingBenchmarkGate rejected variant %q: %v", tc.name, err)
			}
		})
	}

	if err := checkBenchFuzzRoutingBenchmarkGate(":::invalid"); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}
