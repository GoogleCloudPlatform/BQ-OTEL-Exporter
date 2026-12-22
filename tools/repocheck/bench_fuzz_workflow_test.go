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

func isRunBenchStepRun(run string) bool {
	return runBenchStepWriteIndex(run) >= 0
}

func isRunBenchStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	run, ok := yamlMapLookup(step, "run")
	return ok && run != nil && isRunBenchStepRun(run.Value)
}

func stripShellInlineComment(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	var (
		inSingle bool
		inDouble bool
		atWord   = true
	)
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
			atWord = false
		case inDouble:
			if ch == '\\' && i+1 < len(trimmed) {
				i++
			} else if ch == '"' {
				inDouble = false
			}
			atWord = false
		default:
			switch ch {
			case '\\':
				if i+1 < len(trimmed) {
					i++
				}
				atWord = false
			case '\'':
				inSingle = true
				atWord = false
			case '"':
				inDouble = true
				atWord = false
			case ' ', '\t':
				atWord = true
			case '#':
				if atWord {
					return strings.TrimSpace(trimmed[:i])
				}
				atWord = false
			default:
				atWord = false
			}
		}
	}
	return trimmed
}

func condTestStateAt(inCondTest bool, startMatches, endMatches [][]int, limit int) bool {
	lastStart := -1
	for _, m := range startMatches {
		if m[0] < limit {
			lastStart = m[1]
		}
	}
	lastEnd := -1
	for _, m := range endMatches {
		if m[0] < limit {
			lastEnd = m[1]
		}
	}
	if lastStart > lastEnd {
		return true
	}
	if lastEnd > lastStart {
		return false
	}
	return inCondTest
}

func isActiveSetPipefailCommand(cmd string) bool {
	cmd = stripShellInlineComment(cmd)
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
		if !strings.HasPrefix(tok, "-") {
			// POSIX/bash set stops option parsing at the first non-option operand.
			break
		}
		flags := tok[1:]
		if flags == "" || strings.ContainsFunc(flags, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		}) {
			return false
		}
		if count := strings.Count(flags, "o"); count > 0 {
			if count != 1 || i+1 >= len(fields) {
				return false
			}
			i++
			if fields[i] == "pipefail" {
				enables = true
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
	inCondTest := false
	for _, cmd := range cmds {
		if shellExitZeroRE.MatchString(cmd) {
			return fmt.Errorf("must not short-circuit with exit 0: %s", cmd)
		}
		if shellDisablePipefailRE.MatchString(cmd) {
			return fmt.Errorf("must not disable pipefail: %s", cmd)
		}
		if shellDisableErrRE.MatchString(cmd) {
			return fmt.Errorf("must not disable errexit: %s", cmd)
		}
		stripped := stripShellInlineComment(cmd)
		startMatches := shellCondStartRE.FindAllStringIndex(stripped, -1)
		endMatches := shellCondEndRE.FindAllStringIndex(stripped, -1)
		if benchPos := runBenchStepWriteIndex(stripped); benchPos >= 0 {
			if shellOrOpRE.MatchString(stripped) {
				return fmt.Errorf("must not suppress benchmark failure with ||: %s", cmd)
			}
			if condTestStateAt(inCondTest, startMatches, endMatches, benchPos) || shellBangRE.MatchString(stripped) {
				return fmt.Errorf("must not suppress benchmark failure in conditional: %s", cmd)
			}
			if strings.Contains(stripped, "|") && !pipefailActive {
				return errors.New(`missing active "set -o pipefail" before piped benchmark command`)
			}
			sawBenchWrite = true
		}
		inCondTest = condTestStateAt(inCondTest, startMatches, endMatches, len(stripped))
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

func splitFirstShellStatement(run string) (prefix, stmt, rest string, ok bool) {
	offset := 0
	for offset < len(run) {
		lineEnd := strings.IndexByte(run[offset:], '\n')
		var line string
		var nextOffset int
		if lineEnd < 0 {
			line = run[offset:]
			nextOffset = len(run)
		} else {
			line = run[offset : offset+lineEnd]
			nextOffset = offset + lineEnd + 1
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			offset = nextOffset
			continue
		}
		prefix = run[:offset]
		stmtStart := offset
		curEnd := nextOffset
		for strings.HasSuffix(strings.TrimSpace(line), `\`) && curEnd < len(run) {
			nl := strings.IndexByte(run[curEnd:], '\n')
			if nl < 0 {
				line = run[curEnd:]
				curEnd = len(run)
			} else {
				line = run[curEnd : curEnd+nl]
				curEnd += nl + 1
			}
		}
		stmt = strings.TrimSuffix(run[stmtStart:curEnd], "\n")
		rest = run[curEnd:]
		return prefix, stmt, rest, true
	}
	return "", "", "", false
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

	mutants := []struct {
		name  string
		build func(t *testing.T) string
		want  string
	}{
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
					return firstLine + " &\n" + rest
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
			name: "run_benchmarks_wrapped_in_if_not",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`if ! go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"; then echo warn; fi`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_wrapped_in_if",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`if go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"; then echo ok; fi`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_negated_with_bang",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=.`,
					`! go test -run='^$' -bench=.`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_multiline_if_not",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"if !\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\nthen\n  echo warn\nfi",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_if_comment_then",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"if true # then\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\nthen\n  echo warn\nfi",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_if_test_arg_do",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"if test x != do\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\nthen\n  echo warn\nfi",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_if_bracket_arg_then",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"if [ \"$v\" = then ] || true\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\nthen\n  echo warn\nfi",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_while_comment_do",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"while true # do\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\ndo\n  break\ndone",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_bang_unspaced_subshell",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`!(go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt")`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_if_unspaced_subshell",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`if(go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"); then echo ok; fi`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_closed_if_then_open_if",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"if true; then :; fi; if\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\nthen\n  echo warn\nfi",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_else_if_1line",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`if false; then :; else if go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"; then :; fi; fi`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_then_if_1line",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`if true; then if go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"; then :; fi; fi`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_brace_if_1line",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`{ if go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"; then :; fi; }`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_case_arm_if",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`case x in x) if go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"; then :; fi ;; esac`,
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_double_quoted_hash_before_if",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"echo \"a #\"; if\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\nthen\n  echo warn\nfi",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_single_quoted_hash_before_while",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					"echo ' #'; while\n  go test -run='^$' -bench=. -benchmem -benchtime=100ms -count=\"${COUNT}\" ${BENCH_PKGS} | tee \"${RUNNER_TEMP}/bench-head.txt\"\ndo\n  break\ndone",
				)
			}),
			want: "must not suppress benchmark failure in conditional",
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
					if strings.TrimSpace(firstLine) == "set -euo pipefail" {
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
			name: "run_benchmarks_closed_if_before_bench_and_inline_comment",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt"`,
					`echo "while" if`+"\n"+`if true; then :; fi; go test -run='^$' -bench=. -benchmem -benchtime=100ms -count="${COUNT}" ${BENCH_PKGS} | tee "${RUNNER_TEMP}/bench-head.txt" # fails if benchmark regresses`,
				)
			}),
		},
		{
			name: "job_defaults_run_shell_bash",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash")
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
	shellOrOpRE                       = regexp.MustCompile(`\|\|`)
	shellExitZeroRE                   = regexp.MustCompile(`(^|[;&|( \t])exit[ \t]+0($|[;&|) \t])`)
	shellCondStartRE                  = regexp.MustCompile(`(?:^|[;&|(){]|(?:^|[;&|({ \t])(?:then|else|do|time|!))[ \t]*(?:if|elif|while|until)([ \t(]|$)`)
	shellCondEndRE                    = regexp.MustCompile(`(^|[;&|(])[ \t]*(?:then|do)($|[;&|) \t])`)
	shellBangRE                       = regexp.MustCompile(`(^|[;&|( \t])!([ \t(]|$)`)
	shellDisableErrRE                 = regexp.MustCompile(`(^|[;&|( \t])(?:set[ \t]+(?:[^#\n;&|()]*[ \t])?(?:\+[A-Za-z]*e[A-Za-z]*($|[;&|) \t#])|\+[A-Za-z]*o[A-Za-z]*[ \t]+(?:"errexit"|'errexit'|errexit)($|[;&|) \t#]))|shopt[ \t]+(?:[^#\n;&|()]*[ \t])?(?:-uo|-ou|-u[ \t]+-o|-o[ \t]+-u)[ \t]+(?:[^#\n;&|()]*[ \t])?(?:"errexit"|'errexit'|errexit)($|[;&|) \t#]))`)
	shellDisablePipefailRE            = regexp.MustCompile(`(^|[;&|( \t])(?:set[ \t]+(?:[^#\n;&|()]*[ \t])?\+[A-Za-z]*o[A-Za-z]*[ \t]+(?:"pipefail"|'pipefail'|pipefail)($|[;&|) \t#])|shopt[ \t]+(?:[^#\n;&|()]*[ \t])?(?:-uo|-ou|-u[ \t]+-o|-o[ \t]+-u)[ \t]+(?:[^#\n;&|()]*[ \t])?(?:"pipefail"|'pipefail'|pipefail)($|[;&|) \t#]))`)
	benchFuzzRoutingGateCSVRedirectRE = regexp.MustCompile(`(?:^|[ \t;|()])(?:1)?>[ \t]*"` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `"(?:$|[ \t;&|()#])`)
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

func isTrailingShellPipe(s string) bool {
	return strings.HasSuffix(s, "|&") || (strings.HasSuffix(s, "|") && !strings.HasSuffix(s, "||"))
}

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
			before := strings.TrimSpace(strings.TrimSuffix(trimmed, `\`))
			if before != "" {
				cur.WriteString(before)
				cur.WriteByte(' ')
			}
			continuingPipe = isTrailingShellPipe(strings.TrimSpace(cur.String()))
			continue
		}
		if isTrailingShellPipe(trimmed) {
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
			benchFuzzRoutingGateCSVRedirectRE.MatchString(cmd) {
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
				yamlReplaceStepRunChecked(t, step, `> "`+benchFuzzRoutingGateCSVPath+`"`, `> "${RUNNER_TEMP}/other.csv"`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_stderr_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `> "`+benchFuzzRoutingGateCSVPath+`"`, `2> "`+benchFuzzRoutingGateCSVPath+`"`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_append_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `> "`+benchFuzzRoutingGateCSVPath+`"`, `>> "`+benchFuzzRoutingGateCSVPath+`"`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_combined_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `> "`+benchFuzzRoutingGateCSVPath+`"`, `&> "`+benchFuzzRoutingGateCSVPath+`"`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_fd12_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `> "`+benchFuzzRoutingGateCSVPath+`"`, `12> "`+benchFuzzRoutingGateCSVPath+`"`)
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
				yamlReplaceStepRunChecked(t, step, `> "`+benchFuzzRoutingGateCSVPath+`"`, `1> "`+benchFuzzRoutingGateCSVPath+`"`)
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

func TestBenchFuzzWorkflowShellHelpers(t *testing.T) {
	t.Run("isActiveSetPipefailCommand", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "set -o pipefail", want: true},
			{cmd: "set -euo pipefail", want: true},
			{cmd: "set -ou pipefail", want: true},
			{cmd: "set -o errexit -o pipefail", want: true},
			{cmd: "set -o pipefail # inline comment", want: true},
			{cmd: "set -o pipefail\t# tab comment", want: true},
			{cmd: "set -o pipefail\t# foo; bar", want: true},
			{cmd: "set -o pipefail -- arg", want: true},
			{cmd: "set foo -o pipefail", want: false},
			{cmd: "set eu -o pipefail", want: false},
			{cmd: "set -o -o pipefail", want: false},
			{cmd: "set -oo pipefail", want: false},
			{cmd: "set -o pipefail &", want: false},
			{cmd: "(set -o pipefail)", want: false},
			{cmd: "set -o pipefail; echo ok", want: false},
			{cmd: "set -o pipefail +o pipefail", want: false},
			{cmd: `set -o "pipefail"`, want: false},
			{cmd: "set -- -o pipefail", want: false},
			{cmd: "set - -o pipefail", want: false},
			{cmd: "set -o errexit foo -o pipefail", want: false},
			{cmd: "set --unknown -o pipefail", want: false},
			{cmd: "set -e", want: false},
		}
		for _, tc := range cases {
			if got := isActiveSetPipefailCommand(tc.cmd); got != tc.want {
				t.Errorf("isActiveSetPipefailCommand(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("shellDisablePipefailRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "set +o pipefail", want: true},
			{cmd: "set +ou pipefail", want: true},
			{cmd: "set +eo pipefail", want: true},
			{cmd: "set +euo pipefail", want: true},
			{cmd: `set +o "pipefail"`, want: true},
			{cmd: "set +o 'pipefail'", want: true},
			{cmd: "set +o\tpipefail", want: true},
			{cmd: "shopt -uo pipefail", want: true},
			{cmd: "shopt -ou pipefail", want: true},
			{cmd: "shopt -u -o pipefail", want: true},
			{cmd: "shopt -o -u pipefail", want: true},
			{cmd: `shopt -uo "pipefail"`, want: true},
			{cmd: "shopt -u -o 'pipefail'", want: true},
			{cmd: "set -o pipefail; set +o pipefail", want: true},
			{cmd: "set -o pipefail", want: false},
			{cmd: "set -euo pipefail", want: false},
			{cmd: "shopt -u -o histexpand; set -o pipefail", want: false},
			{cmd: `set +o "pipefail"x`, want: false},
			{cmd: `set +o "pipefail`, want: false},
			{cmd: "echo +o pipefail", want: false},
		}
		for _, tc := range cases {
			if got := shellDisablePipefailRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellDisablePipefailRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("shellDisableErrRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "set +e", want: true},
			{cmd: "set +ue", want: true},
			{cmd: "set +o errexit", want: true},
			{cmd: "set +ou errexit", want: true},
			{cmd: `set +o "errexit"`, want: true},
			{cmd: "set +o 'errexit'", want: true},
			{cmd: "set +o\terrexit", want: true},
			{cmd: "shopt -uo errexit", want: true},
			{cmd: `shopt -u -o "errexit"`, want: true},
			{cmd: "shopt -o -u 'errexit'", want: true},
			{cmd: "set -euo pipefail; echo +e", want: false},
			{cmd: "set -euo pipefail; echo +o errexit", want: false},
			{cmd: "shopt -u -o histexpand; set -o errexit", want: false},
			{cmd: `set +o "errexit"x`, want: false},
			{cmd: `set +o "errexit`, want: false},
		}
		for _, tc := range cases {
			if got := shellDisableErrRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellDisableErrRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("benchFuzzLogicalShellCommands_pipe_backslash_continuation", func(t *testing.T) {
		cases := []struct {
			name   string
			script string
			want   []string
		}{
			{
				name:   "pipe_backslash_then_blank_line",
				script: "go test . | \\\n\ntee out.txt\n",
				want:   []string{"go test . | tee out.txt"},
			},
			{
				name:   "pipe_backslash_then_comment",
				script: "go test . | \\\n# comment\ntee out.txt\n",
				want:   []string{"go test . | tee out.txt"},
			},
			{
				name:   "pipe_stderr_backslash_then_comment",
				script: "go test . |& \\\n# comment\ntee out.txt\n",
				want:   []string{"go test . |& tee out.txt"},
			},
			{
				name:   "or_op_backslash_is_not_trailing_pipe",
				script: "cmd1 || \\\n# comment\ncmd2\n",
				want:   []string{"cmd1 || # comment", "cmd2"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := benchFuzzLogicalShellCommands(tc.script)
				if !slices.Equal(got, tc.want) {
					t.Fatalf("benchFuzzLogicalShellCommands(%q) = %#v, want %#v", tc.script, got, tc.want)
				}
			})
		}
	})

	t.Run("benchFuzzRoutingGateCSVRedirectRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: `benchstat in.txt > "` + benchFuzzRoutingGateCSVPath + `"`, want: true},
			{cmd: `benchstat in.txt 1> "` + benchFuzzRoutingGateCSVPath + `"`, want: true},
			{cmd: `benchstat in.txt 1>"` + benchFuzzRoutingGateCSVPath + `"`, want: true},
			{cmd: `benchstat in.txt >"` + benchFuzzRoutingGateCSVPath + `" # comment`, want: true},
			{cmd: `benchstat in.txt 2> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt &> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt >> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt >| "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt 12> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt > "${RUNNER_TEMP}/other.csv"`, want: false},
			{cmd: `benchstat in.txt > "` + benchFuzzRoutingGateCSVPath + `"x`, want: false},
		}
		for _, tc := range cases {
			if got := benchFuzzRoutingGateCSVRedirectRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("benchFuzzRoutingGateCSVRedirectRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("stripShellInlineComment", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{in: `echo "a #"; if`, want: `echo "a #"; if`},
			{in: `echo ' #'; while`, want: `echo ' #'; while`},
			{in: `echo 'a\' # comment`, want: `echo 'a\'`},
			{in: `echo "a \\" # comment`, want: `echo "a \\"`},
			{in: `echo "a \" # keep" # comment`, want: `echo "a \" # keep"`},
			{in: `echo foo \# not-comment`, want: `echo foo \# not-comment`},
			{in: `echo foo\ # not-comment`, want: `echo foo\ # not-comment`},
			{in: `go test -bench="Foo #" . | tee out.txt`, want: `go test -bench="Foo #" . | tee out.txt`},
			{in: `# full-line comment`, want: ``},
			{in: "set -o pipefail\t# foo; bar", want: "set -o pipefail"},
		}
		for _, tc := range cases {
			if got := stripShellInlineComment(tc.in); got != tc.want {
				t.Errorf("stripShellInlineComment(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("shellCondStartRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "if false; then :; else if cmd; then :; fi; fi", want: true},
			{cmd: "if true; then if cmd; then :; fi; fi", want: true},
			{cmd: "if true;then if cmd; then :; fi; fi", want: true},
			{cmd: "{ if cmd; then :; fi; }", want: true},
			{cmd: "case x in x) if cmd; then :; fi ;; esac", want: true},
			{cmd: "time if cmd; then :; fi", want: true},
			{cmd: "for x in 1; do if cmd; then :; fi; done", want: true},
			{cmd: `echo "while" if`, want: false},
		}
		for _, tc := range cases {
			if got := shellCondStartRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellCondStartRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("yamlMutateFirstSetPipefailLineChecked_preserves_leading_comments_and_continuations", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "leading_comment_and_blank_line",
				in:   "# Leading header comment\n\nset -o pipefail\nCOUNT=1\ngo test .\n",
				want: "# Leading header comment\n\nset -e\nCOUNT=1\ngo test .\n",
			},
			{
				name: "leading_comment_and_backslash_continued_pipefail",
				in:   "# Header\nset -o \\\n  pipefail\nCOUNT=1\n",
				want: "# Header\nset -e\nCOUNT=1\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				step := &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: tc.in},
					},
				}
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set -e\n" + rest
				})
				got := yamlMustMapValue(t, step, "run").Value
				if got != tc.want {
					t.Fatalf("yamlMutateFirstSetPipefailLineChecked got %q, want %q", got, tc.want)
				}
			})
		}
	})
}
