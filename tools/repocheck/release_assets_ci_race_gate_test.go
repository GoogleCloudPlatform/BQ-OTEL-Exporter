// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func makefileRecipesHaveMatchingGoTest(recipes []string, pred func(goTestInvocation) bool) bool {
	for _, recipe := range recipes {
		stripped, ignoresErrors := stripMakeRecipePrefixes(recipe)
		if ignoresErrors {
			continue
		}
		// Makefile uses POSIX /bin/sh (dash on Ubuntu/Debian) unless SHELL is
		// overridden, so `&>` / `&>>` backgrounds the command and must not be
		// treated as a harmless Bash redirection.
		cmds := splitShellSimpleCommands(stripped, false)
		if len(cmds) != 1 {
			continue
		}
		sc := cmds[0]
		if sc.prevOp != "" || sc.nextOp != "" {
			continue
		}
		if inv, ok := parseGoTestInvocation(sc.cmd, true); ok && inv.disallowedFlag == "" && pred(inv) {
			return true
		}
	}
	return false
}

func isRootWorkingDirectory(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	return trimmed == "" || trimmed == "." || trimmed == "./"
}

type ciWorkflowStep struct {
	ID               string            `yaml:"id"`
	Name             string            `yaml:"name"`
	Uses             string            `yaml:"uses"`
	With             map[string]any    `yaml:"with"`
	If               any               `yaml:"if"`
	ContinueOnError  any               `yaml:"continue-on-error"`
	Shell            string            `yaml:"shell"`
	WorkingDirectory string            `yaml:"working-directory"`
	Env              map[string]string `yaml:"env"`
	Run              string            `yaml:"run"`
}

func isBuildPlainRaceGoTest(inv goTestInvocation) bool {
	return inv.race && inv.cover && inv.hasCount && inv.countValid && inv.countVal == 1 &&
		!inv.hasRun && !inv.hasSkip &&
		inv.hasTimeout && inv.timeout >= 25*time.Minute &&
		slices.Contains(inv.packages, "./...")
}

func isReleaseStampingCollectorRaceGoTest(inv goTestInvocation) bool {
	return inv.race && inv.hasCount && inv.countValid && inv.countVal == 1 &&
		!inv.hasSkip &&
		inv.hasTimeout && inv.timeout >= 12*time.Minute &&
		(slices.Contains(inv.packages, "./internal/cli/testbench") ||
			slices.Contains(inv.packages, "./internal/cli/testbench/..."))
}

func isMakefileTestGoTest(inv goTestInvocation) bool {
	return inv.race && inv.cover && inv.hasCount && inv.countValid && inv.countVal == 1 &&
		!inv.hasRun && !inv.hasSkip &&
		inv.hasTimeout && inv.timeout >= 25*time.Minute &&
		slices.Contains(inv.packages, "./...")
}

func isMakefileIntegrationTestGoTest(inv goTestInvocation) bool {
	return inv.race && slices.Contains(inv.tags, "integration") &&
		(!inv.hasCount || inv.countValid) &&
		!inv.hasRun && !inv.hasSkip &&
		inv.hasTimeout && inv.timeout >= 20*time.Minute &&
		slices.Contains(inv.packages, "./...")
}

func ciRaceStepGateError(step ciWorkflowStep, stepLabel string) error {
	_, hasStepGOFLAGS := step.Env["GOFLAGS"]
	switch {
	case step.Uses != "":
		return fmt.Errorf("%s sets uses (%q: %q)", stepLabel, step.Name, step.Uses)
	case !prepareReleaseGateShellAllowed(step.Shell):
		return fmt.Errorf("%s sets disallowed shell (%q: %q)", stepLabel, step.Name, step.Shell)
	case !isRootWorkingDirectory(step.WorkingDirectory):
		return fmt.Errorf("%s sets working-directory (%q: %q)", stepLabel, step.Name, step.WorkingDirectory)
	case hasStepGOFLAGS:
		return fmt.Errorf("%s sets GOFLAGS (%q)", stepLabel, step.Name)
	case !unconditionalReleaseStep(step.If):
		return fmt.Errorf("%s has conditional gate (%q: %v)", stepLabel, step.Name, step.If)
	case continueOnErrorSet(step.ContinueOnError):
		return fmt.Errorf("%s sets continue-on-error (%q: %v)", stepLabel, step.Name, step.ContinueOnError)
	case stepDisablesErrexit(step.Run):
		return fmt.Errorf("%s disables errexit (%q)", stepLabel, step.Name)
	default:
		return nil
	}
}

// matchCIRaceStep is the single shared step-eligibility predicate used by both
// checkCIBuildAndRaceTimeouts validation and YAML mutation step selection.
func matchCIRaceStep(step ciWorkflowStep, envKey, envVal, stepLabel string, pred func(goTestInvocation) bool) (eligible bool, gateErr, parseErr error) {
	if step.Env[envKey] != envVal {
		return false, nil, nil
	}
	matched, err := activeShellHasMatchingGoTest(step.Run, pred)
	if err != nil {
		return false, nil, fmt.Errorf("parsing %s %q shell script: %w", stepLabel, step.Name, err)
	}
	if !matched {
		return false, nil, nil
	}
	if gerr := ciRaceStepGateError(step, stepLabel); gerr != nil {
		return false, gerr, nil
	}
	return true, nil, nil
}

func checkCIBuildAndRaceTimeouts(ciYAML, makefileText string) error {
	var wf struct {
		Env      map[string]string `yaml:"env"`
		Defaults struct {
			Run struct {
				Shell            string `yaml:"shell"`
				WorkingDirectory string `yaml:"working-directory"`
			} `yaml:"run"`
		} `yaml:"defaults"`
		Jobs map[string]struct {
			If              any               `yaml:"if"`
			ContinueOnError any               `yaml:"continue-on-error"`
			TimeoutMin      int               `yaml:"timeout-minutes"`
			Env             map[string]string `yaml:"env"`
			Defaults        struct {
				Run struct {
					Shell            string `yaml:"shell"`
					WorkingDirectory string `yaml:"working-directory"`
				} `yaml:"run"`
			} `yaml:"defaults"`
			Steps []ciWorkflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return fmt.Errorf("unmarshaling ci.yml: %w", err)
	}
	if _, ok := wf.Env["GOFLAGS"]; ok {
		return errors.New("ci.yml workflow env must not set GOFLAGS")
	}
	if !prepareReleaseGateShellAllowed(wf.Defaults.Run.Shell) {
		return fmt.Errorf("ci.yml workflow defaults.run.shell uses disallowed shell %q", wf.Defaults.Run.Shell)
	}
	if !isRootWorkingDirectory(wf.Defaults.Run.WorkingDirectory) {
		return fmt.Errorf("ci.yml workflow defaults.run.working-directory sets non-root path %q", wf.Defaults.Run.WorkingDirectory)
	}

	if err := checkCIBuildShardJobs(ciYAML); err != nil {
		return err
	}

	stampingJob, ok := wf.Jobs["release-stamping"]
	if !ok {
		return errors.New("ci.yml is missing the release-stamping job")
	}
	if !unconditionalReleaseStep(stampingJob.If) {
		return fmt.Errorf("ci.yml release-stamping job has conditional gate: %v", stampingJob.If)
	}
	if continueOnErrorSet(stampingJob.ContinueOnError) {
		return fmt.Errorf("ci.yml release-stamping job sets continue-on-error: %v", stampingJob.ContinueOnError)
	}
	if _, hasGOFLAGS := stampingJob.Env["GOFLAGS"]; hasGOFLAGS {
		return errors.New("ci.yml release-stamping job env must not set GOFLAGS")
	}
	if !prepareReleaseGateShellAllowed(stampingJob.Defaults.Run.Shell) {
		return fmt.Errorf("ci.yml release-stamping job defaults.run.shell uses disallowed shell %q", stampingJob.Defaults.Run.Shell)
	}
	if !isRootWorkingDirectory(stampingJob.Defaults.Run.WorkingDirectory) {
		return fmt.Errorf("ci.yml release-stamping job defaults.run.working-directory sets non-root path %q", stampingJob.Defaults.Run.WorkingDirectory)
	}
	if stampingJob.TimeoutMin < 20 {
		return fmt.Errorf("ci.yml release-stamping job timeout-minutes = %d, want >= 20 so the selective -race test (-timeout=12m) has build headroom", stampingJob.TimeoutMin)
	}
	var foundCollectorRace bool
	var collectorRaceGateErr error
	for _, step := range stampingJob.Steps {
		eligible, gateErr, parseErr := matchCIRaceStep(step, "BQ_TEST_COLLECTOR_INTEGRATION", "1", "ci.yml release-stamping collector race step", isReleaseStampingCollectorRaceGoTest)
		if parseErr != nil {
			return parseErr
		}
		if eligible {
			foundCollectorRace = true
		} else if gateErr != nil {
			collectorRaceGateErr = gateErr
		}
	}
	if !foundCollectorRace {
		if collectorRaceGateErr != nil {
			return fmt.Errorf("ci.yml release-stamping job missing active BQ_TEST_COLLECTOR_INTEGRATION=1 collector race test step: %w", collectorRaceGateErr)
		}
		return errors.New("ci.yml release-stamping job missing active BQ_TEST_COLLECTOR_INTEGRATION=1 go test -race -count=1 -timeout>=12m command targeting ./internal/cli/testbench")
	}

	if makefileSetsGOFLAGSForTarget(makefileText, "test") {
		return errors.New("makefile must not set or export GOFLAGS for target \"test\"")
	}
	testRecipes, ok := makefileTargetRecipeLines(makefileText, "test")
	if !ok || !makefileRecipesHaveMatchingGoTest(testRecipes, isMakefileTestGoTest) {
		return errors.New("makefile test target must invoke go test / $(GOTEST) for ./... with -race, -cover, -count=1, and -timeout>=25m")
	}
	if makefileSetsGOFLAGSForTarget(makefileText, "integration-test") {
		return errors.New("makefile must not set or export GOFLAGS for target \"integration-test\"")
	}
	integrationRecipes, ok := makefileTargetRecipeLines(makefileText, "integration-test")
	if !ok || !makefileRecipesHaveMatchingGoTest(integrationRecipes, isMakefileIntegrationTestGoTest) {
		return errors.New("makefile integration-test target must invoke go test / $(GOTEST) for ./... with -tags=integration, -race, positive/omitted -count, and -timeout>=20m")
	}
	return nil
}

func yamlFindJobStep(t *testing.T, jobNode *yaml.Node, jobName string, pred func(step *yaml.Node) bool) (*yaml.Node, *yaml.Node, int) {
	t.Helper()
	steps := yamlMustMapValue(t, jobNode, "steps")
	if steps.Kind != yaml.SequenceNode {
		t.Fatalf("%s steps kind = %v, want sequence", jobName, steps.Kind)
	}
	for i, step := range steps.Content {
		if pred(step) {
			return steps, step, i
		}
	}
	t.Fatalf("%s steps missing matching step", jobName)
	return nil, nil, -1
}

func yamlSetStepRun(t *testing.T, step *yaml.Node, newRun string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if runNode.Value == newRun {
		t.Fatalf("yamlSetStepRun produced a no-op mutation (%q)", newRun)
	}
	runNode.Value = newRun
}

// yamlSetStepRunToggle sets step's run script to primary unless primary already
// matches, in which case it switches to fallback (still failing if both are
// no-ops).
func yamlSetStepRunToggle(t *testing.T, step *yaml.Node, primary, fallback string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	target := primary
	if runNode.Value == primary {
		target = fallback
	}
	yamlSetStepRun(t, step, target)
}

func yamlSetMapScalarChecked(t *testing.T, m *yaml.Node, key, tag, val string) {
	t.Helper()
	if existing, ok := yamlMapLookup(m, key); ok && existing.Tag == tag && existing.Value == val {
		t.Fatalf("yamlSetMapScalarChecked(%q, %q) produced a no-op mutation", key, val)
	}
	yamlSetMapScalar(m, key, tag, val)
}

// yamlSetMapScalarToggle sets key to primary unless already equal to primary,
// in which case it switches to fallback (still enforcing a non-no-op edit).
func yamlSetMapScalarToggle(t *testing.T, m *yaml.Node, key, tag, primary, fallback string) {
	t.Helper()
	target := primary
	if existing, ok := yamlMapLookup(m, key); ok && existing.Tag == tag && existing.Value == primary {
		target = fallback
	}
	yamlSetMapScalarChecked(t, m, key, tag, target)
}

func yamlSetJobDefaultRunScalarChecked(t *testing.T, jobNode *yaml.Node, key, tag, val string) {
	t.Helper()
	defaultsNode, ok := yamlMapLookup(jobNode, "defaults")
	if !ok {
		defaultsNode = &yaml.Node{Kind: yaml.MappingNode}
		yamlSetMapValue(jobNode, "defaults", defaultsNode)
	}
	runNode, ok := yamlMapLookup(defaultsNode, "run")
	if !ok {
		runNode = &yaml.Node{Kind: yaml.MappingNode}
		yamlSetMapValue(defaultsNode, "run", runNode)
	}
	yamlSetMapScalarChecked(t, runNode, key, tag, val)
}

func mutateCIJobYAML(t *testing.T, ciYAML, jobName string, mutate func(t *testing.T, jobNode *yaml.Node)) string {
	t.Helper()
	doc := parseWorkflowYAMLNode(t, ciYAML)
	if len(doc.Content) == 0 {
		t.Fatal("empty workflow YAML document")
	}
	jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
	job := yamlMustMapValue(t, jobs, jobName)
	before, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling baseline ci.yml: %v", err)
	}
	mutate(t, job)
	after, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling mutated ci.yml: %v", err)
	}
	if string(after) == string(before) {
		t.Fatalf("mutateCIJobYAML(%q) produced a no-op mutation", jobName)
	}
	return string(after)
}

func yamlSetEnvVarChecked(t *testing.T, node *yaml.Node, key, val string) {
	t.Helper()
	envNode, ok := yamlMapLookup(node, "env")
	if !ok {
		envNode = &yaml.Node{Kind: yaml.MappingNode}
		yamlSetMapValue(node, "env", envNode)
	}
	yamlSetMapScalarChecked(t, envNode, key, "!!str", val)
}

func isEligibleCIRaceStepNode(s *yaml.Node, envKey, envVal, stepLabel string, pred func(goTestInvocation) bool) bool {
	var step ciWorkflowStep
	if err := s.Decode(&step); err != nil {
		return false
	}
	eligible, _, parseErr := matchCIRaceStep(step, envKey, envVal, stepLabel, pred)
	return parseErr == nil && eligible
}

func isReleaseStampingCollectorRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, "BQ_TEST_COLLECTOR_INTEGRATION", "1", "ci.yml release-stamping collector race step", isReleaseStampingCollectorRaceGoTest)
}

type makefileRuleSpan struct {
	headerIdx   int
	recipeStart int
	recipeEnd   int
	hasInline   bool
	doubleColon bool
	condKey     string
}

type makeCondFrame struct {
	blockID           int
	branch            int
	openIdx           int
	entryInTarget     bool
	entryHeaderIdx    int
	entryRecipeStart  int
	entryHasRecipe    bool
	entryHasInline    bool
	entryDoubleColon  bool
	entryStartDepth   int
	entryCondKey      string
	sawPlainElse      bool
	curBranchChanged  bool
	anyBranchChanged  bool
	anyBranchActive   bool
	allBranchesActive bool
	anyBranchDC       bool
	anyBranchSingle   bool
}

func formatMakeCondKey(stack []makeCondFrame) string {
	if len(stack) == 0 {
		return ""
	}
	var b strings.Builder
	for i, f := range stack {
		if i > 0 {
			b.WriteByte('/')
		}
		fmt.Fprintf(&b, "%d:%d", f.blockID, f.branch)
	}
	return b.String()
}

// findActiveMakefileRuleSpansOK returns all active recipe-bearing rule spans
// for target (empty if target has no recipe-bearing rules). For unconditional
// single-colon rules, a later recipe-bearing rule overrides earlier ones; for
// mutually exclusive conditional (`ifeq`/`else`) branches, each branch's active
// span is preserved separately; for a shared tabbed recipe attached after a
// conditional target header (`ifeq ... / target: a / else / target: b / endif`),
// the span covers the conditional header block through the trailing recipe; for
// double-colon (`::`) rules, all recipe-bearing rules execute in order and are
// all returned.
func findActiveMakefileRuleSpansOK(lines []string, target string) []makefileRuleSpan {
	var active []makefileRuleSpan
	inTarget := false
	inDoubleColon := false
	headerIdx := -1
	recipeStart := -1
	inRuleHeaderContinuation := false
	headerContVarDepth := 0
	headerContInComment := false
	hasRecipe := false
	hasInline := false
	continuingRecipe := false
	continuingHeader := false
	var condStack []makeCondFrame
	nextCondBlockID := 0
	ruleStartCondDepth := 0
	ruleCondKey := ""

	finishRule := func(endIdx int) {
		recipeEnd := endIdx
		for recipeEnd > recipeStart {
			trimmed := strings.TrimSpace(lines[recipeEnd-1])
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				recipeEnd--
				continue
			}
			break
		}
		if hasRecipe {
			span := makefileRuleSpan{
				headerIdx:   headerIdx,
				recipeStart: recipeStart,
				recipeEnd:   recipeEnd,
				hasInline:   hasInline,
				doubleColon: inDoubleColon,
				condKey:     ruleCondKey,
			}
			switch {
			case inDoubleColon:
				active = append(active, span)
			case ruleCondKey == "":
				active = []makefileRuleSpan{span}
			default:
				filtered := active[:0]
				for _, prev := range active {
					if prev.condKey != ruleCondKey {
						filtered = append(filtered, prev)
					}
				}
				filtered = append(filtered, span)
				active = filtered
			}
		}
		inTarget = false
		inDoubleColon = false
		inRuleHeaderContinuation = false
		headerContVarDepth = 0
		headerContInComment = false
		hasRecipe = false
		hasInline = false
		ruleStartCondDepth = 0
		ruleCondKey = ""
	}

	markCondBranchChanged := func() {
		if len(condStack) > 0 {
			condStack[len(condStack)-1].curBranchChanged = true
			condStack[len(condStack)-1].anyBranchChanged = true
		}
	}

	recordBranchState := func(frame *makeCondFrame, anyActive, uncondActive, dcHere bool) {
		if anyActive {
			frame.anyBranchActive = true
			if !uncondActive {
				frame.allBranchesActive = false
			}
			if dcHere {
				frame.anyBranchDC = true
			} else {
				frame.anyBranchSingle = true
			}
		} else {
			frame.allBranchesActive = false
		}
	}

	handleCond := func(cond makefileCondKind, trimmed string, lineIdx int) {
		switch cond {
		case makeCondOpen:
			nextCondBlockID++
			condStack = append(condStack, makeCondFrame{
				blockID:           nextCondBlockID,
				branch:            0,
				openIdx:           lineIdx,
				entryInTarget:     inTarget,
				entryHeaderIdx:    headerIdx,
				entryRecipeStart:  recipeStart,
				entryHasRecipe:    hasRecipe,
				entryHasInline:    hasInline,
				entryDoubleColon:  inDoubleColon,
				entryStartDepth:   ruleStartCondDepth,
				entryCondKey:      ruleCondKey,
				allBranchesActive: true,
			})
		case makeCondElse:
			if len(condStack) == 0 {
				return
			}
			frame := &condStack[len(condStack)-1]
			branchAnyActive := inTarget
			branchUncondActive := inTarget && !strings.Contains(ruleCondKey, "?")
			branchDC := inDoubleColon
			if inTarget && len(condStack) == ruleStartCondDepth {
				finishRule(lineIdx)
			}
			recordBranchState(frame, branchAnyActive, branchUncondActive, branchDC)
			if isPlainMakeElse(trimmed) {
				frame.sawPlainElse = true
			}
			frame.branch++
			frame.curBranchChanged = false
			if frame.anyBranchChanged {
				inTarget = frame.entryInTarget
				headerIdx = frame.entryHeaderIdx
				recipeStart = frame.entryRecipeStart
				hasRecipe = false
				hasInline = false
				inDoubleColon = frame.entryDoubleColon
				ruleStartCondDepth = frame.entryStartDepth
				ruleCondKey = frame.entryCondKey
			}
		case makeCondClose:
			if len(condStack) == 0 {
				return
			}
			frame := condStack[len(condStack)-1]
			branchAnyActive := inTarget
			branchUncondActive := inTarget && !strings.Contains(ruleCondKey, "?")
			branchDC := inDoubleColon
			if inTarget && len(condStack) == ruleStartCondDepth {
				finishRule(lineIdx)
			}
			recordBranchState(&frame, branchAnyActive, branchUncondActive, branchDC)
			condStack = condStack[:len(condStack)-1]
			if !frame.anyBranchChanged {
				return
			}
			if !frame.sawPlainElse {
				entryUncond := frame.entryInTarget && !strings.Contains(frame.entryCondKey, "?")
				recordBranchState(&frame, frame.entryInTarget, entryUncond, frame.entryDoubleColon)
			}
			if !frame.anyBranchActive {
				inTarget = false
				return
			}
			inTarget = true
			headerIdx = frame.openIdx
			recipeStart = lineIdx + 1
			hasRecipe = false
			hasInline = false
			inDoubleColon = frame.anyBranchDC && !frame.anyBranchSingle
			ruleStartCondDepth = len(condStack)
			mixedColons := frame.anyBranchDC && frame.anyBranchSingle
			if frame.allBranchesActive && frame.sawPlainElse && !mixedColons {
				ruleCondKey = formatMakeCondKey(condStack)
			} else {
				base := formatMakeCondKey(condStack)
				if base == "" {
					ruleCondKey = fmt.Sprintf("?%d", frame.blockID)
				} else {
					ruleCondKey = fmt.Sprintf("%s/?%d", base, frame.blockID)
				}
			}
			if len(condStack) > 0 {
				condStack[len(condStack)-1].curBranchChanged = true
				condStack[len(condStack)-1].anyBranchChanged = true
			}
		case makeCondNone:
		}
	}

	defineDepth := 0
	ruleState := newMakeRuleStateTracker()
	for i, line := range lines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if continuingRecipe {
			part := strings.TrimPrefix(line, "\t")
			continuingRecipe = endsWithUnescapedBackslash(part)
			continue
		}
		if continuingHeader {
			if inRuleHeaderContinuation {
				recipeStart = i + 1
				_, rawInline, inlineOK, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(line, headerContVarDepth, headerContInComment)
				headerContVarDepth = nextVarDepth
				headerContInComment = nextInComment
				if inlineOK {
					inlineCmd := strings.TrimSpace(rawInline)
					hasRecipe = true
					hasInline = true
					continuingHeader = false
					inRuleHeaderContinuation = false
					headerContVarDepth = 0
					headerContInComment = false
					continuingRecipe = endsWithUnescapedBackslash(inlineCmd)
					continue
				}
			}
			continuingHeader = endsWithUnescapedBackslash(line)
			if !continuingHeader {
				inRuleHeaderContinuation = false
				headerContVarDepth = 0
				headerContInComment = false
			}
			continue
		}
		if inTarget {
			if strings.HasPrefix(line, "\t") {
				hasRecipe = true
				continuingRecipe = endsWithUnescapedBackslash(line[1:])
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				continuingHeader = endsWithUnescapedBackslash(line)
				continue
			}
			if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
				handleCond(cond, trimmed, i)
				ruleState.handleCondLine(trimmed)
				continuingHeader = endsWithUnescapedBackslash(line)
				continue
			}
			endIdx := i
			if len(condStack) > 0 && condStack[len(condStack)-1].entryInTarget && !condStack[len(condStack)-1].anyBranchChanged {
				for idx := range condStack {
					if condStack[idx].entryInTarget && !condStack[idx].anyBranchChanged {
						endIdx = condStack[idx].openIdx
						break
					}
				}
			}
			markCondBranchChanged()
			finishRule(endIdx)
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			continuingRecipe = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			handleCond(cond, trimmed, i)
			ruleState.handleCondLine(trimmed)
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if _, _, ok := parseMakeDefineHeader(line); ok {
			ruleState.exitRule()
			defineDepth = 1
			continue
		}
		targets, doubleColon, inlineRecipe, inlineOK, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			ruleState.exitRule()
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		ruleState.enterRule()
		if !slices.Contains(targets, target) {
			if inlineOK {
				continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
			} else if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		markCondBranchChanged()
		inTarget = true
		inDoubleColon = doubleColon
		headerIdx = i
		recipeStart = i + 1
		ruleStartCondDepth = len(condStack)
		ruleCondKey = formatMakeCondKey(condStack)
		inRuleHeaderContinuation = false
		headerContVarDepth = 0
		headerContInComment = false
		hasRecipe = inlineOK
		hasInline = inlineOK
		if inlineOK {
			continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
		} else if endsWithUnescapedBackslash(line) {
			continuingHeader = true
			inRuleHeaderContinuation = true
			headerContVarDepth = rhsVarDepth
			headerContInComment = rhsInComment
		}
	}
	if inTarget {
		finishRule(len(lines))
	}
	return active
}

func findActiveMakefileRuleSpans(t *testing.T, lines []string, target string) []makefileRuleSpan {
	t.Helper()
	active := findActiveMakefileRuleSpansOK(lines, target)
	if len(active) == 0 {
		t.Fatalf("Makefile missing active recipe rule for target %q", target)
	}
	return active
}

func makefileTargetGoTestPred(target string) func(goTestInvocation) bool {
	switch target {
	case "test":
		return isMakefileTestGoTest
	case "integration-test":
		return isMakefileIntegrationTestGoTest
	default:
		return nil
	}
}

// findMatchingMakefileRuleSpans returns the active recipe-bearing rule span(s)
// for target that carry the matching go test invocation when multiple
// double-colon rules exist (skipping trailing non-test `::` rules such as
// `@echo extra`).
func findMatchingMakefileRuleSpans(t *testing.T, lines []string, target string) []makefileRuleSpan {
	t.Helper()
	spans := findActiveMakefileRuleSpans(t, lines, target)
	if len(spans) == 1 {
		return spans
	}
	pred := makefileTargetGoTestPred(target)
	if pred == nil {
		return spans[len(spans)-1:]
	}
	var matched []makefileRuleSpan
	for _, span := range spans {
		ruleText := strings.Join(lines[span.headerIdx:span.recipeEnd], "\n")
		ruleRecipes, ok := makefileTargetRecipeLines(ruleText, target)
		if ok && makefileRecipesHaveMatchingGoTest(ruleRecipes, pred) {
			matched = append(matched, span)
		}
	}
	if len(matched) == 0 {
		t.Fatalf("Makefile double-colon target %q has %d recipe rules but none match the expected go test invocation", target, len(spans))
	}
	return matched
}

func replaceMakefileTargetActiveRecipe(t *testing.T, makefileText, target, newRecipeBlock string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	spans := findMatchingMakefileRuleSpans(t, lines, target)
	rebuilt := slices.Clone(lines)
	newRecipeLines := strings.Split(newRecipeBlock, "\n")
	for i := len(spans) - 1; i >= 0; i-- {
		span := spans[i]
		headerLines := slices.Clone(rebuilt[span.headerIdx:span.recipeStart])
		if span.hasInline && len(headerLines) > 0 {
			lastIdx := len(headerLines) - 1
			if semiIdx := strings.IndexByte(headerLines[lastIdx], ';'); semiIdx >= 0 {
				headerLines[lastIdx] = strings.TrimRight(headerLines[lastIdx][:semiIdx], " \t")
			}
		}
		var next []string
		next = append(next, rebuilt[:span.headerIdx]...)
		next = append(next, headerLines...)
		next = append(next, newRecipeLines...)
		next = append(next, rebuilt[span.recipeEnd:]...)
		rebuilt = next
	}
	out := strings.Join(rebuilt, "\n")
	if out == normalized {
		t.Fatalf("replaceMakefileTargetActiveRecipe(%q) produced a no-op mutation", target)
	}
	return out
}

func replaceMakefileTargetActiveRecipeToggle(t *testing.T, makefileText, target, primary, fallback string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	spans := findMatchingMakefileRuleSpans(t, lines, target)
	existing := strings.Join(lines[spans[0].recipeStart:spans[0].recipeEnd], "\n")
	chosen := primary
	if existing == primary {
		chosen = fallback
	}
	return replaceMakefileTargetActiveRecipe(t, normalized, target, chosen)
}

// splitMakefileHeaderInlineSuffix splits a Makefile rule header into the
// non-recipe portion and any trailing `; <inline recipe>` suffix (including
// whitespace immediately preceding `;`), ignoring `;` inside Make variable
// references, backslash escapes, or `#` comments (including comments continued
// with a trailing backslash across physical lines).
func splitMakefileHeaderInlineSuffix(header string) (headerOnly, inlineSuffix string) {
	varDepth := 0
	inComment := false
	offset := 0
	for {
		nl := strings.IndexByte(header[offset:], '\n')
		chunkEnd := len(header)
		if nl >= 0 {
			chunkEnd = offset + nl
		}
		chunk := header[offset:chunkEnd]
		prefix, _, hasInline, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(chunk, varDepth, inComment)
		if hasInline {
			cut := offset + len(prefix)
			for cut > offset && (header[cut-1] == ' ' || header[cut-1] == '\t') {
				cut--
			}
			return header[:cut], header[cut:]
		}
		if nl < 0 {
			break
		}
		varDepth = nextVarDepth
		inComment = nextInComment && endsWithUnescapedBackslash(chunk)
		offset = chunkEnd + 1
	}
	return header, ""
}

// findFirstMakefileTargetHeaderSpan returns the header span of the first rule
// declaring target (whether or not it carries a recipe), used for non-test
// helper targets such as prerequisite-only `vet: vet-go`.
func findFirstMakefileTargetHeaderSpan(lines []string, target string) (makefileRuleSpan, bool) {
	continuingRecipe := false
	continuingHeader := false
	defineDepth := 0
	ruleState := newMakeRuleStateTracker()
	for i, line := range lines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if continuingRecipe {
			part := strings.TrimPrefix(line, "\t")
			continuingRecipe = endsWithUnescapedBackslash(part)
			continue
		}
		if continuingHeader {
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			continuingRecipe = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if classifyMakefileConditionalLine(trimmed) != makeCondNone {
			ruleState.handleCondLine(trimmed)
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if _, _, ok := parseMakeDefineHeader(line); ok {
			ruleState.exitRule()
			defineDepth = 1
			continue
		}
		targets, doubleColon, inlineRecipe, inlineOK, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			ruleState.exitRule()
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		ruleState.enterRule()
		if !slices.Contains(targets, target) {
			if inlineOK {
				continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
			} else if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		recipeStart := i + 1
		if !inlineOK && endsWithUnescapedBackslash(line) {
			curVarDepth := rhsVarDepth
			curInComment := rhsInComment
			for j := i + 1; j < len(lines); j++ {
				recipeStart = j + 1
				_, _, hasInline, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(lines[j], curVarDepth, curInComment)
				curVarDepth = nextVarDepth
				curInComment = nextInComment
				if hasInline {
					inlineOK = true
					break
				}
				if !endsWithUnescapedBackslash(lines[j]) {
					break
				}
			}
		} else if inlineOK && endsWithUnescapedBackslash(inlineRecipe) {
			continuingRecipe = true
		}
		return makefileRuleSpan{
			headerIdx:   i,
			recipeStart: recipeStart,
			recipeEnd:   recipeStart,
			hasInline:   inlineOK,
			doubleColon: doubleColon,
		}, true
	}
	return makefileRuleSpan{}, false
}

func replaceMakefileTargetHeaderToggle(t *testing.T, makefileText, target, primary, fallback string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	var span makefileRuleSpan
	if makefileTargetGoTestPred(target) != nil {
		spans := findMatchingMakefileRuleSpans(t, lines, target)
		span = spans[0]
	} else if firstSpan, ok := findFirstMakefileTargetHeaderSpan(lines, target); ok {
		span = firstSpan
	} else {
		t.Fatalf("Makefile missing target header rule for %q", target)
	}
	existing := strings.Join(lines[span.headerIdx:span.recipeStart], "\n")
	existingHeader := existing
	inlineSuffix := ""
	if span.hasInline {
		existingHeader, inlineSuffix = splitMakefileHeaderInlineSuffix(existing)
	}
	chosen := primary
	if existingHeader == primary {
		chosen = fallback
	}
	chosen += inlineSuffix
	var rebuilt []string
	rebuilt = append(rebuilt, lines[:span.headerIdx]...)
	rebuilt = append(rebuilt, strings.Split(chosen, "\n")...)
	rebuilt = append(rebuilt, lines[span.recipeStart:]...)
	out := strings.Join(rebuilt, "\n")
	if out == normalized {
		t.Fatalf("replaceMakefileTargetHeaderToggle(%q) produced a no-op mutation", target)
	}
	return out
}

// convertMakefileTargetRulesToDoubleColon converts EVERY single-colon rule
// header for target (including separate prerequisite-only rules) to `::` so
// the resulting Makefile never mixes single- and double-colon rules for the
// same target. When a single-colon header declares multiple targets (e.g.
// `lint test: fmt`), it splits the rule into a single-colon rule for the other
// targets and a separate double-colon rule for target so unrelated targets are
// never converted to `::`. If all rules for target are already `::`, it toggles
// fallbackPrereq on the matching rule header so re-feeding stays non-no-op.
func convertMakefileTargetRulesToDoubleColon(t *testing.T, makefileText, target, fallbackPrereq string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	var rebuilt []string
	convertedAny := false
	continuingRecipe := false
	continuingHeader := false
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if continuingRecipe {
			rebuilt = append(rebuilt, line)
			part := strings.TrimPrefix(line, "\t")
			continuingRecipe = endsWithUnescapedBackslash(part)
			continue
		}
		if continuingHeader {
			rebuilt = append(rebuilt, line)
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if strings.HasPrefix(line, "\t") {
			rebuilt = append(rebuilt, line)
			continuingRecipe = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || classifyMakefileConditionalLine(trimmed) != makeCondNone {
			rebuilt = append(rebuilt, line)
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		targets, doubleColon, inlineRecipe, inlineOK, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok || !slices.Contains(targets, target) {
			rebuilt = append(rebuilt, line)
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		if doubleColon {
			rebuilt = append(rebuilt, line)
			if inlineOK {
				continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
			} else if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		colonIdx := findUnescapedMakeColon(line)
		if colonIdx <= 0 {
			rebuilt = append(rebuilt, line)
			continue
		}
		var otherTargets []string
		for _, tgt := range targets {
			if tgt != target {
				otherTargets = append(otherTargets, tgt)
			}
		}
		if len(otherTargets) == 0 {
			rebuilt = append(rebuilt, line[:colonIdx]+"::"+line[colonIdx+1:])
			convertedAny = true
			if inlineOK {
				continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
			} else if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		// Multi-target single-colon header: capture the full header + recipe
		// block, keep the original single-colon rule for otherTargets, and
		// emit an isolated double-colon rule for target.
		blockEnd := i + 1
		blockInRecipeCont := false
		if inlineOK {
			blockInRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
		} else if endsWithUnescapedBackslash(line) {
			curVarDepth := rhsVarDepth
			curInComment := rhsInComment
			for blockEnd < len(lines) {
				contLine := lines[blockEnd]
				blockEnd++
				_, rawInline, hasInline, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(contLine, curVarDepth, curInComment)
				curVarDepth = nextVarDepth
				curInComment = nextInComment
				if hasInline {
					blockInRecipeCont = endsWithUnescapedBackslash(strings.TrimSpace(rawInline))
					break
				}
				if !endsWithUnescapedBackslash(contLine) {
					break
				}
			}
		}
		blockCondDepth := 0
		for blockEnd < len(lines) {
			nextLine := lines[blockEnd]
			if blockInRecipeCont {
				blockEnd++
				blockInRecipeCont = endsWithUnescapedBackslash(strings.TrimPrefix(nextLine, "\t"))
				continue
			}
			if strings.HasPrefix(nextLine, "\t") {
				blockEnd++
				blockInRecipeCont = endsWithUnescapedBackslash(nextLine[1:])
				continue
			}
			nextTrimmed := strings.TrimSpace(nextLine)
			if blockCondDepth > 0 {
				switch classifyMakefileConditionalLine(nextTrimmed) {
				case makeCondOpen:
					blockCondDepth++
				case makeCondClose:
					blockCondDepth--
				case makeCondElse, makeCondNone:
				}
				blockEnd++
				continue
			}
			if classifyMakefileConditionalLine(nextTrimmed) == makeCondOpen {
				// Peek across the conditional block to confirm it belongs to
				// this recipe (contains recipe lines without unindented rules/
				// assignments, or is followed by another recipe line).
				peek := blockEnd + 1
				peekCondDepth := 1
				peekInCommentCont := false
				sawRecipeInCond := false
				sawNonRecipeInCond := false
				for peek < len(lines) && peekCondDepth > 0 {
					pl := lines[peek]
					if peekInCommentCont {
						peekInCommentCont = endsWithUnescapedBackslash(pl)
						peek++
						continue
					}
					if strings.HasPrefix(pl, "\t") {
						sawRecipeInCond = true
						peek++
						continue
					}
					pt := strings.TrimSpace(pl)
					if pt == "" {
						peek++
						continue
					}
					if strings.HasPrefix(pt, "#") {
						peekInCommentCont = endsWithUnescapedBackslash(pl)
						peek++
						continue
					}
					switch classifyMakefileConditionalLine(pt) {
					case makeCondOpen:
						peekCondDepth++
					case makeCondClose:
						peekCondDepth--
					case makeCondElse:
					case makeCondNone:
						sawNonRecipeInCond = true
					}
					peek++
				}
				if peekCondDepth == 0 && !sawNonRecipeInCond {
					after := peek
					afterCommentCont := false
					for after < len(lines) {
						al := lines[after]
						if afterCommentCont {
							afterCommentCont = endsWithUnescapedBackslash(al)
							after++
							continue
						}
						at := strings.TrimSpace(al)
						if at == "" {
							after++
							continue
						}
						if strings.HasPrefix(at, "#") {
							afterCommentCont = endsWithUnescapedBackslash(al)
							after++
							continue
						}
						break
					}
					if sawRecipeInCond || (after < len(lines) && strings.HasPrefix(lines[after], "\t")) {
						blockCondDepth = 1
						blockEnd++
						continue
					}
				}
			}
			if nextTrimmed == "" || strings.HasPrefix(nextTrimmed, "#") {
				// Include intervening blank and unindented `#` comment lines
				// (including backslash-continued comments) when another
				// tab-indented recipe line follows in the same rule.
				peek := blockEnd
				inCommentCont := false
				for peek < len(lines) {
					pl := lines[peek]
					if inCommentCont {
						inCommentCont = endsWithUnescapedBackslash(pl)
						peek++
						continue
					}
					pt := strings.TrimSpace(pl)
					if pt == "" {
						peek++
						continue
					}
					if strings.HasPrefix(pt, "#") {
						inCommentCont = endsWithUnescapedBackslash(pl)
						peek++
						continue
					}
					break
				}
				if peek < len(lines) && (strings.HasPrefix(lines[peek], "\t") || classifyMakefileConditionalLine(strings.TrimSpace(lines[peek])) == makeCondOpen) {
					blockEnd = peek
					continue
				}
			}
			break
		}
		tailLines := lines[i+1 : blockEnd]
		rebuilt = append(rebuilt, strings.Join(otherTargets, " ")+line[colonIdx:])
		rebuilt = append(rebuilt, tailLines...)
		rebuilt = append(rebuilt, target+"::"+line[colonIdx+1:])
		rebuilt = append(rebuilt, tailLines...)
		convertedAny = true
		i = blockEnd - 1
	}
	out := strings.Join(rebuilt, "\n")
	if !convertedAny {
		out = replaceMakefileTargetHeaderToggle(t, out, target, target+"::", target+":: "+fallbackPrereq)
	}
	return out
}

// makePrereqOnlyVetMakefile rewrites the vet target into a genuine
// prerequisite-only rule regardless of vet's starting header shape (`vet:`,
// `vet: generate`, or double-colon `vet::`), preserving its colon kind
// (`:` vs `::`), existing prerequisites, and recipes (moved onto unique helper
// targets), or toggles an extra prerequisite safely when vet is already
// prerequisite-only while preserving all existing prerequisites and delegates.
// rewriteMakeTargetAutoVar substitutes unescaped GNU Make target automatic
// variables (`$@`, `$(@)`, `${@}`, `$(@F)`, `${@F}`, `$(@D)`, `${@D}`) with
// literal target (or `.` for `@D` on a bare target name), leaving shell `$$@`
// escapes untouched, so moving a recipe onto a helper target preserves commands
// such as `$(GOCMD) $@ ./...`.
func rewriteMakeTargetAutoVar(line, target string) string {
	if !strings.Contains(line, "$") {
		return line
	}
	dirPart := "."
	filePart := target
	if slash := strings.LastIndexByte(target, '/'); slash >= 0 {
		dirPart = target[:slash]
		if dirPart == "" {
			dirPart = "/"
		}
		filePart = target[slash+1:]
	}
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); i++ {
		if line[i] != '$' || i+1 >= len(line) {
			b.WriteByte(line[i])
			continue
		}
		if line[i+1] == '$' {
			b.WriteString("$$")
			i++
			continue
		}
		if line[i+1] == '@' {
			b.WriteString(target)
			i++
			continue
		}
		rest := line[i:]
		switch {
		case strings.HasPrefix(rest, "$(@)") || strings.HasPrefix(rest, "${@}"):
			b.WriteString(target)
			i += 3
			continue
		case strings.HasPrefix(rest, "$(@F)") || strings.HasPrefix(rest, "${@F}"):
			b.WriteString(filePart)
			i += 4
			continue
		case strings.HasPrefix(rest, "$(@D)") || strings.HasPrefix(rest, "${@D}"):
			b.WriteString(dirPart)
			i += 4
			continue
		}
		b.WriteByte(line[i])
	}
	return b.String()
}

func extractMakefileHeaderRawPrereqsRHS(logicalHeader string) string {
	colonIdx := findUnescapedMakeColon(logicalHeader)
	if colonIdx <= 0 {
		return ""
	}
	rhs := strings.TrimPrefix(logicalHeader[colonIdx+1:], ":")
	prereqPart, _, _, _, _ := scanMakefileRuleHeaderChunk(rhs, 0, false)
	return strings.TrimSpace(prereqPart)
}

func makePrereqOnlyVetMakefile(t *testing.T, makefileText string) string {
	t.Helper()
	norm := docsNormalizeEOL(makefileText)
	lines := strings.Split(norm, "\n")
	spans := findActiveMakefileRuleSpansOK(lines, "vet")
	if len(spans) > 0 {
		usedHelpers := map[string]bool{}
		pickHelper := func() string {
			candidates := []string{"vet-go", "vet-go-impl"}
			for n := 2; n <= len(spans)+4; n++ {
				candidates = append(candidates, fmt.Sprintf("vet-go-%d", n))
			}
			for _, c := range candidates {
				if usedHelpers[c] {
					continue
				}
				if _, exists := findFirstMakefileTargetHeaderSpan(lines, c); !exists {
					usedHelpers[c] = true
					return c
				}
			}
			t.Fatal("makePrereqOnlyVetMakefile could not allocate a fresh helper target name")
			return ""
		}
		rebuilt := slices.Clone(lines)
		for idx := len(spans) - 1; idx >= 0; idx-- {
			span := spans[idx]
			headerBlock := strings.Join(rebuilt[span.headerIdx:span.recipeStart], "\n")
			headerOnly := headerBlock
			var recipeLines []string
			if span.hasInline {
				var inlineSuffix string
				headerOnly, inlineSuffix = splitMakefileHeaderInlineSuffix(headerBlock)
				inlineCmd := strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(inlineSuffix, " \t"), ";"))
				if inlineCmd != "" {
					recipeLines = append(recipeLines, "\t"+inlineCmd)
				}
			}
			if span.recipeEnd > span.recipeStart {
				recipeLines = append(recipeLines, rebuilt[span.recipeStart:span.recipeEnd]...)
			}
			if len(recipeLines) == 0 {
				recipeLines = []string{"\t$(GOCMD) vet ./..."}
			}
			rewrittenRecipeLines := make([]string, len(recipeLines))
			for i, rl := range recipeLines {
				rewrittenRecipeLines[i] = rewriteMakeTargetAutoVar(rl, "vet")
			}
			helperTarget := pickHelper()
			colon := ":"
			if span.doubleColon {
				colon = "::"
			}
			var replacement []string
			// If the active span begins with a conditional header block
			// (`ifeq ... / vet: a / else / vet: b / endif` followed by a shared
			// tabbed recipe), delegate `vet` to helperTarget and rewrite each
			// conditional branch header to bind per-branch prerequisites onto
			// helperTarget (preserving sibling targets if present).
			if classifyMakefileConditionalLine(strings.TrimSpace(rebuilt[span.headerIdx])) != makeCondNone {
				// Identify whether any conditional branch ends with an active
				// non-`vet` header (i.e. the LAST target header in that branch,
				// immediately before `else`/`endif`, NOT an earlier sibling
				// rule like `lint: fmt` preceding `vet: generate` in the same
				// branch). Attach unmodified recipeLines only to such active
				// non-`vet` branch headers so earlier sibling rules stay clean.
				headerSlice := rebuilt[span.headerIdx:span.recipeStart]
				isLastHeaderInBranch := func(pos int) bool {
					for k := pos + 1; k < len(headerSlice); k++ {
						if strings.HasPrefix(headerSlice[k], "\t") {
							return false
						}
						tLine := strings.TrimSpace(headerSlice[k])
						if tLine == "" || strings.HasPrefix(tLine, "#") {
							continue
						}
						if cond := classifyMakefileConditionalLine(tLine); cond == makeCondElse || cond == makeCondClose {
							return true
						}
						if _, _, _, _, ok := parseMakefileTargetHeader(headerSlice[k]); ok {
							return false
						}
						return false
					}
					return true
				}
				hasNonVetActiveBranch := false
				for pos, hLine := range headerSlice {
					if tgts, _, _, _, ok := parseMakefileTargetHeader(hLine); ok && !slices.Contains(tgts, "vet") && isLastHeaderInBranch(pos) {
						hasNonVetActiveBranch = true
						break
					}
				}
				replacement = append(replacement,
					"vet"+colon+" "+helperTarget,
					"",
					".PHONY: "+helperTarget,
				)
				for pos, hLine := range headerSlice {
					tgts, dc, _, _, ok := parseMakefileTargetHeader(hLine)
					if !ok {
						replacement = append(replacement, hLine)
						continue
					}
					if !slices.Contains(tgts, "vet") {
						replacement = append(replacement, hLine)
						if isLastHeaderInBranch(pos) {
							replacement = append(replacement, recipeLines...)
						}
						continue
					}
					branchColon := ":"
					if dc {
						branchColon = "::"
					}
					rawPrereqs := extractMakefileHeaderRawPrereqsRHS(hLine)
					var siblings []string
					for _, tgt := range tgts {
						if tgt != "vet" {
							siblings = append(siblings, tgt)
						}
					}
					if len(siblings) > 0 {
						sibHeader := strings.Join(siblings, " ") + branchColon
						if rawPrereqs != "" {
							sibHeader += " " + rawPrereqs
						}
						replacement = append(replacement, sibHeader)
						replacement = append(replacement, recipeLines...)
					}
					helperBranch := helperTarget + ":"
					if rawPrereqs != "" {
						helperBranch += " " + rawPrereqs
					}
					replacement = append(replacement, helperBranch)
					if hasNonVetActiveBranch {
						replacement = append(replacement, rewrittenRecipeLines...)
					}
				}
				if !hasNonVetActiveBranch {
					replacement = append(replacement, rewrittenRecipeLines...)
				}
			} else {
				// Move vet's existing prerequisites (including any order-only `|`
				// prerequisites) onto the helper target so automatic variables
				// like `$<` still resolve and parallel `make -j vet` orders
				// `existingPrereqs -> helperTarget -> vet`. If the original
				// header named sibling targets (e.g. `vet lint: generate`), keep
				// an intact rule with original prerequisites and unmodified `$@`
				// recipe for those siblings.
				logicalHeaders := makefileLogicalNonRecipeLines(headerOnly)
				rawPrereqsRHS := ""
				var siblingTargets []string
				if len(logicalHeaders) > 0 {
					lh := logicalHeaders[0]
					rawPrereqsRHS = extractMakefileHeaderRawPrereqsRHS(lh)
					if tgts, _, _, _, ok := parseMakefileTargetHeader(lh); ok {
						for _, tgt := range tgts {
							if tgt != "vet" {
								siblingTargets = append(siblingTargets, tgt)
							}
						}
					}
				}
				if len(siblingTargets) > 0 {
					sibHeader := strings.Join(siblingTargets, " ") + colon
					if rawPrereqsRHS != "" {
						sibHeader += " " + rawPrereqsRHS
					}
					replacement = append(replacement, sibHeader)
					replacement = append(replacement, recipeLines...)
					replacement = append(replacement, "")
				}
				vetHeader := "vet" + colon + " " + helperTarget
				helperHeader := helperTarget + ":"
				if rawPrereqsRHS != "" {
					helperHeader = helperTarget + ": " + rawPrereqsRHS
				}
				replacement = append(replacement,
					vetHeader,
					"",
					".PHONY: "+helperTarget,
					helperHeader,
				)
				replacement = append(replacement, rewrittenRecipeLines...)
			}
			var next []string
			next = append(next, rebuilt[:span.headerIdx]...)
			next = append(next, replacement...)
			next = append(next, rebuilt[span.recipeEnd:]...)
			rebuilt = next
		}
		out := strings.Join(rebuilt, "\n")
		if out == norm {
			t.Fatal("makePrereqOnlyVetMakefile produced a no-op mutation")
		}
		return out
	}
	firstSpan, ok := findFirstMakefileTargetHeaderSpan(lines, "vet")
	if !ok {
		t.Fatal("Makefile missing target header rule for \"vet\"")
	}
	existingHeader := strings.Join(lines[firstSpan.headerIdx:firstSpan.recipeStart], "\n")
	logicalHeaders := makefileLogicalNonRecipeLines(existingHeader)
	var siblingTargets []string
	rawPrereqsRHS := ""
	var normalPrereqs, orderOnlyPrereqs []string
	hasOrderOnly := false
	if len(logicalHeaders) > 0 {
		lh := logicalHeaders[0]
		if tgts, _, _, _, ok := parseMakefileTargetHeader(lh); ok && len(tgts) > 0 {
			for _, tgt := range tgts {
				if tgt != "vet" {
					siblingTargets = append(siblingTargets, tgt)
				}
			}
		}
		rawPrereqsRHS = extractMakefileHeaderRawPrereqsRHS(lh)
		for _, tok := range strings.Fields(rawPrereqsRHS) {
			if tok == "|" {
				hasOrderOnly = true
				continue
			}
			if hasOrderOnly {
				orderOnlyPrereqs = append(orderOnlyPrereqs, tok)
			} else {
				normalPrereqs = append(normalPrereqs, tok)
			}
		}
	}
	formatPrereqs := func(normList []string) string {
		if !hasOrderOnly || len(orderOnlyPrereqs) == 0 {
			return strings.Join(normList, " ")
		}
		if len(normList) == 0 {
			return "| " + strings.Join(orderOnlyPrereqs, " ")
		}
		return strings.Join(normList, " ") + " | " + strings.Join(orderOnlyPrereqs, " ")
	}
	colon := ":"
	if firstSpan.doubleColon {
		colon = "::"
	}
	var primaryVet, fallbackVet string
	switch {
	case len(normalPrereqs) == 0 && !hasOrderOnly:
		primaryVet = "vet" + colon + " fmt"
		fallbackVet = "vet " + colon + " fmt"
	case slices.Contains(normalPrereqs, "fmt"):
		prereqStr := formatPrereqs(normalPrereqs)
		primaryVet = "vet" + colon + " " + prereqStr
		fallbackVet = "vet " + colon + " " + prereqStr
	default:
		withFmt := append([]string{"fmt"}, normalPrereqs...)
		primaryVet = "vet" + colon + " " + formatPrereqs(withFmt)
		fallbackVet = "vet " + colon + " " + formatPrereqs(normalPrereqs)
	}
	if len(siblingTargets) > 0 {
		sibHeader := strings.Join(siblingTargets, " ") + colon
		if origPrereqs := formatPrereqs(normalPrereqs); origPrereqs != "" {
			sibHeader += " " + origPrereqs
		}
		primaryVet = sibHeader + "\n" + primaryVet
		fallbackVet = sibHeader + "\n" + fallbackVet
	}
	return replaceMakefileTargetHeaderToggle(t, norm, "vet", primaryVet, fallbackVet)
}

const (
	unrelatedFixtureGOFLAGSPrimary = "\n.PHONY: repocheck-fixture-unrelated repocheck-fixture-private-ancestor\n" +
		"repocheck-fixture-unrelated: export GOFLAGS := -mod=readonly\n" +
		"repocheck-fixture-private-ancestor: test\n" +
		"repocheck-fixture-private-ancestor: private GOFLAGS = -mod=readonly\n"
	unrelatedFixtureGOFLAGSAlt = "\n.PHONY: repocheck-fixture-unrelated repocheck-fixture-private-ancestor\n" +
		"repocheck-fixture-unrelated: export GOFLAGS := -mod=vendor\n" +
		"repocheck-fixture-private-ancestor: test\n" +
		"repocheck-fixture-private-ancestor: private GOFLAGS = -mod=vendor\n"
)

func toggleUnrelatedFixtureGOFLAGS(makefileText string) string {
	norm := docsNormalizeEOL(makefileText)
	if strings.Contains(norm, unrelatedFixtureGOFLAGSPrimary) {
		return strings.Replace(norm, unrelatedFixtureGOFLAGSPrimary, unrelatedFixtureGOFLAGSAlt, 1)
	}
	if strings.Contains(norm, unrelatedFixtureGOFLAGSAlt) {
		return strings.Replace(norm, unrelatedFixtureGOFLAGSAlt, unrelatedFixtureGOFLAGSPrimary, 1)
	}
	return norm + unrelatedFixtureGOFLAGSPrimary
}

func prependAndAppendMakefileTargetPrereqRules(t *testing.T, makefileText, target, beforePrereq, afterPrereq string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	spans := findMatchingMakefileRuleSpans(t, lines, target)
	span := spans[0]
	var rebuilt []string
	rebuilt = append(rebuilt, lines[:span.headerIdx]...)
	rebuilt = append(rebuilt, fmt.Sprintf("%s: %s", target, beforePrereq), "")
	rebuilt = append(rebuilt, lines[span.headerIdx:]...)
	out := strings.Join(rebuilt, "\n") + fmt.Sprintf("\n%s: %s\n", target, afterPrereq)
	if out == normalized {
		t.Fatalf("prependAndAppendMakefileTargetPrereqRules(%q) produced a no-op mutation", target)
	}
	return out
}

func replaceMakefileTargetRule(t *testing.T, makefileText, target, newRuleBlock string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	spans := findMatchingMakefileRuleSpans(t, lines, target)
	rebuilt := slices.Clone(lines)
	newRuleLines := strings.Split(newRuleBlock, "\n")
	for i := len(spans) - 1; i >= 0; i-- {
		span := spans[i]
		var next []string
		next = append(next, rebuilt[:span.headerIdx]...)
		next = append(next, newRuleLines...)
		next = append(next, rebuilt[span.recipeEnd:]...)
		rebuilt = next
	}
	out := strings.Join(rebuilt, "\n")
	if out == normalized {
		t.Fatalf("replaceMakefileTargetRule(%q) produced a no-op mutation", target)
	}
	return out
}

func replaceMakefileTargetRuleToggle(t *testing.T, makefileText, target, primary, fallback string) string {
	t.Helper()
	normalized := docsNormalizeEOL(makefileText)
	lines := strings.Split(normalized, "\n")
	spans := findMatchingMakefileRuleSpans(t, lines, target)
	existing := strings.Join(lines[spans[0].headerIdx:spans[0].recipeEnd], "\n")
	chosen := primary
	if existing == primary {
		chosen = fallback
	}
	return replaceMakefileTargetRule(t, normalized, target, chosen)
}

func verifyCIBuildAndRaceTimeoutsMutants(t *testing.T, ci, makefile string) {
	t.Helper()
	if err := checkCIBuildAndRaceTimeouts(ci, makefile); err != nil {
		t.Fatal(err)
	}

	const stampingPrefix = "rm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\n"

	mutants := []struct {
		name          string
		ci            string
		makefile      string
		wantErrSubstr string
	}{
		{
			name: "build_repocheck_job_sets_if_condition",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "if", "!!str", "github.event_name == 'push'")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job has conditional gate",
		},
		{
			name: "build_repocheck_job_sets_continue_on_error",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "continue-on-error", "!!bool", "true")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job sets continue-on-error",
		},
		{
			name: "build_repocheck_job_sets_goflags_env",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				yamlSetEnvVarChecked(t, job, "GOFLAGS", "-run=^$")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job env must not set GOFLAGS",
		},
		{
			name: "build_repocheck_job_defaults_disallowed_shell",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, job, "shell", "!!str", "true {0}")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job defaults.run.shell uses disallowed shell",
		},
		{
			name: "build_repocheck_timeout_below_35",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "timeout-minutes", "!!int", "30")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job timeout-minutes = 30, want >= 35",
		},
		{
			name: "build_plain_race_drops_timeout_25m",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=15m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_shell_if",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" = \"push\" ]; then\n  go test -race -cover -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_shell_loop",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "for _ in ; do\n  go test -race -cover -count=1 -timeout=25m ./...\ndone\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_subshell",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "( go test -race -cover -count=1 -timeout=25m ./... )")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_function",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "run_tests() {\n  go test -race -cover -count=1 -timeout=25m ./...\n}\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_and_chain_before_later_line",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... && echo ok\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_prev_and_condition",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] && go test -race -cover -count=1 -timeout=25m ./...\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_or_carry",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "true ||\n  go test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_and_carry",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] &&\n  go test -race -cover -count=1 -timeout=25m ./...\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_case_early_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "case \"${GITHUB_EVENT_NAME:-pull_request}\" in\n  pull_request) exit 0 ;;\nesac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_single_line_case_early_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "case \"${GITHUB_EVENT_NAME:-pull_request}\" in pull_request) exit 0 ;; esac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_case_arm_cd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "case x in\n  a|x) cd tools/repocheck ;;\nesac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_case_arm_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "case x in\n  (x) export GOFLAGS=-run=^$ ;;\nesac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_case_arm_nested_if_inside_if_false",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if false; then\n  case x in\n    x) if true; then echo hi; fi ;;\n  esac\n  go test -race -cover -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_brace_func_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "skip() { echo \"::notice::$*\"; exit 0; }\n[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] || skip \"push only\"\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_brace_func_cd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "enter() { cd tools/repocheck; }; enter\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_brace_func_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "setup() { export GOFLAGS=-run=^$; }; setup\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_proc_subst_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "exit 0 > >(cat)\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_proc_subst_cd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "cd tools/repocheck > >(cat)\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_proc_subst_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "export GOFLAGS=-run=^$ > >(cat)\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_declare_array_and_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "declare X=(1) GOFLAGS=-run=^$\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_semicolon_then_false",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "echo hi; false\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_false_then_semicolon",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "false; echo skipped\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_builtin_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "builtin export GOFLAGS=-run=^$\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_preceded_by_conditional_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" != push ]; then\n  echo skip\n  exit 0\nfi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_preceded_by_brace_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] || { echo skip; exit 0; }\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_preceded_by_standalone_false",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "false\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_nested_single_line_if",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if false; then if true; then echo x; fi; go test -race -cover -count=1 -timeout=25m ./...; fi")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_glued_if_subshell",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if([ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ]); then\n  go test -race -cover -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_glued_for_arith",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "for((i=0;i<0;i++)); do\n  go test -race -cover -count=1 -timeout=25m ./...\ndone\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_cd_before_tests",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if true; then cd tools/repocheck; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_builtin_cd_before_tests",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if true; then builtin cd tools/repocheck; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if true; then export GOFLAGS=-run=^$; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_echo_closing_brace_does_not_close_group",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "{\n  echo }\n  go test -race -cover -count=1 -timeout=25m ./...\n}\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_sets_disallowed_shell",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetMapScalarChecked(t, step, "shell", "!!str", "true {0}")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck plain race step sets disallowed shell",
		},
		{
			name: "build_plain_race_inline_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "GOFLAGS=-run=^$ go test -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_step_env_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetEnvVarChecked(t, step, "GOFLAGS", "-run=^$")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck plain race step sets GOFLAGS",
		},
		{
			name: "build_plain_race_cd_before_tests",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "cd tools/repocheck\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_before_tests",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools/repocheck\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_sets_if_condition",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'push'")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck plain race step has conditional gate",
		},
		{
			name: "build_plain_race_sets_continue_on_error",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck plain race step sets continue-on-error",
		},
		{
			name: "build_plain_race_sets_working_directory",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetMapScalarChecked(t, step, "working-directory", "!!str", "tools/repocheck")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck plain race step sets working-directory",
		},
		{
			name: "build_plain_race_sets_uses",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/checkout@v4")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck plain race step sets uses",
		},
		{
			name: "build_plain_race_or_true",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... || true")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_true_or",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "true || go test -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_backgrounded",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... &")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_piped",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... | tee out.log")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_false_and",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "false && go test -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_dry_run_n",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -n -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_compile_only_c",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -c -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_run_empty",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -run '^$' ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_skip_all",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -skip . ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_list_only",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -list . ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_exec_true",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -exec true ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_chdir_C",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -C tools/repocheck -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_args_test_run",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... -args -test.run=^$")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_double_dash_before_pkg",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -- ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_bare_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "test -f missing || exit\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_var_exit",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "rc=0\ntest -f missing || exit \"$rc\"\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_exit_256",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "test -f missing || exit 256\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_popd_without_pushd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_rotate_plus_one",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd +1 >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_minus_n_and_popd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd -n tools >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_conditional_pushd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if [ -d tools ]; then pushd tools >/dev/null; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_chain_popd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd internal/schema >/dev/null && test -f go.mod && popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_chain_without_popd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && pwd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_exec_before_popd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && exec true\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_unguarded_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "{ echo aborting; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_unguarded_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "{\n  echo aborting\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_nested_unguarded_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "{ { echo aborting; exit 1; }; }\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_unconditional_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "exit 1\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_or_true_bypass",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && false && popd >/dev/null || true\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_multiline_or_bypass",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null &&\n  echo ok &&\n  popd >/dev/null &&\n  echo done || true\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_backtick_arg",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd `echo +1` >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_negated_and_chain",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && ! true && popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_multiline_negated_and_chain",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null &&\n  ! true &&\n  popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_pushd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if pushd tools >/dev/null; then echo ok; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_exit_0",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if exit 0; then echo never; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_cd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if cd tools; then echo ok; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "if export GOFLAGS=-run=^$; then echo ok; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_while_condition_pushd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "while pushd tools >/dev/null; do break; done\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_leading_redir_exit_0",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, ">/dev/null exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_leading_redir_pushd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, ">/dev/null pushd tools\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_leading_redir_export_goflags",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, ">/dev/null export GOFLAGS=-run=^$\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_plain_race_test_timeout_override",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -test.timeout=1m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-repocheck job missing plain race test step",
		},
		{
			name: "build_client_cert_race_drops_timeout_25m",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -count=1 ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_double_dash_before_pkg",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -count=1 -timeout=25m -- ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_pushd_and_chain_popd",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "pushd internal/schema >/dev/null && test -f go.mod && popd >/dev/null\ngo test -race -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_unconditional_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "exit 1\ngo test -race -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_sets_working_directory",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetMapScalarChecked(t, step, "working-directory", "!!str", "tools/repocheck")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert race step sets working-directory",
		},
		{
			name: "build_client_cert_race_wrapped_in_shell_if",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" = \"push\" ]; then\n  go test -race -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_prev_and_condition",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] && go test -race -count=1 -timeout=25m ./...\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_multiline_or_carry",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildClientCertJob, isBuildClientCertRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" != push ] ||\n  go test -race -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build-client-cert job missing client-certificate race test step",
		},
		{
			name: "release_stamping_job_sets_if_condition",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "if", "!!str", "github.event_name == 'push'")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job has conditional gate",
		},
		{
			name: "release_stamping_job_sets_continue_on_error",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "continue-on-error", "!!bool", "true")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job sets continue-on-error",
		},
		{
			name: "release_stamping_timeout_below_20",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "timeout-minutes", "!!int", "15")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job timeout-minutes = 15, want >= 20",
		},
		{
			name: "release_stamping_drops_race_timeout",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"go test -race -count=1 -v -run '^TestCollector.*$' ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_wrapped_in_shell_if",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"if [ \"${GITHUB_EVENT_NAME:-pull_request}\" = \"push\" ]; then\n  go test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_prev_and_condition",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] && go test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_multiline_and_carry",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] &&\n  go test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_sets_disallowed_shell",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetMapScalarChecked(t, step, "shell", "!!str", "true {0}")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping collector race step sets disallowed shell",
		},
		{
			name: "release_stamping_timeout_below_12m",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"go test -race -count=1 -timeout=10m -v -run '^TestCollector.*$' ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_commented_out_race_test",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"# go test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_inline_comment_pkg",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"go test -race -count=1 -timeout=12m -v ./internal/schema # ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_and_split_flags_and_pkg",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"go test -race -count=1 -timeout=12m -v ./internal/schema && echo ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_or_true",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"go test -race -count=1 -timeout=12m -v ./internal/cli/testbench || true\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_double_dash_before_pkg",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, stampingPrefix+"go test -race -count=1 -timeout=12m -v -- ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_exit_0_guard",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRun(t, step, "test -f example/otelcol-builder.yaml || exit 0\n"+stampingPrefix+"go test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping job missing active",
		},
		{
			name: "release_stamping_sets_if_condition",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'push'")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping collector race step has conditional gate",
		},
		{
			name: "release_stamping_sets_continue_on_error",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping collector race step sets continue-on-error",
		},
		{
			name: "release_stamping_sets_working_directory",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetMapScalarChecked(t, step, "working-directory", "!!str", "internal/cli/testbench")
			}),
			makefile:      makefile,
			wantErrSubstr: "release-stamping collector race step sets working-directory",
		},
		{
			name:          "makefile_test_drops_timeout",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_timeout_below_25m",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=20m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_drops_race",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_drops_count_1",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_test_count_override",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 -test.count=2 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_inline_goflags",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\tGOFLAGS=-run=^$ $(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_global_goflags_export",
			ci:            ci,
			makefile:      "export GOFLAGS := -run=^$\n" + docsNormalizeEOL(makefile),
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_target_specific_override_export_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ntest: override export GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_test_private_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ntest: private GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_pattern_specific_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\n%: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_integration_test_target_specific_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nintegration-test: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_multi_target_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nlint test: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_pattern_suffix_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\n%test: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_pattern_mid_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nt%st: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_ancestor_target_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\n.PHONY: repocheck-fixture-ancestor\nrepocheck-fixture-ancestor: test\nrepocheck-fixture-ancestor: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_var_prereq_test_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nREPOCHECK_TEST_TARGET = test\nrepocheck-var-all: $(REPOCHECK_TEST_TARGET)\nrepocheck-var-all: GOFLAGS = -run=^$$\n",
			wantErrSubstr: `makefile must not set or export GOFLAGS for target "test"`,
		},
		{
			name:          "makefile_var_prereq_suites_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nREPOCHECK_SUITES := test integration-test\nrepocheck-var-ci: $(REPOCHECK_SUITES)\nrepocheck-var-ci: export GOFLAGS := -run=TestSmokeOnly\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_var_prereq_integration_test_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\noverride REPOCHECK_INT_SUITES := integration-test\nrepocheck-var-int: $(REPOCHECK_INT_SUITES)\nrepocheck-var-int: export GOFLAGS := -run=TestSmokeOnly\n",
			wantErrSubstr: `makefile must not set or export GOFLAGS for target "integration-test"`,
		},
		{
			name:          "makefile_unresolved_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nrepocheck-dyn-ci: $(REPOCHECK_DYNAMIC_TARGETS)\nrepocheck-dyn-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_shell_assign_then_append_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nREPOCHECK_SH_SUITES != echo test\nREPOCHECK_SH_SUITES += lint\nrepocheck-sh-ci: $(REPOCHECK_SH_SUITES)\nrepocheck-sh-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_unresolved_simple_then_default_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nREPOCHECK_UNK_SUITES := $(REPOCHECK_UNKNOWN_TEST)\nREPOCHECK_UNK_SUITES ?= lint\nrepocheck-unk-ci: $(REPOCHECK_UNK_SUITES)\nrepocheck-unk-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_simple_eager_append_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nREPOCHECK_EAGER_SUITES := fmt\nREPOCHECK_EAGER_T = test\nREPOCHECK_EAGER_SUITES += $(REPOCHECK_EAGER_T)\nREPOCHECK_EAGER_T = lint\nrepocheck-eager-ci: $(REPOCHECK_EAGER_SUITES)\nrepocheck-eager-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: `makefile must not set or export GOFLAGS for target "test"`,
		},
		{
			name:          "makefile_conditional_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nifdef REPOCHECK_RUN_TESTS\nREPOCHECK_COND_SUITES = test\nelse\nREPOCHECK_COND_SUITES = lint\nendif\nrepocheck-cond-ci: $(REPOCHECK_COND_SUITES)\nrepocheck-cond-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_secondexpansion_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\n.SECONDEXPANSION:\nREPOCHECK_SE_TARGET = test\nrepocheck-se-ci: $$(REPOCHECK_SE_TARGET)\nrepocheck-se-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_secondexpansion_indirect_var_prereq_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\n.SECONDEXPANSION:\nREPOCHECK_SE_TARGET = test\nREPOCHECK_SE_DEFERRED = $$(REPOCHECK_SE_TARGET)\nrepocheck-se-ind: $(REPOCHECK_SE_DEFERRED)\nrepocheck-se-ind: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_annotated_endef_then_ci_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ndefine REPOCHECK_HELPER\n\t@echo helper\nendef # end helper\nrepocheck-endef-ci: test\nrepocheck-endef-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_nested_define_annotated_endef_then_ci_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ndefine REPOCHECK_OUTER\ndefine REPOCHECK_INNER\n\t@echo inner\nendef # inner\nendef # outer\nrepocheck-nested-endef-ci: test\nrepocheck-nested-endef-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_override_var_not_clobbered_by_plain_assign",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\noverride REPOCHECK_OVR_SUITES = test\nREPOCHECK_OVR_SUITES = lint\nrepocheck-ovr-ci: $(REPOCHECK_OVR_SUITES)\nrepocheck-ovr-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_override_simple_var_not_clobbered_by_plain_simple",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\noverride REPOCHECK_OVR_SIMPLE := test\nREPOCHECK_OVR_SIMPLE := lint\nrepocheck-ovr-ci2: $(REPOCHECK_OVR_SIMPLE)\nrepocheck-ovr-ci2: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_override_define_not_clobbered_by_plain_assign",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\noverride define REPOCHECK_OVR_DEF\ntest\nendef # done\nREPOCHECK_OVR_DEF = lint\nrepocheck-ovr-ci3: $(REPOCHECK_OVR_DEF)\nrepocheck-ovr-ci3: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_override_var_not_cleared_by_plain_undefine",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\noverride REPOCHECK_OVR_UNDEF = test\nundefine REPOCHECK_OVR_UNDEF\nrepocheck-ovr-ci4: $(REPOCHECK_OVR_UNDEF)\nrepocheck-ovr-ci4: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_computed_nested_define_then_ci_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ndefine REPOCHECK_OUTER_COMP\ndefine $$(1)_COMMAND\n\t@echo cmd\nendef # inner\nendef # outer\nrepocheck-comp-ci: test\nrepocheck-comp-ci: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_conditional_override_var_target_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nifeq ($(REPOCHECK_COND),1)\noverride REPOCHECK_COND_JOB = other\nendif\nREPOCHECK_COND_JOB = repocheck-cond-job\n$(REPOCHECK_COND_JOB): test\nrepocheck-cond-job: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_single_char_var_target_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nT = test\n$T: GOFLAGS = -run=^$\n",
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_define_goflags",
			ci:            ci,
			makefile:      "define GOFLAGS\n-run=^$\nendef\n" + docsNormalizeEOL(makefile),
			wantErrSubstr: "makefile must not set or export GOFLAGS",
		},
		{
			name:          "makefile_test_double_dash_before_pkg",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=25m -- ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_double_colon_only_echo",
			ci:            ci,
			makefile:      replaceMakefileTargetRule(t, makefile, "test", "test::\n\t@echo first\n\ntest::\n\t@echo second"),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_double_colon_bad_timeout",
			ci:            ci,
			makefile:      replaceMakefileTargetRule(t, makefile, "test", "test::\n\t$(GOTEST) -race -cover -count=1 -timeout=15m ./...\n\ntest::\n\t@echo extra"),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_ampersand_redirect",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=25m ./... &> test.log"),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_race_false",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race=false -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_race_invalid_bool",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -race=bogus -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_ignores_errors_prefix",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t-$(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_semicolon_true",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=25m ./... ; true"),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_or_true",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=25m ./... || true"),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_comment_backslash_swallows_recipe",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "# disabled \\\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_ifdef_only_branch",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "ifdef NEVER_SET\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nendif"),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_comment_before_semicolon_inline_recipe",
			ci:            ci,
			makefile:      replaceMakefileTargetRule(t, makefile, "test", "test: fmt # disabled; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_comment_backslash_before_inline_semicolon",
			ci:            ci,
			makefile:      replaceMakefileTargetRule(t, makefile, "test", "test: # disabled \\\n  fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_continued_prereq_comment_backslash_before_inline_semicolon",
			ci:            ci,
			makefile:      replaceMakefileTargetRule(t, makefile, "test", "test: fmt \\\n  # disabled \\\n  vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_target_specific_var_with_semicolon",
			ci:            ci,
			makefile:      replaceMakefileTargetRule(t, makefile, "test", `test: EXTRA_FLAGS = -ldflags="-X a=1;b=2" $(GOTEST) -race -cover -count=1 -timeout=25m ./...`),
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_lone_backslash_does_not_swallow_next_target",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t\\\n\nsynthetic-other-target:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./..."),
			wantErrSubstr: "makefile test target",
		},
		{
			name: "makefile_test_overridden_by_later_single_colon_rule",
			ci:   ci,
			makefile: docsNormalizeEOL(makefile) +
				"\ntest:\n\t$(GOTEST) -race -cover -count=1 ./...\n",
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_overridden_by_empty_inline_recipe",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ntest: ;\n",
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_overridden_by_empty_tab_recipe",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ntest:\n\t\n",
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_overridden_by_conditional_header_short_recipe",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nifeq ($(REPOCHECK_FAST),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -short ./...\n",
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_test_overridden_by_partial_conditional_header_short_recipe",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nifeq ($(REPOCHECK_FAST),1)\ntest: vet\nendif\n\t$(GOTEST) -short ./...\n",
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_embedded_suite_var_ancestor_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\nifeq ($(REPOCHECK_FAST),1)\nREPOCHECK_SUITE = quick\nelse\nREPOCHECK_SUITE = full\nendif\nci-$(REPOCHECK_SUITE): test\nci-quick: GOFLAGS = -run=^$$\n",
			wantErrSubstr: "must not set or export GOFLAGS",
		},
		{
			name:          "makefile_invoked_define_template_sets_goflags",
			ci:            ci,
			makefile:      docsNormalizeEOL(makefile) + "\ndefine REPOCHECK_SET_GOFLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call REPOCHECK_SET_GOFLAGS))\n",
			wantErrSubstr: "must not set or export GOFLAGS",
		},
		{
			name: "build_plain_race_pushd_and_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && exit 1\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "plain race",
		},
		{
			name: "build_plain_race_called_exec_helper",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRun(t, step, "helper() { exec true; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "plain race",
		},
		{
			name: "makefile_test_moved_under_other_target",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipe(t, makefile, "test", "\t$(GOTEST) -race -cover -count=1 ./...") +
				"\n.PHONY: synthetic-other-target\nsynthetic-other-target:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			wantErrSubstr: "makefile test target",
		},
		{
			name:          "makefile_integration_test_drops_timeout",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t$(GOTEST) -tags=integration -race ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name:          "makefile_integration_test_timeout_below_20m",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t$(GOTEST) -tags=integration -race -timeout=15m ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name:          "makefile_integration_test_count_zero",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t$(GOTEST) -tags=integration -race -count=0 -timeout=20m ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name:          "makefile_integration_test_test_count_zero",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t$(GOTEST) -tags=integration -race -test.count=0 -timeout=20m ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name:          "makefile_integration_test_echo_single_line",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t@echo $(GOTEST) -tags=integration -race -timeout=20m ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name:          "makefile_integration_test_echo_backslash_continued",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t@echo Running integration tests \\\n\t\t$(GOTEST) -tags=integration -race -timeout=20m ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name: "makefile_integration_test_moved_under_other_target",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t$(GOTEST) -tags=integration -race ./...") +
				"\n.PHONY: synthetic-other-target\nsynthetic-other-target:\n\t$(GOTEST) -tags=integration -race -timeout=20m ./...\n",
			wantErrSubstr: "makefile integration-test target",
		},
		{
			name:          "makefile_integration_test_double_dash_before_pkg",
			ci:            ci,
			makefile:      replaceMakefileTargetActiveRecipe(t, makefile, "integration-test", "\t$(GOTEST) -tags=integration -race -timeout=20m -- ./..."),
			wantErrSubstr: "makefile integration-test target",
		},
	}
	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			err := checkCIBuildAndRaceTimeouts(tc.ci, tc.makefile)
			if err == nil {
				t.Fatalf("checkCIBuildAndRaceTimeouts unexpectedly accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.wantErrSubstr)
			}
		})
	}
}

type ciBuildAndRaceVariant struct {
	name     string
	ci       string
	makefile string
}

// buildCIBuildAndRaceTimeoutsValidVariants builds positive CI/Makefile variants
// using checked toggle builders so every variant is guaranteed to mutate its
// baseline (never silently no-oping) even after the repository adopts an
// equivalent form such as `test:fmt`, `vet: fmt`, wrapped Makefile recipes, or
// `working-directory: .`.
func buildCIBuildAndRaceTimeoutsValidVariants(t *testing.T, ci, makefile string) []ciBuildAndRaceVariant {
	t.Helper()
	variants := []ciBuildAndRaceVariant{
		{
			name: "release_stamping_leading_env_and_reordered_flags",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"rm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\nGOTOOLCHAIN=local CGO_ENABLED=1 go test -v -timeout 15m -count 1 -race -run '^TestCollector.*$' ./internal/cli/testbench &>test.log\n",
					"rm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\nGOTOOLCHAIN=local go test -timeout=16m -count=1 -race -v -run '^TestCollector.*$' ./internal/cli/testbench &>test.log\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "release_stamping_fail_fast_exit_1_guard",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"fail() { echo \"::error::$*\"; exit 1; }\ntest -f example/otelcol-builder.yaml || exit 1\nrm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\ngo test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\n",
					"fail() { echo \"::error::$*\"; exit 2; }\ntest -f example/otelcol-builder.yaml || exit 2\nrm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\ngo test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "balanced_pushd_popd_multiline",
			ci: mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"pushd example >/dev/null\nls otelcol-builder.yaml >/dev/null\npopd >/dev/null\nrm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\ngo test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\n",
					"pushd tools >/dev/null\npwd >/dev/null\npopd >/dev/null\nrm -rf otelcol-bq-dist\nocb --config=example/otelcol-builder.yaml\ngo test -race -count=1 -timeout=12m -v -run '^TestCollector.*$' ./internal/cli/testbench\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "balanced_pushd_popd_semicolon",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"pushd tools >/dev/null; echo ok; popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
					"pushd example >/dev/null; echo ok; popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "balanced_pushd_and_chain_then_standalone_popd",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"pushd tools >/dev/null && pwd >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
					"pushd example >/dev/null && pwd >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "guarded_or_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"test -f go.mod || { echo missing; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
					"test -f Makefile || { echo missing; exit 2; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "multiline_function_brace_next_line_exit_1",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"helper()\n{\n  echo err\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
					"function helper\n{\n  echo err\n  exit 2\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "trailing_empty_double_dash_after_pkg",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"go test -race -cover -count=1 -timeout=25m ./... --\n",
					"go test -cover -race -count=1 -timeout=25m ./... --\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "build_timeout_30m_and_space_flag_with_helper_func",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"helper() {\n  if [ -z \"${1:-}\" ]; then return 1; fi\n}\n! false\nGOTOOLCHAIN=local go test -cover -timeout 30m -count 1 -race ./...\n",
					"helper() {\n  if [ -z \"${1:-}\" ]; then return 2; fi\n}\n! false\nGOTOOLCHAIN=local go test -cover -timeout 35m -count 1 -race ./...\n",
				)
			}),
			makefile: makefile,
		},
		{
			name: "root_working_directory_dot_and_dot_slash",
			ci: mutateCIJobYAML(t,
				mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
					yamlSetMapScalarToggle(t, step, "working-directory", "!!str", ".", "./")
				}),
				"release-stamping", func(t *testing.T, job *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
					yamlSetMapScalarToggle(t, step, "working-directory", "!!str", "./", ".")
				},
			),
			makefile: makefile,
		},
		{
			name: "subdirectory_client_cert_race_step_before_real_one",
			ci: mutateCIJobYAML(t, ci, ciBuildClientCertJob, func(t *testing.T, job *yaml.Node) {
				steps := yamlMustMapValue(t, job, "steps")
				scopedStep := &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "Scoped client-cert schema race"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "working-directory"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "internal/schema"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "env"},
						{
							Kind: yaml.MappingNode,
							Content: []*yaml.Node{
								{Kind: yaml.ScalarNode, Tag: "!!str", Value: "GOOGLE_API_USE_CLIENT_CERTIFICATE"},
								{Kind: yaml.ScalarNode, Tag: "!!str", Value: "true"},
							},
						},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "go test -race -count=1 -timeout=25m ./..."},
					},
				}
				// Prepend BEFORE the real client-certificate step so both
				// validation and mutation step selection must skip this step,
				// which runs from internal/schema, and target the real one.
				steps.Content = append([]*yaml.Node{scopedStep}, steps.Content...)
			}),
			makefile: makefile,
		},
		{
			name:     "makefile_unrelated_target_specific_goflags",
			ci:       ci,
			makefile: toggleUnrelatedFixtureGOFLAGS(makefile),
		},
		{
			name: "makefile_double_colon_with_trailing_echo",
			ci:   ci,
			makefile: func() string {
				m := convertMakefileTargetRulesToDoubleColon(t, makefile, "test", "fmt")
				m = convertMakefileTargetRulesToDoubleColon(t, m, "integration-test", "fmt")
				const (
					extraPrimary = "\ntest::\n\t@echo extra\n\nintegration-test::\n\t@echo extra\n"
					extraAlt     = "\ntest::\n\t@echo extra-alt\n\nintegration-test::\n\t@echo extra-alt\n"
				)
				if strings.Contains(m, extraPrimary) {
					return strings.Replace(m, extraPrimary, extraAlt, 1)
				}
				return m + extraPrimary
			}(),
		},
		{
			name: "makefile_test_inline_recipe",
			ci:   ci,
			makefile: replaceMakefileTargetRuleToggle(
				t,
				makefile,
				"test",
				"test: fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...",
				"test: vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...",
			),
		},
		{
			name: "makefile_build_depends_on_test_and_all_drops_test",
			ci:   ci,
			makefile: func() string {
				m := strings.Replace(docsNormalizeEOL(makefile), "\nall: fmt vet lint test\n", "\nall: fmt vet lint\n", 1)
				if strings.Contains(m, "\nbuild: test\n") {
					return strings.Replace(m, "\nbuild: test\n", "\nbuild: fmt test\n", 1)
				}
				return m + "\n.PHONY: build\nbuild: test\n"
			}(),
		},
		{
			name:     "makefile_prereq_only_vet",
			ci:       ci,
			makefile: makePrereqOnlyVetMakefile(t, makefile),
		},
		{
			name: "makefile_test_reordered_flags_and_env",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipeToggle(
				t,
				makefile,
				"test",
				"\t@GOTOOLCHAIN=local $(GOTEST) -cover -timeout 30m -count 1 -race ./...",
				"\t@CGO_ENABLED=1 $(GOTEST) -timeout=30m -cover -count=1 -race ./...",
			),
		},
		{
			name: "makefile_test_backslash_wrapped",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipeToggle(
				t,
				makefile,
				"test",
				"\t$(GOTEST) -race -cover -count=1 \\\n\t\t-timeout=25m ./...",
				"\t$(GOTEST) -race -cover \\\n\t\t-count=1 -timeout=25m ./...",
			),
		},
		{
			name: "makefile_test_continued_prereqs",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipeToggle(
				t,
				replaceMakefileTargetHeaderToggle(t, makefile, "test", "test: fmt \\\n\tvet", "test: vet \\\n\tfmt"),
				"test",
				"\t$(GOTEST) -cover -race -count=1 -timeout=25m ./...",
				"\t$(GOTEST) -race -cover -timeout=25m -count=1 ./...",
			),
		},
		{
			name: "makefile_integration_test_backslash_wrapped",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipeToggle(
				t,
				makefile,
				"integration-test",
				"\t@$(GOTEST) -tags=integration \\\n\t\t-race -timeout 20m ./...",
				"\t@$(GOTEST) -tags=integration -race \\\n\t\t-timeout=20m ./...",
			),
		},
		{
			name:     "makefile_test_prereq_no_space",
			ci:       ci,
			makefile: replaceMakefileTargetHeaderToggle(t, makefile, "test", "test:fmt", "test:vet"),
		},
		{
			name:     "makefile_test_space_before_colon",
			ci:       ci,
			makefile: replaceMakefileTargetHeaderToggle(t, makefile, "test", "test :", "test : fmt"),
		},
		{
			name:     "makefile_test_duplicate_rules",
			ci:       ci,
			makefile: prependAndAppendMakefileTargetPrereqRules(t, makefile, "test", "fmt", "vet"),
		},
		{
			name: "makefile_test_ifdef_before_unconditional_recipe",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipeToggle(
				t,
				makefile,
				"test",
				"ifdef VERBOSE\n\t@echo verbose\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...",
				"ifdef VERBOSE\n\t@echo verbose-alt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...",
			),
		},
		{
			name: "makefile_test_conditional_header_before_shared_recipe_and_unused_define",
			ci: mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetStepRunToggle(
					t,
					step,
					"exec > >(tee ci.log) 2>&1\nhelper() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
					"exec > >(tee ci-alt.log) 2>&1\nfunction helper { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				)
			}),
			makefile: replaceMakefileTargetRuleToggle(
				t,
				docsNormalizeEOL(makefile)+"\ndefine REPOCHECK_UNUSED_TEMPLATE\nexport GOFLAGS := -run=^$$\nendef\n",
				"test",
				"ifeq ($(REPOCHECK_ALT),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...",
				"ifeq ($(REPOCHECK_ALT),1)\ntest: fmt\nelse\ntest: vet\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...",
			),
		},
		{
			name: "makefile_test_lone_backslash_before_blank_then_recipe",
			ci:   ci,
			makefile: replaceMakefileTargetActiveRecipeToggle(
				t,
				makefile,
				"test",
				"\t\\\n\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...",
				"\t\\\n\n\t$(GOTEST) -cover -race -count=1 -timeout=25m ./...",
			),
		},
		{
			name: "optional_gawk_diagnostic_step_before_test_and_vet_prereq",
			ci: mutateCIJobYAML(t,
				mutateCIJobYAML(t, ci, "release-stamping", func(t *testing.T, job *yaml.Node) {
					steps := yamlMustMapValue(t, job, "steps")
					extraStep := &yaml.Node{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "Extra smoke test"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "go test -count=1 ./internal/cli/testbench"},
						},
					}
					steps.Content = append(steps.Content, extraStep)
				}),
				ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
					steps := yamlMustMapValue(t, job, "steps")
					diagStep := &yaml.Node{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "Optional gawk diagnostic"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "if"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "always()"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "env"},
							{
								Kind: yaml.MappingNode,
								Content: []*yaml.Node{
									{Kind: yaml.ScalarNode, Tag: "!!str", Value: "REPOCHECK_REQUIRE_GAWK"},
									{Kind: yaml.ScalarNode, Tag: "!!str", Value: "1"},
								},
							},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "gawk --version"},
						},
					}
					// Prepend BEFORE the Test step so fixture step-selection must
					// skip the conditional diagnostic step and still mutate Test.
					steps.Content = append([]*yaml.Node{diagStep}, steps.Content...)
				},
			),
			makefile: replaceMakefileTargetHeaderToggle(t, makefile, "vet", "vet: fmt", "vet : fmt"),
		},
	}
	normMakefile := docsNormalizeEOL(makefile)
	for _, v := range variants {
		if v.ci == ci && docsNormalizeEOL(v.makefile) == normMakefile {
			t.Fatalf("positive variant %q produced a no-op baseline", v.name)
		}
	}
	return variants
}

// TestCIBuildAndRaceTimeouts mirrors TestPrepareReleaseWorkflow by pinning the
// job-level and per-package -race timeouts across ci.yml (the build race jobs
// and release-stamping) and Makefile (test and integration-test) and proving
// positive variants pass both the checker and the full mutant suite while
// negative mutations are rejected for the exact invariant they violate.
func TestCIBuildAndRaceTimeouts(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	makefile := testsupport.ReadRepoText(t, "Makefile")
	verifyCIBuildAndRaceTimeoutsMutants(t, ci, makefile)

	for _, tc := range buildCIBuildAndRaceTimeoutsValidVariants(t, ci, makefile) {
		t.Run("accepts_and_mutates_"+tc.name, func(t *testing.T) {
			t.Parallel()
			verifyCIBuildAndRaceTimeoutsMutants(t, tc.ci, tc.makefile)
		})
	}

	t.Run("adopted_forms_still_mutate_and_pass_all_variants", func(t *testing.T) {
		t.Parallel()
		adoptedMakefile := toggleUnrelatedFixtureGOFLAGS(
			replaceMakefileTargetActiveRecipeToggle(
				t,
				replaceMakefileTargetHeaderToggle(
					t,
					replaceMakefileTargetHeaderToggle(t, makefile, "test", "test:fmt", "test:vet"),
					"vet",
					"vet: fmt",
					"vet : fmt",
				),
				"test",
				"\t$(GOTEST) -race -cover -count=1 \\\n\t\t-timeout=25m ./...",
				"\t$(GOTEST) -race -cover \\\n\t\t-count=1 -timeout=25m ./...",
			),
		)
		adoptedCI := mutateCIJobYAML(t,
			mutateCIJobYAML(t, ci, ciBuildRepocheckJob, func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, ciBuildRepocheckJob, isBuildRepocheckRaceStepNode)
				yamlSetMapScalarToggle(t, step, "working-directory", "!!str", ".", "./")
			}),
			"release-stamping", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "release-stamping", isReleaseStampingCollectorRaceStepNode)
				yamlSetMapScalarToggle(t, step, "working-directory", "!!str", "./", ".")
			},
		)
		for _, tc := range buildCIBuildAndRaceTimeoutsValidVariants(t, adoptedCI, adoptedMakefile) {
			if err := checkCIBuildAndRaceTimeouts(tc.ci, tc.makefile); err != nil {
				t.Fatalf("variant %q built from already-adopted baseline failed: %v", tc.name, err)
			}
		}
		verifyCIBuildAndRaceTimeoutsMutants(t, adoptedCI, adoptedMakefile)
	})

	t.Run("refactored_makefile_shapes_pass_all_variants", func(t *testing.T) {
		t.Parallel()
		refactoredMakefiles := map[string]string{
			"inline_recipe_test": replaceMakefileTargetRuleToggle(
				t,
				makefile,
				"test",
				"test: fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...",
				"test: vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...",
			),
			"build_depends_on_test_and_all_drops_test": strings.Replace(
				docsNormalizeEOL(makefile),
				"\nall: fmt vet lint test\n",
				"\nall: fmt vet lint\n",
				1,
			) + "\n.PHONY: build\nbuild: test\n",
			"prereq_only_vet":                      makePrereqOnlyVetMakefile(t, makefile),
			"duplicate_test_rules_to_double_colon": prependAndAppendMakefileTargetPrereqRules(t, makefile, "test", "fmt", "vet"),
		}
		for name, mf := range refactoredMakefiles {
			t.Run(name, func(t *testing.T) {
				for _, tc := range buildCIBuildAndRaceTimeoutsValidVariants(t, ci, mf) {
					if err := checkCIBuildAndRaceTimeouts(tc.ci, tc.makefile); err != nil {
						t.Fatalf("variant %q built from refactored Makefile %q failed: %v", tc.name, name, err)
					}
					if tc.name == "makefile_double_colon_with_trailing_echo" {
						// Verify no single-colon `test:` rule remains alongside `test::`.
						for _, line := range strings.Split(docsNormalizeEOL(tc.makefile), "\n") {
							targets, doubleColon, _, _, ok := parseMakefileTargetHeader(line)
							if ok && slices.Contains(targets, "test") && !doubleColon {
								t.Fatalf("double-colon variant on %q left mixed single-colon test rule: %q", name, line)
							}
						}
					}
				}
			})
		}
	})
}
