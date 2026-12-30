// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"go/build"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// The ruleset for main requires a status check named build. In ci.yml that
// check is the build job: it needs the jobs below, runs even when one of them
// failed, and passes only when every one of them succeeded. The race tests are
// split across the last four so that no package runs close to its time limit.
const (
	ciBuildAggregatorJob = "build"
	ciBuildChecksJob     = "build-checks"
	ciBuildCoreJob       = "build-core"
	ciBuildTestbenchJob  = "build-testbench"
	ciBuildRepocheckJob  = "build-repocheck"
	ciBuildClientCertJob = "build-client-cert"

	// ciBuildRaceJobMinTimeout is the job limit for one -timeout=25m race pass
	// plus checkout, setup, and compilation.
	ciBuildRaceJobMinTimeout = 35

	// ciCoverageFloorPercent is the lowest -min the coverage step may pass.
	ciCoverageFloorPercent = 80.0

	ciCoverageCheckPackage = "./tools/internal/covercheck"

	// ciCoverageSummaryArg is the only quoted word and the only expansion the
	// coverage step may contain.
	ciCoverageSummaryArg = `-summary="$GITHUB_STEP_SUMMARY"`

	ciCoverageArtifactName      = "core-coverage-profile"
	ciCoverageArtifactRetention = 30
)

var (
	// ciBuildShardJobs are the jobs that the build job needs.
	ciBuildShardJobs = []string{ciBuildChecksJob, ciBuildCoreJob, ciBuildTestbenchJob, ciBuildRepocheckJob, ciBuildClientCertJob}

	// ciBuildRaceShardJobs are the jobs that run go test -race.
	ciBuildRaceShardJobs = []string{ciBuildCoreJob, ciBuildTestbenchJob, ciBuildRepocheckJob, ciBuildClientCertJob}

	// ciBuildPlainRaceShardJobs run the same race pass as make test; between
	// them they test every package exactly once.
	ciBuildPlainRaceShardJobs = []string{ciBuildCoreJob, ciBuildTestbenchJob, ciBuildRepocheckJob}

	// ciCoreCoveragePackages make up the exporter library. Each must keep
	// ciCoverageFloorPercent statement coverage.
	ciCoreCoveragePackages = []string{
		".", "./internal/bigquery", "./internal/clientinfo", "./internal/googlehttp",
		"./internal/metadata", "./internal/offload", "./internal/otlpjson",
		"./internal/protoenc", "./internal/redact", "./internal/schema",
		"./internal/transform",
	}

	// ciClientCertRacePackages build Google clients or credentials, so their
	// tests run again with GOOGLE_API_USE_CLIENT_CERTIFICATE=true.
	ciClientCertRacePackages = []string{
		".", "./cmd/bq-otel-backfill", "./cmd/bq-otel-testbench",
		"./cmd/bq-otel-validate", "./cmd/bq-quarantine-replay",
		"./cmd/healthcheck", "./internal/bigquery", "./internal/cli/backfill",
		"./internal/cli/quarantinereplay", "./internal/cli/validate",
		"./internal/cliauth", "./internal/googlehttp", "./internal/offload",
	}

	// ciBuildAggregatorScript is the build job's only step without
	// indentation, blank lines, or comments.
	ciBuildAggregatorScript = []string{
		`jq -r 'to_entries[] | "\(.key): \(.value.result)"' <<<"$NEEDS_JSON"`,
		`if ! jq -e 'length > 0 and all(.[]; .result == "success")' <<<"$NEEDS_JSON" >/dev/null; then`,
		`echo "::error::a build job did not succeed"`,
		`exit 1`,
		`fi`,
	}
)

// goPackagePatternMatches reports whether a go command package pattern
// matches the package in dir, a slash-separated path relative to the module
// root ("" for the root package). It understands only the forms the workflows
// use: ".", "./...", "./a/b", and "./a/b/...". Any other pattern matches
// nothing, so a check built on it fails closed.
func goPackagePatternMatches(pattern, dir string) bool {
	switch pattern {
	case ".":
		return dir == ""
	case "./...":
		return true
	}
	rel, ok := strings.CutPrefix(pattern, "./")
	if !ok {
		return false
	}
	base, tree := strings.CutSuffix(rel, "/...")
	if !isCleanPackageDir(base) {
		return false
	}
	if tree {
		return dir == base || strings.HasPrefix(dir, base+"/")
	}
	return dir == base
}

// isCleanPackageDir reports whether dir is a clean, slash-separated path
// below the module root, without wildcards, quoting, or expansions.
func isCleanPackageDir(dir string) bool {
	if dir == "" || dir == "." || path.Clean(dir) != dir || path.IsAbs(dir) || strings.Contains(dir, "...") {
		return false
	}
	if strings.ContainsAny(dir, "\\*?[]{}'\"$`~ \t\r\n") {
		return false
	}
	return !slices.Contains(strings.Split(dir, "/"), "..")
}

// goPackagePatternsMatch reports whether any of patterns matches the package
// in dir.
func goPackagePatternsMatch(patterns []string, dir string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return goPackagePatternMatches(p, dir) })
}

// goPackagePatternsCoverAll reports whether patterns match every package in
// pkgs, which are written as "." or "./a/b".
func goPackagePatternsCoverAll(patterns, pkgs []string) bool {
	for _, pkg := range pkgs {
		if !goPackagePatternsMatch(patterns, ciPackageDir(pkg)) {
			return false
		}
	}
	return true
}

// ciPackageDir turns "." into "" and "./a/b" into "a/b".
func ciPackageDir(pkg string) string {
	if pkg == "." {
		return ""
	}
	return strings.TrimPrefix(pkg, "./")
}

// ciPackageArg turns a module-relative directory back into "." or "./a/b".
func ciPackageArg(dir string) string {
	if dir == "" {
		return "."
	}
	return "./" + dir
}

// isCIPlainRaceGoTest matches the race pass that make test runs, for any
// packages: -race -cover -count=1 with a per-package timeout of at least 25m
// and no test selection.
func isCIPlainRaceGoTest(inv goTestInvocation) bool {
	return inv.race && inv.cover && inv.hasCount && inv.countValid && inv.countVal == 1 &&
		!inv.hasRun && !inv.hasSkip &&
		inv.hasTimeout && inv.timeout >= 25*time.Minute
}

func isBuildRepocheckRaceGoTest(inv goTestInvocation) bool {
	return isCIPlainRaceGoTest(inv) && goPackagePatternsMatch(inv.packages, "tools/repocheck")
}

func isBuildTestbenchRaceGoTest(inv goTestInvocation) bool {
	return isCIPlainRaceGoTest(inv) && goPackagePatternsMatch(inv.packages, "internal/cli/testbench")
}

// isBuildCoreRaceGoTest also requires a merged coverage profile in which each
// core package's figure comes from its own tests alone: -coverpkg would credit
// one package with statements that other packages' tests ran, and -outputdir
// would move the profile away from the path the coverage step reads.
func isBuildCoreRaceGoTest(inv goTestInvocation) bool {
	return isCIPlainRaceGoTest(inv) && inv.coverProfile != "" && !inv.hasCoverPkg && !inv.hasOutputDir &&
		goPackagePatternsCoverAll(inv.packages, ciCoreCoveragePackages)
}

func isBuildClientCertRaceGoTest(inv goTestInvocation) bool {
	return inv.race && inv.hasCount && inv.countValid && inv.countVal == 1 &&
		!inv.hasRun && !inv.hasSkip &&
		inv.hasTimeout && inv.timeout >= 25*time.Minute &&
		goPackagePatternsCoverAll(inv.packages, ciClientCertRacePackages)
}

func isBuildRepocheckRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, requireGawkEnv, "1", "ci.yml build-repocheck plain race step", isBuildRepocheckRaceGoTest)
}

func isBuildTestbenchRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, "", "", "ci.yml build-testbench plain race step", isBuildTestbenchRaceGoTest)
}

func isBuildCoreRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, "", "", "ci.yml build-core plain race step", isBuildCoreRaceGoTest)
}

func isBuildClientCertRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, "GOOGLE_API_USE_CLIENT_CERTIFICATE", "true", "ci.yml build-client-cert race step", isBuildClientCertRaceGoTest)
}

// isCICoverageStepNode matches the step that runs the coverage check.
func isCICoverageStepNode(s *yaml.Node) bool {
	runNode, ok := yamlMapLookup(s, "run")
	if !ok {
		return false
	}
	words := strings.Fields(runNode.Value)
	return len(words) >= 3 && words[0] == "go" && words[1] == "run" && words[2] == ciCoverageCheckPackage
}

type ciBuildWorkflowJob struct {
	Name            string            `yaml:"name"`
	If              any               `yaml:"if"`
	Needs           any               `yaml:"needs"`
	Strategy        any               `yaml:"strategy"`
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
}

// ciBuildRaceStep describes the race test step that one build job must run.
type ciBuildRaceStep struct {
	job, envKey, envVal string
	label, kind, want   string
	pred                func(goTestInvocation) bool
}

func ciBuildRaceSteps() []ciBuildRaceStep {
	return []ciBuildRaceStep{
		{
			job:   ciBuildCoreJob,
			label: "ci.yml build-core plain race step", kind: "plain race test step",
			want: "running active go test -race -cover -count=1 -timeout>=25m -coverprofile=FILE, without -coverpkg or -outputdir, over " +
				strings.Join(ciCoreCoveragePackages, " "),
			pred: isBuildCoreRaceGoTest,
		},
		{
			job:   ciBuildTestbenchJob,
			label: "ci.yml build-testbench plain race step", kind: "plain race test step",
			want: "running active go test -race -cover -count=1 -timeout>=25m over ./internal/cli/testbench",
			pred: isBuildTestbenchRaceGoTest,
		},
		{
			job: ciBuildRepocheckJob, envKey: requireGawkEnv, envVal: "1",
			label: "ci.yml build-repocheck plain race step", kind: "plain race test step",
			want: "running active go test -race -cover -count=1 -timeout>=25m over ./tools/repocheck with " + requireGawkEnv + "=1",
			pred: isBuildRepocheckRaceGoTest,
		},
		{
			job: ciBuildClientCertJob, envKey: "GOOGLE_API_USE_CLIENT_CERTIFICATE", envVal: "true",
			label: "ci.yml build-client-cert race step", kind: "client-certificate race test step",
			want: "running active go test -race -count=1 -timeout>=25m over " + strings.Join(ciClientCertRacePackages, " ") +
				" with GOOGLE_API_USE_CLIENT_CERTIFICATE=true",
			pred: isBuildClientCertRaceGoTest,
		},
	}
}

// checkCIBuildShardJobs checks the build job that the ruleset for main
// requires and the jobs it needs.
func checkCIBuildShardJobs(ciYAML string) error {
	_, err := ciBuildRaceInvocations(ciYAML)
	return err
}

// ciBuildRaceInvocations checks the build jobs like checkCIBuildShardJobs
// and returns the go test command that each race job's test step runs.
func ciBuildRaceInvocations(ciYAML string) (map[string]goTestInvocation, error) {
	var wf struct {
		Jobs map[string]ciBuildWorkflowJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return nil, fmt.Errorf("unmarshaling ci.yml: %w", err)
	}
	for _, id := range slices.Sorted(maps.Keys(wf.Jobs)) {
		if strings.HasPrefix(id, ciBuildAggregatorJob+"-") && !slices.Contains(ciBuildShardJobs, id) {
			return nil, fmt.Errorf("ci.yml job %q is not one of the jobs that the build job needs (%s)", id, strings.Join(ciBuildShardJobs, ", "))
		}
		if id != ciBuildAggregatorJob && strings.TrimSpace(wf.Jobs[id].Name) == ciBuildAggregatorJob {
			return nil, fmt.Errorf("ci.yml job %q is named %q, the status check that only the build job may report", id, ciBuildAggregatorJob)
		}
	}
	for _, id := range ciBuildShardJobs {
		job, ok := wf.Jobs[id]
		if !ok {
			return nil, fmt.Errorf("ci.yml is missing the %s job", id)
		}
		if err := checkCIBuildShardJob(id, job); err != nil {
			return nil, err
		}
	}
	invs := map[string]goTestInvocation{}
	for _, rs := range ciBuildRaceSteps() {
		job := wf.Jobs[rs.job]
		idx, inv, err := findCIBuildRaceStep(job.Steps, rs)
		if err != nil {
			return nil, err
		}
		if rs.job == ciBuildCoreJob {
			if err := checkCIBuildCoreSteps(job.Steps, idx, inv); err != nil {
				return nil, err
			}
		}
		invs[rs.job] = inv
	}
	if err := checkCIBuildAggregatorJob(wf.Jobs); err != nil {
		return nil, err
	}
	return invs, nil
}

// checkCIBuildShardJob requires a build job to start with the others and to
// run unconditionally, in the repository root, under an errexit shell.
func checkCIBuildShardJob(id string, job ciBuildWorkflowJob) error {
	switch {
	case !unconditionalReleaseStep(job.If):
		return fmt.Errorf("ci.yml %s job has conditional gate: %v", id, job.If)
	case continueOnErrorSet(job.ContinueOnError):
		return fmt.Errorf("ci.yml %s job sets continue-on-error: %v", id, job.ContinueOnError)
	case job.Needs != nil:
		return fmt.Errorf("ci.yml %s job must not declare needs (%v); the build jobs start together", id, job.Needs)
	case job.Strategy != nil:
		return fmt.Errorf("ci.yml %s job must not declare a strategy (%v)", id, job.Strategy)
	case !prepareReleaseGateShellAllowed(job.Defaults.Run.Shell):
		return fmt.Errorf("ci.yml %s job defaults.run.shell uses disallowed shell %q", id, job.Defaults.Run.Shell)
	case !isRootWorkingDirectory(job.Defaults.Run.WorkingDirectory):
		return fmt.Errorf("ci.yml %s job defaults.run.working-directory sets non-root path %q", id, job.Defaults.Run.WorkingDirectory)
	}
	if _, ok := job.Env["GOFLAGS"]; ok {
		return fmt.Errorf("ci.yml %s job env must not set GOFLAGS", id)
	}
	if slices.Contains(ciBuildRaceShardJobs, id) && job.TimeoutMin < ciBuildRaceJobMinTimeout {
		return fmt.Errorf("ci.yml %s job timeout-minutes = %d, want >= %d so one -timeout=25m race pass has room for checkout, setup, and compilation",
			id, job.TimeoutMin, ciBuildRaceJobMinTimeout)
	}
	return nil
}

// findCIBuildRaceStep returns the index of the first step that runs rs's go
// test command unconditionally, and that command.
func findCIBuildRaceStep(steps []ciWorkflowStep, rs ciBuildRaceStep) (int, goTestInvocation, error) {
	found := -1
	var foundInv goTestInvocation
	var gateErr error
	for i, step := range steps {
		var matched goTestInvocation
		capture := func(inv goTestInvocation) bool {
			if !rs.pred(inv) {
				return false
			}
			matched = inv
			return true
		}
		eligible, stepGateErr, parseErr := matchCIRaceStep(step, rs.envKey, rs.envVal, rs.label, capture)
		switch {
		case parseErr != nil:
			return -1, goTestInvocation{}, parseErr
		case eligible && found < 0:
			found, foundInv = i, matched
		case stepGateErr != nil:
			gateErr = stepGateErr
		}
	}
	switch {
	case found >= 0:
		return found, foundInv, nil
	case gateErr != nil:
		return -1, goTestInvocation{}, fmt.Errorf("ci.yml %s job missing %s: %w", rs.job, rs.kind, gateErr)
	default:
		return -1, goTestInvocation{}, fmt.Errorf("ci.yml %s job missing %s %s", rs.job, rs.kind, rs.want)
	}
}

// checkCIBuildCoreSteps requires the core race step to be one plain go test
// command, so nothing else in it can rewrite the profile, and the step right
// after it to enforce the coverage floor on that profile.
func checkCIBuildCoreSteps(steps []ciWorkflowStep, idx int, inv goTestInvocation) error {
	const label = "ci.yml build-core plain race step"
	step := steps[idx]
	if len(step.Env) != 0 {
		return fmt.Errorf("%s must not set env (%q: %v)", label, step.Name, step.Env)
	}
	words, err := ciSingleCommandWords(step.Run, "")
	if err != nil {
		return fmt.Errorf("%s must be a single go test command: %w", label, err)
	}
	if len(words) < 2 || words[0] != "go" || words[1] != "test" {
		return fmt.Errorf("%s must be a single go test command, got %q", label, strings.Join(words, " "))
	}
	if idx+1 >= len(steps) {
		return fmt.Errorf("ci.yml build-core job must run go run %s in the step right after its race test step", ciCoverageCheckPackage)
	}
	if err := checkCICoverageStep(steps[idx+1], inv.coverProfile); err != nil {
		return err
	}
	return checkCICoverageUploadStep(steps, idx, inv.coverProfile)
}

// checkCICoverageUploadStep requires the step immediately after covercheck in
// build-core to upload the coverage profile artifact via a SHA-pinned
// actions/upload-artifact step whenever the core race test step succeeded (even
// if covercheck fails the floor), with 30-day retention and if-no-files-found:
// error.
func checkCICoverageUploadStep(steps []ciWorkflowStep, raceIdx int, coverProfile string) error {
	const label = "ci.yml build-core coverage upload step"
	testStepID := strings.TrimSpace(steps[raceIdx].ID)
	if testStepID == "" {
		return fmt.Errorf("ci.yml build-core plain race step must set id so %s can gate on its outcome", label)
	}
	if raceIdx+2 >= len(steps) {
		return fmt.Errorf("%s missing after covercheck step", label)
	}
	step := steps[raceIdx+2]
	uses := strings.TrimSpace(step.Uses)
	if !strings.HasPrefix(uses, "actions/upload-artifact@") {
		return fmt.Errorf("%s must use actions/upload-artifact right after covercheck, got uses=%q (%q)", label, step.Uses, step.Name)
	}
	if !uploadArtifactPinnedRE.MatchString(uses) {
		return fmt.Errorf("%s uses %q, want full 40-char SHA pin", label, step.Uses)
	}
	if continueOnErrorSet(step.ContinueOnError) {
		return fmt.Errorf("%s sets continue-on-error: %v", label, step.ContinueOnError)
	}
	normIf, ok := normalizeWorkflowCondition(step.If)
	if !ok {
		return fmt.Errorf("%s if = %v, want !cancelled() && steps.%s.outcome == 'success'", label, step.If, testStepID)
	}
	compactIf := strings.ReplaceAll(normIf, " ", "")
	wantA := "!cancelled()&&steps." + testStepID + ".outcome=='success'"
	wantB := "steps." + testStepID + ".outcome=='success'&&!cancelled()"
	if compactIf != wantA && compactIf != wantB {
		return fmt.Errorf("%s if = %q, want !cancelled() && steps.%s.outcome == 'success'", label, normIf, testStepID)
	}
	name, ok := step.With["name"].(string)
	if !ok || strings.TrimSpace(name) != ciCoverageArtifactName {
		return fmt.Errorf("%s with.name = %v, want %q", label, step.With["name"], ciCoverageArtifactName)
	}
	uploadPath, ok := step.With["path"].(string)
	if !ok || strings.TrimSpace(uploadPath) != coverProfile {
		return fmt.Errorf("%s with.path = %v, want %q, the core race step's -coverprofile", label, step.With["path"], coverProfile)
	}
	retention, ok := step.With["retention-days"].(int)
	if !ok || retention != ciCoverageArtifactRetention {
		return fmt.Errorf("%s with.retention-days = %v (%T), want integer %d", label, step.With["retention-days"], step.With["retention-days"], ciCoverageArtifactRetention)
	}
	ifNoFiles, ok := step.With["if-no-files-found"].(string)
	if !ok || strings.TrimSpace(ifNoFiles) != "error" {
		return fmt.Errorf("%s with.if-no-files-found = %v, want \"error\"", label, step.With["if-no-files-found"])
	}
	return nil
}

// ciSingleCommandWords splits run into words when it is one simple command
// without quoting, expansions, globs, comments, redirections, or chaining, so
// the words are exactly what the command receives. One occurrence of allowed
// is exempt.
func ciSingleCommandWords(run, allowed string) ([]string, error) {
	trimmed := strings.TrimSpace(run)
	rest := trimmed
	if allowed != "" {
		rest = strings.Replace(rest, allowed, "", 1)
	}
	if i := strings.IndexAny(rest, "\n\r;&|<>()`$#\\*?[]{}~'\"!"); i >= 0 {
		return nil, fmt.Errorf("%q contains %q", trimmed, rest[i])
	}
	words := strings.Fields(trimmed)
	if len(words) == 0 {
		return nil, errors.New("the command is empty")
	}
	return words, nil
}

// checkCICoverageStep requires step to run the coverage check on the core race
// test's profile with a floor of at least ciCoverageFloorPercent for every
// core package, unconditionally, and to report to the job summary.
func checkCICoverageStep(step ciWorkflowStep, coverProfile string) error {
	const label = "ci.yml build-core coverage step"
	fields := strings.Fields(step.Run)
	if len(fields) < 3 || fields[0] != "go" || fields[1] != "run" || fields[2] != ciCoverageCheckPackage {
		return fmt.Errorf("ci.yml build-core job must run go run %s in the step right after its race test step, got %q (%q)",
			ciCoverageCheckPackage, strings.TrimSpace(step.Run), step.Name)
	}
	if err := ciRaceStepGateError(step, label); err != nil {
		return err
	}
	if len(step.Env) != 0 {
		return fmt.Errorf("%s must not set env (%q: %v)", label, step.Name, step.Env)
	}
	words, err := ciSingleCommandWords(step.Run, ciCoverageSummaryArg)
	if err != nil {
		return fmt.Errorf("%s must be a single go run %s command: %w", label, ciCoverageCheckPackage, err)
	}
	flags, pkgs, err := parseCICoverageCheckArgs(words[3:])
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	minText, ok := flags["min"]
	if !ok {
		return fmt.Errorf("%s: -min is required, at least %v", label, ciCoverageFloorPercent)
	}
	minPercent, err := strconv.ParseFloat(minText, 64)
	if err != nil || math.IsNaN(minPercent) || minPercent < ciCoverageFloorPercent || minPercent > 100 {
		return fmt.Errorf("%s: -min = %q, want a number from %v to 100", label, minText, ciCoverageFloorPercent)
	}
	if profile, ok := flags["profile"]; !ok || profile != coverProfile {
		return fmt.Errorf("%s: -profile = %q, want %q, the core race step's -coverprofile", label, profile, coverProfile)
	}
	if summary, ok := flags["summary"]; !ok || "-summary="+summary != ciCoverageSummaryArg {
		return fmt.Errorf("%s must append its table to the job summary with %s", label, ciCoverageSummaryArg)
	}
	if goMod, ok := flags["gomod"]; ok && goMod != "go.mod" {
		return fmt.Errorf("%s: -gomod = %q, want go.mod", label, goMod)
	}
	seen := map[string]bool{}
	for _, pkg := range pkgs {
		if pkg != "." && (!strings.HasPrefix(pkg, "./") || !isCleanPackageDir(pkg[2:])) {
			return fmt.Errorf("%s: package argument %q is not \".\" or a clean ./dir", label, pkg)
		}
		if seen[pkg] {
			return fmt.Errorf("%s repeats package %s", label, pkg)
		}
		seen[pkg] = true
	}
	for _, pkg := range ciCoreCoveragePackages {
		if !seen[pkg] {
			return fmt.Errorf("%s does not check core package %s", label, pkg)
		}
	}
	return nil
}

// parseCICoverageCheckArgs parses covercheck's arguments the way its flag
// package does: flags first, as -name=value, --name=value, or -name value,
// until "--" or the first argument that is not a flag; the rest are
// packages. It accepts each of covercheck's flags at most once and no other
// flag, so -h, which prints usage and exits 0, cannot replace the check.
func parseCICoverageCheckArgs(args []string) (map[string]string, []string, error) {
	flags := map[string]string{}
	for len(args) > 0 {
		arg := args[0]
		if len(arg) < 2 || arg[0] != '-' {
			break
		}
		minuses := 1
		if arg[1] == '-' {
			minuses++
			if len(arg) == 2 {
				args = args[1:]
				break
			}
		}
		name := arg[minuses:]
		if name == "" || name[0] == '-' || name[0] == '=' {
			return nil, nil, fmt.Errorf("bad flag syntax %q", arg)
		}
		args = args[1:]
		value, hasValue := "", false
		if eq := strings.IndexByte(name, '='); eq > 0 {
			name, value, hasValue = name[:eq], name[eq+1:], true
		}
		switch name {
		case "gomod", "min", "profile", "summary":
		default:
			return nil, nil, fmt.Errorf("flag -%s is not one of -gomod, -min, -profile, -summary", name)
		}
		if _, dup := flags[name]; dup {
			return nil, nil, fmt.Errorf("repeats flag -%s", name)
		}
		if !hasValue {
			if len(args) == 0 {
				return nil, nil, fmt.Errorf("flag -%s needs a value", name)
			}
			value, args = args[0], args[1:]
		}
		flags[name] = value
	}
	return flags, args, nil
}

// checkCIBuildAggregatorJob checks the build job: it has the name of the
// required check, needs every other build job, always runs, and fails unless
// every one of them succeeded. GitHub reports a required check whose job was
// skipped as passing, so the job must not be skippable either.
func checkCIBuildAggregatorJob(jobs map[string]ciBuildWorkflowJob) error {
	job, ok := jobs[ciBuildAggregatorJob]
	if !ok {
		return fmt.Errorf("ci.yml is missing the %s job", ciBuildAggregatorJob)
	}
	const label = "ci.yml build job"
	if name := strings.TrimSpace(job.Name); name != "" && name != ciBuildAggregatorJob {
		return fmt.Errorf("%s sets name %q, which renames the status check that the ruleset for main requires", label, job.Name)
	}
	if !isAlwaysCondition(job.If) {
		return fmt.Errorf("%s if = %v, want always() so that it still runs, and fails, after a build job fails or is cancelled", label, job.If)
	}
	needs, err := ciJobNeeds(job.Needs)
	if err != nil {
		return fmt.Errorf("%s needs: %w", label, err)
	}
	if !slices.Equal(slices.Sorted(slices.Values(needs)), slices.Sorted(slices.Values(ciBuildShardJobs))) {
		return fmt.Errorf("%s needs = %v, want exactly %v", label, needs, ciBuildShardJobs)
	}
	switch {
	case continueOnErrorSet(job.ContinueOnError):
		return fmt.Errorf("%s sets continue-on-error: %v", label, job.ContinueOnError)
	case job.Strategy != nil:
		return fmt.Errorf("%s must not declare a strategy (%v)", label, job.Strategy)
	case len(job.Env) != 0:
		return fmt.Errorf("%s must not set env (%v)", label, job.Env)
	case !prepareReleaseGateShellAllowed(job.Defaults.Run.Shell):
		return fmt.Errorf("%s defaults.run.shell uses disallowed shell %q", label, job.Defaults.Run.Shell)
	case !isRootWorkingDirectory(job.Defaults.Run.WorkingDirectory):
		return fmt.Errorf("%s defaults.run.working-directory sets non-root path %q", label, job.Defaults.Run.WorkingDirectory)
	case len(job.Steps) != 1:
		return fmt.Errorf("%s must have exactly one step, got %d", label, len(job.Steps))
	}
	step := job.Steps[0]
	if err := ciRaceStepGateError(step, label+" step"); err != nil {
		return err
	}
	if len(step.Env) != 1 || strings.Join(strings.Fields(step.Env["NEEDS_JSON"]), "") != "${{toJSON(needs)}}" {
		return fmt.Errorf("%s step env = %v, want only NEEDS_JSON: ${{ toJSON(needs) }}", label, step.Env)
	}
	if got := ciScriptLines(step.Run); !slices.Equal(got, ciBuildAggregatorScript) {
		return fmt.Errorf("%s step run = %q, want the script that fails unless every needed job succeeded: %q", label, got, ciBuildAggregatorScript)
	}
	return nil
}

// isAlwaysCondition reports whether an if: value is always(), with or
// without the ${{ }} wrapper.
func isAlwaysCondition(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	s = strings.Join(strings.Fields(s), "")
	if inner, ok := strings.CutPrefix(s, "${{"); ok {
		if s, ok = strings.CutSuffix(inner, "}}"); !ok {
			return false
		}
	}
	return s == "always()"
}

// ciJobNeeds returns a job's needs, written as one job or a list of jobs.
func ciJobNeeds(v any) ([]string, error) {
	switch needs := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{needs}, nil
	case []any:
		out := make([]string, 0, len(needs))
		for _, n := range needs {
			s, ok := n.(string)
			if !ok {
				return nil, fmt.Errorf("entry %v is not a job name", n)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%v is neither a job name nor a list of job names", v)
	}
}

// ciScriptLines returns the lines of a run script without indentation, blank
// lines, or comment lines.
func ciScriptLines(run string) []string {
	var lines []string
	for _, line := range strings.Split(run, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// ciRepoPackageDirs lists the packages that `go test ./...` would test on
// Linux from root, as slash-separated directories relative to it ("" for the
// root package). Like the go command, it skips testdata and vendor directories,
// directories whose names start with "." or "_", nested modules, and
// directories whose Go files are all excluded by build constraints.
func ciRepoPackageDirs(root string) ([]string, error) {
	linuxCtx := build.Default
	linuxCtx.GOOS = "linux"
	linuxCtx.GOARCH = "amd64"
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			rel = ""
		} else {
			name := d.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if _, err := linuxCtx.ImportDir(p, 0); err != nil {
			var noGo *build.NoGoError
			if errors.As(err, &noGo) {
				return nil
			}
			return fmt.Errorf("reading package %s: %w", ciPackageArg(rel), err)
		}
		dirs = append(dirs, rel)
		return nil
	})
	return dirs, err
}

// checkCIBuildRacePartition checks that the plain race steps of build-core,
// build-testbench, and build-repocheck test each package in pkgDirs exactly
// once, that no package pattern of theirs or of build-client-cert's is stale,
// and that the core coverage and client-certificate packages exist.
func checkCIBuildRacePartition(invs map[string]goTestInvocation, pkgDirs []string) error {
	var problems []string
	for _, dir := range pkgDirs {
		var testedBy []string
		for _, job := range ciBuildPlainRaceShardJobs {
			if goPackagePatternsMatch(invs[job].packages, dir) {
				testedBy = append(testedBy, job)
			}
		}
		switch len(testedBy) {
		case 1:
		case 0:
			problems = append(problems, fmt.Sprintf("package %s is not tested by any of %s", ciPackageArg(dir), strings.Join(ciBuildPlainRaceShardJobs, ", ")))
		default:
			problems = append(problems, fmt.Sprintf("package %s is tested by more than one of %s", ciPackageArg(dir), strings.Join(testedBy, ", ")))
		}
	}
	for _, job := range append(slices.Clone(ciBuildPlainRaceShardJobs), ciBuildClientCertJob) {
		for _, pattern := range invs[job].packages {
			if !slices.ContainsFunc(pkgDirs, func(dir string) bool { return goPackagePatternMatches(pattern, dir) }) {
				problems = append(problems, fmt.Sprintf("%s package pattern %s matches no package", job, pattern))
			}
		}
	}
	seen := map[string]bool{}
	for _, pkg := range slices.Concat(ciCoreCoveragePackages, ciClientCertRacePackages) {
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		if !slices.Contains(pkgDirs, ciPackageDir(pkg)) {
			problems = append(problems, fmt.Sprintf("package %s is not a Go package in the repository", pkg))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// mutateCIWorkflowJobs applies mutate to the jobs mapping of ciYAML and
// fails the test if it changes nothing.
func mutateCIWorkflowJobs(t *testing.T, ciYAML string, mutate func(t *testing.T, jobs *yaml.Node)) string {
	t.Helper()
	doc := parseWorkflowYAMLNode(t, ciYAML)
	jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
	before, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling baseline ci.yml: %v", err)
	}
	mutate(t, jobs)
	after, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling mutated ci.yml: %v", err)
	}
	if string(after) == string(before) {
		t.Fatal("mutateCIWorkflowJobs produced a no-op mutation")
	}
	return string(after)
}

func yamlFlowStringSeq(items ...string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, item := range items {
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item})
	}
	return seq
}

func yamlRunStep(name, run string) *yaml.Node {
	step := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(step, "name", "!!str", name)
	yamlSetMapScalar(step, "run", "!!str", run)
	return step
}

// TestCIBuildShardJobs pins the build jobs in ci.yml: the build job that the
// ruleset for main requires fails unless every other build job succeeded,
// each race job runs its tests unconditionally within its time limit, and
// build-core enforces the coverage floor on every core library package. Each
// mutant breaks one of those properties and must be rejected for it; each
// variant rewrites the workflow without breaking one and must pass.
func TestCIBuildShardJobs(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	if err := checkCIBuildShardJobs(ci); err != nil {
		t.Fatal(err)
	}

	onJob := func(job string, mutate func(t *testing.T, n *yaml.Node)) string {
		return mutateCIJobYAML(t, ci, job, mutate)
	}
	onJobs := func(mutate func(t *testing.T, jobs *yaml.Node)) string {
		return mutateCIWorkflowJobs(t, ci, mutate)
	}
	onStep := func(job string, pred func(*yaml.Node) bool, mutate func(t *testing.T, step *yaml.Node)) string {
		return mutateCIJobYAML(t, ci, job, func(t *testing.T, n *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, n, job, pred)
			mutate(t, step)
		})
	}
	editRun := func(job string, pred func(*yaml.Node) bool, old, replacement string) string {
		return onStep(job, pred, func(t *testing.T, step *yaml.Node) {
			yamlMutateStepRun(t, step, old, replacement)
		})
	}
	setRun := func(job string, pred func(*yaml.Node) bool, run string) string {
		return onStep(job, pred, func(t *testing.T, step *yaml.Node) {
			yamlSetStepRun(t, step, run)
		})
	}
	aggregatorStep := func(*yaml.Node) bool { return true }
	coverageRun := func(t *testing.T) string {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, ci)
		job := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildCoreJob)
		_, step, _ := yamlFindJobStep(t, job, ciBuildCoreJob, isCICoverageStepNode)
		return yamlMustMapValue(t, step, "run").Value
	}

	type ciCase struct {
		name string
		ci   string
		want string
	}
	var mutants []ciCase
	for _, job := range ciBuildShardJobs {
		mutants = append(mutants,
			ciCase{job + "_missing", onJobs(func(_ *testing.T, jobs *yaml.Node) {
				yamlDeleteMapKey(jobs, job)
			}), "ci.yml is missing the " + job + " job"},
			ciCase{job + "_sets_if_condition", onJob(job, func(t *testing.T, n *yaml.Node) {
				yamlSetMapScalarChecked(t, n, "if", "!!str", "github.event_name == 'push'")
			}), "ci.yml " + job + " job has conditional gate"},
			ciCase{job + "_sets_continue_on_error", onJob(job, func(t *testing.T, n *yaml.Node) {
				yamlSetMapScalarChecked(t, n, "continue-on-error", "!!bool", "true")
			}), "ci.yml " + job + " job sets continue-on-error"},
			ciCase{job + "_needs_another_job", onJob(job, func(t *testing.T, n *yaml.Node) {
				yamlSetMapScalarChecked(t, n, "needs", "!!str", "lint")
			}), "ci.yml " + job + " job must not declare needs"},
			ciCase{job + "_declares_strategy", onJob(job, func(_ *testing.T, n *yaml.Node) {
				matrix := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapValue(matrix, "shard", yamlFlowStringSeq("a"))
				strategy := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapValue(strategy, "matrix", matrix)
				yamlSetMapValue(n, "strategy", strategy)
			}), "ci.yml " + job + " job must not declare a strategy"},
			ciCase{job + "_sets_goflags_env", onJob(job, func(t *testing.T, n *yaml.Node) {
				yamlSetEnvVarChecked(t, n, "GOFLAGS", "-run=^$")
			}), "ci.yml " + job + " job env must not set GOFLAGS"},
			ciCase{job + "_defaults_disallowed_shell", onJob(job, func(t *testing.T, n *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, n, "shell", "!!str", "true {0}")
			}), "ci.yml " + job + " job defaults.run.shell uses disallowed shell"},
			ciCase{job + "_defaults_working_directory", onJob(job, func(t *testing.T, n *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, n, "working-directory", "!!str", "tools")
			}), "ci.yml " + job + " job defaults.run.working-directory sets non-root path"},
		)
	}
	for _, job := range ciBuildRaceShardJobs {
		mutants = append(mutants, ciCase{job + "_timeout_below_35", onJob(job, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "timeout-minutes", "!!int", "30")
		}), "ci.yml " + job + " job timeout-minutes = 30, want >= 35"})
	}
	mutants = append(mutants,
		// Jobs around the build jobs.
		ciCase{"ungated_build_prefixed_job", onJobs(func(t *testing.T, jobs *yaml.Node) {
			yamlSetMapValue(jobs, "build-extra", cloneYAMLNode(yamlMustMapValue(t, jobs, ciBuildTestbenchJob)))
		}), `ci.yml job "build-extra" is not one of the jobs that the build job needs`},
		ciCase{"other_job_named_build", onJob("lint", func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "name", "!!str", "build")
		}), `ci.yml job "lint" is named "build"`},
		ciCase{"shard_job_named_build", onJob(ciBuildTestbenchJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "name", "!!str", " build ")
		}), `ci.yml job "build-testbench" is named "build"`},

		// The build job.
		ciCase{"aggregator_missing", onJobs(func(_ *testing.T, jobs *yaml.Node) {
			yamlDeleteMapKey(jobs, ciBuildAggregatorJob)
		}), "ci.yml is missing the build job"},
		ciCase{"aggregator_renamed", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "name", "!!str", "Build gate")
		}), "ci.yml build job sets name"},
		ciCase{"aggregator_without_if", onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			yamlDeleteMapKey(n, "if")
		}), "ci.yml build job if = <nil>, want always()"},
		ciCase{"aggregator_if_success", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "if", "!!str", "success()")
		}), "ci.yml build job if = success(), want always()"},
		ciCase{"aggregator_if_not_cancelled", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "if", "!!str", "!cancelled()")
		}), "ci.yml build job if = !cancelled(), want always()"},
		ciCase{"aggregator_if_always_and_push", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "if", "!!str", "${{ always() && github.event_name == 'push' }}")
		}), "want always()"},
		ciCase{"aggregator_if_bool_true", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "if", "!!bool", "true")
		}), "ci.yml build job if = true, want always()"},
		ciCase{"aggregator_drops_need", onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			yamlSetMapValue(n, "needs", yamlFlowStringSeq(ciBuildChecksJob, ciBuildCoreJob, ciBuildTestbenchJob, ciBuildRepocheckJob))
		}), "ci.yml build job needs = [build-checks build-core build-testbench build-repocheck], want exactly"},
		ciCase{"aggregator_extra_need", onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			yamlSetMapValue(n, "needs", yamlFlowStringSeq(append(slices.Clone(ciBuildShardJobs), "lint")...))
		}), "ci.yml build job needs = ["},
		ciCase{"aggregator_needs_one_job", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "needs", "!!str", ciBuildCoreJob)
		}), "ci.yml build job needs = [build-core], want exactly"},
		ciCase{"aggregator_needs_duplicate", onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			yamlSetMapValue(n, "needs", yamlFlowStringSeq(append(slices.Clone(ciBuildShardJobs), ciBuildCoreJob)...))
		}), "ci.yml build job needs = ["},
		ciCase{"aggregator_needs_mapping", onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			needs := &yaml.Node{Kind: yaml.MappingNode}
			yamlSetMapScalar(needs, ciBuildCoreJob, "!!str", "x")
			yamlSetMapValue(n, "needs", needs)
		}), "ci.yml build job needs: "},
		ciCase{"aggregator_sets_continue_on_error", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "continue-on-error", "!!bool", "true")
		}), "ci.yml build job sets continue-on-error"},
		ciCase{"aggregator_declares_strategy", onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			strategy := &yaml.Node{Kind: yaml.MappingNode}
			yamlSetMapScalar(strategy, "fail-fast", "!!bool", "false")
			yamlSetMapValue(n, "strategy", strategy)
		}), "ci.yml build job must not declare a strategy"},
		ciCase{"aggregator_sets_job_env", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetEnvVarChecked(t, n, "BASH_ENV", "/dev/null")
		}), "ci.yml build job must not set env"},
		ciCase{"aggregator_defaults_disallowed_shell", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetJobDefaultRunScalarChecked(t, n, "shell", "!!str", "sh")
		}), "ci.yml build job defaults.run.shell uses disallowed shell"},
		ciCase{"aggregator_defaults_working_directory", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetJobDefaultRunScalarChecked(t, n, "working-directory", "!!str", "tools")
		}), "ci.yml build job defaults.run.working-directory sets non-root path"},
		ciCase{"aggregator_second_step", onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			steps := yamlMustMapValue(t, n, "steps")
			steps.Content = append(steps.Content, yamlRunStep("Extra", "echo extra"))
		}), "ci.yml build job must have exactly one step, got 2"},
		ciCase{"aggregator_step_runs_only_on_failure", onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "if", "!!str", "failure()")
		}), "ci.yml build job step has conditional gate"},
		ciCase{"aggregator_step_continue_on_error", onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
		}), "ci.yml build job step sets continue-on-error"},
		ciCase{"aggregator_step_shell_sh", onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "shell", "!!str", "sh")
		}), "ci.yml build job step sets disallowed shell"},
		ciCase{"aggregator_step_working_directory", onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "working-directory", "!!str", "tools")
		}), "ci.yml build job step sets working-directory"},
		ciCase{"aggregator_step_needs_json_replaced", onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "NEEDS_JSON", `{"build-core":{"result":"success"}}`)
		}), "ci.yml build job step env = "},
		ciCase{"aggregator_step_extra_env", onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "BASH_ENV", "/dev/null")
		}), "ci.yml build job step env = "},
		ciCase{"aggregator_jq_any", editRun(ciBuildAggregatorJob, aggregatorStep, "all(.[];", "any(.[];"), "ci.yml build job step run = "},
		ciCase{"aggregator_or_true", editRun(ciBuildAggregatorJob, aggregatorStep, ">/dev/null; then", ">/dev/null || true; then"), "ci.yml build job step run = "},
		ciCase{"aggregator_exit_0", editRun(ciBuildAggregatorJob, aggregatorStep, "exit 1", "exit 0"), "ci.yml build job step run = "},
		ciCase{"aggregator_trailing_exit_0", editRun(ciBuildAggregatorJob, aggregatorStep, "\nfi", "\nfi\nexit 0"), "ci.yml build job step run = "},
		ciCase{"aggregator_errexit_disabled", editRun(ciBuildAggregatorJob, aggregatorStep, "jq -r", "set +e\njq -r"), "ci.yml build job step disables errexit"},

		// build-core and its coverage step.
		ciCase{"core_drops_coverprofile", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, " -coverprofile=core-coverage.out", ""), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_adds_coverpkg", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, " -coverprofile=", " -coverpkg=./... -coverprofile="), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_adds_outputdir", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, " -coverprofile=", " -outputdir=out -coverprofile="), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_drops_core_package", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, " ./internal/metadata/...", ""), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_drops_root_package", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, "core-coverage.out . ", "core-coverage.out "), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_drops_cover", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, "-race -cover ", "-race "), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_drops_race", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, "-race -cover ", "-cover "), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_short_timeout", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, "-timeout=25m", "-timeout=15m"), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_selects_tests", editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, "-count=1 ", "-count=1 -run=TestX "), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_wrapped_in_shell_if", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			run := yamlMustMapValue(t, s, "run").Value
			yamlSetStepRun(t, s, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ]; then\n  "+run+"\nfi\n")
		}), "ci.yml build-core job missing plain race test step"},
		ciCase{"core_chained_command", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetStepRun(t, s, yamlMustMapValue(t, s, "run").Value+"; true")
		}), "ci.yml build-core plain race step must be a single go test command"},
		ciCase{"core_rewrites_profile", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetStepRun(t, s, yamlMustMapValue(t, s, "run").Value+"\nprintf 'mode: atomic\\n' > core-coverage.out\n")
		}), "ci.yml build-core plain race step must be a single go test command"},
		ciCase{"core_inline_env", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetStepRun(t, s, "GOCOVERDIR=cover "+yamlMustMapValue(t, s, "run").Value)
		}), "ci.yml build-core plain race step must be a single go test command"},
		ciCase{"core_step_env", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "GOEXPERIMENT", "nocoverageredesign")
		}), "ci.yml build-core plain race step must not set env"},
		ciCase{"core_step_goflags", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "GOFLAGS", "-run=^$")
		}), "ci.yml build-core plain race step sets GOFLAGS"},
		ciCase{"coverage_step_missing", onJob(ciBuildCoreJob, func(t *testing.T, n *yaml.Node) {
			steps, _, idx := yamlFindJobStep(t, n, ciBuildCoreJob, isCICoverageStepNode)
			steps.Content = slices.Delete(steps.Content, idx, idx+1)
		}), "ci.yml build-core job must run go run ./tools/internal/covercheck in the step right after its race test step"},
		ciCase{"coverage_step_not_adjacent", onJob(ciBuildCoreJob, func(t *testing.T, n *yaml.Node) {
			steps, _, idx := yamlFindJobStep(t, n, ciBuildCoreJob, isCICoverageStepNode)
			steps.Content = slices.Insert(steps.Content, idx, yamlRunStep("Between", "echo between"))
		}), "ci.yml build-core job must run go run ./tools/internal/covercheck in the step right after its race test step"},
		ciCase{"coverage_step_runs_other_command", editRun(ciBuildCoreJob, isCICoverageStepNode, "./tools/internal/covercheck", "./tools/internal/contribcheck"), "ci.yml build-core job must run go run ./tools/internal/covercheck"},
		ciCase{"coverage_step_conditional", onStep(ciBuildCoreJob, isCICoverageStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "if", "!!str", "github.event_name == 'push'")
		}), "ci.yml build-core coverage step has conditional gate"},
		ciCase{"coverage_step_continue_on_error", onStep(ciBuildCoreJob, isCICoverageStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
		}), "ci.yml build-core coverage step sets continue-on-error"},
		ciCase{"coverage_step_working_directory", onStep(ciBuildCoreJob, isCICoverageStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "working-directory", "!!str", "tools")
		}), "ci.yml build-core coverage step sets working-directory"},
		ciCase{"coverage_step_shell_sh", onStep(ciBuildCoreJob, isCICoverageStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "shell", "!!str", "sh")
		}), "ci.yml build-core coverage step sets disallowed shell"},
		ciCase{"coverage_step_env", onStep(ciBuildCoreJob, isCICoverageStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "GOWORK", "off")
		}), "ci.yml build-core coverage step must not set env"},
		ciCase{"coverage_or_true", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform || true"), "ci.yml build-core coverage step must be a single go run"},
		ciCase{"coverage_then_exit_0", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform; exit 0"), "ci.yml build-core coverage step must be a single go run"},
		ciCase{"coverage_second_summary_expansion", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", `-min=80 -gomod="$GITHUB_STEP_SUMMARY"`), "ci.yml build-core coverage step must be a single go run"},
		ciCase{"coverage_min_79", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-min=79"), `ci.yml build-core coverage step: -min = "79", want a number from 80 to 100`},
		ciCase{"coverage_min_above_100", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-min=100.5"), `-min = "100.5", want a number from 80 to 100`},
		ciCase{"coverage_min_nan", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-min=NaN"), `-min = "NaN", want a number from 80 to 100`},
		ciCase{"coverage_min_missing", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80 ", ""), "ci.yml build-core coverage step: -min is required"},
		ciCase{"coverage_min_repeated", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-min=80 -min=1"), "ci.yml build-core coverage step: repeats flag -min"},
		ciCase{"coverage_help_flag", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-h -min=80"), "ci.yml build-core coverage step: flag -h is not one of"},
		ciCase{"coverage_double_dash_help_flag", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "--help -min=80"), "ci.yml build-core coverage step: flag -help is not one of"},
		ciCase{"coverage_bad_flag_syntax", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "---min=80"), `ci.yml build-core coverage step: bad flag syntax "---min=80"`},
		ciCase{"coverage_flags_after_double_dash", editRun(ciBuildCoreJob, isCICoverageStepNode, "covercheck -min=80", "covercheck -- -min=80"), "ci.yml build-core coverage step: -min is required"},
		ciCase{"coverage_flag_without_value", setRun(ciBuildCoreJob, isCICoverageStepNode,
			"go run ./tools/internal/covercheck -profile=core-coverage.out "+ciCoverageSummaryArg+" -min"), "ci.yml build-core coverage step: flag -min needs a value"},
		ciCase{"coverage_profile_mismatch", editRun(ciBuildCoreJob, isCICoverageStepNode, "-profile=core-coverage.out", "-profile=other.out"), `ci.yml build-core coverage step: -profile = "other.out", want "core-coverage.out"`},
		ciCase{"coverage_profile_missing", editRun(ciBuildCoreJob, isCICoverageStepNode, "-profile=core-coverage.out ", ""), `ci.yml build-core coverage step: -profile = "", want "core-coverage.out"`},
		ciCase{"coverage_summary_missing", editRun(ciBuildCoreJob, isCICoverageStepNode, " "+ciCoverageSummaryArg, ""), "ci.yml build-core coverage step must append its table to the job summary"},
		ciCase{"coverage_gomod_other", editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-gomod=tools/go.mod -min=80"), `ci.yml build-core coverage step: -gomod = "tools/go.mod", want go.mod`},
		ciCase{"coverage_drops_core_package", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/metadata", ""), "ci.yml build-core coverage step does not check core package ./internal/metadata"},
		ciCase{"coverage_drops_root_package", editRun(ciBuildCoreJob, isCICoverageStepNode, ciCoverageSummaryArg+" . ", ciCoverageSummaryArg+" "), "ci.yml build-core coverage step does not check core package ."},
		ciCase{"coverage_wildcard_package", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform/..."), `ci.yml build-core coverage step: package argument "./internal/transform/..." is not`},
		ciCase{"coverage_parent_package", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform ./internal/../x"), `ci.yml build-core coverage step: package argument "./internal/../x" is not`},
		ciCase{"coverage_flag_after_package", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform -min=1"), `ci.yml build-core coverage step: package argument "-min=1" is not`},
		ciCase{"coverage_repeated_package", editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform ./internal/schema"), "ci.yml build-core coverage step repeats package ./internal/schema"},

		// build-core coverage profile artifact upload.
		ciCase{"core_test_missing_id", onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(_ *testing.T, s *yaml.Node) {
			yamlDeleteMapKey(s, "id")
		}), "ci.yml build-core plain race step must set id"},
		ciCase{"coverage_upload_missing", onJob(ciBuildCoreJob, func(t *testing.T, n *yaml.Node) {
			steps, _, idx := yamlFindJobStep(t, n, ciBuildCoreJob, isUploadArtifactStepNode)
			steps.Content = slices.Delete(steps.Content, idx, idx+1)
		}), "ci.yml build-core coverage upload step missing after covercheck step"},
		ciCase{"coverage_upload_not_adjacent", onJob(ciBuildCoreJob, func(t *testing.T, n *yaml.Node) {
			steps, _, idx := yamlFindJobStep(t, n, ciBuildCoreJob, isUploadArtifactStepNode)
			steps.Content = slices.Insert(steps.Content, idx, yamlRunStep("Between", "echo between"))
		}), "ci.yml build-core coverage upload step must use actions/upload-artifact right after covercheck"},
		ciCase{"coverage_upload_floating_tag", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "uses", "!!str", "actions/upload-artifact@v7")
		}), "ci.yml build-core coverage upload step uses"},
		ciCase{"coverage_upload_missing_if", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(_ *testing.T, s *yaml.Node) {
			yamlDeleteMapKey(s, "if")
		}), "ci.yml build-core coverage upload step if = <nil>, want !cancelled()"},
		ciCase{"coverage_upload_always_if", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "if", "!!str", "always()")
		}), "ci.yml build-core coverage upload step if = \"always()\", want !cancelled()"},
		ciCase{"coverage_upload_wrong_step_id", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "if", "!!str", "${{ !cancelled() && steps.other.outcome == 'success' }}")
		}), "ci.yml build-core coverage upload step if ="},
		ciCase{"coverage_upload_continue_on_error", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
		}), "ci.yml build-core coverage upload step sets continue-on-error"},
		ciCase{"coverage_upload_wrong_name", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			with := yamlMustMapValue(t, s, "with")
			yamlSetMapScalarChecked(t, with, "name", "!!str", "other-coverage")
		}), `ci.yml build-core coverage upload step with.name = other-coverage, want "core-coverage-profile"`},
		ciCase{"coverage_upload_path_mismatch", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			with := yamlMustMapValue(t, s, "with")
			yamlSetMapScalarChecked(t, with, "path", "!!str", "other.out")
		}), `ci.yml build-core coverage upload step with.path = other.out, want "core-coverage.out"`},
		ciCase{"coverage_upload_retention_wrong", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			with := yamlMustMapValue(t, s, "with")
			yamlSetMapScalarChecked(t, with, "retention-days", "!!int", "7")
		}), "ci.yml build-core coverage upload step with.retention-days = 7 (int), want integer 30"},
		ciCase{"coverage_upload_retention_string", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			with := yamlMustMapValue(t, s, "with")
			yamlSetMapScalarChecked(t, with, "retention-days", "!!str", "30")
		}), "ci.yml build-core coverage upload step with.retention-days = 30 (string), want integer 30"},
		ciCase{"coverage_upload_if_no_files_warn", onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			with := yamlMustMapValue(t, s, "with")
			yamlSetMapScalarChecked(t, with, "if-no-files-found", "!!str", "warn")
		}), `ci.yml build-core coverage upload step with.if-no-files-found = warn, want "error"`},

		// build-testbench.
		ciCase{"testbench_drops_cover", editRun(ciBuildTestbenchJob, isBuildTestbenchRaceStepNode, "-race -cover ", "-race "), "ci.yml build-testbench job missing plain race test step"},
		ciCase{"testbench_tests_other_package", editRun(ciBuildTestbenchJob, isBuildTestbenchRaceStepNode, "./internal/cli/testbench/...", "./internal/cli/validate/..."), "ci.yml build-testbench job missing plain race test step"},
		ciCase{"testbench_short_timeout", editRun(ciBuildTestbenchJob, isBuildTestbenchRaceStepNode, "-timeout=25m", "-timeout=15m"), "ci.yml build-testbench job missing plain race test step"},
		ciCase{"testbench_conditional_step", onStep(ciBuildTestbenchJob, isBuildTestbenchRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "if", "!!str", "github.event_name == 'push'")
		}), "ci.yml build-testbench job missing plain race test step: ci.yml build-testbench plain race step has conditional gate"},

		// build-repocheck; verifyCIBuildAndRaceTimeoutsMutants covers its shell forms.
		ciCase{"repocheck_tests_other_package", editRun(ciBuildRepocheckJob, isBuildRepocheckRaceStepNode, "./tools/repocheck/...", "./tools/internal/..."), "ci.yml build-repocheck job missing plain race test step"},
		ciCase{"repocheck_without_gawk_requirement", onStep(ciBuildRepocheckJob, isBuildRepocheckRaceStepNode, func(_ *testing.T, s *yaml.Node) {
			yamlDeleteMapKey(s, "env")
		}), "ci.yml build-repocheck job missing plain race test step"},

		// build-client-cert.
		ciCase{"client_cert_drops_cmd", editRun(ciBuildClientCertJob, isBuildClientCertRaceStepNode, " ./cmd/...", ""), "ci.yml build-client-cert job missing client-certificate race test step"},
		ciCase{"client_cert_drops_cliauth", editRun(ciBuildClientCertJob, isBuildClientCertRaceStepNode, " ./internal/cliauth/...", ""), "ci.yml build-client-cert job missing client-certificate race test step"},
		ciCase{"client_cert_drops_root_package", editRun(ciBuildClientCertJob, isBuildClientCertRaceStepNode, "-timeout=25m . ", "-timeout=25m "), "ci.yml build-client-cert job missing client-certificate race test step"},
		ciCase{"client_cert_env_false", onStep(ciBuildClientCertJob, isBuildClientCertRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		}), "ci.yml build-client-cert job missing client-certificate race test step"},
	)
	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			err := checkCIBuildShardJobs(tc.ci)
			if err == nil {
				t.Fatalf("checkCIBuildShardJobs accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []ciCase{
		{name: "aggregator_if_expression", ci: onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "if", "!!str", "${{ always() }}")
		})},
		{name: "aggregator_named_build", ci: onJob(ciBuildAggregatorJob, func(t *testing.T, n *yaml.Node) {
			yamlSetMapScalarChecked(t, n, "name", "!!str", "build")
		})},
		{name: "aggregator_needs_reordered", ci: onJob(ciBuildAggregatorJob, func(_ *testing.T, n *yaml.Node) {
			needs := slices.Clone(ciBuildShardJobs)
			slices.Reverse(needs)
			yamlSetMapValue(n, "needs", yamlFlowStringSeq(needs...))
		})},
		{name: "aggregator_env_without_spaces", ci: onStep(ciBuildAggregatorJob, aggregatorStep, func(t *testing.T, s *yaml.Node) {
			yamlSetEnvVarChecked(t, s, "NEEDS_JSON", "${{toJSON(needs)}}")
		})},
		{name: "aggregator_script_comment", ci: editRun(ciBuildAggregatorJob, aggregatorStep, "jq -r", "# List each build job's result.\njq -r")},
		{name: "core_space_separated_coverprofile", ci: editRun(ciBuildCoreJob, isBuildCoreRaceStepNode, "-coverprofile=core-coverage.out", "-coverprofile core-coverage.out")},
		{name: "core_whole_repository", ci: onStep(ciBuildCoreJob, isBuildCoreRaceStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetStepRun(t, s, "go test -race -cover -count=1 -timeout=25m -coverprofile=core-coverage.out ./...")
		})},
		{name: "coverage_space_separated_min", ci: editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-min 80")},
		{name: "coverage_double_dash_flag_and_higher_floor", ci: editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "--min=90.5")},
		{name: "coverage_default_gomod", ci: editRun(ciBuildCoreJob, isCICoverageStepNode, "-min=80", "-min=80 -gomod=go.mod")},
		{name: "coverage_double_dash_before_packages", ci: editRun(ciBuildCoreJob, isCICoverageStepNode, ciCoverageSummaryArg+" . ", ciCoverageSummaryArg+" -- . ")},
		{name: "coverage_extra_package", ci: editRun(ciBuildCoreJob, isCICoverageStepNode, " ./internal/transform", " ./internal/transform ./internal/diag")},
		{name: "coverage_literal_block", ci: onStep(ciBuildCoreJob, isCICoverageStepNode, func(t *testing.T, s *yaml.Node) {
			run := yamlMustMapValue(t, s, "run")
			run.Style = yaml.LiteralStyle
			run.Value = coverageRun(t) + "\n"
		})},
		{name: "coverage_upload_if_without_braces", ci: onStep(ciBuildCoreJob, isUploadArtifactStepNode, func(t *testing.T, s *yaml.Node) {
			yamlSetMapScalarChecked(t, s, "if", "!!str", "!cancelled() && steps.test-core.outcome == 'success'")
		})},
		{name: "testbench_package_without_wildcard", ci: editRun(ciBuildTestbenchJob, isBuildTestbenchRaceStepNode, "./internal/cli/testbench/...", "./internal/cli/testbench")},
		{name: "client_cert_whole_repository", ci: setRun(ciBuildClientCertJob, isBuildClientCertRaceStepNode, "go test -race -count=1 -timeout=25m ./...")},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			if err := checkCIBuildShardJobs(tc.ci); err != nil {
				t.Fatalf("checkCIBuildShardJobs rejected variant %q: %v", tc.name, err)
			}
		})
	}
}

// TestCIBuildRaceShardsCoverEveryPackage requires the plain race steps of
// build-core, build-testbench, and build-repocheck to test every package of
// the module exactly once, as the single go test -race ./... they replace
// did, so a new package cannot go untested and none runs twice.
func TestCIBuildRaceShardsCoverEveryPackage(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	invs, err := ciBuildRaceInvocations(ci)
	if err != nil {
		t.Fatal(err)
	}
	pkgDirs, err := ciRepoPackageDirs(testsupport.RepoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"", "internal/cli/testbench", "tools/repocheck", "tools/internal/covercheck"} {
		if !slices.Contains(pkgDirs, want) {
			t.Fatalf("ciRepoPackageDirs = %q, missing package %s", pkgDirs, ciPackageArg(want))
		}
	}
	for _, skipped := range []string{"tools/repocheck/testdata", "internal/cli/testbench/testdata"} {
		if slices.Contains(pkgDirs, skipped) {
			t.Fatalf("ciRepoPackageDirs listed %s, which go test ./... skips", skipped)
		}
	}
	if err := checkCIBuildRacePartition(invs, pkgDirs); err != nil {
		t.Fatal(err)
	}

	withPackages := func(job string, edit func([]string) []string) map[string]goTestInvocation {
		out := maps.Clone(invs)
		inv := out[job]
		inv.packages = edit(slices.Clone(inv.packages))
		out[job] = inv
		return out
	}
	for _, tc := range []struct {
		name string
		invs map[string]goTestInvocation
		want string
	}{
		{
			name: "package_left_out",
			invs: withPackages(ciBuildCoreJob, func(p []string) []string {
				return slices.DeleteFunc(p, func(s string) bool { return s == "./internal/diag/..." })
			}),
			want: "package ./internal/diag is not tested by any of build-core, build-testbench, build-repocheck",
		},
		{
			name: "package_tested_twice",
			invs: withPackages(ciBuildTestbenchJob, func(p []string) []string { return append(p, "./internal/schema") }),
			want: "package ./internal/schema is tested by more than one of build-core, build-testbench",
		},
		{
			name: "whole_repository_in_one_job",
			invs: withPackages(ciBuildRepocheckJob, func([]string) []string { return []string{"./..."} }),
			want: "package . is tested by more than one of build-core, build-repocheck",
		},
		{
			name: "stale_pattern",
			invs: withPackages(ciBuildCoreJob, func(p []string) []string { return append(p, "./internal/removed/...") }),
			want: "build-core package pattern ./internal/removed/... matches no package",
		},
		{
			name: "stale_client_cert_pattern",
			invs: withPackages(ciBuildClientCertJob, func(p []string) []string { return append(p, "./internal/removed") }),
			want: "build-client-cert package pattern ./internal/removed matches no package",
		},
		{
			name: "unsupported_pattern",
			invs: withPackages(ciBuildCoreJob, func(p []string) []string {
				return append(slices.DeleteFunc(p, func(s string) bool { return s == "./internal/diag/..." }), "internal/diag")
			}),
			want: "build-core package pattern internal/diag matches no package",
		},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			err := checkCIBuildRacePartition(tc.invs, pkgDirs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkCIBuildRacePartition error = %v, want substring %q", err, tc.want)
			}
		})
	}
	t.Run("rejects_missing_core_package", func(t *testing.T) {
		dirs := slices.DeleteFunc(slices.Clone(pkgDirs), func(d string) bool { return d == "internal/redact" })
		err := checkCIBuildRacePartition(invs, dirs)
		if err == nil || !strings.Contains(err.Error(), "package ./internal/redact is not a Go package in the repository") {
			t.Fatalf("checkCIBuildRacePartition error = %v, want the missing core package reported", err)
		}
	})
}

func TestGoPackagePatternMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern, dir string
		want         bool
	}{
		{".", "", true},
		{".", "internal/schema", false},
		{"./...", "", true},
		{"./...", "internal/cli/testbench", true},
		{"./internal/schema", "internal/schema", true},
		{"./internal/schema", "internal/schema/sub", false},
		{"./internal/schema", "internal", false},
		{"./internal/cli/...", "internal/cli", true},
		{"./internal/cli/...", "internal/cli/testbench", true},
		{"./internal/cli/...", "internal/client", false},
		{"./internal/cli/...", "internal", false},
		{"internal/schema", "internal/schema", false},
		{"./", "", false},
		{"./internal/schema/", "internal/schema", false},
		{"./internal/../internal/schema", "internal/schema", false},
		{"./../schema", "../schema", false},
		{"./internal/.../schema", "internal/x/schema", false},
		{"./internal/*", "internal/schema", false},
		{"./internal//schema", "internal/schema", false},
	} {
		if got := goPackagePatternMatches(tc.pattern, tc.dir); got != tc.want {
			t.Errorf("goPackagePatternMatches(%q, %q) = %v, want %v", tc.pattern, tc.dir, got, tc.want)
		}
	}
}

func TestCIRepoPackageDirsUsesLinuxBuildContext(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod":             "module example.com/test\n\ngo 1.26.0\n",
		"linuxonly/linux.go": "//go:build linux\n\npackage linuxonly\n",
		"windowsonly/win.go": "//go:build windows\n\npackage windowsonly\n",
	}
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dirs, err := ciRepoPackageDirs(root)
	if err != nil {
		t.Fatalf("ciRepoPackageDirs: %v", err)
	}
	slices.Sort(dirs)
	want := []string{"linuxonly"}
	if !slices.Equal(dirs, want) {
		t.Fatalf("ciRepoPackageDirs() = %q, want %q", dirs, want)
	}
}

func TestParseGoTestInvocationCoverageFlags(t *testing.T) {
	for _, tc := range []struct {
		cmd                    string
		profile                string
		coverPkg, hasOutputDir bool
		packages               []string
	}{
		{cmd: "go test -coverprofile=a.out ./...", profile: "a.out", packages: []string{"./..."}},
		{cmd: "go test -coverprofile a.out ./...", profile: "a.out", packages: []string{"./..."}},
		{cmd: "go test --coverprofile=a.out -test.coverprofile=b.out .", profile: "b.out", packages: []string{"."}},
		{cmd: "go test -coverpkg=./... -coverprofile=a.out .", profile: "a.out", coverPkg: true, packages: []string{"."}},
		{cmd: "go test -coverpkg ./internal/... .", coverPkg: true, packages: []string{"."}},
		{cmd: "go test -outputdir out -coverprofile=a.out .", profile: "a.out", hasOutputDir: true, packages: []string{"."}},
		{cmd: "go test . -coverprofile", packages: []string{"."}},
	} {
		inv, ok := parseGoTestInvocation(tc.cmd, false)
		if !ok {
			t.Fatalf("parseGoTestInvocation(%q) did not parse", tc.cmd)
		}
		if inv.coverProfile != tc.profile || inv.hasCoverPkg != tc.coverPkg || inv.hasOutputDir != tc.hasOutputDir || !slices.Equal(inv.packages, tc.packages) {
			t.Errorf("parseGoTestInvocation(%q) = profile %q, coverpkg %v, outputdir %v, packages %q; want %q, %v, %v, %q",
				tc.cmd, inv.coverProfile, inv.hasCoverPkg, inv.hasOutputDir, inv.packages, tc.profile, tc.coverPkg, tc.hasOutputDir, tc.packages)
		}
	}
}

type ciCrossOSVetTarget struct {
	goos       string
	goarch     string
	cgoEnabled string
}

var ciBuildChecksRequiredCrossOSVetTargets = []ciCrossOSVetTarget{
	{goos: "freebsd", goarch: "amd64", cgoEnabled: "0"},
	{goos: "solaris", goarch: "amd64", cgoEnabled: "0"},
}

// isCICrossOSVetFailFastPrologue reports whether line is a single safe
// fail-fast `set` command (allowing only -e, -u, and -o with errexit, nounset,
// or pipefail) with no shell chaining, redirections, or + flags.
func isCICrossOSVetFailFastPrologue(line string) bool {
	words, err := ciSingleCommandWords(line, "")
	if err != nil || len(words) < 2 || words[0] != "set" {
		return false
	}
	for i := 1; i < len(words); i++ {
		tok := words[i]
		if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
			return false
		}
		for j := 1; j < len(tok); j++ {
			switch tok[j] {
			case 'e', 'u':
			case 'o':
				if j != len(tok)-1 || i+1 >= len(words) {
					return false
				}
				i++
				switch words[i] {
				case "errexit", "nounset", "pipefail":
				default:
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

// parseCICrossOSVetLine parses one active command line of the form
// `[KEY=VAL ...] go vet ./...` (with stepEnv as defaults) and returns its
// effective environment if it runs a whole-module `go vet ./...` without
// GOFLAGS or extra flags.
func parseCICrossOSVetLine(line string, stepEnv map[string]string) (map[string]string, bool) {
	words, err := ciSingleCommandWords(line, "")
	if err != nil {
		return nil, false
	}
	effEnv := make(map[string]string, len(stepEnv)+3)
	maps.Copy(effEnv, stepEnv)
	for len(words) > 0 && isShellEnvAssignment(words[0]) {
		k, v, _ := strings.Cut(words[0], "=")
		effEnv[k] = v
		words = words[1:]
	}
	if _, hasGoFlags := effEnv["GOFLAGS"]; hasGoFlags {
		return nil, false
	}
	if len(words) != 3 || words[0] != "go" || words[1] != "vet" || words[2] != "./..." {
		return nil, false
	}
	return effEnv, true
}

// checkCIBuildChecksCrossOSVet requires jobs.build-checks in ci.yml to run
// unconditional whole-module `go vet ./...` checks after checkout, setup-go,
// and Go toolchain verification for every required cross-OS Unix target
// (FreeBSD and Solaris, amd64, CGO_ENABLED=0) using inline or step-level
// environment variables (never workflow- or job-level GOOS/GOARCH/CGO_ENABLED/
// GOFLAGS).
func checkCIBuildChecksCrossOSVet(ciYAML string) error {
	var wf struct {
		Env      map[string]string `yaml:"env"`
		Defaults struct {
			Run struct {
				Shell            string `yaml:"shell"`
				WorkingDirectory string `yaml:"working-directory"`
			} `yaml:"run"`
		} `yaml:"defaults"`
		Jobs map[string]ciBuildWorkflowJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return fmt.Errorf("unmarshaling ci.yml: %w", err)
	}
	job, ok := wf.Jobs[ciBuildChecksJob]
	if !ok {
		return fmt.Errorf("ci.yml is missing the %s job", ciBuildChecksJob)
	}
	for _, forbidden := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS"} {
		if _, set := wf.Env[forbidden]; set {
			return fmt.Errorf("ci.yml workflow env must not set %s", forbidden)
		}
	}
	if err := checkCIBuildShardJob(ciBuildChecksJob, job); err != nil {
		return err
	}
	for _, forbidden := range []string{"GOOS", "GOARCH", "CGO_ENABLED"} {
		if _, set := job.Env[forbidden]; set {
			return fmt.Errorf("ci.yml %s job env must not set %s", ciBuildChecksJob, forbidden)
		}
	}

	checkoutIdx := -1
	setupGoIdx := -1
	verifyGoIdx := -1
	for i, step := range job.Steps {
		if !unconditionalReleaseStep(step.If) || continueOnErrorSet(step.ContinueOnError) {
			continue
		}
		uses := strings.TrimSpace(step.Uses)
		switch {
		case checkoutIdx < 0 && strings.HasPrefix(uses, "actions/checkout@"):
			checkoutIdx = i
		case checkoutIdx >= 0 && setupGoIdx < 0 && strings.HasPrefix(uses, "actions/setup-go@"):
			setupGoIdx = i
		case setupGoIdx >= 0 && verifyGoIdx < 0 && uses == "" &&
			strings.TrimSpace(step.Name) == verifyGoToolchainStepName &&
			strings.TrimSpace(step.Run) != "":
			verifyGoIdx = i
		}
	}
	switch {
	case checkoutIdx < 0:
		return fmt.Errorf("ci.yml %s job missing unconditional actions/checkout step", ciBuildChecksJob)
	case setupGoIdx < 0:
		return fmt.Errorf("ci.yml %s job missing unconditional actions/setup-go step after actions/checkout", ciBuildChecksJob)
	case verifyGoIdx < 0:
		return fmt.Errorf("ci.yml %s job missing unconditional %s step after actions/setup-go", ciBuildChecksJob, verifyGoToolchainStepName)
	}

	matched := make(map[ciCrossOSVetTarget]bool, len(ciBuildChecksRequiredCrossOSVetTargets))
	for _, step := range job.Steps[verifyGoIdx+1:] {
		if step.Uses != "" || strings.TrimSpace(step.Run) == "" {
			continue
		}
		if strings.Contains(step.Run, "${{") {
			continue
		}
		effShell := firstNonEmpty(step.Shell, job.Defaults.Run.Shell, wf.Defaults.Run.Shell)
		effDir := firstNonEmpty(step.WorkingDirectory, job.Defaults.Run.WorkingDirectory, wf.Defaults.Run.WorkingDirectory)
		if !unconditionalReleaseStep(step.If) ||
			continueOnErrorSet(step.ContinueOnError) ||
			!prepareReleaseGateShellAllowed(effShell) ||
			!isRootWorkingDirectory(effDir) {
			continue
		}
		lines := ciScriptLines(step.Run)
		if len(lines) == 0 {
			continue
		}
		stepTargets := make([]ciCrossOSVetTarget, 0, len(lines))
		allCleanVet := true
		for _, line := range lines {
			if len(stepTargets) == 0 && isCICrossOSVetFailFastPrologue(line) {
				continue
			}
			effEnv, ok := parseCICrossOSVetLine(line, step.Env)
			if !ok {
				allCleanVet = false
				break
			}
			stepTargets = append(stepTargets, ciCrossOSVetTarget{
				goos:       effEnv["GOOS"],
				goarch:     effEnv["GOARCH"],
				cgoEnabled: effEnv["CGO_ENABLED"],
			})
		}
		if !allCleanVet || len(stepTargets) == 0 {
			continue
		}
		for _, target := range stepTargets {
			matched[target] = true
		}
	}

	var missing []string
	for _, want := range ciBuildChecksRequiredCrossOSVetTargets {
		if !matched[want] {
			missing = append(missing, fmt.Sprintf("GOOS=%s GOARCH=%s CGO_ENABLED=%s go vet ./...", want.goos, want.goarch, want.cgoEnabled))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("ci.yml %s job missing unconditional cross-OS vet step(s) after %s: %s",
			ciBuildChecksJob, verifyGoToolchainStepName, strings.Join(missing, "; "))
	}
	return nil
}

func TestCIBuildChecksCrossOSVet(t *testing.T) {
	t.Parallel()

	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	if err := checkCIBuildChecksCrossOSVet(ci); err != nil {
		t.Fatalf("checkCIBuildChecksCrossOSVet(ci.yml): %v", err)
	}

	const syntheticCI = `name: CI
jobs:
  build-checks:
    name: build (checks)
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5
        with:
          go-version-file: go.mod
          cache: true
      - name: Verify Go toolchain
        shell: bash
        run: |
          set -euo pipefail
          go version
      - name: Vet (FreeBSD)
        run: GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...
      - name: Vet (Solaris)
        run: GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...
`
	if err := checkCIBuildChecksCrossOSVet(syntheticCI); err != nil {
		t.Fatalf("checkCIBuildChecksCrossOSVet(syntheticCI): %v", err)
	}

	isCheckoutStep := func(s *yaml.Node) bool {
		usesNode, ok := yamlMapLookup(s, "uses")
		return ok && strings.HasPrefix(strings.TrimSpace(usesNode.Value), "actions/checkout@")
	}
	isSetupGoStep := func(s *yaml.Node) bool {
		usesNode, ok := yamlMapLookup(s, "uses")
		return ok && strings.HasPrefix(strings.TrimSpace(usesNode.Value), "actions/setup-go@")
	}
	isVerifyGoStep := func(s *yaml.Node) bool {
		nameNode, ok := yamlMapLookup(s, "name")
		return ok && strings.TrimSpace(nameNode.Value) == verifyGoToolchainStepName
	}
	isFreeBSDVetStep := func(s *yaml.Node) bool {
		runNode, ok := yamlMapLookup(s, "run")
		return ok && strings.Contains(runNode.Value, "GOOS=freebsd")
	}
	isSolarisVetStep := func(s *yaml.Node) bool {
		runNode, ok := yamlMapLookup(s, "run")
		return ok && strings.Contains(runNode.Value, "GOOS=solaris")
	}
	onWorkflow := func(mutate func(t *testing.T, root *yaml.Node)) string {
		doc := parseWorkflowYAMLNode(t, syntheticCI)
		if len(doc.Content) == 0 {
			t.Fatal("empty synthetic workflow YAML document")
		}
		before, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatalf("marshaling baseline synthetic ci.yml: %v", err)
		}
		mutate(t, doc.Content[0])
		after, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatalf("marshaling mutated synthetic ci.yml: %v", err)
		}
		if string(after) == string(before) {
			t.Fatal("onWorkflow produced a no-op mutation")
		}
		return string(after)
	}
	onJob := func(mutate func(t *testing.T, n *yaml.Node)) string {
		return mutateCIJobYAML(t, syntheticCI, ciBuildChecksJob, mutate)
	}
	onStep := func(pred func(*yaml.Node) bool, mutate func(t *testing.T, s *yaml.Node)) string {
		return onJob(func(t *testing.T, n *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, n, ciBuildChecksJob, pred)
			mutate(t, step)
		})
	}
	editStepRun := func(pred func(*yaml.Node) bool, oldText, newText string) string {
		return onStep(pred, func(t *testing.T, s *yaml.Node) {
			yamlMutateStepRun(t, s, oldText, newText)
		})
	}
	dropStep := func(pred func(*yaml.Node) bool) string {
		return onJob(func(t *testing.T, n *yaml.Node) {
			steps, _, idx := yamlFindJobStep(t, n, ciBuildChecksJob, pred)
			steps.Content = slices.Delete(steps.Content, idx, idx+1)
		})
	}
	moveStepBefore := func(movePred, targetPred func(*yaml.Node) bool) string {
		return onJob(func(t *testing.T, n *yaml.Node) {
			steps, moved, moveIdx := yamlFindJobStep(t, n, ciBuildChecksJob, movePred)
			steps.Content = slices.Delete(steps.Content, moveIdx, moveIdx+1)
			_, _, targetIdx := yamlFindJobStep(t, n, ciBuildChecksJob, targetPred)
			steps.Content = slices.Insert(steps.Content, targetIdx, moved)
		})
	}

	mutants := []struct {
		name string
		ci   string
		want string
	}{
		{
			name: "missing_freebsd_step",
			ci:   dropStep(isFreeBSDVetStep),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "missing_solaris_step",
			ci:   dropStep(isSolarisVetStep),
			want: "GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_missing_cgo_disabled",
			ci:   editStepRun(isFreeBSDVetStep, "CGO_ENABLED=0 ", ""),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "solaris_cgo_enabled_one",
			ci:   editStepRun(isSolarisVetStep, "CGO_ENABLED=0", "CGO_ENABLED=1"),
			want: "GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_wrong_goarch",
			ci:   editStepRun(isFreeBSDVetStep, "GOARCH=amd64", "GOARCH=arm64"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "solaris_narrow_package",
			ci:   editStepRun(isSolarisVetStep, "./...", "./cmd/healthcheck"),
			want: "GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_commented_out",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "# GOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "solaris_swallows_failure_or_true",
			ci:   editStepRun(isSolarisVetStep, "./...", "./... || true"),
			want: "GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_plus_e_prefix",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set +e\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_plus_o_pipefail_prefix",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set +o pipefail\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_e_chained_command",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set -e; true\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_euo_pipefail_after_vet",
			ci:   editStepRun(isFreeBSDVetStep, "./...", "./...\nset -euo pipefail"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_only_prologue_no_vet",
			ci: onStep(isFreeBSDVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetStepRun(t, s, "set -euo pipefail")
			}),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_non_prologue_before_vet",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set -euo pipefail\necho hi\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_unrecognized_option",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set -e -o allexport\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_unknown_short_flag_en",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set -en\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_set_unknown_short_flag_x",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set -x\nGOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_dry_run_flag",
			ci:   editStepRun(isFreeBSDVetStep, "go vet ./...", "go vet -n ./..."),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "solaris_conditional_step",
			ci: onStep(isSolarisVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "if", "!!str", "github.event_name == 'push'")
			}),
			want: "GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_continue_on_error",
			ci: onStep(isFreeBSDVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
			}),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "solaris_non_root_workdir",
			ci: onStep(isSolarisVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "working-directory", "!!str", "tools")
			}),
			want: "GOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_disallowed_shell",
			ci: onStep(isFreeBSDVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "shell", "!!str", "sh")
			}),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_inline_goflags",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "GOFLAGS=-tags=none GOOS=freebsd"),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "freebsd_step_level_goflags",
			ci: onStep(isFreeBSDVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetEnvVarChecked(t, s, "GOFLAGS", "-tags=none")
			}),
			want: "GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "workflow_level_goos_forbidden",
			ci: onWorkflow(func(t *testing.T, root *yaml.Node) {
				yamlSetEnvVarChecked(t, root, "GOOS", "freebsd")
			}),
			want: "ci.yml workflow env must not set GOOS",
		},
		{
			name: "workflow_level_goarch_forbidden",
			ci: onWorkflow(func(t *testing.T, root *yaml.Node) {
				yamlSetEnvVarChecked(t, root, "GOARCH", "amd64")
			}),
			want: "ci.yml workflow env must not set GOARCH",
		},
		{
			name: "workflow_level_cgo_enabled_forbidden",
			ci: onWorkflow(func(t *testing.T, root *yaml.Node) {
				yamlSetEnvVarChecked(t, root, "CGO_ENABLED", "0")
			}),
			want: "ci.yml workflow env must not set CGO_ENABLED",
		},
		{
			name: "workflow_level_goflags_forbidden",
			ci: onWorkflow(func(t *testing.T, root *yaml.Node) {
				yamlSetEnvVarChecked(t, root, "GOFLAGS", "-tags=none")
			}),
			want: "ci.yml workflow env must not set GOFLAGS",
		},
		{
			name: "job_level_goos_forbidden",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetEnvVarChecked(t, n, "GOOS", "freebsd")
			}),
			want: "ci.yml build-checks job env must not set GOOS",
		},
		{
			name: "job_level_goarch_forbidden",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetEnvVarChecked(t, n, "GOARCH", "amd64")
			}),
			want: "ci.yml build-checks job env must not set GOARCH",
		},
		{
			name: "job_level_cgo_enabled_forbidden",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetEnvVarChecked(t, n, "CGO_ENABLED", "0")
			}),
			want: "ci.yml build-checks job env must not set CGO_ENABLED",
		},
		{
			name: "job_level_goflags_forbidden",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetEnvVarChecked(t, n, "GOFLAGS", "-tags=none")
			}),
			want: "ci.yml build-checks job env must not set GOFLAGS",
		},
		{
			name: "job_level_if_conditional",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetMapScalarChecked(t, n, "if", "!!str", "github.event_name == 'push'")
			}),
			want: "ci.yml build-checks job has conditional gate",
		},
		{
			name: "job_level_continue_on_error",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetMapScalarChecked(t, n, "continue-on-error", "!!bool", "true")
			}),
			want: "ci.yml build-checks job sets continue-on-error",
		},
		{
			name: "job_level_needs",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				yamlSetMapScalarChecked(t, n, "needs", "!!str", "lint")
			}),
			want: "ci.yml build-checks job must not declare needs",
		},
		{
			name: "job_level_strategy",
			ci: onJob(func(_ *testing.T, n *yaml.Node) {
				yamlSetMapValue(n, "strategy", &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fail-fast"},
						{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"},
					},
				})
			}),
			want: "ci.yml build-checks job must not declare a strategy",
		},
		{
			name: "vet_before_checkout",
			ci:   moveStepBefore(isFreeBSDVetStep, isCheckoutStep),
			want: "after Verify Go toolchain: GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "vet_before_setup_go",
			ci:   moveStepBefore(isFreeBSDVetStep, isSetupGoStep),
			want: "after Verify Go toolchain: GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "vet_before_verify_go_toolchain",
			ci:   moveStepBefore(isFreeBSDVetStep, isVerifyGoStep),
			want: "after Verify Go toolchain: GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...",
		},
		{
			name: "missing_checkout_step",
			ci:   dropStep(isCheckoutStep),
			want: "missing unconditional actions/checkout step",
		},
		{
			name: "missing_setup_go_step",
			ci:   dropStep(isSetupGoStep),
			want: "missing unconditional actions/setup-go step after actions/checkout",
		},
		{
			name: "missing_verify_go_toolchain_step",
			ci:   dropStep(isVerifyGoStep),
			want: "missing unconditional Verify Go toolchain step after actions/setup-go",
		},
		{
			name: "setup_go_before_checkout",
			ci:   moveStepBefore(isSetupGoStep, isCheckoutStep),
			want: "missing unconditional actions/setup-go step after actions/checkout",
		},
		{
			name: "verify_go_toolchain_before_setup_go",
			ci:   moveStepBefore(isVerifyGoStep, isSetupGoStep),
			want: "missing unconditional Verify Go toolchain step after actions/setup-go",
		},
		{
			name: "checkout_conditional",
			ci: onStep(isCheckoutStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "if", "!!str", "github.event_name == 'push'")
			}),
			want: "missing unconditional actions/checkout step",
		},
		{
			name: "checkout_continue_on_error",
			ci: onStep(isCheckoutStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
			}),
			want: "missing unconditional actions/checkout step",
		},
		{
			name: "setup_go_conditional",
			ci: onStep(isSetupGoStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "if", "!!str", "github.event_name == 'push'")
			}),
			want: "missing unconditional actions/setup-go step after actions/checkout",
		},
		{
			name: "setup_go_continue_on_error",
			ci: onStep(isSetupGoStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
			}),
			want: "missing unconditional actions/setup-go step after actions/checkout",
		},
		{
			name: "verify_go_toolchain_conditional",
			ci: onStep(isVerifyGoStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "if", "!!str", "github.event_name == 'push'")
			}),
			want: "missing unconditional Verify Go toolchain step after actions/setup-go",
		},
		{
			name: "verify_go_toolchain_continue_on_error",
			ci: onStep(isVerifyGoStep, func(t *testing.T, s *yaml.Node) {
				yamlSetMapScalarChecked(t, s, "continue-on-error", "!!bool", "true")
			}),
			want: "missing unconditional Verify Go toolchain step after actions/setup-go",
		},
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkCIBuildChecksCrossOSVet(tc.ci)
			if err == nil {
				t.Fatalf("checkCIBuildChecksCrossOSVet accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name string
		ci   string
	}{
		{
			name: "step_level_env",
			ci: onStep(isFreeBSDVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetEnvVarChecked(t, s, "GOOS", "freebsd")
				yamlSetEnvVarChecked(t, s, "GOARCH", "amd64")
				yamlSetEnvVarChecked(t, s, "CGO_ENABLED", "0")
				yamlSetStepRun(t, s, "go vet ./...")
			}),
		},
		{
			name: "combined_multiline_step_with_comment",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				steps, _, fIdx := yamlFindJobStep(t, n, ciBuildChecksJob, isFreeBSDVetStep)
				_, _, sIdx := yamlFindJobStep(t, n, ciBuildChecksJob, isSolarisVetStep)
				steps.Content[fIdx] = yamlRunStep(
					"Vet (FreeBSD and Solaris)",
					"# Guard Unix portability on FreeBSD and Solaris.\nGOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...\nGOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...\n",
				)
				if sIdx != fIdx {
					steps.Content = slices.Delete(steps.Content, sIdx, sIdx+1)
				}
			}),
		},
		{
			name: "set_euo_pipefail_prologue",
			ci: onJob(func(t *testing.T, n *yaml.Node) {
				steps, _, fIdx := yamlFindJobStep(t, n, ciBuildChecksJob, isFreeBSDVetStep)
				_, _, sIdx := yamlFindJobStep(t, n, ciBuildChecksJob, isSolarisVetStep)
				steps.Content[fIdx] = yamlRunStep(
					"Vet (FreeBSD and Solaris)",
					"set -euo pipefail\nGOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...\nGOOS=solaris GOARCH=amd64 CGO_ENABLED=0 go vet ./...\n",
				)
				if sIdx != fIdx {
					steps.Content = slices.Delete(steps.Content, sIdx, sIdx+1)
				}
			}),
		},
		{
			name: "separate_fail_fast_set_prologues",
			ci:   editStepRun(isFreeBSDVetStep, "GOOS=freebsd", "set -e\nset -u\nset -o pipefail\nGOOS=freebsd"),
		},
		{
			name: "step_level_env_with_set_euo_pipefail_prologue",
			ci: onStep(isSolarisVetStep, func(t *testing.T, s *yaml.Node) {
				yamlSetEnvVarChecked(t, s, "GOOS", "solaris")
				yamlSetEnvVarChecked(t, s, "GOARCH", "amd64")
				yamlSetEnvVarChecked(t, s, "CGO_ENABLED", "0")
				yamlSetStepRun(t, s, "set -euo pipefail\ngo vet ./...\n")
			}),
		},
	}

	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := checkCIBuildChecksCrossOSVet(tc.ci); err != nil {
				t.Fatalf("checkCIBuildChecksCrossOSVet rejected variant %q: %v", tc.name, err)
			}
		})
	}
}
