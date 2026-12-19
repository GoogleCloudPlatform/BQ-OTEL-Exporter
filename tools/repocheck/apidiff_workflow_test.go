// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const apidiffCICheckStepName = "Check exported root API compatibility"

var apidiffWorkflowSHAPinRE = regexp.MustCompile(`^actions/[a-zA-Z0-9._-]+@[0-9a-f]{40}$`)

type rootPackageExportAudit struct {
	funcs []string
	types []string
}

func collectLiveRootPackageExports(t *testing.T, repoRoot string) rootPackageExportAudit {
	t.Helper()
	entries, err := os.ReadDir(repoRoot)
	if err != nil {
		t.Fatalf("read repo root %s: %v", repoRoot, err)
	}
	fset := token.NewFileSet()
	funcSet := map[string]bool{}
	typeSet := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(repoRoot, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					funcSet[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.IsExported() {
						typeSet[ts.Name.Name] = true
					}
				}
			}
		}
	}
	return rootPackageExportAudit{
		funcs: slices.Sorted(func(yield func(string) bool) {
			for k := range funcSet {
				if !yield(k) {
					return
				}
			}
		}),
		types: slices.Sorted(func(yield func(string) bool) {
			for k := range typeSet {
				if !yield(k) {
					return
				}
			}
		}),
	}
}

func checkCIAPIDiffJob(ciYAML string) (string, error) {
	var wf struct {
		Permissions map[string]string             `yaml:"permissions"`
		Jobs        map[string]ciBuildWorkflowJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return "", fmt.Errorf("unmarshaling .github/workflows/ci.yml: %w", err)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		return "", fmt.Errorf("ci.yml permissions = %v, want strictly {contents: read}", wf.Permissions)
	}

	// Parse job-level permissions separately because ciBuildWorkflowJob omits Permissions.
	var jobPerms struct {
		Jobs map[string]struct {
			Permissions map[string]string `yaml:"permissions"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &jobPerms); err != nil {
		return "", fmt.Errorf("unmarshaling ci.yml job permissions: %w", err)
	}
	for scope, level := range jobPerms.Jobs["apidiff"].Permissions {
		if level != "read" && level != "none" {
			return "", fmt.Errorf("ci.yml apidiff job grants non-read permission %s: %s", scope, level)
		}
	}

	job, ok := wf.Jobs["apidiff"]
	if !ok {
		return "", fmt.Errorf("ci.yml is missing the apidiff job")
	}
	switch {
	case !unconditionalReleaseStep(job.If):
		return "", fmt.Errorf("ci.yml apidiff job has conditional gate: %v", job.If)
	case continueOnErrorSet(job.ContinueOnError):
		return "", fmt.Errorf("ci.yml apidiff job sets continue-on-error: %v", job.ContinueOnError)
	case job.Needs != nil:
		return "", fmt.Errorf("ci.yml apidiff job must not declare needs (%v)", job.Needs)
	case !prepareReleaseGateShellAllowed(job.Defaults.Run.Shell):
		return "", fmt.Errorf("ci.yml apidiff job defaults.run.shell = %q, want bash or unset", job.Defaults.Run.Shell)
	case !isRootWorkingDirectory(job.Defaults.Run.WorkingDirectory):
		return "", fmt.Errorf("ci.yml apidiff job defaults.run.working-directory = %q, want root", job.Defaults.Run.WorkingDirectory)
	}
	if _, hasGOFLAGS := job.Env["GOFLAGS"]; hasGOFLAGS {
		return "", fmt.Errorf("ci.yml apidiff job must not set GOFLAGS")
	}

	checkoutIdx := -1
	setupGoIdx := -1
	verifyGoIdx := -1
	checkIdx := -1
	var checkoutUses, setupGoUses string
	var checkoutStep, setupGoStep, checkStep ciWorkflowStep

	for i, step := range job.Steps {
		uses := strings.TrimSpace(step.Uses)
		switch {
		case strings.HasPrefix(uses, "actions/checkout@"):
			checkoutIdx = i
			checkoutUses = uses
			checkoutStep = step
		case strings.HasPrefix(uses, "actions/setup-go@"):
			setupGoIdx = i
			setupGoUses = uses
			setupGoStep = step
		case strings.TrimSpace(step.Name) == verifyGoToolchainStepName:
			verifyGoIdx = i
		case strings.TrimSpace(step.Name) == apidiffCICheckStepName:
			checkIdx = i
			checkStep = step
		}
	}

	if checkoutIdx < 0 {
		return "", fmt.Errorf("ci.yml apidiff job missing actions/checkout step")
	}
	if !apidiffWorkflowSHAPinRE.MatchString(checkoutUses) {
		return "", fmt.Errorf("ci.yml apidiff checkout uses %q, want full 40-char SHA pin", checkoutUses)
	}
	fetchDepth, hasDepth := checkoutStep.With["fetch-depth"].(int)
	if !hasDepth || fetchDepth != 0 {
		return "", fmt.Errorf("ci.yml apidiff checkout fetch-depth = %v, want 0 so v1.* tags and baseline commits are fetched", checkoutStep.With["fetch-depth"])
	}

	if setupGoIdx < 0 || setupGoIdx <= checkoutIdx {
		return "", fmt.Errorf("ci.yml apidiff job missing actions/setup-go after checkout")
	}
	if !apidiffWorkflowSHAPinRE.MatchString(setupGoUses) {
		return "", fmt.Errorf("ci.yml apidiff setup-go uses %q, want full 40-char SHA pin", setupGoUses)
	}
	if got := fmt.Sprint(setupGoStep.With["go-version-file"]); !isRootGoModPath(got) {
		return "", fmt.Errorf("ci.yml apidiff setup-go go-version-file = %v, want go.mod", setupGoStep.With["go-version-file"])
	}
	if verifyGoIdx != setupGoIdx+1 {
		return "", fmt.Errorf("ci.yml apidiff job must run %s immediately after actions/setup-go", verifyGoToolchainStepName)
	}

	if checkIdx < 0 || checkIdx <= verifyGoIdx {
		return "", fmt.Errorf("ci.yml apidiff job missing %q step after %s", apidiffCICheckStepName, verifyGoToolchainStepName)
	}
	if !unconditionalReleaseStep(checkStep.If) {
		return "", fmt.Errorf("ci.yml apidiff check step has conditional gate: %v", checkStep.If)
	}
	if continueOnErrorSet(checkStep.ContinueOnError) {
		return "", fmt.Errorf("ci.yml apidiff check step sets continue-on-error: %v", checkStep.ContinueOnError)
	}
	if !prepareReleaseGateShellAllowed(checkStep.Shell) {
		return "", fmt.Errorf("ci.yml apidiff check step shell = %q, want bash or unset", checkStep.Shell)
	}
	if !strings.Contains(checkStep.Run, "set -euo pipefail") {
		return "", fmt.Errorf("ci.yml apidiff check step must enable set -euo pipefail")
	}
	for _, wantSubstr := range []string{
		"git tag -l 'v1.*' --sort=-v:refname",
		"./scripts/check_apidiff.sh --baseline \"${LATEST_V1_TAG}\"",
		"./scripts/check_apidiff.sh --baseline HEAD",
	} {
		if !strings.Contains(checkStep.Run, wantSubstr) {
			return "", fmt.Errorf("ci.yml apidiff check step missing %q", wantSubstr)
		}
	}

	// Ensure checkout/setup-go SHAs match sibling jobs in ci.yml.
	if lintJob, ok := wf.Jobs["lint"]; ok {
		for _, s := range lintJob.Steps {
			if strings.HasPrefix(s.Uses, "actions/checkout@") && strings.TrimSpace(s.Uses) != checkoutUses {
				return "", fmt.Errorf("ci.yml apidiff checkout uses %q, want %q matching lint job", checkoutUses, s.Uses)
			}
			if strings.HasPrefix(s.Uses, "actions/setup-go@") && strings.TrimSpace(s.Uses) != setupGoUses {
				return "", fmt.Errorf("ci.yml apidiff setup-go uses %q, want %q matching lint job", setupGoUses, s.Uses)
			}
		}
	}

	return checkStep.Run, nil
}

func isAPIDiffCheckStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	name, ok := yamlMapLookup(step, "name")
	return ok && name != nil && strings.TrimSpace(name.Value) == apidiffCICheckStepName
}

func isCheckoutStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	uses, ok := yamlMapLookup(step, "uses")
	return ok && uses != nil && strings.HasPrefix(uses.Value, "actions/checkout@")
}

func checkPublicAPIAuditAndEmbedPolicy(contribMD, stagingMD string, live rootPackageExportAudit) error {
	for _, want := range []string{
		"TimeoutSettings",
		"exporterhelper.TimeoutConfig",
		"QueueSettings",
		"configoptional.Optional[exporterhelper.QueueBatchConfig]",
		"BackOffConfig",
		"configretry.BackOffConfig",
		"configtelemetry.Level",
		"./scripts/check_apidiff.sh",
		"apidiff",
	} {
		if !strings.Contains(contribMD, want) {
			return fmt.Errorf("CONTRIBUTING.md missing %q in Go API & 0.x embed compatibility section", want)
		}
	}
	for _, fn := range live.funcs {
		if !strings.Contains(contribMD, fn) {
			return fmt.Errorf("CONTRIBUTING.md root API audit missing live exported function %q", fn)
		}
	}
	for _, tp := range live.types {
		if !strings.Contains(contribMD, tp) {
			return fmt.Errorf("CONTRIBUTING.md root API audit missing live exported type %q", tp)
		}
	}
	for _, wantMethod := range []string{"Unmarshal", "Validate", "ValidateForContract"} {
		if !strings.Contains(contribMD, wantMethod) {
			return fmt.Errorf("CONTRIBUTING.md root API audit missing Config method %q", wantMethod)
		}
	}

	for _, want := range []string{
		"type Config = bqotel.Config",
		"component_api: true",
		"component_api_strict: true",
		"mapstructure:\",squash\"",
		"TimeoutSettings",
		"QueueSettings",
		"BackOffConfig",
	} {
		if !strings.Contains(stagingMD, want) {
			return fmt.Errorf("docs/upstream/contrib-pr-staging.md missing %q in checkapi / 0.x embed policy", want)
		}
	}
	return nil
}

func TestAPIDiffCIWorkflowContract(t *testing.T) {
	ciRaw := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	checkScript, err := checkCIAPIDiffJob(ciRaw)
	if err != nil {
		t.Fatal(err)
	}

	onAPIDiff := func(mutate func(t *testing.T, jobNode *yaml.Node)) string {
		return mutateCIJobYAML(t, ciRaw, "apidiff", mutate)
	}
	mutants := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "missing_apidiff_job",
			yaml: mutateWorkflowRootYAML(t, ciRaw, func(_ *testing.T, root *yaml.Node) {
				jobs := yamlMustMapValue(t, root, "jobs")
				yamlDeleteMapKey(jobs, "apidiff")
			}),
			want: "missing the apidiff job",
		},
		{
			name: "shallow_checkout_fetch_depth_1",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "apidiff", isCheckoutStepNode)
				withNode := yamlEnsureMapKey(step, "with")
				yamlSetMapScalarChecked(t, withNode, "fetch-depth", "!!int", "1")
			}),
			want: "fetch-depth = 1, want 0",
		},
		{
			name: "floating_checkout_tag",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "apidiff", isCheckoutStepNode)
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/checkout@v7")
			}),
			want: "want full 40-char SHA pin",
		},
		{
			name: "job_conditional_if_false",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "if", "!!str", "false")
			}),
			want: "has conditional gate",
		},
		{
			name: "step_continue_on_error_true",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "apidiff", isAPIDiffCheckStepNode)
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "sets continue-on-error",
		},
		{
			name: "write_permissions_escalated",
			yaml: mutateWorkflowRootYAML(t, ciRaw, func(t *testing.T, root *yaml.Node) {
				perms := yamlMustMapValue(t, root, "permissions")
				yamlSetMapScalarChecked(t, perms, "contents", "!!str", "write")
			}),
			want: "want strictly {contents: read}",
		},
		{
			name: "missing_head_pre_v1_fallback",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "apidiff", isAPIDiffCheckStepNode)
				yamlSetStepRun(t, step, strings.ReplaceAll(checkScript, "--baseline HEAD", "--baseline v0.1.0"))
			}),
			want: "--baseline HEAD",
		},
		{
			name: "missing_v1_tag_enforcement",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "apidiff", isAPIDiffCheckStepNode)
				yamlSetStepRun(t, step, strings.ReplaceAll(checkScript, `"${LATEST_V1_TAG}"`, `"HEAD"`))
			}),
			want: `${LATEST_V1_TAG}`,
		},
	}

	for _, tc := range mutants {
		t.Run("mutant/"+tc.name, func(t *testing.T) {
			if _, err := checkCIAPIDiffJob(tc.yaml); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %s err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}

	t.Run("live_step_tag_detection_pre_v1_and_v1_tagged", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX workflow shell execution test skipped on Windows")
		}
		requirePOSIXTool(t, "bash")
		requirePOSIXTool(t, "git")

		runWorkflowSnippet := func(t *testing.T, tags ...string) string {
			t.Helper()
			repo := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("ok\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			recordedArgs := filepath.Join(t.TempDir(), "apidiff_args.txt")
			scriptsDir := filepath.Join(repo, "scripts")
			if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
				t.Fatal(err)
			}
			stubCheck := "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' \"$*\" > " + posixSingleQuote(recordedArgs) + "\n"
			if err := os.WriteFile(filepath.Join(scriptsDir, "check_apidiff.sh"), []byte(stubCheck), 0o755); err != nil {
				t.Fatal(err)
			}

			runGitInDir(t, repo, "init", "-q")
			runGitInDir(t, repo, "add", ".")
			runGitInDir(t, repo, "commit", "-q", "-m", "init")
			for _, tag := range tags {
				runGitInDir(t, repo, "tag", tag)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := newBoundedBashCommand(ctx, "-c", checkScript)
			cmd.Dir = repo
			cmd.Env = cleanBashEnv()
			out, err := cmd.CombinedOutput()
			failIfBoundedCommandTimedOut(ctx, t, "ci apidiff live snippet", err, out)
			if err != nil {
				t.Fatalf("live workflow snippet failed: %v\noutput:\n%s", err, out)
			}
			got, readErr := os.ReadFile(recordedArgs)
			if readErr != nil {
				t.Fatalf("read recorded args: %v", readErr)
			}
			return strings.TrimSpace(string(got))
		}

		if got := runWorkflowSnippet(t, "v0.1.0", "v0.2.0"); got != "--baseline HEAD" {
			t.Errorf("pre-v1 repo invoked check_apidiff.sh with %q, want %q", got, "--baseline HEAD")
		}
		if got := runWorkflowSnippet(t, "v0.2.0", "v1.0.0", "v1.2.3"); got != "--baseline v1.2.3" {
			t.Errorf("v1-tagged repo invoked check_apidiff.sh with %q, want %q", got, "--baseline v1.2.3")
		}
	})
}

func TestPublicAPIAuditAndEmbedPolicyDocs(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	live := collectLiveRootPackageExports(t, repoRoot)
	contribMD := testsupport.ReadRepoText(t, "CONTRIBUTING.md")
	stagingMD := testsupport.ReadRepoText(t, "docs/upstream/contrib-pr-staging.md")

	if err := checkPublicAPIAuditAndEmbedPolicy(contribMD, stagingMD, live); err != nil {
		t.Fatal(err)
	}

	mutants := []struct {
		name      string
		contribMD string
		stagingMD string
		want      string
	}{
		{
			name:      "missing_timeout_settings",
			contribMD: strings.ReplaceAll(contribMD, "TimeoutSettings", "RedactedField"),
			stagingMD: stagingMD,
			want:      `missing "TimeoutSettings"`,
		},
		{
			name:      "missing_queue_settings",
			contribMD: strings.ReplaceAll(contribMD, "QueueSettings", "RedactedField"),
			stagingMD: stagingMD,
			want:      `missing "QueueSettings"`,
		},
		{
			name:      "missing_live_exported_func",
			contribMD: strings.ReplaceAll(contribMD, live.funcs[0], "RemovedFunc"),
			stagingMD: stagingMD,
			want:      live.funcs[0],
		},
		{
			name:      "missing_checkapi_strict_in_staging",
			contribMD: contribMD,
			stagingMD: strings.ReplaceAll(stagingMD, "component_api_strict: true", "component_api_other"),
			want:      "component_api_strict: true",
		},
	}

	for _, tc := range mutants {
		t.Run("mutant/"+tc.name, func(t *testing.T) {
			if err := checkPublicAPIAuditAndEmbedPolicy(tc.contribMD, tc.stagingMD, live); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %s err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}
