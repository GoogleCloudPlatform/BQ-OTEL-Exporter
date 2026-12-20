// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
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

const (
	apidiffCICheckStepName       = "Check exported root API compatibility"
	apidiffCanonicalV1TagSnippet = `LATEST_V1_TAG="$(git -c versionsort.suffix=- tag -l 'v1.*' --sort=-v:refname | LC_ALL=C awk '/^v1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ && !found { print; found = 1 }')"`
)

var (
	apidiffWorkflowSHAPinRE          = regexp.MustCompile(`^actions/[a-zA-Z0-9._-]+@[0-9a-f]{40}$`)
	apidiffBacktickTokenRE           = regexp.MustCompile("`([^`]+)`")
	apidiffExportedSingleIdentRE     = regexp.MustCompile(`^[A-Z][A-Za-z0-9_]*$`)
	apidiffExportedQualifiedMethodRE = regexp.MustCompile(`^([A-Z][A-Za-z0-9_]*)\.([A-Z][A-Za-z0-9_]*)$`)
)

type rootPackageExportAudit struct {
	funcs   []string
	types   []string
	methods map[string][]string
	values  []string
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
	methodSets := map[string]map[string]bool{}
	valueSet := map[string]bool{}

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
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					funcSet[d.Name.Name] = true
					continue
				}
				if len(d.Recv.List) > 0 {
					recvName := exportedReceiverTypeName(d.Recv.List[0].Type)
					if recvName != "" {
						if methodSets[recvName] == nil {
							methodSets[recvName] = map[string]bool{}
						}
						methodSets[recvName][d.Name.Name] = true
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							typeSet[s.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, ident := range s.Names {
							if ident.IsExported() {
								valueSet[ident.Name] = true
							}
						}
					}
				}
			}
		}
	}

	methods := make(map[string][]string, len(methodSets))
	for recv, mset := range methodSets {
		methods[recv] = slices.Sorted(maps.Keys(mset))
	}

	return rootPackageExportAudit{
		funcs:   slices.Sorted(maps.Keys(funcSet)),
		types:   slices.Sorted(maps.Keys(typeSet)),
		methods: methods,
		values:  slices.Sorted(maps.Keys(valueSet)),
	}
}

func exportedReceiverTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return exportedReceiverTypeName(e.X)
	case *ast.IndexExpr:
		return exportedReceiverTypeName(e.X)
	case *ast.IndexListExpr:
		return exportedReceiverTypeName(e.X)
	case *ast.Ident:
		if e.IsExported() {
			return e.Name
		}
	}
	return ""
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
	if jp := jobPerms.Jobs["apidiff"].Permissions; len(jp) > 0 {
		if len(jp) != 1 || jp["contents"] != "read" {
			return "", fmt.Errorf("ci.yml apidiff job permissions = %v, want unset or strictly {contents: read}", jp)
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
	case job.Strategy != nil:
		return "", fmt.Errorf("ci.yml apidiff job must not declare a strategy (%v)", job.Strategy)
	case job.TimeoutMin <= 0:
		return "", fmt.Errorf("ci.yml apidiff job timeout-minutes = %d, want positive timeout", job.TimeoutMin)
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
			if checkoutIdx >= 0 {
				return "", fmt.Errorf("ci.yml apidiff job must declare exactly one actions/checkout step")
			}
			checkoutIdx = i
			checkoutUses = uses
			checkoutStep = step
		case strings.HasPrefix(uses, "actions/setup-go@"):
			if setupGoIdx >= 0 {
				return "", fmt.Errorf("ci.yml apidiff job must declare exactly one actions/setup-go step")
			}
			setupGoIdx = i
			setupGoUses = uses
			setupGoStep = step
		case strings.TrimSpace(step.Name) == verifyGoToolchainStepName:
			if verifyGoIdx >= 0 {
				return "", fmt.Errorf("ci.yml apidiff job must declare exactly one %s step", verifyGoToolchainStepName)
			}
			verifyGoIdx = i
		case strings.TrimSpace(step.Name) == apidiffCICheckStepName:
			if checkIdx >= 0 {
				return "", fmt.Errorf("ci.yml apidiff job must declare exactly one %q step", apidiffCICheckStepName)
			}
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
	if strings.Contains(checkStep.Run, "| head") {
		return "", fmt.Errorf("ci.yml apidiff check step must not pipe tag list to head (risks SIGPIPE/prerelease leakage)")
	}
	for _, wantSubstr := range []string{
		apidiffCanonicalV1TagSnippet,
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

func findMarkdownHeadingBounds(doc, heading string, from int) (start, after int, ok bool) {
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(heading) + `[ \t]*\r?$`)
	loc := re.FindStringIndex(doc[from:])
	if loc == nil {
		return 0, 0, false
	}
	return from + loc[0], from + loc[1], true
}

func extractMarkdownSection(doc, startHeading, endHeading string) (string, error) {
	_, startAfter, ok := findMarkdownHeadingBounds(doc, startHeading, 0)
	if !ok {
		return "", fmt.Errorf("missing heading %q", startHeading)
	}
	endStart, _, ok := findMarkdownHeadingBounds(doc, endHeading, startAfter)
	if !ok {
		return "", fmt.Errorf("missing following heading %q after %q", endHeading, startHeading)
	}
	return doc[startAfter:endStart], nil
}

func extractBacktickTokens(text string) map[string]bool {
	tokens := map[string]bool{}
	for _, match := range apidiffBacktickTokenRE.FindAllStringSubmatch(text, -1) {
		tokens[match[1]] = true
	}
	return tokens
}

func normalizeMarkdownWhitespace(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

func checkPublicAPIAuditAndEmbedPolicy(contribMD, stagingMD string, live rootPackageExportAudit) error {
	if len(live.values) != 0 {
		return fmt.Errorf("root package has unexpected exported constants/variables %v; update audit policy", live.values)
	}

	apiSection, err := extractMarkdownSection(contribMD, "### Go module API and 0.x Collector embeds", "## Security and conduct")
	if err != nil {
		return fmt.Errorf("CONTRIBUTING.md: %w", err)
	}
	auditSection, err := extractMarkdownSection(apiSection, "#### Root-package exported symbol audit", "#### Upstream Collector pass-through boundary")
	if err != nil {
		return fmt.Errorf("CONTRIBUTING.md: %w", err)
	}

	apiSectionNorm := normalizeMarkdownWhitespace(apiSection)
	if strings.Contains(strings.ToLower(apiSectionNorm), "maintainer-aligned") {
		return fmt.Errorf("CONTRIBUTING.md must not claim checkapi strategy is already maintainer-aligned")
	}
	for _, want := range []string{
		"TimeoutSettings",
		"exporterhelper.TimeoutConfig",
		"QueueSettings",
		"configoptional.Optional[exporterhelper.QueueBatchConfig]",
		"BackOffConfig",
		"configretry.BackOffConfig",
		"EndpointConfig.TLS",
		"configtls.ClientConfig",
		"CredentialsConfig.JSON",
		"configopaque.String",
		"configtelemetry.Level",
		"./scripts/check_apidiff.sh",
		"apidiff",
		"treats imported named types as opaque",
		"v1.MINOR.PATCH",
		"add `apidiff` as a required status check in the `main` branch ruleset",
		"zero exported constants or package variables",
		"OpenTelemetry Collector `0.x` modules",
		"OpenTelemetry Collector `1.x` modules",
		"proposed `checkapi` strategy for upstream maintainer review",
		fmt.Sprintf("Functions (%d)", len(live.funcs)),
		fmt.Sprintf("Types (%d)", len(live.types)),
	} {
		if !strings.Contains(apiSectionNorm, want) {
			return fmt.Errorf("CONTRIBUTING.md Go API section missing %q", want)
		}
	}

	auditTokens := extractBacktickTokens(auditSection)
	liveFuncsTypes := map[string]bool{}
	for _, fn := range live.funcs {
		liveFuncsTypes[fn] = true
		if !auditTokens[fn] {
			return fmt.Errorf("CONTRIBUTING.md root API audit missing backticked live exported function %q", fn)
		}
	}
	for _, tp := range live.types {
		liveFuncsTypes[tp] = true
		if !auditTokens[tp] {
			return fmt.Errorf("CONTRIBUTING.md root API audit missing backticked live exported type %q", tp)
		}
	}
	liveMethods := map[string]bool{}
	for recv, methodList := range live.methods {
		for _, m := range methodList {
			qual := recv + "." + m
			liveMethods[qual] = true
			if !auditTokens[qual] {
				return fmt.Errorf("CONTRIBUTING.md root API audit missing backticked live exported method %q", qual)
			}
		}
	}
	// Reverse checks: every backticked exported Go identifier or Type.Method in the audit section must exist in root AST.
	for _, tok := range slices.Sorted(maps.Keys(auditTokens)) {
		if apidiffExportedSingleIdentRE.MatchString(tok) && !liveFuncsTypes[tok] {
			return fmt.Errorf("CONTRIBUTING.md root API audit lists %q which is not an exported root-package function or type", tok)
		}
		if apidiffExportedQualifiedMethodRE.MatchString(tok) && !liveMethods[tok] {
			return fmt.Errorf("CONTRIBUTING.md root API audit lists %q which is not a live exported method", tok)
		}
	}

	stagingMDNorm := normalizeMarkdownWhitespace(stagingMD)
	if strings.Contains(strings.ToLower(stagingMDNorm), "maintainer-aligned") {
		return fmt.Errorf("docs/upstream/contrib-pr-staging.md must not claim checkapi strategy is already maintainer-aligned")
	}
	for _, want := range []string{
		"type Config = bqotel.Config",
		"component_api: true",
		"component_api_strict: true",
		"mapstructure:\",squash\"",
		"TimeoutSettings",
		"QueueSettings",
		"BackOffConfig",
		"Proposed strategy for upstream maintainer review",
		"changes the component YAML configuration shape",
	} {
		if !strings.Contains(stagingMDNorm, want) {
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
			name: "missing_timeout_minutes",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "timeout-minutes", "!!int", "0")
			}),
			want: "want positive timeout",
		},
		{
			name: "non_nil_strategy",
			yaml: onAPIDiff(func(_ *testing.T, jobNode *yaml.Node) {
				yamlSetMapValue(jobNode, "strategy", &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fail-fast"},
						{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"},
					},
				})
			}),
			want: "must not declare a strategy",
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
			name: "job_extra_read_permission_escalated",
			yaml: onAPIDiff(func(_ *testing.T, jobNode *yaml.Node) {
				yamlSetMapValue(jobNode, "permissions", &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "contents"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "read"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "packages"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "read"},
					},
				})
			}),
			want: "want unset or strictly {contents: read}",
		},
		{
			name: "duplicate_checkout_step",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				steps := yamlMustMapValue(t, jobNode, "steps")
				steps.Content = append(steps.Content, &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "uses"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "actions/checkout@v7"},
					},
				})
			}),
			want: "must declare exactly one actions/checkout step",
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
		{
			name: "unfiltered_v1_tag_head_n_1",
			yaml: onAPIDiff(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "apidiff", isAPIDiffCheckStepNode)
				yamlSetStepRun(t, step, strings.ReplaceAll(checkScript, apidiffCanonicalV1TagSnippet, `LATEST_V1_TAG="$(git tag -l 'v1.*' --sort=-v:refname | head -n 1)"`))
			}),
			want: "must not pipe tag list to head",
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
		requirePOSIXTool(t, "awk")

		runWorkflowSnippet := func(t *testing.T, stubExit int, tags ...string) ([]string, int) {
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
			stubCheck := "#!/usr/bin/env bash\nset -euo pipefail\nfor arg in \"$@\"; do\n  printf '%s\\n' \"${arg}\" >> " + posixSingleQuote(recordedArgs) + "\ndone\nexit \"${STUB_EXIT:-0}\"\n"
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
			cmd.Env = cleanBashEnv(fmt.Sprintf("STUB_EXIT=%d", stubExit))
			out, err := cmd.CombinedOutput()
			failIfBoundedCommandTimedOut(ctx, t, "ci apidiff live snippet", err, out)
			exitCode := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("live workflow snippet failed with non-exit error: %v\noutput:\n%s", err, out)
				}
				exitCode = exitErr.ExitCode()
			}
			got, readErr := os.ReadFile(recordedArgs)
			if readErr != nil {
				t.Fatalf("read recorded args: %v", readErr)
			}
			trimmed := strings.TrimRight(string(got), "\r\n")
			if trimmed == "" {
				return nil, exitCode
			}
			return strings.Split(trimmed, "\n"), exitCode
		}

		cases := []struct {
			name     string
			tags     []string
			stubExit int
			wantArgs []string
			wantExit int
		}{
			{
				name:     "pre_v1_only",
				tags:     []string{"v0.1.0", "v0.2.0"},
				wantArgs: []string{"--baseline", "HEAD"},
			},
			{
				name:     "pre_v1_with_rc",
				tags:     []string{"v0.2.0", "v1.0.0-rc.1"},
				wantArgs: []string{"--baseline", "HEAD"},
			},
			{
				name:     "v1_0_0_beats_rc",
				tags:     []string{"v1.0.0-rc.1", "v1.0.0"},
				wantArgs: []string{"--baseline", "v1.0.0"},
			},
			{
				name:     "ignores_higher_v1_rc",
				tags:     []string{"v1.0.0", "v1.1.0-rc.1"},
				wantArgs: []string{"--baseline", "v1.0.0"},
			},
			{
				name:     "ignores_build_metadata",
				tags:     []string{"v1.0.0", "v1.3.0+meta"},
				wantArgs: []string{"--baseline", "v1.0.0"},
			},
			{
				name:     "numeric_minor_sorting",
				tags:     []string{"v1.0.0", "v1.9.0", "v1.10.0", "v1.10.0-rc.1"},
				wantArgs: []string{"--baseline", "v1.10.0"},
			},
			{
				name:     "v1_tag_branch_propagates_nonzero_exit",
				tags:     []string{"v1.0.0"},
				stubExit: 7,
				wantArgs: []string{"--baseline", "v1.0.0"},
				wantExit: 7,
			},
			{
				name:     "head_branch_propagates_nonzero_exit",
				tags:     []string{"v0.2.0"},
				stubExit: 7,
				wantArgs: []string{"--baseline", "HEAD"},
				wantExit: 7,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotArgs, gotExit := runWorkflowSnippet(t, tc.stubExit, tc.tags...)
				if gotExit != tc.wantExit {
					t.Fatalf("tags %v stubExit=%d exited %d, want %d", tc.tags, tc.stubExit, gotExit, tc.wantExit)
				}
				if !slices.Equal(gotArgs, tc.wantArgs) {
					t.Errorf("tags %v invoked check_apidiff.sh with args %q, want %q", tc.tags, gotArgs, tc.wantArgs)
				}
			})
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
		live      rootPackageExportAudit
		want      string
	}{
		{
			name:      "missing_timeout_settings",
			contribMD: strings.ReplaceAll(contribMD, "TimeoutSettings", "RedactedField"),
			stagingMD: stagingMD,
			live:      live,
			want:      `missing "TimeoutSettings"`,
		},
		{
			name:      "missing_queue_settings",
			contribMD: strings.ReplaceAll(contribMD, "QueueSettings", "RedactedField"),
			stagingMD: stagingMD,
			live:      live,
			want:      `missing "QueueSettings"`,
		},
		{
			name:      "missing_live_exported_func",
			contribMD: strings.ReplaceAll(contribMD, live.funcs[0], "removed_func"),
			stagingMD: stagingMD,
			live:      live,
			want:      "missing backticked live exported function",
		},
		{
			name:      "missing_live_exported_type",
			contribMD: strings.ReplaceAll(contribMD, "`WriteConfig`", "`write_config_removed`"),
			stagingMD: stagingMD,
			live:      live,
			want:      "missing backticked live exported type",
		},
		{
			name:      "missing_live_exported_method",
			contribMD: strings.ReplaceAll(contribMD, "`Config.Validate`", "validate_removed"),
			stagingMD: stagingMD,
			live:      live,
			want:      "Config.Validate",
		},
		{
			name:      "missing_endpoint_has_tls_method",
			contribMD: strings.ReplaceAll(contribMD, "`EndpointConfig.HasTLSConfig`", "has_tls_removed"),
			stagingMD: stagingMD,
			live:      live,
			want:      "EndpointConfig.HasTLSConfig",
		},
		{
			name:      "wrong_method_receiver",
			contribMD: strings.ReplaceAll(contribMD, "`EndpointConfig.HasTLSConfig`", "`Config.HasTLSConfig`"),
			stagingMD: stagingMD,
			live:      live,
			want:      "EndpointConfig.HasTLSConfig",
		},
		{
			name:      "missing_configtls_passthrough",
			contribMD: strings.ReplaceAll(contribMD, "configtls.ClientConfig", "redacted.ClientConfig"),
			stagingMD: stagingMD,
			live:      live,
			want:      "configtls.ClientConfig",
		},
		{
			name:      "missing_configopaque_passthrough",
			contribMD: strings.ReplaceAll(contribMD, "configopaque.String", "redacted.String"),
			stagingMD: stagingMD,
			live:      live,
			want:      "configopaque.String",
		},
		{
			name:      "stale_symbol_in_audit",
			contribMD: strings.Replace(contribMD, "`WriteConfig`.", "`WriteConfig`, and `ObsoleteExportedType`.", 1),
			stagingMD: stagingMD,
			live:      live,
			want:      "not an exported root-package function or type",
		},
		{
			name:      "unexpected_exported_const_or_var",
			contribMD: contribMD,
			stagingMD: stagingMD,
			live: rootPackageExportAudit{
				funcs:   live.funcs,
				types:   live.types,
				methods: live.methods,
				values:  []string{"UnexpectedExportedVar"},
			},
			want: "unexpected exported constants/variables",
		},
		{
			name:      "missing_checkapi_strict_in_staging",
			contribMD: contribMD,
			stagingMD: strings.ReplaceAll(stagingMD, "component_api_strict: true", "component_api_other"),
			live:      live,
			want:      "component_api_strict: true",
		},
		{
			name:      "maintainer_aligned_overclaim_in_staging",
			contribMD: contribMD,
			stagingMD: strings.ReplaceAll(stagingMD, "Proposed strategy for upstream maintainer review", "Maintainer-aligned strategy"),
			live:      live,
			want:      "already maintainer-aligned",
		},
	}

	for _, tc := range mutants {
		t.Run("mutant/"+tc.name, func(t *testing.T) {
			if err := checkPublicAPIAuditAndEmbedPolicy(tc.contribMD, tc.stagingMD, tc.live); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %s err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}
