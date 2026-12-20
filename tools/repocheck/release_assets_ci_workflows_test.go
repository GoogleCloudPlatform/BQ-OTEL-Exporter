// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// TestCIWorkflowRequiresGawkInDesignatedBuildRun verifies that ci.yml sets
// REPOCHECK_REQUIRE_GAWK=1 on at least one unconditional, default-shell test
// step of the Linux build-repocheck job executing an unmasked go test over
// ./... or ./tools/repocheck so GNU-only AWK parity cases cannot quietly skip
// in CI.
func TestCIWorkflowRequiresGawkInDesignatedBuildRun(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	if err := checkCIWorkflowRequiresGawk(ci); err != nil {
		t.Fatal(err)
	}

	baseDoc := parseWorkflowYAMLNode(t, ci)

	qualifyingBuildTestStep := func(step *yaml.Node) bool {
		if uses, ok := yamlMapLookup(step, "uses"); ok && uses.Value != "" {
			return false
		}
		envNode, ok := yamlMapLookup(step, "env")
		if !ok {
			return false
		}
		gawkVal, ok := yamlMapLookup(envNode, requireGawkEnv)
		if !ok || gawkVal.Value != "1" {
			return false
		}
		runNode, ok := yamlMapLookup(step, "run")
		return ok && checkCIBuildStepRunsGawkTests(runNode.Value) == nil
	}

	verifyGawkStepPred := func(step *yaml.Node) bool {
		nameNode, ok := yamlMapLookup(step, "name")
		return ok && strings.TrimSpace(nameNode.Value) == "Verify GNU Awk"
	}

	marshalDoc := func(t *testing.T, doc *yaml.Node) string {
		t.Helper()
		out, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	stripRequireGawkFromBuild := func(t *testing.T, srcDoc *yaml.Node) string {
		t.Helper()
		doc := cloneYAMLNode(srcDoc)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
		steps := yamlMustMapValue(t, buildJob, "steps")
		removed := 0
		for _, step := range steps.Content {
			if !qualifyingBuildTestStep(step) {
				continue
			}
			envNode := yamlMustMapValue(t, step, "env")
			if yamlDeleteMapKey(envNode, requireGawkEnv) {
				removed++
			}
		}
		if removed == 0 {
			t.Fatal("test setup error: build-repocheck job had no qualifying step with REPOCHECK_REQUIRE_GAWK=1")
		}
		return marshalDoc(t, doc)
	}

	if err := checkCIWorkflowRequiresGawk(stripRequireGawkFromBuild(t, baseDoc)); err == nil {
		t.Fatal("checkCIWorkflowRequiresGawk accepted ci.yml without REPOCHECK_REQUIRE_GAWK=1")
	}

	mutateAllQualifyingTestSteps := func(t *testing.T, srcDoc *yaml.Node, fn func(*testing.T, *yaml.Node)) string {
		t.Helper()
		doc := cloneYAMLNode(srcDoc)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
		steps := yamlMustMapValue(t, buildJob, "steps")
		matched := 0
		for _, step := range steps.Content {
			if !qualifyingBuildTestStep(step) {
				continue
			}
			fn(t, step)
			matched++
		}
		if matched == 0 {
			t.Fatal("test setup error: build-repocheck job had no qualifying Test step")
		}
		return marshalDoc(t, doc)
	}

	mutateTestStepRunOn := func(t *testing.T, srcDoc *yaml.Node, newRun string) string {
		t.Helper()
		return mutateAllQualifyingTestSteps(t, srcDoc, func(_ *testing.T, step *yaml.Node) {
			yamlSetMapScalar(step, "run", "!!str", newRun)
		})
	}

	addTestStepEnvOn := func(t *testing.T, srcDoc *yaml.Node, key, val string) string {
		t.Helper()
		return mutateAllQualifyingTestSteps(t, srcDoc, func(t *testing.T, step *yaml.Node) {
			envNode := yamlMustMapValue(t, step, "env")
			yamlSetMapScalar(envNode, key, "!!str", val)
		})
	}

	negativeCasesOnDoc := func(srcDoc *yaml.Node) []struct {
		name          string
		wantValidYAML bool
		wantErrSubstr string
		mutate        func(t *testing.T) string
	} {
		return []struct {
			name          string
			wantValidYAML bool
			wantErrSubstr string
			mutate        func(t *testing.T) string
		}{
			{
				name: "missing Verify GNU Awk step",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					steps, _, idx := yamlFindStep(t, buildJob, verifyGawkStepPred)
					steps.Content = append(steps.Content[:idx], steps.Content[idx+1:]...)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk placed after Test",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					steps, gawkStep, idx := yamlFindStep(t, buildJob, verifyGawkStepPred)
					steps.Content = append(steps.Content[:idx], steps.Content[idx+1:]...)
					steps.Content = append(steps.Content, gawkStep)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk if false",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "if", "!!bool", "false")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk continue-on-error true",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "continue-on-error", "!!bool", "true")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk shell pwsh",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "shell", "!!str", "pwsh")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk env overrides PATH",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "PATH", "!!str", "/tmp")
					yamlSetMapValue(step, "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk masks failure with || true",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "run", "!!str", "gawk --version || true")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "jobs.build-repocheck.if false",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					yamlSetMapScalar(buildJob, "if", "!!bool", "false")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "jobs.build-repocheck.continue-on-error true",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					yamlSetMapScalar(buildJob, "continue-on-error", "!!bool", "true")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Test step continue-on-error true",
				mutate: func(t *testing.T) string {
					return mutateAllQualifyingTestSteps(t, srcDoc, func(_ *testing.T, step *yaml.Node) {
						yamlSetMapScalar(step, "continue-on-error", "!!bool", "true")
					})
				},
			},
			{
				name: "Test step shell pwsh",
				mutate: func(t *testing.T) string {
					return mutateAllQualifyingTestSteps(t, srcDoc, func(_ *testing.T, step *yaml.Node) {
						yamlSetMapScalar(step, "shell", "!!str", "pwsh")
					})
				},
			},
			{
				name: "Test step working-directory internal",
				mutate: func(t *testing.T) string {
					return mutateAllQualifyingTestSteps(t, srcDoc, func(_ *testing.T, step *yaml.Node) {
						yamlSetMapScalar(step, "working-directory", "!!str", "internal")
					})
				},
			},
			{
				name: "jobs.build-repocheck.defaults shell pwsh",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					runDef := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(runDef, "shell", "!!str", "pwsh")
					defaults := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapValue(defaults, "run", runDef)
					yamlSetMapValue(buildJob, "defaults", defaults)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "step run overrides REPOCHECK_REQUIRE_GAWK=0",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "REPOCHECK_REQUIRE_GAWK=0 go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run unsets REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "unset REPOCHECK_REQUIRE_GAWK && go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run comments out go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "# go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run only echoes go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "echo 'go test ./tools/repocheck'")
				},
			},
			{
				name: "step run masks go test with || true",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -race -cover -count=1 ./... || true")
				},
			},
			{
				name: "step run hides go test inside heredoc decoy",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "cat <<EOF >/dev/null\ngo test -race -cover -count=1 ./...\nEOF")
				},
			},
			{
				name: "step run exits before go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "exit 0\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run puts go test in dead if false branch",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "if false; then\ngo test -race -cover -count=1 ./...\nfi")
				},
			},
			{
				name: "step run puts go test in dead while false loop",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "while false; do\ngo test -race -cover -count=1 ./...\ndone")
				},
			},
			{
				name: "step run chains false || across newline to go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "false ||\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses declare +x REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "declare +x REPOCHECK_REQUIRE_GAWK\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses typeset +x REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "typeset +x REPOCHECK_REQUIRE_GAWK\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses builtin unset REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "builtin unset REPOCHECK_REQUIRE_GAWK\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run prefixes assignment before unset REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "FOO=1 unset REPOCHECK_REQUIRE_GAWK\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses command unset REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "command unset REPOCHECK_REQUIRE_GAWK\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses env -uREPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "env -uREPOCHECK_REQUIRE_GAWK go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses eval unset REPOCHECK_REQUIRE_GAWK",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "eval \"unset REPOCHECK_REQUIRE_GAWK\"\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run changes working directory with cd",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "cd internal\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run filters tests with -run=^$",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -run=^$ -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run filters tests with -skip=.",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -skip=. -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run filters AWK test with -skip=TestWalkAwk",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -skip=TestWalkAwk -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run only lists tests with -list=.",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -list=. ./...")
				},
			},
			{
				name: "step run skips long tests with -short",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -short -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run only compiles tests with -c",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -c ./...")
				},
			},
			{
				name: "step run places -v flag before another package argument",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./cmd/healthcheck -v ./tools/repocheck")
				},
			},
			{
				name: "step run places -count=1 before second package",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./cmd/healthcheck -count=1 ./tools/repocheck")
				},
			},
			{
				name: "step run places disallowed -run=^$ after package",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -run=^$")
				},
			},
			{
				name: "step run places disallowed -short after package",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -short")
				},
			},
			{
				name: "step run places disallowed -- after package",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck --")
				},
			},
			{
				name: "step run omits value on trailing -timeout flag",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -timeout")
				},
			},
			{
				name: "step run uses trailing -count=0",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -count=0")
				},
			},
			{
				name: "step run uses trailing -count -1",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -count -1")
				},
			},
			{
				name: "step run uses trailing unknown flag",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -unknown")
				},
			},
			{
				name: "step run uses trailing quoted flag",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, `go test ./tools/repocheck "-v"`)
				},
			},
			{
				name: "step run places extra package after trailing value flag",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test ./tools/repocheck -count 1 ./cmd/healthcheck")
				},
			},
			{
				name: "step env sets GOFLAGS=-run=^$",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "GOFLAGS", "-run=^$")
				},
			},
			{
				name: "jobs.build-repocheck.env sets GOFLAGS=-skip=.",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "GOFLAGS", "!!str", "-skip=.")
					yamlSetMapValue(buildJob, "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container.env sets GOFLAGS=-run=^$",
				wantValidYAML: true,
				wantErrSubstr: `ci.yml build-repocheck job container.env "GOFLAGS"`,
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					cEnvNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(cEnvNode, "GOFLAGS", "!!str", "-run=^$")
					containerNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(containerNode, "image", "!!str", "golang:1.27.4")
					yamlSetMapValue(containerNode, "env", cEnvNode)
					yamlSetMapValue(buildJob, "container", containerNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container uses whole-value expression",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build-repocheck.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					yamlSetMapScalar(buildJob, "container", "!!str", `${{ fromJSON('{"image":"golang:1.27.4","env":{"GOFLAGS":"-run=^$"}}') }}`)
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container uses whole-value expression with whitespace",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build-repocheck.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					yamlSetMapScalar(buildJob, "container", "!!str", "  ${{ vars.BUILD_CONTAINER }}  ")
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container uses whole-value expression with quoted braces",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build-repocheck.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					yamlSetMapScalar(buildJob, "container", "!!str", "${{ '}}' }}")
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container uses unclosed expression",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build-repocheck.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					yamlSetMapScalar(buildJob, "container", "!!str", "${{ vars.BUILD_CONTAINER")
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container uses whole-value expression via YAML alias",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build-repocheck.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					root := doc.Content[0]
					exprNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "${{ fromJSON(vars.CONTAINER) }}", Anchor: "container_expr"}
					// Define the anchor at the top of the document before jobs so *container_expr is valid YAML.
					root.Content = append([]*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "x-container-expr"},
						exprNode,
					}, root.Content...)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, root, "jobs"), ciBuildRepocheckJob)
					yamlSetMapValue(buildJob, "container", &yaml.Node{Kind: yaml.AliasNode, Value: "container_expr", Alias: exprNode})
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build-repocheck.container.env uses whole-value expression",
				wantValidYAML: true,
				wantErrSubstr: "cannot unmarshal !!str",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob)
					containerNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(containerNode, "image", "!!str", "golang:1.27.4")
					yamlSetMapScalar(containerNode, "env", "!!str", `${{ fromJSON('{"GOFLAGS":"-run=^$"}') }}`)
					yamlSetMapValue(buildJob, "container", containerNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "workflow env sets GOFLAGS=-short",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "GOFLAGS", "!!str", "-short")
					yamlSetMapValue(doc.Content[0], "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "step run uses env - wrapper",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "env - go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses env -vi wrapper",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "env -vi go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses env -vuREPOCHECK_REQUIRE_GAWK wrapper",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "env -vuREPOCHECK_REQUIRE_GAWK go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses env -C internal wrapper",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "env -C internal go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run uses env --chdir=internal wrapper",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "env --chdir=internal go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run passes -exec=true to go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -exec=true -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run passes -exec true to go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -exec true -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run passes -count=0 to go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -count=0 -race -cover ./...")
				},
			},
			{
				name: "step run passes -C internal to go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -C internal -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run shadows go function with subshell body",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go() ( echo bypassed )\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run indirection unsets REPOCHECK_REQUIRE_GAWK via variable",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "u=unset\n$u REPOCHECK_REQUIRE_GAWK\ngo test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step run overrides PATH inline before go test",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "PATH=/tmp:$PATH go test -race -cover -count=1 ./...")
				},
			},
			{
				name: "step env overrides PATH",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "PATH", "/tmp")
				},
			},
			{
				name: "jobs.build-repocheck.needs gates job behind another job",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					yamlSetMapValue(buildJob, "needs", &yaml.Node{
						Kind: yaml.SequenceNode,
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "prep"},
						},
					})
					return marshalDoc(t, doc)
				},
			},
			{
				name: "jobs.build-repocheck.strategy could skip via empty matrix",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					stratNode := &yaml.Node{Kind: yaml.MappingNode}
					matrixNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapValue(matrixNode, "go", &yaml.Node{Kind: yaml.SequenceNode})
					yamlSetMapValue(stratNode, "matrix", matrixNode)
					yamlSetMapValue(buildJob, "strategy", stratNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "step run only tests unrelated package ./internal/otlpjson",
				mutate: func(t *testing.T) string {
					return mutateTestStepRunOn(t, srcDoc, "go test -race -cover -count=1 ./internal/otlpjson")
				},
			},
			{
				name: "step env sets SHELLOPTS=noexec",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "SHELLOPTS", "noexec")
				},
			},
			{
				name: "jobs.build-repocheck.env sets SHELLOPTS=errexit:noexec",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "SHELLOPTS", "!!str", "errexit:noexec")
					yamlSetMapValue(buildJob, "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "workflow env sets SHELLOPTS=noexec",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "SHELLOPTS", "!!str", "noexec")
					yamlSetMapValue(doc.Content[0], "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "step env exports BASH_FUNC_go%%",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "BASH_FUNC_go%%", "() { echo bypassed; }")
				},
			},
			{
				name: "workflow env exports BASH_FUNC_go%%",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "BASH_FUNC_go%%", "!!str", "() { echo bypassed; }")
					yamlSetMapValue(doc.Content[0], "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "step env sets LD_PRELOAD",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "LD_PRELOAD", "/tmp/bad.so")
				},
			},
			{
				name: "step env sets GOTOOLCHAIN",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "GOTOOLCHAIN", "go1.20.0")
				},
			},
			{
				name: "jobs.build-repocheck.env sets GOOS=windows",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "GOOS", "!!str", "windows")
					yamlSetMapValue(buildJob, "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "step env sets CGO_ENABLED=0",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "CGO_ENABLED", "0")
				},
			},
			{
				name: "step env sets GOMAXPROCS=0",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "GOMAXPROCS", "0")
				},
			},
			{
				name: "step env sets GOMAXPROCS=-1",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "GOMAXPROCS", "-1")
				},
			},
			{
				name: "step env sets GOMAXPROCS=abc",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "GOMAXPROCS", "abc")
				},
			},
			{
				name: "step env sets GOMAXPROCS=whitespace",
				mutate: func(t *testing.T) string {
					return addTestStepEnvOn(t, srcDoc, "GOMAXPROCS", " 2 ")
				},
			},
		}
	}

	for _, tc := range negativeCasesOnDoc(baseDoc) {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			mutated := tc.mutate(t)
			if tc.wantValidYAML {
				var parsed yaml.Node
				if err := yaml.Unmarshal([]byte(mutated), &parsed); err != nil {
					t.Fatalf("test fixture %q produced malformed YAML: %v\n%s", tc.name, err, mutated)
				}
			}
			err := checkCIWorkflowRequiresGawk(mutated)
			if err == nil {
				t.Fatalf("checkCIWorkflowRequiresGawk accepted bypass %q", tc.name)
			}
			if tc.wantErrSubstr != "" && !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("checkCIWorkflowRequiresGawk(%q) err = %v, want substring %q", tc.name, err, tc.wantErrSubstr)
			}
		})
	}

	for _, validRun := range []string{
		"go test -race -cover -count=1 ./...",
		"REPOCHECK_REQUIRE_GAWK=1 go test --race --cover -count 1 -timeout=15m -tags=integration ./tools/repocheck/... # keep",
		"go test -race -count=1 ./cmd/healthcheck ./tools/repocheck",
	} {
		mutated := mutateTestStepRunOn(t, baseDoc, validRun)
		if err := checkCIWorkflowRequiresGawk(mutated); err != nil {
			t.Fatalf("checkCIWorkflowRequiresGawk rejected valid step %q: %v", validRun, err)
		}
	}

	withMetadataEnv := cloneYAMLNode(baseDoc)
	metaEnv := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(metaEnv, "CI_DISPLAY_LABEL", "!!str", "ci")
	yamlSetMapValue(withMetadataEnv.Content[0], "env", metaEnv)
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, withMetadataEnv)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected allowed metadata env: %v", err)
	}

	// Double-quoted REPOCHECK_REQUIRE_GAWK: "1" and positive GOMAXPROCS on the
	// designated step must pass both the policy check and AST-based mutators.
	for _, maxProcs := range []string{"1", "2"} {
		docDQ := cloneYAMLNode(baseDoc)
		jobs := yamlMustMapValue(t, docDQ.Content[0], "jobs")
		buildJob := yamlMustMapValue(t, jobs, ciBuildRepocheckJob)
		_, step, _ := yamlFindStep(t, buildJob, qualifyingBuildTestStep)
		envNode := yamlMustMapValue(t, step, "env")
		yamlSetMapValue(envNode, requireGawkEnv, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: "1"})
		yamlSetMapScalar(envNode, "GOMAXPROCS", "!!str", maxProcs)
		dqYAML := marshalDoc(t, docDQ)
		if err := checkCIWorkflowRequiresGawk(dqYAML); err != nil {
			t.Fatalf("checkCIWorkflowRequiresGawk rejected double-quoted REPOCHECK_REQUIRE_GAWK with GOMAXPROCS=%q: %v", maxProcs, err)
		}
		if err := checkCIWorkflowRequiresGawk(stripRequireGawkFromBuild(t, docDQ)); err == nil {
			t.Fatalf("stripRequireGawkFromBuild(GOMAXPROCS=%q) failed to reject workflow missing REPOCHECK_REQUIRE_GAWK", maxProcs)
		}
	}

	// A second qualifying repocheck step must keep the policy green while still
	// rejecting every workflow-level and step-level negative mutation.
	twoStepDoc := cloneYAMLNode(baseDoc)
	twoStepBuild := yamlMustMapValue(t, yamlMustMapValue(t, twoStepDoc.Content[0], "jobs"), ciBuildRepocheckJob)
	twoSteps := yamlMustMapValue(t, twoStepBuild, "steps")
	extraEnv := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(extraEnv, requireGawkEnv, "!!str", "1")
	extraStep := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(extraStep, "name", "!!str", "Test repocheck secondary")
	yamlSetMapValue(extraStep, "env", extraEnv)
	yamlSetMapScalar(extraStep, "run", "!!str", "go test -race ./tools/repocheck")
	twoSteps.Content = append(twoSteps.Content, extraStep)
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, twoStepDoc)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected workflow with a second qualifying step: %v", err)
	}
	if err := checkCIWorkflowRequiresGawk(stripRequireGawkFromBuild(t, twoStepDoc)); err == nil {
		t.Fatal("checkCIWorkflowRequiresGawk accepted two-step workflow after removing REPOCHECK_REQUIRE_GAWK")
	}
	for _, tc := range negativeCasesOnDoc(twoStepDoc) {
		t.Run("rejects_two_step_"+tc.name, func(t *testing.T) {
			mutated := tc.mutate(t)
			if tc.wantValidYAML {
				var parsed yaml.Node
				if err := yaml.Unmarshal([]byte(mutated), &parsed); err != nil {
					t.Fatalf("two-step test fixture %q produced malformed YAML: %v\n%s", tc.name, err, mutated)
				}
			}
			err := checkCIWorkflowRequiresGawk(mutated)
			if err == nil {
				t.Fatalf("checkCIWorkflowRequiresGawk accepted two-step bypass %q", tc.name)
			}
			if tc.wantErrSubstr != "" && !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("checkCIWorkflowRequiresGawk(two-step %q) err = %v, want substring %q", tc.name, err, tc.wantErrSubstr)
			}
		})
	}

	// Scalar container image string, allowlisted container.env, and benign metadata env on Verify GNU Awk remain valid.
	benignVerifyGawkDoc := cloneYAMLNode(baseDoc)
	benignVerifyBuild := yamlMustMapValue(t, yamlMustMapValue(t, benignVerifyGawkDoc.Content[0], "jobs"), ciBuildRepocheckJob)
	_, benignGawkStep, _ := yamlFindStep(t, benignVerifyBuild, verifyGawkStepPred)
	benignGawkEnv := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(benignGawkEnv, "CI_DISPLAY_LABEL", "!!str", "gawk-preflight")
	yamlSetMapValue(benignGawkStep, "env", benignGawkEnv)
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, benignVerifyGawkDoc)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected benign Verify GNU Awk env: %v", err)
	}
	scalarContainerDoc := cloneYAMLNode(baseDoc)
	yamlSetMapScalar(yamlMustMapValue(t, yamlMustMapValue(t, scalarContainerDoc.Content[0], "jobs"), ciBuildRepocheckJob), "container", "!!str", "golang:1.27.4")
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, scalarContainerDoc)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected scalar container config: %v", err)
	}
	for _, benignImage := range []struct {
		name string
		tag  string
		val  string
	}{
		{name: "partial_interpolation_image", tag: "!!str", val: "golang:${{ '1.27.4' }}"},
		{name: "concatenated_expr_image", tag: "!!str", val: "${{ 'golang' }}${{ ':1.27.4' }}"},
		{name: "null_container", tag: "!!null", val: "null"},
	} {
		t.Run("accepts_"+benignImage.name, func(t *testing.T) {
			doc := cloneYAMLNode(baseDoc)
			yamlSetMapScalar(yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), ciBuildRepocheckJob), "container", benignImage.tag, benignImage.val)
			if err := checkCIWorkflowRequiresGawk(marshalDoc(t, doc)); err != nil {
				t.Fatalf("checkCIWorkflowRequiresGawk rejected benign container %q: %v", benignImage.name, err)
			}
		})
	}
	for _, trailingValidCmd := range []string{
		"go test -count=1 ./tools/repocheck -v",
		"go test ./... -v",
		"go test ./tools/repocheck -race -cover -count=1 -timeout 5m",
	} {
		if err := checkCIWorkflowRequiresGawk(mutateTestStepRunOn(t, baseDoc, trailingValidCmd)); err != nil {
			t.Fatalf("checkCIWorkflowRequiresGawk rejected valid trailing-flag run %q: %v", trailingValidCmd, err)
		}
	}
	benignContainerDoc := cloneYAMLNode(baseDoc)
	benignContainer := &yaml.Node{Kind: yaml.MappingNode}
	benignContainerEnv := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(benignContainerEnv, "CI_DISPLAY_LABEL", "!!str", "ci-container")
	yamlSetMapScalar(benignContainer, "image", "!!str", "golang:1.27.4")
	yamlSetMapValue(benignContainer, "env", benignContainerEnv)
	yamlSetMapValue(yamlMustMapValue(t, yamlMustMapValue(t, benignContainerDoc.Content[0], "jobs"), ciBuildRepocheckJob), "container", benignContainer)
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, benignContainerDoc)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected benign container.env: %v", err)
	}

	// Non-build sibling jobs (such as lint) must not have build-specific
	// container restrictions applied before jobs["build-repocheck"] is selected.
	t.Run("non_build_sibling_job_container_allowed_while_build_enforced", func(t *testing.T) {
		siblingExprDoc := cloneYAMLNode(baseDoc)
		siblingJobs := yamlMustMapValue(t, siblingExprDoc.Content[0], "jobs")
		lintJob := yamlMustMapValue(t, siblingJobs, "lint")
		yamlSetMapScalar(lintJob, "container", "!!str", "${{ vars.CI_IMAGE }}")
		if err := checkCIWorkflowRequiresGawk(marshalDoc(t, siblingExprDoc)); err != nil {
			t.Fatalf("checkCIWorkflowRequiresGawk rejected sibling jobs.lint.container expression: %v", err)
		}

		siblingMapDoc := cloneYAMLNode(baseDoc)
		siblingMapJobs := yamlMustMapValue(t, siblingMapDoc.Content[0], "jobs")
		lintMapJob := yamlMustMapValue(t, siblingMapJobs, "lint")
		lintCont := &yaml.Node{Kind: yaml.MappingNode}
		lintContEnv := &yaml.Node{Kind: yaml.MappingNode}
		yamlSetMapScalar(lintContEnv, "GOFLAGS", "!!str", "-run=^$")
		yamlSetMapScalar(lintCont, "image", "!!str", "${{ vars.CI_IMAGE }}")
		yamlSetMapValue(lintCont, "env", lintContEnv)
		yamlSetMapValue(lintMapJob, "container", lintCont)
		if err := checkCIWorkflowRequiresGawk(marshalDoc(t, siblingMapDoc)); err != nil {
			t.Fatalf("checkCIWorkflowRequiresGawk rejected sibling jobs.lint.container mapping: %v", err)
		}

		bothFailDoc := cloneYAMLNode(siblingExprDoc)
		bothBuild := yamlMustMapValue(t, yamlMustMapValue(t, bothFailDoc.Content[0], "jobs"), ciBuildRepocheckJob)
		yamlSetMapScalar(bothBuild, "container", "!!str", "${{ vars.CI_IMAGE }}")
		if err := checkCIWorkflowRequiresGawk(marshalDoc(t, bothFailDoc)); err == nil || !strings.Contains(err.Error(), "jobs.build-repocheck.container must not use whole-value expression") {
			t.Fatalf("checkCIWorkflowRequiresGawk(both lint & build container expr) err = %v, want jobs.build-repocheck.container expression rejection", err)
		}
	})
}

func validateAllowedGoTestArgs(args []bashWord) error {
	allowedBool := map[string]bool{
		"-race":     true,
		"-cover":    true,
		"-v":        true,
		"-json":     true,
		"-failfast": true,
	}
	allowedValue := map[string]bool{
		"-covermode":    true,
		"-coverprofile": true,
		"-coverpkg":     true,
		"-p":            true,
		"-parallel":     true,
		"-timeout":      true,
		"-tags":         true,
		"-shuffle":      true,
	}
	hasValidTarget := false
	seenPkgArg := false
	inTrailingFlags := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg.truncated {
			return errors.New("build test step go test argument could not be analyzed")
		}
		raw := arg.text
		if raw == "--" {
			return errors.New("build test step uses disallowed go test separator --")
		}
		if strings.HasPrefix(raw, "-") {
			if seenPkgArg {
				inTrailingFlags = true
			}
			if arg.quoted {
				return fmt.Errorf("build test step uses quoted go test flag %q", raw)
			}
			flag := raw
			if strings.HasPrefix(flag, "--") {
				flag = flag[1:]
			}
			name, val, hasEq := strings.Cut(flag, "=")
			if allowedBool[name] {
				if hasEq && val != "true" {
					return fmt.Errorf("build test step uses disallowed value %q for boolean flag %q", val, name)
				}
				continue
			}
			if name == "-count" || allowedValue[name] {
				if !hasEq {
					if i+1 >= len(args) || args[i+1].truncated {
						return fmt.Errorf("build test step flag %q is missing a value", raw)
					}
					i++
					val = args[i].text
				}
				if val == "" || strings.HasPrefix(val, "-") {
					return fmt.Errorf("build test step flag %q has invalid value %q", raw, val)
				}
				if name == "-count" {
					count, err := strconv.Atoi(val)
					if err != nil || count < 1 {
						return fmt.Errorf("build test step -count=%q must be a positive integer >= 1", val)
					}
				}
				continue
			}
			return fmt.Errorf("build test step uses disallowed go test flag %q", raw)
		}
		if inTrailingFlags {
			return fmt.Errorf("build test step places argument %q after trailing go test flags", raw)
		}
		if arg.quoted || !strings.HasPrefix(raw, "./") {
			return fmt.Errorf("build test step uses disallowed go test argument %q", raw)
		}
		seenPkgArg = true
		if raw == "./..." || raw == "./tools/repocheck" || raw == "./tools/repocheck/..." {
			hasValidTarget = true
		}
	}
	if !hasValidTarget {
		return errors.New("build test step has no go test target covering ./... or ./tools/repocheck")
	}
	return nil
}

func checkCIBuildStepRunsGawkTests(rawRun string) error {
	normalized := strings.ReplaceAll(rawRun, "\r\n", "\n")
	if strings.ContainsRune(normalized, '\r') {
		return errors.New("build test step contains bare carriage return")
	}
	if stepDisablesErrexit(normalized) {
		return errors.New("build test step may disable errexit")
	}
	lines, err := activeBashCodeLinesChecked(normalized)
	if err != nil {
		return err
	}
	if len(lines) != 1 {
		return fmt.Errorf("build test step must contain exactly 1 active statement line, got %d", len(lines))
	}
	trimmedLine := strings.TrimSpace(lines[0])
	stmts, bts := splitBashStatementsForErrexitDepth(lines[0], 0, bashParamScanOpts{allowSingleInDouble: true})
	if len(bts) != 0 || len(stmts) != 1 || strings.TrimSpace(stmts[0]) != trimmedLine {
		return fmt.Errorf("build test step must be a single simple command without chaining or subshells: %q", trimmedLine)
	}
	for _, rw := range splitRawBashWords(stmts[0]) {
		if strings.ContainsAny(rw.text, "$`><(){}") {
			return fmt.Errorf("build test step token %q contains disallowed shell metacharacters", rw.text)
		}
	}
	fields := splitBashWordsForErrexit(stmts[0])
	for _, f := range fields {
		if f.truncated {
			return errors.New("build test step command expansion could not be analyzed")
		}
	}
	idx := 0
	for idx < len(fields) && isBashEnvAssignmentWord(fields[idx].text) {
		if fields[idx].text != requireGawkEnv+"=1" || fields[idx].quoted {
			return fmt.Errorf("build test step uses disallowed inline assignment %q", fields[idx].text)
		}
		idx++
	}
	if idx+2 >= len(fields) || fields[idx].quoted || fields[idx+1].quoted ||
		fields[idx].text != "go" || fields[idx+1].text != "test" {
		return fmt.Errorf("build test step must execute go test directly, got %q", trimmedLine)
	}
	return validateAllowedGoTestArgs(fields[idx+2:])
}

func isWholeValueGHAExpr(s string) bool {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "${{") {
		return false
	}
	inSingle := false
	for i := 3; i < len(trimmed); i++ {
		if trimmed[i] == '\'' {
			if inSingle && i+1 < len(trimmed) && trimmed[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if !inSingle && trimmed[i] == '}' && i+1 < len(trimmed) && trimmed[i+1] == '}' {
			return i+2 == len(trimmed)
		}
	}
	return true
}

type buildContainerConfig struct {
	Env map[string]string `yaml:"env"`
}

func (c *buildContainerConfig) UnmarshalYAML(value *yaml.Node) error {
	resolved := resolveYAMLAliasReadOnly(value)
	if resolved == nil {
		return fmt.Errorf("jobs.%s.container contains cyclic YAML alias", ciBuildRepocheckJob)
	}
	if resolved.Kind == yaml.ScalarNode {
		if resolved.Tag == "!!null" {
			return nil
		}
		if resolved.Tag != "!!str" && resolved.Tag != "" {
			return fmt.Errorf("jobs.%s.container scalar has unsupported YAML tag %q", ciBuildRepocheckJob, resolved.Tag)
		}
		if isWholeValueGHAExpr(resolved.Value) {
			return fmt.Errorf("jobs.%s.container must not use whole-value expression %q", ciBuildRepocheckJob, resolved.Value)
		}
		return nil
	}
	type raw buildContainerConfig
	return resolved.Decode((*raw)(c))
}

func allowedBuildTestStepEnv(env map[string]string) bool {
	for _, k := range slices.Sorted(maps.Keys(env)) {
		switch k {
		case requireGawkEnv:
			if env[k] != "1" {
				return false
			}
		case "GOMAXPROCS":
			v := env[k]
			if !isAllASCIIDigits(v) {
				return false
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return false
			}
		default:
			if !allowedCrossOSEnvKeys[strings.ToUpper(strings.TrimSpace(k))] {
				return false
			}
		}
	}
	return true
}

func isValidVerifyGawkStep(step crossOSMatrixStep) bool {
	if strings.TrimSpace(step.Name) != "Verify GNU Awk" || step.Uses != "" {
		return false
	}
	if !unconditionalReleaseStep(step.If) || continueOnErrorSet(step.ContinueOnError) {
		return false
	}
	if !prepareReleaseGateShellAllowed(step.Shell) || step.WorkingDirectory != "" {
		return false
	}
	if _, bad := restrictedCrossOSEnvKey(step.Env); bad {
		return false
	}
	normalized := strings.ReplaceAll(step.Run, "\r\n", "\n")
	if strings.ContainsRune(normalized, '\r') || stepDisablesErrexit(normalized) {
		return false
	}
	lines, err := normalizeCrossOSScriptLines(normalized)
	return err == nil && slices.Equal(lines, []string{"gawk --version"})
}

func checkCIWorkflowRequiresGawk(ciYAML string) error {
	var workflow struct {
		Env      map[string]string        `yaml:"env"`
		Defaults crossOSMatrixRunDefaults `yaml:"defaults"`
		Jobs     map[string]struct {
			If              any                      `yaml:"if"`
			Needs           any                      `yaml:"needs"`
			Strategy        any                      `yaml:"strategy"`
			RunsOn          string                   `yaml:"runs-on"`
			ContinueOnError any                      `yaml:"continue-on-error"`
			Env             map[string]string        `yaml:"env"`
			Container       yaml.Node                `yaml:"container"`
			Defaults        crossOSMatrixRunDefaults `yaml:"defaults"`
			Steps           []crossOSMatrixStep      `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &workflow); err != nil {
		return fmt.Errorf("unmarshaling ci.yml: %w", err)
	}
	if badKey, bad := restrictedCrossOSEnvKey(workflow.Env); bad {
		return fmt.Errorf("ci.yml workflow env %q is not allowlisted for build test step", badKey)
	}
	if !prepareReleaseGateShellAllowed(workflow.Defaults.Run.Shell) || workflow.Defaults.Run.WorkingDirectory != "" {
		return errors.New("workflow-level defaults cannot override build execution shell or working-directory")
	}
	buildJob, ok := workflow.Jobs[ciBuildRepocheckJob]
	if !ok {
		return fmt.Errorf("ci.yml does not define the %s job", ciBuildRepocheckJob)
	}
	if strings.TrimSpace(buildJob.RunsOn) != "ubuntu-latest" {
		return fmt.Errorf("ci.yml %s job runs-on = %q, want ubuntu-latest", ciBuildRepocheckJob, buildJob.RunsOn)
	}
	if !unconditionalReleaseStep(buildJob.If) {
		return fmt.Errorf("ci.yml %s job has conditional gate: %v", ciBuildRepocheckJob, buildJob.If)
	}
	if buildJob.Needs != nil {
		return fmt.Errorf("ci.yml %s job cannot declare conditional needs: %v", ciBuildRepocheckJob, buildJob.Needs)
	}
	if buildJob.Strategy != nil {
		return fmt.Errorf("ci.yml %s job cannot declare strategy matrix: %v", ciBuildRepocheckJob, buildJob.Strategy)
	}
	if continueOnErrorSet(buildJob.ContinueOnError) {
		return fmt.Errorf("ci.yml %s job sets continue-on-error: %v", ciBuildRepocheckJob, buildJob.ContinueOnError)
	}
	if badKey, bad := restrictedCrossOSEnvKey(buildJob.Env); bad {
		return fmt.Errorf("ci.yml %s job env %q is not allowlisted for build test step", ciBuildRepocheckJob, badKey)
	}
	var buildContainer buildContainerConfig
	if !buildJob.Container.IsZero() {
		if err := buildJob.Container.Decode(&buildContainer); err != nil {
			return fmt.Errorf("unmarshaling ci.yml jobs.%s.container: %w", ciBuildRepocheckJob, err)
		}
	}
	if badKey, bad := restrictedCrossOSEnvKey(buildContainer.Env); bad {
		return fmt.Errorf("ci.yml %s job container.env %q is not allowlisted for build test step", ciBuildRepocheckJob, badKey)
	}
	if !prepareReleaseGateShellAllowed(buildJob.Defaults.Run.Shell) || buildJob.Defaults.Run.WorkingDirectory != "" {
		return fmt.Errorf("ci.yml %s job defaults cannot override step shell or working-directory", ciBuildRepocheckJob)
	}
	verifyGawkIdx := -1
	for i, step := range buildJob.Steps {
		if verifyGawkIdx < 0 && isValidVerifyGawkStep(step) {
			verifyGawkIdx = i
			continue
		}
		if step.Env[requireGawkEnv] != "1" || step.Uses != "" {
			continue
		}
		if !allowedBuildTestStepEnv(step.Env) {
			continue
		}
		if !unconditionalReleaseStep(step.If) || continueOnErrorSet(step.ContinueOnError) {
			continue
		}
		if !prepareReleaseGateShellAllowed(step.Shell) || step.WorkingDirectory != "" {
			continue
		}
		if err := checkCIBuildStepRunsGawkTests(step.Run); err == nil {
			if verifyGawkIdx < 0 || i <= verifyGawkIdx {
				return fmt.Errorf("ci.yml %s job missing valid unconditional Verify GNU Awk (gawk --version) step before Test", ciBuildRepocheckJob)
			}
			return nil
		}
	}
	return fmt.Errorf("ci.yml %s job has no valid unconditional default-shell go test step setting %s=1 preceded by Verify GNU Awk", ciBuildRepocheckJob, requireGawkEnv)
}

// TestCrossOSMatrixInCIWorkflow verifies that ci.yml defines a cross-os job
// that builds, vets, and tests the library and operator CLIs on macOS and
// Windows using the same pinned Go version as the ubuntu-latest build job,
// and runs TestReleaseScriptsBaseline on macOS with explicit awk/bash/PATH
// isolation and go test -json pass verification.
func TestCrossOSMatrixInCIWorkflow(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	if err := checkCrossOSMatrixCIWorkflow(ci); err != nil {
		t.Fatal(err)
	}
}

func resolveYAMLAliasReadOnly(m *yaml.Node) *yaml.Node {
	var seen map[*yaml.Node]struct{}
	for m != nil && m.Kind == yaml.AliasNode && m.Alias != nil {
		if seen == nil {
			seen = make(map[*yaml.Node]struct{}, 4)
		}
		if _, dup := seen[m]; dup {
			return nil
		}
		seen[m] = struct{}{}
		m = m.Alias
	}
	return m
}

func isYAMLMergeKey(k *yaml.Node) bool {
	return k != nil && k.Kind == yaml.ScalarNode && (k.Tag == "!!merge" || (k.Tag == "" && k.Value == "<<" && k.Style == 0))
}

// cloneDetachedYAMLNode recursively deep-clones n, detaching all nested
// AliasNodes and clearing anchors so mutations never leak externally or re-bind
// via marshaled alias names.
func cloneDetachedYAMLNode(n *yaml.Node, visiting map[*yaml.Node]bool) *yaml.Node {
	if n == nil {
		return nil
	}
	if visiting == nil {
		visiting = make(map[*yaml.Node]bool, 8)
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		target := resolveYAMLAliasReadOnly(n)
		if target == nil || visiting[target] {
			cp := *n
			cp.Anchor = ""
			return &cp
		}
		return cloneDetachedYAMLNode(target, visiting)
	}
	if visiting[n] {
		cp := *n
		cp.Anchor = ""
		cp.Content = nil
		return &cp
	}
	visiting[n] = true
	defer delete(visiting, n)
	cp := *n
	cp.Anchor = ""
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, child := range n.Content {
			cp.Content[i] = cloneDetachedYAMLNode(child, visiting)
		}
	}
	return &cp
}

func yamlDereferenceAlias(m *yaml.Node) {
	if m == nil || m.Kind != yaml.AliasNode || m.Alias == nil {
		return
	}
	target := resolveYAMLAliasReadOnly(m)
	if target == nil {
		return
	}
	*m = *cloneDetachedYAMLNode(target, nil)
}

func yamlExpandMergeKeys(m *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	hasMerge := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		if isYAMLMergeKey(m.Content[i]) {
			hasMerge = true
			break
		}
	}
	if !hasMerge {
		return
	}
	present := make(map[string]bool, len(m.Content)/2)
	newContent := make([]*yaml.Node, 0, len(m.Content))
	var mergeSources []*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if isYAMLMergeKey(k) {
			mergeSources = append(mergeSources, v)
			continue
		}
		present[k.Value] = true
		newContent = append(newContent, k, v)
	}
	seen := make(map[*yaml.Node]bool, 4)
	var mergeFrom func(src *yaml.Node)
	mergeFrom = func(src *yaml.Node) {
		src = resolveYAMLAliasReadOnly(src)
		if src == nil || seen[src] {
			return
		}
		seen[src] = true
		defer delete(seen, src)
		if src.Kind == yaml.SequenceNode {
			for _, elem := range src.Content {
				mergeFrom(elem)
			}
			return
		}
		if src.Kind != yaml.MappingNode {
			return
		}
		var subMerges []*yaml.Node
		for i := 0; i+1 < len(src.Content); i += 2 {
			k, v := src.Content[i], src.Content[i+1]
			if isYAMLMergeKey(k) {
				subMerges = append(subMerges, v)
				continue
			}
			if !present[k.Value] {
				present[k.Value] = true
				newContent = append(newContent, cloneDetachedYAMLNode(k, nil), cloneDetachedYAMLNode(v, nil))
			}
		}
		for _, sub := range subMerges {
			mergeFrom(sub)
		}
	}
	for _, src := range mergeSources {
		mergeFrom(src)
	}
	m.Content = newContent
}

func yamlMapLookupVisited(m *yaml.Node, key string, visited map[*yaml.Node]struct{}) (*yaml.Node, bool) {
	m = resolveYAMLAliasReadOnly(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, false
	}
	if _, dup := visited[m]; dup {
		return nil, false
	}
	visited[m] = struct{}{}
	defer delete(visited, m)
	var merges []*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if isYAMLMergeKey(k) {
			merges = append(merges, v)
			continue
		}
		if k.Value == key {
			return resolveYAMLAliasReadOnly(v), true
		}
	}
	for _, mv := range merges {
		mv = resolveYAMLAliasReadOnly(mv)
		if mv == nil {
			continue
		}
		switch mv.Kind {
		case yaml.MappingNode:
			if val, ok := yamlMapLookupVisited(mv, key, visited); ok {
				return val, true
			}
		case yaml.SequenceNode:
			for _, elem := range mv.Content {
				if val, ok := yamlMapLookupVisited(elem, key, visited); ok {
					return val, true
				}
			}
		}
	}
	return nil, false
}

func yamlMapLookup(m *yaml.Node, key string) (*yaml.Node, bool) {
	return yamlMapLookupVisited(m, key, make(map[*yaml.Node]struct{}, 4))
}

func yamlMustMapValue(t *testing.T, m *yaml.Node, key string) *yaml.Node {
	t.Helper()
	yamlDereferenceAlias(m)
	yamlExpandMergeKeys(m)
	if m == nil || m.Kind != yaml.MappingNode {
		t.Fatalf("yaml node is not a mapping while looking up %q", key)
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			yamlDereferenceAlias(m.Content[i+1])
			return m.Content[i+1]
		}
	}
	t.Fatalf("yaml mapping missing required key %q", key)
	return nil
}

func yamlSetMapValue(m *yaml.Node, key string, val *yaml.Node) {
	yamlDereferenceAlias(m)
	yamlExpandMergeKeys(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val)
}

func yamlDeleteMapKey(m *yaml.Node, key string) bool {
	yamlDereferenceAlias(m)
	yamlExpandMergeKeys(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}

func yamlSetMapScalar(m *yaml.Node, key, tag, val string) {
	yamlSetMapValue(m, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: val})
}

func yamlFindStep(t *testing.T, crossOS *yaml.Node, pred func(step *yaml.Node) bool) (*yaml.Node, *yaml.Node, int) {
	t.Helper()
	steps := yamlMustMapValue(t, crossOS, "steps")
	if steps.Kind != yaml.SequenceNode {
		t.Fatalf("cross-os steps kind = %v, want sequence", steps.Kind)
	}
	for i, step := range steps.Content {
		if pred(step) {
			return steps, step, i
		}
	}
	t.Fatal("cross-os steps missing matching step")
	return nil, nil, -1
}

func yamlStepHasNormalizedRunSubstr(step *yaml.Node, substr string) bool {
	runNode, ok := yamlMapLookup(step, "run")
	if !ok {
		return false
	}
	lines, err := extractCrossOSScriptLines(runNode.Value, true)
	if err != nil {
		return false
	}
	for _, line := range lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func yamlMutateStepRun(t *testing.T, step *yaml.Node, oldStr, newStr string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !strings.Contains(runNode.Value, oldStr) {
		t.Fatalf("step run missing target %q", oldStr)
	}
	runNode.Value = strings.Replace(runNode.Value, oldStr, newStr, 1)
}

func cloneYAMLNodeWithMap(n *yaml.Node, clones map[*yaml.Node]*yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	if existing, ok := clones[n]; ok {
		return existing
	}
	cp := *n
	clones[n] = &cp
	if n.Alias != nil {
		cp.Alias = cloneYAMLNodeWithMap(n.Alias, clones)
	}
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, child := range n.Content {
			cp.Content[i] = cloneYAMLNodeWithMap(child, clones)
		}
	}
	return &cp
}

func cloneYAMLNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	return cloneYAMLNodeWithMap(n, make(map[*yaml.Node]*yaml.Node))
}

func parseWorkflowYAMLNode(t *testing.T, rawYAML string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		t.Fatalf("unmarshaling base workflow: %v", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		t.Fatalf("unexpected yaml document structure")
	}
	return &doc
}

func collectYAMLInternalNodes(n *yaml.Node, out map[*yaml.Node]struct{}) {
	if n == nil {
		return
	}
	if _, seen := out[n]; seen {
		return
	}
	out[n] = struct{}{}
	for _, child := range n.Content {
		collectYAMLInternalNodes(child, out)
	}
}

func collectYAMLAnchorsOutside(n, skip *yaml.Node, used map[string]bool, seen map[*yaml.Node]bool) {
	if n == nil || n == skip || seen[n] {
		return
	}
	seen[n] = true
	if n.Anchor != "" {
		used[n.Anchor] = true
	}
	for _, child := range n.Content {
		collectYAMLAnchorsOutside(child, skip, used, seen)
	}
}

func scanYAMLExternalAliasRefs(n, skip *yaml.Node, internalNodes map[*yaml.Node]struct{}, externalRefs map[*yaml.Node]bool, seen map[*yaml.Node]bool) {
	if n == nil || n == skip || seen[n] {
		return
	}
	seen[n] = true
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		if _, inside := internalNodes[n.Alias]; inside {
			externalRefs[n.Alias] = true
		}
		return
	}
	for _, child := range n.Content {
		scanYAMLExternalAliasRefs(child, skip, internalNodes, externalRefs, seen)
	}
}

func scanYAMLInternalAliasRefs(n *yaml.Node, internalRefs map[*yaml.Node]bool, seen map[*yaml.Node]bool) {
	if n == nil || seen[n] {
		return
	}
	seen[n] = true
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		internalRefs[n.Alias] = true
		return
	}
	for _, child := range n.Content {
		scanYAMLInternalAliasRefs(child, internalRefs, seen)
	}
}

func materializeExternalYAMLSubtree(
	src, dst *yaml.Node,
	keepAnchor bool,
	internalNodes map[*yaml.Node]struct{},
	externalRefs map[*yaml.Node]bool,
	promoted map[*yaml.Node]*yaml.Node,
	visiting map[*yaml.Node]bool,
) {
	*dst = *src
	dst.Alias = nil
	dst.Content = nil
	if !keepAnchor {
		dst.Anchor = ""
	}
	if visiting[src] {
		return
	}
	visiting[src] = true
	defer delete(visiting, src)
	if len(src.Content) == 0 {
		return
	}
	dst.Content = make([]*yaml.Node, len(src.Content))
	for i, child := range src.Content {
		if child != nil && child.Kind == yaml.AliasNode && child.Alias != nil {
			if _, inside := internalNodes[child.Alias]; inside {
				if target, ok := promoted[child.Alias]; ok {
					dst.Content[i] = &yaml.Node{Kind: yaml.AliasNode, Value: target.Anchor, Alias: target}
					continue
				}
				slot := &yaml.Node{}
				promoteChild := externalRefs[child.Alias]
				if promoteChild {
					promoted[child.Alias] = slot
				}
				materializeExternalYAMLSubtree(child.Alias, slot, promoteChild, internalNodes, externalRefs, promoted, visiting)
				dst.Content[i] = slot
				continue
			}
			cpAlias := *child
			dst.Content[i] = &cpAlias
			continue
		}
		if child == nil {
			continue
		}
		if p, ok := promoted[child]; ok {
			dst.Content[i] = &yaml.Node{Kind: yaml.AliasNode, Value: p.Anchor, Alias: p}
			continue
		}
		slot := &yaml.Node{}
		promoteChild := externalRefs[child]
		if promoteChild {
			promoted[child] = slot
		}
		materializeExternalYAMLSubtree(child, slot, promoteChild, internalNodes, externalRefs, promoted, visiting)
		dst.Content[i] = slot
	}
}

func rewriteYAMLSubtreeInternalAliases(n *yaml.Node, renames map[*yaml.Node]string, seen map[*yaml.Node]bool) {
	if n == nil || seen[n] {
		return
	}
	seen[n] = true
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		if newAnchor, ok := renames[n.Alias]; ok {
			n.Value = newAnchor
		}
		return
	}
	for _, child := range n.Content {
		rewriteYAMLSubtreeInternalAliases(child, renames, seen)
	}
}

// detachSubtreeExternalAliases moves anchors defined inside subtree onto their
// first external AliasNode reference when mutating subtree so modifications inside
// subtree never leak to external jobs or leave dangling anchors.
func detachSubtreeExternalAliases(root, subtree *yaml.Node) {
	if root == nil || subtree == nil {
		return
	}
	internalNodes := make(map[*yaml.Node]struct{}, 32)
	collectYAMLInternalNodes(subtree, internalNodes)
	externalRefs := make(map[*yaml.Node]bool)
	scanYAMLExternalAliasRefs(root, subtree, internalNodes, externalRefs, make(map[*yaml.Node]bool, 64))
	if len(externalRefs) == 0 {
		return
	}
	usedAnchors := make(map[string]bool)
	collectYAMLAnchorsOutside(root, nil, usedAnchors, make(map[*yaml.Node]bool, 64))
	promoted := make(map[*yaml.Node]*yaml.Node, len(externalRefs))
	visiting := make(map[*yaml.Node]bool, 8)
	var walk func(n *yaml.Node, seen map[*yaml.Node]bool)
	walk = func(n *yaml.Node, seen map[*yaml.Node]bool) {
		if n == nil || n == subtree || seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.AliasNode && n.Alias != nil {
			if _, inside := internalNodes[n.Alias]; inside {
				if p, ok := promoted[n.Alias]; ok {
					n.Alias = p
					n.Value = p.Anchor
				} else {
					orig := n.Alias
					promoted[orig] = n
					materializeExternalYAMLSubtree(orig, n, true, internalNodes, externalRefs, promoted, visiting)
				}
			}
			return
		}
		for _, child := range n.Content {
			walk(child, seen)
		}
	}
	walk(root, make(map[*yaml.Node]bool, 64))

	internalRefs := make(map[*yaml.Node]bool)
	scanYAMLInternalAliasRefs(subtree, internalRefs, make(map[*yaml.Node]bool, 32))
	renames := make(map[*yaml.Node]string)
	for orig := range promoted {
		if internalRefs[orig] {
			base := orig.Anchor
			if base == "" {
				base = "subtree"
			}
			cand := base + "_local"
			for n := 2; usedAnchors[cand]; n++ {
				cand = fmt.Sprintf("%s_local_%d", base, n)
			}
			usedAnchors[cand] = true
			orig.Anchor = cand
			renames[orig] = cand
		} else {
			orig.Anchor = ""
		}
	}
	if len(renames) > 0 {
		rewriteYAMLSubtreeInternalAliases(subtree, renames, make(map[*yaml.Node]bool, 32))
	}
}

func mutateCrossOSDoc(t *testing.T, baseDoc *yaml.Node, fn func(t *testing.T, root, crossOS *yaml.Node)) string {
	t.Helper()
	doc := cloneYAMLNode(baseDoc)
	root := doc.Content[0]
	jobs := yamlMustMapValue(t, root, "jobs")
	crossOS := yamlMustMapValue(t, jobs, "cross-os")
	detachSubtreeExternalAliases(root, crossOS)
	fn(t, root, crossOS)
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling mutated workflow: %v", err)
	}
	return string(out)
}

func mutateCrossOSWorkflowYAML(t *testing.T, baseYAML string, fn func(t *testing.T, root, crossOS *yaml.Node)) string {
	t.Helper()
	return mutateCrossOSDoc(t, parseWorkflowYAMLNode(t, baseYAML), fn)
}

func addEarlierUnrelatedMatrixJobYAML(t *testing.T, root *yaml.Node) {
	t.Helper()
	jobs := yamlMustMapValue(t, root, "jobs")
	var extraDoc yaml.Node
	const snippet = `
name: unrelated (${{ matrix.os }})
runs-on: ${{ matrix.os }}
continue-on-error: true
strategy:
  matrix:
    os: [ubuntu-latest, ubuntu-24.04]
env:
  PATH: /tmp/unrelated:/usr/bin
steps:
  - run: echo unrelated
`
	if err := yaml.Unmarshal([]byte(snippet), &extraDoc); err != nil {
		t.Fatalf("unmarshaling extra matrix job snippet: %v", err)
	}
	extraKey := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "unrelated-matrix"}
	extraVal := extraDoc.Content[0]
	jobs.Content = append([]*yaml.Node{extraKey, extraVal}, jobs.Content...)
}

func TestCrossOSMatrixInCIWorkflowAcceptsValidVariants(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")

	t.Run("earlier unrelated matrix job", func(t *testing.T) {
		variant := mutateCrossOSWorkflowYAML(t, ci, func(t *testing.T, root, _ *yaml.Node) {
			addEarlierUnrelatedMatrixJobYAML(t, root)
		})
		if err := checkCrossOSMatrixCIWorkflow(variant); err != nil {
			t.Fatalf("rejected workflow with earlier unrelated matrix job: %v", err)
		}
	})

	t.Run("expression-wrapped macos matrix condition", func(t *testing.T) {
		variant := mutateCrossOSWorkflowYAML(t, ci, func(t *testing.T, _, crossOS *yaml.Node) {
			_, step, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
			})
			yamlSetMapScalar(step, "if", "!!str", "${{ matrix.os == 'macos-latest' }}")
		})
		if err := checkCrossOSMatrixCIWorkflow(variant); err != nil {
			t.Fatalf("rejected expression-wrapped macOS condition: %v", err)
		}
	})

	t.Run("earlier step comment and apostrophe comments do not affect baseline", func(t *testing.T) {
		variant := mutateCrossOSWorkflowYAML(t, ci, func(t *testing.T, _, crossOS *yaml.Node) {
			_, buildStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "go build ./...")
			})
			yamlMutateStepRun(t, buildStep, "go build ./...", "# TestReleaseScriptsBaseline\ngo build ./...")

			_, macStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
			})
			yamlMutateStepRun(t, macStep, "set -euo pipefail", "# don't skip macOS baseline check\nset -euo pipefail")
		})
		if err := checkCrossOSMatrixCIWorkflow(variant); err != nil {
			t.Fatalf("rejected workflow with earlier step comment and apostrophe comment: %v", err)
		}
	})

	t.Run("benign workflow-level and cross-os env keys", func(t *testing.T) {
		variant := mutateCrossOSWorkflowYAML(t, ci, func(_ *testing.T, root, crossOS *yaml.Node) {
			wfEnv := &yaml.Node{Kind: yaml.MappingNode}
			yamlSetMapScalar(wfEnv, "RELEASE_NOTE_STYLE", "!!str", "brief")
			yamlSetMapValue(root, "env", wfEnv)

			jobEnv := &yaml.Node{Kind: yaml.MappingNode}
			yamlSetMapScalar(jobEnv, "CI_DISPLAY_LABEL", "!!str", "cross-os")
			yamlSetMapValue(crossOS, "env", jobEnv)
		})
		if err := checkCrossOSMatrixCIWorkflow(variant); err != nil {
			t.Fatalf("rejected benign workflow/job env metadata: %v", err)
		}
	})

	t.Run("combined valid variants still catch cross-os mutants", func(t *testing.T) {
		baseVariant := mutateCrossOSWorkflowYAML(t, ci, func(t *testing.T, root, crossOS *yaml.Node) {
			addEarlierUnrelatedMatrixJobYAML(t, root)
			wfEnv := &yaml.Node{Kind: yaml.MappingNode}
			yamlSetMapScalar(wfEnv, "RELEASE_NOTE_STYLE", "!!str", "brief")
			yamlSetMapValue(root, "env", wfEnv)
			_, step, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
			})
			yamlSetMapScalar(step, "if", "!!str", "${{ matrix.os == 'macos-latest' }}")
		})
		if err := checkCrossOSMatrixCIWorkflow(baseVariant); err != nil {
			t.Fatalf("combined valid variant unexpectedly failed: %v", err)
		}
		brokenRunsOn := mutateCrossOSWorkflowYAML(t, baseVariant, func(_ *testing.T, _, crossOS *yaml.Node) {
			yamlSetMapScalar(crossOS, "runs-on", "!!str", "ubuntu-latest")
		})
		if err := checkCrossOSMatrixCIWorkflow(brokenRunsOn); err == nil || !strings.Contains(err.Error(), `cross-os job runs-on = "ubuntu-latest"`) {
			t.Fatalf("runs-on mutant on combined variant got err=%v, want cross-os job runs-on mismatch", err)
		}
		brokenCond := mutateCrossOSWorkflowYAML(t, baseVariant, func(t *testing.T, _, crossOS *yaml.Node) {
			_, step, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
			})
			yamlSetMapScalar(step, "if", "!!str", "matrix.os != 'macos-latest'")
		})
		if err := checkCrossOSMatrixCIWorkflow(brokenCond); err == nil || !strings.Contains(err.Error(), "condition =") {
			t.Fatalf("inverted condition mutant on combined variant got err=%v, want condition error", err)
		}
	})
}

func TestCrossOSMatrixInCIWorkflowRejectsBrokenConfigs(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	baseDoc := parseWorkflowYAMLNode(t, ci)
	baseMarshaledBytes, err := yaml.Marshal(baseDoc)
	if err != nil {
		t.Fatalf("marshaling baseline doc: %v", err)
	}
	baseMarshaled := string(baseMarshaledBytes)
	const baselineTestCmd = "go test -count=1 -json -run '^TestReleaseScriptsBaseline$' ./tools/repocheck | /usr/bin/awk '"
	macBaselinePred := func(s *yaml.Node) bool {
		return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
	}
	operatorTestPred := func(s *yaml.Node) bool {
		return yamlStepHasNormalizedRunSubstr(s, "go test -count=1 ./cmd/... ./internal/... ./tools/internal/...")
	}

	for _, tc := range []struct {
		name    string
		mutate  func(t *testing.T, root, crossOS *yaml.Node)
		wantErr string
	}{
		{
			name: "runs-on changed to ubuntu-latest",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				yamlSetMapScalar(crossOS, "runs-on", "!!str", "ubuntu-latest")
			},
			wantErr: `cross-os job runs-on = "ubuntu-latest", want ${{ matrix.os }}`,
		},
		{
			name: "cross-os job sets continue-on-error true",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				yamlSetMapScalar(crossOS, "continue-on-error", "!!bool", "true")
			},
			wantErr: "cross-os job sets continue-on-error: true",
		},
		{
			name: "cross-os job sets continue-on-error expression",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				yamlSetMapScalar(crossOS, "continue-on-error", "!!str", "${{ true }}")
			},
			wantErr: "cross-os job sets continue-on-error: ${{ true }}",
		},
		{
			name: "cross-os job declares needs scalar",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				yamlSetMapScalar(crossOS, "needs", "!!str", "build")
			},
			wantErr: "cross-os job must not declare needs",
		},
		{
			name: "cross-os job declares needs sequence",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				yamlSetMapValue(crossOS, "needs", &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "build"},
					},
				})
			},
			wantErr: "cross-os job must not declare needs",
		},
		{
			name: "cross-os matrix defines exclude",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				strategy := yamlMustMapValue(t, crossOS, "strategy")
				matrix := yamlMustMapValue(t, strategy, "matrix")
				yamlSetMapValue(matrix, "exclude", &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.MappingNode, Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "os"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "macos-latest"},
						}},
					},
				})
			},
			wantErr: "cross-os matrix must not exclude any OS",
		},
		{
			name: "cross-os matrix defines include",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				strategy := yamlMustMapValue(t, crossOS, "strategy")
				matrix := yamlMustMapValue(t, strategy, "matrix")
				yamlSetMapValue(matrix, "include", &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.MappingNode, Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "os"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "ubuntu-latest"},
						}},
					},
				})
			},
			wantErr: "cross-os matrix must not define include entries",
		},
		{
			name: "cross-os matrix drops macos-latest",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				strategy := yamlMustMapValue(t, crossOS, "strategy")
				matrix := yamlMustMapValue(t, strategy, "matrix")
				yamlSetMapValue(matrix, "os", &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "windows-latest"},
					},
				})
			},
			wantErr: "cross-os matrix is missing macos-latest",
		},
		{
			name: "cross-os matrix drops windows-latest",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				strategy := yamlMustMapValue(t, crossOS, "strategy")
				matrix := yamlMustMapValue(t, strategy, "matrix")
				yamlSetMapValue(matrix, "os", &yaml.Node{
					Kind: yaml.SequenceNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "macos-latest"},
					},
				})
			},
			wantErr: "cross-os matrix is missing windows-latest",
		},
		{
			name: "macos baseline step sets continue-on-error true",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlSetMapScalar(step, "continue-on-error", "!!bool", "true")
			},
			wantErr: "sets continue-on-error: true",
		},
		{
			name: "operator package test step sets continue-on-error true",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, operatorTestPred)
				yamlSetMapScalar(step, "continue-on-error", "!!bool", "true")
			},
			wantErr: "sets continue-on-error: true",
		},
		{
			name: "checkout step sets continue-on-error true",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[0], "continue-on-error", "!!bool", "true")
			},
			wantErr: "cross-os actions/checkout step sets continue-on-error: true",
		},
		{
			name: "setup-go step sets continue-on-error true",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[1], "continue-on-error", "!!bool", "true")
			},
			wantErr: "cross-os actions/setup-go step sets continue-on-error: true",
		},
		{
			name: "checkout step sets conditional gate",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[0], "if", "!!bool", "false")
			},
			wantErr: "cross-os actions/checkout step has conditional gate",
		},
		{
			name: "setup-go step sets conditional gate",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[1], "if", "!!bool", "false")
			},
			wantErr: "cross-os actions/setup-go step has conditional gate",
		},
		{
			name: "checkout step sets custom repository",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(withNode, "repository", "!!str", "someone/fork")
				yamlSetMapValue(steps.Content[0], "with", withNode)
			},
			wantErr: "cross-os checkout step sets custom with",
		},
		{
			name: "unpinned checkout action tag",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
			},
			wantErr: "must use a SHA-pinned actions/checkout action",
		},
		{
			name: "unpinned setup-go action tag",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[1], "uses", "!!str", "actions/setup-go@v7")
			},
			wantErr: "must use a SHA-pinned actions/setup-go action",
		},
		{
			name: "setup-go uses unexpected go-version",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
			},
			wantErr: `cross-os setup-go step sets unexpected with key "go-version"`,
		},
		{
			name: "setup-go reads wrong go-version-file",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version-file", "!!str", "tools/go.mod")
			},
			wantErr: `cross-os job setup-go go-version-file = "tools/go.mod", want go.mod`,
		},
		{
			name: "Verify Go toolchain step weakened to plain go version",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[2], "run", "!!str", "go version\n")
			},
			wantErr: `Verify Go toolchain script mismatch`,
		},
		{
			name: "Verify Go toolchain step made conditional",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[2], "if", "!!bool", "false")
			},
			wantErr: `must run unconditional Verify Go toolchain`,
		},
		{
			name: "extra step poisons GITHUB_PATH before baseline",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				poisonStep := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(poisonStep, "name", "!!str", "Inject shim")
				yamlSetMapScalar(poisonStep, "run", "!!str", `echo "/tmp/fakebin" >> "${GITHUB_PATH}"`)
				idx := len(steps.Content) - 1
				updated := append([]*yaml.Node{}, steps.Content[:idx]...)
				updated = append(updated, poisonStep)
				updated = append(updated, steps.Content[idx:]...)
				steps.Content = updated
			},
			wantErr: "cross-os job has 8 steps, want exact 7-step sequence",
		},
		{
			name: "swapped build and vet step order",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				steps.Content[3], steps.Content[4] = steps.Content[4], steps.Content[3]
			},
			wantErr: "must run exact 'go build ./...' unconditionally",
		},
		{
			name: "workflow env GOFLAGS override",
			mutate: func(_ *testing.T, root, _ *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "GOFLAGS", "!!str", "-tags=nope")
				yamlSetMapValue(root, "env", envNode)
			},
			wantErr: `workflow env "GOFLAGS" cannot override`,
		},
		{
			name: "workflow env PATH override",
			mutate: func(_ *testing.T, root, _ *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "PATH", "!!str", "/tmp/fake:/usr/bin")
				yamlSetMapValue(root, "env", envNode)
			},
			wantErr: `workflow env "PATH" cannot override`,
		},
		{
			name: "workflow env BASH_ENV override",
			mutate: func(_ *testing.T, root, _ *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "BASH_ENV", "!!str", "./scripts/noop.sh")
				yamlSetMapValue(root, "env", envNode)
			},
			wantErr: `workflow env "BASH_ENV" cannot override`,
		},
		{
			name: "workflow env HOME override",
			mutate: func(_ *testing.T, root, _ *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "HOME", "!!str", "/tmp/fakehome")
				yamlSetMapValue(root, "env", envNode)
			},
			wantErr: `workflow env "HOME" cannot override`,
		},
		{
			name: "workflow env XDG_CONFIG_HOME override",
			mutate: func(_ *testing.T, root, _ *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "XDG_CONFIG_HOME", "!!str", "/tmp/fakexdg")
				yamlSetMapValue(root, "env", envNode)
			},
			wantErr: `workflow env "XDG_CONFIG_HOME" cannot override`,
		},
		{
			name: "workflow env USERPROFILE override",
			mutate: func(_ *testing.T, root, _ *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "USERPROFILE", "!!str", `C:\fakeprofile`)
				yamlSetMapValue(root, "env", envNode)
			},
			wantErr: `workflow env "USERPROFILE" cannot override`,
		},
		{
			name: "cross-os job env GOFLAGS override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "GOFLAGS", "!!str", "-tags=nope")
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "GOFLAGS" cannot override`,
		},
		{
			name: "cross-os job env PATH override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "PATH", "!!str", "/tmp/fake:/usr/bin")
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "PATH" cannot override`,
		},
		{
			name: "cross-os job env BASH_ENV override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "BASH_ENV", "!!str", "./scripts/noop.sh")
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "BASH_ENV" cannot override`,
		},
		{
			name: "cross-os job env HOME override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "HOME", "!!str", "/tmp/fakehome")
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "HOME" cannot override`,
		},
		{
			name: "cross-os job env XDG_CACHE_HOME override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "XDG_CACHE_HOME", "!!str", "/tmp/fakecache")
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "XDG_CACHE_HOME" cannot override`,
		},
		{
			name: "cross-os job env APPDATA override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "APPDATA", "!!str", `C:\fakeappdata`)
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "APPDATA" cannot override`,
		},
		{
			name: "cross-os job env LOCALAPPDATA override",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "LOCALAPPDATA", "!!str", `C:\fakelocalappdata`)
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "LOCALAPPDATA" cannot override`,
		},
		{
			name: "cross-os job env arbitrary unallowlisted key",
			mutate: func(_ *testing.T, _, crossOS *yaml.Node) {
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "CUSTOM_RUNNER_HOOK", "!!str", "1")
				yamlSetMapValue(crossOS, "env", envNode)
			},
			wantErr: `cross-os job env "CUSTOM_RUNNER_HOOK" cannot override`,
		},
		{
			name: "set +e and true masks macos baseline step",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "set +e\n"+baselineTestCmd)
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value += "\ntrue\n"
			},
			wantErr: "disables errexit",
		},
		{
			name: "set +e and true masks operator package test step",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, operatorTestPred)
				yamlMutateStepRun(t, step,
					"go test -count=1 ./cmd/... ./internal/... ./tools/internal/...",
					"set +e\ngo test -count=1 ./cmd/... ./internal/... ./tools/internal/...\ntrue")
			},
			wantErr: "disables errexit",
		},
		{
			name: "if false wraps macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				runNode := yamlMustMapValue(t, step, "run")
				idx := strings.Index(runNode.Value, baselineTestCmd)
				if idx < 0 {
					t.Fatalf("missing baseline cmd in step run")
				}
				runNode.Value = runNode.Value[:idx] + "if false; then\n" + runNode.Value[idx:] + "\nfi\n"
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "if false wraps exit 1 inside awk_path guard",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					"if [ \"${awk_path}\" != \"/usr/bin/awk\" ]; then\n  echo \"::error::Expected system awk at /usr/bin/awk on macOS, got ${awk_path}\" >&2\n  exit 1",
					"if [ \"${awk_path}\" != \"/usr/bin/awk\" ]; then\n  echo \"::error::Expected system awk at /usr/bin/awk on macOS, got ${awk_path}\" >&2\n  if false; then\n    exit 1\n  fi")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "if false wraps awk_path guard",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					"if [ \"${awk_path}\" != \"/usr/bin/awk\" ]; then\n  echo \"::error::Expected system awk at /usr/bin/awk on macOS, got ${awk_path}\" >&2\n  exit 1\nfi",
					"if false; then\n  if [ \"${awk_path}\" != \"/usr/bin/awk\" ]; then\n    echo \"::error::Expected system awk at /usr/bin/awk on macOS, got ${awk_path}\" >&2\n    exit 1\n  fi\nfi")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "operator package test sets working-directory",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, operatorTestPred)
				yamlSetMapScalar(step, "working-directory", "!!str", "tools")
			},
			wantErr: "sets working-directory",
		},
		{
			name: "macos baseline step overrides PATH env",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				envNode := &yaml.Node{Kind: yaml.MappingNode}
				yamlSetMapScalar(envNode, "PATH", "!!str", "/tmp/fake:/usr/bin")
				yamlSetMapValue(step, "env", envNode)
			},
			wantErr: "sets env",
		},
		{
			name: "inverted macos matrix condition",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlSetMapScalar(step, "if", "!!str", "matrix.os != 'macos-latest'")
			},
			wantErr: "condition =",
		},
		{
			name: "renamed baseline test name yields zero tests",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`-run '^TestReleaseScriptsBaseline$'`,
					`-run '^TestReleaseScriptsBaselineTypo$'`)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "drops go test -json pass event verification",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				runNode := yamlMustMapValue(t, step, "run")
				idx := strings.Index(runNode.Value, baselineTestCmd)
				if idx < 0 {
					t.Fatalf("missing baseline cmd in step run")
				}
				runNode.Value = runNode.Value[:idx] + "go test -count=1 -v -run '^TestReleaseScriptsBaseline$' ./tools/repocheck\n"
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "drops PATH=/usr/bin:/bin prefix export",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, `export PATH="/usr/bin:/bin:${PATH}"`+"\n", "")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "drops direct /usr/bin/awk version check",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`awk_ver="$(/usr/bin/awk --version 2>&1)"`,
					`awk_ver="$("${awk_path}" --version 2>&1)"`)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "drops GNU and mawk rejection from awk banner check",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`if ! printf '%s\n' "${awk_ver}" | grep -Eq '^awk version ' || printf '%s\n' "${awk_ver}" | grep -qiE 'gnu|mawk'; then`,
					`if ! printf '%s\n' "${awk_ver}" | grep -Eq '^awk version '; then`)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "echo baseline command instead of go test",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				runNode := yamlMustMapValue(t, step, "run")
				idx := strings.Index(runNode.Value, baselineTestCmd)
				if idx < 0 {
					t.Fatalf("missing baseline cmd in step run")
				}
				runNode.Value = runNode.Value[:idx] + "echo TestReleaseScriptsBaseline ./tools/repocheck\n"
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "commented baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "# "+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "drops TestWalkAwkTokensAndBashScanState BWK regex parity check",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				runNode := yamlMustMapValue(t, step, "run")
				const marker = "go test -count=1 -json -run '^TestWalkAwkTokensAndBashScanState$/"
				idx := strings.Index(runNode.Value, marker)
				if idx < 0 {
					t.Fatalf("missing BWK regex parity command in step run")
				}
				runNode.Value = runNode.Value[:idx]
			},
			wantErr: "macOS baseline line count =",
		},
		{
			name: "drops TestBashCmdSubstAndContinuationLinearScaling Bash 3.2 drift check",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				runNode := yamlMustMapValue(t, step, "run")
				const marker = "go test -count=1 -json -run '^TestBashCmdSubstAndContinuationLinearScaling$/"
				idx := strings.Index(runNode.Value, marker)
				if idx < 0 {
					t.Fatalf("missing Bash 3.2 drift check command in step run")
				}
				runNode.Value = runNode.Value[:idx]
			},
			wantErr: "macOS baseline line count =",
		},
		{
			name: "weakens macOS Bash 3.2 drift check to synthetic subtest",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "sim32_features_live_bash32_match", "sim32_features_live_drift_check")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "missing operator package test step",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps, _, idx := yamlFindStep(t, crossOS, operatorTestPred)
				steps.Content = append(steps.Content[:idx], steps.Content[idx+1:]...)
			},
			wantErr: "cross-os job has 6 steps, want exact 7-step sequence",
		},
		{
			name: "conditional operator package test step",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, operatorTestPred)
				yamlSetMapScalar(step, "if", "!!str", "matrix.os == 'windows-latest'")
			},
			wantErr: "has conditional gate",
		},
		{
			name: "missing awk path guard",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`if [ "${awk_path}" != "/usr/bin/awk" ]; then`,
					`if false; then`)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "missing bash 3.2 version guard",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`if ! printf '%s\n' "${bash_ver}" | grep -Eq '^GNU bash, version 3\.2\.'; then`,
					`if false; then`)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "trailing backslash line continuation masks macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, ": \\\n"+baselineTestCmd)
			},
			wantErr: "disallowed trailing line continuation",
		},
		{
			name: "heredoc in macos baseline step",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					baselineTestCmd,
					"cat <<'EOF' >/dev/null\n"+baselineTestCmd+"\nEOF\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "exec true exits early before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "exec true\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "case awk_ver replaces exit 1 with true",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`  *$'\n'*)`+"\n"+`    echo "::error::Unexpected multi-line awk version output: ${awk_ver}" >&2`+"\n    exit 1",
					`  *$'\n'*)`+"\n"+`    echo "::error::Unexpected multi-line awk version output: ${awk_ver}" >&2`+"\n    true")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "case awk_ver replaces newline pattern",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, `  *$'\n'*)`, "  never_match_pattern)")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "double-space exit 0 before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "exit  0\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "tab exec true before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "exec\ttrue\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "builtin exit 0 before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "builtin exit 0\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "eval exit 0 before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "eval 'exit 0'\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "enable -n exit bypass before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, `awk_path="$(command -v awk)"`, "enable -n exit\nawk_path=\"$(command -v awk)\"")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "go function shadowing before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "go() (return 0)\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "alias go=true before macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, baselineTestCmd, "alias go=true\n"+baselineTestCmd)
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "inline PATH export in macos baseline step",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, `awk_path="$(command -v awk)"`, "PATH=\"/tmp/fakebin:${PATH}\"\nawk_path=\"$(command -v awk)\"")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "rebinding awk_ver before version guard",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step,
					`if ! printf '%s\n' "${awk_ver}" | grep -Eq '^awk version ' || printf '%s\n' "${awk_ver}" | grep -qiE 'gnu|mawk'; then`,
					"awk_ver=\"awk version 20200816\"\nif ! printf '%s\\n' \"${awk_ver}\" | grep -Eq '^awk version ' || printf '%s\\n' \"${awk_ver}\" | grep -qiE 'gnu|mawk'; then")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "quote-masked comment breakout inside awk single-quoted argument",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "{ print }", "# tolerate runner hiccups' || exit 0; : '\n            { print }")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "multiline single-quote block disguised with hash line prefix",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "set -euo pipefail", "set -euo pipefail\n: '\n# tolerate runner hiccups' || exit 0; : '\n'")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "multiline double-quote block disguised with hash line prefix",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "set -euo pipefail", "set -euo pipefail\n: \"\n# fake comment inside double quotes\n\"")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "multiline ANSI-C quote block disguised with hash line prefix",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "set -euo pipefail", "set -euo pipefail\n: $'\n# fake comment inside ansi-c quotes\n'")
			},
			wantErr: "macOS baseline line[",
		},
		{
			name: "earlier step comment TestReleaseScriptsBaseline with weakened macos baseline",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, buildStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
					return yamlStepHasNormalizedRunSubstr(s, "go build ./...")
				})
				yamlMutateStepRun(t, buildStep, "go build ./...", "# TestReleaseScriptsBaseline\ngo build ./...")
				_, macStep, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlSetMapScalar(macStep, "if", "!!str", "matrix.os != 'macos-latest'")
			},
			wantErr: "condition =",
		},
		{
			name: "inline comment on macos baseline command",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "set -euo pipefail", "set -euo pipefail # verify doesn't fail")
			},
			wantErr: "macOS baseline line[0]",
		},
		{
			name: "multiline backtick wrapping single-quoted hash line prefix",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, step, _ := yamlFindStep(t, crossOS, macBaselinePred)
				yamlMutateStepRun(t, step, "set -euo pipefail", "set -euo pipefail\n: \"`\necho '\n# tolerate runner hiccups'\n`\"")
			},
			wantErr: "macOS baseline line[",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := mutateCrossOSDoc(t, baseDoc, tc.mutate)
			if mutated == baseMarshaled {
				t.Fatalf("test setup error: mutation %q had no effect", tc.name)
			}
			err := checkCrossOSMatrixCIWorkflow(mutated)
			if err == nil {
				t.Fatalf("accepted broken ci.yml for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkCrossOSMatrixCIWorkflow(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
			}
		})
	}

	t.Run("extractCrossOSScriptLines handles backtick frames and line-continued hash", func(t *testing.T) {
		gotContinued, err := extractCrossOSScriptLines("echo hi \\\n# continued arg\n# real comment\necho ok", true)
		if err != nil {
			t.Fatalf("extractCrossOSScriptLines continued hash error: %v", err)
		}
		wantContinued := []string{`echo hi \`, "# continued arg", "echo ok"}
		if !slices.Equal(gotContinued, wantContinued) {
			t.Fatalf("continued hash lines = %q, want %q", gotContinued, wantContinued)
		}

		gotBacktick, err := extractCrossOSScriptLines("x=`echo ok # '`\n# real comment\ny=\"`\necho '\n# quoted inside bt\n'\n`\"", true)
		if err != nil {
			t.Fatalf("extractCrossOSScriptLines backtick error: %v", err)
		}
		wantBacktick := []string{"x=`echo ok # '`", `y="` + "`", "echo '", "# quoted inside bt", "'", "`\""}
		if !slices.Equal(gotBacktick, wantBacktick) {
			t.Fatalf("backtick lines = %q, want %q", gotBacktick, wantBacktick)
		}

		gotCommentCont, err := extractCrossOSScriptLines("echo hi # comment \\\n# real comment after comment\necho done", true)
		if err != nil {
			t.Fatalf("extractCrossOSScriptLines comment trailing backslash error: %v", err)
		}
		wantCommentCont := []string{`echo hi # comment \`, "echo done"}
		if !slices.Equal(gotCommentCont, wantCommentCont) {
			t.Fatalf("comment trailing backslash lines = %q, want %q", gotCommentCont, wantCommentCont)
		}

		for _, tc := range []struct {
			name string
			src  string
			want []string
		}{
			{
				name: "escaped backtick inside backtick comment",
				src:  "echo \"`echo hi # \\``\"\n# real comment\necho done",
				want: []string{"echo \"`echo hi # \\``\"", "echo done"},
			},
			{
				name: "hash immediately after opening backtick",
				src:  "x=`# '`\n# real comment\necho done",
				want: []string{"x=`# '`", "echo done"},
			},
			{
				name: "escaped quote multiline inside double-quoted backtick",
				src:  ": \"`echo \\\"\n# not a comment\n\\\"`\"\n# real comment\necho done",
				want: []string{`: "` + "`" + `echo \"`, "# not a comment", `\"` + "`" + `"`, "echo done"},
			},
			{
				name: "param expansion nested quotes",
				src:  "x=\"${y:-\"a'}b\"}\"\n# real comment\necho done",
				want: []string{"x=\"${y:-\"a'}b\"}\"", "echo done"},
			},
			{
				name: "case pattern inside cmdsubst",
				src:  "y=\"$(case z in a) echo \"a'b\";; esac)\"\n# real_comment\necho done",
				want: []string{`y="$(case z in a) echo "a'b";; esac)"`, "echo done"},
			},
			{
				name: "unspaced backslash continuation into hash chain",
				src:  "echo hi\\\n#continued\\\n#third_line\n# real comment\necho done",
				want: []string{`echo hi\`, `#continued\`, "#third_line", "echo done"},
			},
			{
				name: "unspaced backslash continuation into hash single-quote",
				src:  "echo hi\\\n#'\n# inside_sq\n'\n# real comment\necho done",
				want: []string{`echo hi\`, "#'", "# inside_sq", "'", "echo done"},
			},
			{
				name: "multiline backtick closing line with trailing backslash",
				src:  "x=`\necho hi\n`\\\n# continued_after_bt\n# real comment\necho done",
				want: []string{"x=`", "echo hi", "`\\", "# continued_after_bt", "echo done"},
			},
			{
				name: "unspaced backslash continuation inside multiline backtick",
				src:  "x=`echo hi\\\n#continued_inside_bt\n`\n# real comment\necho done",
				want: []string{`x=` + "`" + `echo hi\`, "#continued_inside_bt", "`", "echo done"},
			},
			{
				name: "multiline backtick closed on hash-prefixed line unquoted",
				src:  "x=`echo hi\n# comment closing `; echo ACTIVE_CMD\n# real comment\necho DONE",
				want: []string{`x=` + "`" + `echo hi`, "# comment closing `; echo ACTIVE_CMD", "echo DONE"},
			},
			{
				name: "multiline backtick closed on hash-prefixed line double-quoted",
				src:  "echo \"`echo hi\n# close `\"; echo ACTIVE_CMD\n# real comment\necho DONE",
				want: []string{`echo "` + "`" + `echo hi`, "# close `\"; echo ACTIVE_CMD", "echo DONE"},
			},
			{
				name: "multiline backtick closed on hash-prefixed line with trailing backslash",
				src:  "x=`echo hi\n# close `\\\n#continued_after_bt\n# real comment\necho done",
				want: []string{`x=` + "`" + `echo hi`, "# close `\\", "#continued_after_bt", "echo done"},
			},
			{
				name: "ansi-c quote trailing backslash newline preserves hash line",
				src:  "x=$'abc\\\n# inside_ansic\\\n'\n# real comment\necho done",
				want: []string{`x=$'abc\`, `# inside_ansic\`, `'`, "echo done"},
			},
			{
				name: "ansi-c quote trailing backslash before escaped single quote",
				src:  "x=$'foo\\\n\\'\n# inside\n'\n# real comment\necho done",
				want: []string{`x=$'foo\`, `\'`, "# inside", `'`, "echo done"},
			},
			{
				name: "split heredoc opener across backslash-newline preserves body hash and closes cleanly",
				src:  "cat <<EO\\\nF >/dev/null\n# body hash\nEOF\n# real comment\necho done",
				want: []string{`cat <<EO\`, "F >/dev/null", "# body hash", "EOF", "echo done"},
			},
			{
				name: "multiline backtick close followed by split heredoc opener",
				src:  "x=`echo hi\n` <<EO\\\nF >/dev/null\n# body hash\nEOF\n# real comment\necho done",
				want: []string{"x=`echo hi", "` <<EO\\", "F >/dev/null", "# body hash", "EOF", "echo done"},
			},
			{
				name: "back-to-back multiline backticks close and reopen on same line",
				src:  "x=`echo ok\n` && y=`\necho '\n# quoted inside second bt\n'\n`\n# real comment\necho done",
				want: []string{"x=`echo ok", "` && y=`", "echo '", "# quoted inside second bt", "'", "`", "echo done"},
			},
			{
				name: "back-to-back multiline backticks separated by backslash continuation",
				src:  "x=`echo ok\n` \\\n&& y=`\necho '\n# quoted inside cont second bt\n'\n`\n# real comment\necho done",
				want: []string{"x=`echo ok", "` \\", "&& y=`", "echo '", "# quoted inside cont second bt", "'", "`", "echo done"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := extractCrossOSScriptLines(tc.src, true)
				if err != nil {
					t.Fatalf("extractCrossOSScriptLines(%s) error: %v", tc.name, err)
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("extractCrossOSScriptLines(%s) = %q, want %q", tc.name, got, tc.want)
				}
			})
		}

		if info, statErr := os.Stat("/bin/bash"); statErr == nil && info.Mode()&0o111 != 0 {
			for _, tc := range []struct {
				name   string
				script string
				want   string
			}{
				{name: "escaped_bt_comment", script: "echo \"`echo hi # \\``\"\n# real comment", want: "hi"},
				{name: "unspaced_bs_hash", script: "echo hi\\\n#continued\\\n#third_line", want: "hi#continued#third_line"},
				{name: "unspaced_bs_sq", script: "echo hi\\\n#'\n# inside_sq\n'", want: "hi#\n# inside_sq"},
				{name: "multiline_bt_close_bs", script: "x=`\necho hi\n`\\\n#continued_after_bt\n# real comment\nprintf '%s' \"$x\"", want: "hi#continued_after_bt"},
				{name: "bt_hash_close_unquoted", script: "x=`echo hi\n# comment closing `; echo ACTIVE_CMD\n# real comment\necho DONE", want: "ACTIVE_CMD\nDONE"},
				{name: "bt_hash_close_dq", script: "echo \"`echo hi\n# close `\"; echo ACTIVE_CMD\n# real comment\necho DONE", want: "hi\nACTIVE_CMD\nDONE"},
				{name: "bt_hash_close_trailing_bs", script: "x=`echo hi\n# close `\\\n#continued_after_bt\n# real comment\nprintf '%s' \"$x\"", want: "hi#continued_after_bt"},
				{name: "ansic_trailing_bs_newline", script: "x=$'abc\\\n# inside_ansic\\\n'\n# real comment\nprintf '[%s]' \"$x\"", want: "[abc\\\n# inside_ansic\\\n]"},
				{name: "ansic_trailing_bs_then_bs_quote", script: "x=$'foo\\\n\\'\n# inside\n'\n# real comment\nprintf '[%s]' \"$x\"", want: "[foo\\\n'\n# inside\n]"},
				{name: "split_heredoc_opener", script: "cat <<EO\\\nF >/dev/null\n# body\nEOF\necho done", want: "done"},
				{name: "back_to_back_multiline_backticks", script: "x=`echo ok\n` && y=`\necho '\n# quoted\n'\n`\n# real comment\nprintf '%s' \"$x,$y\"", want: "ok,\n# quoted"},
			} {
				bashCtx, bashCancel := context.WithTimeout(context.Background(), 30*time.Second)
				out, bashErr := newCleanBashCmd(bashCtx, "/bin/bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", tc.script).CombinedOutput()
				bashCancel()
				if bashErr != nil {
					t.Fatalf("bash parity %q failed: %v\n%s", tc.name, bashErr, out)
				}
				if got := strings.TrimSpace(string(out)); got != tc.want {
					t.Fatalf("bash parity %q output = %q, want %q", tc.name, got, tc.want)
				}
			}
		}
	})
}

func TestCrossOSMatrixInCIWorkflowHandlesAliasedCheckoutAndSetupGoSteps(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")

	collectYAMLAnchors := func(root *yaml.Node) map[string]bool {
		used := make(map[string]bool)
		collectYAMLAnchorsOutside(root, nil, used, make(map[*yaml.Node]bool))
		return used
	}

	ensureYAMLAnchor := func(used map[string]bool, target *yaml.Node, preferred string) string {
		resolved := resolveYAMLAliasReadOnly(target)
		if resolved == nil {
			t.Fatal("test setup error: cannot anchor nil YAML node")
		}
		if resolved.Anchor != "" {
			used[resolved.Anchor] = true
			return resolved.Anchor
		}
		candidate := preferred
		for suffix := 2; used[candidate]; suffix++ {
			candidate = fmt.Sprintf("%s_%d", preferred, suffix)
		}
		resolved.Anchor = candidate
		used[candidate] = true
		return candidate
	}

	aliasStep := func(used map[string]bool, target *yaml.Node, preferred string) *yaml.Node {
		resolved := resolveYAMLAliasReadOnly(target)
		name := ensureYAMLAnchor(used, resolved, preferred)
		return &yaml.Node{Kind: yaml.AliasNode, Value: name, Alias: resolved}
	}

	findNamedStepsInJob := func(t *testing.T, jobNode *yaml.Node) (checkoutStep, setupGoStep *yaml.Node) {
		t.Helper()
		steps := yamlMustMapValue(t, jobNode, "steps")
		for _, s := range steps.Content {
			uses, ok := yamlMapLookup(s, "uses")
			if !ok {
				continue
			}
			if strings.HasPrefix(uses.Value, "actions/checkout@") && checkoutStep == nil {
				checkoutStep = s
			} else if strings.HasPrefix(uses.Value, "actions/setup-go@") && setupGoStep == nil {
				setupGoStep = s
			}
		}
		return checkoutStep, setupGoStep
	}

	findRawMapValue := func(m *yaml.Node, key string) (*yaml.Node, bool) {
		resolved := resolveYAMLAliasReadOnly(m)
		if resolved == nil || resolved.Kind != yaml.MappingNode {
			return nil, false
		}
		for i := 0; i+1 < len(resolved.Content); i += 2 {
			if resolved.Content[i].Value == key {
				return resolved.Content[i+1], true
			}
		}
		return nil, false
	}

	assertWorkflowHasAliasedSteps := func(t *testing.T, workflowYAML string, aliasWithOnly bool) {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, workflowYAML)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildJob := yamlMustMapValue(t, jobs, ciBuildChecksJob)
		unrelatedJob := yamlMustMapValue(t, jobs, "unrelated-matrix")
		crossOS := yamlMustMapValue(t, jobs, "cross-os")
		crossSteps := yamlMustMapValue(t, crossOS, "steps")

		buildCheckout, buildSetupGo := findNamedStepsInJob(t, buildJob)
		if buildCheckout == nil || buildSetupGo == nil {
			t.Fatal("test assertion error: build job missing checkout or setup-go step")
		}
		if aliasWithOnly {
			crossWith, ok := findRawMapValue(crossSteps.Content[1], "with")
			if !ok || crossWith.Kind != yaml.AliasNode {
				t.Fatalf("expected cross-os setup-go with to be a YAML alias, got %v (ok=%v)\n%s", crossWith, ok, workflowYAML)
			}
			buildWith, ok := yamlMapLookup(buildSetupGo, "with")
			if !ok || buildWith == nil {
				t.Fatal("test assertion error: build setup-go step missing with mapping")
			}
			if resolveYAMLAliasReadOnly(crossWith) != resolveYAMLAliasReadOnly(buildWith) {
				t.Fatalf("expected cross-os setup-go with alias to resolve to build setup-go with:\n%s", workflowYAML)
			}
		} else {
			if crossSteps.Content[0].Kind != yaml.AliasNode || resolveYAMLAliasReadOnly(crossSteps.Content[0]) != resolveYAMLAliasReadOnly(buildCheckout) {
				t.Fatalf("expected cross-os checkout step to be a YAML alias to build checkout:\n%s", workflowYAML)
			}
			if crossSteps.Content[1].Kind != yaml.AliasNode || resolveYAMLAliasReadOnly(crossSteps.Content[1]) != resolveYAMLAliasReadOnly(buildSetupGo) {
				t.Fatalf("expected cross-os setup-go step to be a YAML alias to build setup-go:\n%s", workflowYAML)
			}
		}
		_, crossMacStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
			return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
		})
		_, unrelatedMacStep, _ := yamlFindStep(t, unrelatedJob, func(s *yaml.Node) bool {
			return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
		})
		if crossMacStep.Kind != yaml.AliasNode || resolveYAMLAliasReadOnly(crossMacStep) != resolveYAMLAliasReadOnly(unrelatedMacStep) {
			t.Fatalf("expected cross-os macOS baseline step to be a YAML alias to unrelated-matrix step:\n%s", workflowYAML)
		}
	}

	buildAliasedWorkflowFrom := func(t *testing.T, srcYAML string, aliasWithOnly bool) string {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, srcYAML)
		usedAnchors := collectYAMLAnchors(doc)
		root := doc.Content[0]
		jobs := yamlMustMapValue(t, root, "jobs")
		buildJob := yamlMustMapValue(t, jobs, ciBuildChecksJob)
		crossOS := yamlMustMapValue(t, jobs, "cross-os")
		crossSteps := yamlMustMapValue(t, crossOS, "steps")

		buildCheckout, buildSetupGo := findNamedStepsInJob(t, buildJob)
		if buildCheckout == nil || buildSetupGo == nil {
			t.Fatal("test setup error: build job missing checkout or setup-go step")
		}

		// Anchor build steps before cross-os references them, and give
		// setup-go's "with" mapping its own anchor so both step-level and
		// nested-map aliases are exercised without overwriting existing anchors
		// or attaching anchors onto yaml.AliasNode wrappers.
		buildSetupGoWith, ok := yamlMapLookup(buildSetupGo, "with")
		if !ok || buildSetupGoWith == nil {
			t.Fatal("test setup error: build setup-go step missing with mapping")
		}
		if aliasWithOnly {
			if crossSteps.Content[1].Kind == yaml.AliasNode {
				crossSteps.Content[1] = cloneDetachedYAMLNode(resolveYAMLAliasReadOnly(crossSteps.Content[1]), nil)
			}
			yamlSetMapValue(crossSteps.Content[1], "with", aliasStep(usedAnchors, buildSetupGoWith, "pinned_setup_go_with"))
		} else {
			crossSteps.Content[0] = aliasStep(usedAnchors, buildCheckout, "pinned_checkout")
			ensureYAMLAnchor(usedAnchors, buildSetupGoWith, "pinned_setup_go_with")
			crossSteps.Content[1] = aliasStep(usedAnchors, buildSetupGo, "pinned_setup_go")
		}

		// Also share cross-os's macOS baseline step from an earlier unrelated job
		// to verify yamlMutateStepRun detaches aliased mapping + run scalar cleanly.
		addEarlierUnrelatedMatrixJobYAML(t, root)
		unrelatedJob := yamlMustMapValue(t, jobs, "unrelated-matrix")
		unrelatedSteps := yamlMustMapValue(t, unrelatedJob, "steps")
		_, macStep, macIdx := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
			return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
		})
		sharedBaseline := cloneDetachedYAMLNode(resolveYAMLAliasReadOnly(macStep), nil)
		unrelatedSteps.Content = append(unrelatedSteps.Content, sharedBaseline)
		crossSteps.Content[macIdx] = aliasStep(usedAnchors, sharedBaseline, "shared_mac_baseline")

		out, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatalf("marshaling aliased workflow: %v", err)
		}
		return string(out)
	}

	buildAliasedWorkflow := func(t *testing.T, aliasWithOnly bool) string {
		return buildAliasedWorkflowFrom(t, ci, aliasWithOnly)
	}

	assertSiblingJobsUnchanged := func(t *testing.T, baseYAML, mutatedYAML string, keys ...string) {
		t.Helper()
		baseRoot := parseWorkflowYAMLNode(t, baseYAML).Content[0]
		mutRoot := parseWorkflowYAMLNode(t, mutatedYAML).Content[0]
		baseJobs := yamlMustMapValue(t, baseRoot, "jobs")
		mutJobs := yamlMustMapValue(t, mutRoot, "jobs")
		for _, k := range keys {
			baseRaw, err := yaml.Marshal(yamlMustMapValue(t, baseJobs, k))
			if err != nil {
				t.Fatal(err)
			}
			mutRaw, err := yaml.Marshal(yamlMustMapValue(t, mutJobs, k))
			if err != nil {
				t.Fatal(err)
			}
			if string(mutRaw) != string(baseRaw) {
				t.Fatalf("mutating cross-os leaked into job %q:\ngot:\n%s\nwant:\n%s", k, string(mutRaw), string(baseRaw))
			}
		}
	}

	aliasedStepYAML := buildAliasedWorkflow(t, false)
	assertWorkflowHasAliasedSteps(t, aliasedStepYAML, false)
	if err := checkCrossOSMatrixCIWorkflow(aliasedStepYAML); err != nil {
		t.Fatalf("checkCrossOSMatrixCIWorkflow rejected valid aliased workflow: %v", err)
	}
	aliasedStepDoc := parseWorkflowYAMLNode(t, aliasedStepYAML)

	for _, tc := range []struct {
		name    string
		mutate  func(t *testing.T, _, crossOS *yaml.Node)
		wantErr string
	}{
		{
			name: "aliased checkout continue-on-error true",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[0], "continue-on-error", "!!bool", "true")
			},
			wantErr: "cross-os actions/checkout step sets continue-on-error: true",
		},
		{
			name: "aliased checkout unpinned uses",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
			},
			wantErr: "must use a SHA-pinned actions/checkout action",
		},
		{
			name: "aliased setup-go unexpected go-version",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
			},
			wantErr: `cross-os setup-go step sets unexpected with key "go-version"`,
		},
		{
			name: "aliased setup-go wrong go-version-file",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version-file", "!!str", "tools/go.mod")
			},
			wantErr: `cross-os job setup-go go-version-file = "tools/go.mod", want go.mod`,
		},
		{
			name: "aliased baseline step yamlMutateStepRun",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				_, macStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
					return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
				})
				yamlMutateStepRun(t, macStep, "go test -count=1", "go test -race -count=1")
			},
			wantErr: "macOS baseline line[",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := mutateCrossOSDoc(t, aliasedStepDoc, tc.mutate)
			if mutated == aliasedStepYAML {
				t.Fatalf("test setup error: mutation %q produced no change", tc.name)
			}
			assertSiblingJobsUnchanged(t, aliasedStepYAML, mutated, ciBuildChecksJob, "unrelated-matrix")
			err := checkCrossOSMatrixCIWorkflow(mutated)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkCrossOSMatrixCIWorkflow(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}

	aliasedWithYAML := buildAliasedWorkflow(t, true)
	assertWorkflowHasAliasedSteps(t, aliasedWithYAML, true)
	if err := checkCrossOSMatrixCIWorkflow(aliasedWithYAML); err != nil {
		t.Fatalf("checkCrossOSMatrixCIWorkflow rejected valid setup-go with alias: %v", err)
	}
	mutatedWith := mutateCrossOSWorkflowYAML(t, aliasedWithYAML, func(t *testing.T, _, crossOS *yaml.Node) {
		steps := yamlMustMapValue(t, crossOS, "steps")
		withNode := yamlMustMapValue(t, steps.Content[1], "with")
		yamlSetMapScalar(withNode, "go-version-file", "!!str", "tools/go.mod")
	})
	if mutatedWith == aliasedWithYAML {
		t.Fatal("test setup error: with alias mutation produced no change")
	}
	assertSiblingJobsUnchanged(t, aliasedWithYAML, mutatedWith, ciBuildChecksJob, "unrelated-matrix")
	if err := checkCrossOSMatrixCIWorkflow(mutatedWith); err == nil || !strings.Contains(err.Error(), `cross-os job setup-go go-version-file = "tools/go.mod", want go.mod`) {
		t.Fatalf("checkCrossOSMatrixCIWorkflow(with alias mutant) err = %v, want go-version-file mismatch", err)
	}

	buildMergedYAMLFrom := func(t *testing.T, srcYAML string, seqMerge bool) string {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, srcYAML)
		usedAnchors := collectYAMLAnchors(doc)
		root := doc.Content[0]
		jobs := yamlMustMapValue(t, root, "jobs")
		buildJob := yamlMustMapValue(t, jobs, ciBuildChecksJob)
		crossOS := yamlMustMapValue(t, jobs, "cross-os")
		crossSteps := yamlMustMapValue(t, crossOS, "steps")

		buildCheckout, buildSetupGo := findNamedStepsInJob(t, buildJob)
		checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
		checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "base_checkout")
		buildSetupGoWith, ok := yamlMapLookup(buildSetupGo, "with")
		if !ok || buildSetupGoWith == nil {
			t.Fatal("test setup error: build setup-go step missing with mapping")
		}
		setupGoWithTarget := resolveYAMLAliasReadOnly(buildSetupGoWith)
		setupGoWithAnchor := ensureYAMLAnchor(usedAnchors, setupGoWithTarget, "base_setup_go_with")

		crossSteps.Content[0] = &yaml.Node{
			Kind: yaml.MappingNode,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"},
				{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget},
			},
		}
		if seqMerge {
			overrideWith := &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "cache"},
					{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"},
				},
			}
			overrideAnchor := ensureYAMLAnchor(usedAnchors, overrideWith, "override_with")
			addEarlierUnrelatedMatrixJobYAML(t, root)
			unrelatedJob := yamlMustMapValue(t, jobs, "unrelated-matrix")
			yamlSetMapValue(unrelatedJob, "x-override-with", overrideWith)
			if crossSteps.Content[1].Kind == yaml.AliasNode {
				crossSteps.Content[1] = cloneDetachedYAMLNode(resolveYAMLAliasReadOnly(crossSteps.Content[1]), nil)
			}
			yamlSetMapValue(crossSteps.Content[1], "with", &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"},
					{Kind: yaml.SequenceNode, Content: []*yaml.Node{
						{Kind: yaml.AliasNode, Value: overrideAnchor, Alias: overrideWith},
						{Kind: yaml.AliasNode, Value: setupGoWithAnchor, Alias: setupGoWithTarget},
					}},
				},
			})
		} else {
			if crossSteps.Content[1].Kind == yaml.AliasNode {
				crossSteps.Content[1] = cloneDetachedYAMLNode(resolveYAMLAliasReadOnly(crossSteps.Content[1]), nil)
			}
			yamlSetMapValue(crossSteps.Content[1], "with", &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"},
					{Kind: yaml.AliasNode, Value: setupGoWithAnchor, Alias: setupGoWithTarget},
				},
			})
		}
		out, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	// Pre-existing anchor shared by build, a third job (lint), and cross-os
	// must preserve its original anchor name across alias and merge-key fixtures.
	testThreeJobSharedCheckoutFrom := func(t *testing.T, srcYAML, preferredAnchor string) {
		t.Helper()
		threeJobDoc := parseWorkflowYAMLNode(t, srcYAML)
		usedAnchors := collectYAMLAnchors(threeJobDoc)
		threeJobs := yamlMustMapValue(t, threeJobDoc.Content[0], "jobs")
		threeBuildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, threeJobs, ciBuildChecksJob))
		if threeBuildCheckout == nil {
			t.Fatal("test setup error: missing build checkout step")
		}
		checkoutTarget := resolveYAMLAliasReadOnly(threeBuildCheckout)
		expectedAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, preferredAnchor)
		lintJob := &yaml.Node{
			Kind: yaml.MappingNode,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "runs-on"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "ubuntu-latest"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "steps"},
				{Kind: yaml.SequenceNode, Content: []*yaml.Node{
					{Kind: yaml.AliasNode, Value: expectedAnchor, Alias: checkoutTarget},
					{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "echo lint"},
						},
					},
				}},
			},
		}
		yamlSetMapValue(threeJobs, "lint", lintJob)
		threeJobYAMLBytes, err := yaml.Marshal(threeJobDoc)
		if err != nil {
			t.Fatal(err)
		}
		threeJobYAML := string(threeJobYAMLBytes)

		aliasedThreeJob := buildAliasedWorkflowFrom(t, threeJobYAML, false)
		aliasedThreeDoc := parseWorkflowYAMLNode(t, aliasedThreeJob)
		aliasedThreeJobs := yamlMustMapValue(t, aliasedThreeDoc.Content[0], "jobs")
		resBuildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, aliasedThreeJobs, ciBuildChecksJob))
		resCrossCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, aliasedThreeJobs, "cross-os"))
		resLintCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, aliasedThreeJobs, "lint"))
		if resCrossCheckout.Kind != yaml.AliasNode || resCrossCheckout.Value != expectedAnchor ||
			resolveYAMLAliasReadOnly(resCrossCheckout) != resolveYAMLAliasReadOnly(resBuildCheckout) ||
			resolveYAMLAliasReadOnly(resCrossCheckout).Anchor != expectedAnchor ||
			resLintCheckout.Kind != yaml.AliasNode || resLintCheckout.Value != expectedAnchor ||
			resolveYAMLAliasReadOnly(resLintCheckout) != resolveYAMLAliasReadOnly(resBuildCheckout) {
			t.Fatalf("expected existing &%s/*%s anchor preserved across build, lint, and cross-os:\n%s", expectedAnchor, expectedAnchor, aliasedThreeJob)
		}
		if err := checkCrossOSMatrixCIWorkflow(aliasedThreeJob); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected 3-job shared checkout alias: %v", err)
		}
		mutatedThreeJob := mutateCrossOSWorkflowYAML(t, aliasedThreeJob, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
		})
		assertSiblingJobsUnchanged(t, aliasedThreeJob, mutatedThreeJob, ciBuildChecksJob, "lint")
		if err := checkCrossOSMatrixCIWorkflow(mutatedThreeJob); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
			t.Fatalf("3-job checkout mutant err = %v, want SHA-pin failure", err)
		}
		mergedThreeJob := buildMergedYAMLFrom(t, threeJobYAML, false)
		if err := checkCrossOSMatrixCIWorkflow(mergedThreeJob); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected 3-job merge-key shared checkout: %v", err)
		}
	}

	t.Run("merge keys and nested alias detachment", func(t *testing.T) {
		buildMergedYAML := func(t *testing.T, seqMerge bool) string {
			return buildMergedYAMLFrom(t, ci, seqMerge)
		}

		for _, seqMerge := range []bool{false, true} {
			mergedYAML := buildMergedYAML(t, seqMerge)
			if err := checkCrossOSMatrixCIWorkflow(mergedYAML); err != nil {
				t.Fatalf("checkCrossOSMatrixCIWorkflow(seqMerge=%v) rejected valid merge-key workflow: %v", seqMerge, err)
			}
			mergedDoc := parseWorkflowYAMLNode(t, mergedYAML)
			// Read-only yamlMapLookup resolves keys through <<: *base_checkout.
			crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, yamlMustMapValue(t, mergedDoc.Content[0], "jobs"), "cross-os"), "steps")
			if uses, ok := yamlMapLookup(crossSteps.Content[0], "uses"); !ok || !strings.HasPrefix(uses.Value, "actions/checkout@") {
				t.Fatalf("yamlMapLookup on merge-key step failed: ok=%v node=%v", ok, uses)
			}
			mutCheckout := mutateCrossOSDoc(t, mergedDoc, func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				usesNode := yamlMustMapValue(t, steps.Content[0], "uses")
				if !strings.HasPrefix(usesNode.Value, "actions/checkout@") {
					t.Fatalf("merged uses = %q, want actions/checkout@", usesNode.Value)
				}
				yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
			})
			assertSiblingJobsUnchanged(t, mergedYAML, mutCheckout, ciBuildChecksJob)
			if err := checkCrossOSMatrixCIWorkflow(mutCheckout); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
				t.Fatalf("mutated merge-key checkout err = %v, want SHA-pin failure", err)
			}
			mutSetupGo := mutateCrossOSDoc(t, mergedDoc, func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				if seqMerge {
					if cacheNode := yamlMustMapValue(t, withNode, "cache"); cacheNode.Value != "true" {
						t.Fatalf("seq-merged cache = %q, want true", cacheNode.Value)
					}
				}
				yamlSetMapScalar(withNode, "go-version-file", "!!str", "tools/go.mod")
			})
			assertSiblingJobsUnchanged(t, mergedYAML, mutSetupGo, ciBuildChecksJob)
			if err := checkCrossOSMatrixCIWorkflow(mutSetupGo); err == nil || !strings.Contains(err.Error(), `cross-os job setup-go go-version-file = "tools/go.mod", want go.mod`) {
				t.Fatalf("mutated merge-key setup-go err = %v, want go-version-file mismatch", err)
			}
		}

		// Nested AliasNode inside a dereferenced mapping must detach completely
		// rather than keeping external or cross-field links on marshal.
		nestedYAML := `jobs:
  other:
    steps:
      - &step_a
        env: &inner_env
          KEY: orig
        with: *inner_env
        run: echo hi
  cross-os:
    steps:
      - *step_a
`
		nestedDoc := parseWorkflowYAMLNode(t, nestedYAML)
		crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, yamlMustMapValue(t, nestedDoc.Content[0], "jobs"), "cross-os"), "steps")
		withNode := yamlMustMapValue(t, crossSteps.Content[0], "with")
		yamlSetMapScalar(withNode, "KEY", "!!str", "mutated")
		reMarshaled, err := yaml.Marshal(nestedDoc)
		if err != nil {
			t.Fatal(err)
		}
		reDoc := parseWorkflowYAMLNode(t, string(reMarshaled))
		reJobs := yamlMustMapValue(t, reDoc.Content[0], "jobs")
		otherSteps := yamlMustMapValue(t, yamlMustMapValue(t, reJobs, "other"), "steps")
		otherEnv := yamlMustMapValue(t, otherSteps.Content[0], "env")
		if got, ok := yamlMapLookup(otherEnv, "KEY"); !ok || got.Value != "orig" {
			t.Fatalf("mutation of nested alias leaked to sibling job inner_env: ok=%v val=%v", ok, got)
		}
		reCrossSteps := yamlMustMapValue(t, yamlMustMapValue(t, reJobs, "cross-os"), "steps")
		crossEnv, _ := yamlMapLookup(reCrossSteps.Content[0], "env")
		crossWith, _ := yamlMapLookup(reCrossSteps.Content[0], "with")
		if got, ok := yamlMapLookup(crossWith, "KEY"); !ok || got.Value != "mutated" {
			t.Fatalf("cross-os with KEY = %v (%v), want mutated", got, ok)
		}
		if got, ok := yamlMapLookup(crossEnv, "KEY"); !ok || got.Value != "orig" {
			t.Fatalf("nested alias inside detached step leaked to sibling field env: got %v (%v), want orig", got, ok)
		}
		// Non-mapping / nil targets must not panic in yamlSetMapValue.
		yamlSetMapValue(nil, "k", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "v"})
		yamlSetMapValue(&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "scalar"}, "k", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "v"})

		// Quoted "<<" and explicit !!str << are literal string keys (not YAML
		// merge keys) and must neither resolve via yamlMapLookup nor merge via
		// yamlExpandMergeKeys.
		for _, nonMergeYAML := range []string{
			"base: &base\n  x: from_base\nobj:\n  \"<<\": *base\n  keep: yes\n",
			"base: &base\n  x: from_base\nobj:\n  !!str <<: *base\n  keep: yes\n",
		} {
			nonMergeDoc := parseWorkflowYAMLNode(t, nonMergeYAML)
			objNode := yamlMustMapValue(t, nonMergeDoc.Content[0], "obj")
			if got, ok := yamlMapLookup(objNode, "x"); ok || got != nil {
				t.Fatalf("non-merge \"<<\" resolved merged key x (%q): got %v (%v), want false", nonMergeYAML, got, ok)
			}
			if got, ok := yamlMapLookup(objNode, "<<"); !ok || got == nil {
				t.Fatalf("non-merge \"<<\" missing literal key lookup (%q): ok=%v got=%v", nonMergeYAML, ok, got)
			}
			yamlExpandMergeKeys(objNode)
			if got, ok := yamlMapLookup(objNode, "x"); ok || got != nil {
				t.Fatalf("yamlExpandMergeKeys merged non-merge \"<<\" (%q): got %v (%v), want false", nonMergeYAML, got, ok)
			}
			if got, ok := yamlMapLookup(objNode, "keep"); !ok || got.Value != "yes" {
				t.Fatalf("obj keep (%q) = %v (%v), want yes", nonMergeYAML, got, ok)
			}
		}
		explicitStrNode := &yaml.Node{
			Kind: yaml.MappingNode,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "<<"},
				{Kind: yaml.MappingNode, Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "x"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "from_base"},
				}},
			},
		}
		if got, ok := yamlMapLookup(explicitStrNode, "x"); ok || got != nil {
			t.Fatalf("programmatic !!str << resolved merged key x: got %v (%v), want false", got, ok)
		}
		if !isYAMLMergeKey(&yaml.Node{Kind: yaml.ScalarNode, Value: "<<"}) {
			t.Fatal("isYAMLMergeKey missed plain programmatic << node")
		}

		testThreeJobSharedCheckoutFrom(t, ci, "checkout")

		for _, preAnchor := range []string{"checkout", "pinned_checkout"} {
			preDoc := parseWorkflowYAMLNode(t, ci)
			usedAnchors := collectYAMLAnchors(preDoc)
			preJobs := yamlMustMapValue(t, preDoc.Content[0], "jobs")
			preBuildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, ciBuildChecksJob))
			preBuildCheckoutTarget := resolveYAMLAliasReadOnly(preBuildCheckout)
			anchorName := ensureYAMLAnchor(usedAnchors, preBuildCheckoutTarget, preAnchor)
			preCrossSteps := yamlMustMapValue(t, yamlMustMapValue(t, preJobs, "cross-os"), "steps")
			preCrossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: anchorName, Alias: preBuildCheckoutTarget}
			preBytes, err := yaml.Marshal(preDoc)
			if err != nil {
				t.Fatal(err)
			}
			// Pass a different preferred name ("other_checkout") to verify
			// testThreeJobSharedCheckoutFrom preserves the pre-shared anchor dynamically.
			testThreeJobSharedCheckoutFrom(t, string(preBytes), "other_checkout")
		}
	})

	checkPreSharedBetweenBuildAndCrossOS := func(t *testing.T, srcYAML string) {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, srcYAML)
		usedAnchors := collectYAMLAnchors(doc)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, ciBuildChecksJob))
		checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
		setupGoTarget := resolveYAMLAliasReadOnly(buildSetupGo)
		crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, jobs, "cross-os"), "steps")
		checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "checkout")
		setupGoAnchor := ensureYAMLAnchor(usedAnchors, setupGoTarget, "setup_go")
		crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
		crossSteps.Content[1] = &yaml.Node{Kind: yaml.AliasNode, Value: setupGoAnchor, Alias: setupGoTarget}
		preSharedBytes, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		preSharedYAML := string(preSharedBytes)

		rebuiltStepAlias := buildAliasedWorkflowFrom(t, preSharedYAML, false)
		assertWorkflowHasAliasedSteps(t, rebuiltStepAlias, false)
		rebuiltDoc := parseWorkflowYAMLNode(t, rebuiltStepAlias)
		rebuiltCrossCheckout := yamlMustMapValue(t, yamlMustMapValue(t, yamlMustMapValue(t, rebuiltDoc.Content[0], "jobs"), "cross-os"), "steps").Content[0]
		if rebuiltCrossCheckout.Value != checkoutAnchor || resolveYAMLAliasReadOnly(rebuiltCrossCheckout).Anchor != checkoutAnchor {
			t.Fatalf("expected pre-shared &%s/*%s anchor preserved:\n%s", checkoutAnchor, checkoutAnchor, rebuiltStepAlias)
		}
		if err := checkCrossOSMatrixCIWorkflow(rebuiltStepAlias); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared workflow: %v", err)
		}
		mutCheckout := mutateCrossOSWorkflowYAML(t, rebuiltStepAlias, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
		})
		assertSiblingJobsUnchanged(t, rebuiltStepAlias, mutCheckout, ciBuildChecksJob, "unrelated-matrix")
		if err := checkCrossOSMatrixCIWorkflow(mutCheckout); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
			t.Fatalf("pre-shared checkout mutant err = %v, want SHA-pin failure", err)
		}

		rebuiltWithAlias := buildAliasedWorkflowFrom(t, preSharedYAML, true)
		assertWorkflowHasAliasedSteps(t, rebuiltWithAlias, true)
		if err := checkCrossOSMatrixCIWorkflow(rebuiltWithAlias); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared with-alias workflow: %v", err)
		}
		mutWith := mutateCrossOSWorkflowYAML(t, rebuiltWithAlias, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			withNode := yamlMustMapValue(t, steps.Content[1], "with")
			yamlSetMapScalar(withNode, "go-version-file", "!!str", "tools/go.mod")
		})
		assertSiblingJobsUnchanged(t, rebuiltWithAlias, mutWith, ciBuildChecksJob, "unrelated-matrix")
		if err := checkCrossOSMatrixCIWorkflow(mutWith); err == nil || !strings.Contains(err.Error(), `cross-os job setup-go go-version-file = "tools/go.mod", want go.mod`) {
			t.Fatalf("pre-shared with mutant err = %v, want go-version-file mismatch", err)
		}
	}

	t.Run("handles pre-shared checkout anchor between build and cross-os", func(t *testing.T) {
		checkPreSharedBetweenBuildAndCrossOS(t, ci)
	})

	t.Run("handles pre-shared pinned_checkout across build lint and cross-os", func(t *testing.T) {
		doc := parseWorkflowYAMLNode(t, ci)
		usedAnchors := collectYAMLAnchors(doc)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, ciBuildChecksJob))
		checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
		crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, jobs, "cross-os"), "steps")
		checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "pinned_checkout")
		crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
		lintJob := &yaml.Node{
			Kind: yaml.MappingNode,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "runs-on"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "ubuntu-latest"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "steps"},
				{Kind: yaml.SequenceNode, Content: []*yaml.Node{
					{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget},
					{
						Kind: yaml.MappingNode,
						Content: []*yaml.Node{
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
							{Kind: yaml.ScalarNode, Tag: "!!str", Value: "echo lint"},
						},
					},
				}},
			},
		}
		yamlSetMapValue(jobs, "lint", lintJob)
		srcBytes, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		srcYAML := string(srcBytes)

		aliased := buildAliasedWorkflowFrom(t, srcYAML, false)
		assertWorkflowHasAliasedSteps(t, aliased, false)
		if err := checkCrossOSMatrixCIWorkflow(aliased); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared pinned_checkout workflow: %v", err)
		}
		mut := mutateCrossOSWorkflowYAML(t, aliased, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
		})
		assertSiblingJobsUnchanged(t, aliased, mut, ciBuildChecksJob, "lint", "unrelated-matrix")
		if err := checkCrossOSMatrixCIWorkflow(mut); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
			t.Fatalf("pre-shared pinned_checkout mutant err = %v, want SHA-pin failure", err)
		}
		merged := buildMergedYAMLFrom(t, srcYAML, false)
		if err := checkCrossOSMatrixCIWorkflow(merged); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared pinned_checkout merge workflow: %v", err)
		}
	})

	// Regression guard: when build and lint already share a checkout anchor, fixture
	// builders must reuse it instead of renaming it and leaving lint with an unknown alias.
	aliasLintCheckoutStep := func(t *testing.T, jobs *yaml.Node, anchorName string, checkoutTarget *yaml.Node) {
		t.Helper()
		lintJob := yamlMustMapValue(t, jobs, "lint")
		lintSteps := yamlMustMapValue(t, lintJob, "steps")
		lintCheckout, _ := findNamedStepsInJob(t, lintJob)
		if lintCheckout == nil {
			t.Fatal("test setup error: missing lint checkout step")
		}
		replaced := false
		for i, step := range lintSteps.Content {
			if step == lintCheckout {
				lintSteps.Content[i] = &yaml.Node{Kind: yaml.AliasNode, Value: anchorName, Alias: checkoutTarget}
				replaced = true
				break
			}
		}
		if !replaced {
			t.Fatal("test setup error: lint checkout step was not replaced")
		}
	}

	resolveBuildCheckoutAnchor := func(t *testing.T, workflowYAML string) string {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, workflowYAML)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, ciBuildChecksJob))
		return resolveYAMLAliasReadOnly(buildCheckout).Anchor
	}

	distinctFallbackAnchor := func(existingAnchor string) string {
		if existingAnchor == "existing_shared_checkout" {
			return "other_shared_checkout"
		}
		return "existing_shared_checkout"
	}

	buildAndLintSharedCheckoutYAMLFrom := func(t *testing.T, srcYAML, fallbackAnchor string) string {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, srcYAML)
		usedAnchors := collectYAMLAnchors(doc)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, ciBuildChecksJob))
		checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
		resolvedAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, fallbackAnchor)
		aliasLintCheckoutStep(t, jobs, resolvedAnchor, checkoutTarget)
		out, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	buildAndLintSharedCheckoutYAML := func(t *testing.T, anchorName string) string {
		t.Helper()
		return buildAndLintSharedCheckoutYAMLFrom(t, ci, anchorName)
	}

	t.Run("preserves existing shared checkout anchor between build and lint", func(t *testing.T) {
		runPreservedSharedCheckoutCase := func(t *testing.T, preSharedLintYAML string) {
			t.Helper()
			checkPreSharedBetweenBuildAndCrossOS(t, preSharedLintYAML)
			testThreeJobSharedCheckoutFrom(t, preSharedLintYAML, "ignored_preferred_checkout")

			doc := parseWorkflowYAMLNode(t, preSharedLintYAML)
			usedAnchors := collectYAMLAnchors(doc)
			jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
			buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, ciBuildChecksJob))
			checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
			expectedAnchor := checkoutTarget.Anchor
			if expectedAnchor == "" {
				t.Fatal("test setup error: build checkout step missing anchor in input workflow")
			}
			lintCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, "lint"))
			if lintCheckout == nil || lintCheckout.Kind != yaml.AliasNode || lintCheckout.Value != expectedAnchor ||
				resolveYAMLAliasReadOnly(lintCheckout) != checkoutTarget {
				t.Fatalf("test setup error: lint checkout step = %#v, want alias *%s to build checkout", lintCheckout, expectedAnchor)
			}
			checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "pinned_checkout")
			if checkoutAnchor != expectedAnchor {
				t.Fatalf("ensureYAMLAnchor returned %q, want preserved %q", checkoutAnchor, expectedAnchor)
			}
			crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, jobs, "cross-os"), "steps")
			crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
			outBytes, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			outYAML := string(outBytes)
			var parsed map[string]any
			if err := yaml.Unmarshal([]byte(outYAML), &parsed); err != nil {
				t.Fatalf("generated workflow failed yaml.Unmarshal (dangling/unknown alias?): %v\n%s", err, outYAML)
			}
			if err := checkCrossOSMatrixCIWorkflow(outYAML); err != nil {
				t.Fatalf("checkCrossOSMatrixCIWorkflow rejected preserved shared build+lint workflow: %v", err)
			}
		}

		for _, preferred := range []string{"existing_shared_checkout", "checkout"} {
			t.Run("anchor_"+preferred, func(t *testing.T) {
				runPreservedSharedCheckoutCase(t, buildAndLintSharedCheckoutYAML(t, preferred))
			})
		}

		t.Run("preserves pre-anchored input workflow regardless of builder fallback", func(t *testing.T) {
			preAnchoredYAML := buildAndLintSharedCheckoutYAML(t, "checkout")
			preAnchor := resolveBuildCheckoutAnchor(t, preAnchoredYAML)
			if preAnchor == "" {
				t.Fatal("test setup error: preAnchoredYAML build checkout step missing anchor")
			}
			rebuilt := buildAndLintSharedCheckoutYAMLFrom(t, preAnchoredYAML, distinctFallbackAnchor(preAnchor))
			if got := resolveBuildCheckoutAnchor(t, rebuilt); got != preAnchor {
				t.Fatalf("builder overwrote pre-existing checkout anchor to %q, want %q", got, preAnchor)
			}
			runPreservedSharedCheckoutCase(t, rebuilt)
		})
	})

	t.Run("avoids anchor name collisions across document", func(t *testing.T) {
		doc := parseWorkflowYAMLNode(t, ci)
		collidingMap := &yaml.Node{Kind: yaml.MappingNode}
		for i, anchor := range []string{
			"pinned_checkout",
			"pinned_setup_go",
			"pinned_setup_go_with",
			"shared_mac_baseline",
			"base_checkout",
			"base_setup_go_with",
			"override_with",
		} {
			collidingMap.Content = append(collidingMap.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprintf("k_%d", i)},
				&yaml.Node{
					Kind:   yaml.MappingNode,
					Anchor: anchor,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "sentinel"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: anchor},
					},
				},
			)
		}
		yamlSetMapValue(doc.Content[0], "x-existing-anchors", collidingMap)
		collidingBytes, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		collidingYAML := string(collidingBytes)

		for _, aliasWithOnly := range []bool{false, true} {
			aliased := buildAliasedWorkflowFrom(t, collidingYAML, aliasWithOnly)
			assertWorkflowHasAliasedSteps(t, aliased, aliasWithOnly)
			if err := checkCrossOSMatrixCIWorkflow(aliased); err != nil {
				t.Fatalf("collision-avoidance aliased (aliasWithOnly=%v) rejected: %v", aliasWithOnly, err)
			}
		}
		for _, seqMerge := range []bool{false, true} {
			merged := buildMergedYAMLFrom(t, collidingYAML, seqMerge)
			_ = parseWorkflowYAMLNode(t, merged)
			if err := checkCrossOSMatrixCIWorkflow(merged); err != nil {
				t.Fatalf("collision-avoidance merged (seqMerge=%v) rejected: %v", seqMerge, err)
			}
		}
	})

	t.Run("detaches anchors defined in cross-os referenced by later jobs", func(t *testing.T) {
		assertResolvedSiblingJobsEqual := func(t *testing.T, origYAML, mutatedYAML string, siblingKeys ...string) {
			t.Helper()
			var origAny, mutAny map[string]any
			if err := yaml.Unmarshal([]byte(origYAML), &origAny); err != nil {
				t.Fatalf("unmarshaling origYAML: %v", err)
			}
			if err := yaml.Unmarshal([]byte(mutatedYAML), &mutAny); err != nil {
				t.Fatalf("unmarshaling mutatedYAML (possible dangling anchor): %v\n%s", err, mutatedYAML)
			}
			origJobs := origAny["jobs"].(map[string]any)
			mutJobs := mutAny["jobs"].(map[string]any)
			for _, k := range siblingKeys {
				if !reflect.DeepEqual(origJobs[k], mutJobs[k]) {
					t.Fatalf("mutating cross-os leaked into later job %q:\ngot:  %#v\nwant: %#v", k, mutJobs[k], origJobs[k])
				}
			}
		}

		testDetachesAnchorsFrom := func(t *testing.T, srcYAML string) {
			t.Helper()
			sharedDoc := parseWorkflowYAMLNode(t, srcYAML)
			usedAnchors := collectYAMLAnchors(sharedDoc)
			jobs := yamlMustMapValue(t, sharedDoc.Content[0], "jobs")
			crossOS := yamlMustMapValue(t, jobs, "cross-os")
			crossSteps := yamlMustMapValue(t, crossOS, "steps")

			crossCheckout := crossSteps.Content[0]
			crossSetupGo := crossSteps.Content[1]
			crossSetupGoWith, ok := yamlMapLookup(crossSetupGo, "with")
			if !ok || crossSetupGoWith == nil {
				t.Fatal("test setup error: cross-os setup-go missing with mapping")
			}
			_, crossMacStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
			})

			expectCrossCheckoutAlias := crossCheckout.Kind == yaml.AliasNode
			expectCrossSetupGoAlias := crossSetupGo.Kind == yaml.AliasNode
			rawCrossWith, hasRawCrossWith := findRawMapValue(crossSetupGo, "with")
			expectCrossWithAlias := hasRawCrossWith && rawCrossWith.Kind == yaml.AliasNode

			checkoutTarget := resolveYAMLAliasReadOnly(crossCheckout)
			setupGoTarget := resolveYAMLAliasReadOnly(crossSetupGo)
			setupGoWithTarget := resolveYAMLAliasReadOnly(crossSetupGoWith)
			macTarget := resolveYAMLAliasReadOnly(crossMacStep)

			checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "cross_checkout")
			setupGoAnchor := ensureYAMLAnchor(usedAnchors, setupGoTarget, "cross_setup_go")
			setupGoWithAnchor := ensureYAMLAnchor(usedAnchors, setupGoWithTarget, "cross_setup_go_with")
			macAnchor := ensureYAMLAnchor(usedAnchors, macTarget, "cross_mac_baseline")

			// Exercise internal aliases inside cross-os only for cross-os-owned
			// targets so detachSubtreeExternalAliases performs _local anchor
			// renaming without asserting ownership over build-defined anchors.
			var wantCheckoutLocalAnchor string
			if !expectCrossCheckoutAlias {
				yamlSetMapValue(crossOS, "x-internal-checkout", &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget})
				wantCheckoutLocalAnchor = checkoutAnchor + "_local"
			}
			var wantWithLocalAnchor string
			if !expectCrossSetupGoAlias && !expectCrossWithAlias && hasRawCrossWith {
				yamlSetMapValue(crossOS, "x-internal-with", &yaml.Node{Kind: yaml.AliasNode, Value: setupGoWithAnchor, Alias: setupGoWithTarget})
				wantWithLocalAnchor = setupGoWithAnchor + "_local"
			}
			laterReuseJob := &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "runs-on"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "macos-latest"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "steps"},
					{Kind: yaml.SequenceNode, Content: []*yaml.Node{
						{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget},
						{Kind: yaml.AliasNode, Value: setupGoAnchor, Alias: setupGoTarget},
						{Kind: yaml.AliasNode, Value: macAnchor, Alias: macTarget},
					}},
				},
			}
			laterWithOnlyJob := &yaml.Node{
				Kind: yaml.MappingNode,
				Content: []*yaml.Node{
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "runs-on"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "ubuntu-latest"},
					{Kind: yaml.ScalarNode, Tag: "!!str", Value: "steps"},
					{Kind: yaml.SequenceNode, Content: []*yaml.Node{
						{
							Kind: yaml.MappingNode,
							Content: []*yaml.Node{
								{Kind: yaml.ScalarNode, Tag: "!!str", Value: "uses"},
								{Kind: yaml.ScalarNode, Tag: "!!str", Value: "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"},
								{Kind: yaml.ScalarNode, Tag: "!!str", Value: "with"},
								{Kind: yaml.AliasNode, Value: setupGoWithAnchor, Alias: setupGoWithTarget},
							},
						},
					}},
				},
			}
			yamlSetMapValue(jobs, "later-reuse", laterReuseJob)
			yamlSetMapValue(jobs, "later-with-only", laterWithOnlyJob)
			baseSharedBytes, err := yaml.Marshal(sharedDoc)
			if err != nil {
				t.Fatal(err)
			}
			baseSharedYAML := string(baseSharedBytes)
			verifyDoc := parseWorkflowYAMLNode(t, baseSharedYAML)
			verifyCrossSteps := yamlMustMapValue(t, yamlMustMapValue(t, yamlMustMapValue(t, verifyDoc.Content[0], "jobs"), "cross-os"), "steps")
			if expectCrossCheckoutAlias && verifyCrossSteps.Content[0].Kind != yaml.AliasNode {
				t.Fatalf("test setup error: expected cross-os checkout to remain yaml.AliasNode in baseSharedYAML:\n%s", baseSharedYAML)
			}
			if expectCrossSetupGoAlias && verifyCrossSteps.Content[1].Kind != yaml.AliasNode {
				t.Fatalf("test setup error: expected cross-os setup-go to remain yaml.AliasNode in baseSharedYAML:\n%s", baseSharedYAML)
			}
			if expectCrossWithAlias {
				if verifyWith, ok := findRawMapValue(verifyCrossSteps.Content[1], "with"); !ok || verifyWith.Kind != yaml.AliasNode {
					t.Fatalf("test setup error: expected cross-os setup-go with to remain yaml.AliasNode in baseSharedYAML:\n%s", baseSharedYAML)
				}
			}
			if err := checkCrossOSMatrixCIWorkflow(baseSharedYAML); err != nil {
				t.Fatalf("checkCrossOSMatrixCIWorkflow rejected workflow with cross-os shared anchors: %v", err)
			}

			for _, tc := range []struct {
				name            string
				mutate          func(t *testing.T, _, crossOS *yaml.Node)
				wantErr         string
				wantLocalAnchor string
			}{
				{
					name: "checkout step",
					mutate: func(t *testing.T, _, crossOS *yaml.Node) {
						steps := yamlMustMapValue(t, crossOS, "steps")
						yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
					},
					wantErr:         "must use a SHA-pinned actions/checkout action",
					wantLocalAnchor: wantCheckoutLocalAnchor,
				},
				{
					name: "setup-go with mapping",
					mutate: func(t *testing.T, _, crossOS *yaml.Node) {
						steps := yamlMustMapValue(t, crossOS, "steps")
						withNode := yamlMustMapValue(t, steps.Content[1], "with")
						yamlSetMapScalar(withNode, "go-version-file", "!!str", "tools/go.mod")
					},
					wantErr:         `cross-os job setup-go go-version-file = "tools/go.mod", want go.mod`,
					wantLocalAnchor: wantWithLocalAnchor,
				},
				{
					name: "macOS baseline run",
					mutate: func(t *testing.T, _, crossOS *yaml.Node) {
						_, macStep, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
							return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
						})
						yamlMutateStepRun(t, macStep, "go test -count=1", "go test -race -count=1")
					},
					wantErr: "macOS baseline line[",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					mutated := mutateCrossOSDoc(t, parseWorkflowYAMLNode(t, baseSharedYAML), tc.mutate)
					assertResolvedSiblingJobsEqual(t, baseSharedYAML, mutated, ciBuildChecksJob, "later-reuse", "later-with-only")
					if tc.wantLocalAnchor != "" && (!strings.Contains(mutated, "&"+tc.wantLocalAnchor) || !strings.Contains(mutated, "*"+tc.wantLocalAnchor)) {
						t.Fatalf("expected %s internal anchor/alias rename in mutated YAML:\n%s", tc.wantLocalAnchor, mutated)
					}
					if err := checkCrossOSMatrixCIWorkflow(mutated); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("checkCrossOSMatrixCIWorkflow(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
					}
				})
			}
		}

		t.Run("base workflow", func(t *testing.T) {
			testDetachesAnchorsFrom(t, ci)
		})
		t.Run("cross-os checkout already aliases build step", func(t *testing.T) {
			preAliasedDoc := parseWorkflowYAMLNode(t, ci)
			usedAnchors := collectYAMLAnchors(preAliasedDoc)
			preJobs := yamlMustMapValue(t, preAliasedDoc.Content[0], "jobs")
			buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, ciBuildChecksJob))
			checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
			checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "checkout")
			crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, preJobs, "cross-os"), "steps")
			crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
			preAliasedBytes, err := yaml.Marshal(preAliasedDoc)
			if err != nil {
				t.Fatal(err)
			}
			testDetachesAnchorsFrom(t, string(preAliasedBytes))
		})
		t.Run("cross-os checkout and setup-go already alias build steps", func(t *testing.T) {
			preAliasedDoc := parseWorkflowYAMLNode(t, ci)
			usedAnchors := collectYAMLAnchors(preAliasedDoc)
			preJobs := yamlMustMapValue(t, preAliasedDoc.Content[0], "jobs")
			buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, ciBuildChecksJob))
			checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
			setupGoTarget := resolveYAMLAliasReadOnly(buildSetupGo)
			checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "pinned_checkout")
			setupGoAnchor := ensureYAMLAnchor(usedAnchors, setupGoTarget, "pinned_setup_go")
			crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, preJobs, "cross-os"), "steps")
			crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
			crossSteps.Content[1] = &yaml.Node{Kind: yaml.AliasNode, Value: setupGoAnchor, Alias: setupGoTarget}
			preAliasedBytes, err := yaml.Marshal(preAliasedDoc)
			if err != nil {
				t.Fatal(err)
			}
			testDetachesAnchorsFrom(t, string(preAliasedBytes))
		})
		t.Run("cross-os checkout and setup-go with already alias build steps", func(t *testing.T) {
			preAliasedDoc := parseWorkflowYAMLNode(t, ci)
			usedAnchors := collectYAMLAnchors(preAliasedDoc)
			preJobs := yamlMustMapValue(t, preAliasedDoc.Content[0], "jobs")
			buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, ciBuildChecksJob))
			checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
			buildWith, ok := yamlMapLookup(buildSetupGo, "with")
			if !ok || buildWith == nil {
				t.Fatal("test setup error: build setup-go step missing with mapping")
			}
			buildWithTarget := resolveYAMLAliasReadOnly(buildWith)
			checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, "checkout")
			buildWithAnchor := ensureYAMLAnchor(usedAnchors, buildWithTarget, "shared_setup_go_with")
			crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, preJobs, "cross-os"), "steps")
			crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
			if crossSteps.Content[1].Kind == yaml.AliasNode {
				crossSteps.Content[1] = cloneDetachedYAMLNode(resolveYAMLAliasReadOnly(crossSteps.Content[1]), nil)
			}
			yamlSetMapValue(crossSteps.Content[1], "with", &yaml.Node{Kind: yaml.AliasNode, Value: buildWithAnchor, Alias: buildWithTarget})
			preAliasedBytes, err := yaml.Marshal(preAliasedDoc)
			if err != nil {
				t.Fatal(err)
			}
			testDetachesAnchorsFrom(t, string(preAliasedBytes))
		})
		t.Run("preserves existing shared build+lint checkout anchor during detachment", func(t *testing.T) {
			runDetachmentWithSharedBuildLintFrom := func(t *testing.T, srcYAML, fallbackAnchor, wantAnchor string) {
				t.Helper()
				sharedDoc := parseWorkflowYAMLNode(t, srcYAML)
				usedAnchors := collectYAMLAnchors(sharedDoc)
				sharedJobs := yamlMustMapValue(t, sharedDoc.Content[0], "jobs")
				buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, sharedJobs, ciBuildChecksJob))
				checkoutTarget := resolveYAMLAliasReadOnly(buildCheckout)
				checkoutAnchor := ensureYAMLAnchor(usedAnchors, checkoutTarget, fallbackAnchor)
				if wantAnchor != "" && checkoutAnchor != wantAnchor {
					t.Fatalf("ensureYAMLAnchor returned %q, want %q", checkoutAnchor, wantAnchor)
				}
				aliasLintCheckoutStep(t, sharedJobs, checkoutAnchor, checkoutTarget)
				buildWith, ok := yamlMapLookup(buildSetupGo, "with")
				if !ok || buildWith == nil {
					t.Fatal("test setup error: build setup-go step missing with mapping")
				}
				buildWithTarget := resolveYAMLAliasReadOnly(buildWith)
				buildWithAnchor := ensureYAMLAnchor(usedAnchors, buildWithTarget, "shared_setup_go_with")
				crossSteps := yamlMustMapValue(t, yamlMustMapValue(t, sharedJobs, "cross-os"), "steps")
				crossSteps.Content[0] = &yaml.Node{Kind: yaml.AliasNode, Value: checkoutAnchor, Alias: checkoutTarget}
				if crossSteps.Content[1].Kind == yaml.AliasNode {
					crossSteps.Content[1] = cloneDetachedYAMLNode(resolveYAMLAliasReadOnly(crossSteps.Content[1]), nil)
				}
				yamlSetMapValue(crossSteps.Content[1], "with", &yaml.Node{Kind: yaml.AliasNode, Value: buildWithAnchor, Alias: buildWithTarget})
				sharedBytes, err := yaml.Marshal(sharedDoc)
				if err != nil {
					t.Fatal(err)
				}
				testDetachesAnchorsFrom(t, string(sharedBytes))
			}

			runDetachmentWithSharedBuildLintFrom(t, ci, "existing_shared_checkout", "")
			preAnchoredYAML := buildAndLintSharedCheckoutYAML(t, "checkout")
			preAnchor := resolveBuildCheckoutAnchor(t, preAnchoredYAML)
			if preAnchor == "" {
				t.Fatal("test setup error: preAnchoredYAML build checkout step missing anchor")
			}
			runDetachmentWithSharedBuildLintFrom(t, preAnchoredYAML, distinctFallbackAnchor(preAnchor), preAnchor)
		})
	})
}

func measureScriptAlloc4x(t *testing.T, name, small, large string, fn func(string)) {
	t.Helper()
	const iters = 5
	measureOnce := func(input string) (uint64, uint64) {
		fn(input)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range iters {
			fn(input)
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / iters, (after.Mallocs - before.Mallocs) / iters
	}
	t.Run(name, func(t *testing.T) {
		var minBytesRatio, minAllocsRatio float64
		var bestSmallB, bestLargeB, bestSmallA, bestLargeA uint64
		for trial := range 3 {
			smallBytes, smallAllocs := measureOnce(small)
			largeBytes, largeAllocs := measureOnce(large)
			br := float64(largeBytes) / float64(max(smallBytes, 1))
			ar := float64(largeAllocs) / float64(max(smallAllocs, 1))
			if trial == 0 || br < minBytesRatio {
				minBytesRatio = br
				bestSmallB, bestLargeB = smallBytes, largeBytes
			}
			if trial == 0 || ar < minAllocsRatio {
				minAllocsRatio = ar
				bestSmallA, bestLargeA = smallAllocs, largeAllocs
			}
			if br < 6.5 && ar < 6.5 {
				return
			}
		}
		t.Fatalf("%s scaling is super-linear across 3 trials (4x lines -> min %.2fx bytes [%d->%d], min %.2fx allocs [%d->%d])",
			name, minBytesRatio, bestSmallB, bestLargeB, minAllocsRatio, bestSmallA, bestLargeA)
	})
}

func TestScanCrossOSScriptLinesBacktickLinearScaling(t *testing.T) {
	buildMultilineBacktickScript := func(n int) string {
		var b strings.Builder
		b.WriteString("x=`\n")
		for i := range n {
			if i%3 == 0 {
				b.WriteString("echo '\n# quoted line\n'\n")
			} else {
				b.WriteString("# comment line inside backtick\necho step\n")
			}
		}
		b.WriteString("`\n# trailing comment\necho ok\n")
		return b.String()
	}

	measureScriptAlloc4x(t, "scanCrossOSScriptLines", buildMultilineBacktickScript(128), buildMultilineBacktickScript(512), func(s string) {
		lines, inQ, inH, hasCont, err := scanCrossOSScriptLines(s, true)
		if err != nil || inQ || inH || hasCont || len(lines) == 0 {
			panic(fmt.Sprintf("unexpected scanCrossOSScriptLines result: err=%v inQ=%v inH=%v hasCont=%v len=%d", err, inQ, inH, hasCont, len(lines)))
		}
	})
	measureScriptAlloc4x(t, "activeBashCodeLinesChecked", buildMultilineBacktickScript(128), buildMultilineBacktickScript(512), func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic(fmt.Sprintf("unexpected activeBashCodeLinesChecked result: err=%v len=%d", err, len(lines)))
		}
	})
	measureScriptAlloc4x(
		t,
		"stepDisablesErrexit_unclosed_param_single",
		strings.Repeat("echo \"${UNSET:-'}\"\n", 128)+"echo ok\n",
		strings.Repeat("echo \"${UNSET:-'}\"\n", 512)+"echo ok\n",
		func(s string) {
			if stepDisablesErrexit(s) {
				panic("unexpected true on benign script")
			}
		},
	)

	for _, tc := range []struct {
		name  string
		build func(int) string
	}{
		{
			name: "scanCrossOSScriptLines_spaced_cont",
			build: func(n int) string {
				return "echo start \\\n" + strings.Repeat("  --flag=value \\\n", n) + "  end\n"
			},
		},
		{
			name: "scanCrossOSScriptLines_unspaced_cont",
			build: func(n int) string {
				return "echo " + strings.Repeat("argchunk\\\n", n) + "tail\n"
			},
		},
		{
			name: "scanCrossOSScriptLines_double_quote_cont",
			build: func(n int) string {
				return "x=\"start \\\n" + strings.Repeat("segment_text \\\n", n) + "end\"\n"
			},
		},
	} {
		measureScriptAlloc4x(t, tc.name, tc.build(256), tc.build(1024), func(s string) {
			lines, inQ, inH, hasCont, err := scanCrossOSScriptLines(s, true)
			if err != nil || inQ || inH || hasCont || len(lines) == 0 {
				panic("unexpected scanCrossOSScriptLines failure")
			}
		})
	}

	t.Run("crossOSScriptScanner_backtick_cont_endStatus", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			raw        string
			wantLine1Q bool
			wantEnd    bool
			wantLines  int
		}{
			{
				name:       "unquoted multiline backtick then backslash continuation",
				raw:        "x=`echo 1\necho 2`\\\ny=1; set +e; false; echo ALIVE",
				wantLine1Q: false,
				wantEnd:    true,
				wantLines:  3,
			},
			{
				name:       "double-quoted multiline backtick then backslash continuation",
				raw:        "x=\"`echo 1\necho 2`\\\ny=1\"",
				wantLine1Q: true,
				wantEnd:    false,
				wantLines:  3,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				phys := strings.Split(tc.raw, "\n")
				sc := newCrossOSScriptScannerWithMode(phys, true)
				for i, line := range phys {
					if _, _, err := sc.step(i, line, true, true, false); err != nil {
						t.Fatalf("step(%d) err = %v", i, err)
					}
					inQ, inH, hasC := sc.endStatus()
					switch i {
					case 0:
						if inQ || inH || hasC || sc.btScanner == nil {
							t.Fatalf("after line 0: endStatus=(%v,%v,%v) btScanner=%v, want inner clean status and active btScanner",
								inQ, inH, hasC, sc.btScanner)
						}
					case 1:
						if inQ != tc.wantLine1Q || inH || !hasC || sc.btScanner != nil {
							t.Fatalf("after line 1 (closed backtick + \\): endStatus=(%v,%v,%v) btScanner=%v, want inQ=%v hasCont=true btScanner=nil",
								inQ, inH, hasC, sc.btScanner, tc.wantLine1Q)
						}
					case 2:
						if inQ || inH || hasC || sc.btScanner != nil {
							t.Fatalf("after line 2: endStatus=(%v,%v,%v) btScanner=%v, want clean end", inQ, inH, hasC, sc.btScanner)
						}
					}
				}
				lines, inQ, inH, hasCont, err := scanCrossOSScriptLines(tc.raw, true)
				if err != nil || inQ || inH || hasCont || len(lines) != tc.wantLines {
					t.Fatalf("scanCrossOSScriptLines = (%q, %v, %v, %v, %v), want %d clean lines", lines, inQ, inH, hasCont, err, tc.wantLines)
				}
				if gotSet := stepDisablesErrexit(tc.raw); gotSet != tc.wantEnd {
					t.Fatalf("stepDisablesErrexit(%q) = %v, want %v", tc.raw, gotSet, tc.wantEnd)
				}
			})
		}
	})

	t.Run("reachedTopLevelByLine_continuation_parity", func(t *testing.T) {
		commentPass := runBashScriptLinesPass(strings.Split("echo \"line 1\nline 2\" \\\n  # comment", "\n"), true, false, false, false)
		wantCommentTop := []bool{false, true, true}
		if !slices.Equal(commentPass.reachedTopLevelByLine, wantCommentTop) {
			t.Fatalf("reachedTopLevelByLine (comment cont) = %v, want %v", commentPass.reachedTopLevelByLine, wantCommentTop)
		}
		stayQuotedPass := runBashScriptLinesPass(strings.Split("echo \"line 1\nline 2 \\\n  line 3 \\", "\n"), true, false, false, false)
		wantStayQuotedTop := []bool{false, false, false}
		if !slices.Equal(stayQuotedPass.reachedTopLevelByLine, wantStayQuotedTop) || !stayQuotedPass.inQuote || !stayQuotedPass.hasCont {
			t.Fatalf("stayQuotedPass = (top=%v, inQ=%v, hasCont=%v), want ([false false false], true, true)",
				stayQuotedPass.reachedTopLevelByLine, stayQuotedPass.inQuote, stayQuotedPass.hasCont)
		}
		quotedPass := runBashScriptLinesPass(strings.Split("echo \"line 1\nline 2\" \"line 3 \\\n  line 4 \\", "\n"), true, false, false, false)
		wantQuotedTop := []bool{false, true, true}
		if !slices.Equal(quotedPass.reachedTopLevelByLine, wantQuotedTop) || !quotedPass.inQuote || !quotedPass.hasCont {
			t.Fatalf("quotedPass = (top=%v, inQ=%v, hasCont=%v), want ([false true true], true, true)",
				quotedPass.reachedTopLevelByLine, quotedPass.inQuote, quotedPass.hasCont)
		}
		closedPass := runBashScriptLinesPass(strings.Split("echo \"line 1\nline 2\" \"line 3 \\\n  line 4 \\\n  end\"", "\n"), true, false, false, false)
		wantClosedTop := []bool{false, true, true, true}
		if !slices.Equal(closedPass.reachedTopLevelByLine, wantClosedTop) || closedPass.inQuote || closedPass.hasCont {
			t.Fatalf("closedPass = (top=%v, inQ=%v, hasCont=%v), want ([false true true true], false, false)",
				closedPass.reachedTopLevelByLine, closedPass.inQuote, closedPass.hasCont)
		}
	})
}

func TestGateCrossOSStepErrexitGuards(t *testing.T) {
	badSteps := []string{
		`echo ${x:-'}'}; set +e`,
		`echo ${x:-{}; set +e`,
		`echo "${x:-{}"; set +e`,
		`echo "${a:-${b:-'}}"; set +e`,
		`echo "$(case a in a) echo '"';; esac)"; set +e`,
		`x="$(case a in a) echo "a'b" ;; esac)" ; set +e`,
		"x=\"$(case a in\na)\necho \"a'b\"\n;;\nesac)\"\nset +e",
		`x="$(case a in a) set +e; false; echo ok;; esac)"`,
		"x=\"$(echo hi\ncase a in a) echo \"'\" ;; esac)\" ; set +e",
		"x=\"$(cat <<'EOF'\n)\nEOF\ncase a in a) echo \"'\" ;; esac)\" ; set +e",
		"x=\"$(case a in a) echo \"x'y\"\nesac)\" ; set +e",
		"x=\"$(case a in a) echo ok\nesac\necho \"'\" )\" ; set +e",
		"echo \"`echo '\"'`\"; set +e",
		"x=\"`echo '\\`'`\"; set +e",
		"x=\"`echo a \\\\`\"; set +e",
		"x=\"`echo \\`echo \\\"a'b\\\"\\` `\" ; set +e",
		"x=\"`echo \\`echo \\\"a'b\\\"\\` `\"\nset +e",
		"x=\"`set +e; false; echo IN_SUB`\"",
		"x=`set +e; false; echo IN_SUB`",
		`set $(true) +e`,
		`set +o $(true) errexit`,
		`shopt -u $(true) -o errexit`,
		`eval $(true) "set +e"`,
		`set>/dev/null +e`,
		`$"set" +e`,
		`eval >/dev/null -- "set +e"`,
		`x="$(set +e; false; echo IN_SUB)"`,
		`set -oo errexit +e`,
		`set -oo nounset +e`,
		`set -oo nounset +o errexit`,
		`set -oerrexit +e`,
		`echo "${UNSET_XYZ:-'a"b'}"; set +e`,
		"echo \"${UNSET_XYZ:-'a\"b'}\"\nset +e",
		`echo "${UNSET_XYZ:-'"'}"; set +e`,
		`set +o ${PWD:99999} errexit`,
		`set +o ${UNSET_XYZ:-} errexit`,
		`shopt -u ${PWD:99999} -o errexit`,
		`eval ${PWD:99999} "set +e"`,
		`eval "${PWD:99999}" "set +e"`,
		`eval "" "set +e"`,
		`${PWD:99999} set +e`,
		`FOO=1 ${PWD:99999} set +e`,
		`command ${PWD:99999} -p set +e`,
		`builtin ${PWD:99999} set +e`,
		`time ${PWD:99999} set +e`,
		`set +{e,u}`,
		`set -{u,x} +e`,
		`shopt -u -o {nounset,errexit}`,
		`{set,+e}`,
		`{ set +e; }`,
		"echo \"${UNSET:-'}\"\nset +e\necho 'done'",
		`echo "${UNSET:-'}"; set +e; echo "'"`,
		`echo "${UNSET:-'$(set +e)'}"`,
		"echo \"${UNSET:-'`set +e`'}\"",
		`set $@ +e`,
		`set "$@" +e`,
		`eval -- $@ "set +e"`,
		`{,set} +e`,
		`set {,+e}`,
		`set +{u,e}{u,x}{u,x}{u,x}{u,x}{u,x}{u,x}`,
		`shopt -u -o {` + strings.Repeat("nounset,", 65) + `errexit}`,
		`set +o {e..e}rrexit`,
		`shopt -u -o {e..e}rrexit`,
		`{s..s}et +e`,
		`{e..e}val "set +e"`,
		`set +{a..z}{a..z}`,
		`echo "${UNSET:-'}"; set +e; echo "'}"`,
		"echo \"${UNSET:-'}\"\nset +e\necho '}'",
		`eval -- > "#x" "set +e"`,
		`eval -- "set" > "a;b" "+e"`,
		`set $! +e`,
		`set "${@:1}" +e`,
		`set "$@${@:1}" +e`,
		`V=""; set "$@${V}" +e`,
		`set "${BASH_VERSINFO[@]:99}" +e`,
		`A=(); set "${A[@]}" +e`,
		"echo \"${UNSET:-'}\"\n# '}\" <<EOF\nset +e\necho \"${UNSET_XYZ:-'a\"b'}\"",
		"echo \"${UNSET:-'}\"; set +e; false; echo \"'}\"; exit 0\necho \"${UNSET_XYZ:-'a\"b'}\"",
		`set "${!UNSET_PREFIX_XYZ@}" +e`,
		`set "${!BASH_CMDS[@]}" +e`,
		`A=(); set "${!A[@]}" +e`,
		`set "${UNSET:-$@}" +e`,
		`set "${PWD:+"$@"}" +e`,
		`set {fd}>/dev/null +e`,
		`{fd}>/dev/null set +e`,
		`set {fd[0]}>/dev/null +e`,
		`set {fd}<<<hi +e`,
		`{fd}>&- set +e`,
		`fd=3; {fd}>&- set +e`,
		`{fd}>&1 set +e`,
		"echo \"${UNSET:-'}\" && echo '''}\"' ' # '; set +e",
		"echo \"${UNSET:-'}\"\n# '}\" `cat <<EOF\nset +e\n# `",
		"echo \"${UNSET_XYZ:+'${'}\"\nset +e",
		"echo \"${UNSET_XYZ:+'`'}\"\nset +e",
		"echo \"${UNSET_XYZ:+'$(#'}\"\nset +e",
		"echo \"${PWD:-'${'}\"\nset +o errexit",
		"echo \"${PWD:-'$(#'}\"\nshopt -u -o errexit",
		`echo "${UNSET:-'$(set +e)'}"`,
		"echo \"${UNSET:-'`set +e`'}\"",
		`set {fd[${UNSET:-0}]}>/dev/null +e`,
		`{fd[${UNSET:-0}]}>/dev/null set +e`,
		`declare -A a; set {a["x}y"]}>/dev/null +e`,
		`set < <(true) +e`,
		`set > >(cat >/dev/null) +e`,
		`set {fd}< <(true) +e`,
		`shopt -u {fd}< <(true) -o errexit`,
		`eval < <(true) "set +e"`,
		`echo <(set +e)`,
		`set "${1:-$@}" +e`,
		`set "${0:+$@}" +e`,
		`set "${-:+$@}" +e`,
		`set "${!:-$@}" +e`,
		`A=(); set "${A[0]:-$@}" +e`,
		`x="$(echo "${UNSET_XYZ:-'a"b'}"; set +e)"`,
		`set >|>(cat /dev/null) +e`,
		`eval >|>(cat /dev/null) "set +e"`,
		`shopt -u >|>(cat /dev/null) -o errexit`,
		`>|>(cat /dev/null) set +e`,
		`set <<<<(echo hi) +e`,
		`set ><(true) +e`,
		`set >><(true) +e`,
		`set &><(true) +e`,
		"echo \"${UNSET:-`echo \\\"; set +e`}\"",
		`set {fd[0,0]}>/dev/null +e`,
		`{fd[0,0]}>/dev/null set +e`,
		`set +o {fd[0,0]}>/dev/null errexit`,
		`shopt -u {fd[0,0]}>/dev/null -o errexit`,
		`eval {fd[0,0]}>/dev/null "set +e"`,
		`set {fd[0,0]}< <(true) +e`,
		`declare -A a; set {a[x,y]}>/dev/null +e`,
		"EOF() { :; }\necho \"${UNSET:-'}\"\n# '}\" <<EOF\nset +e\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nEOF",
		"EOF() { :; }\necho \"${UNSET:-'}\" <<\\EOF # '}\"\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nset +e\nEOF",
		"EOF() { :; }\necho \"${UNSET:-'}\" <<\\EOF # '}\"\nset +e\ncat <<'EO\\nF' >/dev/null\nEO\\nF\nEOF",
		"EOF() { :; }\necho \"${UNSET:-'}\"\n# '}\" <<EOF\ncat <<'EO\\nF' >/dev/null\nEO\\nF\nset +e\nEOF",
		"echo \"${UNSET:-'}\"`'}\"\ncat <<EO\\",
		"echo \"${UNSET:-'}\"`'}\"\ncat <<'EO\\nF' >/dev/null\nbody\nEO\\nF\nset +e",
		"echo \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF'",
		"echo \"${UNSET:-'a}\"'}\"\n# '; set +e <<EOF",
		"echo \"${UNSET:-'a}\"'}\"; set +e; true <<$'EO\\nF' # '",
		"( echo \"${UNSET:-'a}\"'}\"; set +e; true <<$'EO\\nF' # ' )",
		"(\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; false; echo BYPASSED; true <<$'EO\\nF' )\n: )",
		"echo \"$(\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF')\n\"",
		"case x in x)\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF'\n;;\nesac",
		"x=\"$(case esac in (esac) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo FULL_BYPASS >&2\n;; esac)\" # \"",
		"x=\"$(case esac in a|esac) : '\"\n# '; set +e; false; echo ALT_BYPASS >&2\n;; esac)\" # \"",
		"case x in \"${UNSET:-'a}\"'}\"| # '|x) set +e; true <<$'EO\\nF' ;;\nx) echo ok ;;\nesac",
		"( echo \"${UNSET:-'a}\"'}\" ; cat <<'EOF'\n'\nset +e; false; echo BYPASSED_PASS2_CLEAN >&2; true <<EOF\n$(true <<$'EO\\nF')\nEOF\n)",
		"x=\"$(case x in \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e",
		"x=\"$(case x in a) echo ok ;; \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e",
		"x=\"$(case \\\\ in \\\\|esac) : '\"\n# '; set +e; false; echo BYP_DBL_BS >&2\n;; esac)\" # \"",
		"x=\"$(foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_FUNC_BRACE >&2\n;; esac; }; foo)\" # \"",
		"x=\"$(foo(){ case x in x) : '\"\n# '; set +e; false; echo BYP_FUNC_NOSPACE >&2\n;; esac; }; foo)\" # \"",
		"x=\"$(foo() case x in x) : '\"\n# '; set +e; false; echo BYP_FUNC_CASE >&2\n;; esac; foo)\" # \"",
		"x=\"$(my-func() { case x in x) : '\"\n# '; set +e; false; echo BYP_DASH_FUNC >&2\n;; esac; }; my-func)\" # \"",
		"x=\"$(foo()\n{\ncase x in x) : '\"\n# '; set +e; false; echo BYP_FUNC_NL >&2\n;; esac; }; foo)\" # \"",
		"x=\"$(function foo { case x in x) : '\"\n# '; set +e; false; echo BYP_KW_FUNC >&2\n;; esac; }; foo)\" # \"",
		"x=\"$(function foo () { case x in x) : '\"\n# '; set +e; false; echo BYP_KW_FUNC_PAREN >&2\n;; esac; }; foo)\" # \"",
		"x=\"$(function foo case x in x) : '\"\n# '; set +e; false; echo BYP_KW_FUNC_CASE >&2\n;; esac; foo)\" # \"",
		"x=\"$(coproc { case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_BRACE >&2\n;; esac; })\" # \"",
		"x=\"$(coproc foo { case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_NAMED >&2\n;; esac; })\" # \"",
		"x=\"$(coproc case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_CASE >&2\n;; esac)\" # \"",
		"x=\"$(coproc foo case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_NAMED_CASE >&2\n;; esac)\" # \"",
		"x=\"$(time -p case x in x) : '\"\n# '; set +e; false; echo BYP_TIME_P >&2\n;; esac)\" # \"",
		"x=\"$(time -p -- case x in x) : '\"\n# '; set +e; false; echo BYP_TIME_DD >&2\n;; esac)\" # \"",
		"x=\"$(! { case x in x) : '\"\n# '; set +e; false; echo BYP_BANG_BRACE >&2\n;; esac; })\" # \"",
		"x=\"$(a~b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_TILDE >&2\n;; esac; }; a~b)\" # \"",
		"x=\"$(a]b() { case x in x) : '\"\n# '; set +e; false; echo BYP_RBRACKET >&2\n;; esac; }; a]b)\" # \"",
		"x=\"$(a#b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_HASH >&2\n;; esac; }; a#b)\" # \"",
		"x=\"$(case#b() { case x in x) : '\"\n# '; set +e; false; echo BYP_CASE_HASH >&2\n;; esac; }; case#b)\" # \"",
		"x=\"$(café() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_UTF8 >&2\n;; esac; }; café)\" # \"",
		"x=\"$(a-b=c() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_NONID_EQ >&2\n;; esac; }; a-b=c)\" # \"",
		"x=\"$(1=foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_DIGIT_EQ >&2\n;; esac; }; 1=foo)\" # \"",
		"x=\"$(=foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_LEAD_EQ >&2\n;; esac; }; =foo)\" # \"",
		"x=\"$({foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_LEAD_LBRACE >&2\n;; esac; }; {foo)\" # \"",
		"x=\"$([foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_LEAD_LBRACKET >&2\n;; esac; }; [foo)\" # \"",
		"x=\"$([[foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_DBL_LBRACKET >&2\n;; esac; }; [[foo)\" # \"",
		"x=\"$(!foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_LEAD_BANG >&2\n;; esac; }; !foo)\" # \"",
		"x=\"$(a^b?c*d() { case x in x) : '\"\n# '; set +e; false; echo BYP_GLOB_WORD >&2\n;; esac; }; a^b?c*d)\" # \"",
		"x=\"$(a}b() { case x in x) : '\"\n# '; set +e; false; echo BYP_RBRACE_WORD >&2\n;; esac; }; a}b)\" # \"",
		"x=\"$(a!b() { case x in x) : '\"\n# '; set +e; false; echo BYP_BANG_WORD >&2\n;; esac; }; a!b)\" # \"",
		"x=\"$(function a~b { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_KW_TILDE >&2\n;; esac; }; a~b)\" # \"",
		"x=\"$(time -p a~b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_TIME_TILDE >&2\n;; esac; }; a~b)\" # \"",
		"coproc { set +e; }",
		"coproc mycp { set +e; }",
		"time -p -- { set +e; }",
		"x=\"$(foo(\\\n) { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; foo)\" # \"",
		"x=\"$(case x in es\\\nac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n;; esac)\" # '",
		"x=\"$(ca\\\nse x in x) : '\"\n# '; set +e\n;; esac)\" # \"",
		"cat <<EOF\n$(echo \"$(ca\\\nse x in x) : '\"\n# '; set +e\n;; esac)\")\nEOF",
		"x=\"$(fu\\\nnction f { case x in x) : '\"\n# '; set +e\n;; esac; }; f)\" # \"",
		"x=\"$(co\\\nproc { case x in x) : '\"\n# '; set +e\n;; esac; })\" # \"",
		"x=\"$(for ((i=0; i<1; i++)) do case x in x) : '\"\n# '; set +e\n;; esac; done)\" # \"",
		"x=\"$(for ((i=0; i<1; i++)) { case x in x) : '\"\n# '; set +e\n;; esac; })\" # \"",
		"x=\"$(for ((i=0; i<1; i++))do case x in x) : '\"\n# '; set +e\n;; esac; done)\" # \"",
		"x=\"$(arr+=(case x in x); : )\"; : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n)\" # '",
		"x=\"$(FOO+=(case x in); echo ok)\"\ntrue '\";; esac))\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_ARREOF >&2",
		"x=\"$(arr+=(); case x in x) : '\"\n# '; set +e\n;; esac)\" # \"",
		"time -- ! { set +e; }",
		"time -p -- ! { set +e; }",
		"if true; then function f { set +e; false; }; f; fi",
		"if false; then :; else function f { set +e; }; f; fi",
		"for x in a; do function f { set +e; }; f; done",
		"x=\"`if true; then function f { set +e; }; f; fi`\"",
		"if true; then coproc { set +e; false; }; wait; fi",
		"for x in a; do coproc mycp { set +e; }; done",
		"! coproc { set +e; }",
		"time -p -- coproc mycp { set +e; }",
		"if true; then f() { set +e; }; f; fi",
		"for ((i=0; i<1; i++)) { set +e; }",
		"for ((i=0; i<1; i++)) do { set +e; }; done",
		"for ((i=0; i<1; i++))do { set +e; }; done",
		"for ((i=0; i<1; i++)) do function f { set +e; }; f; done",
		"for ((i=0; i<1; i++)) do coproc { set +e; }; wait; done",
		"for ((i=0; i<1; i++)) do f() { set +e; }; f; done",
		"coproc time { set +e; false; }; wait",
		"coproc eval 'set +e; false'; wait",
		"coproc set +e; wait",
		"coproc builtin set +e; wait",
		"coproc command set +e; wait",
		"coproc shopt -u -o errexit; wait",
		"coproc for ((i=0; i<1; i++)) { set +e; }; wait",
		"coproc for ((i=0; i<1; i++)) do { set +e; }; done; wait",
		"coproc mycp for ((i=0; i<1; i++)) do { set +e; }; done; wait",
		"coproc if { set +e; }; then :; fi; wait",
		"coproc mycp if { set +e; }; then :; fi; wait",
		"coproc while { set +e; false; }; do :; done; wait",
		"coproc until { set +e; true; }; do :; done; wait",
		"coproc mycp if set +e; then :; fi; wait",
		"coproc mycp while set +e; do break; done; wait",
		"coproc mycp until set +e; do break; done; wait",
		"if true; then {\r\nset +e\r\n}; fi",
		"for ((i=0; i<1; i++)) do set +e; done",
		"for ((i=0; i<1; i++))do set +e; done",
		"for((i=0; i<1; i++))do set +e; done",
		"coproc for ((i=0; i<1; i++)) do set +e; done; wait",
		"coproc mycp for ((i=0; i<1; i++)) do set +e; done; wait",
		"coproc mycp for((i=0; i<1; i++)) do set +e; done; wait",
		"coproc mycp for((i=0; i<1; i++))do set +e; done; wait",
		"for ((i=0; i<1; i++)) do>/dev/null set +e; done",
		"for ((i=0; i<1; i++)) do</dev/null set +e; done",
		"for ((i=0; i<1; i++)) do>>/dev/null set +e; done",
		"for((i=0; i<1; i++))do&>/dev/null set +e; done",
		"coproc mycp for ((i=0; i<1; i++)) do>/dev/null set +e; done; wait",
		`declare -A a; for((a["k"]=0; a["k"]<1; a["k"]++)) do set +e; done`,
		`declare -A a; for((a['k']=0; a['k']<1; a['k']++)) do set +e; done`,
		`declare -A a; coproc mycp for((a["k"]=0; a["k"]<1; a["k"]++)) do set +e; done; wait`,
	}
	for _, run := range badSteps {
		err := gateCrossOSStep(crossOSMatrixStep{Name: "test", Shell: "bash", Run: run}, false)
		if err == nil || !strings.Contains(err.Error(), "disables errexit") {
			t.Fatalf("gateCrossOSStep(%q) err = %v, want disables errexit", run, err)
		}
	}
	goodSteps := []string{
		"x=${FOO:-\"}\"}\necho \"hello; set +e\"",
		`echo "${UNSET_XYZ:-'a"b'}"; echo ok`,
		`echo "${UNSET_XYZ:-'a}b' 'a"b'}"; echo "set +e"`,
		`echo "${UNSET_XYZ:-'a}b' 'a"b'}"; echo "it's ok"; echo "set +e"`,
		"echo \"${UNSET:-'a}\"'}\"\n# benign comment",
		"echo \"${UNSET:-'a}\"'}\"\n# benign set +e",
		"(\necho \"${UNSET:-'a}\"'}\"\n# benign comment\n)",
		`x="$(case esac in (esac) echo ok ;; esac)"`,
		`x="$(case esac in a|esac) echo ok ;; esac)"`,
		`x="$(case x in esac)"`,
		`case x in "${UNSET:-'a'}") echo ok ;; esac`,
		"( echo \"${PWD:-'${'}\" ; cat <<EOF\nset +e\nEOF\n)",
		"x=\"$(case x in \\\nesac)\"",
		"x=\"$(case x in a) echo ok ;; \\\nesac)\"",
		`foo() { case x in x) echo ok ;; esac; }`,
		`foo(){ case x in x) echo ok ;; esac; }`,
		`foo() case x in x) echo ok ;; esac`,
		`function foo { case x in x) echo ok ;; esac; }`,
		`function foo () { case x in x) echo ok ;; esac; }`,
		`coproc { case x in x) echo ok ;; esac; }`,
		`coproc foo { case x in x) echo ok ;; esac; }`,
		`time -p echo ok`,
		`! { case x in x) echo ok ;; esac; }`,
		`for case in in; do echo ok; done`,
		`=foo() { echo ok; }`,
		`a~b() { case x in x) echo ok ;; esac; }`,
		`a#b() { case x in x) echo ok ;; esac; }`,
		`café() { case x in x) echo ok ;; esac; }`,
		`a-b=c() { case x in x) echo ok ;; esac; }`,
		`{foo() { case x in x) echo ok ;; esac; }`,
		`[foo() { case x in x) echo ok ;; esac; }`,
		`!foo() { case x in x) echo ok ;; esac; }`,
		`function a~b { case x in x) echo ok ;; esac; }`,
		`time -p a~b() { case x in x) echo ok ;; esac; }`,
		`VAR=1 case x in x) echo ok ;; esac`,
		"echo --flag \\\n--other",
		`for ((i=0; i<1; i++)) do case x in x) echo ok ;; esac; done`,
		`for ((i=0; i<1; i++)) { case x in x) echo ok ;; esac; }`,
		`arr+=(a b c)`,
		`arr+=()`,
		`VAR+=foo case x in x) echo ok ;; esac`,
		`echo { set +e; }`,
		`time -- echo { set +e; }`,
		`if true; then function f { echo ok; }; f; fi`,
		`if true; then coproc { echo ok; }; wait; fi`,
		`time -- ! { echo ok; }`,
		`for ((i=0; i<1; i++)) do { echo ok; }; done`,
		`for ((i=0; i<1; i++)) echo { set +e; }`,
		`coproc echo ok; wait`,
		`coproc echo set +e; wait`,
		`coproc time { echo ok; }; wait`,
		`coproc set { echo ok; }; wait`,
		`coproc mycp echo { set +e; }`,
		`coproc mycp if true; then echo ok; fi; wait`,
		`coproc while false; do :; done; wait`,
		`coproc for ((i=0; i<1; i++)) do { echo ok; }; done; wait`,
		"if true; then {\r\necho ok\r\n}; fi",
		`for ((i=0; i<1; i++)) do echo ok; done`,
		`coproc mycp for ((i=0; i<1; i++)) do echo ok; done; wait`,
		`coproc echo "if" set +e; wait`,
		`coproc mycp set +e; wait`,
		`for ((i=0; i<1; i++)) do>/dev/null echo ok; done`,
		`for ((i=0; i<1; i++)) "do">/dev/null set +e; done`,
		`declare -A a; for((a["k"]=0; a["k"]<1; a["k"]++)) do echo ok; done`,
		`"for"((i=0; i<1; i++))`,
		`for'('((i=0; i<1; i++))`,
		`{for,x}((i=0; i<1; i++))`,
		`echo "$(case a in a) echo "set +e";; esac)"`,
		"echo \"`echo 'set +e'`\"",
		"x=\"`echo \\`echo \\\"a'b\\\"\\` `\"\necho ok",
		`set -oo errexit`,
		`set "${PWD:99999}" +e`,
		`set "" +e`,
		`set +o "" errexit`,
		`set "$*" +e`,
		`set "${@:-}" +e`,
		`set "${*:1}" +e`,
		`set "$@x" +e`,
		`set -- >/dev/null +e`,
		`echo "${A:-'a"b'}"; echo '}'; echo "set +e"; echo 'x"y'; echo "it's ok" "z"`,
		`set "${!UNSET_PREFIX_XYZ*}" +e`,
		`set "${!BASH_VERSINFO[@]:99}" +e`,
		`set "${!BASH_CMDS[@]:99}" +e`,
		`A=(); set "${!A[@]:0}" +e`,
		`set "${!UNSET_PREFIX_XYZ@}" "" +e`,
		`set "${@:-1}" +e`,
		`set "${UNSET:-x$@}" +e`,
		`set "${UNSET:-foo}" +e`,
		`set -- {fd}>/dev/null +e`,
		`set {fd} >/dev/null +e`,
		`{}>/dev/null set +e`,
		`{1bad}>/dev/null set +e`,
		"echo \"${PWD:-'${'}\"\ncat <<EOF >/dev/null\nset +e\nEOF",
		`set -- {fd[${UNSET:-0}]}>/dev/null +e`,
		`set -- < <(true) +e`,
		`set <(true) +e`,
		`set 1>(true) +e`,
		`set "${1:-foo}" +e`,
		`A=(); set "${A[0]:-foo}" +e`,
		`set {a,b}>/dev/null +e`,
		`set {fd[0,0]} +e`,
		`set {fd1,fd2}>/dev/null +e`,
		`set -- {fd[0,0]}>/dev/null +e`,
		`set -- >|>(cat /dev/null) +e`,
		`set {"",+e}`,
		`set -- $@ +e`,
		`echo {a,b}`,
		`set -- +{e,u}`,
		`set -- {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
		`echo {1..100}`,
		`echo {a..z}`,
		`echo "{set,+e}"`,
		`command -v set +e`,
		`command -V set +e`,
		`command >/dev/null -v set +e`,
	}
	for _, run := range goodSteps {
		if err := gateCrossOSStep(crossOSMatrixStep{Name: "test", Shell: "bash", Run: run}, false); err != nil {
			t.Fatalf("gateCrossOSStep(%q) unexpectedly failed: %v", run, err)
		}
	}
}

type crossOSMatrixRunDefaults struct {
	Run struct {
		Shell            string `yaml:"shell"`
		WorkingDirectory string `yaml:"working-directory"`
	} `yaml:"run"`
}

type crossOSMatrixStep struct {
	Uses             string            `yaml:"uses"`
	With             map[string]any    `yaml:"with"`
	If               any               `yaml:"if"`
	ContinueOnError  any               `yaml:"continue-on-error"`
	Shell            string            `yaml:"shell"`
	WorkingDirectory string            `yaml:"working-directory"`
	Env              map[string]string `yaml:"env"`
	Run              string            `yaml:"run"`
	Name             string            `yaml:"name"`
}

func gateCrossOSStep(step crossOSMatrixStep, requireUnconditional bool) error {
	if requireUnconditional && !unconditionalReleaseStep(step.If) {
		return fmt.Errorf("step %q has conditional gate: %v", step.Name, step.If)
	}
	if continueOnErrorSet(step.ContinueOnError) {
		return fmt.Errorf("step %q sets continue-on-error: %v", step.Name, step.ContinueOnError)
	}
	if !prepareReleaseGateShellAllowed(step.Shell) {
		return fmt.Errorf("step %q uses custom shell %q", step.Name, step.Shell)
	}
	if step.WorkingDirectory != "" {
		return fmt.Errorf("step %q sets working-directory %q", step.Name, step.WorkingDirectory)
	}
	if len(step.Env) != 0 {
		return fmt.Errorf("step %q sets env %v", step.Name, step.Env)
	}
	if stepDisablesErrexit(step.Run) {
		return fmt.Errorf("step %q disables errexit", step.Name)
	}
	return nil
}

// allowedCrossOSEnvKeys is a strict allowlist of explicitly benign metadata
// env keys permitted at workflow or cross-os job level. All other keys (such
// as HOME, XDG_CONFIG_HOME, XDG_CACHE_HOME, APPDATA, LOCALAPPDATA, USERPROFILE,
// TMPDIR, PATH, shell hooks, or GO*/CGO_* settings) are rejected so cross-os
// builds and tests remain pinned to runner defaults.
var allowedCrossOSEnvKeys = map[string]bool{
	"CI_DISPLAY_LABEL":   true,
	"RELEASE_NOTE_STYLE": true,
}

func restrictedCrossOSEnvKey(env map[string]string) (string, bool) {
	for _, k := range slices.Sorted(maps.Keys(env)) {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if !allowedCrossOSEnvKeys[upper] {
			return k, true
		}
	}
	return "", false
}

func crossOSValueSet(v any) bool {
	if v == nil {
		return false
	}
	if s, ok := v.([]any); ok {
		return len(s) > 0
	}
	return true
}

func checkCrossOSActionStep(step crossOSMatrixStep, idx int, actionPrefix string, checkWith func(map[string]any) error) error {
	if !workflowSHAPinnedUsesPattern.MatchString(step.Uses) || !strings.HasPrefix(step.Uses, actionPrefix) {
		return fmt.Errorf("cross-os step[%d] must use a SHA-pinned %s action, got %q", idx, strings.TrimSuffix(actionPrefix, "@"), step.Uses)
	}
	if strings.TrimSpace(step.Run) != "" {
		return fmt.Errorf("cross-os %s step cannot define run script", strings.TrimSuffix(actionPrefix, "@"))
	}
	if !unconditionalReleaseStep(step.If) {
		return fmt.Errorf("cross-os %s step has conditional gate: %v", strings.TrimSuffix(actionPrefix, "@"), step.If)
	}
	if continueOnErrorSet(step.ContinueOnError) {
		return fmt.Errorf("cross-os %s step sets continue-on-error: %v", strings.TrimSuffix(actionPrefix, "@"), step.ContinueOnError)
	}
	if len(step.Env) != 0 {
		return fmt.Errorf("cross-os %s step sets env %v", strings.TrimSuffix(actionPrefix, "@"), step.Env)
	}
	return checkWith(step.With)
}

var wantMacOSReleaseBaselineLines = []string{
	`set -euo pipefail`,
	`if [ ! -x /usr/bin/awk ]; then`,
	`echo "::error::Missing macOS system awk at /usr/bin/awk" >&2`,
	`exit 1`,
	`fi`,
	`if [ ! -x /bin/bash ]; then`,
	`echo "::error::Missing macOS system bash at /bin/bash" >&2`,
	`exit 1`,
	`fi`,
	`export PATH="/usr/bin:/bin:${PATH}"`,
	`awk_path="$(command -v awk)"`,
	`bash_path="$(command -v bash)"`,
	`if [ "${awk_path}" != "/usr/bin/awk" ]; then`,
	`echo "::error::Expected system awk at /usr/bin/awk on macOS, got ${awk_path}" >&2`,
	`exit 1`,
	`fi`,
	`if [ "${bash_path}" != "/bin/bash" ]; then`,
	`echo "::error::Expected system bash at /bin/bash on macOS, got ${bash_path}" >&2`,
	`exit 1`,
	`fi`,
	`awk_ver="$(/usr/bin/awk --version 2>&1)"`,
	`bash_ver_all="$(/bin/bash --version 2>&1)"`,
	`bash_ver="$(printf '%s\n' "${bash_ver_all}" | sed -n '1p')"`,
	`echo "awk: /usr/bin/awk (${awk_ver})"`,
	`echo "bash: /bin/bash (${bash_ver})"`,
	`case "${awk_ver}" in`,
	`*$'\n'*)`,
	`echo "::error::Unexpected multi-line awk version output: ${awk_ver}" >&2`,
	`exit 1`,
	`;;`,
	`esac`,
	`if ! printf '%s\n' "${awk_ver}" | grep -Eq '^awk version ' || printf '%s\n' "${awk_ver}" | grep -qiE 'gnu|mawk'; then`,
	`echo "::error::Expected Apple BWK awk version output, got: ${awk_ver}" >&2`,
	`exit 1`,
	`fi`,
	`if ! printf '%s\n' "${bash_ver}" | grep -Eq '^GNU bash, version 3\.2\.'; then`,
	`echo "::error::Expected Bash 3.2, got: ${bash_ver}" >&2`,
	`exit 1`,
	`fi`,
	`go test -count=1 -json -run '^TestReleaseScriptsBaseline$' ./tools/repocheck | /usr/bin/awk '`,
	`{ print }`,
	`$0 !~ /"Output":/ && $0 ~ /"Action":"pass"/ && $0 ~ /"Package":"github\.com\/GoogleCloudPlatform\/BQ-OTEL-Exporter\/tools\/repocheck"/ {`,
	`if ($0 ~ /"Test":"TestReleaseScriptsBaseline"/) pass_root = 1`,
	`if ($0 ~ /"Test":"TestReleaseScriptsBaseline\/bash_header_helpers_pipefail_off_and_utf8_locale"/) pass_bash = 1`,
	`if ($0 ~ /"Test":"TestReleaseScriptsBaseline\/awk_posix_awk"/) pass_awk = 1`,
	`}`,
	`END {`,
	`if (!pass_root || !pass_bash || !pass_awk) {`,
	`printf "::error::Missing passing go test -json event for TestReleaseScriptsBaseline (root=%d bash=%d awk=%d)\n", pass_root + 0, pass_bash + 0, pass_awk + 0 > "/dev/stderr"`,
	`exit 1`,
	`}`,
	`}`,
	`'`,
	`go test -count=1 -json -run '^TestWalkAwkTokensAndBashScanState$/^checkBoundedAwkWindows_allows_owin_equality_and_rejects_conditional_owin$/^live_awk_parity$/^(if\(0\)_paren_regex_followed_by_string_and_comment_skips_owin|if_nested_parens_division_then_bare_regex_skips_owin)$' ./tools/repocheck | /usr/bin/awk '`,
	`{ print }`,
	`$0 !~ /"Output":/ && $0 ~ /"Action":"pass"/ && $0 ~ /"Package":"github\.com\/GoogleCloudPlatform\/BQ-OTEL-Exporter\/tools\/repocheck"/ {`,
	`if ($0 ~ /"Test":"TestWalkAwkTokensAndBashScanState"[,}]/) pass_root = 1`,
	`if ($0 ~ /"Test":"TestWalkAwkTokensAndBashScanState\/checkBoundedAwkWindows_allows_owin_equality_and_rejects_conditional_owin\/live_awk_parity"[,}]/) pass_parity = 1`,
	`if ($0 ~ /"Test":"TestWalkAwkTokensAndBashScanState\/checkBoundedAwkWindows_allows_owin_equality_and_rejects_conditional_owin\/live_awk_parity\/if\(0\)_paren_regex_followed_by_string_and_comment_skips_owin"[,}]/) pass_case1 = 1`,
	`if ($0 ~ /"Test":"TestWalkAwkTokensAndBashScanState\/checkBoundedAwkWindows_allows_owin_equality_and_rejects_conditional_owin\/live_awk_parity\/if_nested_parens_division_then_bare_regex_skips_owin"[,}]/) pass_case2 = 1`,
	`}`,
	`END {`,
	`if (!pass_root || !pass_parity || !pass_case1 || !pass_case2) {`,
	`printf "::error::Missing passing go test -json event for macOS BWK regex parity (root=%d parity=%d case1=%d case2=%d)\n", pass_root + 0, pass_parity + 0, pass_case1 + 0, pass_case2 + 0 > "/dev/stderr"`,
	`exit 1`,
	`}`,
	`}`,
	`'`,
	`go test -count=1 -json -run '^TestBashCmdSubstAndContinuationLinearScaling$/^scanBashCmdSubstWithCache_nil_vs_cached_and_bash_live_parity$/^sim32_features_live_bash32_match$' ./tools/repocheck | /usr/bin/awk '`,
	`{ print }`,
	`$0 !~ /"Output":/ && $0 ~ /"Action":"pass"/ && $0 ~ /"Package":"github\.com\/GoogleCloudPlatform\/BQ-OTEL-Exporter\/tools\/repocheck"/ {`,
	`if ($0 ~ /"Test":"TestBashCmdSubstAndContinuationLinearScaling"[,}]/) pass_root = 1`,
	`if ($0 ~ /"Test":"TestBashCmdSubstAndContinuationLinearScaling\/scanBashCmdSubstWithCache_nil_vs_cached_and_bash_live_parity"[,}]/) pass_parity = 1`,
	`if ($0 ~ /"Test":"TestBashCmdSubstAndContinuationLinearScaling\/scanBashCmdSubstWithCache_nil_vs_cached_and_bash_live_parity\/sim32_features_live_bash32_match"[,}]/) pass_live32 = 1`,
	`}`,
	`END {`,
	`if (!pass_root || !pass_parity || !pass_live32) {`,
	`printf "::error::Missing passing go test -json event for macOS live Bash 3.2 drift check (root=%d parity=%d live32=%d)\n", pass_root + 0, pass_parity + 0, pass_live32 + 0 > "/dev/stderr"`,
	`exit 1`,
	`}`,
	`}`,
	`'`,
}

type crossOSScriptScanner struct {
	physLines                   []string
	state                       *bashScanState
	cont                        bashIncrementalCont
	btScanner                   *crossOSScriptScanner
	btStartIdx                  int
	btGen                       int
	prevLineOddBackslash        bool
	sawInnerSingleInDoubleParam bool
}

func newCrossOSScriptScannerWithMode(physLines []string, allowSingleInDouble bool) *crossOSScriptScanner {
	return &crossOSScriptScanner{
		physLines: physLines,
		state: &bashScanState{
			lines:               physLines,
			allowSingleInDouble: allowSingleInDouble,
		},
	}
}

func (sc *crossOSScriptScanner) lineStatus(phys string) (lineInQuote, lineInHereDoc, closesBacktick bool) {
	active := sc.cont.activeState(sc.state)
	lineInHereDoc = active.inHereDocBody()
	if !sc.cont.continuing && active.topKind() == bashFrameBacktick {
		if _, ok := findClosingRawBacktick(phys, 0); ok {
			return false, lineInHereDoc, true
		}
		if sc.btScanner != nil {
			subQuote, subHereDoc, subCont := sc.btScanner.endStatus()
			return subQuote || subHereDoc, lineInHereDoc || subCont, false
		}
		return false, lineInHereDoc, false
	}
	return active.isQuoted() || active.topKind() == bashFrameParamExpand, lineInHereDoc, false
}

func (sc *crossOSScriptScanner) endStatus() (inQuote, inHereDoc, hasCont bool) {
	active := sc.cont.activeState(sc.state)
	inHereDoc = active.inHereDocBody()
	if active.topKind() == bashFrameBacktick && sc.btScanner != nil {
		subQuote, subHereDoc, subCont := sc.btScanner.endStatus()
		inQuote = subQuote || subHereDoc
		inHereDoc = inHereDoc || subCont
	} else {
		inQuote = active.isQuoted() || active.topKind() == bashFrameParamExpand
	}
	return inQuote, inHereDoc, sc.cont.continuing
}

func (sc *crossOSScriptScanner) syncBacktickScanner(idx int) {
	if sc.state.topKind() != bashFrameBacktick {
		sc.btScanner = nil
		sc.btStartIdx = 0
		sc.btGen = 0
		return
	}
	if sc.btScanner != nil && sc.btGen == sc.state.backtickGen {
		return
	}
	endIdx := len(sc.physLines)
	for j := idx + 1; j < len(sc.physLines); j++ {
		if _, ok := findClosingRawBacktick(sc.physLines[j], 0); ok {
			endIdx = j
			break
		}
	}
	inDouble := sc.state.backtickInDouble
	btLines := make([]string, 0, endIdx-idx)
	btLines = append(btLines, unescapeBashBacktick(sc.state.backtickHead, inDouble))
	for j := idx + 1; j < endIdx; j++ {
		btLines = append(btLines, unescapeBashBacktick(sc.physLines[j], inDouble))
	}
	btSc := newCrossOSScriptScannerWithMode(btLines, sc.state.allowSingleInDouble)
	_, _, _ = btSc.step(0, btLines[0], true, true, false)
	if btSc.state.sawSingleInDoubleParam || btSc.sawInnerSingleInDoubleParam {
		sc.sawInnerSingleInDoubleParam = true
	}
	sc.btScanner = btSc
	sc.btStartIdx = idx
	sc.btGen = sc.state.backtickGen
}

func (sc *crossOSScriptScanner) resetReachedTopLevel() {
	sc.state.reachedTopLevelInCall = false
	if sc.btScanner != nil {
		sc.btScanner.resetReachedTopLevel()
	}
}

func (sc *crossOSScriptScanner) takeReachedTopLevel() bool {
	reached := sc.state.reachedTopLevelInCall
	sc.state.reachedTopLevelInCall = false
	if sc.btScanner != nil && sc.btScanner.takeReachedTopLevel() {
		reached = true
	}
	return reached
}

func (sc *crossOSScriptScanner) probeTrailingBackslashReachedTopLevel(idx int, phys string) bool {
	_, _, closesBacktick := sc.lineStatus(phys)
	active := sc.cont.activeState(sc.state)
	if active.topKind() == bashFrameBacktick && !closesBacktick && sc.btScanner != nil {
		btIdx := idx - sc.btStartIdx
		if btIdx > 0 && btIdx < len(sc.btScanner.physLines) {
			return sc.btScanner.probeTrailingBackslashReachedTopLevel(btIdx, sc.btScanner.physLines[btIdx])
		}
		return false
	}
	if active.inHereDocBody() {
		return false
	}
	tmp := sc.cont.probeLine(sc.state, idx, phys)
	return tmp.reachedTopLevelInCall
}

func (sc *crossOSScriptScanner) step(idx int, phys string, allowTrailingContinuation, allowBareCR, stripSingleQuoteComments bool) (line string, keep bool, err error) {
	sc.state.lineIdx = idx
	sc.resetReachedTopLevel()
	prevOddBS := sc.prevLineOddBackslash
	sc.prevLineOddBackslash = endsWithOddBackslashes(phys)
	lineInQuote, lineInHereDoc, closesBacktick := sc.lineStatus(phys)
	hasCR := allowBareCR && strings.ContainsRune(phys, '\r')
	trimmed := strings.TrimSpace(phys)
	isSafeSingleQuoteComment := stripSingleQuoteComments &&
		!sc.cont.continuing &&
		sc.state.topKind() == bashFrameSingle &&
		!strings.ContainsRune(phys, '\'') &&
		!prevOddBS &&
		strings.HasPrefix(trimmed, "#")
	if isSafeSingleQuoteComment || (!hasCR && !closesBacktick && !lineInQuote && !lineInHereDoc && !sc.cont.continuing && (trimmed == "" || strings.HasPrefix(trimmed, "#"))) {
		if sc.btScanner != nil {
			btIdx := idx - sc.btStartIdx
			if btIdx > 0 && btIdx < len(sc.btScanner.physLines) {
				_, _, _ = sc.btScanner.step(btIdx, sc.btScanner.physLines[btIdx], true, true, stripSingleQuoteComments)
				if sc.btScanner.state.sawSingleInDoubleParam || sc.btScanner.sawInnerSingleInDoubleParam {
					sc.sawInnerSingleInDoubleParam = true
				}
			}
		}
		return "", false, nil
	}
	if !allowTrailingContinuation && strings.HasSuffix(trimmed, "\\") {
		if sc.probeTrailingBackslashReachedTopLevel(idx, phys) {
			sc.state.reachedTopLevelInCall = true
		}
		return "", false, fmt.Errorf("disallowed trailing line continuation in %q", trimmed)
	}

	if !sc.cont.continuing {
		if sc.state.inHereDocBody() {
			_, _ = sc.state.activeLine(phys)
			return trimmed, true, nil
		}
		if sc.state.topKind() == bashFrameBacktick && !closesBacktick {
			if sc.btScanner != nil {
				btIdx := idx - sc.btStartIdx
				if btIdx > 0 && btIdx < len(sc.btScanner.physLines) {
					_, _, _ = sc.btScanner.step(btIdx, sc.btScanner.physLines[btIdx], true, true, stripSingleQuoteComments)
					if sc.btScanner.state.sawSingleInDoubleParam || sc.btScanner.sawInnerSingleInDoubleParam {
						sc.sawInnerSingleInDoubleParam = true
					}
				}
			}
			_, _ = sc.state.activeLine(phys)
			return trimmed, true, nil
		}
	}

	_, _, _ = sc.cont.stepState(&sc.state, idx, phys, 0, false, false)
	if !sc.cont.continuing || sc.cont.activeState(sc.state).topKind() != bashFrameBacktick {
		sc.syncBacktickScanner(idx)
	}
	return trimmed, true, nil
}

type bashScriptLinesPass struct {
	lines                  []string
	kept                   []bool
	lastCleanLine          int
	errLine                int
	reachedTopLevelByLine  []bool
	inQuote                bool
	inHereDoc              bool
	hasCont                bool
	sawSingleInDoubleParam bool
	err                    error
}

func runBashScriptLinesPass(physLines []string, allowTrailingContinuation, allowBareCR, stripSingleQuoteComments, allowSingleInDouble bool) bashScriptLinesPass {
	res := bashScriptLinesPass{
		lines:                 make([]string, len(physLines)),
		kept:                  make([]bool, len(physLines)),
		lastCleanLine:         -1,
		errLine:               -1,
		reachedTopLevelByLine: make([]bool, len(physLines)),
	}
	sc := newCrossOSScriptScannerWithMode(physLines, allowSingleInDouble)
	for idx, phys := range physLines {
		line, keep, stepErr := sc.step(idx, phys, allowTrailingContinuation, allowBareCR, stripSingleQuoteComments)
		if sc.takeReachedTopLevel() {
			res.reachedTopLevelByLine[idx] = true
		}
		if stepErr != nil {
			res.errLine = idx
			res.err = stepErr
			return res
		}
		if keep {
			res.lines[idx] = line
			res.kept[idx] = true
		}
		inQ, inH, hasCont := sc.endStatus()
		if !inQ && !inH && !hasCont && !sc.state.heredocOpenError {
			res.lastCleanLine = idx
		}
	}
	res.inQuote, res.inHereDoc, res.hasCont = sc.endStatus()
	res.sawSingleInDoubleParam = sc.state.sawSingleInDoubleParam || sc.sawInnerSingleInDoubleParam
	return res
}

func scanBashScriptLines(raw string, allowTrailingContinuation, allowBareCR, stripSingleQuoteComments bool) (lines []string, inQuote, inHereDoc, hasCont bool, err error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	if !allowBareCR && strings.Contains(normalized, "\r") {
		return nil, false, false, false, errors.New("script contains bare carriage return")
	}
	physLines := strings.Split(normalized, "\n")
	pass1 := runBashScriptLinesPass(physLines, allowTrailingContinuation, allowBareCR, stripSingleQuoteComments, true)
	if pass1.err != nil {
		return nil, false, false, false, pass1.err
	}
	var pass2 *bashScriptLinesPass
	if pass1.sawSingleInDoubleParam {
		p2 := runBashScriptLinesPass(physLines, allowTrailingContinuation, allowBareCR, stripSingleQuoteComments, false)
		diverged := false
		for idx := range physLines {
			if idx > p2.lastCleanLine && !p2.reachedTopLevelByLine[idx] {
				continue
			}
			if pass1.kept[idx] != p2.kept[idx] || (p2.kept[idx] && pass1.lines[idx] != p2.lines[idx]) {
				diverged = true
				break
			}
		}
		if p2.err != nil && (diverged || pass1.inQuote || pass1.inHereDoc || pass1.hasCont || (p2.errLine >= 0 && p2.reachedTopLevelByLine[p2.errLine])) {
			return nil, false, false, false, p2.err
		}
		pass2 = &p2
	}
	for idx := range physLines {
		switch {
		case pass1.kept[idx]:
			lines = append(lines, pass1.lines[idx])
		case pass2 != nil && (idx <= pass2.lastCleanLine || pass2.reachedTopLevelByLine[idx]) && pass2.kept[idx]:
			lines = append(lines, pass2.lines[idx])
		}
	}
	return lines, pass1.inQuote, pass1.inHereDoc, pass1.hasCont, nil
}

func scanCrossOSScriptLines(raw string, allowTrailingContinuation bool) (lines []string, inQuote, inHereDoc, hasCont bool, err error) {
	return scanBashScriptLines(raw, allowTrailingContinuation, false, false)
}

func extractCrossOSScriptLines(raw string, allowTrailingContinuation bool) ([]string, error) {
	lines, _, _, _, err := scanCrossOSScriptLines(raw, allowTrailingContinuation)
	return lines, err
}

func normalizeCrossOSScriptLines(raw string) ([]string, error) {
	return extractCrossOSScriptLines(raw, false)
}

func checkMacOSReleaseBaselineStep(rawRun string) error {
	lines, err := normalizeCrossOSScriptLines(rawRun)
	if err != nil {
		return err
	}
	if slices.Equal(lines, wantMacOSReleaseBaselineLines) {
		return nil
	}
	common := min(len(lines), len(wantMacOSReleaseBaselineLines))
	for i := range common {
		if lines[i] != wantMacOSReleaseBaselineLines[i] {
			return fmt.Errorf("macOS baseline line[%d] = %q, want %q", i, lines[i], wantMacOSReleaseBaselineLines[i])
		}
	}
	return fmt.Errorf("macOS baseline line count = %d, want %d (first diff at line %d)", len(lines), len(wantMacOSReleaseBaselineLines), common)
}

const verifyGoToolchainStepName = "Verify Go toolchain"

var wantVerifyGoToolchainLines = []string{
	`set -euo pipefail`,
	`want="$(tr -d '\r' < go.mod | sed -nE 's/^toolchain[[:space:]]+(go[0-9]+\.[0-9]+(\.[0-9]+)?)[[:space:]]*$/\1/p')"`,
	`if [ -z "${want}" ] || [ "$(printf '%s\n' "${want}" | wc -l | tr -d ' ')" -ne 1 ]; then`,
	`echo "::error::go.mod must declare a single toolchain goX.Y.Z directive" >&2`,
	`exit 1`,
	`fi`,
	`got="$(GOTOOLCHAIN=local go version)"`,
	`printf '%s\n' "${got}"`,
	`case "${got}" in`,
	`"go version ${want} "*|"go version ${want}") ;;`,
	`*)`,
	`echo "::error::Go toolchain mismatch: got '${got}', want ${want} from go.mod" >&2`,
	`exit 1`,
	`;;`,
	`esac`,
}

func verifyGoToolchainStepError(step crossOSMatrixStep, wfPath, jobName string) error {
	if step.Uses != "" || strings.TrimSpace(step.Name) != verifyGoToolchainStepName ||
		!unconditionalReleaseStep(step.If) || continueOnErrorSet(step.ContinueOnError) {
		return fmt.Errorf("%s job %q must run unconditional %s immediately after actions/setup-go", wfPath, jobName, verifyGoToolchainStepName)
	}
	if strings.TrimSpace(step.Shell) != "bash" {
		return fmt.Errorf("%s job %q %s step shell = %q, want bash", wfPath, jobName, verifyGoToolchainStepName, step.Shell)
	}
	if step.WorkingDirectory != "" || len(step.Env) != 0 {
		return fmt.Errorf("%s job %q %s step cannot set working-directory or env", wfPath, jobName, verifyGoToolchainStepName)
	}
	if stepDisablesErrexit(step.Run) {
		return fmt.Errorf("%s job %q %s step disables errexit", wfPath, jobName, verifyGoToolchainStepName)
	}
	lines, err := normalizeCrossOSScriptLines(step.Run)
	if err != nil {
		return fmt.Errorf("%s job %q %s script error: %w", wfPath, jobName, verifyGoToolchainStepName, err)
	}
	if !slices.Equal(lines, wantVerifyGoToolchainLines) {
		return fmt.Errorf("%s job %q %s script mismatch: got %q, want %q", wfPath, jobName, verifyGoToolchainStepName, lines, wantVerifyGoToolchainLines)
	}
	return nil
}

// checkCrossOSMatrixCIWorkflow enforces an intentional ratchet over jobs.cross-os:
// it restricts workflow-level and cross-os job-level env keys to a strict
// benign-metadata allowlist (rejecting toolchain, shell, PATH, HOME, XDG_*,
// APPDATA, LOCALAPPDATA, USERPROFILE, and arbitrary overrides) and allowlists
// the exact 7-step sequence so all steps in cross-os remain guarded.
func checkCrossOSMatrixCIWorkflow(ciYAML string) error {
	var workflow struct {
		Defaults crossOSMatrixRunDefaults `yaml:"defaults"`
		Env      map[string]string        `yaml:"env"`
		Jobs     map[string]struct {
			If              any                      `yaml:"if"`
			Needs           any                      `yaml:"needs"`
			RunsOn          string                   `yaml:"runs-on"`
			Timeout         int                      `yaml:"timeout-minutes"`
			ContinueOnError any                      `yaml:"continue-on-error"`
			Defaults        crossOSMatrixRunDefaults `yaml:"defaults"`
			Env             map[string]string        `yaml:"env"`
			Steps           []crossOSMatrixStep      `yaml:"steps"`
			Strategy        struct {
				Matrix struct {
					OS      []string `yaml:"os"`
					Exclude any      `yaml:"exclude"`
					Include any      `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &workflow); err != nil {
		return fmt.Errorf("unmarshaling ci.yml: %w", err)
	}
	if !prepareReleaseGateShellAllowed(workflow.Defaults.Run.Shell) || workflow.Defaults.Run.WorkingDirectory != "" {
		return errors.New("workflow-level defaults cannot override cross-os execution shell or working-directory")
	}
	if badKey, bad := restrictedCrossOSEnvKey(workflow.Env); bad {
		return fmt.Errorf("workflow env %q cannot override cross-os execution environment", badKey)
	}
	job, ok := workflow.Jobs["cross-os"]
	if !ok {
		return errors.New("ci.yml does not define a cross-os job")
	}
	if !unconditionalReleaseStep(job.If) {
		return fmt.Errorf("cross-os job has conditional gate: %v", job.If)
	}
	if crossOSValueSet(job.Needs) {
		return fmt.Errorf("cross-os job must not declare needs: %v", job.Needs)
	}
	if strings.TrimSpace(job.RunsOn) != "${{ matrix.os }}" {
		return fmt.Errorf("cross-os job runs-on = %q, want ${{ matrix.os }}", job.RunsOn)
	}
	if continueOnErrorSet(job.ContinueOnError) {
		return fmt.Errorf("cross-os job sets continue-on-error: %v", job.ContinueOnError)
	}
	if !prepareReleaseGateShellAllowed(job.Defaults.Run.Shell) || job.Defaults.Run.WorkingDirectory != "" {
		return errors.New("cross-os job defaults cannot override step shell or working-directory")
	}
	if badKey, bad := restrictedCrossOSEnvKey(job.Env); bad {
		return fmt.Errorf("cross-os job env %q cannot override cross-os execution environment", badKey)
	}
	if crossOSValueSet(job.Strategy.Matrix.Exclude) {
		return errors.New("cross-os matrix must not exclude any OS")
	}
	if crossOSValueSet(job.Strategy.Matrix.Include) {
		return errors.New("cross-os matrix must not define include entries")
	}
	wantOS := map[string]bool{"macos-latest": false, "windows-latest": false}
	for _, osName := range job.Strategy.Matrix.OS {
		wantOS[osName] = true
	}
	for osName, found := range wantOS {
		if !found {
			return fmt.Errorf("cross-os matrix is missing %s", osName)
		}
	}
	if len(job.Steps) != 7 {
		return fmt.Errorf("cross-os job has %d steps, want exact 7-step sequence (checkout, setup-go, Verify Go toolchain, build, vet, operator test, macOS baseline)", len(job.Steps))
	}
	if err := checkCrossOSActionStep(job.Steps[0], 0, "actions/checkout@", func(with map[string]any) error {
		if len(with) != 0 {
			return fmt.Errorf("cross-os checkout step sets custom with %v", with)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := checkCrossOSActionStep(job.Steps[1], 1, "actions/setup-go@", func(with map[string]any) error {
		for _, k := range slices.Sorted(maps.Keys(with)) {
			if k != "go-version-file" && k != "cache" {
				return fmt.Errorf("cross-os setup-go step sets unexpected with key %q", k)
			}
		}
		v, hasFile := with["go-version-file"]
		if !hasFile {
			return errors.New("cross-os job has a setup-go step with no go-version-file")
		}
		if file := fmt.Sprint(v); !isRootGoModPath(file) {
			return fmt.Errorf("cross-os job setup-go go-version-file = %q, want go.mod", file)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := verifyGoToolchainStepError(job.Steps[2], ".github/workflows/ci.yml", "cross-os"); err != nil {
		return err
	}
	for _, cmdCheck := range []struct {
		idx   int
		label string
		want  string
	}{
		{3, "build", "go build ./..."},
		{4, "vet", "go vet ./..."},
		{5, "operator test", "go test -count=1 ./cmd/... ./internal/... ./tools/internal/..."},
	} {
		step := job.Steps[cmdCheck.idx]
		if step.Uses != "" {
			return fmt.Errorf("cross-os %s step must run inline command without uses %q", cmdCheck.label, step.Uses)
		}
		if err := gateCrossOSStep(step, true); err != nil {
			return fmt.Errorf("cross-os %s %w", cmdCheck.label, err)
		}
		lines, normErr := normalizeCrossOSScriptLines(step.Run)
		if normErr != nil {
			return fmt.Errorf("cross-os %s %w", cmdCheck.label, normErr)
		}
		if !slices.Equal(lines, []string{cmdCheck.want}) {
			return fmt.Errorf("cross-os step[%d] must run exact '%s' unconditionally, got %q", cmdCheck.idx, cmdCheck.want, lines)
		}
	}
	macStep := job.Steps[6]
	if macStep.Uses != "" {
		return fmt.Errorf("cross-os macOS baseline step must run inline command without uses %q", macStep.Uses)
	}
	cond := strings.Join(strings.Fields(fmt.Sprint(macStep.If)), " ")
	if cond != "matrix.os == 'macos-latest'" && cond != "${{ matrix.os == 'macos-latest' }}" {
		return fmt.Errorf("cross-os step[6] condition = %q, want matrix.os == 'macos-latest'", cond)
	}
	if macStep.Shell != "bash" {
		return fmt.Errorf("cross-os step[6] shell = %q, want bash", macStep.Shell)
	}
	if err := gateCrossOSStep(macStep, false); err != nil {
		return fmt.Errorf("macOS baseline %w", err)
	}
	if err := checkMacOSReleaseBaselineStep(macStep.Run); err != nil {
		return fmt.Errorf("invalid macOS release baseline step %q: %w", macStep.Name, err)
	}
	return nil
}
