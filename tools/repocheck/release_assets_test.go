// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	bq "cloud.google.com/go/bigquery"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	minTableStaleness = time.Second
	maxTableStaleness = 7 * 24 * time.Hour
)

func parseMaxStaleness(field, raw string) (time.Duration, error) {
	cfg := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	cfg.Project = "my-project"
	cfg.Dataset = "otel"
	cfg.Traces.MaxStaleness = raw
	if err := cfg.Validate(); err != nil {
		return 0, fmt.Errorf("%s: %w", field, err)
	}
	if raw == "" {
		return 0, nil
	}
	return time.ParseDuration(raw)
}

func TestGoReleaserConfigUsesValidSchemaAndSignsManifests(t *testing.T) {
	raw := testsupport.ReadRepoText(t, ".goreleaser.yaml")
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshaling .goreleaser.yaml: %v", err)
	}

	if _, bad := doc["docker_image_files"]; bad {
		t.Error(".goreleaser.yaml must not contain unknown top-level key docker_image_files")
	}

	manifests, ok := doc["docker_manifests"].([]any)
	if !ok || len(manifests) != 1 {
		t.Fatalf("docker_manifests = %#v, want 1 versioned manifest entry (:latest is promoted separately by release.yml)", doc["docker_manifests"])
	}
	for i, item := range manifests {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("docker_manifests[%d] = %T, want map", i, item)
		}
		if _, bad := m["docker_manifests_templates"]; bad {
			t.Errorf("docker_manifests[%d] must not use invalid key docker_manifests_templates", i)
		}
		nameTpl, _ := m["name_template"].(string)
		if nameTpl == "" || !strings.Contains(nameTpl, "{{ .Version }}") || strings.Contains(nameTpl, ":latest") {
			t.Errorf("docker_manifests[%d].name_template = %q, want versioned template without :latest", i, nameTpl)
		}
		imgTpls, ok := m["image_templates"].([]any)
		if !ok || len(imgTpls) != 2 {
			t.Errorf("docker_manifests[%d].image_templates = %#v, want amd64 and arm64 arch images", i, m["image_templates"])
		}
		for _, imgTpl := range imgTpls {
			if s, _ := imgTpl.(string); strings.Contains(s, ":latest") {
				t.Errorf("docker_manifests[%d].image_templates entry %q must not reference :latest", i, s)
			}
		}
	}

	dockerSigns, ok := doc["docker_signs"].([]any)
	if !ok || len(dockerSigns) == 0 {
		t.Fatalf("docker_signs = %#v, want container manifest signing configured", doc["docker_signs"])
	}
	ds0, _ := dockerSigns[0].(map[string]any)
	if ds0["artifacts"] != "manifests" || ds0["cmd"] != "cosign" {
		t.Errorf("docker_signs[0] = %#v, want cosign signing manifests", ds0)
	}

	dockers, ok := doc["dockers"].([]any)
	if !ok || len(dockers) != 2 {
		t.Fatalf("dockers = %#v, want 2 linux arch entries", doc["dockers"])
	}
	for i, item := range dockers {
		d, _ := item.(map[string]any)
		extra, _ := d["extra_files"].([]any)
		if len(extra) == 0 || extra[0] != "example/otel-collector-config.yml" {
			t.Errorf("dockers[%d].extra_files = %#v, want example/otel-collector-config.yml", i, extra)
		}
	}
}

func TestCloudRunServiceAndDockerfilesSatisfyRuntimeContract(t *testing.T) {
	raw := testsupport.ReadRepoText(t, "deploy/cloudrun/service.yaml")
	var svc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &svc); err != nil {
		t.Fatalf("unmarshaling deploy/cloudrun/service.yaml: %v", err)
	}
	if svc["apiVersion"] != "serving.knative.dev/v1" {
		t.Errorf("apiVersion = %v, want serving.knative.dev/v1", svc["apiVersion"])
	}
	spec, _ := svc["spec"].(map[string]any)
	tpl, _ := spec["template"].(map[string]any)
	tplMeta, _ := tpl["metadata"].(map[string]any)
	ann, _ := tplMeta["annotations"].(map[string]any)
	if ann["autoscaling.knative.dev/minScale"] != "1" || ann["autoscaling.knative.dev/maxScale"] != "10" {
		t.Errorf("template annotations = %#v, want Knative minScale/maxScale annotations", ann)
	}
	tplSpec, _ := tpl["spec"].(map[string]any)
	if _, bad := tplSpec["serviceAccount"]; bad {
		t.Error("Knative service spec must use serviceAccountName, not serviceAccount")
	}
	if _, bad := tplSpec["maxScale"]; bad {
		t.Error("Knative service spec must not place maxScale under template.spec")
	}
	if tplSpec["serviceAccountName"] == nil {
		t.Error("Knative service spec missing serviceAccountName")
	}
	containers, _ := tplSpec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(containers))
	}
	c0, _ := containers[0].(map[string]any)
	ports, _ := c0["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("Cloud Run container ports = %d, want exactly 1 ingress port", len(ports))
	}
	p0, _ := ports[0].(map[string]any)
	if p0["name"] != "http1" || p0["containerPort"] != 4318 {
		t.Errorf("Cloud Run port[0] = %#v, want http1 on 4318", p0)
	}

	dfText := testsupport.ReadRepoText(t, "Dockerfile.goreleaser")
	if !strings.Contains(dfText, "COPY example/otel-collector-config.yml /etc/otel/config.yml") {
		t.Error("Dockerfile.goreleaser must copy example/otel-collector-config.yml to /etc/otel/config.yml")
	}
	if !strings.Contains(dfText, "COPY healthcheck /healthcheck") {
		t.Error("Dockerfile.goreleaser must copy /healthcheck into the runtime image")
	}
}

func TestHelmDeploymentAndDockerComposeHealthcheck(t *testing.T) {
	helmText := testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/templates/deployment.yaml")
	if strings.Contains(helmText, "emptyDir") {
		t.Error("Helm deployment.yaml must not back persistentQueue with emptyDir")
	}
	if !strings.Contains(helmText, "kind: StatefulSet") || !strings.Contains(helmText, "volumeClaimTemplates:") {
		t.Error("Helm deployment.yaml must use StatefulSet with volumeClaimTemplates when persistentQueue.enabled is true")
	}

	dcText := testsupport.ReadRepoText(t, "example/docker-compose.yml")
	if strings.Contains(dcText, "CMD-SHELL") {
		t.Error("example/docker-compose.yml must not use CMD-SHELL on a distroless runtime image")
	}
	if !strings.Contains(dcText, `"/healthcheck"`) {
		t.Error("example/docker-compose.yml must invoke /healthcheck via exec-form CMD")
	}

	cmText := testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/templates/configmap.yaml")
	if strings.Contains(cmText, "compaction/directory") || strings.Contains(cmText, "/compaction") {
		t.Error("Helm configmap.yaml must not specify non-existent /compaction subdirectory")
	}

	tfText := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	if !strings.Contains(tfText, "bigquery.tables.createIndex") {
		t.Error("Terraform main.tf must include bigquery.tables.createIndex for search indexes")
	}
	if !strings.Contains(tfText, "otelCollectorWriter") {
		t.Error("Terraform main.tf must define otelCollectorWriter write-only role")
	}
}

// Release binaries embed the standard library they were built with, so the
// release workflow builds with the same patched Go release example/Dockerfile
// pins, not the older go.mod minimum. GoReleaser's -X flags for main.version
// and friends were no-ops on OCB's generated main.go; the version comes from
// the dist.version the workflow stamps.
func TestReleaseBuildUsesPinnedPatchedGoAndStampedVersion(t *testing.T) {
	wf := testsupport.ReadRepoText(t, ".github/workflows/release.yml")
	df := testsupport.ReadRepoText(t, "example/Dockerfile")
	if strings.Contains(string(wf), "go-version-file") {
		t.Error("release.yml must pin go-version instead of resolving the go.mod minimum")
	}
	got := regexp.MustCompile(`go-version: "?([0-9.]+)"?`).FindStringSubmatch(string(wf))
	want := regexp.MustCompile(`golang:([0-9.]+)-`).FindStringSubmatch(string(df))
	if got == nil || want == nil || got[1] != want[1] {
		t.Errorf("release.yml go-version = %v, example/Dockerfile builder = %v, want the same patched release", got, want)
	}

	// CI tests the toolchain that ships, so every setup-go step in ci.yml, and
	// each of the four jobs that run Go code in particular, pins that release.
	ciGo := workflowSetupGoVersions(t, ".github/workflows/ci.yml")
	for _, job := range []string{"build", "lint", "vulncheck", "release-stamping"} {
		if len(ciGo[job]) == 0 {
			t.Errorf("ci.yml job %q has no actions/setup-go step", job)
		}
	}
	for job, versions := range ciGo {
		for _, version := range versions {
			if want == nil || version != want[1] {
				t.Errorf("ci.yml job %q sets up Go %q, example/Dockerfile builder = %v, want the same patched release", job, version, want)
			}
		}
	}
	// The prepare-release and release workflows also build Go code, so every
	// setup-go step in them must pin the same patched release.
	for _, wfPath := range []string{".github/workflows/prepare-release.yml", ".github/workflows/release.yml"} {
		wfGo := workflowSetupGoVersions(t, wfPath)
		for job, versions := range wfGo {
			for _, version := range versions {
				if want == nil || version != want[1] {
					t.Errorf("%s job %q sets up Go %q, example/Dockerfile builder = %v, want the same patched release", wfPath, job, version, want)
				}
			}
		}
	}

	// The toolchain line in go.mod names that release too, so local builds and
	// the workflows that set up Go from go-version-file: go.mod use it. The go
	// line stays the minimum for modules that require this one, which ignore
	// the toolchain line.
	if toolchain := testsupport.FirstCapture(`(?m)^toolchain go(\S+)$`, testsupport.ReadRepoText(t, "go.mod")); want == nil || toolchain != want[1] {
		t.Errorf("go.mod toolchain = %q, example/Dockerfile builder = %v, want the same patched release", toolchain, want)
	}
	if strings.Contains(string(wf), "/usr/local/bin") {
		t.Error("release.yml must not install tools into the root-owned /usr/local/bin")
	}

	gr := testsupport.ReadRepoText(t, ".goreleaser.yaml")
	if strings.Contains(string(gr), "-X main.") {
		t.Error(".goreleaser.yaml sets -X main.* flags, which OCB's generated main.go ignores")
	}
	if !strings.Contains(string(wf), "s/version: 0.2.0-dev/version: ${VERSION}/g") {
		t.Error("release.yml must stamp the release version into the OCB manifest's dist.version")
	}
}

// Both runtime images ship the static /healthcheck probe, and declare it as an
// exec-form HEALTHCHECK, since distroless has no shell for the shell form.
func TestRuntimeImagesDeclareExecFormHealthcheck(t *testing.T) {
	for _, path := range []string{"Dockerfile.goreleaser", "example/Dockerfile"} {
		text := testsupport.ReadRepoText(t, path)
		if !regexp.MustCompile(`(?m)^HEALTHCHECK .*CMD \["/healthcheck"\]$`).MatchString(text) {
			t.Errorf("%s has no exec-form HEALTHCHECK running /healthcheck", path)
		}
	}
}

// TestCIWorkflowRequiresGawkInDesignatedBuildRun verifies that ci.yml sets
// REPOCHECK_REQUIRE_GAWK=1 on at least one unconditional, default-shell Linux
// build test step executing an unmasked go test over ./... or ./tools/repocheck
// so GNU-only AWK parity cases cannot quietly skip in CI.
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
		buildJob := yamlMustMapValue(t, jobs, "build")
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
			t.Fatal("test setup error: build job had no qualifying step with REPOCHECK_REQUIRE_GAWK=1")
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
		buildJob := yamlMustMapValue(t, jobs, "build")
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
			t.Fatal("test setup error: build job had no qualifying Test step")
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
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					steps, _, idx := yamlFindStep(t, buildJob, verifyGawkStepPred)
					steps.Content = append(steps.Content[:idx], steps.Content[idx+1:]...)
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk placed after Test",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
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
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "if", "!!bool", "false")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk continue-on-error true",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "continue-on-error", "!!bool", "true")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk shell pwsh",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "shell", "!!str", "pwsh")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "Verify GNU Awk env overrides PATH",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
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
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					_, step, _ := yamlFindStep(t, buildJob, verifyGawkStepPred)
					yamlSetMapScalar(step, "run", "!!str", "gawk --version || true")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "jobs.build.if false",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
					yamlSetMapScalar(buildJob, "if", "!!bool", "false")
					return marshalDoc(t, doc)
				},
			},
			{
				name: "jobs.build.continue-on-error true",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
				name: "jobs.build.defaults shell pwsh",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
				name: "jobs.build.env sets GOFLAGS=-skip=.",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
					envNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(envNode, "GOFLAGS", "!!str", "-skip=.")
					yamlSetMapValue(buildJob, "env", envNode)
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build.container.env sets GOFLAGS=-run=^$",
				wantValidYAML: true,
				wantErrSubstr: `ci.yml build job container.env "GOFLAGS"`,
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
				name:          "jobs.build.container uses whole-value expression",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					yamlSetMapScalar(buildJob, "container", "!!str", `${{ fromJSON('{"image":"golang:1.27.4","env":{"GOFLAGS":"-run=^$"}}') }}`)
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build.container uses whole-value expression with whitespace",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					yamlSetMapScalar(buildJob, "container", "!!str", "  ${{ vars.BUILD_CONTAINER }}  ")
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build.container uses whole-value expression with quoted braces",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					yamlSetMapScalar(buildJob, "container", "!!str", "${{ '}}' }}")
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build.container uses unclosed expression",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
					yamlSetMapScalar(buildJob, "container", "!!str", "${{ vars.BUILD_CONTAINER")
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build.container uses whole-value expression via YAML alias",
				wantValidYAML: true,
				wantErrSubstr: "jobs.build.container must not use whole-value expression",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					root := doc.Content[0]
					exprNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "${{ fromJSON(vars.CONTAINER) }}", Anchor: "container_expr"}
					// Define the anchor at the top of the document before jobs so *container_expr is valid YAML.
					root.Content = append([]*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "x-container-expr"},
						exprNode,
					}, root.Content...)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, root, "jobs"), "build")
					yamlSetMapValue(buildJob, "container", &yaml.Node{Kind: yaml.AliasNode, Value: "container_expr", Alias: exprNode})
					return marshalDoc(t, doc)
				},
			},
			{
				name:          "jobs.build.container.env uses whole-value expression",
				wantValidYAML: true,
				wantErrSubstr: "cannot unmarshal !!str",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					buildJob := yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build")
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
				name: "jobs.build.needs gates job behind another job",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
				name: "jobs.build.strategy could skip via empty matrix",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
				name: "jobs.build.env sets SHELLOPTS=errexit:noexec",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
				name: "jobs.build.env sets GOOS=windows",
				mutate: func(t *testing.T) string {
					doc := cloneYAMLNode(srcDoc)
					jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
					buildJob := yamlMustMapValue(t, jobs, "build")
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
		buildJob := yamlMustMapValue(t, jobs, "build")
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
	twoStepBuild := yamlMustMapValue(t, yamlMustMapValue(t, twoStepDoc.Content[0], "jobs"), "build")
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
	benignVerifyBuild := yamlMustMapValue(t, yamlMustMapValue(t, benignVerifyGawkDoc.Content[0], "jobs"), "build")
	_, benignGawkStep, _ := yamlFindStep(t, benignVerifyBuild, verifyGawkStepPred)
	benignGawkEnv := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapScalar(benignGawkEnv, "CI_DISPLAY_LABEL", "!!str", "gawk-preflight")
	yamlSetMapValue(benignGawkStep, "env", benignGawkEnv)
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, benignVerifyGawkDoc)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected benign Verify GNU Awk env: %v", err)
	}
	scalarContainerDoc := cloneYAMLNode(baseDoc)
	yamlSetMapScalar(yamlMustMapValue(t, yamlMustMapValue(t, scalarContainerDoc.Content[0], "jobs"), "build"), "container", "!!str", "golang:1.27.4")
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
			yamlSetMapScalar(yamlMustMapValue(t, yamlMustMapValue(t, doc.Content[0], "jobs"), "build"), "container", benignImage.tag, benignImage.val)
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
	yamlSetMapValue(yamlMustMapValue(t, yamlMustMapValue(t, benignContainerDoc.Content[0], "jobs"), "build"), "container", benignContainer)
	if err := checkCIWorkflowRequiresGawk(marshalDoc(t, benignContainerDoc)); err != nil {
		t.Fatalf("checkCIWorkflowRequiresGawk rejected benign container.env: %v", err)
	}

	// Non-build sibling jobs (such as lint) must not have build-specific
	// container restrictions applied before jobs["build"] is selected.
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
		bothBuild := yamlMustMapValue(t, yamlMustMapValue(t, bothFailDoc.Content[0], "jobs"), "build")
		yamlSetMapScalar(bothBuild, "container", "!!str", "${{ vars.CI_IMAGE }}")
		if err := checkCIWorkflowRequiresGawk(marshalDoc(t, bothFailDoc)); err == nil || !strings.Contains(err.Error(), "jobs.build.container must not use whole-value expression") {
			t.Fatalf("checkCIWorkflowRequiresGawk(both lint & build container expr) err = %v, want jobs.build.container expression rejection", err)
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
		return errors.New("jobs.build.container contains cyclic YAML alias")
	}
	if resolved.Kind == yaml.ScalarNode {
		if resolved.Tag == "!!null" {
			return nil
		}
		if resolved.Tag != "!!str" && resolved.Tag != "" {
			return fmt.Errorf("jobs.build.container scalar has unsupported YAML tag %q", resolved.Tag)
		}
		if isWholeValueGHAExpr(resolved.Value) {
			return fmt.Errorf("jobs.build.container must not use whole-value expression %q", resolved.Value)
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
	buildJob, ok := workflow.Jobs["build"]
	if !ok {
		return errors.New("ci.yml does not define a build job")
	}
	if strings.TrimSpace(buildJob.RunsOn) != "ubuntu-latest" {
		return fmt.Errorf("ci.yml build job runs-on = %q, want ubuntu-latest", buildJob.RunsOn)
	}
	if !unconditionalReleaseStep(buildJob.If) {
		return fmt.Errorf("ci.yml build job has conditional gate: %v", buildJob.If)
	}
	if buildJob.Needs != nil {
		return fmt.Errorf("ci.yml build job cannot declare conditional needs: %v", buildJob.Needs)
	}
	if buildJob.Strategy != nil {
		return fmt.Errorf("ci.yml build job cannot declare strategy matrix: %v", buildJob.Strategy)
	}
	if continueOnErrorSet(buildJob.ContinueOnError) {
		return fmt.Errorf("ci.yml build job sets continue-on-error: %v", buildJob.ContinueOnError)
	}
	if badKey, bad := restrictedCrossOSEnvKey(buildJob.Env); bad {
		return fmt.Errorf("ci.yml build job env %q is not allowlisted for build test step", badKey)
	}
	var buildContainer buildContainerConfig
	if !buildJob.Container.IsZero() {
		if err := buildJob.Container.Decode(&buildContainer); err != nil {
			return fmt.Errorf("unmarshaling ci.yml jobs.build.container: %w", err)
		}
	}
	if badKey, bad := restrictedCrossOSEnvKey(buildContainer.Env); bad {
		return fmt.Errorf("ci.yml build job container.env %q is not allowlisted for build test step", badKey)
	}
	if !prepareReleaseGateShellAllowed(buildJob.Defaults.Run.Shell) || buildJob.Defaults.Run.WorkingDirectory != "" {
		return errors.New("ci.yml build job defaults cannot override step shell or working-directory")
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
				return errors.New("ci.yml build job missing valid unconditional Verify GNU Awk (gawk --version) step before Test")
			}
			return nil
		}
	}
	return fmt.Errorf("ci.yml build job has no valid unconditional default-shell go test step setting %s=1 preceded by Verify GNU Awk", requireGawkEnv)
}

// TestCrossOSMatrixInCIWorkflow verifies that ci.yml defines a cross-os job
// that builds, vets, and tests the library and operator CLIs on macOS and
// Windows using the same pinned Go version as the ubuntu-latest build job,
// and runs TestReleaseScriptsBaseline on macOS with explicit awk/bash/PATH
// isolation and go test -json pass verification.
func TestCrossOSMatrixInCIWorkflow(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	df := testsupport.ReadRepoText(t, "example/Dockerfile")
	if err := checkCrossOSMatrixCIWorkflow(ci, df); err != nil {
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
	df := testsupport.ReadRepoText(t, "example/Dockerfile")

	t.Run("earlier unrelated matrix job", func(t *testing.T) {
		variant := mutateCrossOSWorkflowYAML(t, ci, func(t *testing.T, root, _ *yaml.Node) {
			addEarlierUnrelatedMatrixJobYAML(t, root)
		})
		if err := checkCrossOSMatrixCIWorkflow(variant, df); err != nil {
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
		if err := checkCrossOSMatrixCIWorkflow(variant, df); err != nil {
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
		if err := checkCrossOSMatrixCIWorkflow(variant, df); err != nil {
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
		if err := checkCrossOSMatrixCIWorkflow(variant, df); err != nil {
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
		if err := checkCrossOSMatrixCIWorkflow(baseVariant, df); err != nil {
			t.Fatalf("combined valid variant unexpectedly failed: %v", err)
		}
		brokenRunsOn := mutateCrossOSWorkflowYAML(t, baseVariant, func(_ *testing.T, _, crossOS *yaml.Node) {
			yamlSetMapScalar(crossOS, "runs-on", "!!str", "ubuntu-latest")
		})
		if err := checkCrossOSMatrixCIWorkflow(brokenRunsOn, df); err == nil || !strings.Contains(err.Error(), `cross-os job runs-on = "ubuntu-latest"`) {
			t.Fatalf("runs-on mutant on combined variant got err=%v, want cross-os job runs-on mismatch", err)
		}
		brokenCond := mutateCrossOSWorkflowYAML(t, baseVariant, func(t *testing.T, _, crossOS *yaml.Node) {
			_, step, _ := yamlFindStep(t, crossOS, func(s *yaml.Node) bool {
				return yamlStepHasNormalizedRunSubstr(s, "TestReleaseScriptsBaseline")
			})
			yamlSetMapScalar(step, "if", "!!str", "matrix.os != 'macos-latest'")
		})
		if err := checkCrossOSMatrixCIWorkflow(brokenCond, df); err == nil || !strings.Contains(err.Error(), "condition =") {
			t.Fatalf("inverted condition mutant on combined variant got err=%v, want condition error", err)
		}
	})
}

func TestCrossOSMatrixInCIWorkflowRejectsBrokenConfigs(t *testing.T) {
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	df := testsupport.ReadRepoText(t, "example/Dockerfile")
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
			name: "setup-go wrong go-version",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
			},
			wantErr: `cross-os job setup-go version = "1.26.0"`,
		},
		{
			name: "setup-go uses unexpected go-version-file",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version-file", "!!str", "go.mod")
			},
			wantErr: `cross-os setup-go step sets unexpected with key "go-version-file"`,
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
			wantErr: "cross-os job has 7 steps, want exact 6-step sequence",
		},
		{
			name: "swapped build and vet step order",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				steps.Content[2], steps.Content[3] = steps.Content[3], steps.Content[2]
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
			wantErr: "cross-os job has 5 steps, want exact 6-step sequence",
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
			err := checkCrossOSMatrixCIWorkflow(mutated, df)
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
				out, bashErr := newCleanBashCmd("/bin/bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", tc.script).CombinedOutput()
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
	df := testsupport.ReadRepoText(t, "example/Dockerfile")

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
		buildJob := yamlMustMapValue(t, jobs, "build")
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
		buildJob := yamlMustMapValue(t, jobs, "build")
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
	if err := checkCrossOSMatrixCIWorkflow(aliasedStepYAML, df); err != nil {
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
			name: "aliased setup-go wrong go-version",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
			},
			wantErr: `cross-os job setup-go version = "1.26.0"`,
		},
		{
			name: "aliased setup-go unexpected go-version-file",
			mutate: func(t *testing.T, _, crossOS *yaml.Node) {
				steps := yamlMustMapValue(t, crossOS, "steps")
				withNode := yamlMustMapValue(t, steps.Content[1], "with")
				yamlSetMapScalar(withNode, "go-version-file", "!!str", "go.mod")
			},
			wantErr: `cross-os setup-go step sets unexpected with key "go-version-file"`,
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
			assertSiblingJobsUnchanged(t, aliasedStepYAML, mutated, "build", "unrelated-matrix")
			err := checkCrossOSMatrixCIWorkflow(mutated, df)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkCrossOSMatrixCIWorkflow(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}

	aliasedWithYAML := buildAliasedWorkflow(t, true)
	assertWorkflowHasAliasedSteps(t, aliasedWithYAML, true)
	if err := checkCrossOSMatrixCIWorkflow(aliasedWithYAML, df); err != nil {
		t.Fatalf("checkCrossOSMatrixCIWorkflow rejected valid setup-go with alias: %v", err)
	}
	mutatedWith := mutateCrossOSWorkflowYAML(t, aliasedWithYAML, func(t *testing.T, _, crossOS *yaml.Node) {
		steps := yamlMustMapValue(t, crossOS, "steps")
		withNode := yamlMustMapValue(t, steps.Content[1], "with")
		yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
	})
	if mutatedWith == aliasedWithYAML {
		t.Fatal("test setup error: with alias mutation produced no change")
	}
	assertSiblingJobsUnchanged(t, aliasedWithYAML, mutatedWith, "build", "unrelated-matrix")
	if err := checkCrossOSMatrixCIWorkflow(mutatedWith, df); err == nil || !strings.Contains(err.Error(), `cross-os job setup-go version = "1.26.0"`) {
		t.Fatalf("checkCrossOSMatrixCIWorkflow(with alias mutant) err = %v, want go-version mismatch", err)
	}

	buildMergedYAMLFrom := func(t *testing.T, srcYAML string, seqMerge bool) string {
		t.Helper()
		doc := parseWorkflowYAMLNode(t, srcYAML)
		usedAnchors := collectYAMLAnchors(doc)
		root := doc.Content[0]
		jobs := yamlMustMapValue(t, root, "jobs")
		buildJob := yamlMustMapValue(t, jobs, "build")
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
		threeBuildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, threeJobs, "build"))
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
		resBuildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, aliasedThreeJobs, "build"))
		resCrossCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, aliasedThreeJobs, "cross-os"))
		resLintCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, aliasedThreeJobs, "lint"))
		if resCrossCheckout.Kind != yaml.AliasNode || resCrossCheckout.Value != expectedAnchor ||
			resolveYAMLAliasReadOnly(resCrossCheckout) != resolveYAMLAliasReadOnly(resBuildCheckout) ||
			resolveYAMLAliasReadOnly(resCrossCheckout).Anchor != expectedAnchor ||
			resLintCheckout.Kind != yaml.AliasNode || resLintCheckout.Value != expectedAnchor ||
			resolveYAMLAliasReadOnly(resLintCheckout) != resolveYAMLAliasReadOnly(resBuildCheckout) {
			t.Fatalf("expected existing &%s/*%s anchor preserved across build, lint, and cross-os:\n%s", expectedAnchor, expectedAnchor, aliasedThreeJob)
		}
		if err := checkCrossOSMatrixCIWorkflow(aliasedThreeJob, df); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected 3-job shared checkout alias: %v", err)
		}
		mutatedThreeJob := mutateCrossOSWorkflowYAML(t, aliasedThreeJob, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
		})
		assertSiblingJobsUnchanged(t, aliasedThreeJob, mutatedThreeJob, "build", "lint")
		if err := checkCrossOSMatrixCIWorkflow(mutatedThreeJob, df); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
			t.Fatalf("3-job checkout mutant err = %v, want SHA-pin failure", err)
		}
		mergedThreeJob := buildMergedYAMLFrom(t, threeJobYAML, false)
		if err := checkCrossOSMatrixCIWorkflow(mergedThreeJob, df); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected 3-job merge-key shared checkout: %v", err)
		}
	}

	t.Run("merge keys and nested alias detachment", func(t *testing.T) {
		buildMergedYAML := func(t *testing.T, seqMerge bool) string {
			return buildMergedYAMLFrom(t, ci, seqMerge)
		}

		for _, seqMerge := range []bool{false, true} {
			mergedYAML := buildMergedYAML(t, seqMerge)
			if err := checkCrossOSMatrixCIWorkflow(mergedYAML, df); err != nil {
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
			assertSiblingJobsUnchanged(t, mergedYAML, mutCheckout, "build")
			if err := checkCrossOSMatrixCIWorkflow(mutCheckout, df); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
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
				yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
			})
			assertSiblingJobsUnchanged(t, mergedYAML, mutSetupGo, "build")
			if err := checkCrossOSMatrixCIWorkflow(mutSetupGo, df); err == nil || !strings.Contains(err.Error(), `cross-os job setup-go version = "1.26.0"`) {
				t.Fatalf("mutated merge-key setup-go err = %v, want go-version mismatch", err)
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
			preBuildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, "build"))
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
		buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, "build"))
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
		if err := checkCrossOSMatrixCIWorkflow(rebuiltStepAlias, df); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared workflow: %v", err)
		}
		mutCheckout := mutateCrossOSWorkflowYAML(t, rebuiltStepAlias, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
		})
		assertSiblingJobsUnchanged(t, rebuiltStepAlias, mutCheckout, "build", "unrelated-matrix")
		if err := checkCrossOSMatrixCIWorkflow(mutCheckout, df); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
			t.Fatalf("pre-shared checkout mutant err = %v, want SHA-pin failure", err)
		}

		rebuiltWithAlias := buildAliasedWorkflowFrom(t, preSharedYAML, true)
		assertWorkflowHasAliasedSteps(t, rebuiltWithAlias, true)
		if err := checkCrossOSMatrixCIWorkflow(rebuiltWithAlias, df); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared with-alias workflow: %v", err)
		}
		mutWith := mutateCrossOSWorkflowYAML(t, rebuiltWithAlias, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			withNode := yamlMustMapValue(t, steps.Content[1], "with")
			yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
		})
		assertSiblingJobsUnchanged(t, rebuiltWithAlias, mutWith, "build", "unrelated-matrix")
		if err := checkCrossOSMatrixCIWorkflow(mutWith, df); err == nil || !strings.Contains(err.Error(), `cross-os job setup-go version = "1.26.0"`) {
			t.Fatalf("pre-shared with mutant err = %v, want go-version mismatch", err)
		}
	}

	t.Run("handles pre-shared checkout anchor between build and cross-os", func(t *testing.T) {
		checkPreSharedBetweenBuildAndCrossOS(t, ci)
	})

	t.Run("handles pre-shared pinned_checkout across build lint and cross-os", func(t *testing.T) {
		doc := parseWorkflowYAMLNode(t, ci)
		usedAnchors := collectYAMLAnchors(doc)
		jobs := yamlMustMapValue(t, doc.Content[0], "jobs")
		buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, "build"))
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
		if err := checkCrossOSMatrixCIWorkflow(aliased, df); err != nil {
			t.Fatalf("checkCrossOSMatrixCIWorkflow rejected pre-shared pinned_checkout workflow: %v", err)
		}
		mut := mutateCrossOSWorkflowYAML(t, aliased, func(t *testing.T, _, crossOS *yaml.Node) {
			steps := yamlMustMapValue(t, crossOS, "steps")
			yamlSetMapScalar(steps.Content[0], "uses", "!!str", "actions/checkout@v7")
		})
		assertSiblingJobsUnchanged(t, aliased, mut, "build", "lint", "unrelated-matrix")
		if err := checkCrossOSMatrixCIWorkflow(mut, df); err == nil || !strings.Contains(err.Error(), "must use a SHA-pinned actions/checkout action") {
			t.Fatalf("pre-shared pinned_checkout mutant err = %v, want SHA-pin failure", err)
		}
		merged := buildMergedYAMLFrom(t, srcYAML, false)
		if err := checkCrossOSMatrixCIWorkflow(merged, df); err != nil {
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
		buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, "build"))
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
		buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, "build"))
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
			buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, jobs, "build"))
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
			if err := checkCrossOSMatrixCIWorkflow(outYAML, df); err != nil {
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
			if err := checkCrossOSMatrixCIWorkflow(aliased, df); err != nil {
				t.Fatalf("collision-avoidance aliased (aliasWithOnly=%v) rejected: %v", aliasWithOnly, err)
			}
		}
		for _, seqMerge := range []bool{false, true} {
			merged := buildMergedYAMLFrom(t, collidingYAML, seqMerge)
			_ = parseWorkflowYAMLNode(t, merged)
			if err := checkCrossOSMatrixCIWorkflow(merged, df); err != nil {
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
			if err := checkCrossOSMatrixCIWorkflow(baseSharedYAML, df); err != nil {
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
						yamlSetMapScalar(withNode, "go-version", "!!str", "1.26.0")
					},
					wantErr:         `cross-os job setup-go version = "1.26.0"`,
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
					assertResolvedSiblingJobsEqual(t, baseSharedYAML, mutated, "build", "later-reuse", "later-with-only")
					if tc.wantLocalAnchor != "" && (!strings.Contains(mutated, "&"+tc.wantLocalAnchor) || !strings.Contains(mutated, "*"+tc.wantLocalAnchor)) {
						t.Fatalf("expected %s internal anchor/alias rename in mutated YAML:\n%s", tc.wantLocalAnchor, mutated)
					}
					if err := checkCrossOSMatrixCIWorkflow(mutated, df); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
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
			buildCheckout, _ := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, "build"))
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
			buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, "build"))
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
			buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, preJobs, "build"))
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
				buildCheckout, buildSetupGo := findNamedStepsInJob(t, yamlMustMapValue(t, sharedJobs, "build"))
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

// checkCrossOSMatrixCIWorkflow enforces an intentional ratchet over jobs.cross-os:
// it restricts workflow-level and cross-os job-level env keys to a strict
// benign-metadata allowlist (rejecting toolchain, shell, PATH, HOME, XDG_*,
// APPDATA, LOCALAPPDATA, USERPROFILE, and arbitrary overrides) and allowlists
// the exact 6-step sequence so all steps in cross-os remain guarded.
func checkCrossOSMatrixCIWorkflow(ciYAML, dockerfileText string) error {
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
	want := regexp.MustCompile(`golang:([0-9.]+)-`).FindStringSubmatch(dockerfileText)
	if want == nil {
		return errors.New("cannot find golang version in example/Dockerfile")
	}
	if len(job.Steps) != 6 {
		return fmt.Errorf("cross-os job has %d steps, want exact 6-step sequence (checkout, setup-go, build, vet, operator test, macOS baseline)", len(job.Steps))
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
		v, hasVer := with["go-version"]
		if !hasVer {
			return errors.New("cross-os job has a setup-go step with no go-version")
		}
		if version := fmt.Sprint(v); version != want[1] {
			return fmt.Errorf("cross-os job setup-go version = %q, want %q (example/Dockerfile builder)", version, want[1])
		}
		for _, k := range slices.Sorted(maps.Keys(with)) {
			if k != "go-version" && k != "cache" {
				return fmt.Errorf("cross-os setup-go step sets unexpected with key %q", k)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, cmdCheck := range []struct {
		idx   int
		label string
		want  string
	}{
		{2, "build", "go build ./..."},
		{3, "vet", "go vet ./..."},
		{4, "operator test", "go test -count=1 ./cmd/... ./internal/... ./tools/internal/..."},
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
	macStep := job.Steps[5]
	if macStep.Uses != "" {
		return fmt.Errorf("cross-os macOS baseline step must run inline command without uses %q", macStep.Uses)
	}
	cond := strings.Join(strings.Fields(fmt.Sprint(macStep.If)), " ")
	if cond != "matrix.os == 'macos-latest'" && cond != "${{ matrix.os == 'macos-latest' }}" {
		return fmt.Errorf("cross-os step[5] condition = %q, want matrix.os == 'macos-latest'", cond)
	}
	if macStep.Shell != "bash" {
		return fmt.Errorf("cross-os step[5] shell = %q, want bash", macStep.Shell)
	}
	if err := gateCrossOSStep(macStep, false); err != nil {
		return fmt.Errorf("macOS baseline %w", err)
	}
	if err := checkMacOSReleaseBaselineStep(macStep.Run); err != nil {
		return fmt.Errorf("invalid macOS release baseline step %q: %w", macStep.Name, err)
	}
	return nil
}

// Cloud Run cannot pull from GHCR, and the service account Terraform creates
// may only read metadata and append rows, so the service must name a
// supported registry and switch off the image's default auto_create.
func TestCloudRunServiceUsesSupportedRegistryAndPreProvisionedTables(t *testing.T) {
	raw := []byte(testsupport.ReadRepoText(t, "deploy/cloudrun/service.yaml"))
	var svc struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Image string   `yaml:"image"`
						Args  []string `yaml:"args"`
					} `yaml:"containers"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &svc); err != nil {
		t.Fatal(err)
	}
	containers := svc.Spec.Template.Spec.Containers
	if len(containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(containers))
	}
	c := containers[0]
	if !regexp.MustCompile(`^([a-z0-9-]+-docker\.pkg\.dev|(?:[a-z]+\.)?gcr\.io|docker\.io)/`).MatchString(c.Image) ||
		strings.HasPrefix(c.Image, "ghcr.io/") {
		t.Errorf("image %q is not on Artifact Registry, Container Registry, or Docker Hub", c.Image)
	}
	for _, want := range []string{
		"--set=exporters.bigquery.auto_create.dataset=false",
		"--set=exporters.bigquery.auto_create.tables=false",
	} {
		found := false
		for _, a := range c.Args {
			found = found || a == want
		}
		if !found {
			t.Errorf("args %v missing %q", c.Args, want)
		}
	}
}

// filestorage compacts in compaction.directory, which defaults to its own
// /var/lib/otelcol/file_storage rather than the configured directory, and
// Validate refuses a compaction directory that does not exist. The image has
// no such directory and a read-only root, so every on_start compaction must
// point at the persistent queue mount.
func TestHelmPersistentQueueCompactsOnTheQueueVolume(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/templates/configmap.yaml")
	starts := strings.Count(text, "on_start: true")
	dirs := strings.Count(text, "          directory: {{ .Values.persistentQueue.mountPath }}")
	if starts == 0 || dirs != starts {
		t.Errorf("configmap has %d on_start compactions and %d compaction directories on the queue mount, want them equal and non-zero", starts, dirs)
	}
}

// Terraform provisions every table and view, so by default the collector's
// service account gets only the data path on the dataset. The auto_create
// permissions are granted only when grant_auto_create is set, and the only
// project-scope grants are the opt-in jobs roles (collector search indexes or
// Continuous Queries). CMEK uses the BigQuery default service account, not
// data.google_project.number.
func TestTerraformGrantsWritePathOnDatasetOnly(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	if !strings.Contains(text, `resource "google_bigquery_dataset_iam_member" "otel_collector_writer"`) {
		t.Error("main.tf must bind the writer role on the dataset")
	}
	for _, block := range regexp.MustCompile(`(?s)resource "google_project_iam_member" "[^"]+" \{.*?\n\}`).FindAllString(text, -1) {
		collectorJobs := strings.Contains(block, "count   = var.grant_auto_create ? 1 : 0") &&
			strings.Contains(block, "otel_collector_jobs")
		continuousQueryJobs := strings.Contains(block, "count   = var.enable_continuous_queries ? 1 : 0") &&
			strings.Contains(block, "continuous_queries_jobs") &&
			strings.Contains(block, `role    = "roles/bigquery.jobUser"`) &&
			strings.Contains(block, "google_service_account.continuous_queries[0].email")
		if !collectorJobs && !continuousQueryJobs {
			t.Errorf("project-scope binding must be an opt-in jobs role only:\n%s", block)
		}
	}
	roles := regexp.MustCompile(`(?s)resource "google_project_iam_custom_role" "([^"]+)" \{(.*?)\n\}`).FindAllStringSubmatch(text, -1)
	if len(roles) == 0 {
		t.Fatal("main.tf defines no custom roles")
	}
	for _, r := range roles {
		name, body := r[1], r[2]
		optIn := strings.Contains(body, "count       = var.grant_auto_create ? 1 : 0")
		for _, perm := range []string{"bigquery.tables.create", "bigquery.tables.update\"", "bigquery.tables.createIndex", "bigquery.jobs.create", "bigquery.datasets.create"} {
			if strings.Contains(body, perm) && !optIn {
				t.Errorf("role %s grants %s without grant_auto_create", name, strings.Trim(perm, `"`))
			}
		}
	}
	if !strings.Contains(text, "roles/cloudkms.cryptoKeyEncrypterDecrypter") {
		t.Error("main.tf must use roles/cloudkms.cryptoKeyEncrypterDecrypter for CMEK")
	}
	if !strings.Contains(text, "google_bigquery_default_service_account") {
		t.Error("main.tf must use google_bigquery_default_service_account for CMEK, not data.google_project.number")
	}
	if strings.Contains(text, "data.google_project.number") {
		t.Error("main.tf must not reference data.google_project.number; use google_bigquery_default_service_account instead")
	}
}

// TestTerraformViewQueriesMatchSchemaContract asserts that the dedup view SQL
// in main.tf matches the schema contract: otel_spans_dedup must partition by
// start_time_unix_nano (matching schema.SpansDedupViewQuery), otel_metrics_dedup
// must partition by metric_type, and gen_ai views must use LIKE 'gen_ai.%'
// (single %, not %%).
func TestTerraformViewQueriesMatchSchemaContract(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")

	// otel_spans_dedup must match schema.SpansDedupViewQuery (including start_time_unix_nano).
	spansDedupSection := regexp.MustCompile(`(?s)resource "google_bigquery_table" "otel_spans_dedup" \{.*?query\s*=\s*<<-?EOT\n(.*?)\n\s*EOT`).FindStringSubmatch(text)
	if spansDedupSection == nil {
		t.Fatal("could not find otel_spans_dedup view query heredoc")
	}
	tfSpansDedup := strings.NewReplacer(
		"${var.project_id}", "p",
		"${google_bigquery_dataset.otel.dataset_id}", "d",
		"${google_bigquery_table.otel_spans.table_id}", "otel_spans",
	).Replace(spansDedupSection[1])
	gotSpansDedup := strings.Join(strings.Fields(tfSpansDedup), " ")
	wantSpansDedup := strings.Join(strings.Fields(fmt.Sprintf(schema.SpansDedupViewQuery, "p", "d", "otel_spans")), " ")
	if gotSpansDedup != wantSpansDedup {
		t.Errorf("otel_spans_dedup SQL in main.tf = %q, want %q", gotSpansDedup, wantSpansDedup)
	}
	if !strings.Contains(gotSpansDedup, "start_time_unix_nano") {
		t.Error("otel_spans_dedup PARTITION BY must include start_time_unix_nano")
	}

	// otel_metrics_dedup must partition by metric_type.
	metricsDedupSection := regexp.MustCompile(`(?s)resource "google_bigquery_table" "otel_metrics_dedup" \{.*?PARTITION BY(.*?)ORDER BY`).FindStringSubmatch(text)
	if metricsDedupSection == nil {
		t.Fatal("could not find otel_metrics_dedup PARTITION BY clause")
	}
	if !strings.Contains(metricsDedupSection[1], "metric_type") {
		t.Error("otel_metrics_dedup PARTITION BY must include metric_type")
	}

	// gen_ai views must use LIKE 'gen_ai.%' (single %), not 'gen_ai.%%'.
	for _, view := range []string{"v_gen_ai_logs", "v_gen_ai_metrics"} {
		section := regexp.MustCompile(`(?s)resource "google_bigquery_table" "` + view + `" \{.*?\n\}`).FindString(text)
		if section == "" {
			t.Fatalf("could not find %s view in main.tf", view)
		}
		if strings.Contains(section, "gen_ai.%%") {
			t.Errorf("%s must use LIKE 'gen_ai.%%' (single percent), not 'gen_ai.%%%%'", view)
		}
		if !strings.Contains(section, "gen_ai.%") {
			t.Errorf("%s must contain LIKE 'gen_ai.%%'", view)
		}
	}

	// v_gen_ai_spans must not have backslash-escaped error.type.
	spansSection := regexp.MustCompile(`(?s)resource "google_bigquery_table" "v_gen_ai_spans" \{.*?\n\}`).FindString(text)
	if spansSection == "" {
		t.Fatal("could not find v_gen_ai_spans view in main.tf")
	}
	if strings.Contains(spansSection, "\\") {
		t.Error("v_gen_ai_spans must not backslash-escape JSON paths in heredocs")
	}
	if !strings.Contains(spansSection, "$.\"error.type\"") {
		t.Error("v_gen_ai_spans must reference error.type with $.\"error.type\" (no backslash escaping in heredoc)")
	}
}

// terraformTables are the partitioned tables main.tf provisions, which take
// max_staleness and the CMEK key; the views take neither.
var terraformTables = []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"}

// max_staleness is an argument of the table itself: inside time_partitioning,
// terraform validate rejects it ("An argument named "max_staleness" is not
// expected here"). Every table takes the converted local, and no view sets it.
func TestTerraformSetsMaxStalenessOnTablesNotPartitioning(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	if strings.Contains(text, "max_staleness = var.max_staleness") {
		t.Error("main.tf passes var.max_staleness to a resource unconverted")
	}
	for _, table := range terraformTables {
		body := testsupport.TerraformBlock(text, `resource "google_bigquery_table" "`+table+`"`)
		if body == "" {
			t.Fatalf("main.tf has no %s table", table)
		}
		partitioning := testsupport.FirstCapture(`(?s)\n  time_partitioning \{\n(.*?)\n  \}`, body)
		if partitioning == "" {
			t.Errorf("%s has no time_partitioning block", table)
		} else if strings.Contains(partitioning, "max_staleness") {
			t.Errorf("%s sets max_staleness inside time_partitioning, where the provider rejects it:\n%s", table, partitioning)
		}
		if !strings.Contains(body, "\n  max_staleness = local.max_staleness\n") {
			t.Errorf("%s does not set max_staleness = local.max_staleness on the table", table)
		}
	}
	views := 0
	for _, m := range regexp.MustCompile(`(?s)(?:^|\n)resource "google_bigquery_table" "([^"]+)" \{\n(.*?)\n\}`).FindAllStringSubmatch(text, -1) {
		if !strings.Contains(m[2], "\n  view {") {
			continue
		}
		views++
		if strings.Contains(m[2], "max_staleness") {
			t.Errorf("view %s sets max_staleness", m[1])
		}
	}
	if views == 0 {
		t.Error("main.tf defines no views")
	}
}

// The provider passes max_staleness to the API unchanged, and the API takes
// only a SQL interval string, so main.tf converts the Go duration the exporter
// options take: timeadd adds it to an epoch, and formatdate reads back the day
// of the month, hour, minute and second. This replays that conversion with
// main.tf's epoch and checks it against the interval the exporter writes for
// the same duration (bq.IntervalValueFromDuration), up to the 168h bound.
func TestTerraformMaxStalenessConvertsToTheExporterInterval(t *testing.T) {
	locals := testsupport.TerraformBlock(testsupport.ReadRepoText(t, "deploy/terraform/main.tf"), "locals")
	for _, want := range []string{
		`timeadd(local.max_staleness_epoch, var.max_staleness)`,
		`var.max_staleness == "" ? null :`,
		`startswith(var.max_staleness, "0-0 ") ? var.max_staleness :`,
		`format("0-0 0 %d:%s:%s",`,
		`(tonumber(formatdate("D", local.max_staleness_end)) - 1) * 24 + tonumber(formatdate("h", local.max_staleness_end))`,
		`formatdate("m", local.max_staleness_end)`,
		`formatdate("s", local.max_staleness_end)`,
	} {
		if !strings.Contains(locals, want) {
			t.Errorf("main.tf locals do not contain %s; update the conversion this test replays", want)
		}
	}
	epoch, err := time.Parse(time.RFC3339, testsupport.FirstCapture(`max_staleness_epoch\s*=\s*"([^"]+)"`, locals))
	if err != nil {
		t.Fatalf("main.tf max_staleness_epoch: %v", err)
	}
	// The day of the month counts the elapsed days only while the sum stays
	// in the epoch's month.
	if epoch.Day() != 1 || epoch.Hour() != 0 || epoch.Minute() != 0 || epoch.Second() != 0 ||
		epoch.Add(maxTableStaleness).Month() != epoch.Month() {
		t.Fatalf("max_staleness_epoch %v must be midnight on the first of a month that holds %v", epoch, maxTableStaleness)
	}
	for _, raw := range []string{"1s", "30s", "15m", "90m", "1h30m", "2h45m", "1.5h", "25h", "48h", "100h59m59s", "168h", "1500ms500ms"} {
		d, err := parseMaxStaleness("max_staleness", raw)
		if err != nil {
			t.Errorf("the exporter rejects %q: %v", raw, err)
			continue
		}
		end := epoch.Add(d)
		got := fmt.Sprintf("0-0 0 %d:%d:%d", (end.Day()-1)*24+end.Hour(), end.Minute(), end.Second())
		if want := bq.IntervalValueFromDuration(d).String(); got != want {
			t.Errorf("max_staleness %q converts to %q, but the exporter writes %q", raw, got, want)
		}
	}
}

// terraformValidationPatterns returns the patterns the named variable's
// validation rules in variables.tf pass to regex(), in order. Terraform's
// regex() is RE2, as Go's regexp is, so the patterns are evaluated directly.
func terraformValidationPatterns(t *testing.T, variable string) []*regexp.Regexp {
	t.Helper()
	block := testsupport.TerraformBlock(testsupport.ReadRepoText(t, "deploy/terraform/variables.tf"), `variable "`+variable+`"`)
	var patterns []*regexp.Regexp
	for _, m := range regexp.MustCompile(`regex\(("(?:[^"\\]|\\.)*")`).FindAllStringSubmatch(block, -1) {
		// The patterns use only escapes HCL and Go strings share.
		pattern, err := strconv.Unquote(m[1])
		if err != nil {
			t.Fatalf("variables.tf %s pattern %s: %v", variable, m[1], err)
		}
		patterns = append(patterns, regexp.MustCompile(pattern))
	}
	return patterns
}

// The location rule must accept every BigQuery location, including regions
// whose first label is longer than ten letters.
func TestTerraformLocationValidationAcceptsBigQueryLocations(t *testing.T) {
	patterns := terraformValidationPatterns(t, "location")
	if len(patterns) != 1 {
		t.Fatalf("location has %d regex validation rules, want 1", len(patterns))
	}
	for _, location := range []string{
		"US", "EU", "us-central1", "europe-west4", "asia-northeast1", "me-central2", "australia-southeast1",
		"africa-south1", "northamerica-northeast1", "northamerica-northeast2", "northamerica-south1",
		"southamerica-east1", "southamerica-west1",
	} {
		if !patterns[0].MatchString(location) {
			t.Errorf("location validation rejects the BigQuery location %q", location)
		}
	}
	for _, location := range []string{"", "u", "us_central1", "1us", "us-", "-us", "us central1"} {
		if patterns[0].MatchString(location) {
			t.Errorf("location validation accepts %q", location)
		}
	}
}

// variables.tf takes max_staleness as the exporter options do, as a Go
// duration (compound ones included), or as a SQL interval string. A well
// formed duration then meets the range rule, which timeadd and timecmp
// evaluate in Terraform against the exporter's own bounds, in whole seconds,
// because the conversion in main.tf drops fractions of a second.
func TestTerraformMaxStalenessValidationMatchesExporter(t *testing.T) {
	patterns := terraformValidationPatterns(t, "max_staleness")
	if len(patterns) != 2 {
		t.Fatalf("max_staleness has %d regex validation rules, want the format rule and the range rule", len(patterns))
	}
	format, duration := patterns[0], patterns[1]
	for _, raw := range []string{"15m", "1h30m", "2h45m", "30s", "1m30s", "1.5h", "168h", "1500ms500ms", "60000000µs"} {
		if _, err := parseMaxStaleness("max_staleness", raw); err != nil {
			t.Fatalf("the exporter rejects %q: %v", raw, err)
		}
		if !format.MatchString(raw) || !duration.MatchString(raw) {
			t.Errorf("max_staleness validation does not take %q as a duration, though the exporter accepts it", raw)
		}
	}
	for _, raw := range []string{"0-0 0 0:15:0", "0-0 1 2:3:4"} {
		if !format.MatchString(raw) || duration.MatchString(raw) {
			t.Errorf("max_staleness validation does not take %q as a SQL interval", raw)
		}
	}
	for _, raw := range []string{"15", "1d", "abc", "15 m", "-1h", "0-0 0 0:15", "1-0 0 0:0:0"} {
		if format.MatchString(raw) {
			t.Errorf("max_staleness validation accepts %q", raw)
		}
	}
	// Durations the exporter rejects are well formed, so the range rule sees them.
	for _, raw := range []string{"0s", "500ms", "168h1s", "800h"} {
		if _, err := parseMaxStaleness("max_staleness", raw); err == nil {
			t.Errorf("the exporter accepts %q", raw)
		}
		if !duration.MatchString(raw) {
			t.Errorf("the max_staleness range rule does not check %q", raw)
		}
	}

	const epoch = "2000-01-01T00:00:00Z"
	start, err := time.Parse(time.RFC3339, epoch)
	if err != nil {
		t.Fatal(err)
	}
	block := testsupport.TerraformBlock(testsupport.ReadRepoText(t, "deploy/terraform/variables.tf"), `variable "max_staleness"`)
	for _, rule := range []string{
		fmt.Sprintf(`timecmp(timeadd(%q, var.max_staleness), %q) >= 0`, epoch, start.Add(minTableStaleness).Format(time.RFC3339)),
		fmt.Sprintf(`timecmp(timeadd(%q, var.max_staleness), %q) <= 0`, epoch, start.Add(maxTableStaleness).Format(time.RFC3339)),
		fmt.Sprintf(`timeadd(%q, var.max_staleness) == timeadd(%q, "${var.max_staleness}999999999ns")`, epoch, epoch),
	} {
		if !strings.Contains(block, rule) {
			t.Errorf("variables.tf max_staleness has no range rule %s", rule)
		}
	}
}

// A first apply with a new key has to grant the BigQuery service agent on the
// key before BigQuery creates anything encrypted with it, and no argument of
// the dataset or the tables refers to the grant, so each of them depends on
// it. Without CMEK the grant has no instances and orders nothing.
func TestTerraformEncryptedResourcesDependOnKeyGrant(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	grant := testsupport.TerraformBlock(text, `resource "google_kms_crypto_key_iam_member" "bq_encryptor"`)
	if !strings.Contains(grant, `count         = var.kms_key_name == "" ? 0 : 1`) {
		t.Fatalf("main.tf must grant the BigQuery service agent on the key exactly when kms_key_name is set:\n%s", grant)
	}
	dependsOnGrant := regexp.MustCompile(`(?m)^  depends_on = \[google_kms_crypto_key_iam_member\.bq_encryptor\]$`)
	var encrypted []string
	for _, m := range regexp.MustCompile(`(?s)(?:^|\n)resource "([^"]+)" "([^"]+)" \{\n(.*?)\n\}`).FindAllStringSubmatch(text, -1) {
		if !strings.Contains(m[3], "kms_key_name = var.kms_key_name") {
			continue
		}
		encrypted = append(encrypted, m[2])
		if !dependsOnGrant.MatchString(m[3]) {
			t.Errorf("%s.%s is encrypted with var.kms_key_name but does not depend on the key grant", m[1], m[2])
		}
	}
	want := append(append([]string{"otel"}, terraformTables...), "otel_alerts")
	if !slices.Equal(encrypted, want) {
		t.Errorf("resources encrypted with var.kms_key_name = %v, want %v", encrypted, want)
	}
}

// terraformExpirationVariables maps each table main.tf provisions to the
// variable holding its partition expiration in days.
var terraformExpirationVariables = map[string]string{
	"otel_spans":      "spans_partition_expiration_days",
	"otel_logs":       "logs_partition_expiration_days",
	"otel_metrics":    "metrics_partition_expiration_days",
	"otel_quarantine": "quarantine_partition_expiration_days",
}

// Each table takes its partition expiration from its own variable, converted
// from days to the milliseconds the provider takes and left unset at 0, and
// the partition filter requirement from require_partition_filter, set on the
// table because the time_partitioning argument of that name is deprecated.
// An expiration variable takes what the exporter's partition_expiration_days
// options take: a whole number of days, 0 or more.
func TestTerraformTablesTakeRetentionAndPartitionFilterVariables(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	if regexp.MustCompile(`expiration_ms\s*=\s*[0-9]`).MatchString(text) {
		t.Error("main.tf hard-codes a partition expiration instead of reading it from a variable")
	}
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, table := range terraformTables {
		variable := terraformExpirationVariables[table]
		body := testsupport.TerraformBlock(text, `resource "google_bigquery_table" "`+table+`"`)
		partitioning := testsupport.FirstCapture(`(?s)\n  time_partitioning \{\n(.*?)\n  \}`, body)
		expiration := fmt.Sprintf("expiration_ms = var.%[1]s > 0 ? var.%[1]s * %[2]d : null", variable, (24 * time.Hour).Milliseconds())
		if !strings.Contains(partitioning, expiration) {
			t.Errorf("%s time_partitioning does not set %s:\n%s", table, expiration, partitioning)
		}
		if strings.Contains(partitioning, "require_partition_filter") {
			t.Errorf("%s sets the deprecated time_partitioning.require_partition_filter", table)
		}
		if !strings.Contains(body, "\n  require_partition_filter = var.require_partition_filter\n") {
			t.Errorf("%s does not set require_partition_filter = var.require_partition_filter on the table", table)
		}
		block := testsupport.TerraformBlock(vars, `variable "`+variable+`"`)
		for _, want := range []string{
			"type        = number",
			fmt.Sprintf("condition     = var.%[1]s >= 0 && floor(var.%[1]s) == var.%[1]s", variable),
		} {
			if !strings.Contains(block, want) {
				t.Errorf("variables.tf %s does not contain %s:\n%s", variable, want, block)
			}
		}
	}
	if block := testsupport.TerraformBlock(vars, `variable "require_partition_filter"`); !strings.Contains(block, "type        = bool") {
		t.Errorf("variables.tf require_partition_filter is not a bool:\n%s", block)
	}
}

// require_partition_filter applies to otel_spans too, and BigQuery rejects
// every query over v_gen_ai_logs, v_gen_ai_metric_exemplars, and
// v_gen_ai_agent_trajectory while otel_spans requires a partition filter,
// because each joins spans on a window that depends on each row. As the
// collector does, the module creates those three views only while
// require_partition_filter is off or allow_unprunable_views (default false) is
// set, and gates no other view. The outputs stay valid without the views, and
// the v_gen_ai_logs of an earlier release moves to instance 0 instead of being
// replaced.
func TestTerraformCrossSignalViewsFollowAllowUnprunableViews(t *testing.T) {
	variable := testsupport.TerraformBlock(testsupport.ReadRepoText(t, "deploy/terraform/variables.tf"), `variable "allow_unprunable_views"`)
	for _, want := range []string{"type        = bool", "default     = false"} {
		if !strings.Contains(variable, want) {
			t.Errorf("variables.tf allow_unprunable_views does not contain %s:\n%s", want, variable)
		}
	}

	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	const gate = "\n  count = (!var.require_partition_filter || var.allow_unprunable_views) ? 1 : 0\n"
	gated := []string{schema.GenAILogsViewName, schema.GenAIMetricExemplarsViewName, schema.GenAIAgentTrajectoryViewName}
	for _, view := range gated {
		if body := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+view+`"`); !strings.Contains("\n"+body, gate) {
			t.Errorf("main.tf %s is not gated by%s", view, gate)
		}
	}
	countArgument := regexp.MustCompile(`(?m)^  count\s+=`)
	for _, view := range append(slices.Clone(schema.SpanCompanionViewOrder), schema.GenAIMetricsViewName) {
		if slices.Contains(gated, view) {
			continue
		}
		body := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+view+`"`)
		if body == "" {
			t.Fatalf("main.tf has no %s view", view)
		}
		if countArgument.MatchString(body) || strings.Contains(body, "allow_unprunable_views") {
			t.Errorf("main.tf gates the view %s, which does not join otel_spans on a row-dependent window", view)
		}
	}
	if n := strings.Count(mainTF, "var.allow_unprunable_views"); n != len(gated) {
		t.Errorf("main.tf reads var.allow_unprunable_views %d times, want %d, in the gates of %v", n, len(gated), gated)
	}
	if moved := "\nmoved {\n  from = google_bigquery_table.v_gen_ai_logs\n  to   = google_bigquery_table.v_gen_ai_logs[0]\n}\n"; !strings.Contains(mainTF, moved) {
		t.Errorf("main.tf does not move the earlier google_bigquery_table.v_gen_ai_logs to instance 0:%s", moved)
	}

	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	for _, view := range []string{schema.GenAIMetricExemplarsViewName, schema.GenAIAgentTrajectoryViewName} {
		if got, want := testsupport.TerraformAttribute(testsupport.TerraformBlock(outputs, `output "`+view+`_table_id"`), "value"),
			"one(google_bigquery_table."+view+"[*].id)"; got != want {
			t.Errorf("outputs.tf %s_table_id has the value %q, want %q", view, got, want)
		}
	}
	unindexed := regexp.MustCompile(`google_bigquery_table\.(v_gen_ai_logs|v_gen_ai_metric_exemplars|v_gen_ai_agent_trajectory)\.`)
	for _, file := range []string{"main.tf", "outputs.tf", "governance.tf"} {
		if m := unindexed.FindString(testsupport.ReadRepoText(t, "deploy/terraform/"+file)); m != "" {
			t.Errorf("deploy/terraform/%s reads %s without an instance key, which is invalid once the view has count", file, m)
		}
	}
}

// The prose gives the column count of the tables, and each count is taken
// here from the exporter's schema, so a column cannot be added without the
// prose following it.
func TestDocsStateTableColumnCounts(t *testing.T) {
	columns := map[string]int{
		"otel_spans":      len(schema.SpansTableSchema().GetFields()),
		"otel_logs":       len(schema.LogsTableSchema().GetFields()),
		"otel_metrics":    len(schema.MetricsTableSchema().GetFields()),
		"otel_quarantine": len(schema.QuarantineTableSchema().GetFields()),
	}
	for _, doc := range []struct {
		path string
		// pattern takes the table name, and its group captures the count.
		pattern string
		tables  []string
	}{
		{"deploy/terraform/main.tf", `(?m)^# %s: ([0-9]+)-column\b`, terraformTables},
		{"docs/schema-rationale.md", "(?m)^\\| `%s` is an? ([0-9]+)-column\\b", []string{"otel_metrics", "otel_quarantine"}},
		{"README.md", "`%s` stores [^.]*? ([0-9]+)-column\\b", []string{"otel_metrics"}},
	} {
		text := testsupport.ReadRepoText(t, doc.path)
		for _, table := range doc.tables {
			got := testsupport.FirstCapture(fmt.Sprintf(doc.pattern, table), text)
			if want := strconv.Itoa(columns[table]); got != want {
				t.Errorf("%s gives %s %q columns, but its schema has %s", doc.path, table, got, want)
			}
		}
	}
}

func spansDedupRationaleProblems(docText string) []string {
	var problems []string
	dedupSection := testsupport.FirstCapture(`(?s)(?:^|\n)## Deduplication\n(.*?)(?:\n## |\z)`, docText)
	if dedupSection == "" {
		return []string{"docs/schema-rationale.md missing Deduplication section"}
	}

	spansBullet := testsupport.FirstCapture(`(?s)(?:^|\n)(- \*\*Spans\*\* are identified by.*?)(?:\n- \*\*|\z)`, dedupSection)
	if spansBullet == "" {
		return []string{"docs/schema-rationale.md Deduplication section missing Spans identity bullet"}
	}

	docTupleRaw := testsupport.FirstCapture("are identified by\\s*`\\(([^)]+)\\)`", spansBullet)
	if docTupleRaw == "" {
		return []string{"docs/schema-rationale.md Spans bullet missing backtick-quoted identity tuple"}
	}
	var docTuple []string
	for _, col := range strings.Split(docTupleRaw, ",") {
		if c := strings.TrimSpace(col); c != "" {
			docTuple = append(docTuple, c)
		}
	}

	partitionClause := testsupport.FirstCapture(`(?s)PARTITION BY\s+(.*?)\s+ORDER BY`, schema.SpansDedupViewQuery)
	if partitionClause == "" {
		return []string{"schema.SpansDedupViewQuery missing PARTITION BY clause"}
	}
	var schemaPartitionCols []string
	for _, col := range strings.Split(partitionClause, ",") {
		if c := strings.TrimSpace(col); c != "" {
			schemaPartitionCols = append(schemaPartitionCols, c)
		}
	}

	// SpansDedupViewQuery partitions on the identity tuple plus the trailing
	// clustering column `name`.
	wantTuple := []string{"start_time", "start_time_unix_nano", "service_name", "trace_id", "span_id"}
	if len(schemaPartitionCols) < len(wantTuple) || !slices.Equal(schemaPartitionCols[:len(wantTuple)], wantTuple) {
		problems = append(problems, fmt.Sprintf("schema.SpansDedupViewQuery PARTITION BY prefix = %v, want %v", schemaPartitionCols, wantTuple))
	}
	if !slices.Equal(docTuple, wantTuple) {
		problems = append(problems, fmt.Sprintf("docs/schema-rationale.md Spans identity tuple = %v, want %v (matching schema.SpansDedupViewQuery)", docTuple, wantTuple))
	}
	if strings.Contains(docText, "(start_time, service_name, trace_id, span_id)") {
		problems = append(problems, "docs/schema-rationale.md still contains stale span identity tuple (start_time, service_name, trace_id, span_id)")
	}
	normalizedBullet := strings.Join(strings.Fields(spansBullet), " ")
	for _, want := range []string{"start_time_unix_nano", "nanosecond", "partition pruning", "`name`"} {
		if !strings.Contains(normalizedBullet, want) {
			problems = append(problems, fmt.Sprintf("docs/schema-rationale.md Spans bullet missing %q", want))
		}
	}
	return problems
}

func TestDocsSchemaRationaleMatchesSpansDedupIdentityTuple(t *testing.T) {
	docText := testsupport.ReadRepoText(t, "docs/schema-rationale.md")
	for _, p := range spansDedupRationaleProblems(docText) {
		t.Error(p)
	}

	t.Run("rejects stale span identity tuple", func(t *testing.T) {
		mutated := strings.Replace(
			docText,
			"(start_time, start_time_unix_nano, service_name, trace_id, span_id)",
			"(start_time, service_name, trace_id, span_id)",
			1,
		)
		if problems := spansDedupRationaleProblems(mutated); len(problems) == 0 {
			t.Fatal("expected spansDedupRationaleProblems to reject stale span identity tuple")
		}
	})
}

// kmsKeyLocation is the Cloud KMS location of the keys that can encrypt a
// BigQuery dataset in datasetLocation: us for the US multi-region, europe for
// the EU multi-region, and the dataset's own region otherwise.
func kmsKeyLocation(datasetLocation string) string {
	if location := strings.ToLower(datasetLocation); location != "eu" {
		return location
	}
	return "europe"
}

// A CMEK key has to be in the location of the dataset it encrypts, so every
// example command in deploy/README.md that sets kms_key_name names a key in
// the location of the dataset that command creates: the location it sets, or
// the module default. The CMEK section gives the rule for each kind of
// location.
func TestDeployReadmeCMEKExamplesUseKeysInTheDatasetLocation(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "deploy/README.md")
	defaultLocation := testsupport.FirstCapture(`(?m)^  default\s+=\s+"([^"]+)"$`,
		testsupport.TerraformBlock(testsupport.ReadRepoText(t, "deploy/terraform/variables.tf"), `variable "location"`))
	if defaultLocation == "" {
		t.Fatal("variables.tf location has no default")
	}
	examples := 0
	for _, m := range regexp.MustCompile("(?s)```bash\n(.*?)```").FindAllStringSubmatch(readme, -1) {
		keyLocation := testsupport.FirstCapture(`kms_key_name=projects/[^/]+/locations/([^/]+)/`, m[1])
		if keyLocation == "" {
			continue
		}
		examples++
		location := testsupport.FirstCapture(`-var="location=([^"]+)"`, m[1])
		if location == "" {
			location = defaultLocation
		}
		if want := kmsKeyLocation(location); keyLocation != want {
			t.Errorf("deploy/README.md encrypts a dataset in %s with a key in locations/%s, but it needs a key in locations/%s:\n%s",
				location, keyLocation, want, m[1])
		}
	}
	if examples == 0 {
		t.Error("deploy/README.md has no example that sets kms_key_name")
	}
	section := testsupport.FirstCapture(`(?s)\n### CMEK Encryption\n(.*?)\n### `, readme)
	for _, location := range []string{"US", "EU", "us-central1"} {
		for _, want := range []string{"`" + location + "`", "`locations/" + kmsKeyLocation(location) + "`"} {
			if !strings.Contains(section, want) {
				t.Errorf("the CMEK section does not give the key location for a dataset in %s: it has no %s", location, want)
			}
		}
	}
}

// The Max Staleness section documents the values the module takes: each
// duration it shows is one the exporter and the variable validation accept,
// its interval example has the form the validation takes as an interval, the
// range it gives is the exporter's, and the conversion it shows is the
// interval the exporter writes. Neither it nor the variable describes the
// option as keeping recent partitions out of queries any more.
func TestDeployReadmeDocumentsMaxStalenessValues(t *testing.T) {
	section := testsupport.FirstCapture(`(?s)\n### Max Staleness\n(.*?)\n### `, testsupport.ReadRepoText(t, "deploy/README.md"))
	if section == "" {
		t.Fatal("deploy/README.md has no Max Staleness section")
	}
	patterns := terraformValidationPatterns(t, "max_staleness")
	if len(patterns) != 2 {
		t.Fatalf("max_staleness has %d regex validation rules, want the format rule and the range rule", len(patterns))
	}
	format, duration := patterns[0], patterns[1]
	// Code spans are read from the prose, outside the example command, whose
	// fences would pair backticks wrongly; the command's value is read apart.
	prose := regexp.MustCompile("(?s)```.*?```").ReplaceAllString(section, "")
	values := regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(prose, -1)
	values = append(values, regexp.MustCompile(`max_staleness=([^"]+)"`).FindAllStringSubmatch(section, -1)...)
	durations := 0
	for _, m := range values {
		if value := m[1]; duration.MatchString(value) {
			durations++
			if _, err := parseMaxStaleness("max_staleness", value); err != nil || !format.MatchString(value) {
				t.Errorf("the Max Staleness section shows the duration %q, which the module or the exporter rejects: %v", value, err)
			}
		}
	}
	if durations == 0 {
		t.Error("the Max Staleness section shows no duration")
	}
	if interval := testsupport.FirstCapture("interval string \\(for example `([^`]+)`\\)", prose); !format.MatchString(interval) || duration.MatchString(interval) {
		t.Errorf("the Max Staleness section gives %q as its SQL interval example, which the module does not take as an interval", interval)
	}

	bounds := regexp.MustCompile("whole seconds from `([^`]+)` to `([^`]+)`").FindStringSubmatch(prose)
	if bounds == nil {
		t.Fatal("the Max Staleness section does not give the range of a duration")
	}
	for i, want := range []time.Duration{minTableStaleness, maxTableStaleness} {
		if got, err := time.ParseDuration(bounds[i+1]); err != nil || got != want {
			t.Errorf("the Max Staleness section bounds a duration at %q, but the exporter's bound is %v", bounds[i+1], want)
		}
	}

	conversion := regexp.MustCompile("`([^`]+)` is sent as `([^`]+)`").FindStringSubmatch(prose)
	if conversion == nil {
		t.Fatal("the Max Staleness section shows no conversion of a duration")
	}
	d, err := parseMaxStaleness("max_staleness", conversion[1])
	if err != nil {
		t.Fatal(err)
	}
	if want := bq.IntervalValueFromDuration(d).String(); conversion[2] != want {
		t.Errorf("the Max Staleness section converts %s to %q, but the exporter writes %q", conversion[1], conversion[2], want)
	}

	variable := testsupport.TerraformBlock(testsupport.ReadRepoText(t, "deploy/terraform/variables.tf"), `variable "max_staleness"`)
	for name, text := range map[string]string{"deploy/README.md": section, "variables.tf": variable} {
		if strings.Contains(strings.ToLower(text), "partitions newer than") {
			t.Errorf("%s still says max_staleness keeps partitions newer than its value out of queries", name)
		}
	}
}

// deploy/README.md lists every retention and partition filter variable, and
// allow_unprunable_views, with the default variables.tf declares, and says
// that the collector's own options for a table apply only to tables the
// collector creates, naming every per-signal option other than the table name.
func TestDeployReadmeDocumentsTerraformGovernance(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "deploy/README.md")
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, variable := range append(slices.Sorted(maps.Values(terraformExpirationVariables)), "require_partition_filter", "allow_unprunable_views") {
		want := testsupport.FirstCapture(`(?m)^  default\s+=\s+(.+)$`, testsupport.TerraformBlock(vars, `variable "`+variable+`"`))
		got := testsupport.FirstCapture("(?m)^\\| `"+variable+"` \\| `([^`]*)` \\|", readme)
		if want == "" || got != want {
			t.Errorf("deploy/README.md gives %s the default %q, but variables.tf declares %q", variable, got, want)
		}
	}
	intro := testsupport.FirstCapture(`(?s)\n## Enterprise Governance\n(.*?)\n### `, readme)
	for _, key := range exporterConfigKeys() {
		if option, ok := strings.CutPrefix(key, "traces."); ok && option != "table" && !strings.Contains(intro, "`"+option+"`") {
			t.Errorf("the Enterprise Governance introduction does not say that the collector's %s applies only to tables it creates", option)
		}
	}
	if !strings.Contains(intro, "`auto_create.tables`") {
		t.Error("the Enterprise Governance introduction does not name auto_create.tables")
	}
}

// builderModule is one gomod entry of an OCB manifest.
type builderModule struct {
	Gomod string `yaml:"gomod"`
}

// builderManifestModules returns every gomod entry of the OCB manifest at path,
// across all of its component sections and its telemetry section.
func builderManifestModules(t *testing.T, path string) []string {
	t.Helper()
	var manifest struct {
		Receivers  []builderModule `yaml:"receivers"`
		Processors []builderModule `yaml:"processors"`
		Exporters  []builderModule `yaml:"exporters"`
		Connectors []builderModule `yaml:"connectors"`
		Extensions []builderModule `yaml:"extensions"`
		Providers  []builderModule `yaml:"providers"`
		Telemetry  builderModule   `yaml:"telemetry"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, path)), &manifest); err != nil {
		t.Fatalf("unmarshaling %s: %v", path, err)
	}
	var gomods []string
	for _, section := range [][]builderModule{
		manifest.Receivers, manifest.Processors, manifest.Exporters, manifest.Connectors,
		manifest.Extensions, manifest.Providers, {manifest.Telemetry},
	} {
		for _, module := range section {
			if module.Gomod != "" {
				gomods = append(gomods, module.Gomod)
			}
		}
	}
	return gomods
}

// workflowSetupGoVersions returns, per job, the go-version of every
// actions/setup-go step in the workflow at path. A step that sets no go-version,
// for example one that resolves the go.mod minimum, is reported as "(none)".
func workflowSetupGoVersions(t *testing.T, path string) map[string][]string {
	t.Helper()
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, path)), &workflow); err != nil {
		t.Fatalf("unmarshaling %s: %v", path, err)
	}
	versions := map[string][]string{}
	for name, job := range workflow.Jobs {
		for _, step := range job.Steps {
			if !strings.HasPrefix(step.Uses, "actions/setup-go@") {
				continue
			}
			version := "(none)"
			if v, ok := step.With["go-version"]; ok {
				version = fmt.Sprint(v)
			}
			versions[name] = append(versions[name], version)
		}
	}
	return versions
}

// The Collector release is pinned in several places that no tool bumps
// together: the Makefile, both OCB manifests, the example Dockerfile, and the CI
// and release workflows. go.mod is the source of truth. A pin that lags it
// builds the custom distribution from a different Collector than the one the
// exporter's own tests ran against, and leaves the stock image that CI compares
// the example against on another release than the builder.
func TestCollectorPinsStayInLockstepWithGoMod(t *testing.T) {
	collectorVersion, confmapVersion := testsupport.CollectorVersionsFromGoMod(t, "go.mod")

	if got := testsupport.FirstCapture(`(?m)^OCB_VERSION \?= (\S+)$`, testsupport.ReadRepoText(t, "Makefile")); got != collectorVersion {
		t.Errorf("Makefile OCB_VERSION = %q, want %q from go.mod", got, collectorVersion)
	}

	builderPin := regexp.MustCompile(`go\.opentelemetry\.io/collector/cmd/builder@(v\d+\.\d+\.\d+)`)
	for _, path := range []string{"example/Dockerfile", ".github/workflows/ci.yml", ".github/workflows/release.yml"} {
		pins := builderPin.FindAllStringSubmatch(testsupport.ReadRepoText(t, path), -1)
		if len(pins) == 0 {
			t.Errorf("%s does not pin the OpenTelemetry Collector builder", path)
		}
		for _, pin := range pins {
			if pin[1] != collectorVersion {
				t.Errorf("%s pins the builder at %s, want %s from go.mod", path, pin[1], collectorVersion)
			}
		}
	}

	for _, path := range []string{"example/otelcol-builder.yaml", "example/otelcol-builder-release.yaml"} {
		var collectorModules, providers int
		var service bool
		for _, gomod := range builderManifestModules(t, path) {
			fields := strings.Fields(gomod)
			if len(fields) != 2 {
				t.Errorf("%s: gomod %q is not \"<module> <version>\"", path, gomod)
				continue
			}
			module, version := fields[0], fields[1]
			var want string
			switch {
			case strings.HasPrefix(module, "go.opentelemetry.io/collector/confmap/provider/"):
				want = confmapVersion
				providers++
			case strings.HasPrefix(module, "go.opentelemetry.io/collector/"),
				strings.HasPrefix(module, "github.com/open-telemetry/opentelemetry-collector-contrib/"):
				want = collectorVersion
				collectorModules++
			default:
				// The exporter itself, pinned to the checkout being built.
				continue
			}
			service = service || module == "go.opentelemetry.io/collector/service"
			if version != want {
				t.Errorf("%s pins %s at %s, want %s from go.mod", path, module, version, want)
			}
		}
		if collectorModules == 0 || providers == 0 || !service {
			t.Errorf("%s: checked %d Collector modules and %d confmap providers, service pinned = %v; want all three present", path, collectorModules, providers, service)
		}
	}

	stock := testsupport.FirstCapture(`(?m)^\s*STOCK_IMAGE: otel/opentelemetry-collector-contrib:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}$`, testsupport.ReadRepoText(t, ".github/workflows/ci.yml"))
	if stock == "" {
		t.Error("ci.yml STOCK_IMAGE is not an otel/opentelemetry-collector-contrib image pinned by version and sha256 digest")
	} else if "v"+stock != collectorVersion {
		t.Errorf("ci.yml STOCK_IMAGE is v%s, want %s from go.mod", stock, collectorVersion)
	}
}

// runtimeImage returns the image the last stage of a Dockerfile runs on, which
// is the image that ships. Stage flags such as --platform and an AS alias are
// not part of it.
func runtimeImage(t *testing.T, path string) string {
	t.Helper()
	froms := regexp.MustCompile(`(?m)^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+\S+)?\s*$`).FindAllStringSubmatch(testsupport.ReadRepoText(t, path), -1)
	if len(froms) == 0 {
		t.Fatalf("%s has no FROM instruction", path)
	}
	return froms[len(froms)-1][1]
}

// Dockerfile.goreleaser builds the released image and example/Dockerfile builds
// the Compose and CI image. Both run on the same distroless base, pinned by tag
// and digest, so the image that is tested is the image that ships and a
// Dependabot bump of one cannot silently leave the other behind.
func TestRuntimeImagesShareBaseImageAndDigest(t *testing.T) {
	pinned := regexp.MustCompile(`^gcr\.io/distroless/[^:@\s]+:[^:@\s]+@sha256:[0-9a-f]{64}$`)
	images := map[string]string{}
	for _, path := range []string{"Dockerfile.goreleaser", "example/Dockerfile"} {
		images[path] = runtimeImage(t, path)
		if !pinned.MatchString(images[path]) {
			t.Errorf("%s runs on %q, want a gcr.io/distroless image pinned by tag and sha256 digest", path, images[path])
		}
	}
	if images["Dockerfile.goreleaser"] != images["example/Dockerfile"] {
		t.Errorf("runtime images differ: Dockerfile.goreleaser runs on %q, example/Dockerfile on %q; raise both pins together",
			images["Dockerfile.goreleaser"], images["example/Dockerfile"])
	}
}

// Both runtime images publish the OTLP, self-telemetry and health-check ports
// the example configuration serves, so a container started from either behaves
// the same.
func TestRuntimeImagesExposeSamePorts(t *testing.T) {
	exposeLine := regexp.MustCompile(`(?m)^EXPOSE\s+(.+?)\s*$`)
	ports := map[string]string{}
	for _, path := range []string{"Dockerfile.goreleaser", "example/Dockerfile"} {
		var all []string
		for _, line := range exposeLine.FindAllStringSubmatch(testsupport.ReadRepoText(t, path), -1) {
			all = append(all, strings.Fields(line[1])...)
		}
		if len(all) == 0 {
			t.Errorf("%s exposes no ports", path)
		}
		ports[path] = strings.Join(all, " ")
	}
	if ports["Dockerfile.goreleaser"] != ports["example/Dockerfile"] {
		t.Errorf("exposed ports differ: Dockerfile.goreleaser %q, example/Dockerfile %q",
			ports["Dockerfile.goreleaser"], ports["example/Dockerfile"])
	}
}

// TestDependabotCombinesDockerEntries verifies that dependabot.yml uses a
// single docker entry with directories instead of separate entries, and
// that the docker entry groups updates by dependency-name.
func TestDependabotCombinesDockerEntries(t *testing.T) {
	var doc struct {
		Updates []struct {
			PackageEcosystem string   `yaml:"package-ecosystem"`
			Directories      []string `yaml:"directories"`
			Groups           map[string]struct {
				GroupBy string `yaml:"group-by"`
			} `yaml:"groups"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/dependabot.yml")), &doc); err != nil {
		t.Fatalf("parsing .github/dependabot.yml: %v", err)
	}
	var dockerCount int
	for _, u := range doc.Updates {
		if u.PackageEcosystem == "docker" {
			dockerCount++
			if len(u.Directories) != 2 {
				t.Errorf("docker entry has %d directories, want 2", len(u.Directories))
			}
			want := map[string]bool{"/": false, "/example": false}
			for _, d := range u.Directories {
				want[d] = true
			}
			for d, found := range want {
				if !found {
					t.Errorf("docker entry is missing directory %q", d)
				}
			}
			if g, ok := u.Groups["docker"]; !ok {
				t.Error("docker entry must have a 'docker' group with group-by")
			} else if g.GroupBy != "dependency-name" {
				t.Errorf("docker group group-by = %q, want %q", g.GroupBy, "dependency-name")
			}
		}
	}
	if dockerCount != 1 {
		t.Errorf(".github/dependabot.yml has %d docker entries, want 1 (combined with directories)", dockerCount)
	}
}

// TestBenchFuzzWorkflowListsEveryFuzzTarget keeps the bounded fuzzing job in
// .github/workflows/bench-fuzz.yml in step with the fuzz targets in the code.
// `go test -fuzz` takes one target per run, so the job lists its targets one by
// one: a target missing from that list is never fuzzed in CI, and an entry whose
// target was renamed or removed fuzzes nothing. The job runs `go test` without
// build tags, so a target in a file with a build constraint would not even be
// compiled, and its run would pass having fuzzed nothing. Each target also
// needs a committed seed corpus under <pkg>/testdata/fuzz/<target>/, which
// plain `go test` replays on every run, and the job has to upload that
// directory when fuzzing fails, because the failing input it writes there
// exists only on the runner.
func TestBenchFuzzWorkflowListsEveryFuzzTarget(t *testing.T) {
	const path = ".github/workflows/bench-fuzz.yml"
	var workflow struct {
		Jobs struct {
			Fuzz struct {
				Strategy struct {
					Matrix struct {
						Include []struct {
							Pkg    string `yaml:"pkg"`
							Target string `yaml:"target"`
						} `yaml:"include"`
					} `yaml:"matrix"`
				} `yaml:"strategy"`
				Steps []struct {
					If   string         `yaml:"if"`
					Uses string         `yaml:"uses"`
					With map[string]any `yaml:"with"`
				} `yaml:"steps"`
			} `yaml:"fuzz"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, path)), &workflow); err != nil {
		t.Fatalf("unmarshaling %s: %v", path, err)
	}

	declared := moduleFuzzTargets(t)
	if len(declared) == 0 {
		t.Fatal("found no fuzz targets in the module's test files")
	}

	listed := map[fuzzTarget]bool{}
	for _, entry := range workflow.Jobs.Fuzz.Strategy.Matrix.Include {
		ft := fuzzTarget{pkg: entry.Pkg, name: entry.Target}
		if listed[ft] {
			t.Errorf("%s lists fuzz target %s more than once", path, ft)
		}
		listed[ft] = true
		if _, ok := declared[ft]; !ok {
			t.Errorf("%s lists fuzz target %s, which no test file declares", path, ft)
		}
	}

	byName := func(a, b fuzzTarget) int { return strings.Compare(a.String(), b.String()) }
	for _, ft := range slices.SortedFunc(maps.Keys(declared), byName) {
		if !listed[ft] {
			t.Errorf("fuzz target %s (%s) is missing from jobs.fuzz.strategy.matrix.include in %s", ft, declared[ft], path)
		}
		if line, err := goBuildConstraint(filepath.Join(testsupport.RepoRoot(t), filepath.FromSlash(declared[ft])), nil); err != nil {
			t.Errorf("reading the build constraints of %s: %v", declared[ft], err)
		} else if line != "" {
			t.Errorf("fuzz target %s is declared in %s, which has the build constraint %q: the untagged go test -fuzz in %s would compile nothing to fuzz and still pass",
				ft, declared[ft], line, path)
		}
		corpus := filepath.Join(testsupport.RepoRoot(t), filepath.FromSlash(ft.pkg), "testdata", "fuzz", ft.name)
		entries, err := os.ReadDir(corpus)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("reading the seed corpus of fuzz target %s: %v", ft, err)
			continue
		}
		if !slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Type().IsRegular() }) {
			t.Errorf("fuzz target %s has no seed corpus file in %s", ft, corpus)
		}
	}

	uploads := false
	for _, step := range workflow.Jobs.Fuzz.Steps {
		if !strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			continue
		}
		uploads = true
		if cond := strings.TrimSpace(step.If); cond != "failure()" && cond != "${{ failure() }}" {
			t.Errorf("%s uploads the fuzz corpus with if: %q, want failure()", path, step.If)
		}
		if upload := fmt.Sprint(step.With["path"]); !strings.Contains(upload, "testdata/fuzz/") {
			t.Errorf("%s uploads path %q, want the fuzz target's testdata/fuzz directory", path, upload)
		}
	}
	if !uploads {
		t.Errorf("jobs.fuzz in %s has no actions/upload-artifact step for the failing input", path)
	}
}

// fuzzTarget is a fuzz target as the bench-fuzz workflow names it: the package
// argument `go test` takes and the name of the target function.
type fuzzTarget struct {
	pkg, name string
}

func (ft fuzzTarget) String() string { return ft.pkg + " " + ft.name }

// moduleFuzzTargets returns every fuzz target declared in the module's test
// files, mapped to the file that declares it. Like the go command matching
// ./..., it skips testdata and vendor directories, nested modules, and
// directories and files whose names start with "." or "_".
func moduleFuzzTargets(t *testing.T) map[fuzzTarget]string {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)
	targets := map[fuzzTarget]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(repoRoot, path)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		name := d.Name()
		ignored := strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
		if d.IsDir() {
			if ignored || name == "testdata" || name == "vendor" {
				return filepath.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if ignored || !strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		pkg := "."
		if dir := filepath.Dir(rel); dir != "." {
			pkg = "./" + filepath.ToSlash(dir)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && isFuzzTarget(fn) {
				targets[fuzzTarget{pkg: pkg, name: fn.Name.Name}] = rel
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("collecting fuzz targets: %v", err)
	}
	return targets
}

// isFuzzTarget reports whether `go test` runs fn as a fuzz target, by the rule
// the go command applies: fn is named Fuzz, or Fuzz followed by anything but a
// lower-case letter, has no receiver, type parameters or results, and takes a
// single *testing.F. Like the go command, it accepts F under any import name.
func isFuzzTarget(fn *ast.FuncDecl) bool {
	suffix, ok := strings.CutPrefix(fn.Name.Name, "Fuzz")
	if !ok || fn.Recv != nil || fn.Type.TypeParams.NumFields() > 0 || fn.Type.Results.NumFields() > 0 {
		return false
	}
	if r, _ := utf8.DecodeRuneInString(suffix); unicode.IsLower(r) {
		return false
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	ptr, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch x := ptr.X.(type) {
	case *ast.Ident:
		return x.Name == "F"
	case *ast.SelectorExpr:
		return x.Sel.Name == "F"
	default:
		return false
	}
}

// goBuildConstraint returns the first //go:build or // +build line among the
// line comments above the package clause of a Go file, where the go command
// reads build constraints, or "" if there is none. filename and src are as
// for parser.ParseFile: a nil src reads filename.
func goBuildConstraint(filename string, src any) (string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return "", err
	}
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}
		for _, c := range group.List {
			if constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text) {
				return c.Text, nil
			}
		}
	}
	return "", nil
}

func TestGoBuildConstraint(t *testing.T) {
	const header = "// Copyright 2026 Google LLC\n// SPDX-License-Identifier: Apache-2.0\n\n"
	for _, tc := range []struct {
		name, src, want string
	}{
		{name: "no constraint", src: header + "package p\n"},
		{name: "go:build after the license header", src: header + "//go:build integration\n\npackage p\n", want: "//go:build integration"},
		{name: "+build line", src: "// +build linux\n\npackage p\n", want: "// +build linux"},
		{name: "inside a block comment", src: "/*\n//go:build integration\n*/\n\npackage p\n"},
		{name: "below the package clause", src: "package p\n\n//go:build integration\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := goBuildConstraint("p_test.go", tc.src)
			if err != nil {
				t.Fatalf("goBuildConstraint: %v", err)
			}
			if got != tc.want {
				t.Errorf("goBuildConstraint = %q, want %q", got, tc.want)
			}
		})
	}
}

// hasBalancedParens reports whether every '(' and ')' outside SQL single-quoted
// and backtick-quoted literals in sql is balanced and never dips below depth 0.
func hasBalancedParens(sql string) bool {
	depth := 0
	inSingle, inBacktick := false, false
	for _, r := range sql {
		switch {
		case r == '\'' && !inBacktick:
			inSingle = !inSingle
		case r == '`' && !inSingle:
			inBacktick = !inBacktick
		case inSingle || inBacktick:
		case r == '(':
			depth++
		case r == ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return !inSingle && !inBacktick && depth == 0
}

// extractWhereClause returns the full text of the last WHERE clause in
// activeSQL (up to the closing ')' that encloses the SELECT query or a
// top-level ';') together with its depth-0 projection (with the contents of
// every parenthesized group omitted).
func extractWhereClause(activeSQL string) (whereClause, topLevel string) {
	i := strings.LastIndex(activeSQL, "WHERE")
	if i < 0 {
		return "", ""
	}
	var full, top strings.Builder
	depth := 0
	inSingle, inBacktick := false, false
	for _, r := range activeSQL[i:] {
		switch {
		case r == '\'' && !inBacktick:
			inSingle = !inSingle
			full.WriteRune(r)
			if depth == 0 {
				top.WriteRune(r)
			}
		case r == '`' && !inSingle:
			inBacktick = !inBacktick
			full.WriteRune(r)
			if depth == 0 {
				top.WriteRune(r)
			}
		case inSingle || inBacktick:
			full.WriteRune(r)
			if depth == 0 {
				top.WriteRune(r)
			}
		case r == '(':
			depth++
			full.WriteRune(r)
		case r == ')':
			depth--
			if depth < 0 {
				return full.String(), top.String()
			}
			full.WriteRune(r)
		case r == ';' && depth == 0:
			return full.String(), top.String()
		default:
			full.WriteRune(r)
			if depth == 0 {
				top.WriteRune(r)
			}
		}
	}
	return full.String(), top.String()
}

// parenDepthAtSubstring returns the parenthesis nesting depth at the start of
// the first occurrence of sub in sql (ignoring parentheses inside single-quoted
// or backtick-quoted SQL literals), or (-1, false) if sub is not present.
func parenDepthAtSubstring(sql, sub string) (int, bool) {
	idx := strings.Index(sql, sub)
	if idx < 0 {
		return -1, false
	}
	depth := 0
	inSingle, inBacktick := false, false
	for _, r := range sql[:idx] {
		switch {
		case r == '\'' && !inBacktick:
			inSingle = !inSingle
		case r == '`' && !inSingle:
			inBacktick = !inBacktick
		case inSingle || inBacktick:
		case r == '(':
			depth++
		case r == ')':
			depth--
		}
	}
	return depth, true
}

// BigQuery Continuous Queries cannot read views built on QUALIFY or window
// functions, so every SQL template in deploy/continuous-queries/ reads the
// base spans table through APPENDS(TABLE ...) and exports to Cloud Pub/Sub.
// Templates start with a block comment (never --) so bq never mistakes leading
// comment text for a CLI flag, include a start_time partition filter, omit
// policy-tagged columns (status.message), and use only placeholders passed by
// templatefile in deploy/terraform/outputs.tf.
func TestContinuousQueryTemplatesReadBaseTablesViaAppends(t *testing.T) {
	const dir = "deploy/continuous-queries"
	entries, err := os.ReadDir(filepath.Join(testsupport.RepoRoot(t), dir))
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	wantTemplates := []string{
		"agent_latency_p95.sql",
		"token_budget_burn.sql",
		"tool_error_rate_alert.sql",
	}
	var gotTemplates []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			gotTemplates = append(gotTemplates, e.Name())
		}
	}
	slices.Sort(gotTemplates)
	if !slices.Equal(gotTemplates, wantTemplates) {
		t.Fatalf("SQL templates in %s = %v, want %v", dir, gotTemplates, wantTemplates)
	}

	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	renderedBlock := testsupport.TerraformBlock(outputs, `output "continuous_queries_rendered_sql"`)
	templateVarsSection := testsupport.FirstCapture(`(?s)templatefile\([^\n]+,\s*\{(.*?)\n\s*\}\)`, renderedBlock)
	if templateVarsSection == "" {
		t.Fatalf("could not parse templatefile vars map in continuous_queries_rendered_sql:\n%s", renderedBlock)
	}
	templatefileKeys := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s+([a-z0-9_]+)\s+=`).FindAllStringSubmatch(templateVarsSection, -1) {
		templatefileKeys[m[1]] = true
	}

	specificChecks := map[string][]string{
		"tool_error_rate_alert.sql": {
			"'TOOL_ERROR' AS alert_kind",
			"status.code = 2",
			`$."error.type"`,
			`$."gen_ai.operation.name"') = 'execute_tool'`,
			`$."gen_ai.tool.name"`,
			`$."mcp.method.name"`,
		},
		"token_budget_burn.sql": {
			"'TOKEN_BUDGET_BURN' AS alert_kind",
			"> ${max_turn_input_tokens}",
			"> ${max_turn_output_tokens}",
		},
		"agent_latency_p95.sql": {
			"'AGENT_LATENCY_HIGH' AS alert_kind",
			"duration_nano / 1e6 > ${max_turn_duration_ms}",
		},
	}
	// Each per-span template builds the documented alert_id,
	// <ALERT_KIND>:<trace_id>:<span_id>, which consumers deduplicate on.
	alertKinds := map[string]string{
		"tool_error_rate_alert.sql": "TOOL_ERROR",
		"token_budget_burn.sql":     "TOKEN_BUDGET_BURN",
		"agent_latency_p95.sql":     "AGENT_LATENCY_HIGH",
	}
	// The non-lossy start_time predicate must stay a top-level AND conjunct of
	// WHERE (parenthesis depth 0) with no relative time filters or extra
	// start_time comparisons.
	const lookback = "AND start_time >= TIMESTAMP('1970-01-01 00:00:00+00')"
	topLevelOr := regexp.MustCompile(`(?i)\bOR\b`)
	partitionBoundRE := regexp.MustCompile(`start_time\s*>=\s*TIMESTAMP\('([^']+)'\)`)
	checkNonLossyWhere := func(label, sqlText string) {
		t.Helper()
		if !hasBalancedParens(sqlText) {
			t.Errorf("%s has unbalanced parentheses", label)
		}
		whereClause, top := extractWhereClause(sqlText)
		if whereClause == "" {
			t.Fatalf("%s has no WHERE clause", label)
		}
		if depth, ok := parenDepthAtSubstring(whereClause, lookback); !ok || depth != 0 {
			t.Errorf("%s: %q must appear in WHERE at parenthesis depth 0, got ok=%v depth=%d (WHERE: %q)", label, lookback, ok, depth, whereClause)
		}
		if !strings.Contains(top, "AND start_time >= TIMESTAMP") || topLevelOr.MatchString(top) {
			t.Errorf("%s: the start_time partition predicate is not a top-level AND conjunct of WHERE (top level: %q)", label, top)
		}
		if gotCount := strings.Count(whereClause, "start_time"); gotCount != 1 {
			t.Errorf("%s WHERE clause references start_time %d times, want 1 (WHERE: %q)", label, gotCount, whereClause)
		}
		upperWhere := strings.ToUpper(whereClause)
		for _, bannedWhere := range []string{"CURRENT_TIMESTAMP", "TIMESTAMP_SUB", "TIMESTAMP_DIFF", "INTERVAL"} {
			if strings.Contains(upperWhere, bannedWhere) {
				t.Errorf("%s WHERE clause contains relative time filter keyword %q (WHERE: %q)", label, bannedWhere, whereClause)
			}
		}
	}

	placeholderRE := regexp.MustCompile(`\$\{([a-zA-Z0-9_]+)\}`)
	readme := testsupport.ReadRepoText(t, filepath.Join(dir, "README.md"))
	for _, docPath := range []string{filepath.Join(dir, "README.md"), "deploy/README.md", "README.md"} {
		docText := testsupport.ReadRepoText(t, docPath)
		if strings.Contains(strings.ToLower(docText), "partition pruning succeeds") {
			t.Errorf("%s still claims the epoch start_time bound makes partition pruning succeed", docPath)
		}
	}
	appendsBlocks := 0
	for _, m := range regexp.MustCompile("(?s)```sql\\n(.*?)```").FindAllStringSubmatch(readme, -1) {
		if strings.Contains(m[1], "APPENDS(") {
			appendsBlocks++
			checkNonLossyWhere(dir+"/README.md SQL block", testsupport.StripSQLComments(m[1]))
		}
	}
	if appendsBlocks < 2 {
		t.Errorf("%s/README.md has %d APPENDS SQL blocks, want at least 2 (INSERT INTO and TUMBLE)", dir, appendsBlocks)
	}

	parsedBounds := map[string]time.Time{}
	for _, name := range wantTemplates {
		path := filepath.Join(dir, name)
		rawSQL := testsupport.ReadRepoText(t, path)
		trimmedRaw := strings.TrimSpace(rawSQL)
		if !strings.HasPrefix(trimmedRaw, "/*") || strings.HasPrefix(trimmedRaw, "--") {
			t.Errorf("%s must start with a /* ... */ block comment, not --, so bq CLI flag parsing cannot fail", path)
		}

		activeSQL := testsupport.StripSQLComments(rawSQL)
		checkNonLossyWhere(path, activeSQL)
		for _, want := range []string{
			"EXPORT DATA",
			"CLOUD_PUBSUB",
			"https://pubsub.googleapis.com/projects/${project_id}/topics/${pubsub_topic}",
			"APPENDS(",
			"TABLE `${project_id}.${dataset_id}.${spans_table}`",
			lookback,
			`JSON_VALUE(attributes, '$."gen_ai.agent.name"')`,
			`JSON_VALUE(attributes, '$."gcp.vertex.agent.name"')`,
			`JSON_VALUE(attributes, '$."gen_ai.main_agent.name"')`,
		} {
			if !strings.Contains(activeSQL, want) {
				t.Errorf("%s active SQL is missing %q", path, want)
			}
		}
		for _, want := range specificChecks[name] {
			if !strings.Contains(activeSQL, want) {
				t.Errorf("%s active SQL is missing template predicate %q", path, want)
			}
		}
		if want := "CONCAT('" + alertKinds[name] + ":', trace_id, ':', span_id) AS alert_id"; !strings.Contains(activeSQL, want) {
			t.Errorf("%s active SQL does not build the documented alert_id %q", path, want)
		}
		if m := partitionBoundRE.FindStringSubmatch(activeSQL); len(m) == 2 {
			ts, err := time.Parse("2006-01-02 15:04:05-07", m[1])
			if err != nil {
				t.Errorf("%s: parsing partition bound %q: %v", path, m[1], err)
			} else {
				parsedBounds[name] = ts
			}
		} else {
			t.Errorf("%s: could not parse start_time TIMESTAMP bound from active SQL", path)
		}
		for _, banned := range []string{"_dedup", "v_gen_ai_", "v_mcp_", "duration_ns", "status.message"} {
			if strings.Contains(activeSQL, banned) {
				t.Errorf("%s active SQL contains banned reference %q", path, banned)
			}
		}
		upperSQL := strings.ToUpper(activeSQL)
		for _, bannedKW := range []string{"QUALIFY", "OVER (", "OVER(", "DISTINCT"} {
			if strings.Contains(upperSQL, bannedKW) {
				t.Errorf("%s active SQL contains unsupported Continuous Query keyword %q", path, bannedKW)
			}
		}
		for _, m := range placeholderRE.FindAllStringSubmatch(rawSQL, -1) {
			if !templatefileKeys[m[1]] {
				t.Errorf("%s references placeholder ${%s}, which is not passed by templatefile in deploy/terraform/outputs.tf", path, m[1])
			}
		}
		if !strings.Contains(readme, name) {
			t.Errorf("%s/README.md does not document %s", dir, name)
		}
	}
	for _, want := range []string{
		"APPENDS",
		"CONTINUOUS",
		"--continuous=true",
		"--connection_property=",
		"service_account=",
		"| bq query",
		"INSERT INTO",
		"TUMBLE",
		// A window alert has no span, so its alert_id encodes the typed tuple
		// with TO_JSON_STRING(STRUCT(...)) to preserve JSON string escaping and
		// NULL vs empty tool names across GROUP BY groups.
		"CONCAT('TOOL_ERROR_WINDOW:', TO_JSON_STRING(STRUCT(service_name, tool_name, window_start)))",
		"require_partition_filter",
		"enable_column_level_security",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("%s/README.md is missing %q", dir, want)
		}
	}

	t.Run("recent_append_old_event_spans", func(t *testing.T) {
		now := time.Date(2026, 10, 16, 20, 0, 0, 0, time.UTC)
		makeQualifyingTraces := func(age time.Duration, svcName, toolName string, isAlert bool) ptrace.Traces {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", svcName)
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
			sp.SetName("execute_tool")
			start := now.Add(-age)
			dur := 5 * time.Millisecond
			if isAlert {
				dur = 45 * time.Second
				sp.Status().SetCode(ptrace.StatusCodeError)
				sp.Attributes().PutInt("gen_ai.usage.input_tokens", 150000)
			} else {
				sp.Status().SetCode(ptrace.StatusCodeOk)
				sp.Attributes().PutInt("gen_ai.usage.input_tokens", 100)
			}
			sp.SetStartTimestamp(pcommon.NewTimestampFromTime(start))
			sp.SetEndTimestamp(pcommon.NewTimestampFromTime(start.Add(dur)))
			sp.Attributes().PutStr("gen_ai.operation.name", "execute_tool")
			sp.Attributes().PutStr("gen_ai.tool.name", toolName)
			return td
		}

		// Build a 10-day-old span replayed from otel_quarantine (30-day default retention).
		var marshaler ptrace.JSONMarshaler
		rawPayload, err := marshaler.MarshalTraces(makeQualifyingTraces(10*24*time.Hour, "api:worker", "lookup", true))
		if err != nil {
			t.Fatalf("MarshalTraces: %v", err)
		}
		qLine, err := json.Marshal(quarantinereplay.Record{
			IngestTime: now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			Signal:     "spans",
			ErrorCode:  "schema_mismatch",
			RawPayload: string(rawPayload),
		})
		if err != nil {
			t.Fatalf("Marshal quarantine Record: %v", err)
		}
		memSink := quarantinereplay.NewMemorySink()
		sum, err := quarantinereplay.Replay(context.Background(), bytes.NewReader(append(qLine, '\n')), memSink, quarantinereplay.Options{})
		if err != nil || sum.ReplayedSpans != 1 || len(memSink.Traces) != 1 {
			t.Fatalf("quarantinereplay.Replay = (%+v, %v), traces=%d; want 1 replayed span", sum, err, len(memSink.Traces))
		}

		opts := transform.Options{
			Limits: transform.DefaultLimits(),
			Now:    func() time.Time { return now },
		}
		eightDayRows, rej := transform.SpanRows(makeQualifyingTraces(8*24*time.Hour, "api", "worker:lookup", true), opts)
		if len(rej) != 0 || len(eightDayRows) != 1 {
			t.Fatalf("8-day SpanRows = (%d rows, %d rejects), want (1, 0)", len(eightDayRows), len(rej))
		}
		tenDayReplayRows, rej := transform.SpanRows(memSink.Traces[0], opts)
		if len(rej) != 0 || len(tenDayReplayRows) != 1 {
			t.Fatalf("10-day replayed SpanRows = (%d rows, %d rejects), want (1, 0)", len(tenDayReplayRows), len(rej))
		}
		thirtyDayRows, rej := transform.SpanRows(makeQualifyingTraces(30*24*time.Hour, "agent-svc", "search", true), opts)
		if len(rej) != 0 || len(thirtyDayRows) != 1 {
			t.Fatalf("30-day SpanRows = (%d rows, %d rejects), want (1, 0)", len(thirtyDayRows), len(rej))
		}
		controlRows, rej := transform.SpanRows(makeQualifyingTraces(1*time.Hour, "agent-svc", "search", false), opts)
		if len(rej) != 0 || len(controlRows) != 1 {
			t.Fatalf("control SpanRows = (%d rows, %d rejects), want (1, 0)", len(controlRows), len(rej))
		}

		matchesTemplate := func(tmpl string, row transform.Row) bool {
			bound, hasBound := parsedBounds[tmpl]
			if !hasBound {
				t.Fatalf("no parsed start_time TIMESTAMP bound for %s", tmpl)
			}
			startMicros, ok := row["start_time"].(int64)
			if !ok {
				t.Fatalf("row start_time = %#v, want int64 micros", row["start_time"])
			}
			startTime := time.UnixMicro(startMicros).UTC()
			if startTime.Before(bound) {
				return false
			}
			var attrs map[string]any
			if rawAttrs, _ := row["attributes"].(string); rawAttrs != "" {
				if err := json.Unmarshal([]byte(rawAttrs), &attrs); err != nil {
					t.Fatalf("unmarshaling row attributes: %v", err)
				}
			}
			statusMap, _ := row["status"].(transform.Row)
			statusCode, _ := statusMap["code"].(int64)
			durNano, _ := row["duration_nano"].(int64)

			switch tmpl {
			case "tool_error_rate_alert.sql":
				isErr := statusCode == 2 || attrs["error.type"] != nil
				isToolOrMCP := attrs["gen_ai.operation.name"] == "execute_tool" || attrs["gen_ai.tool.name"] != nil || attrs["mcp.method.name"] != nil
				return isErr && isToolOrMCP
			case "token_budget_burn.sql":
				laxInt64 := func(v any) int64 {
					switch x := v.(type) {
					case float64:
						return int64(x)
					case string:
						n, _ := strconv.ParseInt(x, 10, 64)
						return n
					default:
						return 0
					}
				}
				return laxInt64(attrs["gen_ai.usage.input_tokens"]) > 100000 ||
					laxInt64(attrs["gen_ai.usage.output_tokens"]) > 32000
			case "agent_latency_p95.sql":
				op, _ := attrs["gen_ai.operation.name"].(string)
				validOp := op == "invoke_agent" || op == "chat" || op == "generate_content" || op == "execute_tool"
				return float64(durNano)/1e6 > 30000 && validOp
			default:
				t.Fatalf("unknown template %s", tmpl)
				return false
			}
		}

		for _, tc := range []struct {
			label string
			row   transform.Row
			want  bool
		}{
			{"8_day_old_late_batch", eightDayRows[0], true},
			{"10_day_old_quarantine_replay", tenDayReplayRows[0], true},
			{"30_day_old_quarantine_replay", thirtyDayRows[0], true},
			{"healthy_control", controlRows[0], false},
		} {
			if gotReceive, _ := tc.row["receive_time"].(int64); gotReceive != now.UnixMicro() {
				t.Errorf("%s receive_time = %d, want %d (current append time)", tc.label, gotReceive, now.UnixMicro())
			}
			for _, tmpl := range wantTemplates {
				if got := matchesTemplate(tmpl, tc.row); got != tc.want {
					t.Errorf("%s against %s = %v, want %v", tc.label, tmpl, got, tc.want)
				}
			}
		}
	})

	t.Run("window_identity_collision_free", func(t *testing.T) {
		var tumbleSQL string
		for _, m := range regexp.MustCompile("(?s)```sql\n(.*?)```").FindAllStringSubmatch(readme, -1) {
			if strings.Contains(m[1], "FROM TUMBLE(") {
				tumbleSQL = m[1]
				break
			}
		}
		if tumbleSQL == "" {
			t.Fatal("deploy/continuous-queries/README.md has no TUMBLE SQL block")
		}
		if !regexp.MustCompile(`(?i)\bFROM\s+TUMBLE\(\s*TABLE\s+\w+`).MatchString(tumbleSQL) {
			t.Errorf("TUMBLE SQL block must pass TABLE <cte> to TUMBLE:\n%s", tumbleSQL)
		}
		alertIDMatch := regexp.MustCompile(`CONCAT\('([^']+)',\s*TO_JSON_STRING\(STRUCT\(([^)]+)\)\)\)\s+AS\s+alert_id`).FindStringSubmatch(tumbleSQL)
		if len(alertIDMatch) != 3 {
			t.Fatalf("could not parse CONCAT('<prefix>', TO_JSON_STRING(STRUCT(...))) AS alert_id from TUMBLE SQL:\n%s", tumbleSQL)
		}
		prefix := alertIDMatch[1]
		if prefix != "TOOL_ERROR_WINDOW:" {
			t.Errorf("TUMBLE alert_id prefix = %q, want %q", prefix, "TOOL_ERROR_WINDOW:")
		}
		var structFields []string
		for _, f := range strings.Split(alertIDMatch[2], ",") {
			if col := strings.TrimSpace(f); col != "" {
				structFields = append(structFields, col)
			}
		}
		groupByClause := testsupport.FirstCapture(`(?i)\bGROUP\s+BY\s+([^\n;]+)`, tumbleSQL)
		if groupByClause == "" {
			t.Fatalf("could not parse GROUP BY clause from TUMBLE SQL:\n%s", tumbleSQL)
		}
		groupCols := map[string]bool{}
		for _, g := range strings.Split(groupByClause, ",") {
			if col := strings.TrimSpace(g); col != "" {
				groupCols[col] = true
			}
		}
		for _, wantCol := range []string{"service_name", "tool_name", "window_start"} {
			if !slices.Contains(structFields, wantCol) {
				t.Errorf("TUMBLE alert_id STRUCT fields %v missing required group column %q", structFields, wantCol)
			}
		}
		for _, col := range structFields {
			if !groupCols[col] {
				t.Errorf("TUMBLE alert_id STRUCT field %q is not in GROUP BY (%s)", col, groupByClause)
			}
		}

		strPtr := func(s string) *string { return &s }
		windowAlertID := func(serviceName, toolName *string, windowStart string) string {
			colValues := map[string]any{
				"service_name": serviceName,
				"tool_name":    toolName,
				"window_start": windowStart,
			}
			var buf bytes.Buffer
			buf.WriteByte('{')
			for i, col := range structFields {
				val, ok := colValues[col]
				if !ok {
					t.Fatalf("unknown column %q in TUMBLE alert_id STRUCT", col)
				}
				if i > 0 {
					buf.WriteByte(',')
				}
				keyBytes, err := json.Marshal(col)
				if err != nil {
					t.Fatalf("json.Marshal key %q: %v", col, err)
				}
				valBytes, err := json.Marshal(val)
				if err != nil {
					t.Fatalf("json.Marshal val for %q: %v", col, err)
				}
				buf.Write(keyBytes)
				buf.WriteByte(':')
				buf.Write(valBytes)
			}
			buf.WriteByte('}')
			return prefix + buf.String()
		}

		w1 := "2026-10-16 20:00:00+00"
		w2 := "2026-10-16 20:05:00+00"
		groups := []struct {
			label   string
			service *string
			tool    *string
			window  string
		}{
			{"colon_in_service", strPtr("api:worker"), strPtr("lookup"), w1},
			{"colon_in_tool", strPtr("api"), strPtr("worker:lookup"), w1},
			{"null_tool", strPtr("api"), nil, w1},
			{"empty_tool", strPtr("api"), strPtr(""), w1},
			{"unknown_tool", strPtr("api"), strPtr("unknown"), w1},
			{"null_service", nil, strPtr("lookup"), w1},
			{"empty_service", strPtr(""), strPtr("lookup"), w1},
			{"second_tool", strPtr("api"), strPtr("search"), w1},
			{"next_window", strPtr("api"), strPtr("lookup"), w2},
		}

		seen := map[string]string{}
		for _, g := range groups {
			key := windowAlertID(g.service, g.tool, g.window)
			if !strings.HasPrefix(key, "TOOL_ERROR_WINDOW:{") {
				t.Errorf("%s produced malformed alert_id %q", g.label, key)
			}
			if prev, exists := seen[key]; exists {
				t.Errorf("window alert_id collision between %s and %s: %q", prev, g.label, key)
			}
			seen[key] = g.label
		}
	})
}

type cqNameSpec struct {
	rawLocals       string
	nonAlnumRE      *regexp.Regexp
	normReplace     string
	normTrim        string
	fallbackSlug    string
	hashStart       int
	hashLen         int
	resCleanRE      *regexp.Regexp
	resSuffixRE     *regexp.Regexp
	resPrefix       string
	resFastMaxLen   int
	resSlowSlugCap  int
	topicCleanRE    *regexp.Regexp
	topicSuffixRE   *regexp.Regexp
	topicPrefix     string
	topicFastMaxLen int
	topicSlowCap    int
}

func parseContinuousQueryNameSpec(t *testing.T, mainTF string) cqNameSpec {
	t.Helper()
	var cqLocals string
	for _, m := range regexp.MustCompile(`(?s)(?:^|\n)locals \{\n(.*?)\n\}`).FindAllStringSubmatch(mainTF, -1) {
		if strings.Contains(m[1], "continuous_query_reservation_name") || strings.Contains(m[1], "otel_alerts_topic_name") {
			cqLocals = m[1]
			break
		}
	}
	if cqLocals == "" {
		t.Fatal("main.tf has no locals block defining continuous_query_reservation_name and otel_alerts_topic_name")
	}

	normMatch := regexp.MustCompile(`cq_dataset_norm\s*=\s*trim\(replace\(lower\(var\.dataset_id\),\s*"/([^"]+)/",\s*"([^"]+)"\),\s*"([^"]+)"\)`).FindStringSubmatch(cqLocals)
	if len(normMatch) != 4 {
		t.Fatalf("could not parse cq_dataset_norm from main.tf locals:\n%s", cqLocals)
	}
	slugFallback := testsupport.FirstCapture(`cq_dataset_slug\s*=\s*local\.cq_dataset_norm\s*!=\s*""\s*\?\s*local\.cq_dataset_norm\s*:\s*"([^"]+)"`, cqLocals)
	if slugFallback == "" {
		t.Fatalf("could not parse cq_dataset_slug from main.tf locals:\n%s", cqLocals)
	}
	hashMatch := regexp.MustCompile(`cq_dataset_hash\s*=\s*substr\(sha256\(var\.dataset_id\),\s*([0-9]+),\s*([0-9]+)\)`).FindStringSubmatch(cqLocals)
	if len(hashMatch) != 3 {
		t.Fatalf("could not parse cq_dataset_hash from main.tf locals:\n%s", cqLocals)
	}
	hashStart, _ := strconv.Atoi(hashMatch[1])
	hashLen, _ := strconv.Atoi(hashMatch[2])

	resMatch := regexp.MustCompile(`(?s)continuous_query_reservation_name\s*=\s*\(\s*` +
		`can\(regex\("([^"]+)",\s*var\.dataset_id\)\)\s*&&\s*!can\(regex\("([^"]+)",\s*var\.dataset_id\)\)\s*&&\s*` +
		`length\("([a-z0-9-]+)\$\{replace\(var\.dataset_id,\s*"_",\s*"-"\)\}"\)\s*<=\s*([0-9]+)\s*` +
		`\?\s*"([a-z0-9-]+)\$\{replace\(var\.dataset_id,\s*"_",\s*"-"\)\}"\s*` +
		`:\s*"([a-z0-9-]+)\$\{trim\(substr\(local\.cq_dataset_slug,\s*0,\s*min\(length\(local\.cq_dataset_slug\),\s*([0-9]+)\)\),\s*"-"\)\}-\$\{local\.cq_dataset_hash\}"\s*\)`).FindStringSubmatch(cqLocals)
	if len(resMatch) != 8 {
		t.Fatalf("could not parse continuous_query_reservation_name from main.tf locals:\n%s", cqLocals)
	}
	if resMatch[3] != resMatch[5] || resMatch[3] != resMatch[6] {
		t.Fatalf("continuous_query_reservation_name prefixes disagree: %q vs %q vs %q", resMatch[3], resMatch[5], resMatch[6])
	}
	resFastMaxLen, _ := strconv.Atoi(resMatch[4])
	resSlowSlugCap, _ := strconv.Atoi(resMatch[7])

	topicMatch := regexp.MustCompile(`(?s)otel_alerts_topic_name\s*=\s*\(\s*` +
		`can\(regex\("([^"]+)",\s*var\.dataset_id\)\)\s*&&\s*!can\(regex\("([^"]+)",\s*var\.dataset_id\)\)\s*&&\s*` +
		`length\("([a-z0-9-]+)\$\{var\.dataset_id\}"\)\s*<=\s*([0-9]+)\s*` +
		`\?\s*"([a-z0-9-]+)\$\{var\.dataset_id\}"\s*` +
		`:\s*"([a-z0-9-]+)\$\{trim\(substr\(local\.cq_dataset_slug,\s*0,\s*min\(length\(local\.cq_dataset_slug\),\s*([0-9]+)\)\),\s*"-"\)\}-\$\{local\.cq_dataset_hash\}"\s*\)`).FindStringSubmatch(cqLocals)
	if len(topicMatch) != 8 {
		t.Fatalf("could not parse otel_alerts_topic_name from main.tf locals:\n%s", cqLocals)
	}
	if topicMatch[3] != topicMatch[5] || topicMatch[3] != topicMatch[6] {
		t.Fatalf("otel_alerts_topic_name prefixes disagree: %q vs %q vs %q", topicMatch[3], topicMatch[5], topicMatch[6])
	}
	topicFastMaxLen, _ := strconv.Atoi(topicMatch[4])
	topicSlowCap, _ := strconv.Atoi(topicMatch[7])

	return cqNameSpec{
		rawLocals:       cqLocals,
		nonAlnumRE:      regexp.MustCompile(normMatch[1]),
		normReplace:     normMatch[2],
		normTrim:        normMatch[3],
		fallbackSlug:    slugFallback,
		hashStart:       hashStart,
		hashLen:         hashLen,
		resCleanRE:      regexp.MustCompile(resMatch[1]),
		resSuffixRE:     regexp.MustCompile(resMatch[2]),
		resPrefix:       resMatch[3],
		resFastMaxLen:   resFastMaxLen,
		resSlowSlugCap:  resSlowSlugCap,
		topicCleanRE:    regexp.MustCompile(topicMatch[1]),
		topicSuffixRE:   regexp.MustCompile(topicMatch[2]),
		topicPrefix:     topicMatch[3],
		topicFastMaxLen: topicFastMaxLen,
		topicSlowCap:    topicSlowCap,
	}
}

func (s cqNameSpec) derive(datasetID string) (reservation, topic string) {
	norm := strings.Trim(s.nonAlnumRE.ReplaceAllString(strings.ToLower(datasetID), s.normReplace), s.normTrim)
	slug := norm
	if slug == "" {
		slug = s.fallbackSlug
	}
	sum := sha256.Sum256([]byte(datasetID))
	fullHash := hex.EncodeToString(sum[:])
	hash := fullHash[s.hashStart : s.hashStart+s.hashLen]

	fastRes := s.resPrefix + strings.ReplaceAll(datasetID, "_", "-")
	if s.resCleanRE.MatchString(datasetID) && !s.resSuffixRE.MatchString(datasetID) && len(fastRes) <= s.resFastMaxLen {
		reservation = fastRes
	} else {
		prefix := slug
		if len(prefix) > s.resSlowSlugCap {
			prefix = prefix[:s.resSlowSlugCap]
		}
		prefix = strings.Trim(prefix, "-")
		reservation = s.resPrefix + prefix + "-" + hash
	}

	fastTopic := s.topicPrefix + datasetID
	if s.topicCleanRE.MatchString(datasetID) && !s.topicSuffixRE.MatchString(datasetID) && len(fastTopic) <= s.topicFastMaxLen {
		topic = fastTopic
	} else {
		prefix := slug
		if len(prefix) > s.topicSlowCap {
			prefix = prefix[:s.topicSlowCap]
		}
		prefix = strings.Trim(prefix, "-")
		topic = s.topicPrefix + prefix + "-" + hash
	}
	return reservation, topic
}

// Continuous Queries Terraform resources are opt-in: enable_continuous_queries
// defaults to false, every Continuous Query resource in main.tf is gated on
// var.enable_continuous_queries, outputs.tf renders all three SQL templates
// through templatefile and pipes SQL on stdin to bq query, and deploy/README.md
// and README.md document the setup.
func TestTerraformContinuousQueriesAreOptIn(t *testing.T) {
	const gate = "var.enable_continuous_queries"
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	wantVars := []struct{ name, typ, def string }{
		{"enable_continuous_queries", "bool", "false"},
		{"continuous_query_slot_capacity", "number", "100"},
		{"continuous_query_edition", "string", `"ENTERPRISE"`},
		{"continuous_query_max_turn_input_tokens", "number", "100000"},
		{"continuous_query_max_turn_output_tokens", "number", "32000"},
		{"continuous_query_max_turn_duration_ms", "number", "30000"},
		{"alerts_deletion_protection", "bool", "false"},
		{"alerts_partition_expiration_days", "number", "0"},
	}
	for _, v := range wantVars {
		block := testsupport.TerraformBlock(vars, `variable "`+v.name+`"`)
		if block == "" {
			t.Errorf("variables.tf declares no %s", v.name)
			continue
		}
		if got := testsupport.TerraformAttribute(block, "type"); got != v.typ {
			t.Errorf("variables.tf gives %s the type %q, want %q", v.name, got, v.typ)
		}
		if got := testsupport.TerraformAttribute(block, "default"); got != v.def {
			t.Errorf("variables.tf gives %s the default %q, want %q", v.name, got, v.def)
		}
	}
	editions := testsupport.FirstCapture(`(?m)^\s+condition\s+=\s+contains\(\[([^\]]*)\], var\.continuous_query_edition\)$`,
		testsupport.TerraformBlock(vars, `variable "continuous_query_edition"`))
	if !strings.Contains(editions, `"ENTERPRISE"`) || !strings.Contains(editions, `"ENTERPRISE_PLUS"`) {
		t.Errorf("continuous_query_edition validation = %q, want ENTERPRISE and ENTERPRISE_PLUS", editions)
	}
	slotBlock := testsupport.TerraformBlock(vars, `variable "continuous_query_slot_capacity"`)
	for _, want := range []string{
		"var.continuous_query_slot_capacity >= 50",
		"var.continuous_query_slot_capacity <= 500",
		"var.continuous_query_slot_capacity % 50 == 0",
	} {
		if !strings.Contains(slotBlock, want) {
			t.Errorf("continuous_query_slot_capacity validation missing %q:\n%s", want, slotBlock)
		}
	}
	saBlock := testsupport.TerraformBlock(vars, `variable "service_account_id"`)
	if !strings.Contains(saBlock, "length(var.service_account_id) <= 30") {
		t.Errorf("service_account_id validation must allow up to 30 chars by default:\n%s", saBlock)
	}

	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	cqSA := testsupport.TerraformBlock(mainTF, `resource "google_service_account" "continuous_queries"`)
	if !strings.Contains(cqSA, "condition     = length(var.service_account_id) <= 27") {
		t.Errorf("google_service_account.continuous_queries missing length(var.service_account_id) <= 27 precondition:\n%s", cqSA)
	}
	gated := gate + " ? 1 : 0"
	resources := []string{
		`resource "google_bigquery_table" "otel_alerts"`,
		`resource "google_pubsub_topic" "otel_alerts"`,
		`resource "google_service_account" "continuous_queries"`,
		`resource "google_bigquery_dataset_iam_member" "continuous_queries_viewer"`,
		`resource "google_bigquery_table_iam_member" "continuous_queries_alerts_writer"`,
		`resource "google_pubsub_topic_iam_member" "continuous_queries_publisher"`,
		`resource "google_pubsub_topic_iam_member" "continuous_queries_pubsub_viewer"`,
		`resource "google_project_iam_member" "continuous_queries_jobs"`,
		`resource "google_bigquery_reservation" "continuous_queries"`,
		`resource "google_bigquery_reservation_assignment" "continuous_queries"`,
	}
	for _, header := range resources {
		body := testsupport.TerraformBlock(mainTF, header)
		if body == "" {
			t.Errorf("main.tf is missing %s", header)
			continue
		}
		if got := testsupport.TerraformAttribute(body, "count"); got != gated {
			t.Errorf("main.tf %s sets count = %q, want %q", header, got, gated)
		}
	}

	alertsTable := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "otel_alerts"`)
	if got := testsupport.TerraformAttribute(alertsTable, "deletion_protection"); got != "var.alerts_deletion_protection" {
		t.Errorf("otel_alerts sets deletion_protection = %q, want var.alerts_deletion_protection", got)
	}
	if got := testsupport.TerraformAttribute(alertsTable, "require_partition_filter"); got != "var.require_partition_filter" {
		t.Errorf("otel_alerts sets require_partition_filter = %q, want var.require_partition_filter", got)
	}

	alertsTopic := testsupport.TerraformBlock(mainTF, `resource "google_pubsub_topic" "otel_alerts"`)
	if got := testsupport.TerraformAttribute(alertsTopic, "name"); got != "local.otel_alerts_topic_name" {
		t.Errorf("google_pubsub_topic.otel_alerts sets name = %q, want local.otel_alerts_topic_name", got)
	}
	if !strings.Contains(alertsTopic, `!can(regex("^(?i)goog", local.otel_alerts_topic_name))`) {
		t.Errorf("google_pubsub_topic.otel_alerts missing Pub/Sub topic name precondition:\n%s", alertsTopic)
	}

	reservation := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_reservation" "continuous_queries"`)
	if got := testsupport.TerraformAttribute(reservation, "name"); got != "local.continuous_query_reservation_name" {
		t.Errorf("continuous_queries reservation sets name = %q, want local.continuous_query_reservation_name", got)
	}
	if got := testsupport.TerraformAttribute(reservation, "edition"); got != "var.continuous_query_edition" {
		t.Errorf("continuous_queries reservation sets edition = %q, want var.continuous_query_edition", got)
	}
	if got := testsupport.TerraformAttribute(reservation, "slot_capacity"); got != "var.continuous_query_slot_capacity" {
		t.Errorf("continuous_queries reservation sets slot_capacity = %q, want var.continuous_query_slot_capacity", got)
	}
	if !strings.Contains(reservation, "condition     = !var.enable_column_level_security") {
		t.Errorf("continuous_queries reservation missing !var.enable_column_level_security precondition:\n%s", reservation)
	}
	if !strings.Contains(reservation, `can(regex("^[a-z][a-z0-9-]{0,62}[a-z0-9]$", local.continuous_query_reservation_name))`) {
		t.Errorf("continuous_queries reservation missing reservation name precondition:\n%s", reservation)
	}

	assignment := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_reservation_assignment" "continuous_queries"`)
	if got := testsupport.TerraformAttribute(assignment, "job_type"); got != `"CONTINUOUS"` {
		t.Errorf("continuous_queries reservation assignment sets job_type = %q, want \"CONTINUOUS\"", got)
	}

	wantRoles := map[string]string{
		`resource "google_bigquery_dataset_iam_member" "continuous_queries_viewer"`:      `"roles/bigquery.dataViewer"`,
		`resource "google_bigquery_table_iam_member" "continuous_queries_alerts_writer"`: `"roles/bigquery.dataEditor"`,
		`resource "google_pubsub_topic_iam_member" "continuous_queries_publisher"`:       `"roles/pubsub.publisher"`,
		`resource "google_pubsub_topic_iam_member" "continuous_queries_pubsub_viewer"`:   `"roles/pubsub.viewer"`,
		`resource "google_project_iam_member" "continuous_queries_jobs"`:                 `"roles/bigquery.jobUser"`,
	}
	for header, wantRole := range wantRoles {
		if got := testsupport.TerraformAttribute(testsupport.TerraformBlock(mainTF, header), "role"); got != wantRole {
			t.Errorf("%s sets role = %q, want %s", header, got, wantRole)
		}
	}

	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	for _, outName := range []string{
		"otel_alerts_table_id",
		"otel_alerts_pubsub_topic_id",
		"continuous_queries_service_account_email",
		"continuous_queries_rendered_sql",
		"continuous_queries_bq_cli_commands",
	} {
		block := testsupport.TerraformBlock(outputs, `output "`+outName+`"`)
		if block == "" {
			t.Errorf("outputs.tf is missing %s", outName)
			continue
		}
		if !strings.Contains(block, gate+" ?") || !strings.Contains(block, ": null") {
			t.Errorf("outputs.tf %s is not gated on %s with null fallback:\n%s", outName, gate, block)
		}
	}
	renderedBlock := testsupport.TerraformBlock(outputs, `output "continuous_queries_rendered_sql"`)
	for _, name := range []string{"tool_error_rate_alert", "token_budget_burn", "agent_latency_p95"} {
		if !strings.Contains(renderedBlock, `"`+name+`"`) {
			t.Errorf("continuous_queries_rendered_sql does not include %s", name)
		}
	}
	if !strings.Contains(renderedBlock, `templatefile("${path.module}/../continuous-queries/${name}.sql"`) {
		t.Errorf("continuous_queries_rendered_sql does not render templates with templatefile:\n%s", renderedBlock)
	}
	cliBlock := testsupport.TerraformBlock(outputs, `output "continuous_queries_bq_cli_commands"`)
	if !strings.Contains(cliBlock, "| bq query") || strings.Contains(cliBlock, `"$(terraform`) {
		t.Errorf("continuous_queries_bq_cli_commands must pipe SQL on stdin to bq query:\n%s", cliBlock)
	}

	deploySection := testsupport.FirstCapture(`(?s)\n### Real-Time Alerting \(Continuous Queries\)\n(.*?)(?:\n##+ |\z)`, testsupport.ReadRepoText(t, "deploy/README.md"))
	if deploySection == "" {
		t.Fatal("deploy/README.md has no Real-Time Alerting (Continuous Queries) section")
	}
	for _, v := range wantVars {
		want := strings.Trim(v.def, `"`)
		if got := testsupport.FirstCapture("(?m)^\\| `"+v.name+"` \\| `([^`]*)` \\|", deploySection); got != want {
			t.Errorf("deploy/README.md gives %s the default %q, but variables.tf declares %q", v.name, got, want)
		}
	}
	if !strings.Contains(testsupport.ReadRepoText(t, "README.md"), "deploy/continuous-queries/") {
		t.Error("README.md does not link deploy/continuous-queries/")
	}

	t.Run("dataset_id_derived_names", func(t *testing.T) {
		spec := parseContinuousQueryNameSpec(t, mainTF)

		resPrecondRE := testsupport.FirstCapture(`can\(regex\("([^"]+)",\s*local\.continuous_query_reservation_name\)\)`, reservation)
		topicPrecondRE := testsupport.FirstCapture(`can\(regex\("([^"]+)",\s*local\.otel_alerts_topic_name\)\)`, alertsTopic)
		topicNoGoogRE := testsupport.FirstCapture(`!can\(regex\("([^"]+)",\s*local\.otel_alerts_topic_name\)\)`, alertsTopic)
		if resPrecondRE == "" || topicPrecondRE == "" || topicNoGoogRE == "" {
			t.Fatalf("missing precondition regexes in main.tf (res=%q, topic=%q, nogoog=%q)", resPrecondRE, topicPrecondRE, topicNoGoogRE)
		}
		resRE := regexp.MustCompile(resPrecondRE)
		topicRE := regexp.MustCompile(topicPrecondRE)
		googRE := regexp.MustCompile(topicNoGoogRE)

		datasets := []string{
			"otel",
			"OTel_Prod",
			"otel_prod",
			"2026_otel",
			"_otel",
			"otel_",
			"123otel",
			"google_otel",
			"goog_otel",
			"GOOG_OTEL",
			"___",
			"a_b",
			"a__b",
			"otel_deadbeef",
			"otel_telemetry_production_us_central1_agents_v2",
			strings.Repeat("a", 60),
			strings.Repeat("B", 1024),
		}

		tfBin, tfErr := exec.LookPath("terraform")
		var tfDir string
		if tfErr == nil {
			tfDir = t.TempDir()
			hclFile := "variable \"dataset_id\" {\n  type = string\n}\n\nlocals {\n" + spec.rawLocals + "\n}\n"
			if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(hclFile), 0o600); err != nil {
				t.Fatalf("writing temp main.tf for terraform console: %v", err)
			}
		}

		seenRes := map[string]string{}
		seenTopic := map[string]string{}
		for _, ds := range datasets {
			res, topic := spec.derive(ds)
			if !resRE.MatchString(res) || len(res) > 64 {
				t.Errorf("dataset_id %q produced invalid reservation name %q (len=%d)", ds, res, len(res))
			}
			if !topicRE.MatchString(topic) || googRE.MatchString(topic) || len(topic) > 255 {
				t.Errorf("dataset_id %q produced invalid topic name %q (len=%d)", ds, topic, len(topic))
			}
			if ds == "otel" && (res != "otel-cq-otel" || topic != "otel-alerts-otel") {
				t.Errorf("dataset_id %q = (%q, %q), want (\"otel-cq-otel\", \"otel-alerts-otel\")", ds, res, topic)
			}
			if tfDir != "" {
				cmd := exec.Command(tfBin, "-chdir="+tfDir, "console", "-var=dataset_id="+ds)
				cmd.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1")
				cmd.Stdin = strings.NewReader("jsonencode([local.continuous_query_reservation_name, local.otel_alerts_topic_name])\n")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("terraform console for dataset_id %q failed: %v\n%s", ds, err, out)
				}
				var encoded string
				if err := json.Unmarshal(bytes.TrimSpace(out), &encoded); err != nil {
					t.Fatalf("unquoting terraform console output %q: %v", out, err)
				}
				var hclPair [2]string
				if err := json.Unmarshal([]byte(encoded), &hclPair); err != nil {
					t.Fatalf("unmarshaling terraform console JSON %q: %v", encoded, err)
				}
				if hclPair[0] != res || hclPair[1] != topic {
					t.Errorf("terraform console for %q = (%q, %q), parsed spec derived (%q, %q)", ds, hclPair[0], hclPair[1], res, topic)
				}
			}
			if prev, exists := seenRes[res]; exists {
				t.Errorf("reservation name collision between %q and %q: %q", prev, ds, res)
			}
			seenRes[res] = ds
			if prev, exists := seenTopic[topic]; exists {
				t.Errorf("topic name collision between %q and %q: %q", prev, ds, topic)
			}
			seenTopic[topic] = ds
		}
	})
}

func TestReleaseDocsAndHelmCISync(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "README.md")
	security := testsupport.ReadRepoText(t, "SECURITY.md")
	ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	chart := testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/Chart.yaml")
	deployReadme := testsupport.ReadRepoText(t, "deploy/README.md")

	for _, forbidden := range []string{
		"pre-v0.1.0",
		"pre-`v0.1.0`",
		"no tagged releases yet",
	} {
		if strings.Contains(readme, forbidden) {
			t.Errorf("README.md still contains stale pre-release wording %q", forbidden)
		}
		if strings.Contains(security, forbidden) {
			t.Errorf("SECURITY.md still contains stale pre-release wording %q", forbidden)
		}
	}
	if !strings.Contains(readme, "current release is `v0.2.0`") {
		t.Error("README.md must state that the current release is `v0.2.0`")
	}
	if !strings.Contains(security, "`v0.2.x`") || !strings.Contains(security, "`main`") || !strings.Contains(security, "development component stability") {
		t.Error("SECURITY.md must document support for `main`, the `v0.2.x` release series, and development component stability")
	}

	if !strings.Contains(chart, "3.4.0") && !strings.Contains(chart, "v3.4+") {
		t.Error("Chart.yaml must document supported Helm version (>= 3.4.0 / v3.4+)")
	}
	if !strings.Contains(deployReadme, "3.4") {
		t.Error("deploy/README.md must document supported Helm version (v3.4+ / >= 3.4.0)")
	}
	for _, requiredCI := range []string{
		`"$helm_bin" template bq-otel deploy/helm/bigquery-otel-collector`,
		"validate_chart helm",
		`validate_chart "$helm341_dir/linux-amd64/helm"`,
		"helm-v3.4.1-linux-amd64.tar.gz",
		"538f85b4b73ac6160b30fd0ab4b510441aa3fa326593466e8bf7084a9c288420",
		"quarantine.enabled=true",
		"quarantine.partitionExpirationDays=0",
		"offload.cacheSize=0",
	} {
		if !strings.Contains(ci, requiredCI) {
			t.Errorf(".github/workflows/ci.yml missing Helm validation clause %q", requiredCI)
		}
	}
}

func endsWithUnescapedBackslash(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

type makefileCondKind int

const (
	makeCondNone makefileCondKind = iota
	makeCondOpen
	makeCondElse
	makeCondClose
)

func classifyMakefileConditionalLine(trimmed string) makefileCondKind {
	matchesKW := func(kw string) bool {
		if trimmed == kw {
			return true
		}
		if strings.HasPrefix(trimmed, kw) && len(trimmed) > len(kw) {
			switch trimmed[len(kw)] {
			case ' ', '\t', '(', '#':
				return true
			}
		}
		return false
	}
	for _, kw := range []string{"ifdef", "ifndef", "ifeq", "ifneq"} {
		if matchesKW(kw) {
			return makeCondOpen
		}
	}
	if matchesKW("else") {
		return makeCondElse
	}
	if matchesKW("endif") {
		return makeCondClose
	}
	return makeCondNone
}

func containsUnescapedCharOutsideMakeVars(s string, target byte) bool {
	varDepth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '$' && i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '{') {
			varDepth++
			i++
			continue
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == target {
			return true
		}
	}
	return false
}

// parseMakefileTargetHeader parses a non-indented GNU Make rule header line.
// It returns the declared target names, whether the rule uses double-colon
// (`::`) syntax, any inline recipe following `;`, whether `;` introduced an
// inline recipe (even an empty one like `test: ;`), and ok=true when the line
// is a rule header rather than a variable assignment or target-specific
// variable.
// scanMakefileRuleHeaderChunk scans a physical line belonging to a Make rule
// header (either the rhs after `:`/`::` on the opening line or a subsequent
// backslash-continuation line), carrying varDepth and inComment across lines so
// a `#` comment continued with a trailing `\` prevents `;` on subsequent lines
// from starting an inline recipe.
func scanMakefileRuleHeaderChunk(chunk string, varDepth int, inComment bool) (headerPart, inlineRecipe string, hasInline bool, nextVarDepth int, nextInComment bool) {
	if inComment {
		return chunk, "", false, varDepth, true
	}
	for i := 0; i < len(chunk); i++ {
		c := chunk[i]
		if c == '\\' && i+1 < len(chunk) {
			i++
			continue
		}
		if c == '$' && i+1 < len(chunk) {
			if chunk[i+1] == '$' {
				i++
				continue
			}
			if chunk[i+1] == '(' || chunk[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			return chunk[:i], "", false, varDepth, true
		}
		if c == ';' {
			return chunk[:i], chunk[i+1:], true, varDepth, false
		}
	}
	return chunk, "", false, varDepth, false
}

// parseMakefileTargetHeaderWithState parses a single physical Make rule header
// line and returns its target names, double-colon flag, inline recipe (if any),
// whether `;` introduced an inline recipe, the carried variable-nesting depth
// and comment state at end-of-line (for backslash-continued headers), and ok.
// splitMakeWords splits s on ASCII whitespace outside balanced GNU Make
// `$(...)` and `${...}` expressions (skipping `$$` and `\` escapes) so
// function calls with internal spaces such as `$(addprefix bin/,$(TOOLS))` or
// `$(filter-out a, $(B))` remain intact as single target/prerequisite tokens.
func splitMakeWords(s string) []string {
	var words []string
	var stack []byte
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if len(stack) > 0 {
			if c == '$' && i+1 < len(s) {
				if s[i+1] == '$' {
					i++
					continue
				}
				if s[i+1] == '(' {
					stack = append(stack, ')')
					i++
					continue
				}
				if s[i+1] == '{' {
					stack = append(stack, '}')
					i++
					continue
				}
			}
			if c == stack[len(stack)-1] {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if start >= 0 {
				words = append(words, s[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				i++
				continue
			}
			if s[i+1] == '(' {
				stack = append(stack, ')')
				i++
				continue
			}
			if s[i+1] == '{' {
				stack = append(stack, '}')
				i++
				continue
			}
		}
	}
	if start >= 0 {
		words = append(words, s[start:])
	}
	return words
}

func parseMakefileTargetHeaderWithState(line string) (targets []string, doubleColon bool, inlineRecipe string, hasInlineRecipe bool, rhsVarDepth int, rhsInComment bool, ok bool) {
	if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
		return nil, false, "", false, 0, false, false
	}
	// Find the first ':' outside Make variable references $(...) / ${...} and
	// before any unescaped '#' comment.
	colonIdx := -1
	varDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if c == '$' && i+1 < len(line) && (line[i+1] == '(' || line[i+1] == '{') {
			varDepth++
			i++
			continue
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			break
		}
		if c == ':' {
			colonIdx = i
			break
		}
	}
	if colonIdx <= 0 {
		return nil, false, "", false, 0, false, false
	}
	lhs := line[:colonIdx]
	if containsUnescapedCharOutsideMakeVars(lhs, '=') {
		return nil, false, "", false, 0, false, false
	}
	rhs := line[colonIdx+1:]
	if strings.HasPrefix(rhs, "=") || strings.HasPrefix(rhs, ":=") || strings.HasPrefix(rhs, "::=") {
		return nil, false, "", false, 0, false, false
	}
	if strings.HasPrefix(rhs, ":") {
		doubleColon = true
		rhs = rhs[1:]
	}
	prereqs, rawInline, hasInline, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(rhs, 0, false)
	if hasInline {
		inlineRecipe = strings.TrimSpace(rawInline)
		hasInlineRecipe = true
	}
	// Reject target-specific variable assignments (`target: VAR = val`) even
	// when the assigned value contains `;` or `#`.
	if containsUnescapedCharOutsideMakeVars(prereqs, '=') {
		return nil, false, "", false, 0, false, false
	}
	targets = splitMakeWords(lhs)
	if len(targets) == 0 {
		return nil, false, "", false, 0, false, false
	}
	return targets, doubleColon, inlineRecipe, hasInlineRecipe, nextVarDepth, nextInComment, true
}

func parseMakefileTargetHeader(line string) ([]string, bool, string, bool, bool) {
	targets, doubleColon, inlineRecipe, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(line)
	return targets, doubleColon, inlineRecipe, hasInlineRecipe, ok
}

type makeRuleActiveMode uint8

const (
	makeRuleInactive makeRuleActiveMode = iota
	makeRuleCondActive
	makeRuleUncondActive
)

func isPlainMakeElse(trimmed string) bool {
	return stripUnescapedMakeComment(trimmed) == "else"
}

type makeRuleCondFrame struct {
	entryMode            makeRuleActiveMode
	entryDoubleColon     bool
	entryOverridesPrior  bool
	entryHasRecipe       bool
	entryRuleRecipes     []string
	entryRuleLastLineIdx int
	entryCommitted       bool
	sawPlainElse         bool
	curBranchChanged     bool
	anyBranchChanged     bool
	anyBranchRecipe      bool
	anyBranchActive      bool
	allBranchesActive    bool
	anyBranchOverrides   bool
	allBranchesDC        bool
	anyBranchDC          bool
	anyBranchSingle      bool
}

// makefileTargetRecipeLines extracts the effective unconditional logical recipe
// commands declared for target in makefileText. It joins GNU Make
// backslash-newline continuations (`\` at EOL, stripping at most one leading
// tab from each continuation line per GNU Make §5.1.1) into single logical
// commands, honors `# comment \` line continuations (§3.1.1), tolerates
// optional spaces before `:` (`test :`), prerequisites immediately after `:`
// (`test:fmt`), Make conditional directives (`ifdef`/`ifndef`/`ifeq`/`ifneq`/
// `else`/`endif`) — including shared tabbed recipes attached after an
// exhaustive conditional target header (`ifeq ... / test: vet / else / test:
// fmt / endif`) while failing closed when a conditional branch omits the target
// or overrides an earlier single-colon recipe — and handles duplicate target
// rules (preserving earlier recipes across prerequisite-only rules, replacing
// on overriding single-colon rules including empty overrides such as `test: ;`,
// and appending on double-colon `::` rules).
func makefileTargetRecipeLines(makefileText, target string) ([]string, bool) {
	lines := makefileJoinNonRecipeContinuations(makefileText)
	var recipes []string
	var ruleRecipes []string
	var currentRecipe strings.Builder
	found := false
	activeMode := makeRuleInactive
	inDoubleColon := false
	overridesPrior := false
	hasRecipe := false
	continuingRecipe := false
	continuingHeader := false
	inTargetHeaderCont := false
	headerContVarDepth := 0
	headerContInComment := false
	currentRecipeUncond := false
	defineDepth := 0
	inAnyRule := false
	ruleLastLineIdx := -1
	lastCommittedRuleLineIdx := -1
	lastCommittedDoubleColon := false
	sawSingleColonRule := false
	sawDoubleColonRule := false
	mixedColonConflict := false
	var condStack []makeRuleCondFrame
	vt := newMakeVarTracker()

	flushCurrentRecipe := func() {
		defer func() {
			currentRecipe.Reset()
			continuingRecipe = false
			currentRecipeUncond = false
		}()
		if currentRecipe.Len() == 0 {
			return
		}
		if cmd := strings.TrimSpace(currentRecipe.String()); cmd != "" && currentRecipeUncond {
			ruleRecipes = append(ruleRecipes, cmd)
		}
	}
	commitRule := func() {
		flushCurrentRecipe()
		if !hasRecipe {
			return
		}
		switch {
		case lastCommittedRuleLineIdx >= 0 && inDoubleColon != lastCommittedDoubleColon:
			mixedColonConflict = true
			recipes = nil
		case inDoubleColon || !overridesPrior:
			recipes = append(recipes, ruleRecipes...)
		default:
			recipes = slices.Clone(ruleRecipes)
		}
		lastCommittedRuleLineIdx = ruleLastLineIdx
		lastCommittedDoubleColon = inDoubleColon
		ruleRecipes = nil
		hasRecipe = false
		overridesPrior = false
		ruleLastLineIdx = -1
	}
	noteCondBranchRuleChange := func() {
		if len(condStack) == 0 {
			return
		}
		committedNow := false
		for idx := range condStack {
			f := &condStack[idx]
			if !f.anyBranchChanged && !f.entryCommitted && f.entryMode != makeRuleInactive && f.entryHasRecipe {
				if !committedNow {
					if f.entryDoubleColon || !f.entryOverridesPrior {
						recipes = append(recipes, f.entryRuleRecipes...)
					} else {
						recipes = slices.Clone(f.entryRuleRecipes)
					}
					lastCommittedRuleLineIdx = f.entryRuleLastLineIdx
					lastCommittedDoubleColon = f.entryDoubleColon
					committedNow = true
				}
				f.entryCommitted = true
			}
			f.curBranchChanged = true
			f.anyBranchChanged = true
		}
		if committedNow {
			// Current branch still held the pre-conditional rule; drop it so
			// the branch's new rule/end does not re-commit entryRuleRecipes.
			ruleRecipes = nil
			hasRecipe = false
			overridesPrior = false
			ruleLastLineIdx = -1
		}
	}
	foldCondBranch := func(frame *makeRuleCondFrame, mode makeRuleActiveMode, dc, ov bool) {
		if mode != makeRuleInactive {
			frame.anyBranchActive = true
			if mode != makeRuleUncondActive {
				frame.allBranchesActive = false
			}
			if ov {
				frame.anyBranchOverrides = true
			}
			if dc {
				frame.anyBranchDC = true
			} else {
				frame.anyBranchSingle = true
				frame.allBranchesDC = false
			}
		} else {
			frame.allBranchesActive = false
			frame.allBranchesDC = false
		}
	}
	finishCondBranch := func(frame *makeRuleCondFrame) {
		flushCurrentRecipe()
		if frame.curBranchChanged && activeMode != makeRuleInactive && hasRecipe {
			commitRule()
		}
		if hasRecipe {
			frame.anyBranchRecipe = true
		}
		foldCondBranch(frame, activeMode, inDoubleColon, overridesPrior)
	}
	handleCondLine := func(cond makefileCondKind, trimmed string) {
		vt.handleCondLine(trimmed)
		switch cond {
		case makeCondOpen:
			condStack = append(condStack, makeRuleCondFrame{
				entryMode:            activeMode,
				entryDoubleColon:     inDoubleColon,
				entryOverridesPrior:  overridesPrior,
				entryHasRecipe:       hasRecipe,
				entryRuleRecipes:     slices.Clone(ruleRecipes),
				entryRuleLastLineIdx: ruleLastLineIdx,
				allBranchesActive:    true,
				allBranchesDC:        true,
			})
		case makeCondElse:
			if len(condStack) == 0 {
				return
			}
			frame := &condStack[len(condStack)-1]
			finishCondBranch(frame)
			if isPlainMakeElse(trimmed) {
				frame.sawPlainElse = true
			}
			activeMode = frame.entryMode
			inDoubleColon = frame.entryDoubleColon
			frame.curBranchChanged = false
			if frame.entryCommitted {
				overridesPrior = false
				hasRecipe = false
				ruleRecipes = nil
				ruleLastLineIdx = -1
			} else {
				overridesPrior = frame.entryOverridesPrior
				hasRecipe = frame.entryHasRecipe
				ruleRecipes = slices.Clone(frame.entryRuleRecipes)
				ruleLastLineIdx = frame.entryRuleLastLineIdx
			}
		case makeCondClose:
			if len(condStack) == 0 {
				return
			}
			frame := condStack[len(condStack)-1]
			finishCondBranch(&frame)
			condStack = condStack[:len(condStack)-1]
			if !frame.anyBranchChanged {
				activeMode = frame.entryMode
				inDoubleColon = frame.entryDoubleColon
				overridesPrior = frame.entryOverridesPrior
				hasRecipe = frame.entryHasRecipe || frame.anyBranchRecipe
				ruleRecipes = frame.entryRuleRecipes
				ruleLastLineIdx = frame.entryRuleLastLineIdx
				return
			}
			if !frame.sawPlainElse {
				entryOv := frame.entryOverridesPrior && !frame.entryCommitted
				foldCondBranch(&frame, frame.entryMode, frame.entryDoubleColon, entryOv)
			}
			mixedColons := frame.anyBranchDC && frame.anyBranchSingle
			switch {
			case !frame.anyBranchActive:
				activeMode = makeRuleInactive
				inDoubleColon = false
				overridesPrior = false
			case frame.allBranchesActive && !mixedColons:
				activeMode = makeRuleUncondActive
				inDoubleColon = frame.allBranchesDC
				overridesPrior = frame.anyBranchOverrides
			default:
				activeMode = makeRuleCondActive
				inDoubleColon = frame.allBranchesDC && !frame.anyBranchSingle
				overridesPrior = frame.anyBranchOverrides
			}
			hasRecipe = false
			ruleRecipes = nil
			if len(condStack) > 0 {
				condStack[len(condStack)-1].curBranchChanged = true
				condStack[len(condStack)-1].anyBranchChanged = true
			}
		case makeCondNone:
		}
	}

	for lineIdx, line := range lines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if continuingRecipe {
			if activeMode != makeRuleInactive {
				ruleLastLineIdx = lineIdx
			}
			part := strings.TrimPrefix(line, "\t")
			if endsWithUnescapedBackslash(part) {
				currentRecipe.WriteString(part[:len(part)-1])
				continue
			}
			currentRecipe.WriteString(part)
			flushCurrentRecipe()
			continue
		}
		if continuingHeader {
			if inTargetHeaderCont {
				_, rawInline, inlineOK, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(line, headerContVarDepth, headerContInComment)
				headerContVarDepth = nextVarDepth
				headerContInComment = nextInComment
				if inlineOK {
					inlineCmd := strings.TrimSpace(rawInline)
					hasRecipe = true
					ruleLastLineIdx = lineIdx
					continuingHeader = false
					inTargetHeaderCont = false
					headerContVarDepth = 0
					headerContInComment = false
					isUncond := len(condStack) == 0 && activeMode == makeRuleUncondActive
					if endsWithUnescapedBackslash(inlineCmd) {
						currentRecipe.WriteString(inlineCmd[:len(inlineCmd)-1])
						currentRecipeUncond = isUncond
						continuingRecipe = true
					} else if inlineCmd != "" && isUncond {
						ruleRecipes = append(ruleRecipes, inlineCmd)
					}
					continue
				}
			}
			continuingHeader = endsWithUnescapedBackslash(line)
			if !continuingHeader {
				inTargetHeaderCont = false
				headerContVarDepth = 0
				headerContInComment = false
			}
			continue
		}
		if activeMode != makeRuleInactive {
			if strings.HasPrefix(line, "\t") {
				hasRecipe = true
				ruleLastLineIdx = lineIdx
				part := line[1:]
				isUncond := len(condStack) == 0 && activeMode == makeRuleUncondActive
				if endsWithUnescapedBackslash(part) {
					currentRecipe.WriteString(part[:len(part)-1])
					currentRecipeUncond = isUncond
					continuingRecipe = true
					continue
				}
				if cmd := strings.TrimSpace(part); cmd != "" && isUncond {
					ruleRecipes = append(ruleRecipes, cmd)
				}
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
				handleCondLine(cond, trimmed)
				continuingHeader = endsWithUnescapedBackslash(line)
				continue
			}
			noteCondBranchRuleChange()
			commitRule()
			activeMode = makeRuleInactive
			inDoubleColon = false
			overridesPrior = false
		}
		if strings.HasPrefix(line, "\t") && inAnyRule {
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
			handleCondLine(cond, trimmed)
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			inAnyRule = false
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			inAnyRule = false
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			inAnyRule = false
			continue
		}
		targets, doubleColon, inlineRecipe, hasInlineRecipe, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			inAnyRule = false
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		inAnyRule = true
		exactMatch := slices.Contains(targets, target)
		possibleOverrideMatch := false
		if !exactMatch {
			for _, rt := range targets {
				if !strings.Contains(rt, "$") {
					continue
				}
				cands, ov := expandMakeTargetCandidatesInEnvs(rt, vt.envs, vt.overflow, &vt.steps)
				if ov {
					possibleOverrideMatch = true
					break
				}
				for _, c := range cands {
					if c == target || (hasUnescapedMakeVarRef(c) && makeUnresolvedTargetCanMatch(c, target)) {
						possibleOverrideMatch = true
						break
					}
				}
				if possibleOverrideMatch {
					break
				}
				for _, env := range vt.envs {
					cliPat := makeCommandLineOverridablePattern(rt, env)
					if hasUnescapedMakeVarRef(cliPat) && makeUnresolvedTargetCanMatch(cliPat, target) {
						possibleOverrideMatch = true
						break
					}
				}
				if possibleOverrideMatch {
					break
				}
			}
		}
		if !exactMatch && !possibleOverrideMatch {
			if hasInlineRecipe {
				continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
			} else if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		noteCondBranchRuleChange()
		if lastCommittedRuleLineIdx >= 0 && doubleColon != lastCommittedDoubleColon {
			mixedColonConflict = true
			recipes = nil
		}
		if exactMatch {
			found = true
			activeMode = makeRuleUncondActive
			if doubleColon {
				sawDoubleColonRule = true
			} else {
				sawSingleColonRule = true
			}
		} else {
			activeMode = makeRuleCondActive
		}
		inDoubleColon = doubleColon
		overridesPrior = !doubleColon
		ruleRecipes = nil
		hasRecipe = hasInlineRecipe
		ruleLastLineIdx = lineIdx
		if hasInlineRecipe {
			isUncond := len(condStack) == 0 && activeMode == makeRuleUncondActive
			if endsWithUnescapedBackslash(inlineRecipe) {
				currentRecipe.WriteString(inlineRecipe[:len(inlineRecipe)-1])
				currentRecipeUncond = isUncond
				continuingRecipe = true
			} else if inlineRecipe != "" && isUncond {
				ruleRecipes = append(ruleRecipes, inlineRecipe)
			}
		} else if endsWithUnescapedBackslash(line) {
			continuingHeader = true
			inTargetHeaderCont = true
			headerContVarDepth = rhsVarDepth
			headerContInComment = rhsInComment
		}
	}
	if activeMode != makeRuleInactive {
		commitRule()
	}
	if mixedColonConflict {
		return nil, found
	}
	afterLineIdx := lastCommittedRuleLineIdx
	if lastCommittedDoubleColon || len(recipes) == 0 {
		afterLineIdx = -1
	}
	if makefileEvaluatedDefineOverridesTargetAfter(makefileText, target, afterLineIdx, sawSingleColonRule, sawDoubleColonRule) {
		return nil, found
	}
	return recipes, found
}

// stripMakeRecipePrefixes strips leading `@` and `+` recipe prefixes from a
// logical Make command and reports ignoresErrors=true if a `-` prefix is seen.
func stripMakeRecipePrefixes(cmd string) (string, bool) {
	s := strings.TrimLeft(cmd, " \t")
	ignoresErrors := false
	for len(s) > 0 {
		switch s[0] {
		case '@', '+':
			s = strings.TrimLeft(s[1:], " \t")
		case '-':
			ignoresErrors = true
			s = strings.TrimLeft(s[1:], " \t")
		default:
			return s, ignoresErrors
		}
	}
	return s, ignoresErrors
}

type shellSimpleCommand struct {
	cmd    string
	prevOp string
	nextOp string
}

func stripMakeVarModifiers(s string) string {
	for {
		changed := false
		for _, kw := range []string{"export", "override", "private"} {
			if strings.HasPrefix(s, kw) && len(s) > len(kw) && (s[len(kw)] == ' ' || s[len(kw)] == '\t') {
				s = strings.TrimLeft(s[len(kw):], " \t")
				changed = true
				break
			}
		}
		if !changed {
			return s
		}
	}
}

func makeVarHasModifier(s, targetMod string) bool {
	s = strings.TrimSpace(s)
	for {
		matched := false
		for _, kw := range []string{"export", "override", "private"} {
			if strings.HasPrefix(s, kw) && len(s) > len(kw) && (s[len(kw)] == ' ' || s[len(kw)] == '\t') {
				if kw == targetMod {
					return true
				}
				s = strings.TrimLeft(s[len(kw):], " \t")
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
}

func makeVarHasPrivateModifier(s string) bool {
	return makeVarHasModifier(s, "private")
}

func makeVarHasOverrideModifier(s string) bool {
	return makeVarHasModifier(s, "override")
}

func isMakeAssignOpPrefix(s string) bool {
	return strings.HasPrefix(s, "=") || strings.HasPrefix(s, ":=") ||
		strings.HasPrefix(s, "::=") || strings.HasPrefix(s, ":::=") ||
		strings.HasPrefix(s, "?=") || strings.HasPrefix(s, "+=") ||
		strings.HasPrefix(s, "!=")
}

func isMakeGOFLAGSAssignment(s string) bool {
	s = stripMakeVarModifiers(strings.TrimSpace(s))
	if strings.HasPrefix(s, "define") && len(s) > len("define") && (s[len("define")] == ' ' || s[len("define")] == '\t') {
		rest := strings.TrimLeft(s[len("define"):], " \t")
		if strings.HasPrefix(rest, "GOFLAGS") {
			after := strings.TrimLeft(rest[len("GOFLAGS"):], " \t")
			if after == "" || isMakeAssignOpPrefix(after) {
				return true
			}
		}
	}
	if strings.HasPrefix(s, "GOFLAGS") {
		rest := strings.TrimLeft(s[len("GOFLAGS"):], " \t")
		if isMakeAssignOpPrefix(rest) {
			return true
		}
	}
	return false
}

// unescapeMakePercent unescapes GNU Make `\%` and `\\` sequences in a target
// or pattern-specific variable pattern.
func unescapeMakePercent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '%' || s[i+1] == '\\') {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// makeTargetOrPatternMatches reports whether a GNU Make target or pattern token
// (e.g. `test`, `%`, `%test`, `%-test`, `t%st`) matches target. Per GNU Make
// §10.5.4, `%` matches any nonempty stem. Patterns containing Make variable
// expansions (`$(...)`, `${...}`, or `$x`) fail closed.
func makeTargetOrPatternMatches(pattern, target string) bool {
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '$' {
			if i+1 < len(pattern) && pattern[i+1] == '$' {
				i++
				continue
			}
			return true
		}
	}
	pctIdx := -1
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
			continue
		}
		if pattern[i] == '%' {
			pctIdx = i
			break
		}
	}
	if pctIdx < 0 {
		return unescapeMakePercent(pattern) == target
	}
	prefix := unescapeMakePercent(pattern[:pctIdx])
	suffix := unescapeMakePercent(pattern[pctIdx+1:])
	return len(target) > len(prefix)+len(suffix) &&
		strings.HasPrefix(target, prefix) &&
		strings.HasSuffix(target, suffix)
}

func stripUnescapedMakeComment(line string) string {
	varDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if c == '$' && i+1 < len(line) {
			if line[i+1] == '$' {
				i++
				continue
			}
			if line[i+1] == '(' || line[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func findUnescapedMakeColon(line string) int {
	varDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if c == '$' && i+1 < len(line) {
			if line[i+1] == '$' {
				i++
				continue
			}
			if line[i+1] == '(' || line[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			return -1
		}
		if c == ':' {
			return i
		}
	}
	return -1
}

// makefileLogicalNonRecipeLines returns logical non-recipe lines from
// makefileText with backslash-newline continuations joined and `# comment \`
// continuations and tab-indented recipe blocks skipped.
func makefileLogicalNonRecipeLines(makefileText string) []string {
	lines := strings.Split(docsNormalizeEOL(makefileText), "\n")
	var out []string
	var cur strings.Builder
	inRecipeCont := false
	inCommentCont := false
	inLogicalCont := false

	for _, line := range lines {
		if inRecipeCont {
			part := strings.TrimPrefix(line, "\t")
			inRecipeCont = endsWithUnescapedBackslash(part)
			continue
		}
		if inCommentCont {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if inLogicalCont {
			part := strings.TrimLeft(line, " \t")
			if endsWithUnescapedBackslash(part) {
				cur.WriteByte(' ')
				cur.WriteString(strings.TrimRight(part[:len(part)-1], " \t"))
				continue
			}
			cur.WriteByte(' ')
			cur.WriteString(part)
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
			inLogicalCont = false
			continue
		}
		if strings.HasPrefix(line, "\t") {
			inRecipeCont = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if endsWithUnescapedBackslash(line) {
			cur.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
			inLogicalCont = true
			continue
		}
		out = append(out, trimmed)
	}
	if inLogicalCont && cur.Len() > 0 {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}

func parseMakefileRulePrereqs(line string) ([]string, []string, bool) {
	targets, _, _, _, ok := parseMakefileTargetHeader(line)
	if !ok {
		return nil, nil, false
	}
	colonIdx := findUnescapedMakeColon(line)
	if colonIdx <= 0 {
		return nil, nil, false
	}
	rhs := line[colonIdx+1:]
	rhs = strings.TrimPrefix(rhs, ":")
	varDepth := 0
	for i := 0; i < len(rhs); i++ {
		c := rhs[i]
		if c == '\\' && i+1 < len(rhs) {
			i++
			continue
		}
		if c == '$' && i+1 < len(rhs) {
			if rhs[i+1] == '$' {
				i++
				continue
			}
			if rhs[i+1] == '(' || rhs[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' || c == ';' {
			rhs = rhs[:i]
			break
		}
	}
	var prereqs []string
	for _, tok := range splitMakeWords(rhs) {
		if tok == "|" {
			continue
		}
		prereqs = append(prereqs, tok)
	}
	return targets, prereqs, true
}

// parseMakeGlobalVarAssign parses a global GNU Make variable assignment
// (`VAR = val`, `VAR := val`, `VAR ::= val`, `VAR :::= val`, `VAR ?= val`,
// `VAR += val`, `VAR != cmd`, with optional leading `export`/`override`/
// `private` modifiers) and reports whether `override` was present.
// Target-specific assignments (`target: VAR = val`) return ok=false.
func parseMakeGlobalVarAssign(line string) (name, op, val string, isOverride, ok bool) {
	clean := stripUnescapedMakeComment(line)
	isOverride = makeVarHasOverrideModifier(clean)
	s := stripMakeVarModifiers(clean)
	if s == "" {
		return "", "", "", false, false
	}
	nameEnd := 0
	for nameEnd < len(s) {
		c := s[nameEnd]
		if c == ' ' || c == '\t' || c == '=' || c == ':' || c == '?' || c == '+' || c == '!' || c == '#' || c == '$' {
			break
		}
		nameEnd++
	}
	if nameEnd == 0 {
		return "", "", "", false, false
	}
	name = s[:nameEnd]
	rest := strings.TrimLeft(s[nameEnd:], " \t")
	for _, candidate := range []string{":::=", "::=", ":=", "?=", "+=", "!=", "="} {
		if after, found := strings.CutPrefix(rest, candidate); found {
			return name, candidate, strings.TrimSpace(after), isOverride, true
		}
	}
	return "", "", "", false, false
}

type makeVarState struct {
	val        string
	cliPattern string
	simple     bool
	unresolved bool
	overflow   bool
	override   bool
	cliCleared bool
}

type makeVarEnv map[string]makeVarState

const (
	maxMakeCandidateDepth      = 8
	maxMakeCandidates          = 64
	makeTargetOverflowSentinel = "\x00make_target_overflow"
)

func cloneMakeVarEnvs(envs []makeVarEnv) []makeVarEnv {
	out := make([]makeVarEnv, len(envs))
	for i, e := range envs {
		out[i] = maps.Clone(e)
	}
	return out
}

func makeVarEnvEqual(a, b makeVarEnv) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va != vb {
			return false
		}
	}
	return true
}

func appendUniqueMakeVarEnv(envs []makeVarEnv, candidate makeVarEnv, steps *int) ([]makeVarEnv, bool) {
	if steps != nil {
		*steps++
	}
	for _, existing := range envs {
		if makeVarEnvEqual(existing, candidate) {
			return envs, false
		}
	}
	if len(envs) >= maxMakeCandidates {
		return envs, true
	}
	return append(envs, candidate), false
}

// expandMakeVarsChecked recursively expands simple Make variable references
// (`$(VAR)`, `${VAR}`, `$X`, skipping escaped `$$`) within a single branch
// environment. When useUnresolvedDefaults is true, `?=` variables that retained
// a default value (`st.unresolved && st.val != ""`) are expanded using that
// default so default target names (e.g. `integration-smoke` from `SUITE ?= smoke`)
// are also discovered alongside the unresolved token.
func expandMakeVarsChecked(s string, vars makeVarEnv, depth int, useUnresolvedDefaults bool) (exp string, hasUnresolved, hasOverflow bool) {
	if depth > 16 {
		return s, true, false
	}
	var b strings.Builder
	expandRef := func(key, raw string) {
		st, ok := vars[key]
		if !ok {
			b.WriteString(raw)
			hasUnresolved = true
			return
		}
		if st.overflow {
			hasOverflow = true
		}
		if st.unresolved {
			if useUnresolvedDefaults && st.val != "" {
				subExp, subU, subOv := expandMakeVarsChecked(st.val, vars, depth+1, useUnresolvedDefaults)
				b.WriteString(subExp)
				hasUnresolved = hasUnresolved || subU
				hasOverflow = hasOverflow || subOv
				return
			}
			b.WriteString(raw)
			hasUnresolved = true
			return
		}
		if st.simple {
			b.WriteString(st.val)
			return
		}
		subExp, subU, subOv := expandMakeVarsChecked(st.val, vars, depth+1, useUnresolvedDefaults)
		b.WriteString(subExp)
		hasUnresolved = hasUnresolved || subU
		hasOverflow = hasOverflow || subOv
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			b.WriteByte('$')
			continue
		}
		next := s[i+1]
		if next == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(s) && nest > 0 {
				if s[j] == next {
					nest++
				} else if s[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				b.WriteString(s[i:])
				return b.String(), true, hasOverflow
			}
			expr := s[i+2 : j]
			if expr == "" || strings.ContainsAny(expr, " \t,:$") {
				if evalRes, evalOK := evalPureMakeWordFunc(expr, vars, depth+1, useUnresolvedDefaults); evalOK {
					b.WriteString(evalRes)
				} else {
					b.WriteString(s[i : j+1])
					hasUnresolved = true
				}
			} else {
				expandRef(expr, s[i:j+1])
			}
			i = j
			continue
		}
		if next == ' ' || next == '\t' {
			b.WriteByte('$')
			continue
		}
		expandRef(string(next), s[i:i+2])
		i++
	}
	return b.String(), hasUnresolved, hasOverflow
}

// evalPureMakeWordFunc evaluates pure, side-effect-free GNU Make word
// functions (`addprefix`, `addsuffix`, `filter`, `filter-out`, `strip`) when
// all arguments expand cleanly against vars without unresolved variables or
// overflow.
func evalPureMakeWordFunc(expr string, vars makeVarEnv, depth int, useUnresolvedDefaults bool) (string, bool) {
	if depth > 12 {
		return "", false
	}
	trimmed := strings.TrimLeft(expr, " \t")
	head := makeExprHeadToken(trimmed)
	if len(head) >= len(trimmed) || (trimmed[len(head)] != ' ' && trimmed[len(head)] != '\t') {
		return "", false
	}
	rest := strings.TrimLeft(trimmed[len(head):], " \t")
	expandArg := func(raw string) (string, bool) {
		exp, u, ov := expandMakeVarsChecked(raw, vars, depth+1, useUnresolvedDefaults)
		if u || ov {
			return "", false
		}
		return exp, true
	}
	switch head {
	case "strip":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return strings.Join(strings.Fields(val), " "), true
	case "addprefix", "addsuffix":
		parts := splitMakeTopLevelCommas(rest)
		if len(parts) != 2 {
			return "", false
		}
		affix, ok1 := expandArg(parts[0])
		list, ok2 := expandArg(parts[1])
		if !ok1 || !ok2 {
			return "", false
		}
		words := strings.Fields(list)
		out := make([]string, len(words))
		for idx, w := range words {
			if head == "addprefix" {
				out[idx] = affix + w
			} else {
				out[idx] = w + affix
			}
		}
		return strings.Join(out, " "), true
	case "filter", "filter-out":
		parts := splitMakeTopLevelCommas(rest)
		if len(parts) != 2 {
			return "", false
		}
		patsStr, ok1 := expandArg(parts[0])
		listStr, ok2 := expandArg(parts[1])
		if !ok1 || !ok2 {
			return "", false
		}
		pats := strings.Fields(patsStr)
		var out []string
		for _, w := range strings.Fields(listStr) {
			matched := false
			for _, p := range pats {
				if makeTargetOrPatternMatches(p, w) {
					matched = true
					break
				}
			}
			if (head == "filter" && matched) || (head == "filter-out" && !matched) {
				out = append(out, w)
			}
		}
		return strings.Join(out, " "), true
	default:
		return "", false
	}
}

// expandMakeTargetCandidatesInEnvs expands rawTgt across each consistent branch
// environment in envs (keeping correlated variables like OS and ARCH paired
// within each branch rather than taking an unrelated Cartesian product). It
// propagates overflow=true whenever any referenced variable or candidate set
// exceeds maxMakeCandidates so callers fail closed.
func expandMakeTargetCandidatesInEnvs(rawTgt string, envs []makeVarEnv, globalOverflow bool, steps *int) ([]string, bool) {
	if !strings.Contains(rawTgt, "$") {
		return strings.Fields(rawTgt), false
	}
	var out []string
	overflow := globalOverflow
	addField := func(f string) {
		if f == "" || slices.Contains(out, f) {
			return
		}
		if len(out) >= maxMakeCandidates {
			overflow = true
			return
		}
		out = append(out, f)
	}
	for _, env := range envs {
		if steps != nil {
			*steps++
		}
		exp, u, ov := expandMakeVarsChecked(rawTgt, env, 0, false)
		if ov {
			overflow = true
		}
		if !u {
			for _, f := range strings.Fields(exp) {
				addField(f)
			}
			continue
		}
		addField(rawTgt)
		// Also emit any concrete default expansion (e.g. from `SUITE ?= smoke`)
		// alongside rawTgt so both default and environment-overridden target
		// names are checked.
		defExp, defU, defOv := expandMakeVarsChecked(rawTgt, env, 0, true)
		if defOv {
			overflow = true
		}
		if !defU {
			for _, f := range strings.Fields(defExp) {
				addField(f)
			}
		}
	}
	if len(out) == 0 {
		out = []string{rawTgt}
	}
	return out, overflow
}

func joinMakeSpace(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + " " + b
	}
}

func isMakeEndefLine(line string) bool {
	return stripUnescapedMakeComment(line) == "endef"
}

func parseMakeDefineHeader(line string) (name string, isOverride, ok bool) {
	name, _, isOverride, ok = parseMakeDefineHeaderWithOp(line)
	return name, isOverride, ok
}

// parseMakeDefineHeaderWithOp parses a GNU Make `define NAME [op]` header
// (with optional leading `export`/`override`/`private` modifiers) and returns
// the variable name, assignment operator (`=`, `:=`, `::=`, `:::=`, `?=`, `+=`,
// `!=`; defaulting to `=` when omitted), whether `override` was present, and ok.
func parseMakeDefineHeaderWithOp(line string) (name, op string, isOverride, ok bool) {
	clean := stripUnescapedMakeComment(line)
	isOverride = makeVarHasOverrideModifier(clean)
	s := stripMakeVarModifiers(clean)
	if !strings.HasPrefix(s, "define") || len(s) <= len("define") || (s[len("define")] != ' ' && s[len("define")] != '\t') {
		return "", "", false, false
	}
	rest := strings.TrimLeft(s[len("define"):], " \t")
	nameEnd := 0
	varDepth := 0
	for nameEnd < len(rest) {
		c := rest[nameEnd]
		if c == '$' && nameEnd+1 < len(rest) {
			if rest[nameEnd+1] == '$' {
				nameEnd += 2
				continue
			}
			if rest[nameEnd+1] == '(' || rest[nameEnd+1] == '{' {
				varDepth++
				nameEnd += 2
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			nameEnd++
			continue
		}
		if c == ' ' || c == '\t' || c == '=' || c == ':' || c == '?' || c == '+' || c == '!' || c == '#' {
			break
		}
		nameEnd++
	}
	if nameEnd == 0 {
		return "", "", false, false
	}
	afterName := strings.TrimLeft(rest[nameEnd:], " \t")
	op = "="
	for _, cand := range []string{":::=", "::=", ":=", "?=", "+=", "!=", "="} {
		if strings.HasPrefix(afterName, cand) {
			op = cand
			break
		}
	}
	return rest[:nameEnd], op, isOverride, true
}

func parseMakeUndefine(line string) (name string, isOverride, ok bool) {
	clean := stripUnescapedMakeComment(line)
	isOverride = makeVarHasOverrideModifier(clean)
	s := stripMakeVarModifiers(clean)
	if !strings.HasPrefix(s, "undefine") || len(s) <= len("undefine") || (s[len("undefine")] != ' ' && s[len("undefine")] != '\t') {
		return "", false, false
	}
	rest := strings.TrimSpace(s[len("undefine"):])
	if rest == "" || strings.ContainsAny(rest, " \t=:") {
		return "", false, false
	}
	return rest, isOverride, true
}

// hasSecondExpansionVarRef reports whether rawPr contains a GNU Make
// secondary-expansion variable reference (`$$(...)`, `$${...}`, or `$$x`).
func hasSecondExpansionVarRef(rawPr string) bool {
	for i := 0; i+2 < len(rawPr); i++ {
		if rawPr[i] == '$' && rawPr[i+1] == '$' {
			next := rawPr[i+2]
			if next != '$' && next != ' ' && next != '\t' {
				return true
			}
			i++
		}
	}
	return false
}

// hasUnescapedMakeVarRef reports whether s contains an unescaped Make variable
// reference (`$(...)`, `${...}`, or `$x`, skipping `$$`). Under
// `.SECONDEXPANSION:`, any such reference remaining in the first-expansion
// result of a prerequisite (including one produced by expanding a variable
// whose value was `$$(TARGET)`) is expanded during GNU Make's second pass.
func hasUnescapedMakeVarRef(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		next := s[i+1]
		if next == '$' {
			i++
			continue
		}
		if next != ' ' && next != '\t' {
			return true
		}
	}
	return false
}

// expandMakeVars recursively expands simple Make variable references (`$(VAR)`,
// `${VAR}`, `$X`, skipping escaped `$$`) using vars. It reports
// hasUnresolved=true if any reference is undefined, marked unresolved (e.g.
// shell `!=`, `?=` env-overridable default, or `define`), cyclic/too deep, or
// uses a Make function / computed name / substitution reference.
func expandMakeVars(s string, vars makeVarEnv, depth int) (string, bool) {
	exp, u, _ := expandMakeVarsChecked(s, vars, depth, false)
	return exp, u
}

type makeVarCondFrame struct {
	entryEnvs     []makeVarEnv
	completedEnvs []makeVarEnv
	modifiedVars  map[string]bool
	sawPlainElse  bool
}

// makeVarTracker maintains bounded sets of consistent per-branch GNU Make
// variable environments across `ifeq`/`else ifeq`/`else`/`endif` blocks so
// correlated assignments (e.g. `OS := darwin; ARCH := arm64` vs
// `OS := linux; ARCH := amd64`) stay paired without inventing cross-branch
// combinations, while capping state at maxMakeCandidates (64) and marking
// overflowing variables fail-closed.
type makeVarTracker struct {
	envs      []makeVarEnv
	condStack []makeVarCondFrame
	overflow  bool
	steps     int
}

func newMakeVarTracker() *makeVarTracker {
	return &makeVarTracker{envs: []makeVarEnv{{}}}
}

func (vt *makeVarTracker) markModifiedVar(name string) {
	if name == "" {
		return
	}
	for i := range vt.condStack {
		if vt.condStack[i].modifiedVars == nil {
			vt.condStack[i].modifiedVars = map[string]bool{}
		}
		vt.condStack[i].modifiedVars[name] = true
	}
}

func (vt *makeVarTracker) mergeEnvsBounded(raw []makeVarEnv, modifiedVars map[string]bool) []makeVarEnv {
	var merged []makeVarEnv
	exceeded := false
	for _, e := range raw {
		var ov bool
		merged, ov = appendUniqueMakeVarEnv(merged, e, &vt.steps)
		if ov {
			exceeded = true
			break
		}
	}
	if !exceeded {
		if len(merged) == 0 {
			return []makeVarEnv{{}}
		}
		return merged
	}
	// Collapse variables mutated inside the overflowing conditional block to
	// `{unresolved: true, overflow: true}` and re-deduplicate so subsequent
	// unrelated conditionals stay bounded and correlated.
	if len(modifiedVars) > 0 {
		collapsed := make([]makeVarEnv, 0, min(len(raw), maxMakeCandidates))
		stillExceeded := false
		for _, e := range raw {
			ce := maps.Clone(e)
			for v := range modifiedVars {
				prev := ce[v]
				ce[v] = makeVarState{
					unresolved: true,
					overflow:   true,
					override:   prev.override,
				}
			}
			var ov bool
			collapsed, ov = appendUniqueMakeVarEnv(collapsed, ce, &vt.steps)
			if ov {
				stillExceeded = true
				break
			}
		}
		if stillExceeded {
			vt.overflow = true
		}
		if len(collapsed) == 0 {
			return []makeVarEnv{{}}
		}
		return collapsed
	}
	vt.overflow = true
	return merged
}

func (vt *makeVarTracker) handleCondLine(trimmedLine string) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		vt.condStack = append(vt.condStack, makeVarCondFrame{
			entryEnvs:    cloneMakeVarEnvs(vt.envs),
			modifiedVars: map[string]bool{},
		})
	case makeCondElse:
		if len(vt.condStack) == 0 {
			return true
		}
		frame := &vt.condStack[len(vt.condStack)-1]
		frame.completedEnvs = append(frame.completedEnvs, vt.envs...)
		if isPlainMakeElse(trimmedLine) {
			frame.sawPlainElse = true
		}
		vt.envs = cloneMakeVarEnvs(frame.entryEnvs)
	case makeCondClose:
		if len(vt.condStack) == 0 {
			return true
		}
		frame := vt.condStack[len(vt.condStack)-1]
		vt.condStack = vt.condStack[:len(vt.condStack)-1]
		all := make([]makeVarEnv, 0, len(frame.completedEnvs)+len(vt.envs)+len(frame.entryEnvs))
		all = append(all, frame.completedEnvs...)
		all = append(all, vt.envs...)
		if !frame.sawPlainElse {
			all = append(all, frame.entryEnvs...)
		}
		vt.envs = vt.mergeEnvsBounded(all, frame.modifiedVars)
	case makeCondNone:
	}
	return true
}

func (vt *makeVarTracker) handleDefineHeader(line string) (defName string, cands []string, overflow bool, ok bool) {
	defName, _, cands, overflow, ok = vt.handleDefineHeaderWithOp(line)
	return defName, cands, overflow, ok
}

func (vt *makeVarTracker) handleDefineHeaderWithOp(line string) (defName, op string, cands []string, overflow bool, ok bool) {
	defName, op, isOverride, ok := parseMakeDefineHeaderWithOp(line)
	if !ok {
		return "", "", nil, false, false
	}
	cands, overflow = expandMakeTargetCandidatesInEnvs(defName, vt.envs, vt.overflow, &vt.steps)
	isSimpleOp := op == ":=" || op == "::=" || op == ":::="
	for _, env := range vt.envs {
		vt.steps++
		expName, u, ov := expandMakeVarsChecked(defName, env, 0, false)
		if ov {
			overflow = true
		}
		if u {
			continue
		}
		resolved := strings.TrimSpace(expName)
		if resolved == "" {
			continue
		}
		prev, exists := env[resolved]
		if op == "?=" && exists && (!prev.cliCleared || prev.val != "" || prev.unresolved) {
			continue
		}
		if !prev.override || isOverride {
			simple := isSimpleOp || (op == "+=" && exists && prev.simple)
			env[resolved] = makeVarState{
				simple:     simple,
				unresolved: true,
				overflow:   prev.overflow,
				override:   prev.override || isOverride,
				cliCleared: prev.cliCleared,
			}
			vt.markModifiedVar(resolved)
		}
	}
	return defName, op, cands, overflow, true
}

func (vt *makeVarTracker) handleUndefine(line string) bool {
	undefName, isOverride, ok := parseMakeUndefine(line)
	if !ok {
		return false
	}
	for _, env := range vt.envs {
		vt.steps++
		resolvedName := undefName
		if strings.Contains(undefName, "$") {
			expName, unresolvedName := expandMakeVars(undefName, env, 0)
			if !unresolvedName {
				resolvedName = strings.TrimSpace(expName)
			} else {
				resolvedName = ""
			}
		}
		if resolvedName == "" {
			continue
		}
		prev, exists := env[resolvedName]
		// Per GNU Make §6.9, plain `undefine` cannot undefine an
		// `override` variable, while `override undefine` clears it
		// (including any command-line definition of that variable, so
		// subsequent plain Makefile assignments are no longer shadowed
		// by `make VAR=...`).
		if !exists || !prev.override || isOverride {
			if isOverride {
				env[resolvedName] = makeVarState{val: "", simple: true, cliCleared: true}
			} else {
				delete(env, resolvedName)
			}
			vt.markModifiedVar(resolvedName)
		}
	}
	return true
}

func (vt *makeVarTracker) handleGlobalVarAssign(line string) bool {
	name, op, val, isOverride, ok := parseMakeGlobalVarAssign(line)
	if !ok {
		return false
	}
	vt.markModifiedVar(name)
	for _, env := range vt.envs {
		vt.steps++
		prev, exists := env[name]
		// Per GNU Make §6.7, non-override assignments cannot modify a
		// variable previously set with an unconditional `override`.
		if exists && prev.override && !isOverride {
			continue
		}
		definiteOverride := prev.override || isOverride
		cliCleared := prev.cliCleared
		switch op {
		case "!=":
			env[name] = makeVarState{unresolved: true, overflow: prev.overflow, override: definiteOverride, cliCleared: cliCleared}
		case ":=", "::=", ":::=":
			exp, u, ov := expandMakeVarsChecked(val, env, 0, false)
			cliPat := ""
			if cliExp := makeCommandLineOverridablePattern(val, env); strings.Contains(cliExp, "$") {
				cliPat = cliExp
			}
			env[name] = makeVarState{val: exp, cliPattern: cliPat, simple: true, unresolved: u, overflow: ov, override: definiteOverride, cliCleared: cliCleared}
		case "=":
			env[name] = makeVarState{val: val, simple: false, unresolved: false, override: definiteOverride, cliCleared: cliCleared}
		case "?=":
			// Per GNU Make §6.5, `?=` assigns only if the variable is undefined
			// in both the Makefile and the external environment. Mark unresolved
			// while retaining val as the default candidate so both default and
			// environment-overridden target names are covered.
			if !exists || (prev.cliCleared && prev.val == "" && !prev.unresolved) {
				env[name] = makeVarState{val: val, simple: false, unresolved: true, override: isOverride, cliCleared: cliCleared}
			}
		case "+=":
			switch {
			case !exists:
				env[name] = makeVarState{val: val, simple: false, unresolved: false, override: isOverride, cliCleared: cliCleared}
			case prev.unresolved:
				if prev.overflow {
					env[name] = makeVarState{unresolved: true, overflow: true, override: definiteOverride, cliCleared: cliCleared}
				} else {
					_, _, ov := expandMakeVarsChecked(val, env, 0, false)
					env[name] = makeVarState{val: joinMakeSpace(prev.val, val), unresolved: true, overflow: ov, override: definiteOverride, cliCleared: cliCleared}
				}
			case prev.simple:
				exp, u, ov := expandMakeVarsChecked(val, env, 0, false)
				cliPat := prev.cliPattern
				if addCLI := makeCommandLineOverridablePattern(val, env); strings.Contains(addCLI, "$") || cliPat != "" {
					base := cliPat
					if base == "" {
						base = prev.val
					}
					cliPat = joinMakeSpace(base, addCLI)
				}
				env[name] = makeVarState{val: joinMakeSpace(prev.val, exp), cliPattern: cliPat, simple: true, unresolved: u, overflow: prev.overflow || ov, override: definiteOverride, cliCleared: cliCleared}
			default:
				env[name] = makeVarState{val: joinMakeSpace(prev.val, val), simple: false, unresolved: false, override: definiteOverride, cliCleared: cliCleared}
			}
		default:
			exp, u, ov := expandMakeVarsChecked(val, env, 0, false)
			env[name] = makeVarState{val: exp, simple: true, unresolved: u, overflow: ov, override: definiteOverride, cliCleared: cliCleared}
		}
	}
	return true
}

type makefileTargetRecipeEntry struct {
	targets    []string
	unresolved bool
	overflow   bool
	recipeLine string
}

// makefileJoinNonRecipeContinuations joins GNU Make backslash-continued
// non-recipe lines (outside `define...endef` bodies and outside open rule
// tabbed recipes) into single logical lines while preserving tabbed recipe
// lines, recipe backslash continuations, `# comment \` swallowing, and
// `define...endef` raw bodies verbatim.
func makefileJoinNonRecipeContinuations(makefileText string) []string {
	rawLines := strings.Split(docsNormalizeEOL(makefileText), "\n")
	out := make([]string, 0, len(rawLines))
	defineDepth := 0
	inAnyRule := false
	inRecipeCont := false
	inCommentCont := false
	inLogicalCont := false
	var logicalBuf strings.Builder

	flushLogical := func() {
		if !inLogicalCont {
			return
		}
		joined := logicalBuf.String()
		logicalBuf.Reset()
		inLogicalCont = false
		if classifyMakefileConditionalLine(strings.TrimSpace(joined)) == makeCondNone {
			if _, _, _, _, _, _, ok := parseMakefileTargetHeaderWithState(joined); ok {
				inAnyRule = true
			} else {
				inAnyRule = false
			}
		}
		out = append(out, joined)
	}

	for _, line := range rawLines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			out = append(out, line)
			continue
		}
		if inRecipeCont {
			out = append(out, line)
			part := strings.TrimPrefix(line, "\t")
			inRecipeCont = endsWithUnescapedBackslash(part)
			continue
		}
		if inCommentCont {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if inLogicalCont {
			part := strings.TrimLeft(line, " \t")
			candidate := logicalBuf.String() + " " + part
			if _, _, inlineRecipe, hasInline, _, _, isHdr := parseMakefileTargetHeaderWithState(candidate); isHdr && hasInline {
				// Inline `;` recipe reached on a genuine rule-header
				// continuation line: emit joined line and hand any trailing `\`
				// to recipe continuation mode.
				logicalBuf.Reset()
				inLogicalCont = false
				inAnyRule = true
				out = append(out, candidate)
				inRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
				continue
			}
			if endsWithUnescapedBackslash(part) {
				logicalBuf.WriteByte(' ')
				logicalBuf.WriteString(strings.TrimRight(part[:len(part)-1], " \t"))
				continue
			}
			logicalBuf.WriteByte(' ')
			logicalBuf.WriteString(part)
			flushLogical()
			continue
		}
		if strings.HasPrefix(line, "\t") && inAnyRule {
			out = append(out, line)
			inRecipeCont = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			out = append(out, line)
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if classifyMakefileConditionalLine(trimmed) != makeCondNone {
			if endsWithUnescapedBackslash(line) {
				logicalBuf.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
				inLogicalCont = true
				continue
			}
			out = append(out, line)
			continue
		}
		if _, _, ok := parseMakeDefineHeader(line); ok {
			inAnyRule = false
			defineDepth = 1
			out = append(out, line)
			continue
		}
		_, _, inlineRecipe, hasInlineRecipe, _, _, isHeader := parseMakefileTargetHeaderWithState(line)
		if isHeader && hasInlineRecipe {
			inAnyRule = true
			out = append(out, line)
			inRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
			continue
		}
		if endsWithUnescapedBackslash(line) {
			logicalBuf.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
			inLogicalCont = true
			continue
		}
		if isHeader {
			inAnyRule = true
		} else {
			inAnyRule = false
		}
		out = append(out, line)
	}
	flushLogical()
	return out
}

// extractMakefileRecipeLinesByTarget extracts all logical recipe lines (tabbed
// and inline `;`) outside `define...endef` blocks, annotated with their rule's
// expanded target names (accumulating targets across conditional `ifeq`/`else`
// header branches that share a trailing recipe), so recipe-time Make
// `$(eval ...)` / `$(call ...)` expansions cannot hide GOFLAGS or target
// overrides.
func extractMakefileRecipeLinesByTarget(makefileText string, steps *int) []makefileTargetRecipeEntry {
	lines := makefileJoinNonRecipeContinuations(makefileText)
	var out []makefileTargetRecipeEntry
	vt := newMakeVarTracker()
	defineDepth := 0
	condDepth := 0
	inAnyRule := false
	sawRecipeSinceHeader := false
	continuingRecipe := false
	var curRecipe strings.Builder
	var curTargets []string
	curUnresolved := false
	curOverflow := false

	emitRecipe := func(cmd string) {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return
		}
		sawRecipeSinceHeader = true
		out = append(out, makefileTargetRecipeEntry{
			targets:    slices.Clone(curTargets),
			unresolved: curUnresolved,
			overflow:   curOverflow,
			recipeLine: cmd,
		})
	}
	flushRecipe := func() {
		if curRecipe.Len() > 0 {
			emitRecipe(curRecipe.String())
			curRecipe.Reset()
		}
		continuingRecipe = false
	}

	for _, line := range lines {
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
			if endsWithUnescapedBackslash(part) {
				curRecipe.WriteString(part[:len(part)-1])
				continue
			}
			curRecipe.WriteString(part)
			flushRecipe()
			continue
		}
		if strings.HasPrefix(line, "\t") && inAnyRule {
			part := line[1:]
			if endsWithUnescapedBackslash(part) {
				curRecipe.WriteString(part[:len(part)-1])
				continuingRecipe = true
				continue
			}
			emitRecipe(part)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			vt.handleCondLine(trimmed)
			switch cond {
			case makeCondOpen:
				condDepth++
			case makeCondClose:
				if condDepth > 0 {
					condDepth--
				}
			case makeCondElse, makeCondNone:
			}
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			inAnyRule = false
			curTargets = nil
			curUnresolved = false
			curOverflow = false
			sawRecipeSinceHeader = false
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			inAnyRule = false
			curTargets = nil
			curUnresolved = false
			curOverflow = false
			sawRecipeSinceHeader = false
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			inAnyRule = false
			curTargets = nil
			curUnresolved = false
			curOverflow = false
			sawRecipeSinceHeader = false
			continue
		}
		rawTargets, _, inlineRecipe, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			inAnyRule = false
			curTargets = nil
			curUnresolved = false
			curOverflow = false
			sawRecipeSinceHeader = false
			continue
		}
		inAnyRule = true
		if condDepth == 0 || sawRecipeSinceHeader {
			curTargets = nil
			curUnresolved = false
			curOverflow = false
			sawRecipeSinceHeader = false
		}
		for _, rt := range rawTargets {
			cands, ov := expandMakeTargetCandidatesInEnvs(rt, vt.envs, vt.overflow, &vt.steps)
			if ov {
				curOverflow = true
			}
			for _, c := range cands {
				if strings.Contains(c, "$") {
					curUnresolved = true
				}
				if !slices.Contains(curTargets, c) {
					curTargets = append(curTargets, c)
				}
			}
		}
		if hasInlineRecipe {
			if endsWithUnescapedBackslash(inlineRecipe) {
				curRecipe.WriteString(inlineRecipe[:len(inlineRecipe)-1])
				continuingRecipe = true
			} else {
				emitRecipe(inlineRecipe)
			}
		}
	}
	flushRecipe()
	if steps != nil {
		*steps += vt.steps
	}
	return out
}

type makeTemplateCall struct {
	name         string
	args         []string
	inEval       bool
	fromOneShell bool
	fromValue    bool
	isPattern    bool
}

type makeTemplateDef struct {
	rawLines          []string
	calls             []makeTemplateCall
	singleEvalBodies  []string // `$(eval ...)` — runs on first/immediate expansion (e.g. `READY := $(enable_fast)`)
	doubleEvalBodies  []string // `$$(eval ...)` — runs only when already evaluated inside `$(eval ...)`
	dynamic           bool
	unresolvedDynamic bool // true iff freeze/expansion left an unresolvable dynamic ref that rawLines cannot refute
	freezeOverflow    bool // true iff freezeImmediateTemplateDef exceeded maxFreezeStates
	override          bool // true iff `override` was set on ALL paths reaching this point
	partialOverride   bool // true iff `override` was set on SOME (but not all) conditional branches
}

func cloneMakeTemplateDefs(src map[string]makeTemplateDef) map[string]makeTemplateDef {
	out := make(map[string]makeTemplateDef, len(src))
	for k, v := range src {
		out[k] = makeTemplateDef{
			rawLines:          slices.Clone(v.rawLines),
			calls:             slices.Clone(v.calls),
			singleEvalBodies:  slices.Clone(v.singleEvalBodies),
			doubleEvalBodies:  slices.Clone(v.doubleEvalBodies),
			dynamic:           v.dynamic,
			unresolvedDynamic: v.unresolvedDynamic,
			freezeOverflow:    v.freezeOverflow,
			override:          v.override,
			partialOverride:   v.partialOverride,
		}
	}
	return out
}

func makeTemplateCallKey(c makeTemplateCall) string {
	var flags byte
	if c.inEval {
		flags |= 1
	}
	if c.fromOneShell {
		flags |= 2
	}
	if c.fromValue {
		flags |= 4
	}
	if c.isPattern {
		flags |= 8
	}
	return string([]byte{flags + '0', '\x00'}) + c.name + "\x00" + strings.Join(c.args, "\x00")
}

func makeVarAlwaysDefined(envs []makeVarEnv, name string) bool {
	if len(envs) == 0 {
		return false
	}
	for _, env := range envs {
		st, exists := env[name]
		if !exists || (st.cliCleared && st.val == "" && !st.unresolved) {
			return false
		}
	}
	return true
}

func mergeMakeTemplateDef(dst *makeTemplateDef, src makeTemplateDef) {
	for _, l := range src.rawLines {
		if !slices.Contains(dst.rawLines, l) {
			dst.rawLines = append(dst.rawLines, l)
		}
	}
	if len(src.calls) > 0 {
		seenCalls := make(map[string]bool, len(dst.calls)+len(src.calls))
		for _, c := range dst.calls {
			seenCalls[makeTemplateCallKey(c)] = true
		}
		for _, c := range src.calls {
			k := makeTemplateCallKey(c)
			if !seenCalls[k] {
				seenCalls[k] = true
				dst.calls = append(dst.calls, c)
			}
		}
	}
	for _, eb := range src.singleEvalBodies {
		if !slices.Contains(dst.singleEvalBodies, eb) {
			dst.singleEvalBodies = append(dst.singleEvalBodies, eb)
		}
	}
	for _, eb := range src.doubleEvalBodies {
		if !slices.Contains(dst.doubleEvalBodies, eb) {
			dst.doubleEvalBodies = append(dst.doubleEvalBodies, eb)
		}
	}
	dst.dynamic = dst.dynamic || src.dynamic
	dst.unresolvedDynamic = dst.unresolvedDynamic || src.unresolvedDynamic
	dst.freezeOverflow = dst.freezeOverflow || src.freezeOverflow
}

type makeTemplateDefCondFrame struct {
	entryDefs     map[string]makeTemplateDef
	completedDefs []map[string]makeTemplateDef
	sawPlainElse  bool
}

type makeTemplateDefCondStack []makeTemplateDefCondFrame

func (s *makeTemplateDefCondStack) handleCondLine(trimmedLine string, defs *map[string]makeTemplateDef) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		*s = append(*s, makeTemplateDefCondFrame{
			entryDefs: cloneMakeTemplateDefs(*defs),
		})
	case makeCondElse:
		if len(*s) == 0 {
			return true
		}
		frame := &(*s)[len(*s)-1]
		frame.completedDefs = append(frame.completedDefs, cloneMakeTemplateDefs(*defs))
		if isPlainMakeElse(trimmedLine) {
			frame.sawPlainElse = true
		}
		*defs = cloneMakeTemplateDefs(frame.entryDefs)
	case makeCondClose:
		if len(*s) == 0 {
			return true
		}
		frame := (*s)[len(*s)-1]
		*s = (*s)[:len(*s)-1]
		branches := make([]map[string]makeTemplateDef, 0, len(frame.completedDefs)+2)
		branches = append(branches, frame.completedDefs...)
		branches = append(branches, *defs)
		if !frame.sawPlainElse {
			branches = append(branches, frame.entryDefs)
		}
		allNames := map[string]bool{}
		for _, br := range branches {
			for k := range br {
				allNames[k] = true
			}
		}
		merged := make(map[string]makeTemplateDef, len(allNames))
		for name := range allNames {
			var acc makeTemplateDef
			allOv := true
			anyOv := false
			for _, br := range branches {
				d, ok := br[name]
				if !ok {
					allOv = false
					continue
				}
				mergeMakeTemplateDef(&acc, d)
				if d.override {
					anyOv = true
				} else {
					allOv = false
					if d.partialOverride {
						anyOv = true
					}
				}
			}
			acc.override = allOv
			acc.partialOverride = anyOv && !allOv
			merged[name] = acc
		}
		*defs = merged
	case makeCondNone:
	}
	return true
}

// makefileUnconditionalPhonyTargets returns concrete target names declared as
// `.PHONY` unconditionally across all conditional branches (including multiple
// `.PHONY:` rules, line continuations, and CLI-immune variable expansions such
// as `override PHONY_TARGETS := collector-check`). Per GNU Make §4.6, GNU Make
// skips implicit `%` pattern-rule search for `.PHONY` targets, while targets
// declared `.PHONY` only inside a partial `ifeq` branch stay non-phony on the
// sibling branch and remain checked.
func makefileUnconditionalPhonyTargets(logicalLines []string) map[string]bool {
	vt := newMakeVarTracker()
	type phonyCondFrame struct {
		entryPhony     map[string]bool
		completedPhony []map[string]bool
		sawPlainElse   bool
	}
	var condStack []phonyCondFrame
	curPhony := map[string]bool{}
	defineDepth := 0

	for _, line := range logicalLines {
		trimmed := strings.TrimSpace(line)
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			vt.handleCondLine(trimmed)
			switch cond {
			case makeCondOpen:
				condStack = append(condStack, phonyCondFrame{entryPhony: maps.Clone(curPhony)})
			case makeCondElse:
				if len(condStack) > 0 {
					frame := &condStack[len(condStack)-1]
					frame.completedPhony = append(frame.completedPhony, maps.Clone(curPhony))
					if isPlainMakeElse(trimmed) {
						frame.sawPlainElse = true
					}
					curPhony = maps.Clone(frame.entryPhony)
				}
			case makeCondClose:
				if len(condStack) > 0 {
					frame := condStack[len(condStack)-1]
					condStack = condStack[:len(condStack)-1]
					branches := make([]map[string]bool, 0, len(frame.completedPhony)+2)
					branches = append(branches, frame.completedPhony...)
					branches = append(branches, curPhony)
					if !frame.sawPlainElse {
						branches = append(branches, frame.entryPhony)
					}
					nextPhony := map[string]bool{}
					for tgt := range branches[0] {
						inAll := true
						for _, br := range branches[1:] {
							if !br[tgt] {
								inAll = false
								break
							}
						}
						if inAll {
							nextPhony[tgt] = true
						}
					}
					curPhony = nextPhony
				}
			case makeCondNone:
			}
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			continue
		}
		addPhonyPrereqs := func(rawPrereqs []string) {
			for _, rawPr := range rawPrereqs {
				if rawPr == "|" {
					continue
				}
				if !strings.Contains(rawPr, "$") {
					if !strings.Contains(rawPr, "%") {
						curPhony[rawPr] = true
					}
					continue
				}
				// Require the `.PHONY` prerequisite expansion to be immune to
				// command-line override and consistent across all active envs.
				var common map[string]bool
				immune := len(vt.envs) > 0 && !vt.overflow
				for _, env := range vt.envs {
					cliPr := makeCommandLineOverridablePattern(rawPr, env)
					if hasUnescapedMakeVarRef(cliPr) {
						immune = false
						break
					}
					expPr, u, ov := expandMakeVarsChecked(rawPr, env, 0, false)
					if u || ov {
						immune = false
						break
					}
					envSet := map[string]bool{}
					for _, tok := range strings.Fields(expPr) {
						if tok != "|" && !strings.Contains(tok, "%") && !strings.Contains(tok, "$") {
							envSet[tok] = true
						}
					}
					if common == nil {
						common = envSet
					} else {
						for k := range common {
							if !envSet[k] {
								delete(common, k)
							}
						}
					}
				}
				if immune {
					for tgt := range common {
						curPhony[tgt] = true
					}
				}
			}
		}
		rawTargets, rawPrereqs, ok := parseMakefileRulePrereqs(line)
		if ok && slices.Contains(rawTargets, ".PHONY") {
			addPhonyPrereqs(rawPrereqs)
			continue
		}
		// Also honor unconditional direct `$(eval .PHONY: ...)` declarations
		// (tracked through `condStack`, so conditional `ifeq`-guarded evals are
		// dropped on branch intersection at `endif`).
		if strings.Contains(trimmed, "eval") && strings.Contains(trimmed, ".PHONY") {
			_, evalBodies, _ := scanMakeTemplateInvocationsEx(trimmed, false, false, false, vt.envs, vt.overflow, &vt.steps)
			for _, eb := range evalBodies {
				for _, ebLine := range strings.Split(eb, "\n") {
					if ebTgts, ebPrereqs, ebOK := parseMakefileRulePrereqs(ebLine); ebOK && slices.Contains(ebTgts, ".PHONY") {
						addPhonyPrereqs(ebPrereqs)
					}
				}
			}
		}
	}
	return curPhony
}

// substituteSingleDollarMakeCallArgs substitutes single-dollar positional
// `$(1)`..`$(9)` / `${1}`..`${9}` / `$1`..`$9` parameters with callArgs while
// leaving `$$` sequences untouched (so `$$(1)` or `$$(LATE)` is preserved for
// the caller's single-pass `$$` -> `$` unescaping).
func substituteSingleDollarMakeCallArgs(s string, callArgs []string) string {
	if len(callArgs) == 0 || !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		next := s[i+1]
		if next == '$' {
			b.WriteString("$$")
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			end := strings.IndexByte(s[i+2:], closeCh)
			if end > 0 {
				key := strings.TrimSpace(s[i+2 : i+2+end])
				if idx, err := strconv.Atoi(key); err == nil && idx >= 1 && idx <= len(callArgs) {
					b.WriteString(strings.TrimSpace(callArgs[idx-1]))
					i += 2 + end
					continue
				}
			}
		} else if next >= '1' && next <= '9' {
			idx := int(next - '0')
			if idx <= len(callArgs) {
				b.WriteString(strings.TrimSpace(callArgs[idx-1]))
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// stripExpandedMakeCallsAndUnescapeDouble models one immediate GNU Make
// expansion pass (`:=`/`::=`/`:::=`) over line while single-dollar variable,
// `$(call ...)`, `$(value ...)`, and `$(eval ...)` expansions are resolved
// separately at freeze time: literal text is preserved, `$$` unescapes to `$`
// (preserving genuinely deferred references such as `$$(LATE)` and
// `$$(eval ...)`), single-dollar positional `$(1)`..`$(9)` substitute callArgs
// with one immediate `$$` unescape pass, and already-expanded single-dollar
// `$(VAR)`/`$(call ...)`/`$(value ...)`/`$(eval ...)` forms outside built-in
// Make function arguments are dropped so `SAVED := $(CURRENT)` does not retain
// a stale late-bound reference to `CURRENT`.
func stripExpandedMakeCallsAndUnescapeDouble(line string, callArgs []string, depth int) string {
	if depth > 8 {
		return strings.ReplaceAll(line, "$$", "$")
	}
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); i++ {
		if line[i] != '$' || i+1 >= len(line) {
			b.WriteByte(line[i])
			continue
		}
		next := line[i+1]
		if next == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(line) && nest > 0 {
				if line[j] == next {
					nest++
				} else if line[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				b.WriteString(line[i:])
				break
			}
			inner := line[i+2 : j]
			trimmedInner := strings.TrimSpace(inner)
			if len(callArgs) > 0 {
				if idx, err := strconv.Atoi(trimmedInner); err == nil && idx >= 1 && idx <= len(callArgs) {
					b.WriteString(stripExpandedMakeCallsAndUnescapeDouble(strings.TrimSpace(callArgs[idx-1]), nil, depth+1))
					i = j
					continue
				}
			}
			head := makeExprHeadToken(trimmedInner)
			hasArgs := len(head) < len(trimmedInner) && (trimmedInner[len(head)] == ' ' || trimmedInner[len(head)] == '\t')
			switch {
			case !hasArgs && !strings.ContainsAny(trimmedInner, " \t,:"):
				// Direct variable reference `$(VAR)` or computed `$($(X))`:
				// already expanded at freeze time via queue/dynamic scan.
			case hasArgs && (head == "call" || head == "value" || head == "eval"):
				// Already expanded/evaluated at freeze time.
			case hasArgs:
				// Preserve Make built-in function syntax and its condition/argument
				// expressions intact (substituting callArgs and unescaping `$$`
				// without erasing condition variables to empty falsy strings).
				substArgs := strings.ReplaceAll(substituteSingleDollarMakeCallArgs(strings.TrimLeft(trimmedInner[len(head):], " \t"), callArgs), "$$", "$")
				b.WriteByte('$')
				b.WriteByte(next)
				b.WriteString(head)
				b.WriteByte(' ')
				b.WriteString(substArgs)
				b.WriteByte(closeCh)
			default:
				// Substitution reference `$(VAR:a=b)` or similar: already expanded at freeze time.
			}
			i = j
			continue
		}
		if next >= '1' && next <= '9' && len(callArgs) >= int(next-'0') {
			b.WriteString(stripExpandedMakeCallsAndUnescapeDouble(strings.TrimSpace(callArgs[int(next-'0')-1]), nil, depth+1))
			i++
			continue
		}
		if next == ' ' || next == '\t' {
			b.WriteByte('$')
			continue
		}
		// Single-char variable ref `$X`: already expanded at freeze time.
		i++
	}
	return b.String()
}

// expandMakeFreezeLines expands a single line during immediate `:=` freezing,
// unwrapping Make conditional/text built-in functions (`if`, `or`, `and`,
// `strip`, `subst`, `filter`, `filter-out`, `foreach`) against read-time envs
// so reachable branch payloads (e.g. `$(if $(USE_SHORT),export GOFLAGS := -short)`)
// materialize into frozen.rawLines while stale empty variable refs are still
// dropped.
func expandMakeFreezeLines(line string, callArgs []string, envs []makeVarEnv, globalOverflow bool, depth int) []string {
	if depth > 8 {
		if res := stripExpandedMakeCallsAndUnescapeDouble(line, callArgs, depth); strings.TrimSpace(res) != "" {
			return []string{res}
		}
		return nil
	}
	trimmed := strings.TrimSpace(line)
	if inner, ok := unwrapSingleMakeVarExpr(trimmed); ok {
		ti := strings.TrimLeft(inner, " \t")
		head := makeExprHeadToken(ti)
		if len(head) < len(ti) && (ti[len(head)] == ' ' || ti[len(head)] == '\t') {
			rest := strings.TrimLeft(ti[len(head):], " \t")
			switch head {
			case "if":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) >= 2 {
					cond := substituteSingleDollarMakeCallArgs(parts[0], callArgs)
					canBeTruthy := false
					canBeEmpty := false
					if globalOverflow || len(envs) == 0 {
						canBeTruthy = true
						canBeEmpty = true
					} else {
						for _, env := range envs {
							if strings.Contains(cond, "$") && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(cond, env)) {
								canBeTruthy = true
								canBeEmpty = true
								break
							}
							exp, u, ov := expandMakeVarsChecked(cond, env, 0, false)
							if u || ov {
								canBeTruthy = true
								canBeEmpty = true
								break
							}
							if strings.TrimSpace(exp) != "" {
								canBeTruthy = true
							} else {
								canBeEmpty = true
							}
						}
					}
					var out []string
					if canBeTruthy {
						out = append(out, expandMakeFreezeLines(parts[1], callArgs, envs, globalOverflow, depth+1)...)
					}
					if canBeEmpty && len(parts) >= 3 {
						out = append(out, expandMakeFreezeLines(parts[2], callArgs, envs, globalOverflow, depth+1)...)
					}
					return out
				}
			case "or", "and":
				var out []string
				for _, branch := range splitMakeTopLevelCommas(rest) {
					out = append(out, expandMakeFreezeLines(branch, callArgs, envs, globalOverflow, depth+1)...)
				}
				return out
			case "strip":
				return expandMakeFreezeLines(rest, callArgs, envs, globalOverflow, depth+1)
			case "subst":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) == 3 {
					from := substituteSingleDollarMakeCallArgs(parts[0], callArgs)
					to := substituteSingleDollarMakeCallArgs(parts[1], callArgs)
					if !strings.Contains(from, "$") && !strings.Contains(to, "$") {
						replaced := strings.ReplaceAll(parts[2], from, to)
						return expandMakeFreezeLines(replaced, callArgs, envs, globalOverflow, depth+1)
					}
				}
			case "filter", "filter-out":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) == 2 {
					out := expandMakeFreezeLines(parts[1], callArgs, envs, globalOverflow, depth+1)
					if res := stripExpandedMakeCallsAndUnescapeDouble(line, callArgs, depth); strings.TrimSpace(res) != "" && !slices.Contains(out, res) {
						out = append(out, res)
					}
					return out
				}
			case "foreach":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) == 3 {
					return expandMakeFreezeLines(parts[2], callArgs, envs, globalOverflow, depth+1)
				}
			}
		}
	}
	if res := stripExpandedMakeCallsAndUnescapeDouble(line, callArgs, depth); strings.TrimSpace(res) != "" {
		return []string{res}
	}
	return nil
}

// freezeImmediateTemplateDef computes the template definition stored by an
// immediate GNU Make assignment (`:=`, `::=`, `:::=`, simple `+=`, or
// `define X :=`) by eagerly expanding direct variable/template references
// (`$(VAR)`, `${VAR}`, `$(value VAR)`, `$(call ...)`) against prevDefs so
// subsequent redefinitions (e.g. `SAVED_FLAGS := $(CURRENT_FLAGS)` followed by
// `CURRENT_FLAGS =`) do not erase the frozen definition, while dropping stale
// late-bound references to already-expanded variables and failing closed
// deterministically if the freeze state cap is exceeded.
func freezeImmediateTemplateDef(rhsLines []string, prevDefs map[string]makeTemplateDef, envs []makeVarEnv, globalOverflow bool, steps *int) makeTemplateDef {
	var frozen makeTemplateDef
	for _, line := range rhsLines {
		for _, residual := range expandMakeFreezeLines(line, nil, envs, globalOverflow, 0) {
			collectTemplateDefLine(&frozen, residual, false, steps)
		}
	}
	type freezeFrame struct {
		name      string
		args      []string
		isPattern bool
		fromValue bool
	}
	var queue []freezeFrame
	for _, line := range rhsLines {
		trimmed := stripUnescapedMakeComment(line)
		if trimmed == "" {
			continue
		}
		calls, _, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, envs, globalOverflow, steps)
		if dyn {
			frozen.dynamic = true
			frozen.unresolvedDynamic = true
		}
		for _, c := range calls {
			queue = append(queue, freezeFrame{name: c.name, args: c.args, isPattern: c.isPattern, fromValue: c.fromValue})
		}
	}
	const maxFreezeStates = 32
	visited := map[string]bool{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.isPattern {
			var matched []string
			for defName := range prevDefs {
				if makeUnresolvedTargetCanMatch(cur.name, defName) {
					matched = append(matched, defName)
				}
			}
			slices.Sort(matched)
			for _, defName := range matched {
				queue = append(queue, freezeFrame{name: defName, args: cur.args, fromValue: cur.fromValue})
			}
			continue
		}
		key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
		if cur.fromValue {
			key = "V\x00" + key
		}
		if visited[key] {
			continue
		}
		if len(visited) >= maxFreezeStates {
			frozen.freezeOverflow = true
			break
		}
		visited[key] = true
		refDef, ok := prevDefs[cur.name]
		if !ok {
			continue
		}
		if refDef.unresolvedDynamic || (refDef.dynamic && len(refDef.rawLines) == 0) {
			frozen.dynamic = true
			frozen.unresolvedDynamic = true
		}
		if refDef.freezeOverflow {
			frozen.freezeOverflow = true
		}
		if cur.fromValue {
			// `$(value VAR)` captures VAR's literal unexpanded text, deferring
			// any single-dollar `$(eval ...)` or late-defined `$(PAYLOAD)`
			// references until the saved variable is later expanded/evaluated.
			if refDef.dynamic {
				frozen.dynamic = true
			}
			for _, eb := range refDef.singleEvalBodies {
				if !slices.Contains(frozen.singleEvalBodies, eb) {
					frozen.singleEvalBodies = append(frozen.singleEvalBodies, eb)
				}
			}
			for _, eb := range refDef.doubleEvalBodies {
				if !slices.Contains(frozen.doubleEvalBodies, eb) {
					frozen.doubleEvalBodies = append(frozen.doubleEvalBodies, eb)
				}
			}
			for _, rawLine := range refDef.rawLines {
				if !slices.Contains(frozen.rawLines, rawLine) {
					collectTemplateDefLine(&frozen, rawLine, true, steps)
				}
			}
			continue
		}
		for _, rawLine := range refDef.rawLines {
			// Re-scan refDef.rawLines with read-time envs so indirect computed
			// references (e.g. `CUR = $($(PROFILE)_FLAGS)` frozen by
			// `SAVED := $(CUR)`) expand pattern-matching profiles and hit
			// freezeOverflow / unresolvedDynamic deterministically.
			substRaw := substituteSingleDollarMakeCallArgs(rawLine, cur.args)
			if trimmedRaw := stripUnescapedMakeComment(substRaw); trimmedRaw != "" {
				lineCalls, _, lineDyn := scanMakeTemplateInvocationsEx(trimmedRaw, false, true, false, envs, globalOverflow, steps)
				if lineDyn {
					frozen.dynamic = true
					frozen.unresolvedDynamic = true
				}
				for _, lc := range lineCalls {
					if lc.inEval {
						continue
					}
					queue = append(queue, freezeFrame{name: lc.name, args: lc.args, isPattern: lc.isPattern, fromValue: lc.fromValue})
				}
			}
			for _, expanded := range expandMakeFreezeLines(rawLine, cur.args, envs, globalOverflow, 0) {
				if !slices.Contains(frozen.rawLines, expanded) {
					collectTemplateDefLine(&frozen, expanded, false, steps)
				}
			}
		}
		for _, eb := range refDef.doubleEvalBodies {
			expanded := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
			if !slices.Contains(frozen.singleEvalBodies, expanded) {
				frozen.singleEvalBodies = append(frozen.singleEvalBodies, expanded)
			}
		}
		for _, sub := range refDef.calls {
			if sub.inEval {
				continue
			}
			resolvedArgs := make([]string, len(sub.args))
			for i, a := range sub.args {
				resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
			}
			queue = append(queue, freezeFrame{name: sub.name, args: resolvedArgs, isPattern: sub.isPattern, fromValue: sub.fromValue})
		}
	}
	return frozen
}

// makefileTargetsWithUnconditionalExplicitRecipe returns concrete (non-pattern,
// non-variable) targets that unconditionally declare an explicit recipe (either
// an inline `;` recipe or at least one tab-indented recipe line outside
// conditional directives), expanding target variables in source order as GNU
// Make parses rule headers. Per GNU Make §10.5, targets with an explicit recipe
// do not trigger implicit `%` pattern-rule search.
func makefileTargetsWithUnconditionalExplicitRecipe(makefileText string, steps *int) map[string]bool {
	lines := makefileJoinNonRecipeContinuations(makefileText)
	out := map[string]bool{}
	vt := newMakeVarTracker()
	defineDepth := 0
	condDepth := 0
	inRule := false
	var curTargets []string

	markTargets := func() {
		for _, tgt := range curTargets {
			out[tgt] = true
		}
	}

	for _, line := range lines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if strings.HasPrefix(line, "\t") && inRule {
			if condDepth == 0 {
				markTargets()
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			vt.handleCondLine(trimmed)
			switch cond {
			case makeCondOpen:
				condDepth++
			case makeCondClose:
				if condDepth > 0 {
					condDepth--
				}
			case makeCondElse, makeCondNone:
			}
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			inRule = false
			curTargets = nil
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			inRule = false
			curTargets = nil
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			inRule = false
			curTargets = nil
			continue
		}
		rawTargets, _, _, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			inRule = false
			curTargets = nil
			continue
		}
		inRule = true
		curTargets = nil
		if condDepth != 0 {
			continue
		}
		for _, rt := range rawTargets {
			if strings.Contains(rt, "%") {
				continue
			}
			if !strings.Contains(rt, "$") {
				if rt != "" && !slices.Contains(curTargets, rt) {
					curTargets = append(curTargets, rt)
				}
				continue
			}
			// Only mark concrete targets whose name is immune to CLI override
			// and resolves identically across every active branch environment.
			if vt.overflow || len(vt.envs) == 0 {
				continue
			}
			var common map[string]bool
			immune := true
			for _, env := range vt.envs {
				if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(rt, env)) {
					immune = false
					break
				}
				vt.steps++
				exp, u, ov := expandMakeVarsChecked(rt, env, 0, false)
				if u || ov {
					immune = false
					break
				}
				envSet := map[string]bool{}
				for _, c := range splitMakeWords(exp) {
					if c != "" && !strings.Contains(c, "%") && !strings.Contains(c, "$") {
						envSet[c] = true
					}
				}
				if common == nil {
					common = envSet
				} else {
					for k := range common {
						if !envSet[k] {
							delete(common, k)
						}
					}
				}
			}
			if immune {
				for c := range common {
					if !slices.Contains(curTargets, c) {
						curTargets = append(curTargets, c)
					}
				}
			}
		}
		if hasInlineRecipe {
			markTargets()
		}
	}
	if steps != nil {
		*steps += vt.steps
	}
	return out
}

func makeVarCanBeSimple(envs []makeVarEnv, name string) bool {
	for _, env := range envs {
		if st, ok := env[name]; ok && st.simple {
			return true
		}
	}
	return false
}

func isMakeImmediateAssignOp(op string, envs []makeVarEnv, name string) bool {
	switch op {
	case ":=", "::=", ":::=", "!=":
		return true
	case "+=":
		return makeVarCanBeSimple(envs, name)
	default:
		return false
	}
}

func makeTokenLiteralPrefixSuffix(tok string) (prefix, suffix string, hasWild bool) {
	firstWild := -1
	lastWildEnd := -1
	for i := 0; i < len(tok); i++ {
		if tok[i] == '\\' && i+1 < len(tok) {
			i++
			continue
		}
		if tok[i] == '%' {
			if firstWild < 0 {
				firstWild = i
			}
			lastWildEnd = i + 1
			continue
		}
		if tok[i] != '$' {
			continue
		}
		if i+1 < len(tok) && tok[i+1] == '$' {
			i++
			continue
		}
		if firstWild < 0 {
			firstWild = i
		}
		if i+1 < len(tok) && (tok[i+1] == '(' || tok[i+1] == '{') {
			openCh := tok[i+1]
			closeCh := byte(')')
			if openCh == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(tok) && nest > 0 {
				if tok[j] == openCh {
					nest++
				} else if tok[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest == 0 {
				lastWildEnd = j + 1
				i = j
				continue
			}
			lastWildEnd = len(tok)
			break
		}
		if i+1 < len(tok) {
			lastWildEnd = i + 2
			i++
		} else {
			lastWildEnd = len(tok)
		}
	}
	if firstWild < 0 {
		return tok, tok, false
	}
	prefix = unescapeMakePercent(strings.ReplaceAll(tok[:firstWild], "$$", "$"))
	if lastWildEnd < len(tok) {
		suffix = unescapeMakePercent(strings.ReplaceAll(tok[lastWildEnd:], "$$", "$"))
	}
	if firstWild == 0 && lastWildEnd == len(tok) {
		if fp, fs, ok := makeFuncLiteralBounds(tok); ok {
			return fp, fs, true
		}
	}
	return prefix, suffix, true
}

// unwrapSingleMakeVarExpr reports whether tok is a single balanced GNU Make
// `$(...)` or `${...}` expression whose opening delimiter at tok[1] closes at
// the final byte of tok (rejecting concatenated tokens such as
// `$(addprefix bin/,$(A))$(X)`).
func unwrapSingleMakeVarExpr(tok string) (string, bool) {
	if len(tok) < 4 || tok[0] != '$' {
		return "", false
	}
	openCh := tok[1]
	var closeCh byte
	switch openCh {
	case '(':
		closeCh = ')'
	case '{':
		closeCh = '}'
	default:
		return "", false
	}
	nest := 1
	for i := 2; i < len(tok); i++ {
		switch tok[i] {
		case openCh:
			nest++
		case closeCh:
			nest--
			if nest == 0 {
				if i == len(tok)-1 {
					return tok[2:i], true
				}
				return "", false
			}
		}
	}
	return "", false
}

// makeFuncLiteralBounds extracts guaranteed literal word prefix/suffix bounds
// from a single whole-token GNU Make `$(addprefix P,L)` or `$(addsuffix S,L)`
// call when the affix argument is static (no `$`) and contains no whitespace
// (so every expanded output word necessarily begins with P's literal prefix or
// ends with S's literal suffix).
func makeFuncLiteralBounds(tok string) (prefix, suffix string, ok bool) {
	rawInner, single := unwrapSingleMakeVarExpr(tok)
	if !single {
		return "", "", false
	}
	inner := strings.TrimLeft(rawInner, " \t")
	head := makeExprHeadToken(inner)
	if len(head) >= len(inner) || (inner[len(head)] != ' ' && inner[len(head)] != '\t') {
		return "", "", false
	}
	rest := strings.TrimLeft(inner[len(head):], " \t")
	parts := splitMakeTopLevelCommas(rest)
	if len(parts) != 2 || strings.Contains(parts[0], "$") || strings.ContainsAny(parts[0], " \t\r\n") {
		return "", "", false
	}
	switch head {
	case "addprefix":
		p, _, _ := makeTokenLiteralPrefixSuffix(parts[0])
		return p, "", p != ""
	case "addsuffix":
		_, s, _ := makeTokenLiteralPrefixSuffix(parts[0])
		return "", s, s != ""
	default:
		return "", "", false
	}
}

// makeFilterOutExcludesTarget reports whether a single whole-token
// `$(filter-out E,L)` call provably excludes target via a static, `$`-free
// pattern in E.
func makeFilterOutExcludesTarget(tok, target string) bool {
	rawInner, single := unwrapSingleMakeVarExpr(tok)
	if !single {
		return false
	}
	inner := strings.TrimLeft(rawInner, " \t")
	head := makeExprHeadToken(inner)
	if head != "filter-out" || len(head) >= len(inner) || (inner[len(head)] != ' ' && inner[len(head)] != '\t') {
		return false
	}
	rest := strings.TrimLeft(inner[len(head):], " \t")
	parts := splitMakeTopLevelCommas(rest)
	if len(parts) != 2 || strings.Contains(parts[0], "$") {
		return false
	}
	for _, pat := range strings.Fields(parts[0]) {
		if makeTargetOrPatternMatches(pat, target) {
			return true
		}
	}
	return false
}

// makeTargetsCanMatch reports whether two Make target tokens (either or both
// possibly containing command-line-overridable `$` variable references or `%`
// pattern stems) can match a common concrete target name.
// extractMakePatternStem matches concrete against a single-`%` GNU Make
// pattern (e.g. `step-%` against `step-smoke`) and returns the nonempty stem
// (`smoke`).
func extractMakePatternStem(pattern, concrete string) (string, bool) {
	if strings.Contains(pattern, "$") || strings.Contains(concrete, "$") || strings.Contains(concrete, "%") {
		return "", false
	}
	pctIdx := -1
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
			continue
		}
		if pattern[i] == '%' {
			pctIdx = i
			break
		}
	}
	if pctIdx < 0 {
		return "", false
	}
	prefix := unescapeMakePercent(pattern[:pctIdx])
	suffix := unescapeMakePercent(pattern[pctIdx+1:])
	if len(concrete) <= len(prefix)+len(suffix) ||
		!strings.HasPrefix(concrete, prefix) ||
		!strings.HasSuffix(concrete, suffix) {
		return "", false
	}
	return concrete[len(prefix) : len(concrete)-len(suffix)], true
}

// instantiateMakePatternStem replaces the first unescaped `%` in pattern with
// stem (e.g. `ci-%` + `smoke` -> `ci-smoke`).
func instantiateMakePatternStem(pattern, stem string) (string, bool) {
	pctIdx := -1
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
			continue
		}
		if pattern[i] == '%' {
			pctIdx = i
			break
		}
	}
	if pctIdx < 0 {
		return "", false
	}
	return unescapeMakePercent(pattern[:pctIdx]) + stem + unescapeMakePercent(pattern[pctIdx+1:]), true
}

func makeTargetsCanMatch(a, b string) bool {
	aVar := strings.Contains(a, "$")
	bVar := strings.Contains(b, "$")
	aPct := strings.Contains(a, "%")
	bPct := strings.Contains(b, "%")
	switch {
	case !aVar && !bVar && (!aPct || !bPct):
		return makeTargetOrPatternMatches(a, b) || makeTargetOrPatternMatches(b, a)
	case aVar && !bVar && !bPct:
		return makeUnresolvedTargetCanMatch(a, b)
	case bVar && !aVar && !aPct:
		return makeUnresolvedTargetCanMatch(b, a)
	default:
		pa, sa, _ := makeTokenLiteralPrefixSuffix(a)
		pb, sb, _ := makeTokenLiteralPrefixSuffix(b)
		if pa != "" && pb != "" && !strings.HasPrefix(pa, pb) && !strings.HasPrefix(pb, pa) {
			return false
		}
		if sa != "" && sb != "" && !strings.HasSuffix(sa, sb) && !strings.HasSuffix(sb, sa) {
			return false
		}
		return true
	}
}

// isMakeTopLevelDirective reports whether a trimmed non-assignment,
// non-rule-header Make line begins with a file-inclusion or search-path
// directive whose variable expansions are filenames/flags rather than
// top-level Makefile syntax (such as `-include $(LOCAL_MK)`).
func isMakeTopLevelDirective(trimmed string) bool {
	tok := trimmed
	if idx := strings.IndexAny(tok, " \t"); idx >= 0 {
		tok = tok[:idx]
	}
	switch tok {
	case "include", "-include", "sinclude", "vpath", "unexport":
		return true
	default:
		return false
	}
}

// makeCommandLineOverridablePattern expands only `override` variables in
// rawPat within env, leaving non-`override` Make variable references (`:=`, `=`,
// `?=`) unexpanded — including through `override` simple variables that eagerly
// captured a non-`override` variable (`override TARGET := integration-$(SUITE)`)
// — because GNU Make allows overriding non-`override` variables on the command
// line (e.g. `make SUITE=test integration-test`).
func makeCommandLineOverridablePattern(rawPat string, env makeVarEnv) string {
	if !strings.Contains(rawPat, "$") {
		return rawPat
	}
	overrideOnly := make(makeVarEnv, len(env))
	for k, st := range env {
		if st.override || st.cliCleared {
			if st.cliPattern != "" {
				overrideOnly[k] = makeVarState{val: st.cliPattern, simple: true, override: true, cliCleared: st.cliCleared}
			} else {
				overrideOnly[k] = st
			}
		}
	}
	exp, _, _ := expandMakeVarsChecked(rawPat, overrideOnly, 0, false)
	return exp
}

// computeTemplatesReachingEval computes the transitive closure of templates
// that invoke `$(eval ...)` (directly in their body, via dynamic call, or
// transitively through `calls`). Pure value-returning helpers such as recursive
// `find-root` are excluded so they consume zero BFS budget.
func computeTemplatesReachingEval(defs map[string]makeTemplateDef) map[string]bool {
	canEval := map[string]bool{}
	for name, def := range defs {
		if def.dynamic || def.unresolvedDynamic || def.freezeOverflow || len(def.singleEvalBodies) > 0 || len(def.doubleEvalBodies) > 0 {
			canEval[name] = true
			continue
		}
		for _, l := range def.rawLines {
			if strings.Contains(l, "eval") {
				canEval[name] = true
				break
			}
		}
	}
	changed := true
	for changed {
		changed = false
		for caller, def := range defs {
			if canEval[caller] {
				continue
			}
			for _, sc := range def.calls {
				if sc.inEval || canEval[sc.name] {
					canEval[caller] = true
					changed = true
					break
				}
			}
		}
	}
	return canEval
}

// collectTemplateDefLine updates def for a single line inside a `define` body
// or global variable RHS, separating single-dollar `$(eval ...)` bodies (which
// execute on first/immediate expansion) from double-dollar `$$(eval ...)` bodies
// (which execute only when the template itself is passed to `$(eval ...)`).
func collectTemplateDefLine(def *makeTemplateDef, rawLine string, inDefineBody bool, steps *int) {
	def.rawLines = append(def.rawLines, rawLine)
	trimmed := stripUnescapedMakeComment(rawLine)
	if trimmed == "" {
		return
	}
	_, singleEvals, _ := scanMakeTemplateInvocationsEx(trimmed, false, true, false, nil, false, steps)
	for _, eb := range singleEvals {
		if !slices.Contains(def.singleEvalBodies, eb) {
			def.singleEvalBodies = append(def.singleEvalBodies, eb)
		}
	}
	calls, allEvals, dynOutsideEval, _ := scanMakeTemplateInvocationsDetailed(trimmed, inDefineBody, true, false, nil, false, steps)
	if dynOutsideEval {
		def.dynamic = true
	}
	if len(calls) > 0 {
		seenCalls := make(map[string]bool, len(def.calls)+len(calls))
		for _, c := range def.calls {
			seenCalls[makeTemplateCallKey(c)] = true
		}
		for _, c := range calls {
			k := makeTemplateCallKey(c)
			if !seenCalls[k] {
				seenCalls[k] = true
				def.calls = append(def.calls, c)
			}
		}
	}
	for _, eb := range allEvals {
		if !slices.Contains(def.singleEvalBodies, eb) && !slices.Contains(def.doubleEvalBodies, eb) {
			def.doubleEvalBodies = append(def.doubleEvalBodies, eb)
		}
	}
}

// isSingleLineNonGOFLAGSAssign reports whether s is a single-line GNU Make
// global variable assignment to a concrete non-GOFLAGS variable (such as
// `TOOL_BINS := $(addprefix bin/,$(TOOLS))`), which neither sets GOFLAGS nor
// defines a target rule.
func isSingleLineNonGOFLAGSAssign(s string) bool {
	if strings.Contains(s, "\n") {
		return false
	}
	name, _, _, _, ok := parseMakeGlobalVarAssign(s)
	return ok && name != "GOFLAGS" && !strings.Contains(name, "$")
}

// makeRecipeDirectVarRefs returns unescaped Make variable names (`$(VAR)`,
// `${VAR}`, `$X`, skipping `$$`) directly referenced in a recipe line so
// `.ONESHELL` recipes expanding `define` blocks (e.g. `$(FLAGS)`) are tracked
// even without `$(eval ...)` or `$(call ...)`.
func makeRecipeDirectVarRefs(recipeLine string) []string {
	var refs []string
	var scan func(expr string)
	scan = func(expr string) {
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				i++
				continue
			}
			if next != '(' && next != '{' {
				if next != ' ' && next != '\t' && !slices.Contains(refs, string(next)) {
					refs = append(refs, string(next))
				}
				i++
				continue
			}
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(expr) && nest > 0 {
				if expr[j] == next {
					nest++
				} else if expr[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				break
			}
			inner := strings.TrimSpace(expr[i+2 : j])
			switch {
			case strings.HasPrefix(inner, "value ") || strings.HasPrefix(inner, "value\t"):
				if name := strings.TrimSpace(inner[len("value"):]); name != "" && !strings.ContainsAny(name, " \t,:$") {
					if !slices.Contains(refs, name) {
						refs = append(refs, name)
					}
				}
			case inner != "" && !strings.ContainsAny(inner, " \t,:$"):
				if !slices.Contains(refs, inner) {
					refs = append(refs, inner)
				}
			default:
				scan(inner)
			}
			i = j
		}
	}
	scan(recipeLine)
	return refs
}

// splitMakeTopLevelCommas splits s on top-level commas (outside nested `$(...)`
// and `${...}` Make expressions).
func splitMakeTopLevelCommas(s string) []string {
	var parts []string
	start := 0
	varDepth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				i++
				continue
			}
			if s[i+1] == '(' || s[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if s[i] == ')' || s[i] == '}' {
				varDepth--
			}
			continue
		}
		if s[i] == ',' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// extractMakeEvalCandidateTexts returns candidate Make text fragments from an
// `$(eval ...)` argument (recursively unwrapping `$(if ...)`, `$(or ...)`,
// `$(and ...)`, `$(strip ...)`, and evaluating literal `$(subst from,to,text)`)
// alongside any unresolved generative Make function expressions (`subst`,
// `patsubst`, `shell`, `join`, `addprefix`, `addsuffix`, `filter`,
// `filter-out`, `word`, `wordlist`, `firstword`, `lastword`) so callers can
// fail closed when an `$(eval ...)` synthesizes a rule or GOFLAGS assignment.
func extractMakeEvalCandidateTexts(evalBody string) (candidates, generativeExprs []string) {
	isGenerativeMakeFunc := func(fn string) bool {
		switch fn {
		case "subst", "patsubst", "shell", "join", "addprefix", "addsuffix",
			"filter", "filter-out", "word", "wordlist", "firstword", "lastword":
			return true
		default:
			return false
		}
	}
	var collect func(expr string, depth int)
	collect = func(expr string, depth int) {
		expr = strings.TrimSpace(expr)
		if expr == "" || depth > 8 {
			return
		}
		if !slices.Contains(candidates, expr) {
			candidates = append(candidates, expr)
		}
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				i++
				continue
			}
			if next != '(' && next != '{' {
				continue
			}
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(expr) && nest > 0 {
				if expr[j] == next {
					nest++
				} else if expr[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				break
			}
			inner := strings.TrimSpace(expr[i+2 : j])
			head := makeExprHeadToken(inner)
			rest := ""
			if len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t') {
				rest = strings.TrimLeft(inner[len(head):], " \t")
			}
			switch {
			case head == "if" && rest != "":
				args := splitMakeTopLevelCommas(rest)
				for _, branch := range args[1:] {
					collect(branch, depth+1)
				}
			case (head == "or" || head == "and") && rest != "":
				for _, arg := range splitMakeTopLevelCommas(rest) {
					collect(arg, depth+1)
				}
			case head == "strip" && rest != "":
				collect(rest, depth+1)
			case head == "subst" && rest != "":
				args := splitMakeTopLevelCommas(rest)
				if len(args) == 3 {
					replaced := strings.ReplaceAll(args[2], args[0], args[1])
					collect(replaced, depth+1)
					if strings.Contains(args[0], "$") || strings.Contains(args[1], "$") {
						generativeExprs = append(generativeExprs, inner)
					}
				} else {
					generativeExprs = append(generativeExprs, inner)
				}
			case isGenerativeMakeFunc(head) && rest != "":
				generativeExprs = append(generativeExprs, inner)
			}
			i = j
		}
	}
	collect(evalBody, 0)
	return candidates, generativeExprs
}

// substituteMakeCallArgs substitutes positional `$(1)`/`${1}`/`$1`..`$(9)`
// parameters (after `$$` -> `$` normalization inside a `define` body) with the
// corresponding arguments from a `$(call NAME,arg1,...)` invocation.
func substituteMakeCallArgs(s string, args []string) string {
	if len(args) == 0 || !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		next := s[i+1]
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			end := strings.IndexByte(s[i+2:], closeCh)
			if end > 0 {
				key := s[i+2 : i+2+end]
				if idx, err := strconv.Atoi(key); err == nil && idx >= 1 && idx <= len(args) {
					b.WriteString(strings.TrimSpace(args[idx-1]))
					i += 2 + end
					continue
				}
			}
		} else if next >= '1' && next <= '9' {
			idx := int(next - '0')
			if idx <= len(args) {
				b.WriteString(strings.TrimSpace(args[idx-1]))
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// makeUnresolvedTargetCanMatch reports whether an unresolved Make target token
// containing `$` (e.g. `bin/$(c)`, `$(1)`, `integration-$(S)`) can match target
// under a single-word substitution by verifying its literal prefix and suffix.
func makeUnresolvedTargetCanMatch(pattern, target string) bool {
	firstDollar := -1
	lastVarEnd := -1
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '$' {
			continue
		}
		if i+1 < len(pattern) && pattern[i+1] == '$' {
			i++
			continue
		}
		if firstDollar < 0 {
			firstDollar = i
		}
		if i+1 < len(pattern) && (pattern[i+1] == '(' || pattern[i+1] == '{') {
			openCh := pattern[i+1]
			closeCh := byte(')')
			if openCh == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(pattern) && nest > 0 {
				if pattern[j] == openCh {
					nest++
				} else if pattern[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest == 0 {
				lastVarEnd = j + 1
				i = j
				continue
			}
			lastVarEnd = len(pattern)
			break
		}
		if i+1 < len(pattern) {
			lastVarEnd = i + 2
			i++
		} else {
			lastVarEnd = len(pattern)
		}
	}
	if firstDollar < 0 {
		return pattern == target
	}
	litPrefix := strings.ReplaceAll(pattern[:firstDollar], "$$", "$")
	litSuffix := ""
	if lastVarEnd < len(pattern) {
		litSuffix = strings.ReplaceAll(pattern[lastVarEnd:], "$$", "$")
	}
	if firstDollar == 0 && lastVarEnd == len(pattern) {
		if makeFilterOutExcludesTarget(pattern, target) {
			return false
		}
		if fp, fs, ok := makeFuncLiteralBounds(pattern); ok {
			litPrefix = fp
			litSuffix = fs
		}
	}
	if len(target) < len(litPrefix)+len(litSuffix) {
		return false
	}
	if litPrefix != "" && !strings.HasPrefix(target, litPrefix) {
		return false
	}
	if litSuffix != "" && !strings.HasSuffix(target, litSuffix) {
		return false
	}
	return true
}

// makefileEvaluatedDefineOverridesTargetAfter reports whether any evaluated GNU
// Make `$(eval ...)`, `$(call ...)`, or standalone top-level `$(VAR)` template
// executing strictly after afterLineIdx (or at recipe time) defines a
// recipe-bearing single-colon rule that can match or override target. Because
// GNU Make executes the last single-colon recipe in source order, evaluated
// overrides strictly preceding the winning explicit single-colon rule
// (`site.lineIdx <= afterLineIdx`) are ignored. Unused `define` bodies are
// ignored, and parameterized build rules such as `bin/$(1):` are checked with
// concrete `$(call ...)` arguments and literal prefix/suffix matching so
// unrelated build templates do not false-positive.
func makefileEvaluatedDefineOverridesTargetAfter(makefileText, target string, afterLineIdx int, parsedHasSingleColon, parsedHasDoubleColon bool) bool {
	if !strings.Contains(makefileText, "$") {
		return false
	}
	rawLines := makefileJoinNonRecipeContinuations(makefileText)
	type makeEvalSite struct {
		lineIdx       int
		calls         []makeTemplateCall
		evalBodies    []string
		dynamic       bool
		dynamicInEval bool
		envs          []makeVarEnv
		overflow      bool
		defsSnapshot  map[string]makeTemplateDef
	}
	vt := newMakeVarTracker()
	templateDefs := map[string]makeTemplateDef{}
	var defCondStack makeTemplateDefCondStack
	var unresolvedRawBodies [][]string
	var evalSites []makeEvalSite
	defineDepth := 0
	inAnyRule := false
	var currentDefineNames []string
	currentDefineUnresolved := false
	currentDefineImmediate := false
	currentDefineOverride := false
	currentDefineOp := "="
	var currentDefineSkipQmark map[string]bool
	var currentDefineLines []string
	var currentUnresolvedBuf []string

	recordEvalSite := func(lineIdx int, calls []makeTemplateCall, evalBodies []string, dyn, dynInEval bool, snapshot map[string]makeTemplateDef) {
		if len(calls) == 0 && len(evalBodies) == 0 && !dyn {
			return
		}
		evalSites = append(evalSites, makeEvalSite{
			lineIdx:       lineIdx,
			calls:         slices.Clone(calls),
			evalBodies:    slices.Clone(evalBodies),
			dynamic:       dyn,
			dynamicInEval: dynInEval,
			envs:          cloneMakeVarEnvs(vt.envs),
			overflow:      vt.overflow,
			defsSnapshot:  snapshot,
		})
	}

	for lineIdx, line := range rawLines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
				continue
			}
			if isMakeEndefLine(line) {
				defineDepth--
				if defineDepth == 0 {
					if currentDefineUnresolved && len(currentUnresolvedBuf) > 0 {
						unresolvedRawBodies = append(unresolvedRawBodies, currentUnresolvedBuf)
					}
					if currentDefineImmediate {
						snap := cloneMakeTemplateDefs(templateDefs)
						for _, defLine := range currentDefineLines {
							trimmedDef := stripUnescapedMakeComment(defLine)
							if trimmedDef == "" {
								continue
							}
							calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmedDef, false, true, false, vt.envs, vt.overflow, &vt.steps)
							recordEvalSite(lineIdx, calls, evalBodies, dyn, false, snap)
						}
						frozen := freezeImmediateTemplateDef(currentDefineLines, snap, vt.envs, vt.overflow, &vt.steps)
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								frozenCopy := frozen
								frozenCopy.override = prev.override || currentDefineOverride
								frozenCopy.partialOverride = false
								templateDefs[name] = frozenCopy
							} else {
								mergeMakeTemplateDef(&prev, frozen)
								if currentDefineOverride {
									prev.override = true
									prev.partialOverride = false
								}
								templateDefs[name] = prev
							}
						}
					} else if !currentDefineUnresolved {
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp == "?=" && currentDefineSkipQmark[name] {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								prev = makeTemplateDef{override: prev.override || currentDefineOverride}
							} else if currentDefineOverride {
								prev.override = true
								prev.partialOverride = false
							}
							for _, defLine := range currentDefineLines {
								collectTemplateDefLine(&prev, defLine, true, &vt.steps)
							}
							templateDefs[name] = prev
						}
					}
					currentDefineNames = nil
					currentDefineUnresolved = false
					currentDefineImmediate = false
					currentDefineOverride = false
					currentDefineOp = "="
					currentDefineSkipQmark = nil
					currentDefineLines = nil
					currentUnresolvedBuf = nil
				}
				continue
			}
			currentDefineLines = append(currentDefineLines, line)
			if currentDefineUnresolved {
				currentUnresolvedBuf = append(currentUnresolvedBuf, line)
			}
			continue
		}
		if strings.HasPrefix(line, "\t") && inAnyRule {
			continue
		}
		trimmed := stripUnescapedMakeComment(line)
		if trimmed == "" {
			continue
		}
		if vt.handleCondLine(strings.TrimSpace(line)) {
			defCondStack.handleCondLine(strings.TrimSpace(line), &templateDefs)
			calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, vt.envs, vt.overflow, &vt.steps)
			recordEvalSite(lineIdx, calls, evalBodies, dyn, false, cloneMakeTemplateDefs(templateDefs))
			continue
		}
		var preDefineSkipQmark map[string]bool
		if defNamePre, defOpPre, _, okPre := parseMakeDefineHeaderWithOp(line); okPre && defOpPre == "?=" {
			preCands, preOv := expandMakeTargetCandidatesInEnvs(defNamePre, vt.envs, vt.overflow, &vt.steps)
			preDefineSkipQmark = map[string]bool{}
			for _, cand := range preCands {
				if !strings.Contains(cand, "$") {
					preDefineSkipQmark[cand] = !vt.overflow && !preOv && makeVarAlwaysDefined(vt.envs, cand)
				}
			}
		}
		if defName, defOp, cands, overflow, ok := vt.handleDefineHeaderWithOp(line); ok {
			_, _, defIsOverride, _ := parseMakeDefineHeaderWithOp(line)
			inAnyRule = false
			var concreteNames []string
			for _, cand := range cands {
				if !strings.Contains(cand, "$") && !slices.Contains(concreteNames, cand) {
					concreteNames = append(concreteNames, cand)
				}
			}
			if strings.Contains(defName, "$") {
				lhsCalls, lhsEvals, lhsDyn := scanMakeTemplateInvocationsEx(defName, false, true, false, vt.envs, vt.overflow, &vt.steps)
				recordEvalSite(lineIdx, lhsCalls, lhsEvals, lhsDyn, false, cloneMakeTemplateDefs(templateDefs))
			}
			immediate := false
			for _, name := range concreteNames {
				if isMakeImmediateAssignOp(defOp, vt.envs, name) {
					immediate = true
				}
			}
			if len(concreteNames) == 0 && (defOp == ":=" || defOp == "::=" || defOp == ":::=" || defOp == "!=") {
				immediate = true
			}
			defineDepth = 1
			currentDefineNames = concreteNames
			currentDefineUnresolved = overflow || len(concreteNames) == 0
			currentDefineImmediate = immediate
			currentDefineOverride = defIsOverride
			currentDefineOp = defOp
			currentDefineSkipQmark = preDefineSkipQmark
			currentDefineLines = nil
			currentUnresolvedBuf = nil
			continue
		}
		if undefName, undefIsOverride, ok := parseMakeUndefine(line); ok {
			inAnyRule = false
			cands, _ := expandMakeTargetCandidatesInEnvs(undefName, vt.envs, vt.overflow, &vt.steps)
			for _, cand := range cands {
				if prev, exists := templateDefs[cand]; exists {
					if undefIsOverride {
						delete(templateDefs, cand)
					} else if !prev.override && !prev.partialOverride {
						delete(templateDefs, cand)
					}
				}
			}
			vt.handleUndefine(line)
			continue
		}
		varName, varOp, varVal, varIsOverride, isAssign := parseMakeGlobalVarAssign(line)
		_, _, _, _, _, _, isRuleHeader := parseMakefileTargetHeaderWithState(line)
		if isAssign {
			inAnyRule = false
			prevDef := templateDefs[varName]
			if prevDef.override && !varIsOverride {
				vt.handleGlobalVarAssign(line)
				continue
			}
			// Per GNU Make §6.5, `?=` is a complete no-op when the variable is
			// already unconditionally defined on the current branch.
			if varOp == "?=" && !vt.overflow && makeVarAlwaysDefined(vt.envs, varName) {
				vt.handleGlobalVarAssign(line)
				continue
			}
			immediate := isMakeImmediateAssignOp(varOp, vt.envs, varName)
			snap := cloneMakeTemplateDefs(templateDefs)
			if immediate && varVal != "" {
				calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(varVal, false, true, false, vt.envs, vt.overflow, &vt.steps)
				recordEvalSite(lineIdx, calls, evalBodies, dyn, false, snap)
			}
			canReplace := varOp != "+=" && varOp != "?=" && (!prevDef.partialOverride || varIsOverride)
			if canReplace {
				delete(templateDefs, varName)
			}
			if varVal != "" {
				if immediate {
					frozen := freezeImmediateTemplateDef([]string{varVal}, snap, vt.envs, vt.overflow, &vt.steps)
					if canReplace {
						frozen.override = prevDef.override || varIsOverride
						frozen.partialOverride = false
						templateDefs[varName] = frozen
					} else {
						def := templateDefs[varName]
						mergeMakeTemplateDef(&def, frozen)
						if varIsOverride {
							def.override = true
							def.partialOverride = false
						}
						templateDefs[varName] = def
					}
				} else {
					def := templateDefs[varName]
					if varIsOverride {
						def.override = true
						def.partialOverride = false
					} else {
						def.override = def.override || prevDef.override
					}
					collectTemplateDefLine(&def, varVal, true, &vt.steps)
					templateDefs[varName] = def
				}
			} else if varIsOverride {
				templateDefs[varName] = makeTemplateDef{override: true}
			}
			vt.handleGlobalVarAssign(line)
			continue
		}
		// Standalone top-level `$(call make_rule,test)` or `$(FAST_RULE)`
		// without `$(eval)` expands directly into Makefile syntax; rule headers
		// and directives expand their RHS/targets immediately without evaluating
		// plain variable text as separate rules.
		isStandaloneTopLevel := !isRuleHeader && !isMakeTopLevelDirective(trimmed)
		calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, isStandaloneTopLevel, vt.envs, vt.overflow, &vt.steps)
		recordEvalSite(lineIdx, calls, evalBodies, dyn, isStandaloneTopLevel, cloneMakeTemplateDefs(templateDefs))
		inAnyRule = isRuleHeader
	}

	// Also capture recipe-time `$(eval ...)` / `$(call ...)` / `$(enable_fast)`
	// invocations, which execute after all parsed Makefile rules
	// (`lineIdx = len(rawLines)` and full post-parse templateDefs).
	recipeEvalLineIdx := len(rawLines)
	for _, entry := range extractMakefileRecipeLinesByTarget(makefileText, &vt.steps) {
		calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(entry.recipeLine, false, true, false, vt.envs, vt.overflow, &vt.steps)
		recordEvalSite(recipeEvalLineIdx, calls, evalBodies, dyn, false, nil)
	}

	if len(evalSites) == 0 {
		return false
	}

	bodyOverridesTarget := func(bodyLines []string, callArgs []string, siteEnvs []makeVarEnv, siteOv bool, checkRecipeOverride bool) bool {
		if len(bodyLines) == 0 {
			return false
		}
		joinedLines := makefileJoinNonRecipeContinuations(strings.Join(bodyLines, "\n"))
		inMatchingSingleColon := false
		for _, rawLine := range joinedLines {
			if strings.HasPrefix(rawLine, "\t") {
				if inMatchingSingleColon {
					return true
				}
				continue
			}
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || classifyMakefileConditionalLine(trimmed) != makeCondNone {
				continue
			}
			normLine := substituteMakeCallArgs(strings.ReplaceAll(rawLine, "$$", "$"), callArgs)
			candLines := []string{normLine}
			if strings.Contains(normLine, "$") {
				for _, env := range siteEnvs {
					if expLine, _, _ := expandMakeVarsChecked(normLine, env, 0, false); expLine != "" && !slices.Contains(candLines, expLine) {
						candLines = append(candLines, expLine)
					}
				}
			}
			lineMatchedSingle := false
			for _, candLine := range candLines {
				targets, doubleColon, _, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(candLine)
				if !ok {
					continue
				}
				matchesTarget := false
				for _, rawTgt := range targets {
					cands, ov := expandMakeTargetCandidatesInEnvs(rawTgt, siteEnvs, siteOv, &vt.steps)
					if ov {
						matchesTarget = true
						break
					}
					for _, c := range cands {
						if c == target || (strings.Contains(c, "$") && makeUnresolvedTargetCanMatch(c, target)) {
							matchesTarget = true
							break
						}
					}
					if matchesTarget {
						break
					}
				}
				if matchesTarget {
					// Per GNU Make, mixing single-colon `:` and double-colon `::`
					// entries for the same target anywhere in a Makefile is a fatal
					// parse error (`target file '<t>' has both : and :: entries`).
					if (doubleColon && parsedHasSingleColon) || (!doubleColon && parsedHasDoubleColon) {
						return true
					}
					if !doubleColon && checkRecipeOverride {
						if hasInlineRecipe {
							return true
						}
						lineMatchedSingle = true
					}
				}
			}
			inMatchingSingleColon = lineMatchedSingle
		}
		return false
	}

	evalBodyOverrides := func(eb string, siteEnvs []makeVarEnv, siteOv bool, checkRecipeOverride bool) bool {
		if isSingleLineNonGOFLAGSAssign(eb) {
			return false
		}
		candTexts, genExprs := extractMakeEvalCandidateTexts(eb)
		for _, candText := range candTexts {
			if bodyOverridesTarget(strings.Split(candText, "\n"), nil, siteEnvs, siteOv, checkRecipeOverride) {
				return true
			}
		}
		for _, gen := range genExprs {
			if strings.HasPrefix(gen, "shell ") || strings.HasPrefix(gen, "shell\t") ||
				strings.Contains(gen, ":") {
				return true
			}
		}
		return false
	}

	anyDefineOverridesAt := func(defs map[string]makeTemplateDef, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool, checkRecipeOverride bool) bool {
		for _, body := range unresolvedRawBodies {
			if bodyOverridesTarget(body, nil, siteEnvs, siteOv, checkRecipeOverride) {
				return true
			}
		}
		for _, def := range defs {
			if def.freezeOverflow {
				return true
			}
			if onlyEvalCapable {
				for _, eb := range def.singleEvalBodies {
					if evalBodyOverrides(eb, siteEnvs, siteOv, checkRecipeOverride) {
						return true
					}
				}
				continue
			}
			if bodyOverridesTarget(def.rawLines, nil, siteEnvs, siteOv, checkRecipeOverride) {
				return true
			}
		}
		return false
	}

	finalCanReachEval := computeTemplatesReachingEval(templateDefs)

	for _, site := range evalSites {
		checkRecipeOverride := site.lineIdx > afterLineIdx
		needMixedColonCheck := parsedHasSingleColon || parsedHasDoubleColon
		if !checkRecipeOverride && !needMixedColonCheck {
			continue
		}
		siteDefs := site.defsSnapshot
		siteCanReachEval := finalCanReachEval
		if siteDefs == nil {
			siteDefs = templateDefs
		} else {
			siteCanReachEval = computeTemplatesReachingEval(siteDefs)
		}
		for _, eb := range site.evalBodies {
			if evalBodyOverrides(eb, site.envs, site.overflow, checkRecipeOverride) {
				return true
			}
		}
		if site.dynamic && anyDefineOverridesAt(siteDefs, site.envs, site.overflow, !site.dynamicInEval, checkRecipeOverride) {
			return true
		}
		maxPerTemplateCalls := 8
		if !checkRecipeOverride {
			maxPerTemplateCalls = 16
		}
		const maxTemplateBFSStates = 128
		visited := map[string]bool{}
		perTemplateCount := map[string]int{}
		queue := slices.Clone(site.calls)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.isPattern {
				for _, body := range unresolvedRawBodies {
					if bodyOverridesTarget(body, cur.args, site.envs, site.overflow, checkRecipeOverride) {
						return true
					}
				}
				var matched []string
				for defName := range siteDefs {
					if makeUnresolvedTargetCanMatch(cur.name, defName) {
						matched = append(matched, defName)
					}
				}
				slices.Sort(matched)
				for _, defName := range matched {
					queue = append(queue, makeTemplateCall{
						name:   defName,
						args:   cur.args,
						inEval: cur.inEval,
					})
				}
				continue
			}
			// `$(value VAR)` returns VAR's literal unexpanded text without
			// executing any `$(eval ...)` inside VAR unless already inside `eval`.
			if cur.fromValue && !cur.inEval {
				continue
			}
			// Skip pure value-returning helpers (e.g. recursive `find-root`)
			// that are neither inside `$(eval ...)` nor capable of invoking
			// `$(eval ...)` transitively.
			if !cur.inEval && !siteCanReachEval[cur.name] {
				continue
			}
			key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
			if cur.inEval {
				key = "E\x00" + key
			}
			if visited[key] {
				continue
			}
			if len(visited) >= maxTemplateBFSStates || perTemplateCount[cur.name] >= maxPerTemplateCalls {
				// Fail closed if an eval-capable template exceeds BFS bounds.
				return true
			}
			visited[key] = true
			perTemplateCount[cur.name]++
			def := siteDefs[cur.name]
			if def.freezeOverflow {
				return true
			}
			body := def.rawLines
			for _, eb := range def.singleEvalBodies {
				substEB := substituteMakeCallArgs(eb, cur.args)
				if evalBodyOverrides(substEB, site.envs, site.overflow, checkRecipeOverride) {
					return true
				}
				ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &vt.steps)
				for _, neb := range ebNested {
					if evalBodyOverrides(neb, site.envs, site.overflow, checkRecipeOverride) {
						return true
					}
				}
				if ebDyn && anyDefineOverridesAt(siteDefs, site.envs, site.overflow, false, checkRecipeOverride) {
					return true
				}
				for _, ec := range ebCalls {
					queue = append(queue, makeTemplateCall{
						name:      ec.name,
						args:      ec.args,
						inEval:    true,
						fromValue: ec.fromValue,
						isPattern: ec.isPattern,
					})
				}
			}
			if cur.inEval {
				for _, eb := range def.doubleEvalBodies {
					substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
					if evalBodyOverrides(substEB, site.envs, site.overflow, checkRecipeOverride) {
						return true
					}
					ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &vt.steps)
					for _, neb := range ebNested {
						if evalBodyOverrides(neb, site.envs, site.overflow, checkRecipeOverride) {
							return true
						}
					}
					if ebDyn && anyDefineOverridesAt(siteDefs, site.envs, site.overflow, false, checkRecipeOverride) {
						return true
					}
					for _, ec := range ebCalls {
						queue = append(queue, makeTemplateCall{
							name:      ec.name,
							args:      ec.args,
							inEval:    true,
							fromValue: ec.fromValue,
							isPattern: ec.isPattern,
						})
					}
				}
				if bodyOverridesTarget(body, cur.args, site.envs, site.overflow, checkRecipeOverride) {
					return true
				}
			}
			if def.dynamic {
				stillDynamic := len(body) == 0 || def.unresolvedDynamic
				for _, bLine := range body {
					trimmedB := stripUnescapedMakeComment(bLine)
					if trimmedB == "" {
						continue
					}
					substB := substituteMakeCallArgs(strings.ReplaceAll(trimmedB, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substB, cur.inEval, true, cur.inEval, site.envs, site.overflow, &vt.steps)
					for _, eb := range subEvalBodies {
						if evalBodyOverrides(eb, site.envs, site.overflow, checkRecipeOverride) {
							return true
						}
					}
					if subDyn {
						stillDynamic = true
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:      sc.name,
							args:      sc.args,
							inEval:    cur.inEval || sc.inEval,
							fromValue: !cur.inEval && sc.fromValue,
							isPattern: sc.isPattern,
						})
					}
				}
				if stillDynamic && anyDefineOverridesAt(siteDefs, site.envs, site.overflow, !cur.inEval, checkRecipeOverride) {
					return true
				}
			}
			// If this call carries arguments (e.g. `apply = $(eval $(1))`
			// called as `$(call apply,$(FAST_TEST))`), substitute args into the
			// body and inspect any resulting `$(eval ...)` / nested calls.
			if len(cur.args) > 0 && len(body) > 0 {
				for _, bLine := range body {
					trimmedB := stripUnescapedMakeComment(bLine)
					if trimmedB == "" || (!cur.inEval && !strings.Contains(trimmedB, "eval") && !strings.Contains(trimmedB, "call")) {
						continue
					}
					substB := substituteMakeCallArgs(strings.ReplaceAll(trimmedB, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substB, cur.inEval, true, cur.inEval, site.envs, site.overflow, &vt.steps)
					for _, eb := range subEvalBodies {
						if evalBodyOverrides(eb, site.envs, site.overflow, checkRecipeOverride) {
							return true
						}
					}
					if subDyn && anyDefineOverridesAt(siteDefs, site.envs, site.overflow, !cur.inEval, checkRecipeOverride) {
						return true
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:      sc.name,
							args:      sc.args,
							inEval:    cur.inEval || sc.inEval,
							fromValue: !cur.inEval && sc.fromValue,
							isPattern: sc.isPattern,
						})
					}
				}
			}
			for _, sub := range def.calls {
				resolvedArgs := make([]string, len(sub.args))
				for i, a := range sub.args {
					resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
				}
				queue = append(queue, makeTemplateCall{
					name:      sub.name,
					args:      resolvedArgs,
					inEval:    cur.inEval || sub.inEval,
					fromValue: !cur.inEval && sub.fromValue,
					isPattern: sub.isPattern,
				})
			}
		}
	}
	return false
}

// makefileSetsGOFLAGSForTarget reports whether makefileText defines or exports
// GOFLAGS in a way that can affect target: globally, via a target-specific or
// pattern-specific assignment matching target, via a non-private
// target-/pattern-specific assignment on a target that transitively depends on
// target (including through expanded Make prerequisite variables such as
// `all: $(TEST_TARGET)` or `ci: $(SUITES)`), via an evaluated `define` template
// (top-level or recipe-time), or via a non-private assignment on a target whose
// prerequisite graph contains an unresolved `$(...)` or `.SECONDEXPANSION:`
// `$$(...)` expansion that could reach target. Unrelated target-specific
// assignments such as `lint: export GOFLAGS := -mod=readonly` return false.
func makefileSetsGOFLAGSForTarget(makefileText, target string) bool {
	sets, _ := makefileSetsGOFLAGSForTargetWithStats(makefileText, target)
	return sets
}

func makefileSetsGOFLAGSForTargetWithStats(makefileText, target string) (bool, int) {
	logicalLines := makefileLogicalNonRecipeLines(makefileText)

	// Pass 1: build reverse prerequisite edges (`prereq -> parents`) and forward
	// prerequisite edges (`parent -> prereqs`) while tracking consistent
	// per-branch Make variable environments at read time.
	t1 := newMakeVarTracker()
	parentsOf := map[string][]string{}
	childrenOf := map[string][]string{}
	hasUnresolvedPrereq := map[string]bool{}
	defineDepth := 0
	secondExpansionSeen := false
	oneShellSeen := false
	addRulePrereqEdges := func(line string, envs []makeVarEnv, ov bool, steps *int) bool {
		rawTargets, rawPrereqs, ok := parseMakefileRulePrereqs(line)
		if !ok {
			return false
		}
		added := false
		// Expand targets and prerequisites together within each consistent
		// branch environment so correlated `ifeq`/`else` pairs (e.g.
		// `SUITE=unit, DEP=test` vs `SUITE=lint, DEP=lint`) never invent
		// cross-branch edges such as `ci-lint -> test`.
		for _, env := range envs {
			envSlice := []makeVarEnv{env}
			var envTargets []string
			for _, rawTgt := range rawTargets {
				cands, overflow := expandMakeTargetCandidatesInEnvs(rawTgt, envSlice, ov, steps)
				for _, c := range cands {
					if !slices.Contains(envTargets, c) {
						envTargets = append(envTargets, c)
					}
				}
				if strings.Contains(rawTgt, "$") {
					cliTgt := makeCommandLineOverridablePattern(rawTgt, env)
					for _, tok := range splitMakeWords(cliTgt) {
						if hasUnescapedMakeVarRef(tok) && !slices.Contains(envTargets, tok) {
							envTargets = append(envTargets, tok)
						}
					}
				}
				if overflow && !slices.Contains(envTargets, makeTargetOverflowSentinel) {
					envTargets = append(envTargets, makeTargetOverflowSentinel)
				}
			}
			if slices.Contains(rawTargets, ".SECONDEXPANSION") || slices.Contains(envTargets, ".SECONDEXPANSION") {
				if !secondExpansionSeen {
					added = true
				}
				secondExpansionSeen = true
			}
			if slices.Contains(rawTargets, ".ONESHELL") || slices.Contains(envTargets, ".ONESHELL") {
				if !oneShellSeen {
					added = true
				}
				oneShellSeen = true
			}
			var envPrereqs []string
			envHasUnresolvedPrereq := false
			for _, rawPr := range rawPrereqs {
				if secondExpansionSeen && hasSecondExpansionVarRef(rawPr) {
					envHasUnresolvedPrereq = true
				}
				if strings.Contains(rawPr, "$") {
					if cliPr := makeCommandLineOverridablePattern(rawPr, env); hasUnescapedMakeVarRef(cliPr) {
						envHasUnresolvedPrereq = true
						for _, tok := range splitMakeWords(cliPr) {
							if tok != "|" && hasUnescapedMakeVarRef(tok) && !slices.Contains(envPrereqs, tok) {
								envPrereqs = append(envPrereqs, tok)
							}
						}
					}
				}
				if steps != nil {
					*steps++
				}
				expPr, unresolvedPr, ovPr := expandMakeVarsChecked(rawPr, env, 0, false)
				if unresolvedPr || ovPr || (secondExpansionSeen && hasUnescapedMakeVarRef(expPr)) {
					envHasUnresolvedPrereq = true
				}
				for _, pr := range splitMakeWords(expPr) {
					if pr == "|" {
						continue
					}
					if !slices.Contains(envPrereqs, pr) {
						envPrereqs = append(envPrereqs, pr)
					}
				}
				if unresolvedPr {
					defPr, defU, _ := expandMakeVarsChecked(rawPr, env, 0, true)
					if !defU {
						for _, pr := range splitMakeWords(defPr) {
							if pr != "|" && !slices.Contains(envPrereqs, pr) {
								envPrereqs = append(envPrereqs, pr)
							}
						}
					}
				}
			}
			for _, tgt := range envTargets {
				if strings.HasPrefix(tgt, ".") {
					continue
				}
				if envHasUnresolvedPrereq {
					if !hasUnresolvedPrereq[tgt] {
						added = true
					}
					hasUnresolvedPrereq[tgt] = true
				}
				for _, pr := range envPrereqs {
					if !slices.Contains(parentsOf[pr], tgt) {
						parentsOf[pr] = append(parentsOf[pr], tgt)
						added = true
					}
					if !slices.Contains(childrenOf[tgt], pr) {
						childrenOf[tgt] = append(childrenOf[tgt], pr)
						added = true
					}
				}
			}
		}
		return added
	}
	for _, line := range logicalLines {
		trimmedLine := strings.TrimSpace(line)
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if t1.handleCondLine(trimmedLine) {
			continue
		}
		if _, _, _, ok := t1.handleDefineHeader(line); ok {
			defineDepth = 1
			continue
		}
		if t1.handleUndefine(line) {
			continue
		}
		if t1.handleGlobalVarAssign(line) {
			continue
		}
		addRulePrereqEdges(line, t1.envs, t1.overflow, &t1.steps)
	}

	skipsImplicitRules := makefileTargetsWithUnconditionalExplicitRecipe(makefileText, &t1.steps)
	for phonyTgt := range makefileUnconditionalPhonyTargets(logicalLines) {
		skipsImplicitRules[phonyTgt] = true
	}

	const maxCollectGraphNodes = 512
	collectGraph := func(seeds []string, adj map[string][]string, matchWildcards bool, forwardChildren bool) (map[string]bool, bool) {
		type graphNode struct {
			name      string
			usedRules []string
		}
		seen := make(map[string]bool, len(seeds))
		visitedRules := make(map[string][][]string, len(seeds))
		queue := make([]graphNode, 0, len(seeds))
		totalEnqueued := 0
		overflow := false
		isRuleSubset := func(sub, sup []string) bool {
			if len(sub) > len(sup) {
				return false
			}
			for _, r := range sub {
				if !slices.Contains(sup, r) {
					return false
				}
			}
			return true
		}
		enqueue := func(name string, usedRules []string) bool {
			for _, prev := range visitedRules[name] {
				if isRuleSubset(prev, usedRules) {
					return true
				}
			}
			if totalEnqueued >= maxCollectGraphNodes {
				overflow = true
				return false
			}
			totalEnqueued++
			seen[name] = true
			visitedRules[name] = append(visitedRules[name], usedRules)
			queue = append(queue, graphNode{name: name, usedRules: usedRules})
			return true
		}
		for _, s := range seeds {
			if !enqueue(s, nil) {
				return seen, true
			}
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, nxt := range adj[cur.name] {
				if !enqueue(nxt, cur.usedRules) {
					return seen, true
				}
			}
			if matchWildcards && cur.name != makeTargetOverflowSentinel {
				curWild := strings.Contains(cur.name, "$") || strings.Contains(cur.name, "%")
				curPct := strings.Contains(cur.name, "%")
				for k, nxts := range adj {
					if k == cur.name || k == makeTargetOverflowSentinel {
						continue
					}
					kPct := strings.Contains(k, "%")
					if !curWild && !strings.Contains(k, "$") && !kPct {
						continue
					}
					if forwardChildren {
						// Forward prerequisite walk (`childrenOf`):
						// (a) A CLI-overridable `$`-bearing prerequisite (e.g.
						// `$(SETUP_TARGET)` or `setup-$(ENV)`) can bind any
						// matching target `k` and pull in its prerequisites `nxts`.
						if strings.Contains(cur.name, "$") {
							if makeTargetsCanMatch(cur.name, k) {
								if !enqueue(k, cur.usedRules) {
									return seen, true
								}
								for _, nxt := range nxts {
									if !enqueue(nxt, cur.usedRules) {
										return seen, true
									}
								}
							}
							continue
						}
						// (b) A `%` pattern prerequisite (`init-%` reached from
						// `setup-$(ENV)` -> `setup-%` -> `init-%`) can bind any
						// matching concrete target `k` (`init-foo`) and pull in
						// its explicit prerequisites (`leaf`), even when `k` has
						// an explicit recipe or `.PHONY` declaration.
						if curPct {
							if !kPct && !strings.Contains(k, "$") && makeTargetOrPatternMatches(cur.name, k) {
								if !enqueue(k, cur.usedRules) {
									return seen, true
								}
								for _, nxt := range nxts {
									if !enqueue(nxt, cur.usedRules) {
										return seen, true
									}
								}
							}
							continue
						}
						// (c) A concrete target `cur` (`setup-ci`) without an
						// explicit recipe or `.PHONY` declaration can match an
						// implicit pattern rule `k` (`setup-%`) and pull in its
						// prerequisites (`init-%` -> `init-ci`). Per GNU Make
						// §10.4, do not reuse the same implicit pattern rule
						// twice in one chain.
						if kPct && !skipsImplicitRules[cur.name] {
							stem, ok := extractMakePatternStem(k, cur.name)
							if !ok {
								continue
							}
							for _, nxt := range nxts {
								ruleKey := k + "\x00" + nxt
								if slices.Contains(cur.usedRules, ruleKey) {
									continue
								}
								targetNode := nxt
								if inst, ok := instantiateMakePatternStem(nxt, stem); ok {
									targetNode = inst
								}
								nextUsed := append(slices.Clone(cur.usedRules), ruleKey)
								if !enqueue(targetNode, nextUsed) {
									return seen, true
								}
							}
						}
						continue
					}
					// Per GNU Make §4.6 and §10.5, a concrete target that is
					// unconditionally `.PHONY` or has an unconditional explicit
					// recipe does not trigger implicit `%` pattern-rule search.
					// Direction 1: `cur` is a pattern ancestor (`ci-%`) and `k`
					// is a concrete target (`ci-smoke`) depended on by `nxts`.
					if curPct && !kPct && !strings.Contains(k, "$") && skipsImplicitRules[k] {
						continue
					}
					// Direction 2: `cur` is a concrete prerequisite (`step-smoke`)
					// matching a pattern prerequisite `k` (`step-%` in `ci-%: step-%`).
					// Whether the implicit rule applies depends on the instantiated
					// parent (`ci-smoke`), NOT on whether `step-smoke` is `.PHONY`.
					// Per GNU Make §10.4, an implicit pattern rule cannot be
					// applied twice in the same chain (prevents `%.gz: %` loops).
					if kPct && !curPct && !strings.Contains(cur.name, "$") {
						stem, ok := extractMakePatternStem(k, cur.name)
						if !ok {
							continue
						}
						for _, nxt := range nxts {
							ruleKey := nxt + "\x00" + k
							if slices.Contains(cur.usedRules, ruleKey) {
								continue
							}
							targetNode := nxt
							if inst, ok := instantiateMakePatternStem(nxt, stem); ok {
								if !strings.Contains(inst, "$") && skipsImplicitRules[inst] {
									continue
								}
								targetNode = inst
							}
							nextUsed := append(slices.Clone(cur.usedRules), ruleKey)
							if !enqueue(targetNode, nextUsed) {
								return seen, true
							}
						}
						continue
					}
					if makeTargetsCanMatch(cur.name, k) {
						for _, nxt := range nxts {
							if !enqueue(nxt, cur.usedRules) {
								return seen, true
							}
						}
					}
				}
			}
		}
		return seen, overflow
	}
	var (
		ancestors                 map[string]bool
		targetsReachingUnresolved map[string]bool
		reachableRecipeTargets    map[string]bool
	)
	rebuildGraphs := func() bool {
		var ancOverflow, unresOverflow, reachOverflow bool
		ancestors, ancOverflow = collectGraph([]string{target}, parentsOf, true, false)
		if ancOverflow {
			return true
		}
		unresolvedSeeds := make([]string, 0, len(hasUnresolvedPrereq))
		for tgt := range hasUnresolvedPrereq {
			unresolvedSeeds = append(unresolvedSeeds, tgt)
		}
		targetsReachingUnresolved, unresOverflow = collectGraph(unresolvedSeeds, parentsOf, true, false)
		if unresOverflow {
			return true
		}
		ancestorList := make([]string, 0, len(ancestors))
		for anc := range ancestors {
			if anc != makeTargetOverflowSentinel {
				ancestorList = append(ancestorList, anc)
			}
		}
		reachableRecipeTargets, reachOverflow = collectGraph(ancestorList, childrenOf, true, true)
		return reachOverflow
	}
	if rebuildGraphs() {
		return true, t1.steps
	}

	t2 := newMakeVarTracker()
	totalSteps := func() int { return t1.steps + t2.steps }

	lineSetsGOFLAGSForTarget := func(trimmed string, lineEnvs []makeVarEnv, lineOv bool, fallbackEnvs []makeVarEnv, fallbackOv bool) bool {
		if isMakeGOFLAGSAssignment(trimmed) {
			return true
		}
		// Target-specific or pattern-specific variable assignment
		// (e.g. `test: override export GOFLAGS = -run=^$`, `%: GOFLAGS = ...`,
		// `all: GOFLAGS += ...`, `ci-$(SUITE): GOFLAGS = ...`).
		colonIdx := findUnescapedMakeColon(trimmed)
		if colonIdx > 0 && !containsUnescapedCharOutsideMakeVars(trimmed[:colonIdx], '=') {
			rhs := strings.TrimLeft(trimmed[colonIdx+1:], ": \t")
			if isMakeGOFLAGSAssignment(rhs) {
				isPrivate := makeVarHasPrivateModifier(rhs)
				if !isPrivate && ancestors[makeTargetOverflowSentinel] {
					return true
				}
				for _, rawPat := range splitMakeWords(trimmed[:colonIdx]) {
					pats, overflow := expandMakeTargetCandidatesInEnvs(rawPat, lineEnvs, lineOv, &t2.steps)
					if overflow {
						return true
					}
					if fallbackEnvs != nil {
						fbPats, fbOverflow := expandMakeTargetCandidatesInEnvs(rawPat, fallbackEnvs, fallbackOv, &t2.steps)
						if fbOverflow {
							return true
						}
						for _, p := range fbPats {
							if !slices.Contains(pats, p) {
								pats = append(pats, p)
							}
						}
					}
					for _, pat := range pats {
						if makeTargetOrPatternMatches(pat, target) {
							return true
						}
						if !isPrivate {
							patConcrete := !strings.Contains(pat, "%") && !strings.Contains(pat, "$")
							for anc := range ancestors {
								if anc == makeTargetOverflowSentinel {
									continue
								}
								if patConcrete && strings.Contains(anc, "%") && skipsImplicitRules[pat] {
									continue
								}
								if makeTargetsCanMatch(pat, anc) {
									return true
								}
							}
							for uTgt := range targetsReachingUnresolved {
								if uTgt == makeTargetOverflowSentinel {
									continue
								}
								if patConcrete && strings.Contains(uTgt, "%") && skipsImplicitRules[pat] {
									continue
								}
								if makeTargetsCanMatch(pat, uTgt) {
									return true
								}
							}
						}
					}
					// Non-`override` variables (`:=`, `=`, `?=`) can be
					// overridden from the `make VAR=...` command line (e.g.
					// `SUITE := smoke` + `make SUITE=test integration-test`),
					// so verify whether the overridable pattern can bind target
					// or any ancestor.
					if strings.Contains(rawPat, "$") {
						for _, env := range lineEnvs {
							cliPat := makeCommandLineOverridablePattern(rawPat, env)
							if !strings.Contains(cliPat, "$") {
								continue
							}
							if makeUnresolvedTargetCanMatch(cliPat, target) {
								return true
							}
							if !isPrivate {
								for anc := range ancestors {
									if anc != makeTargetOverflowSentinel && makeTargetsCanMatch(cliPat, anc) {
										return true
									}
								}
								for uTgt := range targetsReachingUnresolved {
									if uTgt != makeTargetOverflowSentinel && makeTargetsCanMatch(cliPat, uTgt) {
										return true
									}
								}
							}
						}
					}
				}
			}
		}
		return false
	}

	// Pass 2: track consistent branch environments at read time while recording
	// `define` bodies, global wrapper variable references, and top-level +
	// recipe-time `$(eval ...)` / `$(call ...)` / immediate-assignment / direct
	// `define` recipe refs with accurate GNU Make flavor evaluation timing.
	type makeEvalSite struct {
		calls            []makeTemplateCall
		evalBodies       []string
		dynamic          bool
		dynamicInEval    bool
		envs             []makeVarEnv
		overflow         bool
		checkShellExport bool
		defsSnapshot     map[string]makeTemplateDef
	}
	templateDefs := map[string]makeTemplateDef{}
	var defCondStack makeTemplateDefCondStack
	isDefineTemplate := map[string]bool{}
	var unresolvedDefineLines []string
	var evalSites []makeEvalSite
	type topLevelTargetGOFLAGSLine struct {
		trimmed  string
		envs     []makeVarEnv
		overflow bool
	}
	var topLevelTargetGOFLAGSLines []topLevelTargetGOFLAGSLine
	pass2DefineDepth := 0
	var currentDefineNames []string
	currentDefineUnresolved := false
	currentDefineImmediate := false
	currentDefineOverride := false
	currentDefineOp := "="
	var currentDefineSkipQmark map[string]bool
	var currentDefineLines []string

	recordEvalSite := func(calls []makeTemplateCall, evalBodies []string, dyn, dynInEval bool, envs []makeVarEnv, ov bool, checkShellExport bool, snapshot map[string]makeTemplateDef) {
		if len(calls) == 0 && len(evalBodies) == 0 && !dyn {
			return
		}
		evalSites = append(evalSites, makeEvalSite{
			calls:            slices.Clone(calls),
			evalBodies:       slices.Clone(evalBodies),
			dynamic:          dyn,
			dynamicInEval:    dynInEval,
			envs:             cloneMakeVarEnvs(envs),
			overflow:         ov,
			checkShellExport: checkShellExport,
			defsSnapshot:     snapshot,
		})
	}

	for _, line := range logicalLines {
		trimmed := stripUnescapedMakeComment(line)
		if pass2DefineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				pass2DefineDepth++
				continue
			}
			if isMakeEndefLine(line) {
				pass2DefineDepth--
				if pass2DefineDepth == 0 {
					if currentDefineImmediate {
						snap := cloneMakeTemplateDefs(templateDefs)
						for _, defLine := range currentDefineLines {
							trimmedDef := stripUnescapedMakeComment(defLine)
							if trimmedDef == "" {
								continue
							}
							called, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmedDef, false, true, false, t2.envs, t2.overflow, &t2.steps)
							recordEvalSite(called, evalBodies, dyn, false, t2.envs, t2.overflow, false, snap)
						}
						frozen := freezeImmediateTemplateDef(currentDefineLines, snap, t2.envs, t2.overflow, &t2.steps)
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								frozenCopy := frozen
								frozenCopy.override = prev.override || currentDefineOverride
								frozenCopy.partialOverride = false
								templateDefs[name] = frozenCopy
							} else {
								mergeMakeTemplateDef(&prev, frozen)
								if currentDefineOverride {
									prev.override = true
									prev.partialOverride = false
								}
								templateDefs[name] = prev
							}
						}
					} else if !currentDefineUnresolved {
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp == "?=" && currentDefineSkipQmark[name] {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								prev = makeTemplateDef{override: prev.override || currentDefineOverride}
							} else if currentDefineOverride {
								prev.override = true
								prev.partialOverride = false
							}
							for _, defLine := range currentDefineLines {
								collectTemplateDefLine(&prev, defLine, true, &t2.steps)
							}
							templateDefs[name] = prev
						}
					}
					currentDefineNames = nil
					currentDefineUnresolved = false
					currentDefineImmediate = false
					currentDefineOverride = false
					currentDefineOp = "="
					currentDefineSkipQmark = nil
					currentDefineLines = nil
				}
				continue
			}
			if trimmed == "" {
				continue
			}
			currentDefineLines = append(currentDefineLines, trimmed)
			if currentDefineUnresolved {
				if lineSetsGOFLAGSForTarget(trimmed, t2.envs, t2.overflow, t1.envs, t1.overflow) {
					return true, totalSteps()
				}
				unresolvedDefineLines = append(unresolvedDefineLines, trimmed)
			}
			continue
		}
		if trimmed == "" {
			continue
		}
		if t2.handleCondLine(strings.TrimSpace(line)) {
			defCondStack.handleCondLine(strings.TrimSpace(line), &templateDefs)
			called, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, t2.envs, t2.overflow, &t2.steps)
			recordEvalSite(called, evalBodies, dyn, false, t2.envs, t2.overflow, false, cloneMakeTemplateDefs(templateDefs))
			continue
		}
		var preDefineSkipQmark map[string]bool
		if defNamePre, defOpPre, _, okPre := parseMakeDefineHeaderWithOp(line); okPre && defOpPre == "?=" {
			preCands, preOv := expandMakeTargetCandidatesInEnvs(defNamePre, t2.envs, t2.overflow, &t2.steps)
			preDefineSkipQmark = map[string]bool{}
			for _, cand := range preCands {
				if !strings.Contains(cand, "$") {
					preDefineSkipQmark[cand] = !t2.overflow && !preOv && makeVarAlwaysDefined(t2.envs, cand)
				}
			}
		}
		if defName, defOp, cands, overflow, ok := t2.handleDefineHeaderWithOp(line); ok {
			_, _, defIsOverride, _ := parseMakeDefineHeaderWithOp(line)
			if isMakeGOFLAGSAssignment(trimmed) || overflow {
				return true, totalSteps()
			}
			if strings.Contains(defName, "$") {
				lhsCalls, lhsEvals, lhsDyn := scanMakeTemplateInvocationsEx(defName, false, true, false, t2.envs, t2.overflow, &t2.steps)
				recordEvalSite(lhsCalls, lhsEvals, lhsDyn, false, t2.envs, t2.overflow, false, cloneMakeTemplateDefs(templateDefs))
			}
			var concreteNames []string
			immediate := false
			for _, cand := range cands {
				if cand == "GOFLAGS" {
					return true, totalSteps()
				}
				if !strings.Contains(cand, "$") && !slices.Contains(concreteNames, cand) {
					concreteNames = append(concreteNames, cand)
					isDefineTemplate[cand] = true
					if isMakeImmediateAssignOp(defOp, t2.envs, cand) {
						immediate = true
					}
				}
			}
			if len(concreteNames) == 0 && (defOp == ":=" || defOp == "::=" || defOp == ":::=" || defOp == "!=") {
				immediate = true
			}
			pass2DefineDepth = 1
			currentDefineNames = concreteNames
			currentDefineUnresolved = len(concreteNames) == 0
			currentDefineImmediate = immediate
			currentDefineOverride = defIsOverride
			currentDefineOp = defOp
			currentDefineSkipQmark = preDefineSkipQmark
			currentDefineLines = nil
			continue
		}
		if undefName, undefIsOverride, ok := parseMakeUndefine(line); ok {
			cands, _ := expandMakeTargetCandidatesInEnvs(undefName, t2.envs, t2.overflow, &t2.steps)
			for _, cand := range cands {
				if prev, exists := templateDefs[cand]; exists {
					if undefIsOverride {
						delete(templateDefs, cand)
					} else if !prev.override && !prev.partialOverride {
						delete(templateDefs, cand)
					}
				}
			}
			t2.handleUndefine(line)
			continue
		}
		if lineSetsGOFLAGSForTarget(trimmed, t2.envs, t2.overflow, nil, false) {
			return true, totalSteps()
		}
		if colonIdx := findUnescapedMakeColon(trimmed); colonIdx > 0 && !containsUnescapedCharOutsideMakeVars(trimmed[:colonIdx], '=') {
			rhs := strings.TrimLeft(trimmed[colonIdx+1:], ": \t")
			if isMakeGOFLAGSAssignment(rhs) {
				topLevelTargetGOFLAGSLines = append(topLevelTargetGOFLAGSLines, topLevelTargetGOFLAGSLine{
					trimmed:  trimmed,
					envs:     cloneMakeVarEnvs(t2.envs),
					overflow: t2.overflow,
				})
			}
		}
		varName, varOp, varVal, varIsOverride, isAssign := parseMakeGlobalVarAssign(line)
		_, _, _, _, _, _, isRuleHeader := parseMakefileTargetHeaderWithState(line)
		if isAssign {
			prevDef := templateDefs[varName]
			if prevDef.override && !varIsOverride {
				t2.handleGlobalVarAssign(line)
				continue
			}
			// Per GNU Make §6.5, `?=` is a complete no-op when the variable is
			// already unconditionally defined on the current branch.
			if varOp == "?=" && !t2.overflow && makeVarAlwaysDefined(t2.envs, varName) {
				t2.handleGlobalVarAssign(line)
				continue
			}
			immediate := isMakeImmediateAssignOp(varOp, t2.envs, varName)
			snap := cloneMakeTemplateDefs(templateDefs)
			if immediate && varVal != "" {
				called, evalBodies, dyn := scanMakeTemplateInvocationsEx(varVal, false, true, false, t2.envs, t2.overflow, &t2.steps)
				recordEvalSite(called, evalBodies, dyn, false, t2.envs, t2.overflow, false, snap)
			}
			canReplace := varOp != "+=" && varOp != "?=" && (!prevDef.partialOverride || varIsOverride)
			if canReplace {
				delete(templateDefs, varName)
			}
			if varVal != "" {
				// Record template references held in global wrapper variables
				// (e.g. `WRAPPER = $(PROD_FLAGS)`, `WRAPPER := $(value PROD_FLAGS)`,
				// `apply = $(eval $(1))`, or `enable_fast = $(eval GOFLAGS := -short)`),
				// freezing expanded lines on immediate assignments (`:=`/`::=`/
				// `:::=`/simple `+=`) so later redefinitions cannot erase them.
				if immediate {
					frozen := freezeImmediateTemplateDef([]string{varVal}, snap, t2.envs, t2.overflow, &t2.steps)
					if canReplace {
						frozen.override = prevDef.override || varIsOverride
						frozen.partialOverride = false
						templateDefs[varName] = frozen
					} else {
						def := templateDefs[varName]
						mergeMakeTemplateDef(&def, frozen)
						if varIsOverride {
							def.override = true
							def.partialOverride = false
						}
						templateDefs[varName] = def
					}
				} else {
					def := templateDefs[varName]
					if varIsOverride {
						def.override = true
						def.partialOverride = false
					} else {
						def.override = def.override || prevDef.override
					}
					collectTemplateDefLine(&def, varVal, true, &t2.steps)
					templateDefs[varName] = def
				}
			} else if varIsOverride {
				templateDefs[varName] = makeTemplateDef{override: true}
			}
			t2.handleGlobalVarAssign(line)
			continue
		}
		// Standalone top-level `$(call set_short,test)` or `$(TEST_FLAGS)`
		// without `$(eval)` expands directly into Makefile syntax.
		isStandaloneTopLevel := !isRuleHeader && !isMakeTopLevelDirective(trimmed)
		called, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, isStandaloneTopLevel, t2.envs, t2.overflow, &t2.steps)
		recordEvalSite(called, evalBodies, dyn, isStandaloneTopLevel, t2.envs, t2.overflow, false, cloneMakeTemplateDefs(templateDefs))
	}

	finalTemplateCanReachEval := computeTemplatesReachingEval(templateDefs)

	// Extract rule prerequisite edges emitted by evaluated templates and
	// `$(eval ...)` bodies (while continuing to ignore unused `define` blocks)
	// so rules such as `define QUICK\nci-quick: export GOFLAGS := -short\n
	// ci-quick: test\nendef\n$(eval $(QUICK))` contribute to the prerequisite
	// graph before target-specific GOFLAGS and recipe reachability checks run.
	collectEvaluatedPrereqEdges := func(sites []makeEvalSite) bool {
		edgesAdded := false
		addLines := func(lines []string, siteEnvs []makeVarEnv, siteOv bool) {
			if len(lines) == 0 {
				return
			}
			for _, jl := range makefileLogicalNonRecipeLines(strings.Join(lines, "\n")) {
				if addRulePrereqEdges(jl, siteEnvs, siteOv, &t2.steps) {
					edgesAdded = true
				}
			}
		}
		addEvalBody := func(eb string, siteEnvs []makeVarEnv, siteOv bool) {
			if isSingleLineNonGOFLAGSAssign(eb) {
				return
			}
			candTexts, _ := extractMakeEvalCandidateTexts(eb)
			for _, candText := range candTexts {
				addLines(strings.Split(candText, "\n"), siteEnvs, siteOv)
			}
		}
		addAllDefs := func(defs map[string]makeTemplateDef, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool) {
			addLines(unresolvedDefineLines, siteEnvs, siteOv)
			var names []string
			for name := range defs {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				def := defs[name]
				if onlyEvalCapable {
					for _, eb := range def.singleEvalBodies {
						addEvalBody(eb, siteEnvs, siteOv)
					}
					continue
				}
				addLines(def.rawLines, siteEnvs, siteOv)
			}
		}
		for _, site := range sites {
			siteDefs := site.defsSnapshot
			siteCanReachEval := finalTemplateCanReachEval
			if siteDefs == nil {
				siteDefs = templateDefs
			} else {
				siteCanReachEval = computeTemplatesReachingEval(siteDefs)
			}
			for _, eb := range site.evalBodies {
				addEvalBody(eb, site.envs, site.overflow)
			}
			if site.dynamic {
				addAllDefs(siteDefs, site.envs, site.overflow, !site.dynamicInEval)
			}
			const (
				maxPerTemplateCalls  = 8
				maxTemplateBFSStates = 128
			)
			visited := map[string]bool{}
			perTemplateCount := map[string]int{}
			queue := slices.Clone(site.calls)
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				if cur.isPattern {
					addLines(unresolvedDefineLines, site.envs, site.overflow)
					var matched []string
					for defName := range siteDefs {
						if makeUnresolvedTargetCanMatch(cur.name, defName) {
							matched = append(matched, defName)
						}
					}
					slices.Sort(matched)
					for _, defName := range matched {
						queue = append(queue, makeTemplateCall{
							name:         defName,
							args:         cur.args,
							inEval:       cur.inEval,
							fromOneShell: cur.fromOneShell,
						})
					}
					continue
				}
				if cur.fromValue && !cur.inEval {
					continue
				}
				if !cur.inEval && !siteCanReachEval[cur.name] {
					continue
				}
				key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
				if cur.inEval {
					key = "E\x00" + key
				}
				if visited[key] || len(visited) >= maxTemplateBFSStates || perTemplateCount[cur.name] >= maxPerTemplateCalls {
					continue
				}
				visited[key] = true
				perTemplateCount[cur.name]++
				def := siteDefs[cur.name]
				body := def.rawLines
				for _, eb := range def.singleEvalBodies {
					substEB := substituteMakeCallArgs(eb, cur.args)
					addEvalBody(substEB, site.envs, site.overflow)
					ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
					for _, neb := range ebNested {
						addEvalBody(neb, site.envs, site.overflow)
					}
					if ebDyn {
						addAllDefs(siteDefs, site.envs, site.overflow, false)
					}
					for _, ec := range ebCalls {
						queue = append(queue, makeTemplateCall{
							name:         ec.name,
							args:         ec.args,
							inEval:       true,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    ec.fromValue,
							isPattern:    ec.isPattern,
						})
					}
				}
				if cur.inEval {
					for _, eb := range def.doubleEvalBodies {
						substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
						addEvalBody(substEB, site.envs, site.overflow)
						ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
						for _, neb := range ebNested {
							addEvalBody(neb, site.envs, site.overflow)
						}
						if ebDyn {
							addAllDefs(siteDefs, site.envs, site.overflow, false)
						}
						for _, ec := range ebCalls {
							queue = append(queue, makeTemplateCall{
								name:         ec.name,
								args:         ec.args,
								inEval:       true,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    ec.fromValue,
								isPattern:    ec.isPattern,
							})
						}
					}
					substLines := make([]string, 0, len(body))
					for _, bodyLine := range body {
						substLines = append(substLines, substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args))
					}
					addLines(substLines, site.envs, site.overflow)
				}
				if def.dynamic {
					stillDynamic := len(body) == 0 || def.unresolvedDynamic
					for _, bodyLine := range body {
						substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
						subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
						for _, eb := range subEvalBodies {
							addEvalBody(eb, site.envs, site.overflow)
						}
						if subDyn {
							stillDynamic = true
						}
						for _, sc := range subCalls {
							queue = append(queue, makeTemplateCall{
								name:         sc.name,
								args:         sc.args,
								inEval:       cur.inEval || sc.inEval,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    !cur.inEval && sc.fromValue,
								isPattern:    sc.isPattern,
							})
						}
					}
					if stillDynamic {
						addAllDefs(siteDefs, site.envs, site.overflow, !cur.inEval)
					}
				}
				if len(cur.args) > 0 && len(body) > 0 {
					for _, bodyLine := range body {
						if !cur.inEval && !strings.Contains(bodyLine, "eval") && !strings.Contains(bodyLine, "call") {
							continue
						}
						substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
						subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
						for _, eb := range subEvalBodies {
							addEvalBody(eb, site.envs, site.overflow)
						}
						if subDyn {
							addAllDefs(siteDefs, site.envs, site.overflow, !cur.inEval)
						}
						for _, sc := range subCalls {
							queue = append(queue, makeTemplateCall{
								name:         sc.name,
								args:         sc.args,
								inEval:       cur.inEval || sc.inEval,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    !cur.inEval && sc.fromValue,
								isPattern:    sc.isPattern,
							})
						}
					}
				}
				for _, sub := range def.calls {
					resolvedArgs := make([]string, len(sub.args))
					for i, a := range sub.args {
						resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
					}
					queue = append(queue, makeTemplateCall{
						name:         sub.name,
						args:         resolvedArgs,
						inEval:       cur.inEval || sub.inEval,
						fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name] && !sub.inEval,
						fromValue:    !cur.inEval && sub.fromValue,
						isPattern:    sub.isPattern,
					})
				}
			}
		}
		return edgesAdded
	}

	if collectEvaluatedPrereqEdges(evalSites) {
		if rebuildGraphs() {
			return true, totalSteps()
		}
		for _, tl := range topLevelTargetGOFLAGSLines {
			if lineSetsGOFLAGSForTarget(tl.trimmed, tl.envs, tl.overflow, nil, false) {
				return true, totalSteps()
			}
		}
	}

	// Inspect recipe-time Make `$(eval ...)` across target, its prerequisites,
	// ancestors, and unresolved-target rules. Shell-level `.ONESHELL:` exports
	// (direct `export GOFLAGS=...`, `$(FLAGS)`, `$(value FLAGS)`, and
	// `$(call setup_flags,...)`) only share a shell within target's own recipe
	// (each target runs in its own shell process even under `.ONESHELL:`), so
	// unrelated sibling recipes such as `lint:` never contaminate `test:`.
	recipeEvalStart := len(evalSites)
	if oneShellSeen || len(isDefineTemplate) > 0 || strings.Contains(makefileText, "eval") || strings.Contains(makefileText, "call") {
		for _, entry := range extractMakefileRecipeLinesByTarget(makefileText, &t2.steps) {
			isTargetRecipe := entry.unresolved || entry.overflow
			reachable := isTargetRecipe
			if !isTargetRecipe {
				for _, tgt := range entry.targets {
					tgtIsPattern := strings.Contains(tgt, "%")
					if makeTargetOrPatternMatches(tgt, target) && (!tgtIsPattern || !skipsImplicitRules[target]) {
						isTargetRecipe = true
						reachable = true
						break
					}
					if reachableRecipeTargets[tgt] || ancestors[tgt] {
						reachable = true
						continue
					}
					for rTgt := range reachableRecipeTargets {
						if rTgt == makeTargetOverflowSentinel {
							continue
						}
						if strings.Contains(rTgt, "$") {
							if makeTargetsCanMatch(rTgt, tgt) {
								reachable = true
								break
							}
							continue
						}
						if !tgtIsPattern && strings.Contains(rTgt, "%") && makeTargetOrPatternMatches(rTgt, tgt) {
							reachable = true
							break
						}
						if tgtIsPattern && !strings.Contains(rTgt, "%") && !skipsImplicitRules[rTgt] && makeTargetOrPatternMatches(tgt, rTgt) {
							reachable = true
							break
						}
					}
					if !reachable {
						for aTgt := range ancestors {
							if aTgt == makeTargetOverflowSentinel {
								continue
							}
							if strings.Contains(aTgt, "$") {
								if makeTargetsCanMatch(aTgt, tgt) {
									reachable = true
									break
								}
								continue
							}
							if !tgtIsPattern && strings.Contains(aTgt, "%") && makeTargetOrPatternMatches(aTgt, tgt) {
								reachable = true
								break
							}
							if tgtIsPattern && !strings.Contains(aTgt, "%") && !skipsImplicitRules[aTgt] && makeTargetOrPatternMatches(tgt, aTgt) {
								reachable = true
								break
							}
						}
					}
				}
			}
			if !reachable {
				continue
			}
			if oneShellSeen && isTargetRecipe {
				strippedRecipe, _ := stripMakeRecipePrefixes(entry.recipeLine)
				for _, sub := range splitShellSimpleCommands(strippedRecipe, true) {
					if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
						return true, totalSteps()
					}
				}
			}
			called, evalBodies, dyn := scanMakeTemplateInvocationsEx(entry.recipeLine, false, true, false, t1.envs, t1.overflow, &t2.steps)
			if isTargetRecipe {
				if oneShellSeen {
					for i := range called {
						if !called[i].inEval {
							called[i].inEval = true
							called[i].fromOneShell = true
						}
					}
				}
				for _, ref := range makeRecipeDirectVarRefs(entry.recipeLine) {
					if isDefineTemplate[ref] || (oneShellSeen && len(templateDefs[ref].rawLines) > 0) {
						called = append(called, makeTemplateCall{name: ref, inEval: true, fromOneShell: oneShellSeen})
					}
				}
				recordEvalSite(called, evalBodies, dyn, false, t1.envs, t1.overflow, true, nil)
			} else {
				for _, ref := range makeRecipeDirectVarRefs(entry.recipeLine) {
					if isDefineTemplate[ref] && finalTemplateCanReachEval[ref] {
						called = append(called, makeTemplateCall{name: ref})
					}
				}
				recordEvalSite(called, evalBodies, dyn, false, t1.envs, t1.overflow, false, nil)
			}
		}
	}
	if len(evalSites) > recipeEvalStart && collectEvaluatedPrereqEdges(evalSites[recipeEvalStart:]) {
		if rebuildGraphs() {
			return true, totalSteps()
		}
		for _, tl := range topLevelTargetGOFLAGSLines {
			if lineSetsGOFLAGSForTarget(tl.trimmed, tl.envs, tl.overflow, nil, false) {
				return true, totalSteps()
			}
		}
	}

	evalBodySetsGOFLAGS := func(eb string, siteEnvs []makeVarEnv, siteOv bool) bool {
		if isSingleLineNonGOFLAGSAssign(eb) {
			return false
		}
		candTexts, genExprs := extractMakeEvalCandidateTexts(eb)
		for _, candText := range candTexts {
			for _, ebLine := range strings.Split(candText, "\n") {
				if ebTrim := stripUnescapedMakeComment(ebLine); ebTrim != "" && lineSetsGOFLAGSForTarget(ebTrim, siteEnvs, siteOv, t1.envs, t1.overflow) {
					return true
				}
			}
		}
		for _, gen := range genExprs {
			if strings.HasPrefix(gen, "shell ") || strings.HasPrefix(gen, "shell\t") ||
				strings.Contains(gen, "GOFLAGS") ||
				((strings.Contains(gen, "=") || strings.Contains(gen, ":")) && strings.Contains(gen, "$")) {
				return true
			}
		}
		return false
	}

	bodyLineSetsGOFLAGS := func(bodyLine string, siteEnvs []makeVarEnv, siteOv bool, checkShellExport bool) bool {
		if lineSetsGOFLAGSForTarget(bodyLine, siteEnvs, siteOv, t1.envs, t1.overflow) {
			return true
		}
		if (strings.Contains(bodyLine, "$(") || strings.Contains(bodyLine, "${")) &&
			evalBodySetsGOFLAGS(bodyLine, siteEnvs, siteOv) {
			return true
		}
		if !checkShellExport {
			return false
		}
		// Also catch shell-syntax GOFLAGS exports inside `.ONESHELL:` target
		// recipes / `define` / `$(call ...)` expansions (e.g. `export GOFLAGS=-short`,
		// `echo ok; export GOFLAGS=-short`, `GOFLAGS=-short`).
		stripped, _ := stripMakeRecipePrefixes(bodyLine)
		for _, sub := range splitShellSimpleCommands(stripped, true) {
			if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
				return true
			}
		}
		return false
	}

	anyDefineCanSetGOFLAGSAt := func(defs map[string]makeTemplateDef, siteEnvs []makeVarEnv, siteOv bool, checkShellExport bool, onlyEvalCapable bool) bool {
		for _, bodyLine := range unresolvedDefineLines {
			if bodyLineSetsGOFLAGS(bodyLine, siteEnvs, siteOv, checkShellExport) {
				return true
			}
		}
		for _, def := range defs {
			if def.freezeOverflow {
				return true
			}
			if onlyEvalCapable {
				for _, eb := range def.singleEvalBodies {
					if evalBodySetsGOFLAGS(eb, siteEnvs, siteOv) {
						return true
					}
				}
				continue
			}
			for _, bodyLine := range def.rawLines {
				if bodyLineSetsGOFLAGS(bodyLine, siteEnvs, siteOv, checkShellExport) {
					return true
				}
			}
		}
		return false
	}

	oneShellCapRelevant := func(body []string, args []string) bool {
		for _, s := range body {
			if strings.Contains(s, "GOFLAGS") || strings.Contains(s, "export") || strings.Contains(s, "=") || strings.Contains(s, "eval") {
				return true
			}
		}
		for _, a := range args {
			if strings.Contains(a, "GOFLAGS") || strings.Contains(a, "export") || strings.Contains(a, "=") || strings.Contains(a, "eval") {
				return true
			}
		}
		return false
	}

	for _, site := range evalSites {
		siteDefs := site.defsSnapshot
		siteCanReachEval := finalTemplateCanReachEval
		if siteDefs == nil {
			siteDefs = templateDefs
		} else {
			siteCanReachEval = computeTemplatesReachingEval(siteDefs)
		}
		for _, eb := range site.evalBodies {
			if evalBodySetsGOFLAGS(eb, site.envs, site.overflow) {
				return true, totalSteps()
			}
		}
		if site.dynamic && anyDefineCanSetGOFLAGSAt(siteDefs, site.envs, site.overflow, site.checkShellExport, !site.dynamicInEval) {
			return true, totalSteps()
		}
		const (
			maxPerTemplateCalls  = 8
			maxTemplateBFSStates = 128
		)
		visited := map[string]bool{}
		perTemplateCount := map[string]int{}
		queue := slices.Clone(site.calls)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.isPattern {
				for _, bodyLine := range unresolvedDefineLines {
					if bodyLineSetsGOFLAGS(bodyLine, site.envs, site.overflow, site.checkShellExport) {
						return true, totalSteps()
					}
				}
				var matched []string
				for defName := range siteDefs {
					if makeUnresolvedTargetCanMatch(cur.name, defName) {
						matched = append(matched, defName)
					}
				}
				slices.Sort(matched)
				for _, defName := range matched {
					queue = append(queue, makeTemplateCall{
						name:         defName,
						args:         cur.args,
						inEval:       cur.inEval,
						fromOneShell: cur.fromOneShell,
					})
				}
				continue
			}
			// `$(value VAR)` returns VAR's literal unexpanded text without
			// executing any `$(eval ...)` inside VAR unless already inside `eval`.
			if cur.fromValue && !cur.inEval {
				continue
			}
			// Skip pure value-returning helpers (e.g. recursive `find-root`)
			// that are neither inside `$(eval ...)` nor capable of invoking
			// `$(eval ...)` transitively.
			if !cur.inEval && !siteCanReachEval[cur.name] {
				continue
			}
			key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
			if cur.inEval {
				key = "E\x00" + key
			}
			if visited[key] {
				continue
			}
			def := siteDefs[cur.name]
			if def.freezeOverflow {
				return true, totalSteps()
			}
			body := def.rawLines
			if len(visited) >= maxTemplateBFSStates || perTemplateCount[cur.name] >= maxPerTemplateCalls {
				if cur.fromOneShell && !siteCanReachEval[cur.name] && !oneShellCapRelevant(body, cur.args) {
					continue
				}
				// Fail closed if an eval-capable or GOFLAGS-relevant template exceeds BFS bounds.
				return true, totalSteps()
			}
			visited[key] = true
			perTemplateCount[cur.name]++
			for _, eb := range def.singleEvalBodies {
				substEB := substituteMakeCallArgs(eb, cur.args)
				if evalBodySetsGOFLAGS(substEB, site.envs, site.overflow) {
					return true, totalSteps()
				}
				ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
				for _, neb := range ebNested {
					if evalBodySetsGOFLAGS(neb, site.envs, site.overflow) {
						return true, totalSteps()
					}
				}
				if ebDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.envs, site.overflow, site.checkShellExport, false) {
					return true, totalSteps()
				}
				for _, ec := range ebCalls {
					queue = append(queue, makeTemplateCall{
						name:         ec.name,
						args:         ec.args,
						inEval:       true,
						fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
						fromValue:    ec.fromValue,
						isPattern:    ec.isPattern,
					})
				}
			}
			if cur.inEval {
				for _, eb := range def.doubleEvalBodies {
					substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
					if evalBodySetsGOFLAGS(substEB, site.envs, site.overflow) {
						return true, totalSteps()
					}
					ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
					for _, neb := range ebNested {
						if evalBodySetsGOFLAGS(neb, site.envs, site.overflow) {
							return true, totalSteps()
						}
					}
					if ebDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.envs, site.overflow, site.checkShellExport, false) {
						return true, totalSteps()
					}
					for _, ec := range ebCalls {
						queue = append(queue, makeTemplateCall{
							name:         ec.name,
							args:         ec.args,
							inEval:       true,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    ec.fromValue,
							isPattern:    ec.isPattern,
						})
					}
				}
				for _, bodyLine := range body {
					substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
					if bodyLineSetsGOFLAGS(substLine, site.envs, site.overflow, site.checkShellExport) {
						return true, totalSteps()
					}
				}
			}
			if def.dynamic {
				stillDynamic := len(body) == 0 || def.unresolvedDynamic
				for _, bodyLine := range body {
					substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
					for _, eb := range subEvalBodies {
						if evalBodySetsGOFLAGS(eb, site.envs, site.overflow) {
							return true, totalSteps()
						}
					}
					if subDyn {
						stillDynamic = true
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:         sc.name,
							args:         sc.args,
							inEval:       cur.inEval || sc.inEval,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    !cur.inEval && sc.fromValue,
							isPattern:    sc.isPattern,
						})
					}
				}
				if stillDynamic && anyDefineCanSetGOFLAGSAt(siteDefs, site.envs, site.overflow, site.checkShellExport, !cur.inEval) {
					return true, totalSteps()
				}
			}
			// Substitute `$(call ...)` arguments into template bodies so
			// wrappers like `apply = $(eval $(1))` called via
			// `$(call apply,$(CI_FLAGS))` or `.ONESHELL` `$(call wrap,$(FLAGS))`
			// evaluate cleanly.
			if len(cur.args) > 0 && len(body) > 0 {
				for _, bodyLine := range body {
					if !cur.inEval && !strings.Contains(bodyLine, "eval") && !strings.Contains(bodyLine, "call") {
						continue
					}
					substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
					for _, eb := range subEvalBodies {
						if evalBodySetsGOFLAGS(eb, site.envs, site.overflow) {
							return true, totalSteps()
						}
					}
					if subDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.envs, site.overflow, site.checkShellExport, !cur.inEval) {
						return true, totalSteps()
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:         sc.name,
							args:         sc.args,
							inEval:       cur.inEval || sc.inEval,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    !cur.inEval && sc.fromValue,
							isPattern:    sc.isPattern,
						})
					}
				}
			}
			for _, sub := range def.calls {
				resolvedArgs := make([]string, len(sub.args))
				for i, a := range sub.args {
					resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
				}
				queue = append(queue, makeTemplateCall{
					name:         sub.name,
					args:         resolvedArgs,
					inEval:       cur.inEval || sub.inEval,
					fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name] && !sub.inEval,
					fromValue:    !cur.inEval && sub.fromValue,
					isPattern:    sub.isPattern,
				})
			}
		}
	}
	return false, totalSteps()
}

// makeExprHeadToken returns the leading token of a Make `$(...)` expression
// up to the first unnested whitespace, comma, or colon so callers can detect
// computed variable/function names such as `$($(PROFILE)_FLAGS)`.
func makeExprHeadToken(inner string) string {
	varDepth := 0
	for i := 0; i < len(inner); i++ {
		if inner[i] == '$' && i+1 < len(inner) && (inner[i+1] == '(' || inner[i+1] == '{') {
			varDepth++
			i++
			continue
		}
		if varDepth > 0 {
			if inner[i] == ')' || inner[i] == '}' {
				varDepth--
			}
			continue
		}
		switch inner[i] {
		case ' ', '\t', ',', ':':
			return inner[:i]
		}
	}
	return inner
}

// scanMakeTemplateInvocationsEx scans s for unescaped GNU Make
// `$(call NAME,...)`, `${call NAME,...}`, `$(eval ...)` / `${eval ...}`, and
// (when inside `$(eval)`, inside a `define` template body, or with
// trackDirectRefs enabled) direct variable references `$(NAME)` / `$(value NAME)`
// and computed names `$($(PROFILE)_FLAGS)`. When inDefineBody is true, `$$(...)`
// / `$${...}` forms are also inspected. If envs is non-nil, computed names are
// expanded against envs and set dynamic=true whenever expansion overflows or
// leaves unresolved `$` references.
func scanMakeTemplateInvocationsEx(s string, inDefineBody, trackDirectRefs, initialInEval bool, envs []makeVarEnv, globalOverflow bool, steps *int) (calls []makeTemplateCall, evalBodies []string, dynamic bool) {
	calls, evalBodies, dynOut, dynIn := scanMakeTemplateInvocationsDetailed(s, inDefineBody, trackDirectRefs, initialInEval, envs, globalOverflow, steps)
	return calls, evalBodies, dynOut || dynIn
}

func scanMakeTemplateInvocationsDetailed(s string, inDefineBody, trackDirectRefs, initialInEval bool, envs []makeVarEnv, globalOverflow bool, steps *int) (calls []makeTemplateCall, evalBodies []string, dynamicOutsideEval, dynamicInsideEval bool) {
	markDynamic := func(inEval bool) {
		if inEval {
			dynamicInsideEval = true
		} else {
			dynamicOutsideEval = true
		}
	}
	addCall := func(name string, args []string, inEval, fromValue bool) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if strings.Contains(name, "$") {
			if envs != nil {
				cands, overflow := expandMakeTargetCandidatesInEnvs(name, envs, globalOverflow, steps)
				if !overflow && len(cands) > 0 {
					var cliPatterns []string
					for _, c := range cands {
						if hasUnescapedMakeVarRef(c) {
							if !slices.Contains(cliPatterns, c) {
								cliPatterns = append(cliPatterns, c)
							}
						} else {
							calls = append(calls, makeTemplateCall{name: c, args: args, inEval: inEval, fromValue: fromValue})
						}
					}
					// Also account for command-line overrides of any
					// non-`override` variable referenced in the computed
					// template name (e.g. `PROFILE := FULL` overridden via
					// `make PROFILE=QUICK test` in `$(eval $($(PROFILE)_FLAGS))`).
					for _, env := range envs {
						cliPat := makeCommandLineOverridablePattern(name, env)
						if hasUnescapedMakeVarRef(cliPat) && !slices.Contains(cliPatterns, cliPat) {
							cliPatterns = append(cliPatterns, cliPat)
						}
					}
					for _, pat := range cliPatterns {
						calls = append(calls, makeTemplateCall{name: pat, args: args, inEval: inEval, fromValue: fromValue, isPattern: true})
					}
					return
				}
			}
			markDynamic(inEval)
			return
		}
		calls = append(calls, makeTemplateCall{name: name, args: args, inEval: inEval, fromValue: fromValue})
	}
	var scan func(expr string, insideEval bool)
	scan = func(expr string, insideEval bool) {
		trackRefs := insideEval || inDefineBody || trackDirectRefs
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				if inDefineBody && i+2 < len(expr) && (expr[i+2] == '(' || expr[i+2] == '{') {
					// Step onto the second `$` so `$$(...)` is scanned as `$(...)`.
					continue
				}
				i++
				continue
			}
			if next != '(' && next != '{' {
				if trackRefs && next != ' ' && next != '\t' {
					addCall(string(next), nil, insideEval, false)
				}
				i++
				continue
			}
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(expr) && nest > 0 {
				if expr[j] == next {
					nest++
				} else if expr[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				break
			}
			inner := strings.TrimSpace(expr[i+2 : j])
			switch {
			case (strings.HasPrefix(inner, "call ") || strings.HasPrefix(inner, "call\t")):
				argRest := strings.TrimLeft(inner[len("call"):], " \t")
				parts := splitMakeTopLevelCommas(argRest)
				callee := parts[0]
				var callArgs []string
				if len(parts) > 1 {
					callArgs = parts[1:]
				}
				addCall(callee, callArgs, insideEval, false)
				scan(argRest, insideEval)
			case (strings.HasPrefix(inner, "eval ") || strings.HasPrefix(inner, "eval\t")):
				evalBody := strings.TrimLeft(inner[len("eval"):], " \t")
				if evalBody != "" {
					evalBodies = append(evalBodies, evalBody)
				}
				scan(evalBody, true)
			case trackRefs && (strings.HasPrefix(inner, "value ") || strings.HasPrefix(inner, "value\t")):
				addCall(strings.TrimSpace(inner[len("value"):]), nil, insideEval, true)
			default:
				head := makeExprHeadToken(inner)
				if trackRefs && inner != "" {
					isSubstRef := head != "" && strings.HasPrefix(inner[len(head):], ":") && !strings.ContainsAny(head, " \t,")
					if head != "" && (!strings.ContainsAny(inner, " \t,:$") || strings.Contains(head, "$") || isSubstRef) {
						addCall(head, nil, insideEval, false)
					}
				}
				nestedEval := insideEval
				if len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t') {
					switch head {
					case "info", "warning", "error":
						nestedEval = false
					}
				}
				scan(inner, nestedEval)
			}
			i = j
		}
	}
	scan(s, initialInEval)
	return calls, evalBodies, dynamicOutsideEval, dynamicInsideEval
}

// matchBalancedShellArithEnd checks whether s[start:] begins a balanced Bash
// arithmetic evaluation command `(( ... ))` (where the closing `))` matches the
// opening `((` at inner parenthesis depth 0, distinguishing `(( status = 0 ))`
// and `(( status > 0 && (status = 0) ))` from nested subshells such as
// `((cmd1); cmd2)`).
func matchBalancedShellArithEnd(s string, start int) (int, bool) {
	if start+3 >= len(s) || s[start] != '(' || s[start+1] != '(' {
		return 0, false
	}
	inSingle := false
	inDouble := false
	escaped := false
	innerDepth := 0
	for i := start + 2; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			innerDepth++
		case ')':
			if innerDepth > 0 {
				innerDepth--
				continue
			}
			if i+1 < len(s) && s[i+1] == ')' {
				return i + 1, true
			}
			return 0, false
		}
	}
	return 0, false
}

// splitShellSimpleCommands splits a single logical shell command line on
// unquoted command separators (`&&`, `||`, `;`, `|`, `&`, keeping `>&` and `<&`
// attached, keeping `&>` / `&>>` and Bash process substitutions `>(...)` /
// `<(...)` attached only when allowBashAmpersandRedirect is true) and truncates
// unquoted `#` comments.
func splitShellSimpleCommands(line string, allowBashAmpersandRedirect bool) []shellSimpleCommand {
	var cmds []shellSimpleCommand
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	procSubstDepth := 0
	prevOp := ""

	flushWithOp := func(nextOp string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			cmds = append(cmds, shellSimpleCommand{
				cmd:    s,
				prevOp: prevOp,
				nextOp: nextOp,
			})
		}
		cur.Reset()
		prevOp = nextOp
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		if procSubstDepth > 0 {
			cur.WriteByte(c)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				procSubstDepth++
			case ')':
				procSubstDepth--
			}
			continue
		}
		switch c {
		case '\\':
			cur.WriteByte(c)
			escaped = true
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '(':
			if allowBashAmpersandRedirect && (cur.Len() == 0 || unicode.IsSpace(rune(line[i-1]))) && i+1 < len(line) && line[i+1] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(line, i); ok {
					cur.WriteString(line[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.WriteByte(c)
		case '>', '<':
			if allowBashAmpersandRedirect && (i == 0 || unicode.IsSpace(rune(line[i-1]))) && i+1 < len(line) && line[i+1] == '(' {
				cur.WriteByte(c)
				cur.WriteByte('(')
				procSubstDepth = 1
				i++
				continue
			}
			cur.WriteByte(c)
		case '#':
			if cur.Len() == 0 || unicode.IsSpace(rune(line[i-1])) {
				flushWithOp("")
				return cmds
			}
			cur.WriteByte(c)
		case ';':
			flushWithOp(";")
		case '|':
			if i > 0 && line[i-1] == '>' && (i+1 >= len(line) || line[i+1] != '|') {
				bs := 0
				for k := i - 2; k >= 0 && line[k] == '\\'; k-- {
					bs++
				}
				if bs%2 == 0 {
					cur.WriteByte(c)
					continue
				}
			}
			if i+1 < len(line) && line[i+1] == '|' {
				flushWithOp("||")
				i++
			} else {
				flushWithOp("|")
			}
		case '&':
			if i > 0 && (line[i-1] == '>' || line[i-1] == '<') {
				cur.WriteByte(c)
				continue
			}
			if allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '>' {
				cur.WriteByte(c)
				cur.WriteByte('>')
				i++
				continue
			}
			if i+1 < len(line) && line[i+1] == '&' {
				flushWithOp("&&")
				i++
			} else {
				flushWithOp("&")
			}
		default:
			cur.WriteByte(c)
		}
	}
	flushWithOp("")
	return cmds
}

type shellToken struct {
	text              string
	raw               string
	quoted            bool
	unquotedPrefixLen int
}

// shellTokens splits a single simple shell command into unquoted word tokens,
// recording both whether the token contained any shell quoting (`'`, `"`, `\`),
// the original raw source slice (`raw`), and the length of its unquoted leading
// prefix (`unquotedPrefixLen`), so redirections with quoted operands such as
// `exec >"$RUNNER_TEMP/ci.log" 2>&1` recognize the unquoted `>` operator while
// genuinely quoted `exec ">ci.log"` or `eval '>' '/dev/null; finish'` stay
// positional arguments and `trap` handlers retain pre-unquote `$?` state.
func shellTokens(cmd string) []shellToken {
	var tokens []shellToken
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	inWord := false
	wordStart := -1
	wordQuoted := false
	unquotedPrefixLen := 0
	procSubstDepth := 0
	cmdSubstDepth := 0
	inBacktick := false
	paramDepth := 0
	paramSingle := false
	paramDouble := false
	inTestOrArith := false

	startWord := func(pos int) {
		if !inWord {
			wordStart = pos
			inWord = true
		}
	}

	keepGluedBeforeRedir := func(curText string, nextCh byte) bool {
		if wordQuoted || curText == "" {
			return false
		}
		if nextCh == '&' {
			// `&>` / `&>>` starts a new redirection token unless preceded by nothing.
			return false
		}
		// Pure ASCII-digit prefix is a Bash IO_NUMBER (`2>/dev/null`, `1>&2`).
		allDigits := true
		for k := 0; k < len(curText); k++ {
			if curText[k] < '0' || curText[k] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
		// `{varname}` prefix is a Bash varname fd redirection (`exec {fd}>/dev/null`).
		if len(curText) >= 3 && curText[0] == '{' && curText[len(curText)-1] == '}' && isValidShellVarIdent(curText[1:len(curText)-1]) {
			return true
		}
		// Strip optional leading IO_NUMBER or `{varname}` to check multi-char
		// redirection operator continuations (`>>`, `<>`, `<<`, `<<<`, `&>`, `&>>`).
		pos := 0
		if curText[0] == '{' {
			if closeIdx := strings.IndexByte(curText, '}'); closeIdx > 1 && isValidShellVarIdent(curText[1:closeIdx]) {
				pos = closeIdx + 1
			}
		} else {
			for pos < len(curText) && curText[pos] >= '0' && curText[pos] <= '9' {
				pos++
			}
		}
		opPart := curText[pos:]
		switch nextCh {
		case '>':
			return opPart == ">" || opPart == "<" || opPart == "&" || opPart == "&>"
		case '<':
			return opPart == "<" || opPart == "<<"
		}
		return false
	}

	noteQuote := func() {
		if !wordQuoted {
			unquotedPrefixLen = cur.Len()
			wordQuoted = true
		}
	}

	flush := func(end int) {
		if inWord {
			text := cur.String()
			raw := text
			if wordStart >= 0 && wordStart <= end && end <= len(cmd) {
				raw = cmd[wordStart:end]
			}
			uLen := len(text)
			if wordQuoted {
				uLen = unquotedPrefixLen
			}
			tokens = append(tokens, shellToken{text: text, raw: raw, quoted: wordQuoted, unquotedPrefixLen: uLen})
			if !wordQuoted {
				switch text {
				case "[[", "((":
					inTestOrArith = true
				case "]]", "))":
					inTestOrArith = false
				}
			}
			cur.Reset()
			inWord = false
			wordStart = -1
			wordQuoted = false
			unquotedPrefixLen = 0
		}
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			startWord(i)
			continue
		}
		if paramDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			if paramSingle {
				if c == '\'' {
					paramSingle = false
				}
				continue
			}
			if paramDouble {
				switch c {
				case '\\':
					escaped = true
				case '"':
					paramDouble = false
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '\'':
				paramSingle = true
			case '"':
				paramDouble = true
			case '$':
				if i+1 < len(cmd) && cmd[i+1] == '{' {
					cur.WriteByte('{')
					paramDepth++
					i++
				}
			case '}':
				paramDepth--
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
				if procSubstDepth > 0 || cmdSubstDepth > 0 {
					cur.WriteByte(c)
				}
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch {
			case c == '"':
				inDouble = false
				if procSubstDepth > 0 || cmdSubstDepth > 0 {
					cur.WriteByte(c)
				}
			case c == '\\' && i+1 < len(cmd) && strings.ContainsRune(`"$\`+"`", rune(cmd[i+1])):
				if procSubstDepth > 0 || cmdSubstDepth > 0 {
					cur.WriteByte(c)
				}
				escaped = true
			case c == '$' && i+1 < len(cmd) && cmd[i+1] == '{':
				cur.WriteByte('$')
				cur.WriteByte('{')
				paramDepth = 1
				i++
			default:
				cur.WriteByte(c)
			}
			continue
		}
		if inBacktick {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '`':
				inBacktick = false
			}
			continue
		}
		if procSubstDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				procSubstDepth++
			case ')':
				procSubstDepth--
			}
			continue
		}
		if cmdSubstDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				cmdSubstDepth++
			case ')':
				cmdSubstDepth--
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			flush(i)
		case '\\':
			noteQuote()
			escaped = true
			startWord(i)
		case '\'':
			noteQuote()
			inSingle = true
			startWord(i)
		case '"':
			noteQuote()
			inDouble = true
			startWord(i)
		case '`':
			inBacktick = true
			cur.WriteByte(c)
			startWord(i)
		case '&':
			if !inTestOrArith && i+1 < len(cmd) && cmd[i+1] == '>' && !strings.HasPrefix(cur.String(), "((") {
				if inWord && !keepGluedBeforeRedir(cur.String(), '&') {
					flush(i)
				}
				startWord(i)
				cur.WriteByte('&')
				cur.WriteByte('>')
				i++
				continue
			}
			startWord(i)
			cur.WriteByte(c)
		case '>', '<':
			if !inWord && (i == 0 || unicode.IsSpace(rune(cmd[i-1]))) && i+1 < len(cmd) && cmd[i+1] == '(' {
				startWord(i)
				cur.WriteByte(c)
				cur.WriteByte('(')
				procSubstDepth = 1
				i++
				continue
			}
			if !inTestOrArith && inWord && !strings.HasPrefix(cur.String(), "((") && !keepGluedBeforeRedir(cur.String(), c) {
				flush(i)
			}
			startWord(i)
			cur.WriteByte(c)
		case '$':
			if i+1 < len(cmd) && cmd[i+1] == '{' {
				startWord(i)
				cur.WriteByte('$')
				cur.WriteByte('{')
				paramDepth = 1
				i++
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				startWord(i)
				cur.WriteByte('$')
				cur.WriteByte('(')
				cmdSubstDepth = 1
				i++
				continue
			}
			startWord(i)
			cur.WriteByte(c)
		default:
			startWord(i)
			cur.WriteByte(c)
		}
	}
	flush(len(cmd))
	return tokens
}

// shellWords splits a single simple shell command into unquoted word tokens,
// keeping Bash process substitutions (`>(...)` and `<(...)`) intact as single
// word tokens so redirections such as `exec > >(tee ci.log) 2>&1` do not split
// process-substitution arguments into bogus positional commands.
func shellWords(cmd string) []string {
	toks := shellTokens(cmd)
	words := make([]string, len(toks))
	for i, t := range toks {
		words[i] = t.text
	}
	return words
}

func isShellEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func stripLeadingShellCompoundIntroducers(words []string) []string {
	out := slices.Clone(words)
	for len(out) > 0 {
		w := out[0]
		switch w {
		case "then", "do", "else", "elif", "!", "{", "(":
			out = out[1:]
			continue
		}
		// Peel a single leading subshell `(` glued to the next word (e.g.
		// `(cd`, `(if`, `(export`), without stripping arithmetic `((`.
		if strings.HasPrefix(w, "(") && !strings.HasPrefix(w, "((") && len(w) > 1 {
			out[0] = w[1:]
			continue
		}
		break
	}
	return out
}

// stripLeadingShellFunctionHeader peels a single-line function declaration
// header (e.g., `enter() {`, `enter () {`, `enter(){`, `function enter {`,
// `function enter() {`) so commands on the same line as the function header
// are still inspected by shellCommandHead and shellCommandSetsEnvVar.
func stripLeadingShellFunctionHeader(words []string) []string {
	out := stripLeadingShellCompoundIntroducers(words)
	if len(out) == 0 || !isShellFunctionHeader(out) {
		return out
	}
	if out[0] == "function" {
		out = out[1:]
		if len(out) == 0 {
			return out
		}
	}
	w0 := out[0]
	switch {
	case strings.Contains(w0, "(){"):
		_, after, _ := strings.Cut(w0, "(){")
		if after != "" {
			out[0] = after
		} else {
			out = out[1:]
		}
	case strings.Contains(w0, "()("):
		_, after, _ := strings.Cut(w0, "()(")
		if after != "" {
			out[0] = after
		} else {
			out = out[1:]
		}
	case strings.HasSuffix(w0, "()"):
		out = out[1:]
	default:
		// `function name ...` or `name () ...`
		out = out[1:]
		if len(out) > 0 {
			switch {
			case out[0] == "()":
				out = out[1:]
			case strings.HasPrefix(out[0], "(){"):
				if after := strings.TrimPrefix(out[0], "(){"); after != "" {
					out[0] = after
				} else {
					out = out[1:]
				}
			case strings.HasPrefix(out[0], "()("):
				if after := strings.TrimPrefix(out[0], "()("); after != "" {
					out[0] = after
				} else {
					out = out[1:]
				}
			}
		}
	}
	return stripLeadingShellCompoundIntroducers(out)
}

// shellCommandWrapperNextIndex returns the index of the wrapped command after a
// POSIX/Bash `command [-p] [--]` prefix, or (-1, false) when `-v` / `-V`
// lookup mode is active (in which case `command` performs a read-only lookup
// and does not execute its arguments).
func shellCommandWrapperNextIndex(words []string, start int) (int, bool) {
	j := start + 1
	for j < len(words) && strings.HasPrefix(words[j], "-") && words[j] != "--" && words[j] != "-" {
		if strings.ContainsAny(words[j][1:], "vV") {
			return -1, false
		}
		j++
	}
	if j < len(words) && words[j] == "--" {
		j++
	}
	return j, true
}

func stripShellCommandWrappers(words []string) []string {
	idx := 0
	for idx < len(words) {
		switch words[idx] {
		case "builtin":
			idx++
		case "command":
			next, ok := shellCommandWrapperNextIndex(words, idx)
			if !ok {
				return words[idx:]
			}
			idx = next
		case "time":
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
			for idx < len(words) && words[idx] == "!" {
				idx++
			}
		default:
			return words[idx:]
		}
	}
	return nil
}

func stripLeadingShellTimePrefix(words []string) []string {
	idx := 0
	for idx < len(words) {
		switch words[idx] {
		case "time":
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
		case "!":
			idx++
		default:
			return words[idx:]
		}
	}
	return nil
}

func isNegatedShellCommand(cmd string) bool {
	words := shellWords(cmd)
	negated := false
	for idx := 0; idx < len(words); {
		w := words[idx]
		switch {
		case w == "!":
			negated = !negated
			idx++
		case w == "then" || w == "do" || w == "else" || w == "elif" || w == "if" || w == "while" || w == "until" || w == "{" || w == "(":
			idx++
		case strings.HasPrefix(w, "(") && !strings.HasPrefix(w, "((") && len(w) > 1:
			words[idx] = w[1:]
		case w == "time":
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
		case w == "builtin":
			idx++
		case w == "command":
			next, ok := shellCommandWrapperNextIndex(words, idx)
			if !ok {
				return negated
			}
			idx = next
		default:
			if opLen, isRedir := matchShellRedirectionPrefix(w); isRedir {
				if opLen == len(w) {
					idx += 2
				} else {
					idx++
				}
				continue
			}
			if isShellEnvAssignment(w) {
				idx++
				continue
			}
			return negated
		}
	}
	return negated
}

// stripShellCaseArmPrefix handles `case <word> in` headers (including single-
// line `case "$E" in pull_request) exit 0`) and strips any leading unquoted
// `<pattern>)` prefix when inside a `case` block so the arm body is visible to
// control-flow, head, and env-var inspection.
func stripShellCaseArmPrefix(cmd string, inCase bool) (body string, enteredCase bool) {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return "", false
	}
	words := stripLeadingShellCompoundIntroducers(shellWords(s))
	if len(words) > 0 && words[0] == "case" {
		enteredCase = true
		// Locate unquoted `case <word> in` and inspect any remainder on the
		// same simple command (single-line `case "$E" in pat) cmd`).
		rest, ok := extractAfterCaseIn(s)
		if !ok || rest == "" {
			return "", true
		}
		s = rest
		inCase = true
	}
	if !inCase {
		return s, enteredCase
	}
	bodyWords := stripLeadingShellCompoundIntroducers(shellWords(s))
	if len(bodyWords) > 0 {
		switch bodyWords[0] {
		case "esac", "if", "for", "while", "until", "select", "case", "then", "do", "else", "elif", "fi", "done":
			return s, enteredCase
		}
		if shellControlKeyword(bodyWords[0]) != "" {
			return s, enteredCase
		}
	}
	// Strip leading unquoted `<pattern>)` (supporting optional leading `(` in
	// `(pat) cmd` and ignoring `$(...)`, `<(...)`, `>(...)`, `=(...)`, and `()`).
	inSingle := false
	inDouble := false
	escaped := false
	substDepth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '$', '<', '>', '=':
			if i+1 < len(s) && s[i+1] == '(' {
				substDepth++
				i++
			}
		case '(':
			if substDepth > 0 {
				substDepth++
				continue
			}
			if i+1 < len(s) && s[i+1] == ')' {
				i++
				continue
			}
			// Optional leading `(` at start of case pattern does not enter
			// substDepth so its matching `)` closes the pattern.
			if i > 0 {
				substDepth++
			}
		case ')':
			if substDepth > 0 {
				substDepth--
				continue
			}
			return strings.TrimSpace(s[i+1:]), enteredCase
		}
	}
	return s, enteredCase
}

// extractAfterCaseIn scans an unquoted `case <word> in <rest>` command and
// returns the trimmed remainder after the `in` keyword.
func extractAfterCaseIn(cmd string) (string, bool) {
	inSingle := false
	inDouble := false
	escaped := false
	wordCount := 0
	wordStart := -1
	inToken := false
	seenCase := false

	flushToken := func(end int) (string, bool) {
		if !inToken {
			return "", false
		}
		tok := cmd[wordStart:end]
		inToken = false
		if !seenCase {
			switch tok {
			case "then", "do", "else", "elif", "!", "{", "(":
				return "", false
			case "case":
				seenCase = true
				wordCount = 1
				return "", false
			default:
				return "", false
			}
		}
		wordCount++
		if wordCount == 3 && tok == "in" {
			return strings.TrimSpace(cmd[end:]), true
		}
		return "", false
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case ' ', '\t':
			if rest, ok := flushToken(i); ok {
				return rest, true
			}
		case '\\':
			if !inToken {
				wordStart = i
				inToken = true
			}
			escaped = true
		case '\'':
			if !inToken {
				wordStart = i
				inToken = true
			}
			inSingle = true
		case '"':
			if !inToken {
				wordStart = i
				inToken = true
			}
			inDouble = true
		default:
			if !inToken {
				wordStart = i
				inToken = true
			}
		}
	}
	return flushToken(len(cmd))
}

func shellControlKeyword(word string) string {
	switch {
	case word == "if" || strings.HasPrefix(word, "if("):
		return "if"
	case word == "for" || strings.HasPrefix(word, "for("):
		return "for"
	case word == "while" || strings.HasPrefix(word, "while("):
		return "while"
	case word == "until" || strings.HasPrefix(word, "until("):
		return "until"
	case word == "select":
		return "select"
	case word == "case":
		return "case"
	case word == "fi", word == "done", word == "esac":
		return word
	default:
		return ""
	}
}

func stripLeadingShellRedirections(words []string) []string {
	idx := 0
	for idx < len(words) {
		opLen, isRedir := matchShellRedirectionPrefix(words[idx])
		if !isRedir {
			break
		}
		if opLen == len(words[idx]) {
			if idx+1 >= len(words) {
				return nil
			}
			idx += 2
			continue
		}
		idx++
	}
	return words[idx:]
}

// stripLeadingShellConditionKeywords peels leading `if`/`while`/`until`
// keywords (interleaved with compound introducers such as `!`, `elif`, `{`,
// `(`) so commands inside condition clauses remain visible to command-head and
// env-var inspection without altering shellControlFlowState.enterCommand.
func stripLeadingShellConditionKeywords(words []string) []string {
	out := stripLeadingShellFunctionHeader(words)
	for len(out) > 0 {
		next := stripLeadingShellCompoundIntroducers(out)
		if len(next) != len(out) || (len(next) > 0 && next[0] != out[0]) {
			out = next
			continue
		}
		switch out[0] {
		case "if", "while", "until":
			out = out[1:]
			continue
		}
		break
	}
	return out
}

func shellCommandWords(cmd string) []string {
	words := shellWords(cmd)
	for len(words) > 0 {
		prevLen := len(words)
		prevFirst := words[0]
		words = stripLeadingShellConditionKeywords(words)
		words = stripLeadingShellRedirections(words)
		if len(words) > 0 && isShellEnvAssignment(words[0]) {
			words = words[1:]
			continue
		}
		words = stripShellCommandWrappers(words)
		if len(words) == prevLen && (len(words) == 0 || words[0] == prevFirst) {
			break
		}
	}
	return words
}

func shellCommandTokens(cmd string) []shellToken {
	words := shellCommandWords(cmd)
	if len(words) == 0 {
		return nil
	}
	allToks := shellTokens(cmd)
	out := make([]shellToken, len(words))
	offset := len(allToks) - len(words)
	for i, w := range words {
		raw := w
		quoted := false
		uLen := len(w)
		if offset >= 0 && offset+i < len(allToks) && allToks[offset+i].text == w {
			raw = allToks[offset+i].raw
			quoted = allToks[offset+i].quoted
			uLen = allToks[offset+i].unquotedPrefixLen
		}
		out[i] = shellToken{text: w, raw: raw, quoted: quoted, unquotedPrefixLen: uLen}
	}
	return out
}

func stripShellRedirectionTokensWithRaw(toks []shellToken) ([]string, []string, bool) {
	out := make([]string, 0, len(toks))
	rawOut := make([]string, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
			if opLen == len(tok.text) {
				if i+1 >= len(toks) {
					return nil, nil, false
				}
				target := toks[i+1]
				if target.unquotedPrefixLen >= 2 && (strings.HasPrefix(target.text, ">(") || strings.HasPrefix(target.text, "<(")) && !isBalancedProcessSubstitution(target.text) {
					return nil, nil, false
				}
				i++
			} else if tok.unquotedPrefixLen > opLen && strings.HasPrefix(tok.text[opLen:], "(") {
				return nil, nil, false
			}
			continue
		}
		out = append(out, tok.text)
		rawOut = append(rawOut, tok.raw)
	}
	return out, rawOut, true
}

func stripShellRedirectionTokens(toks []shellToken) ([]string, bool) {
	out, _, ok := stripShellRedirectionTokensWithRaw(toks)
	return out, ok
}

func shellCommandHead(cmd string) string {
	words := shellCommandWords(cmd)
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// isBalancedProcessSubstitution reports whether tok is a complete Bash process
// substitution (`>(...)` or `<(...)`) whose opening parenthesis is closed by
// the final byte of tok (tracking nested parentheses and single/double quotes
// so an inner `)` such as `>(tee $(echo ci.log)` cannot satisfy the outer `>(`).
func isBalancedProcessSubstitution(tok string) bool {
	if len(tok) < 3 || (!strings.HasPrefix(tok, ">(") && !strings.HasPrefix(tok, "<(")) {
		return false
	}
	depth := 1
	inSingle := false
	inDouble := false
	escaped := false
	for i := 2; i < len(tok); i++ {
		c := tok[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i == len(tok)-1
			}
		}
	}
	return false
}

// stripShellRedirectionArgs drops simple redirection tokens (e.g. `>/dev/null`,
// `> /dev/null`, `> >(tee ci.log)`, `2>&1`, `&>/dev/null`) from a command's
// argument list so fail-fast `exit`, `exec`, and `pushd`/`popd` inspections see
// only positional args.
func stripShellRedirectionArgs(args []string) ([]string, bool) {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if opLen, isRedir := matchShellRedirectionPrefix(tok); isRedir {
			if opLen == len(tok) {
				if i+1 >= len(args) {
					return nil, false
				}
				target := args[i+1]
				if (strings.HasPrefix(target, ">(") || strings.HasPrefix(target, "<(")) && !isBalancedProcessSubstitution(target) {
					return nil, false
				}
				i++
			} else if strings.HasPrefix(tok[opLen:], "(") {
				// Reject syntax-invalid glued forms like `>>(tee ci.log)` or
				// `2>>(tee ci.log)` rather than treating them as valid redirects.
				return nil, false
			}
			continue
		}
		out = append(out, tok)
	}
	return out, true
}

func matchShellRedirectionPrefix(tok string) (int, bool) {
	if tok == "" {
		return 0, false
	}
	// Bare Bash process substitutions `>(cmd)` / `<(cmd)` expand to filenames
	// rather than redirection operators (e.g. `exec >(tee ci.log)` tries to
	// exec the FIFO path, whereas `exec > >(tee ci.log)` redirects stdout).
	if strings.HasPrefix(tok, ">(") || strings.HasPrefix(tok, "<(") {
		return 0, false
	}
	if strings.HasPrefix(tok, "&>>") {
		return 3, true
	}
	if strings.HasPrefix(tok, "&>") {
		return 2, true
	}
	pos := 0
	if tok[0] == '{' {
		if closeIdx := strings.IndexByte(tok, '}'); closeIdx > 1 && isValidShellVarIdent(tok[1:closeIdx]) {
			pos = closeIdx + 1
		}
	} else {
		for pos < len(tok) && tok[pos] >= '0' && tok[pos] <= '9' {
			pos++
		}
	}
	rest := tok[pos:]
	for _, op := range []string{"<<-", "<<<", ">>", ">&", ">|", "<<", "<&", "<>", ">", "<"} {
		if strings.HasPrefix(rest, op) {
			return pos + len(op), true
		}
	}
	return 0, false
}

// isExplicitNonZeroExit reports whether cmd is an `exit N` invocation with an
// exact decimal constant in 1..255 (no variables, flags, or extra arguments).
// Such guards fail the CI step loudly instead of silently skipping later tests.
func isExplicitNonZeroExit(cmd string) bool {
	words := shellCommandWords(cmd)
	if len(words) == 0 || words[0] != "exit" {
		return false
	}
	args, ok := stripShellRedirectionArgs(words[1:])
	if !ok || len(args) != 1 || args[0] == "" {
		return false
	}
	for i := 0; i < len(args[0]); i++ {
		if args[0][i] < '0' || args[0][i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(args[0])
	return err == nil && n >= 1 && n <= 255
}

// isSafeSimplePushd reports whether cmd is a deterministic `pushd <dir>` (or
// `pushd -- <dir>`) that pushes exactly one literal directory onto the stack
// without rotation (`+N`/`-N`), `-n`, or shell variable/command expansion.
func isSafeSimplePushd(cmd string) bool {
	words := shellCommandWords(cmd)
	if len(words) == 0 || words[0] != "pushd" {
		return false
	}
	args, ok := stripShellRedirectionArgs(words[1:])
	if !ok {
		return false
	}
	switch len(args) {
	case 1:
		dir := args[0]
		return dir != "" && !strings.HasPrefix(dir, "+") && !strings.HasPrefix(dir, "-") && !strings.ContainsAny(dir, "$`")
	case 2:
		return args[0] == "--" && args[1] != "" && !strings.ContainsAny(args[1], "$`")
	default:
		return false
	}
}

// isSafeSimplePopd reports whether cmd is a bare `popd` (optional redirections
// only) that pops the top directory and restores the previous working directory.
func isSafeSimplePopd(cmd string) bool {
	words := shellCommandWords(cmd)
	if len(words) == 0 || words[0] != "popd" {
		return false
	}
	args, ok := stripShellRedirectionArgs(words[1:])
	return ok && len(args) == 0
}

func shellCommandSetsEnvVar(cmd, varName string) bool {
	words := shellWords(cmd)
	for len(words) > 0 {
		prevLen := len(words)
		prevFirst := words[0]
		words = stripLeadingShellConditionKeywords(words)
		words = stripLeadingShellRedirections(words)
		words = stripShellCommandWrappers(words)
		if len(words) == prevLen && (len(words) == 0 || words[0] == prevFirst) {
			break
		}
	}
	if len(words) == 0 {
		return false
	}
	prefix := varName + "="
	switch words[0] {
	case "export", "declare", "typeset", "local", "readonly":
		args, ok := stripShellRedirectionArgs(words[1:])
		if !ok {
			args = words[1:]
		}
		for _, w := range args {
			if strings.HasPrefix(w, "-") {
				continue
			}
			if strings.HasPrefix(w, prefix) {
				return true
			}
		}
		return false
	default:
		args, ok := stripShellRedirectionArgs(words)
		if !ok || len(args) == 0 {
			return false
		}
		allAssign := true
		hasTarget := false
		for _, w := range args {
			if !isShellEnvAssignment(w) {
				allAssign = false
				break
			}
			if strings.HasPrefix(w, prefix) {
				hasTarget = true
			}
		}
		return allAssign && hasTarget
	}
}

type shellControlFlowState struct {
	ifDepth         int
	loopDepth       int
	caseDepth       int
	pendingFuncBody bool
	pendingFuncName string
	syntaxError     bool
	blockStack      []byte   // '{' brace group, 'G' guarded brace group, 'F' function brace body, '(' subshell, 'P' function subshell body
	funcStack       []string // active enclosing function names corresponding to 'F'/'P' entries on blockStack
}

func (s *shellControlFlowState) nested() bool {
	return s.ifDepth > 0 || s.loopDepth > 0 || s.caseDepth > 0 || len(s.blockStack) > 0
}

func (s *shellControlFlowState) inSubshell() bool {
	for _, k := range s.blockStack {
		if k == '(' || k == 'P' {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) inFunc() bool {
	for _, k := range s.blockStack {
		if k == 'F' || k == 'P' {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) currentFuncName() string {
	if len(s.funcStack) == 0 {
		return ""
	}
	return s.funcStack[len(s.funcStack)-1]
}

func (s *shellControlFlowState) inFuncOrSubshell() bool {
	for _, k := range s.blockStack {
		if k == 'F' || k == 'P' || k == '(' {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) inOrGuardedBrace() bool {
	for _, k := range s.blockStack {
		if k == 'O' {
			return true
		}
	}
	return false
}

// inConditionalOrFunc reports whether the current command is inside a
// conditional control-flow structure (if/loop/case), a conditionally guarded
// brace group (`... || { ... }` or `... && { ... }`), a function, or a
// subshell — excluding plain unconditional top-level `{ ...; }` brace groups
// that execute directly in the current shell.
func (s *shellControlFlowState) inConditionalOrFunc() bool {
	if s.ifDepth > 0 || s.loopDepth > 0 || s.caseDepth > 0 {
		return true
	}
	for _, k := range s.blockStack {
		if k == 'F' || k == 'P' || k == '(' || k == 'O' || k == 'A' {
			return true
		}
	}
	return false
}

func isShellFunctionHeader(words []string) bool {
	if len(words) == 0 {
		return false
	}
	if words[0] == "function" {
		return true
	}
	if strings.HasSuffix(words[0], "()") || strings.Contains(words[0], "(){") || strings.Contains(words[0], "()(") {
		return true
	}
	return len(words) >= 2 && (words[1] == "()" || strings.HasPrefix(words[1], "(){") || strings.HasPrefix(words[1], "()("))
}

func shellFunctionHeaderName(words []string) string {
	if !isShellFunctionHeader(words) {
		return ""
	}
	out := words
	if out[0] == "function" {
		if len(out) < 2 {
			return ""
		}
		out = out[1:]
	}
	w0 := out[0]
	for _, sep := range []string{"(){", "()(", "()"} {
		if name, _, found := strings.Cut(w0, sep); found {
			return name
		}
	}
	return w0
}

func isShellStandaloneClosingBrace(cmd string) bool {
	s := strings.TrimSpace(cmd)
	if !strings.HasPrefix(s, "}") {
		return false
	}
	if len(s) == 1 {
		return true
	}
	switch s[1] {
	case ' ', '\t', '>', '<', '&':
		return true
	}
	if s[1] >= '0' && s[1] <= '9' && len(s) > 2 && (s[2] == '>' || s[2] == '<') {
		return true
	}
	return false
}

// countUnquotedShellDelimiters counts unquoted subshell parentheses (excluding
// `$(...)`, `$((...))`, `<(...)`, `>(...)`, `=(...)`, and function declaration
// `name()`) and unquoted group braces `{` (excluding `${...}` and brace
// expansion `{a,b}`) in cmd. Closing `}` is recognized only in command position
// via isShellStandaloneClosingBrace so arguments such as `echo }` never
// decrement brace depth.
func countUnquotedShellDelimiters(cmd string, inCase bool) (openParen, closeParen, openBrace, closeBrace int) {
	if isShellStandaloneClosingBrace(cmd) {
		closeBrace = 1
	}
	inSingle := false
	inDouble := false
	escaped := false
	substDepth := 0
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '$', '<', '>', '=':
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				substDepth++
				i++
			}
		case '(':
			if substDepth > 0 {
				substDepth++
				continue
			}
			// Function declaration `name()` has `()` immediately closed.
			if i+1 < len(cmd) && cmd[i+1] == ')' {
				i++
				continue
			}
			// Balanced Bash arithmetic command `(( ... ))` executes in the
			// current shell, NOT a subshell.
			if !inCase && i+1 < len(cmd) && cmd[i+1] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(cmd, i); ok {
					i = endIdx
					continue
				}
			}
			if !inCase {
				openParen++
			}
		case ')':
			if substDepth > 0 {
				substDepth--
				continue
			}
			if !inCase {
				closeParen++
			}
		case '{':
			if i > 0 && cmd[i-1] == '$' {
				continue
			}
			prevBoundary := i == 0 || unicode.IsSpace(rune(cmd[i-1])) || cmd[i-1] == ')'
			nextBoundary := i+1 == len(cmd) || unicode.IsSpace(rune(cmd[i+1]))
			if prevBoundary && (nextBoundary || (i > 0 && cmd[i-1] == ')')) {
				openBrace++
			}
		}
	}
	return openParen, closeParen, openBrace, closeBrace
}

func (s *shellControlFlowState) popBlockKind(brace bool) {
	for i := len(s.blockStack) - 1; i >= 0; i-- {
		k := s.blockStack[i]
		if brace && (k == '{' || k == 'F' || k == 'O' || k == 'A') {
			s.blockStack = append(s.blockStack[:i], s.blockStack[i+1:]...)
			if k == 'F' && len(s.funcStack) > 0 {
				s.funcStack = s.funcStack[:len(s.funcStack)-1]
			}
			return
		}
		if !brace && (k == '(' || k == 'P') {
			s.blockStack = append(s.blockStack[:i], s.blockStack[i+1:]...)
			if k == 'P' && len(s.funcStack) > 0 {
				s.funcStack = s.funcStack[:len(s.funcStack)-1]
			}
			return
		}
	}
}

func (s *shellControlFlowState) enterCommand(cmd, prevOp string) (closeParen, closeBrace int, closeKW string) {
	rawWords := shellWords(cmd)
	words := stripLeadingShellCompoundIntroducers(rawWords)
	isFuncHeader := isShellFunctionHeader(words)
	funcName := shellFunctionHeaderName(words)
	kwWords := stripLeadingShellTimePrefix(stripLeadingShellFunctionHeader(rawWords))
	if len(kwWords) > 0 {
		switch shellControlKeyword(kwWords[0]) {
		case "if":
			s.ifDepth++
		case "for", "select", "while", "until":
			s.loopDepth++
		case "case":
			s.caseDepth++
		case "fi", "done", "esac":
			closeKW = shellControlKeyword(kwWords[0])
		}
	}
	openP, closeP, openB, closeB := countUnquotedShellDelimiters(cmd, s.caseDepth > 0)
	isFuncBody := isFuncHeader
	if s.pendingFuncBody {
		pendingName := s.pendingFuncName
		s.pendingFuncBody = false
		s.pendingFuncName = ""
		trimmed := strings.TrimLeft(cmd, " \t")
		if (openB > 0 && strings.HasPrefix(trimmed, "{")) || (openP > 0 && strings.HasPrefix(trimmed, "(")) {
			isFuncBody = true
			if funcName == "" {
				funcName = pendingName
			}
		} else if len(kwWords) == 0 || (kwWords[0] != "if" && kwWords[0] != "for" && kwWords[0] != "select" && kwWords[0] != "while" && kwWords[0] != "until" && kwWords[0] != "case" && !strings.HasPrefix(trimmed, "[[") && !strings.HasPrefix(trimmed, "((")) {
			s.syntaxError = true
		}
	}
	if isFuncHeader && openB == 0 && openP == 0 {
		s.pendingFuncBody = true
		s.pendingFuncName = funcName
	}
	for idx := range openP {
		if isFuncBody && idx == 0 {
			s.blockStack = append(s.blockStack, 'P')
			s.funcStack = append(s.funcStack, funcName)
		} else {
			s.blockStack = append(s.blockStack, '(')
		}
	}
	for idx := range openB {
		switch {
		case isFuncBody && idx == 0:
			s.blockStack = append(s.blockStack, 'F')
			s.funcStack = append(s.funcStack, funcName)
		case prevOp == "||":
			s.blockStack = append(s.blockStack, 'O')
		case prevOp == "&&":
			s.blockStack = append(s.blockStack, 'A')
		default:
			s.blockStack = append(s.blockStack, '{')
		}
	}
	return closeP, closeB, closeKW
}

func (s *shellControlFlowState) leaveCommand(closeParen, closeBrace int, closeKW string) {
	for range closeParen {
		s.popBlockKind(false)
	}
	for range closeBrace {
		s.popBlockKind(true)
	}
	switch closeKW {
	case "fi":
		if s.ifDepth > 0 {
			s.ifDepth--
		}
	case "done":
		if s.loopDepth > 0 {
			s.loopDepth--
		}
	case "esac":
		if s.caseDepth > 0 {
			s.caseDepth--
		}
	}
}

type goTestInvocation struct {
	race           bool
	cover          bool
	hasCount       bool
	countValid     bool
	countVal       int
	hasTimeout     bool
	timeout        time.Duration
	hasRun         bool
	hasSkip        bool
	disallowedFlag string
	tags           []string
	packages       []string
}

var goTestValueFlags = map[string]bool{
	"-C": true, "-asmflags": true, "-bench": true, "-benchtime": true,
	"-blockprofile": true, "-blockprofilerate": true, "-buildmode": true,
	"-buildvcs": true, "-compiler": true, "-count": true, "-covermode": true,
	"-coverpkg": true, "-coverprofile": true, "-cpu": true, "-cpuprofile": true,
	"-exec": true, "-fuzz": true, "-fuzzminimizetime": true, "-fuzztime": true,
	"-gccgoflags": true, "-gcflags": true, "-installsuffix": true, "-ldflags": true,
	"-list": true, "-memprofile": true, "-memprofilerate": true, "-mod": true,
	"-modfile": true, "-mutexprofile": true, "-mutexprofilefraction": true,
	"-o": true, "-outputdir": true, "-overlay": true, "-p": true,
	"-parallel": true, "-pgo": true, "-pkgdir": true, "-run": true,
	"-shuffle": true, "-skip": true, "-tags": true, "-timeout": true,
	"-toolexec": true, "-trace": true, "-vet": true,
}

func parseGoTestInvocation(cmd string, allowMakeGoTest bool) (goTestInvocation, bool) {
	words := shellWords(cmd)
	idx := 0
	hasGOFLAGS := false
	for idx < len(words) && isShellEnvAssignment(words[idx]) {
		if strings.HasPrefix(words[idx], "GOFLAGS=") {
			hasGOFLAGS = true
		}
		idx++
	}
	if idx >= len(words) {
		return goTestInvocation{}, false
	}
	var args []string
	switch {
	case words[idx] == "go" && idx+1 < len(words) && words[idx+1] == "test":
		args = words[idx+2:]
	case allowMakeGoTest && (words[idx] == "$(GOTEST)" || words[idx] == "${GOTEST}"):
		args = words[idx+1:]
	case allowMakeGoTest && (words[idx] == "$(GOCMD)" || words[idx] == "${GOCMD}") && idx+1 < len(words) && words[idx+1] == "test":
		args = words[idx+2:]
	default:
		return goTestInvocation{}, false
	}

	var inv goTestInvocation
	if hasGOFLAGS {
		inv.disallowedFlag = "GOFLAGS"
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-args" || tok == "--args" {
			inv.disallowedFlag = tok
			break
		}
		if tok == "--" {
			if i == len(args)-1 {
				break
			}
			inv.disallowedFlag = tok
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			inv.packages = append(inv.packages, tok)
			continue
		}
		norm := tok
		if strings.HasPrefix(norm, "--") {
			norm = norm[1:]
		}
		name, val, hasEq := strings.Cut(norm, "=")
		if strings.HasPrefix(name, "-test.") {
			name = "-" + strings.TrimPrefix(name, "-test.")
		}
		switch name {
		case "-n":
			if !hasEq {
				inv.disallowedFlag = name
			} else if b, err := strconv.ParseBool(val); err != nil || b {
				inv.disallowedFlag = name
			}
		case "-c":
			if !hasEq {
				inv.disallowedFlag = name
			} else if b, err := strconv.ParseBool(val); err != nil || b {
				inv.disallowedFlag = name
			}
		case "-list", "-exec", "-C":
			inv.disallowedFlag = name
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-run":
			inv.hasRun = true
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-skip":
			inv.hasSkip = true
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-race":
			if !hasEq {
				inv.race = true
			} else if b, err := strconv.ParseBool(val); err == nil {
				inv.race = b
			} else {
				inv.race = false
			}
		case "-cover":
			if !hasEq {
				inv.cover = true
			} else if b, err := strconv.ParseBool(val); err == nil {
				inv.cover = b
			} else {
				inv.cover = false
			}
		case "-count":
			if !hasEq {
				if i+1 >= len(args) {
					return goTestInvocation{}, false
				}
				i++
				val = args[i]
			}
			inv.hasCount = true
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				inv.countValid = true
				inv.countVal = n
			} else {
				inv.countValid = false
				inv.countVal = 0
			}
		case "-timeout":
			if !hasEq {
				if i+1 >= len(args) {
					return goTestInvocation{}, false
				}
				i++
				val = args[i]
			}
			d, err := time.ParseDuration(val)
			if err != nil {
				inv.hasTimeout = false
				inv.timeout = 0
				continue
			}
			inv.hasTimeout = true
			inv.timeout = d
		case "-tags":
			if !hasEq {
				if i+1 >= len(args) {
					return goTestInvocation{}, false
				}
				i++
				val = args[i]
			}
			inv.tags = strings.FieldsFunc(val, func(r rune) bool {
				return r == ',' || unicode.IsSpace(r)
			})
		default:
			if !hasEq && goTestValueFlags[name] && i+1 < len(args) {
				i++
			}
		}
	}
	return inv, true
}

// isShellExecCommandReplace reports whether an `exec` command replaces the
// current shell process (i.e. specifies a command argument rather than only
// redirections such as `exec 3>&1`).
func isShellExecCommandReplace(cmd string) bool {
	toks := shellCommandTokens(cmd)
	if len(toks) == 0 || toks[0].text != "exec" {
		return false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return i+1 < len(args)
		}
		if arg == "-c" || arg == "-l" {
			continue
		}
		if arg == "-a" {
			if i+1 >= len(args) {
				return true
			}
			i++
			continue
		}
		return true
	}
	return false
}

func isShellPositionalParamForward(head string) bool {
	switch head {
	case "$@", "$*", "$1", "${@}", "${*}", "${1}":
		return true
	default:
		return false
	}
}

func parseConstantShellShift(cmd string) (int, bool) {
	toks := shellCommandTokens(cmd)
	if len(toks) == 0 || toks[0].text != "shift" {
		return 0, false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return 0, false
	}
	if len(args) == 0 {
		return 1, true
	}
	if len(args) != 1 || args[0] == "" {
		return 0, false
	}
	for i := 0; i < len(args[0]); i++ {
		if args[0][i] < '0' || args[0][i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(args[0])
	return n, err == nil && n >= 0
}

func shellSetMutatesPositionalParams(cmd string) bool {
	toks := shellCommandTokens(cmd)
	if len(toks) == 0 || toks[0].text != "set" {
		return false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || a == "-" {
			return true
		}
		if a == "-o" || a == "+o" {
			if i+1 >= len(args) {
				return false
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") {
			continue
		}
		return true
	}
	return false
}

type shellPositionalForward struct {
	head        string
	args        []string
	rawArgs     []string
	shiftOffset int
	isMapfileCB bool
	unquoted    bool
}

// shellRawTokenHasUnquotedPositional reports whether raw (a pre-unquote shell
// token) contains an unescaped positional parameter expansion (`$1`..`$9`,
// `$@`, `$*`, `${1}`..`${9}`, `${@}`, `${*}`) outside single and double quotes,
// so partially quoted forms like `""$1` or `”$1` are recognized as undergoing
// Bash IFS word splitting.
func shellRawTokenHasUnquotedPositional(raw string) bool {
	if raw == "" || !strings.Contains(raw, "$") {
		return false
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '$':
			if i+1 >= len(raw) {
				continue
			}
			next := raw[i+1]
			if next == '@' || next == '*' || (next >= '1' && next <= '9') {
				return true
			}
			if next == '{' && i+3 < len(raw) && raw[i+3] == '}' {
				ch := raw[i+2]
				if ch == '@' || ch == '*' || (ch >= '1' && ch <= '9') {
					return true
				}
			}
		}
	}
	return false
}

// isSafeMapfileCallbackIdent reports whether cb is a plain Bash function
// identifier safe to trace symbolically as a `mapfile`/`readarray -C` callback
// (Bash executes `-C` via `evalstring("<cb> <idx> <line>")`, so anything other
// than a plain non-dangerous identifier such as `'exit 0 #'` must fail closed).
func isSafeMapfileCallbackIdent(cb string) bool {
	if !isValidShellVarIdent(cb) {
		return false
	}
	switch cb {
	case "eval", "exec", "exit", "cd", "pushd", "popd", "return", "source",
		"trap", "unset", "read", "printf", "declare", "typeset", "local",
		"export", "readonly", "let", "mapfile", "readarray", "getopts",
		"set", "shift":
		return false
	default:
		return true
	}
}

func parseSimpleShellPositionalIndex(tok string) (int, bool) {
	var body string
	switch {
	case strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}"):
		body = tok[2 : len(tok)-1]
	case strings.HasPrefix(tok, "$"):
		body = tok[1:]
	default:
		return 0, false
	}
	if len(body) != 1 || body[0] < '1' || body[0] > '9' {
		return 0, false
	}
	return int(body[0] - '0'), true
}

func resolveShellForwardedArgsWithRaw(templateArgs, templateRawArgs, callerArgs, callerRawArgs []string, shiftOffset int) ([]string, []string) {
	if len(templateArgs) == 0 {
		return nil, nil
	}
	var shifted []string
	var shiftedRaw []string
	if shiftOffset < len(callerArgs) {
		shifted = callerArgs[shiftOffset:]
		if len(callerRawArgs) == len(callerArgs) {
			shiftedRaw = callerRawArgs[shiftOffset:]
		}
	}
	getRaw := func(idx int) string {
		if idx >= 0 && idx < len(shiftedRaw) {
			return shiftedRaw[idx]
		}
		return ""
	}
	out := make([]string, 0, len(templateArgs))
	rawOut := make([]string, 0, len(templateArgs))
	for i, a := range templateArgs {
		rawA := ""
		if i < len(templateRawArgs) {
			rawA = templateRawArgs[i]
		}
		unquoted := shellRawTokenHasUnquotedPositional(rawA)
		switch a {
		case "$@", "${@}":
			if unquoted {
				for _, s := range shifted {
					for _, field := range strings.Fields(s) {
						out = append(out, field)
						rawOut = append(rawOut, "")
					}
				}
			} else {
				for j, s := range shifted {
					out = append(out, s)
					rawOut = append(rawOut, getRaw(j))
				}
			}
		case "$*", "${*}":
			if unquoted {
				for _, s := range shifted {
					for _, field := range strings.Fields(s) {
						out = append(out, field)
						rawOut = append(rawOut, "")
					}
				}
			} else if len(shifted) > 0 {
				out = append(out, strings.Join(shifted, " "))
				if len(shifted) == 1 {
					rawOut = append(rawOut, getRaw(0))
				} else {
					rawOut = append(rawOut, "")
				}
			}
		default:
			if idx, ok := parseSimpleShellPositionalIndex(a); ok {
				if idx >= 1 && idx <= len(shifted) {
					if unquoted {
						for _, field := range strings.Fields(shifted[idx-1]) {
							out = append(out, field)
							rawOut = append(rawOut, "")
						}
					} else {
						out = append(out, shifted[idx-1])
						rawOut = append(rawOut, getRaw(idx-1))
					}
				}
			} else {
				out = append(out, a)
				rawOut = append(rawOut, rawA)
			}
		}
	}
	return out, rawOut
}

func resolveShellForwardedArgs(templateArgs, callerArgs []string, shiftOffset int) []string {
	out, _ := resolveShellForwardedArgsWithRaw(templateArgs, nil, callerArgs, nil, shiftOffset)
	return out
}

func resolveShellPositionalForwardWithRaw(fwd shellPositionalForward, callerArgs, callerRawArgs []string) ([]string, []string) {
	var shifted []string
	var shiftedRaw []string
	if fwd.shiftOffset < len(callerArgs) {
		shifted = callerArgs[fwd.shiftOffset:]
		if len(callerRawArgs) == len(callerArgs) {
			shiftedRaw = callerRawArgs[fwd.shiftOffset:]
		}
	}
	getRaw := func(idx int) string {
		if idx >= 0 && idx < len(shiftedRaw) {
			return shiftedRaw[idx]
		}
		return ""
	}
	var words []string
	var rawWords []string
	switch fwd.head {
	case "$@", "${@}":
		if fwd.unquoted {
			for _, s := range shifted {
				for _, field := range strings.Fields(s) {
					words = append(words, field)
					rawWords = append(rawWords, "")
				}
			}
		} else {
			for j, s := range shifted {
				words = append(words, s)
				rawWords = append(rawWords, getRaw(j))
			}
		}
	case "$*", "${*}":
		if fwd.unquoted {
			for _, s := range shifted {
				for _, field := range strings.Fields(s) {
					words = append(words, field)
					rawWords = append(rawWords, "")
				}
			}
		} else if len(shifted) > 0 {
			words = append(words, strings.Join(shifted, " "))
			if len(shifted) == 1 {
				rawWords = append(rawWords, getRaw(0))
			} else {
				rawWords = append(rawWords, "")
			}
		}
	default:
		if idx, ok := parseSimpleShellPositionalIndex(fwd.head); ok && idx >= 1 && idx <= len(shifted) {
			if fwd.unquoted {
				for _, field := range strings.Fields(shifted[idx-1]) {
					words = append(words, field)
					rawWords = append(rawWords, "")
				}
			} else {
				words = append(words, shifted[idx-1])
				rawWords = append(rawWords, getRaw(idx-1))
			}
		}
	}
	if len(fwd.args) > 0 {
		argWords, argRawWords := resolveShellForwardedArgsWithRaw(fwd.args, fwd.rawArgs, callerArgs, callerRawArgs, fwd.shiftOffset)
		words = append(words, argWords...)
		rawWords = append(rawWords, argRawWords...)
	}
	if len(words) == 0 {
		return nil, nil
	}
	unwrapped := stripShellCommandWrappers(words)
	drop := len(words) - len(unwrapped)
	if drop < 0 || drop > len(rawWords) {
		return unwrapped, nil
	}
	return unwrapped, rawWords[drop:]
}

func resolveShellPositionalForward(fwd shellPositionalForward, callerArgs []string) []string {
	out, _ := resolveShellPositionalForwardWithRaw(fwd, callerArgs, nil)
	return out
}

func stripShellEvalTokens(toks []shellToken) ([]string, bool) {
	if len(toks) == 0 || toks[0].text != "eval" {
		return nil, false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return nil, false
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	return args, true
}

// extractSimpleShellVarRef extracts VAR from a whole-token simple Bash
// variable reference (`$VAR` or `${VAR}`).
func extractSimpleShellVarRef(tok string) (string, bool) {
	var name string
	switch {
	case strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}"):
		name = tok[2 : len(tok)-1]
	case strings.HasPrefix(tok, "$") && len(tok) > 1:
		name = tok[1:]
	default:
		return "", false
	}
	if name == "" {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return "", false
		}
		if !isLetter && !isDigit {
			return "", false
		}
	}
	return name, true
}

// parseStandaloneShellVarAssignments extracts `VAR=val` assignments from a
// bare-assignment command (e.g. `action=finish`, `export action=finish`,
// `declare action=finish`) so dynamic command invocations such as `"$action"`
// resolve tracked function or builtin names cleanly.
func parseStandaloneShellVarAssignments(cmd string) map[string]string {
	words := stripLeadingShellConditionKeywords(shellWords(cmd))
	for len(words) > 0 {
		prevLen := len(words)
		words = stripLeadingShellRedirections(words)
		words = stripShellCommandWrappers(words)
		if len(words) == prevLen {
			break
		}
	}
	if len(words) == 0 {
		return nil
	}
	var candWords []string
	switch words[0] {
	case "export", "declare", "typeset", "local", "readonly":
		args, ok := stripShellRedirectionArgs(words[1:])
		if !ok {
			return nil
		}
		for _, w := range args {
			if strings.HasPrefix(w, "-") {
				continue
			}
			candWords = append(candWords, w)
		}
	default:
		args, ok := stripShellRedirectionArgs(words)
		if !ok || len(args) == 0 {
			return nil
		}
		for _, w := range args {
			if !isShellEnvAssignment(w) {
				return nil
			}
		}
		candWords = args
	}
	if len(candWords) == 0 {
		return nil
	}
	out := make(map[string]string, len(candWords))
	for _, w := range candWords {
		if !isShellEnvAssignment(w) {
			continue
		}
		eq := strings.IndexByte(w, '=')
		out[w[:eq]] = w[eq+1:]
	}
	return out
}

// hasUnexpandedLiteralSlash reports whether a shell word contains a literal `/`
// outside `${...}` parameter expansions, `$(...)` command/arithmetic
// substitutions, and backtick substitutions. Per Bash §3.7.2, a command word
// with an unexpanded literal `/` (such as `"$RUNNER_TEMP/helm"` or
// `"${RUNNER_TEMP}/helm"`) always invokes execve(2) directly, whereas
// `"${action:-./scripts/ci}"` only has `/` inside a parameter-expansion
// modifier and can expand to a shell function name.
func hasUnexpandedLiteralSlash(s string) bool {
	if !strings.Contains(s, "/") {
		return false
	}
	braceDepth := 0
	cmdSubstDepth := 0
	inBacktick := false
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if braceDepth > 0 || cmdSubstDepth > 0 || inBacktick {
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				switch c {
				case '\\':
					escaped = true
				case '"':
					inDouble = false
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '`':
				inBacktick = !inBacktick
			case '$':
				if i+1 < len(s) {
					switch s[i+1] {
					case '{':
						braceDepth++
						i++
					case '(':
						cmdSubstDepth++
						i++
					}
				}
			case '(':
				if cmdSubstDepth > 0 {
					cmdSubstDepth++
				}
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
			case ')':
				if cmdSubstDepth > 0 {
					cmdSubstDepth--
				}
			}
			continue
		}
		switch c {
		case '\\':
			if i+1 < len(s) && s[i+1] == '/' {
				return true
			}
			escaped = true
		case '`':
			inBacktick = true
		case '$':
			if i+1 < len(s) {
				switch s[i+1] {
				case '{':
					braceDepth++
					i++
				case '(':
					cmdSubstDepth++
					i++
				}
			}
		case '/':
			return true
		}
	}
	return false
}

// parseShellTrapHandler extracts the executable handler command from a
// POSIX/Bash `trap` argument list (with outer redirections already stripped).
// Query, list, reset, and ignore forms (`trap`, `trap -p`, `trap -P`,
// `trap -l`, `trap SIG`, `trap - SIG`, `trap ” SIG`, `trap 2 15`) return ("", false).
func parseShellTrapHandler(args []string) (string, bool) {
	handler, _, active := parseShellTrapHandlerWithSignals(args)
	return handler, active
}

func parseShellTrapHandlerWithSignals(args []string) (handler string, signals []string, active bool) {
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if strings.ContainsAny(a[1:], "lpP") {
			return "", nil, false
		}
		idx++
	}
	ops := args[idx:]
	if len(ops) < 2 {
		return "", nil, false
	}
	handler = ops[0]
	if handler == "" || handler == "-" {
		return "", nil, false
	}
	allDigits := true
	for i := 0; i < len(handler); i++ {
		if handler[i] < '0' || handler[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", nil, false
	}
	return handler, ops[1:], true
}

// trapHandlerRawArg extracts the raw pre-unquote source token corresponding to
// the executable handler operand in a `trap` argument list.
func trapHandlerRawArg(args, rawArgs []string) string {
	if len(rawArgs) != len(args) {
		return ""
	}
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if strings.ContainsAny(a[1:], "lpP") {
			return ""
		}
		idx++
	}
	if idx+1 >= len(args) {
		return ""
	}
	return rawArgs[idx]
}

// shellRawTokenInstallTimeExpandedVars inspects a raw pre-unquote shell token
// (such as the handler operand passed to `trap`) using Bash's single-quote,
// double-quote, and backslash rules, reporting whether `$?`/`${?}` or named
// variables `$VAR`/`${VAR}` expand at command-invocation (trap-install) time
// rather than being preserved literally for EXIT-time evaluation.
func shellRawTokenInstallTimeExpandedVars(raw string) (expandsExitStatus bool, expandedVars map[string]bool) {
	if raw == "" || !strings.Contains(raw, "$") {
		return false, nil
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	noteVar := func(name string) {
		if expandedVars == nil {
			expandedVars = map[string]bool{}
		}
		expandedVars[name] = true
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
				continue
			}
		} else {
			switch c {
			case '\\':
				escaped = true
				continue
			case '\'':
				inSingle = true
				continue
			case '"':
				inDouble = true
				continue
			}
		}
		if c != '$' || i+1 >= len(raw) {
			continue
		}
		switch {
		case raw[i+1] == '?':
			expandsExitStatus = true
			i++
		case raw[i+1] == '{':
			j := i + 2
			if j < len(raw) && raw[j] == '?' {
				expandsExitStatus = true
				i = j
				continue
			}
			if j < len(raw) && (raw[j] == '#' || raw[j] == '!') {
				j++
			}
			start := j
			for j < len(raw) && isIdentCont(raw[j]) {
				j++
			}
			if j > start {
				noteVar(raw[start:j])
			}
		case isIdentStart(raw[i+1]):
			start := i + 1
			j := start + 1
			for j < len(raw) && isIdentCont(raw[j]) {
				j++
			}
			noteVar(raw[start:j])
			i = j - 1
		}
	}
	return expandsExitStatus, expandedVars
}

// isExitOnlyTrap reports whether every signal operand in signals names the
// shell EXIT pseudo-signal (`EXIT`, `SIGEXIT`, or `0`).
func isExitOnlyTrap(signals []string) bool {
	if len(signals) == 0 {
		return false
	}
	for _, sig := range signals {
		up := strings.ToUpper(strings.TrimSpace(sig))
		if up != "EXIT" && up != "SIGEXIT" && up != "0" {
			return false
		}
	}
	return true
}

// parseExitStatusCapture reports whether subBody is a pure assignment capturing
// `$?` (e.g. `status=$?`, `local rc="$?"`, `readonly status="${?}"`) with no
// other executed command, returning the captured variable name.
func parseExitStatusCapture(subBody string) (string, bool) {
	head := shellCommandHead(subBody)
	if head != "" && head != "local" && head != "declare" && head != "typeset" && head != "readonly" {
		return "", false
	}
	assigns := parseStandaloneShellVarAssignments(subBody)
	if len(assigns) != 1 {
		return "", false
	}
	for k, v := range assigns {
		if isValidShellVarIdent(k) && (v == "$?" || v == "${?}") {
			return k, true
		}
	}
	return "", false
}

// isExitWithCapturedVar reports whether subBody is `exit "$<varName>"` /
// `exit $<varName>` / `exit "${<varName>}"` (ignoring redirections).
func isExitWithCapturedVar(subBody, varName string) bool {
	if varName == "" {
		return false
	}
	toks := shellCommandTokens(subBody)
	if len(toks) == 0 || toks[0].text != "exit" {
		return false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok || len(args) != 1 {
		return false
	}
	arg := args[0]
	return arg == "$"+varName || arg == "${"+varName+"}"
}

// isValidShellVarIdent reports whether s is a valid POSIX/Bash shell variable
// identifier (`[A-Za-z_][A-Za-z0-9_]*`).
func isValidShellVarIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '_' {
				return false
			}
		} else if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func stripShellArraySubscript(s string) string {
	if idx := strings.IndexByte(s, '['); idx > 0 && strings.HasSuffix(s, "]") {
		return s[:idx]
	}
	return s
}

// extractShellArithMutatedVars extracts shell variable names mutated by
// arithmetic expressions (`(( action = 1 ))`, `(( action++ ))`, `let action=1`).
func extractShellArithMutatedVars(expr string) []string {
	var out []string
	add := func(name string) {
		name = stripShellArraySubscript(strings.TrimSpace(name))
		if isValidShellVarIdent(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	for i := 0; i < len(expr); i++ {
		if (expr[i] == '+' || expr[i] == '-') && i+1 < len(expr) && expr[i+1] == expr[i] {
			j := i + 2
			for j < len(expr) && (expr[j] == ' ' || expr[j] == '\t') {
				j++
			}
			if j < len(expr) && isIdentStart(expr[j]) {
				k := j + 1
				for k < len(expr) && isIdentCont(expr[k]) {
					k++
				}
				add(expr[j:k])
			}
			i++
			continue
		}
		if !isIdentStart(expr[i]) {
			continue
		}
		if i > 0 && isIdentCont(expr[i-1]) {
			continue
		}
		j := i + 1
		for j < len(expr) && isIdentCont(expr[j]) {
			j++
		}
		name := expr[i:j]
		k := j
		// Skip optional `[subscript]`
		if k < len(expr) && expr[k] == '[' {
			depth := 1
			k++
			for k < len(expr) && depth > 0 {
				switch expr[k] {
				case '[':
					depth++
				case ']':
					depth--
				}
				k++
			}
		}
		for k < len(expr) && (expr[k] == ' ' || expr[k] == '\t') {
			k++
		}
		if k < len(expr) {
			rest := expr[k:]
			if (strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==")) ||
				strings.HasPrefix(rest, "+=") || strings.HasPrefix(rest, "-=") ||
				strings.HasPrefix(rest, "*=") || strings.HasPrefix(rest, "/=") ||
				strings.HasPrefix(rest, "%=") || strings.HasPrefix(rest, "<<=") ||
				strings.HasPrefix(rest, ">>=") || strings.HasPrefix(rest, "&=") ||
				strings.HasPrefix(rest, "^=") || strings.HasPrefix(rest, "|=") ||
				strings.HasPrefix(rest, "++") || strings.HasPrefix(rest, "--") {
				add(name)
			}
		}
		i = j - 1
	}
	return out
}

// extractShellExpansionMutatedVars scans rawBody (respecting Bash single-quote,
// double-quote, and backslash rules) for `$(( ... ))` arithmetic expansions and
// `${var:=...}` / `${var=...}` parameter default-assignments that mutate shell
// variables inside arbitrary command words or arguments.
func extractShellExpansionMutatedVars(rawBody string) []string {
	if !strings.Contains(rawBody, "$") {
		return nil
	}
	var out []string
	add := func(name string) {
		name = stripShellArraySubscript(strings.TrimSpace(name))
		if isValidShellVarIdent(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(rawBody); i++ {
		c := rawBody[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(rawBody) && strings.ContainsRune(`"$\`+"`", rune(rawBody[i+1])) {
				escaped = true
				continue
			}
		} else {
			switch c {
			case '\\':
				escaped = true
				continue
			case '\'':
				inSingle = true
				continue
			case '"':
				inDouble = true
				continue
			}
		}
		if c != '$' || i+1 >= len(rawBody) {
			continue
		}
		switch rawBody[i+1] {
		case '(':
			if i+2 < len(rawBody) && rawBody[i+2] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(rawBody, i+1); ok {
					inner := rawBody[i+3 : endIdx-1]
					for _, v := range extractShellArithMutatedVars(inner) {
						add(v)
					}
					i += 2
				}
			}
		case '{':
			j := i + 2
			if j < len(rawBody) && isIdentStart(rawBody[j]) {
				start := j
				j++
				for j < len(rawBody) && isIdentCont(rawBody[j]) {
					j++
				}
				name := rawBody[start:j]
				// Skip optional `[subscript]`
				if j < len(rawBody) && rawBody[j] == '[' {
					depth := 1
					j++
					for j < len(rawBody) && depth > 0 {
						switch rawBody[j] {
						case '[':
							depth++
						case ']':
							depth--
						}
						j++
					}
				}
				if j < len(rawBody) && (rawBody[j] == '=' || (rawBody[j] == ':' && j+1 < len(rawBody) && rawBody[j+1] == '=')) {
					add(name)
				}
			}
		}
	}
	return out
}

// shellMutatedVarNamesFromHeadArgs returns shell variable names mutated by
// Bash builtins/keywords (`read`, `for`, `select`, `printf -v`, `mapfile`,
// `readarray`, `getopts`, `unset`, `declare`/`typeset`/`local`/`export`/`readonly`,
// `let`, `(( ... ))`, and `VAR+=...`), along with taintAll (e.g. `declare -n`
// nameref aliasing) and any `mapfile`/`readarray` `-C` callback function name.
func shellMutatedVarNamesFromHeadArgs(head string, args []string, rawBody string) (vars []string, taintAll bool, mapfileCallback string) {
	add := func(raw string) {
		name := stripShellArraySubscript(strings.TrimSpace(raw))
		if isValidShellVarIdent(name) && !slices.Contains(vars, name) {
			vars = append(vars, name)
		}
	}
	switch head {
	case "read":
		idx := 0
		hasArrayFlag := false
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			flags := a[1:]
			idx++
			for fi := 0; fi < len(flags); fi++ {
				ch := flags[fi]
				switch ch {
				case 'a':
					hasArrayFlag = true
					if fi+1 < len(flags) {
						add(flags[fi+1:])
						fi = len(flags)
					} else if idx < len(args) {
						add(args[idx])
						idx++
					}
				case 'd', 'i', 'n', 'N', 'p', 't', 'u':
					if fi+1 < len(flags) {
						fi = len(flags)
					} else if idx < len(args) {
						idx++
					}
				}
			}
		}
		if idx < len(args) {
			for _, v := range args[idx:] {
				add(v)
			}
		} else if !hasArrayFlag {
			add("REPLY")
		}
	case "for", "select":
		if len(args) > 0 {
			if strings.HasPrefix(args[0], "((") {
				for _, v := range extractShellArithMutatedVars(rawBody) {
					add(v)
				}
			} else {
				add(args[0])
			}
		}
	case "printf":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			if a == "-v" && i+1 < len(args) {
				add(args[i+1])
				i++
			} else if strings.HasPrefix(a, "-v") && len(a) > 2 {
				add(a[2:])
			}
		}
	case "mapfile", "readarray":
		idx := 0
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			flags := a[1:]
			idx++
			for fi := 0; fi < len(flags); fi++ {
				ch := flags[fi]
				switch ch {
				case 'C':
					if fi+1 < len(flags) {
						mapfileCallback = flags[fi+1:]
						fi = len(flags)
					} else if idx < len(args) {
						mapfileCallback = args[idx]
						idx++
					}
				case 'd', 'n', 'O', 's', 'u', 'c':
					if fi+1 < len(flags) {
						fi = len(flags)
					} else if idx < len(args) {
						idx++
					}
				}
			}
		}
		if idx < len(args) {
			add(args[idx])
		} else {
			add("MAPFILE")
		}
	case "getopts":
		add("OPTARG")
		add("OPTIND")
		if len(args) >= 2 {
			add(args[1])
		}
	case "unset":
		idx := 0
		unsetFuncOnly := false
		sawVarFlag := false
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			if strings.ContainsRune(a[1:], 'f') {
				unsetFuncOnly = true
			}
			if strings.ContainsAny(a[1:], "vn") {
				sawVarFlag = true
			}
			idx++
		}
		if !unsetFuncOnly || sawVarFlag {
			for _, a := range args[idx:] {
				add(a)
			}
		}
	case "export", "readonly":
		// Bare `export VAR` / `readonly VAR` without `=` only updates variable
		// attributes and preserves any previously assigned value in Bash.
		idx := 0
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+")) || a == "-" || a == "+" {
				break
			}
			idx++
		}
		for _, a := range args[idx:] {
			if eq := strings.IndexByte(a, '='); eq > 0 {
				name := strings.TrimSuffix(a[:eq], "+")
				add(name)
			}
		}
	case "declare", "typeset", "local":
		idx := 0
		mutatesBare := false
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+")) || a == "-" || a == "+" {
				break
			}
			if strings.HasPrefix(a, "-") {
				if strings.ContainsRune(a[1:], 'n') {
					taintAll = true
				}
				if strings.ContainsAny(a[1:], "aAiluc") {
					mutatesBare = true
				}
			}
			idx++
		}
		for _, a := range args[idx:] {
			if eq := strings.IndexByte(a, '='); eq > 0 {
				name := strings.TrimSuffix(a[:eq], "+")
				add(name)
			} else if mutatesBare || head == "local" {
				add(a)
			}
		}
	case "let":
		for _, a := range args {
			for _, v := range extractShellArithMutatedVars(a) {
				add(v)
			}
		}
	default:
		if strings.HasPrefix(head, "((") || strings.HasPrefix(strings.TrimSpace(rawBody), "((") {
			for _, v := range extractShellArithMutatedVars(rawBody) {
				add(v)
			}
		} else if idx := strings.Index(head, "+="); idx > 0 {
			add(head[:idx])
		}
	}
	for _, v := range extractShellExpansionMutatedVars(rawBody) {
		add(v)
	}
	return vars, taintAll, mapfileCallback
}

// evalSimpleShellParamSubst evaluates simple Bash parameter pattern
// substitutions (`${var/pat/repl}`, `${var//pat/repl}`, `${var/#pat/repl}`,
// `${var/%pat/repl}`) against statically tracked shellVars when pat and repl
// contain no nested expansions or glob metacharacters.
// shellWordReferencedVarNames returns all shell variable identifiers referenced
// via `$VAR` or `${VAR...}` inside word so tainted variables (mutated by
// `read`, `for`, `select`, `printf -v`, `mapfile`, etc.) never slip past
// dynamic command-head checks.
func shellWordReferencedVarNames(word string) []string {
	var names []string
	add := func(name string) {
		if isValidShellVarIdent(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	for i := 0; i < len(word); i++ {
		if word[i] == '\\' && i+1 < len(word) {
			i++
			continue
		}
		if word[i] != '$' || i+1 >= len(word) {
			continue
		}
		if word[i+1] == '{' {
			j := i + 2
			if j < len(word) && (word[j] == '#' || word[j] == '!') {
				j++
			}
			start := j
			for j < len(word) && isIdentCont(word[j]) {
				j++
			}
			if j > start {
				add(word[start:j])
			}
			continue
		}
		if isIdentStart(word[i+1]) {
			start := i + 1
			j := start + 1
			for j < len(word) && isIdentCont(word[j]) {
				j++
			}
			add(word[start:j])
			i = j - 1
		}
	}
	return names
}

// extractShellParamFallbackWords extracts static fallback/alternate words from
// `${VAR:-word}`, `${VAR-word}`, `${VAR:=word}`, `${VAR=word}`, `${VAR:+word}`,
// `${VAR+word}`, and replacement words from `${VAR/pat/repl}` (including
// `//`, `/#`, `/%`) so dangerous default builtins such as `"${CMD:-exec}"`,
// `"${CMD:-exit}"`, or `"${CMD:-cd}"` are caught even when no deferred-exec
// functions exist in the script.
func extractShellParamFallbackWords(word string) []string {
	if len(word) < 5 || !strings.HasPrefix(word, "${") || !strings.HasSuffix(word, "}") {
		return nil
	}
	inner := word[2 : len(word)-1]
	i := 0
	for i < len(inner) && ((inner[i] >= 'a' && inner[i] <= 'z') || (inner[i] >= 'A' && inner[i] <= 'Z') || (inner[i] >= '0' && inner[i] <= '9') || inner[i] == '_') {
		i++
	}
	if i == 0 || i >= len(inner) {
		return nil
	}
	rest := inner[i:]
	var raw string
	switch {
	case strings.HasPrefix(rest, ":-"), strings.HasPrefix(rest, ":="), strings.HasPrefix(rest, ":+"):
		raw = rest[2:]
	case strings.HasPrefix(rest, "-"), strings.HasPrefix(rest, "="), strings.HasPrefix(rest, "+"):
		raw = rest[1:]
	case strings.HasPrefix(rest, "/"):
		sub := rest[1:]
		if len(sub) > 0 && (sub[0] == '/' || sub[0] == '#' || sub[0] == '%') {
			sub = sub[1:]
		}
		for j := 0; j < len(sub); j++ {
			if sub[j] == '\\' && j+1 < len(sub) {
				j++
				continue
			}
			if sub[j] == '/' {
				raw = strings.ReplaceAll(sub[j+1:], `\/`, "/")
				break
			}
		}
	default:
		return nil
	}
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && ((raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'')) {
		raw = raw[1 : len(raw)-1]
	}
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") {
		return extractShellParamFallbackWords(raw)
	}
	return []string{raw}
}

func evalSimpleShellParamSubst(word string, vars map[string]string, unresolved map[string]bool) (resolved string, isExternalPath bool, ok bool) {
	if len(word) < 5 || !strings.HasPrefix(word, "${") || !strings.HasSuffix(word, "}") {
		return "", false, false
	}
	inner := word[2 : len(word)-1]
	slashIdx := strings.IndexByte(inner, '/')
	if slashIdx <= 0 {
		return "", false, false
	}
	varName := inner[:slashIdx]
	if !isValidShellVarIdent(varName) || unresolved[varName] {
		return "", false, false
	}
	val, exists := vars[varName]
	if !exists {
		return "", false, false
	}
	rest := inner[slashIdx+1:]
	mode := byte(0) // 0 = first, '/' = all, '#' = prefix, '%' = suffix
	if len(rest) > 0 && (rest[0] == '/' || rest[0] == '#' || rest[0] == '%') {
		mode = rest[0]
		rest = rest[1:]
	}
	// Split pat and repl at first unescaped `/`.
	patEnd := -1
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' && i+1 < len(rest) {
			i++
			continue
		}
		if rest[i] == '/' {
			patEnd = i
			break
		}
	}
	pat := rest
	repl := ""
	if patEnd >= 0 {
		pat = rest[:patEnd]
		repl = rest[patEnd+1:]
	}
	if strings.ContainsAny(pat, "$`*?[") || strings.ContainsAny(repl, "$` \t\n") {
		return "", false, false
	}
	// Unescape `\/` in pat/repl.
	unesc := func(s string) string {
		return strings.ReplaceAll(s, `\/`, "/")
	}
	pat = unesc(pat)
	repl = unesc(repl)
	if strings.ContainsAny(val, "$`") {
		if hasUnexpandedLiteralSlash(val) && !strings.ContainsAny(val, " \t\n") && !strings.Contains(pat, "/") {
			return "", true, true
		}
		return "", false, false
	}
	if strings.ContainsAny(val, " \t\n") {
		return "", false, false
	}
	var res string
	switch mode {
	case '/':
		if pat == "" {
			res = val
		} else {
			res = strings.ReplaceAll(val, pat, repl)
		}
	case '#':
		switch {
		case pat == "":
			res = repl + val
		case strings.HasPrefix(val, pat):
			res = repl + val[len(pat):]
		default:
			res = val
		}
	case '%':
		switch {
		case pat == "":
			res = val + repl
		case strings.HasSuffix(val, pat):
			res = val[:len(val)-len(pat)] + repl
		default:
			res = val
		}
	default:
		if pat == "" {
			res = val
		} else {
			res = strings.Replace(val, pat, repl, 1)
		}
	}
	if strings.Contains(res, "/") && !strings.ContainsAny(res, " \t\n") {
		return "", true, true
	}
	if res == "" || strings.ContainsAny(res, "$` \t\n") {
		return "", false, false
	}
	return res, false, true
}

// hasMalformedShellSyntax reports whether a single active Bash line contains a
// clear control-operator syntax error (leading `&&`/`||`/`|`/`&`/`;`, empty
// command between binary/list operators such as `&& ||` or `&& ;` or `;;`
// outside `case`, or non-portable consecutive `! !` negation which fails on
// Bash 3.2 and POSIX sh).
func hasMalformedShellSyntax(line string, inCase bool) bool {
	inSingle := false
	inDouble := false
	escaped := false
	substDepth := 0
	inBacktick := false
	expectingCmd := true
	prevOp := ""
	lineHasCase := inCase

	isWS := func(b byte) bool { return b == ' ' || b == '\t' || b == '\r' }

	// Quick token check for consecutive `! !` at command head (including after `time [-p] [--]`).
	for _, sc := range splitShellSimpleCommands(line, true) {
		words := stripLeadingShellCompoundIntroducers(shellWords(sc.cmd))
		idx := 0
		for idx < len(words) && words[idx] == "time" {
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
		}
		bangCount := 0
		for idx < len(words) && words[idx] == "!" {
			bangCount++
			idx++
		}
		if bangCount >= 2 {
			return true
		}
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			expectingCmd = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			expectingCmd = false
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			expectingCmd = false
			continue
		}
		if inBacktick {
			switch c {
			case '\\':
				escaped = true
			case '`':
				inBacktick = false
			}
			expectingCmd = false
			continue
		}
		if substDepth > 0 {
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				substDepth++
			case ')':
				substDepth--
			}
			expectingCmd = false
			continue
		}
		if isWS(c) {
			continue
		}
		switch c {
		case '\\':
			escaped = true
			expectingCmd = false
		case '\'':
			inSingle = true
			expectingCmd = false
		case '"':
			inDouble = true
			expectingCmd = false
		case '`':
			inBacktick = true
			expectingCmd = false
		case '#':
			if i == 0 || isWS(line[i-1]) {
				return false
			}
			expectingCmd = false
		case '(':
			if !lineHasCase && i+1 < len(line) && line[i+1] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(line, i); ok {
					i = endIdx
					expectingCmd = false
					prevOp = ""
					continue
				}
			}
			expectingCmd = false
			prevOp = ""
		case '$', '>', '<':
			if i+1 < len(line) && line[i+1] == '(' {
				substDepth = 1
				i++
			}
			expectingCmd = false
		case ';':
			if i+1 < len(line) && line[i+1] == ';' {
				if !lineHasCase {
					return true
				}
				i++
				if i+1 < len(line) && line[i+1] == '&' {
					i++
				}
				expectingCmd = true
				prevOp = ";;"
				continue
			}
			if i+1 < len(line) && line[i+1] == '&' {
				if !lineHasCase {
					return true
				}
				i++
				expectingCmd = true
				prevOp = ";&"
				continue
			}
			if expectingCmd {
				return true
			}
			expectingCmd = true
			prevOp = ";"
		case '|':
			if i > 0 && line[i-1] == '>' && (i+1 >= len(line) || line[i+1] != '|') {
				bs := 0
				for k := i - 2; k >= 0 && line[k] == '\\'; k-- {
					bs++
				}
				if bs%2 == 0 {
					expectingCmd = false
					continue
				}
			}
			op := "|"
			if i+1 < len(line) && line[i+1] == '|' {
				op = "||"
				i++
			} else if i+1 < len(line) && line[i+1] == '&' {
				op = "|&"
				i++
			}
			if expectingCmd {
				return true
			}
			expectingCmd = true
			prevOp = op
		case '&':
			if i > 0 && (line[i-1] == '>' || line[i-1] == '<') {
				expectingCmd = false
				continue
			}
			if i+1 < len(line) && line[i+1] == '>' {
				i++
				expectingCmd = false
				continue
			}
			op := "&"
			if i+1 < len(line) && line[i+1] == '&' {
				op = "&&"
				i++
			}
			if expectingCmd {
				return true
			}
			expectingCmd = true
			prevOp = op
		default:
			if c == 'c' && strings.HasPrefix(line[i:], "case") && (i == 0 || isWS(line[i-1]) || prevOp != "") &&
				(i+4 == len(line) || isWS(line[i+4])) {
				lineHasCase = true
			}
			expectingCmd = false
			prevOp = ""
		}
	}
	return false
}

func activeShellHasMatchingGoTest(runScript string, pred func(goTestInvocation) bool) (bool, error) {
	activeLines, err := activeBashCodeLinesChecked(runScript)
	if err != nil {
		return false, err
	}
	var cf shellControlFlowState
	dirChanged := false
	pushdDepth := 0
	goflagsSet := false
	carryOp := ""
	carryShortCircuited := false
	inPushdAndChain := false
	shellVars := map[string]string{}
	shellVarUnresolved := map[string]bool{}
	funcMutatedVars := map[string][]string{}
	funcTaintsAllVars := map[string]bool{}
	type shellFuncCallSite struct {
		callee      string
		args        []string
		rawArgs     []string
		shiftOffset int
	}
	type installedTrapCall struct {
		args    []string
		rawArgs []string
	}
	execFuncs := map[string]bool{}
	dirChangeFuncs := map[string]bool{}
	exitStatusFuncs := map[string]bool{}
	exitStatusFuncVar := map[string]string{}
	funcCmdCount := map[string]int{}
	funcCapturedStatusVar := map[string]string{}
	funcPositionalForwards := map[string][]shellPositionalForward{}
	funcShiftCount := map[string]int{}
	funcHasDynamicHead := map[string]bool{}
	funcCallSites := map[string][]shellFuncCallSite{}
	funcLocalVars := map[string]map[string]string{}
	funcLocalVarUnresolved := map[string]map[string]bool{}
	funcLocalDeclared := map[string]map[string]bool{}
	funcLocalVarRefs := map[string][]string{}
	var installedTraps []installedTrapCall
	verifyingInstalledTraps := false
	recordInstalledTrap := func(args, rawArgs []string) {
		if !verifyingInstalledTraps && len(args) > 0 {
			installedTraps = append(installedTraps, installedTrapCall{
				args:    slices.Clone(args),
				rawArgs: slices.Clone(rawArgs),
			})
		}
	}

	callCanMutateVar := func(fn string, args []string, targetVar string) bool {
		if fn == "" || targetVar == "" {
			return false
		}
		if fn == "eval" {
			return true
		}
		type mutFrame struct {
			name string
			args []string
		}
		const maxCallStates = 256
		visited := map[string]bool{}
		queue := []mutFrame{{name: fn, args: args}}
		for len(queue) > 0 {
			if len(visited) >= maxCallStates {
				return true
			}
			cur := queue[0]
			queue = queue[1:]
			visitKey := cur.name + "\x00" + strings.Join(cur.args, "\x00")
			if visited[visitKey] {
				continue
			}
			visited[visitKey] = true
			if funcTaintsAllVars[cur.name] || funcHasDynamicHead[cur.name] || slices.Contains(funcMutatedVars[cur.name], targetVar) {
				return true
			}
			if len(funcLocalVarRefs[cur.name]) > 0 {
				if len(funcPositionalForwards[cur.name]) > 0 {
					return true
				}
				for _, lv := range funcLocalVarRefs[cur.name] {
					for _, cs := range funcCallSites[cur.name] {
						if cs.callee == "eval" || (lv != targetVar && slices.Contains(funcMutatedVars[cs.callee], lv)) || funcTaintsAllVars[cs.callee] {
							return true
						}
					}
				}
			}
			for _, fwd := range funcPositionalForwards[cur.name] {
				fwdWords := resolveShellPositionalForward(fwd, cur.args)
				if len(fwdWords) == 0 {
					continue
				}
				fwdHead := fwdWords[0]
				fwdArgs := fwdWords[1:]
				if fwdHead == "eval" || (fwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead)) {
					return true
				}
				if strings.ContainsAny(fwdHead, "$`") {
					if !fwd.unquoted && !fwd.isMapfileCB && hasUnexpandedLiteralSlash(fwdHead) {
						continue
					}
					return true
				}
				mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(fwdHead, fwdArgs, strings.Join(fwdWords, " "))
				if taintAll || slices.Contains(mutVars, targetVar) {
					return true
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) {
						return true
					}
					queue = append(queue, mutFrame{name: mapfileCB})
				}
				queue = append(queue, mutFrame{name: fwdHead, args: fwdArgs})
			}
			for _, cs := range funcCallSites[cur.name] {
				if cs.callee == "eval" || strings.ContainsAny(cs.callee, "$`") {
					return true
				}
				resolvedArgs := resolveShellForwardedArgs(cs.args, cur.args, cs.shiftOffset)
				mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(cs.callee, resolvedArgs, cs.callee+" "+strings.Join(resolvedArgs, " "))
				if taintAll || slices.Contains(mutVars, targetVar) {
					return true
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) {
						return true
					}
					queue = append(queue, mutFrame{name: mapfileCB})
				}
				queue = append(queue, mutFrame{name: cs.callee, args: resolvedArgs})
			}
		}
		return false
	}

	var callReachesExecMode func(fn string, args []string, rawArgs []string, depth int, allowExitStatusFunc, inExitTrap bool) bool
	callReachesExec := func(fn string, args []string, depth int) bool {
		return callReachesExecMode(fn, args, nil, depth, false, false)
	}
	var evalArgsCanAbort func(evalArgs []string, callerArgs []string, shiftOffset int, depth int) bool
	var trapArgsCanAbort func(trapArgs []string, trapRawArgs []string, callerArgs []string, shiftOffset int, depth int) bool
	trapArgsCanAbort = func(trapArgs []string, trapRawArgs []string, callerArgs []string, shiftOffset int, depth int) bool {
		if depth > 16 {
			return true
		}
		if len(trapArgs) == 0 {
			return false
		}
		if len(callerArgs) > 0 || shiftOffset > 0 {
			trapArgs, trapRawArgs = resolveShellForwardedArgsWithRaw(trapArgs, trapRawArgs, callerArgs, nil, shiftOffset)
		}
		handlerRaw := trapHandlerRawArg(trapArgs, trapRawArgs)
		handler, signals, active := parseShellTrapHandlerWithSignals(trapArgs)
		if !active {
			return false
		}
		installExpandsExitStatus, installExpandedVars := shellRawTokenInstallTimeExpandedVars(handlerRaw)
		if handlerRaw == "" && len(trapRawArgs) > 0 {
			// Handler lost raw quote provenance (e.g. unquoted positional word
			// splitting); fail closed on exit-status capture preservation.
			installExpandsExitStatus = true
		}
		exitOnly := isExitOnlyTrap(signals)
		capturedStatusVar := ""
		cmdIdx := 0
		caseDepth := 0
		for _, rawLine := range strings.Split(handler, "\n") {
			for _, sub := range splitShellSimpleCommands(rawLine, true) {
				subBody, enteredCase := stripShellCaseArmPrefix(sub.cmd, caseDepth > 0)
				if enteredCase {
					caseDepth++
				}
				if subBody == "" {
					continue
				}
				curIdx := cmdIdx
				cmdIdx++
				if shellCommandSetsEnvVar(subBody, "GOFLAGS") {
					return true
				}
				if exitOnly && curIdx == 0 && caseDepth == 0 && sub.prevOp == "" && !installExpandsExitStatus {
					if v, ok := parseExitStatusCapture(subBody); ok {
						capturedStatusVar = v
						continue
					}
				}
				if capturedStatusVar != "" {
					for k := range parseStandaloneShellVarAssignments(subBody) {
						if k == capturedStatusVar {
							capturedStatusVar = ""
						}
					}
				}
				subToks := shellCommandTokens(subBody)
				if len(subToks) == 0 {
					continue
				}
				subHead := subToks[0].text
				if shellControlKeyword(subHead) == "esac" && caseDepth > 0 {
					caseDepth--
					continue
				}
				isArithCmd := strings.HasPrefix(subHead, "((") || strings.HasPrefix(strings.TrimSpace(subBody), "((")
				var subArgs, subRawArgs []string
				argsOK := true
				if !isArithCmd {
					subArgs, subRawArgs, argsOK = stripShellRedirectionTokensWithRaw(subToks[1:])
					if !argsOK {
						return true
					}
				}
				mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(subHead, subArgs, subBody)
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) || callReachesExec(mapfileCB, nil, depth+1) {
						return true
					}
					if capturedStatusVar != "" && callCanMutateVar(mapfileCB, nil, capturedStatusVar) {
						capturedStatusVar = ""
					}
				}
				if capturedStatusVar != "" {
					if taintAll || slices.Contains(mutVars, capturedStatusVar) || (!isArithCmd && callCanMutateVar(subHead, subArgs, capturedStatusVar)) {
						capturedStatusVar = ""
					}
				}
				if isArithCmd {
					continue
				}
				if strings.ContainsAny(subHead, "$`") {
					if hasUnexpandedLiteralSlash(subHead) {
						continue
					}
					return true
				}
				switch subHead {
				case "cd", "pushd", "popd":
					// Inside an EXIT-only trap (which runs only after `go test`
					// has already finished), changing directories cannot move
					// `go test`'s working directory. Note `cmdIdx` was already
					// incremented above, so `cd` BEFORE `status=$?` still blocks
					// `parseExitStatusCapture` and fails closed.
					if !exitOnly {
						return true
					}
				case "return", "source", ".":
					return true
				case "exit":
					preservesExitStatus := exitOnly && capturedStatusVar != "" && !installExpandedVars[capturedStatusVar] && isExitWithCapturedVar(subBody, capturedStatusVar)
					if !isExplicitNonZeroExit(subBody) && !preservesExitStatus {
						return true
					}
				case "exec":
					if isShellExecCommandReplace(subBody) {
						return true
					}
				case "eval":
					capturedStatusVar = ""
					nestedArgs, ok := stripShellEvalTokens(subToks)
					if !ok || evalArgsCanAbort(nestedArgs, nil, 0, depth+1) {
						return true
					}
				case "trap":
					if trapArgsCanAbort(subArgs, subRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(subArgs, subRawArgs)
				default:
					if callReachesExecMode(subHead, subArgs, subRawArgs, depth+1, exitOnly && curIdx == 0, exitOnly) {
						return true
					}
				}
			}
		}
		return false
	}
	evalArgsCanAbort = func(evalArgs []string, callerArgs []string, shiftOffset int, depth int) bool {
		if depth > 16 {
			return true
		}
		if len(evalArgs) == 0 {
			return false
		}
		if len(callerArgs) > 0 || shiftOffset > 0 {
			evalArgs = resolveShellForwardedArgs(evalArgs, callerArgs, shiftOffset)
		}
		joined := strings.Join(evalArgs, " ")
		if strings.ContainsAny(joined, "$`") {
			return true
		}
		caseDepth := 0
		for _, rawLine := range strings.Split(joined, "\n") {
			for _, sub := range splitShellSimpleCommands(rawLine, true) {
				subBody, enteredCase := stripShellCaseArmPrefix(sub.cmd, caseDepth > 0)
				if enteredCase {
					caseDepth++
				}
				if subBody == "" {
					continue
				}
				if shellCommandSetsEnvVar(subBody, "GOFLAGS") {
					return true
				}
				subToks := shellCommandTokens(subBody)
				if len(subToks) == 0 {
					continue
				}
				subHead := subToks[0].text
				if shellControlKeyword(subHead) == "esac" && caseDepth > 0 {
					caseDepth--
					continue
				}
				subArgs, subRawArgs, argsOK := stripShellRedirectionTokensWithRaw(subToks[1:])
				if !argsOK {
					return true
				}
				if _, _, mapfileCB := shellMutatedVarNamesFromHeadArgs(subHead, subArgs, subBody); mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) || callReachesExec(mapfileCB, nil, depth+1) {
						return true
					}
				}
				switch subHead {
				case "cd", "pushd", "popd", "return", "source", ".":
					return true
				case "exit":
					if !isExplicitNonZeroExit(subBody) || sub.prevOp == "" || sub.prevOp == ";" {
						return true
					}
				case "exec":
					if isShellExecCommandReplace(subBody) {
						return true
					}
				case "eval":
					nestedArgs, ok := stripShellEvalTokens(subToks)
					if !ok || evalArgsCanAbort(nestedArgs, nil, 0, depth+1) {
						return true
					}
				case "trap":
					if trapArgsCanAbort(subArgs, subRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(subArgs, subRawArgs)
				default:
					if callReachesExecMode(subHead, subArgs, subRawArgs, depth+1, false, false) {
						return true
					}
				}
			}
		}
		return false
	}

	evalCommandCanAbort := func(evalBody string, callerArgs []string, shiftOffset int, depth int) bool {
		evalArgs, ok := stripShellEvalTokens(shellCommandTokens(evalBody))
		if !ok {
			return true
		}
		return evalArgsCanAbort(evalArgs, callerArgs, shiftOffset, depth)
	}

	callReachesExecMode = func(fn string, args []string, rawArgs []string, depth int, allowExitStatusFunc, inExitTrap bool) bool {
		if fn == "" || depth > 16 {
			return depth > 16
		}
		if fn == "eval" {
			return evalArgsCanAbort(args, nil, 0, depth+1)
		}
		type callFrame struct {
			name    string
			args    []string
			rawArgs []string
		}
		const maxCallStates = 256
		visited := map[string]bool{}
		queue := []callFrame{{name: fn, args: args, rawArgs: rawArgs}}
		for len(queue) > 0 {
			if len(visited) >= maxCallStates {
				return true
			}
			cur := queue[0]
			queue = queue[1:]
			visitKey := cur.name + "\x00" + strings.Join(cur.args, "\x00") + "\x01" + strings.Join(cur.rawArgs, "\x00")
			if visited[visitKey] {
				continue
			}
			visited[visitKey] = true
			if execFuncs[cur.name] || funcHasDynamicHead[cur.name] {
				return true
			}
			if dirChangeFuncs[cur.name] && !inExitTrap {
				return true
			}
			if len(funcLocalVarRefs[cur.name]) > 0 {
				if len(funcPositionalForwards[cur.name]) > 0 {
					return true
				}
				for _, lv := range funcLocalVarRefs[cur.name] {
					for _, cs := range funcCallSites[cur.name] {
						if cs.callee == "eval" || callCanMutateVar(cs.callee, resolveShellForwardedArgs(cs.args, cur.args, cs.shiftOffset), lv) {
							return true
						}
					}
				}
			}
			if exitStatusFuncs[cur.name] {
				if !allowExitStatusFunc || cur.name != fn {
					return true
				}
				if statusVar := exitStatusFuncVar[cur.name]; statusVar != "" {
					if len(funcPositionalForwards[cur.name]) > 0 {
						return true
					}
					for _, cs := range funcCallSites[cur.name] {
						if cs.callee == "eval" || callCanMutateVar(cs.callee, resolveShellForwardedArgs(cs.args, cur.args, cs.shiftOffset), statusVar) {
							return true
						}
					}
				}
			}
			for _, fwd := range funcPositionalForwards[cur.name] {
				// Operate directly on already-unquoted positional arguments: in
				// Bash, redirections are parsed before parameter expansion, so
				// literal `>` / `2>` tokens inside `"$@"` are ALWAYS positional
				// arguments to the invoked command, never outer redirections.
				fwdWords, fwdRawWords := resolveShellPositionalForwardWithRaw(fwd, cur.args, cur.rawArgs)
				if len(fwdWords) == 0 {
					continue
				}
				fwdHead := fwdWords[0]
				fwdArgs := fwdWords[1:]
				var fwdRawArgs []string
				if len(fwdRawWords) == len(fwdWords) {
					fwdRawArgs = fwdRawWords[1:]
				}
				if fwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead) {
					return true
				}
				if strings.ContainsAny(fwdHead, "$`") {
					if !fwd.unquoted && !fwd.isMapfileCB && hasUnexpandedLiteralSlash(fwdHead) {
						continue
					}
					return true
				}
				if strings.HasPrefix(fwdHead, "GOFLAGS=") {
					return true
				}
				switch fwdHead {
				case "cd", "pushd", "popd":
					if !inExitTrap {
						return true
					}
				case "return", "source", ".":
					return true
				case "export", "declare", "typeset", "local":
					for _, a := range fwdArgs {
						if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
							return true
						}
					}
				case "exit":
					if len(fwdArgs) != 1 || fwdArgs[0] == "" {
						return true
					}
					n, err := strconv.Atoi(fwdArgs[0])
					if err != nil || n < 1 || n > 255 {
						return true
					}
				case "exec":
					for i := 0; i < len(fwdArgs); i++ {
						arg := fwdArgs[i]
						if arg == "--" {
							if i+1 < len(fwdArgs) {
								return true
							}
							break
						}
						if arg == "-c" || arg == "-l" {
							continue
						}
						if arg == "-a" {
							if i+1 >= len(fwdArgs) {
								return true
							}
							i++
							continue
						}
						return true
					}
				case "eval":
					evalFwdArgs := fwdArgs
					if len(evalFwdArgs) > 0 && evalFwdArgs[0] == "--" {
						evalFwdArgs = evalFwdArgs[1:]
					}
					if evalArgsCanAbort(evalFwdArgs, nil, 0, depth+1) {
						return true
					}
				case "trap":
					if trapArgsCanAbort(fwdArgs, fwdRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(fwdArgs, fwdRawArgs)
				default:
					queue = append(queue, callFrame{name: fwdHead, args: fwdArgs, rawArgs: fwdRawArgs})
				}
			}
			for _, cs := range funcCallSites[cur.name] {
				if strings.ContainsAny(cs.callee, "$`") {
					return true
				}
				resolvedArgs, resolvedRawArgs := resolveShellForwardedArgsWithRaw(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset)
				switch cs.callee {
				case "eval":
					if evalArgsCanAbort(resolvedArgs, nil, 0, depth+1) {
						return true
					}
					continue
				case "trap":
					if trapArgsCanAbort(resolvedArgs, resolvedRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(resolvedArgs, resolvedRawArgs)
					continue
				}
				queue = append(queue, callFrame{name: cs.callee, args: resolvedArgs, rawArgs: resolvedRawArgs})
			}
		}
		return false
	}
	taintAllTrackedShellVars := func() {
		for k := range shellVars {
			shellVarUnresolved[k] = true
		}
		clear(shellVars)
	}
	type taintFrame struct {
		name string
		args []string
	}
	collectTrapTaint := func(trapArgs []string) (taintAll bool, directVars []string, callees []taintFrame) {
		handler, active := parseShellTrapHandler(trapArgs)
		if !active {
			return false, nil, nil
		}
		for _, rawLine := range strings.Split(handler, "\n") {
			for _, sub := range splitShellSimpleCommands(rawLine, true) {
				subBody, _ := stripShellCaseArmPrefix(sub.cmd, false)
				if subBody == "" {
					continue
				}
				for k := range parseStandaloneShellVarAssignments(subBody) {
					directVars = append(directVars, k)
				}
				subToks := shellCommandTokens(subBody)
				if len(subToks) == 0 {
					continue
				}
				subHead := subToks[0].text
				subArgs, argsOK := stripShellRedirectionTokens(subToks[1:])
				switch {
				case !argsOK || subHead == "eval" || (strings.ContainsAny(subHead, "$`") && !hasUnexpandedLiteralSlash(subHead)):
					taintAll = true
				case subHead == "unset":
					for _, a := range subArgs {
						if !strings.HasPrefix(a, "-") && a != "" {
							directVars = append(directVars, a)
						}
					}
				case subHead != "":
					callees = append(callees, taintFrame{name: subHead, args: subArgs})
				}
			}
		}
		return taintAll, directVars, callees
	}
	taintVarsFromQueue := func(initial []taintFrame) {
		if len(initial) == 0 {
			return
		}
		const maxCallStates = 256
		visited := map[string]bool{}
		queue := slices.Clone(initial)
		for len(queue) > 0 {
			if len(visited) >= maxCallStates {
				taintAllTrackedShellVars()
				return
			}
			cur := queue[0]
			queue = queue[1:]
			visitKey := cur.name + "\x00" + strings.Join(cur.args, "\x00")
			if visited[visitKey] {
				continue
			}
			visited[visitKey] = true
			if cur.name == "trap" {
				taintAll, directVars, callees := collectTrapTaint(cur.args)
				if taintAll {
					taintAllTrackedShellVars()
				}
				for _, v := range directVars {
					shellVarUnresolved[v] = true
					delete(shellVars, v)
				}
				queue = append(queue, callees...)
				continue
			}
			for _, v := range funcMutatedVars[cur.name] {
				shellVarUnresolved[v] = true
				delete(shellVars, v)
			}
			if funcHasDynamicHead[cur.name] || funcTaintsAllVars[cur.name] {
				taintAllTrackedShellVars()
			}
			if len(funcLocalVarRefs[cur.name]) > 0 {
				if len(funcPositionalForwards[cur.name]) > 0 {
					taintAllTrackedShellVars()
				} else {
					for _, lv := range funcLocalVarRefs[cur.name] {
						for _, cs := range funcCallSites[cur.name] {
							if cs.callee == "eval" || callCanMutateVar(cs.callee, resolveShellForwardedArgs(cs.args, cur.args, cs.shiftOffset), lv) {
								taintAllTrackedShellVars()
								break
							}
						}
					}
				}
			}
			for _, fwd := range funcPositionalForwards[cur.name] {
				fwdWords := resolveShellPositionalForward(fwd, cur.args)
				if len(fwdWords) == 0 {
					continue
				}
				fwdHead := fwdWords[0]
				fwdArgs := fwdWords[1:]
				switch {
				case fwdHead == "eval" || (fwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead)):
					taintAllTrackedShellVars()
				case strings.ContainsAny(fwdHead, "$`"):
					if !fwd.unquoted && !fwd.isMapfileCB && hasUnexpandedLiteralSlash(fwdHead) {
						continue
					}
					taintAllTrackedShellVars()
				default:
					mutated, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(fwdHead, fwdArgs, strings.Join(fwdWords, " "))
					if taintAll {
						taintAllTrackedShellVars()
					}
					for _, a := range mutated {
						shellVarUnresolved[a] = true
						delete(shellVars, a)
					}
					if mapfileCB != "" {
						if !isSafeMapfileCallbackIdent(mapfileCB) {
							taintAllTrackedShellVars()
						} else {
							queue = append(queue, taintFrame{name: mapfileCB})
						}
					}
					queue = append(queue, taintFrame{name: fwdHead, args: fwdArgs})
				}
			}
			for _, cs := range funcCallSites[cur.name] {
				if cs.callee == "eval" || strings.ContainsAny(cs.callee, "$`") {
					taintAllTrackedShellVars()
					continue
				}
				resolvedArgs := resolveShellForwardedArgs(cs.args, cur.args, cs.shiftOffset)
				mutated, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(cs.callee, resolvedArgs, cs.callee+" "+strings.Join(resolvedArgs, " "))
				if taintAll {
					taintAllTrackedShellVars()
				}
				for _, a := range mutated {
					shellVarUnresolved[a] = true
					delete(shellVars, a)
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) {
						taintAllTrackedShellVars()
					} else {
						queue = append(queue, taintFrame{name: mapfileCB})
					}
				}
				queue = append(queue, taintFrame{name: cs.callee, args: resolvedArgs})
			}
		}
	}
	taintVarsFromTrapArgs := func(trapArgs []string) {
		taintVarsFromQueue([]taintFrame{{name: "trap", args: trapArgs}})
	}
	taintVarsMutatedByCall := func(fn string, args []string) {
		if fn == "" {
			return
		}
		if fn == "eval" {
			taintAllTrackedShellVars()
			return
		}
		if len(funcMutatedVars) == 0 && len(funcTaintsAllVars) == 0 && len(funcPositionalForwards) == 0 && len(funcHasDynamicHead) == 0 && len(funcCallSites) == 0 {
			return
		}
		taintVarsFromQueue([]taintFrame{{name: fn, args: args}})
	}
	checkTopLevelMapfileCallback := func(mapfileCB string) bool {
		if mapfileCB == "" {
			return false
		}
		resolvedCB := mapfileCB
		if strings.ContainsAny(resolvedCB, "$`") {
			if varName, ok := extractSimpleShellVarRef(resolvedCB); ok && !shellVarUnresolved[varName] {
				if val, exists := shellVars[varName]; exists && val != "" && !strings.ContainsAny(val, "$` \t\n") {
					resolvedCB = val
				} else {
					taintAllTrackedShellVars()
					return true
				}
			} else {
				taintAllTrackedShellVars()
				return true
			}
		}
		if !isSafeMapfileCallbackIdent(resolvedCB) {
			taintAllTrackedShellVars()
			return true
		}
		taintVarsMutatedByCall(resolvedCB, nil)
		return callReachesExec(resolvedCB, nil, 0)
	}

	for _, activeLine := range activeLines {
		if hasMalformedShellSyntax(activeLine, cf.caseDepth > 0) {
			return false, nil
		}
		cmds := splitShellSimpleCommands(activeLine, true)
		if len(cmds) == 0 {
			continue
		}
		shortCircuited := false
		if carryOp != "" {
			cmds[0].prevOp = carryOp
			shortCircuited = carryShortCircuited
			carryOp = ""
			carryShortCircuited = false
		}
		for _, sc := range cmds {
			if !cf.nested() && (sc.prevOp == "" || sc.prevOp == ";") {
				inPushdAndChain = false
			}
			body, enteredCase := stripShellCaseArmPrefix(sc.cmd, cf.caseDepth > 0)
			if enteredCase {
				cf.caseDepth++
			}
			if body == "" {
				continue
			}
			negated := isNegatedShellCommand(body)
			closeP, closeB, closeKW := cf.enterCommand(body, sc.prevOp)
			if cf.syntaxError {
				return false, nil
			}
			head := shellCommandHead(body)
			if !cf.inSubshell() {
				// Credit balanced pushd/popd when pushd starts a top-level
				// statement (standalone or leading an &&-chain like
				// `pushd tools && pwd`) and popd runs as an unconditional
				// standalone statement (not chained with &&, ||, |, or &), so
				// a failing middle command in an &&-chain can never skip popd
				// before go test runs.
				isStandalonePrev := sc.prevOp == "" || sc.prevOp == ";"
				isStandalone := isStandalonePrev && (sc.nextOp == "" || sc.nextOp == ";")
				isPushdStart := isStandalonePrev && (sc.nextOp == "" || sc.nextOp == ";" || sc.nextOp == "&&")
				if cf.inFunc() {
					switch head {
					case "cd", "pushd", "popd":
						if caller := cf.currentFuncName(); caller != "" {
							dirChangeFuncs[caller] = true
						} else {
							dirChanged = true
						}
					}
				} else {
					switch head {
					case "cd":
						dirChanged = true
					case "pushd":
						canTrack := !cf.nested() && !cf.inFuncOrSubshell() &&
							!shortCircuited && !negated && isPushdStart &&
							isSafeSimplePushd(body)
						if canTrack {
							pushdDepth++
							if sc.nextOp == "&&" {
								inPushdAndChain = true
							}
						} else {
							dirChanged = true
						}
					case "popd":
						canTrack := !cf.nested() && !cf.inFuncOrSubshell() &&
							!shortCircuited && !negated && isStandalone &&
							isSafeSimplePopd(body)
						if canTrack && pushdDepth > 0 {
							pushdDepth--
						} else {
							dirChanged = true
						}
					}
				}
				if shellCommandSetsEnvVar(body, "GOFLAGS") {
					goflagsSet = true
				}
				if cf.inFunc() {
					if caller := cf.currentFuncName(); caller != "" {
						// Track canonical status-preserving EXIT-trap helpers
						// (`cleanup() { status=$?; ...; exit "$status"; }`):
						// capture `<var>=$?` only when it is the very first
						// top-level command in the function, and clear it if
						// any subsequent statement mutates that variable.
						funcBodyTop := cf.ifDepth == 0 && cf.loopDepth == 0 && cf.caseDepth == 0 &&
							len(cf.blockStack) == 1 && cf.blockStack[0] == 'F'
						bodyTrim := strings.TrimSpace(body)
						isPureBraceToken := bodyTrim == "{" || bodyTrim == "}" || (isShellFunctionHeader(stripLeadingShellCompoundIntroducers(shellWords(body))) && head == "" && len(parseStandaloneShellVarAssignments(body)) == 0)
						if !isPureBraceToken {
							curFuncCmdIdx := funcCmdCount[caller]
							funcCmdCount[caller]++
							if curFuncCmdIdx == 0 && funcBodyTop && sc.prevOp == "" {
								if v, ok := parseExitStatusCapture(body); ok {
									funcCapturedStatusVar[caller] = v
								}
							} else if capVar := funcCapturedStatusVar[caller]; capVar != "" {
								if _, mutated := parseStandaloneShellVarAssignments(body)[capVar]; mutated {
									delete(funcCapturedStatusVar, caller)
								}
							}
						}
						// Non-`local` variable assignments or mutating builtins
						// (`read`, `for`, `select`, `printf -v`, `mapfile`,
						// `readarray`, `getopts`, `unset`, `declare`, `let`,
						// `(( ... ))`, `+=`) inside a function mutate outer
						// shell globals when called. Also track `local` command
						// variables (e.g. `local cmd=go; "$cmd" version`) within
						// the function while invalidating them on any mutation
						// or conditional assignment.
						ensureFuncLocalMaps := func() {
							if funcLocalVars[caller] == nil {
								funcLocalVars[caller] = map[string]string{}
							}
							if funcLocalVarUnresolved[caller] == nil {
								funcLocalVarUnresolved[caller] = map[string]bool{}
							}
							if funcLocalDeclared[caller] == nil {
								funcLocalDeclared[caller] = map[string]bool{}
							}
						}
						plainFuncAssigns := parseStandaloneShellVarAssignments(body)
						if head != "local" {
							for k := range plainFuncAssigns {
								if !slices.Contains(funcMutatedVars[caller], k) {
									funcMutatedVars[caller] = append(funcMutatedVars[caller], k)
								}
							}
						}
						mutToks := shellCommandTokens(body)
						var mutArgs []string
						if len(mutToks) > 1 {
							if stripped, ok := stripShellRedirectionTokens(mutToks[1:]); ok {
								mutArgs = stripped
							}
						}
						mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(head, mutArgs, body)
						if head == "local" {
							ensureFuncLocalMaps()
							localHasTransformFlag := false
							for _, a := range mutArgs {
								if a == "--" {
									break
								}
								if !strings.HasPrefix(a, "-") || a == "-" {
									break
								}
								if strings.ContainsAny(a[1:], "aAilucn") {
									localHasTransformFlag = true
								}
							}
							for k, v := range plainFuncAssigns {
								funcLocalDeclared[caller][k] = true
								isExternalPath := hasUnexpandedLiteralSlash(v) && !strings.ContainsAny(v, " \t\n")
								if localHasTransformFlag || !funcBodyTop || sc.prevOp == "&&" || sc.prevOp == "||" || strings.ContainsAny(v, " \t\n") || (strings.ContainsAny(v, "$`") && !isExternalPath) {
									funcLocalVarUnresolved[caller][k] = true
									delete(funcLocalVars[caller], k)
								} else {
									delete(funcLocalVarUnresolved[caller], k)
									funcLocalVars[caller][k] = v
								}
							}
							for _, a := range mutVars {
								funcLocalDeclared[caller][a] = true
								if _, assigned := plainFuncAssigns[a]; assigned {
									continue
								}
								funcLocalVarUnresolved[caller][a] = true
								delete(funcLocalVars[caller], a)
							}
						} else if funcLocalDeclared[caller] != nil {
							for k, v := range plainFuncAssigns {
								if !funcLocalDeclared[caller][k] {
									continue
								}
								isExternalPath := hasUnexpandedLiteralSlash(v) && !strings.ContainsAny(v, " \t\n")
								if !funcBodyTop || sc.prevOp == "&&" || sc.prevOp == "||" || strings.ContainsAny(v, " \t\n") || (strings.ContainsAny(v, "$`") && !isExternalPath) {
									funcLocalVarUnresolved[caller][k] = true
									delete(funcLocalVars[caller], k)
								} else {
									delete(funcLocalVarUnresolved[caller], k)
									funcLocalVars[caller][k] = v
								}
							}
							if taintAll || head == "eval" {
								for k := range funcLocalVars[caller] {
									funcLocalVarUnresolved[caller][k] = true
								}
								clear(funcLocalVars[caller])
							}
							for _, a := range mutVars {
								if !funcLocalDeclared[caller][a] {
									continue
								}
								if _, assigned := plainFuncAssigns[a]; assigned {
									continue
								}
								funcLocalVarUnresolved[caller][a] = true
								delete(funcLocalVars[caller], a)
							}
						}
						if capVar := funcCapturedStatusVar[caller]; capVar != "" && funcCmdCount[caller] > 1 {
							if taintAll || slices.Contains(mutVars, capVar) || head == "eval" {
								delete(funcCapturedStatusVar, caller)
							}
						}
						if taintAll {
							funcTaintsAllVars[caller] = true
						}
						if head != "local" {
							for _, a := range mutVars {
								if !slices.Contains(funcMutatedVars[caller], a) {
									funcMutatedVars[caller] = append(funcMutatedVars[caller], a)
								}
							}
						}
						if mapfileCB != "" {
							switch {
							case isShellPositionalParamForward(mapfileCB):
								fwd := shellPositionalForward{
									head:        mapfileCB,
									shiftOffset: funcShiftCount[caller],
									isMapfileCB: true,
								}
								dup := false
								for _, existing := range funcPositionalForwards[caller] {
									if existing.head == fwd.head && existing.shiftOffset == fwd.shiftOffset && existing.isMapfileCB == fwd.isMapfileCB && len(existing.args) == 0 {
										dup = true
										break
									}
								}
								if !dup {
									funcPositionalForwards[caller] = append(funcPositionalForwards[caller], fwd)
								}
							case !isSafeMapfileCallbackIdent(mapfileCB):
								execFuncs[caller] = true
								funcTaintsAllVars[caller] = true
							default:
								funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
									callee:      mapfileCB,
									shiftOffset: funcShiftCount[caller],
								})
							}
						}
					}
				} else {
					plainAssigns := parseStandaloneShellVarAssignments(body)
					for k, v := range plainAssigns {
						isExternalPath := hasUnexpandedLiteralSlash(v) && !strings.ContainsAny(v, " \t\n")
						if cf.nested() || sc.prevOp == "&&" || sc.prevOp == "||" || (strings.ContainsAny(v, "$`") && !isExternalPath) {
							shellVarUnresolved[k] = true
							delete(shellVars, k)
						} else {
							delete(shellVarUnresolved, k)
							shellVars[k] = v
						}
					}
					mutToks := shellCommandTokens(body)
					var mutArgs []string
					if len(mutToks) > 1 {
						if stripped, ok := stripShellRedirectionTokens(mutToks[1:]); ok {
							mutArgs = stripped
						}
					}
					mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(head, mutArgs, body)
					if taintAll {
						taintAllTrackedShellVars()
					}
					for _, a := range mutVars {
						if _, assignedPlain := plainAssigns[a]; assignedPlain {
							continue
						}
						shellVarUnresolved[a] = true
						delete(shellVars, a)
					}
					if checkTopLevelMapfileCallback(mapfileCB) {
						return false, nil
					}
				}
				// Brace-bodied functions and plain `{ ...; }` groups run in
				// the current shell, so an exit that can succeed (exit 0, bare
				// exit, exit "$rc", exit 256), an unconditional exit 1 at top
				// level (including inside a plain unguarded `{ ...; }` brace
				// group), or a non-`||` exit chained after a tracked `pushd ... &&`
				// (where pushd succeeds and `&& exit 1` / `&& if ...; then exit 1; fi`
				// terminates before `popd`/`go test`) must fail closed; guarded
				// non-zero constant fail-fast exits (1..255 after `||` including
				// `pushd tools && test -d ... || exit 1`, after `&&` outside a
				// pushd chain, inside if/loop/case or a guarded brace group
				// outside a pushd chain, inside an `|| { ... }` error handler,
				// or inside a helper function) are allowed.
				orGuarded := sc.prevOp == "||" || cf.inOrGuardedBrace()
				guardedExit := (!inPushdAndChain && (cf.inConditionalOrFunc() || sc.prevOp == "||" || sc.prevOp == "&&")) ||
					(inPushdAndChain && orGuarded)
				if head == "exit" && (!guardedExit || !isExplicitNonZeroExit(body)) {
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller != "" && funcCapturedStatusVar[caller] != "" && isExitWithCapturedVar(body, funcCapturedStatusVar[caller]) {
							exitStatusFuncs[caller] = true
							exitStatusFuncVar[caller] = funcCapturedStatusVar[caller]
						} else {
							return false, nil
						}
					} else {
						return false, nil
					}
				}
				// `exec <cmd>` replaces the current shell process and never
				// returns to subsequent commands (such as `popd` or `go test`).
				// Inside a function definition, record the function name so an
				// uncalled helper like `helper() { exec true; }` does not abort
				// top-level execution, while calling that helper (directly or
				// transitively) outside a subshell still fails closed.
				// Redirection-only `exec` (e.g. `exec 3>&1`, `exec > >(tee ci.log) 2>&1`)
				// does not replace the shell and is allowed.
				switch {
				case head == "exec" && isShellExecCommandReplace(body):
					if cf.inFunc() {
						fn := cf.currentFuncName()
						if fn == "" {
							return false, nil
						}
						execFuncs[fn] = true
					} else {
						return false, nil
					}
				case head == "source" || head == ".":
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller == "" {
							return false, nil
						}
						execFuncs[caller] = true
					} else {
						taintAllTrackedShellVars()
						return false, nil
					}
				case head == "eval":
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller == "" {
							return false, nil
						}
						evalArgs, ok := stripShellEvalTokens(shellCommandTokens(body))
						if !ok {
							execFuncs[caller] = true
						} else if len(evalArgs) > 0 {
							funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
								callee:      "eval",
								args:        evalArgs,
								shiftOffset: funcShiftCount[caller],
							})
						}
					} else {
						taintAllTrackedShellVars()
						if evalCommandCanAbort(body, nil, 0, 0) {
							return false, nil
						}
					}
				case head == "trap":
					trapToks := shellCommandTokens(body)
					trapArgs, trapRawArgs, argsOK := stripShellRedirectionTokensWithRaw(trapToks[1:])
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller == "" {
							return false, nil
						}
						if !argsOK {
							execFuncs[caller] = true
						} else if len(trapArgs) > 0 {
							funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
								callee:      "trap",
								args:        trapArgs,
								rawArgs:     trapRawArgs,
								shiftOffset: funcShiftCount[caller],
							})
						}
					} else {
						if !argsOK || trapArgsCanAbort(trapArgs, trapRawArgs, nil, 0, 0) {
							return false, nil
						}
						recordInstalledTrap(trapArgs, trapRawArgs)
						taintVarsFromTrapArgs(trapArgs)
					}
				case head == "shift" && cf.inFunc():
					if caller := cf.currentFuncName(); caller != "" {
						isUncondInFunc := cf.ifDepth == 0 && cf.loopDepth == 0 && cf.caseDepth == 0 &&
							len(cf.blockStack) == 1 && cf.blockStack[0] == 'F' &&
							(sc.prevOp == "" || sc.prevOp == ";") && (sc.nextOp == "" || sc.nextOp == ";")
						if n, ok := parseConstantShellShift(body); isUncondInFunc && ok {
							funcShiftCount[caller] += n
						} else {
							funcHasDynamicHead[caller] = true
						}
					}
				case head == "set" && cf.inFunc():
					if caller := cf.currentFuncName(); caller != "" && shellSetMutatesPositionalParams(body) {
						funcHasDynamicHead[caller] = true
					}
				case head != "":
					isArithHead := strings.HasPrefix(head, "((") || strings.HasPrefix(strings.TrimSpace(body), "((")
					if isArithHead {
						break
					}
					cmdToks := shellCommandTokens(body)
					cmdArgs, cmdRawArgs, argsOK := stripShellRedirectionTokensWithRaw(cmdToks[1:])
					if cf.inFunc() {
						if caller := cf.currentFuncName(); caller != "" {
							switch {
							case head == "local":
								// Already tracked in funcLocalVars above; `local`
								// is a shell builtin, not a user function call.
							case isShellPositionalParamForward(head):
								if !argsOK {
									funcHasDynamicHead[caller] = true
									break
								}
								fwd := shellPositionalForward{
									head:        head,
									args:        slices.Clone(cmdArgs),
									rawArgs:     slices.Clone(cmdRawArgs),
									shiftOffset: funcShiftCount[caller],
									unquoted:    len(cmdToks) > 0 && shellRawTokenHasUnquotedPositional(cmdToks[0].raw),
								}
								dup := false
								for _, existing := range funcPositionalForwards[caller] {
									if existing.head == fwd.head && existing.shiftOffset == fwd.shiftOffset && existing.unquoted == fwd.unquoted && slices.Equal(existing.args, fwd.args) && slices.Equal(existing.rawArgs, fwd.rawArgs) {
										dup = true
										break
									}
								}
								if !dup {
									funcPositionalForwards[caller] = append(funcPositionalForwards[caller], fwd)
								}
							case strings.ContainsAny(head, "$`"):
								// Explicit external-path tool calls inside helper
								// functions (e.g. `"$GOROOT/bin/go" version`,
								// `"$RUNNER_TEMP/helm" lint`) invoke execve(2)
								// directly and cannot dispatch to a shell
								// builtin or function.
								if hasUnexpandedLiteralSlash(head) {
									break
								}
								// Resolve clean `local` command variables (e.g.
								// `local cmd=go; "$cmd" version` or
								// `local cmd="$GOROOT/bin/go"; "$cmd" version`)
								// while failing closed on tainted/dynamic values
								// or dangerous builtins (`local cmd=exec`).
								if varName, ok := extractSimpleShellVarRef(head); ok && funcLocalDeclared[caller][varName] && !funcLocalVarUnresolved[caller][varName] {
									val, exists := funcLocalVars[caller][varName]
									if exists {
										if !slices.Contains(funcLocalVarRefs[caller], varName) {
											funcLocalVarRefs[caller] = append(funcLocalVarRefs[caller], varName)
										}
										if hasUnexpandedLiteralSlash(val) && !strings.ContainsAny(val, " \t\n") {
											if !strings.ContainsAny(val, "$`") || (len(cmdToks) > 0 && cmdToks[0].quoted) {
												break
											}
											funcHasDynamicHead[caller] = true
											break
										}
										if val != "" && !strings.ContainsAny(val, "$` \t\n") {
											// Unwrap Bash command wrappers (`builtin`, `command`, `time`)
											// so `local cmd=builtin; "$cmd" exit 0` and
											// `local cmd=command; "$cmd" exec true` resolve the wrapped command.
											allEff := append([]string{val}, cmdArgs...)
											unwrappedEff := stripShellCommandWrappers(allEff)
											if len(unwrappedEff) == 0 {
												break
											}
											effDrop := len(allEff) - len(unwrappedEff)
											effHead := unwrappedEff[0]
											effArgs := unwrappedEff[1:]
											var effRawArgs []string
											if effDrop <= len(cmdRawArgs) {
												effRawArgs = cmdRawArgs[effDrop:]
											}
											if strings.ContainsAny(effHead, "$`") {
												if hasUnexpandedLiteralSlash(effHead) {
													break
												}
												funcHasDynamicHead[caller] = true
												break
											}
											if strings.HasPrefix(effHead, "GOFLAGS=") {
												goflagsSet = true
												execFuncs[caller] = true
												break
											}
											resMutVars, resTaintAll, resMapfileCB := shellMutatedVarNamesFromHeadArgs(effHead, effArgs, body)
											if resTaintAll {
												funcTaintsAllVars[caller] = true
											}
											if effHead != "local" {
												for _, a := range resMutVars {
													if !slices.Contains(funcMutatedVars[caller], a) {
														funcMutatedVars[caller] = append(funcMutatedVars[caller], a)
													}
												}
											}
											if capVar := funcCapturedStatusVar[caller]; capVar != "" && funcCmdCount[caller] > 1 {
												if resTaintAll || slices.Contains(resMutVars, capVar) || effHead == "eval" {
													delete(funcCapturedStatusVar, caller)
												}
											}
											if resMapfileCB != "" {
												if !isSafeMapfileCallbackIdent(resMapfileCB) {
													execFuncs[caller] = true
													funcTaintsAllVars[caller] = true
												} else {
													funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
														callee:      resMapfileCB,
														shiftOffset: funcShiftCount[caller],
													})
												}
											}
											switch effHead {
											case "cd", "pushd", "popd":
												dirChangeFuncs[caller] = true
											case "return", "source", ".":
												execFuncs[caller] = true
											case "exec":
												if len(effArgs) > 0 {
													execFuncs[caller] = true
												}
											case "exit":
												if len(effArgs) != 1 {
													execFuncs[caller] = true
													break
												}
												n, err := strconv.Atoi(effArgs[0])
												if err != nil || n < 1 || n > 255 {
													if funcCapturedStatusVar[caller] != "" && (effArgs[0] == "$"+funcCapturedStatusVar[caller] || effArgs[0] == "${"+funcCapturedStatusVar[caller]+"}") {
														exitStatusFuncs[caller] = true
														exitStatusFuncVar[caller] = funcCapturedStatusVar[caller]
													} else {
														execFuncs[caller] = true
													}
												}
											case "eval":
												if !argsOK {
													execFuncs[caller] = true
												} else if len(effArgs) > 0 {
													evalFwd := effArgs
													if evalFwd[0] == "--" {
														evalFwd = evalFwd[1:]
													}
													funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
														callee:      "eval",
														args:        evalFwd,
														shiftOffset: funcShiftCount[caller],
													})
												}
											case "trap":
												if !argsOK {
													execFuncs[caller] = true
												} else if len(effArgs) > 0 {
													funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
														callee:      "trap",
														args:        effArgs,
														rawArgs:     effRawArgs,
														shiftOffset: funcShiftCount[caller],
													})
												}
											case "export", "declare", "typeset", "local":
												for _, a := range effArgs {
													if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
														goflagsSet = true
														execFuncs[caller] = true
													}
												}
											default:
												if !argsOK {
													effArgs = nil
													effRawArgs = nil
												}
												funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
													callee:      effHead,
													args:        effArgs,
													rawArgs:     effRawArgs,
													shiftOffset: funcShiftCount[caller],
												})
											}
											break
										}
									}
								}
								funcHasDynamicHead[caller] = true
							default:
								if !argsOK {
									cmdArgs = nil
									cmdRawArgs = nil
								}
								funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
									callee:      head,
									args:        cmdArgs,
									rawArgs:     cmdRawArgs,
									shiftOffset: funcShiftCount[caller],
								})
							}
						}
					} else {
						resolvedHead := head
						isExternalExecPath := false
						if strings.ContainsAny(head, "$`") {
							isDangerousCmdHead := func(cand string) bool {
								unwrapped := stripShellCommandWrappers(append([]string{cand}, cmdArgs...))
								if len(unwrapped) == 0 {
									return false
								}
								effCand := unwrapped[0]
								effArgs := unwrapped[1:]
								if strings.ContainsAny(effCand, "$`") && !hasUnexpandedLiteralSlash(effCand) {
									return true
								}
								if strings.HasPrefix(effCand, "GOFLAGS=") {
									return true
								}
								switch effCand {
								case "cd", "pushd", "popd", "return", "eval", "trap", "source", ".":
									return true
								case "exec":
									return len(effArgs) > 0
								case "exit":
									if !guardedExit || len(effArgs) != 1 {
										return true
									}
									n, err := strconv.Atoi(effArgs[0])
									return err != nil || n < 1 || n > 255
								case "export", "declare", "typeset", "local":
									for _, a := range effArgs {
										if strings.HasPrefix(a, "-") && strings.ContainsRune(a[1:], 'n') {
											return true
										}
										if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
											return true
										}
									}
									return false
								}
								return callReachesExec(effCand, effArgs, 0)
							}
							hasDeferredExec := len(execFuncs) > 0 || len(dirChangeFuncs) > 0 || len(funcHasDynamicHead) > 0
							if !hasDeferredExec {
								for fn := range funcPositionalForwards {
									if callReachesExec(fn, cmdArgs, 0) {
										hasDeferredExec = true
										break
									}
								}
							}
							if !hasDeferredExec {
								for fn := range funcCallSites {
									if callReachesExec(fn, cmdArgs, 0) {
										hasDeferredExec = true
										break
									}
								}
							}
							refsTaintedVar := false
							for _, vn := range shellWordReferencedVarNames(head) {
								if shellVarUnresolved[vn] {
									refsTaintedVar = true
									break
								}
							}
							switch {
							case hasUnexpandedLiteralSlash(head):
								// Per Bash §3.7.2, a command word with an
								// unexpanded literal `/` outside `${...}` / `$(...)`
								// invokes execve(2) directly and cannot call a
								// shell builtin or function (e.g. `"$RUNNER_TEMP/helm"`).
								isExternalExecPath = true
							case refsTaintedVar:
								// A command word referencing a variable mutated
								// by `read`/`for`/`select`/`printf -v`/`mapfile`/
								// `unset`/`eval`/etc. must fail closed rather
								// than being treated as an external path.
								return false, nil
							default:
								if substVal, substExt, substOK := evalSimpleShellParamSubst(head, shellVars, shellVarUnresolved); substOK {
									if substExt {
										isExternalExecPath = true
									} else {
										resolvedHead = substVal
									}
								} else if varName, ok := extractSimpleShellVarRef(head); ok && !shellVarUnresolved[varName] {
									val, exists := shellVars[varName]
									switch {
									case exists && hasUnexpandedLiteralSlash(val) && !strings.ContainsAny(val, " \t\n"):
										isExternalExecPath = true
									case exists && val != "" && !strings.ContainsAny(val, "$` \t"):
										resolvedHead = val
									case hasDeferredExec:
										return false, nil
									default:
										isExternalExecPath = true
									}
								} else if hasDeferredExec {
									return false, nil
								} else {
									for _, fb := range extractShellParamFallbackWords(head) {
										if isDangerousCmdHead(fb) {
											return false, nil
										}
									}
									// No dangerous deferred functions, tainted
									// command variables, or dangerous fallback
									// builtins exist; treat an opaque external
									// command word (such as `"${GO:-go}" version`
									// or `"${TOOL/a/b}"`) as external rather than
									// failing the whole active scan closed.
									isExternalExecPath = true
								}
							}
						}
						if !isExternalExecPath {
							effHead := resolvedHead
							effArgs := cmdArgs
							effRawArgs := cmdRawArgs
							if resolvedHead != head {
								allEff := append([]string{resolvedHead}, cmdArgs...)
								unwrappedEff := stripShellCommandWrappers(allEff)
								if len(unwrappedEff) == 0 {
									effHead = ""
									effArgs = nil
									effRawArgs = nil
								} else {
									effDrop := len(allEff) - len(unwrappedEff)
									effHead = unwrappedEff[0]
									effArgs = unwrappedEff[1:]
									if effDrop > 0 {
										if effDrop <= len(cmdRawArgs) {
											effRawArgs = cmdRawArgs[effDrop:]
										} else {
											effRawArgs = nil
										}
									}
								}
								if strings.ContainsAny(effHead, "$`") {
									if !hasUnexpandedLiteralSlash(effHead) {
										return false, nil
									}
									effHead = ""
								}
								if effHead != "" {
									if strings.HasPrefix(effHead, "GOFLAGS=") {
										goflagsSet = true
									}
									mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgs(effHead, effArgs, body)
									if taintAll {
										taintAllTrackedShellVars()
									}
									for _, a := range mutVars {
										shellVarUnresolved[a] = true
										delete(shellVars, a)
									}
									if checkTopLevelMapfileCallback(mapfileCB) {
										return false, nil
									}
									switch effHead {
									case "cd", "pushd", "popd", "return", "source", ".":
										return false, nil
									case "export", "declare", "typeset", "local":
										for _, a := range effArgs {
											if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
												goflagsSet = true
											}
										}
									case "exit":
										if !guardedExit || len(effArgs) != 1 {
											return false, nil
										}
										n, err := strconv.Atoi(effArgs[0])
										if err != nil || n < 1 || n > 255 {
											return false, nil
										}
									case "exec":
										if len(effArgs) > 0 {
											return false, nil
										}
									case "eval":
										taintAllTrackedShellVars()
										if evalArgsCanAbort(effArgs, nil, 0, 0) {
											return false, nil
										}
									case "trap":
										if !argsOK || trapArgsCanAbort(effArgs, effRawArgs, nil, 0, 0) {
											return false, nil
										}
										recordInstalledTrap(effArgs, effRawArgs)
										taintVarsFromTrapArgs(effArgs)
									}
								}
							}
							if effHead != "" {
								taintVarsMutatedByCall(effHead, effArgs)
								if !argsOK || callReachesExecMode(effHead, effArgs, effRawArgs, 0, false, false) {
									if !argsOK && (execFuncs[effHead] || dirChangeFuncs[effHead] || len(funcPositionalForwards[effHead]) > 0 || funcHasDynamicHead[effHead] || len(funcCallSites[effHead]) > 0) {
										return false, nil
									}
									if argsOK {
										return false, nil
									}
								}
							}
						}
					}
				}
			}
			if !cf.inFuncOrSubshell() && head == "return" {
				return false, nil
			}
			if !cf.nested() {
				if shortCircuited {
					enclosingFuncBeforeLeave := cf.currentFuncName()
					cf.leaveCommand(closeP, closeB, closeKW)
					if enclosingFuncBeforeLeave != "" && cf.currentFuncName() != enclosingFuncBeforeLeave {
						delete(funcLocalVars, enclosingFuncBeforeLeave)
						delete(funcLocalDeclared, enclosingFuncBeforeLeave)
						delete(funcLocalVarUnresolved, enclosingFuncBeforeLeave)
					}
					break
				}
				if head == "false" && !negated {
					if (sc.prevOp == "" || sc.prevOp == ";") && (sc.nextOp == "" || sc.nextOp == ";") {
						return false, nil
					}
					shortCircuited = true
					enclosingFuncBeforeLeave := cf.currentFuncName()
					cf.leaveCommand(closeP, closeB, closeKW)
					if enclosingFuncBeforeLeave != "" && cf.currentFuncName() != enclosingFuncBeforeLeave {
						delete(funcLocalVars, enclosingFuncBeforeLeave)
						delete(funcLocalDeclared, enclosingFuncBeforeLeave)
						delete(funcLocalVarUnresolved, enclosingFuncBeforeLeave)
					}
					continue
				}
				if !dirChanged && pushdDepth == 0 && !goflagsSet &&
					sc.prevOp != "&&" && sc.prevOp != "||" &&
					sc.nextOp != "&&" && sc.nextOp != "||" &&
					sc.nextOp != "|" && sc.nextOp != "&" {
					if inv, ok := parseGoTestInvocation(body, false); ok && inv.disallowedFlag == "" && pred(inv) {
						verifyingInstalledTraps = true
						for _, trapCall := range installedTraps {
							if trapArgsCanAbort(trapCall.args, trapCall.rawArgs, nil, 0, 1) {
								verifyingInstalledTraps = false
								return false, nil
							}
						}
						verifyingInstalledTraps = false
						return true, nil
					}
				}
			}
			enclosingFuncBeforeLeave := cf.currentFuncName()
			cf.leaveCommand(closeP, closeB, closeKW)
			if enclosingFuncBeforeLeave != "" && cf.currentFuncName() != enclosingFuncBeforeLeave {
				delete(funcLocalVars, enclosingFuncBeforeLeave)
				delete(funcLocalDeclared, enclosingFuncBeforeLeave)
				delete(funcLocalVarUnresolved, enclosingFuncBeforeLeave)
			}
		}
		if lastOp := cmds[len(cmds)-1].nextOp; lastOp == "&&" || lastOp == "||" || lastOp == "|" {
			carryOp = lastOp
			carryShortCircuited = shortCircuited
		}
	}
	return false, nil
}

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
	Name             string            `yaml:"name"`
	Uses             string            `yaml:"uses"`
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

func isBuildCertRaceGoTest(inv goTestInvocation) bool {
	return inv.race && inv.hasCount && inv.countValid && inv.countVal == 1 &&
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

	buildJob, ok := wf.Jobs["build"]
	if !ok {
		return errors.New("ci.yml is missing the build job")
	}
	if !unconditionalReleaseStep(buildJob.If) {
		return fmt.Errorf("ci.yml build job has conditional gate: %v", buildJob.If)
	}
	if continueOnErrorSet(buildJob.ContinueOnError) {
		return fmt.Errorf("ci.yml build job sets continue-on-error: %v", buildJob.ContinueOnError)
	}
	if _, hasGOFLAGS := buildJob.Env["GOFLAGS"]; hasGOFLAGS {
		return errors.New("ci.yml build job env must not set GOFLAGS")
	}
	if !prepareReleaseGateShellAllowed(buildJob.Defaults.Run.Shell) {
		return fmt.Errorf("ci.yml build job defaults.run.shell uses disallowed shell %q", buildJob.Defaults.Run.Shell)
	}
	if !isRootWorkingDirectory(buildJob.Defaults.Run.WorkingDirectory) {
		return fmt.Errorf("ci.yml build job defaults.run.working-directory sets non-root path %q", buildJob.Defaults.Run.WorkingDirectory)
	}
	if buildJob.TimeoutMin < 65 {
		return fmt.Errorf("ci.yml build job timeout-minutes = %d, want >= 65 for two sequential -timeout=25m -race passes plus setup and Helm checks", buildJob.TimeoutMin)
	}
	var foundPlainRace, foundClientCertRace bool
	var plainRaceGateErr, clientCertGateErr error
	for _, step := range buildJob.Steps {
		eligible, gateErr, parseErr := matchCIRaceStep(step, "REPOCHECK_REQUIRE_GAWK", "1", "ci.yml build plain race step", isBuildPlainRaceGoTest)
		if parseErr != nil {
			return parseErr
		}
		if eligible {
			foundPlainRace = true
		} else if gateErr != nil {
			plainRaceGateErr = gateErr
		}

		eligible, gateErr, parseErr = matchCIRaceStep(step, "GOOGLE_API_USE_CLIENT_CERTIFICATE", "true", "ci.yml build client-certificate race step", isBuildCertRaceGoTest)
		if parseErr != nil {
			return parseErr
		}
		if eligible {
			foundClientCertRace = true
		} else if gateErr != nil {
			clientCertGateErr = gateErr
		}
	}
	if !foundPlainRace {
		if plainRaceGateErr != nil {
			return fmt.Errorf("ci.yml build job missing plain race test step: %w", plainRaceGateErr)
		}
		return errors.New("ci.yml build job missing plain race test step running active go test -race -cover -count=1 -timeout>=25m ./... with REPOCHECK_REQUIRE_GAWK=1")
	}
	if !foundClientCertRace {
		if clientCertGateErr != nil {
			return fmt.Errorf("ci.yml build job missing client-certificate race test step: %w", clientCertGateErr)
		}
		return errors.New("ci.yml build job missing client-certificate race test step running active go test -race -count=1 -timeout>=25m ./... with GOOGLE_API_USE_CLIENT_CERTIFICATE=true")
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

func isBuildPlainRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, "REPOCHECK_REQUIRE_GAWK", "1", "ci.yml build plain race step", isBuildPlainRaceGoTest)
}

func isBuildCertRaceStepNode(s *yaml.Node) bool {
	return isEligibleCIRaceStepNode(s, "GOOGLE_API_USE_CLIENT_CERTIFICATE", "true", "ci.yml build client-certificate race step", isBuildCertRaceGoTest)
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
	inAnyRule := false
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
		if strings.HasPrefix(line, "\t") && inAnyRule {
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
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if _, _, ok := parseMakeDefineHeader(line); ok {
			inAnyRule = false
			defineDepth = 1
			continue
		}
		targets, doubleColon, inlineRecipe, inlineOK, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			inAnyRule = false
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		inAnyRule = true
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
	inAnyRule := false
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
		if strings.HasPrefix(line, "\t") && inAnyRule {
			continuingRecipe = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || classifyMakefileConditionalLine(trimmed) != makeCondNone {
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if _, _, ok := parseMakeDefineHeader(line); ok {
			inAnyRule = false
			defineDepth = 1
			continue
		}
		targets, doubleColon, inlineRecipe, inlineOK, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			inAnyRule = false
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		inAnyRule = true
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
			name: "build_job_sets_if_condition",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "if", "!!str", "github.event_name == 'push'")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job has conditional gate",
		},
		{
			name: "build_job_sets_continue_on_error",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "continue-on-error", "!!bool", "true")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job sets continue-on-error",
		},
		{
			name: "build_job_sets_goflags_env",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				yamlSetEnvVarChecked(t, job, "GOFLAGS", "-run=^$")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job env must not set GOFLAGS",
		},
		{
			name: "build_job_defaults_disallowed_shell",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, job, "shell", "!!str", "true {0}")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job defaults.run.shell uses disallowed shell",
		},
		{
			name: "build_timeout_below_65",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				yamlSetMapScalarChecked(t, job, "timeout-minutes", "!!int", "60")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job timeout-minutes = 60, want >= 65",
		},
		{
			name: "build_plain_race_drops_timeout_25m",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=15m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_shell_if",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" = \"push\" ]; then\n  go test -race -cover -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_shell_loop",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "for _ in ; do\n  go test -race -cover -count=1 -timeout=25m ./...\ndone\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_subshell",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "( go test -race -cover -count=1 -timeout=25m ./... )")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_wrapped_in_function",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "run_tests() {\n  go test -race -cover -count=1 -timeout=25m ./...\n}\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_and_chain_before_later_line",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... && echo ok\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_prev_and_condition",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] && go test -race -cover -count=1 -timeout=25m ./...\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_or_carry",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "true ||\n  go test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_and_carry",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] &&\n  go test -race -cover -count=1 -timeout=25m ./...\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_case_early_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "case \"${GITHUB_EVENT_NAME:-pull_request}\" in\n  pull_request) exit 0 ;;\nesac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_single_line_case_early_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "case \"${GITHUB_EVENT_NAME:-pull_request}\" in pull_request) exit 0 ;; esac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_case_arm_cd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "case x in\n  a|x) cd tools/repocheck ;;\nesac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_case_arm_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "case x in\n  (x) export GOFLAGS=-run=^$ ;;\nesac\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_case_arm_nested_if_inside_if_false",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if false; then\n  case x in\n    x) if true; then echo hi; fi ;;\n  esac\n  go test -race -cover -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_brace_func_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "skip() { echo \"::notice::$*\"; exit 0; }\n[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] || skip \"push only\"\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_brace_func_cd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "enter() { cd tools/repocheck; }; enter\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_brace_func_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "setup() { export GOFLAGS=-run=^$; }; setup\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_proc_subst_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "exit 0 > >(cat)\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_proc_subst_cd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "cd tools/repocheck > >(cat)\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_proc_subst_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "export GOFLAGS=-run=^$ > >(cat)\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_declare_array_and_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "declare X=(1) GOFLAGS=-run=^$\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_semicolon_then_false",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "echo hi; false\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_false_then_semicolon",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "false; echo skipped\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_builtin_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "builtin export GOFLAGS=-run=^$\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_preceded_by_conditional_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" != push ]; then\n  echo skip\n  exit 0\nfi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_preceded_by_brace_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] || { echo skip; exit 0; }\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_preceded_by_standalone_false",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "false\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_nested_single_line_if",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if false; then if true; then echo x; fi; go test -race -cover -count=1 -timeout=25m ./...; fi")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_glued_if_subshell",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if([ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ]); then\n  go test -race -cover -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_glued_for_arith",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "for((i=0;i<0;i++)); do\n  go test -race -cover -count=1 -timeout=25m ./...\ndone\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_cd_before_tests",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if true; then cd tools/repocheck; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_builtin_cd_before_tests",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if true; then builtin cd tools/repocheck; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if true; then export GOFLAGS=-run=^$; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_echo_closing_brace_does_not_close_group",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "{\n  echo }\n  go test -race -cover -count=1 -timeout=25m ./...\n}\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_sets_disallowed_shell",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetMapScalarChecked(t, step, "shell", "!!str", "true {0}")
			}),
			makefile:      makefile,
			wantErrSubstr: "build plain race step sets disallowed shell",
		},
		{
			name: "build_plain_race_inline_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "GOFLAGS=-run=^$ go test -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_step_env_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetEnvVarChecked(t, step, "GOFLAGS", "-run=^$")
			}),
			makefile:      makefile,
			wantErrSubstr: "build plain race step sets GOFLAGS",
		},
		{
			name: "build_plain_race_cd_before_tests",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "cd tools/repocheck\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_before_tests",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools/repocheck\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_sets_if_condition",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'push'")
			}),
			makefile:      makefile,
			wantErrSubstr: "build plain race step has conditional gate",
		},
		{
			name: "build_plain_race_sets_continue_on_error",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			makefile:      makefile,
			wantErrSubstr: "build plain race step sets continue-on-error",
		},
		{
			name: "build_plain_race_sets_working_directory",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetMapScalarChecked(t, step, "working-directory", "!!str", "tools/repocheck")
			}),
			makefile:      makefile,
			wantErrSubstr: "build plain race step sets working-directory",
		},
		{
			name: "build_plain_race_sets_uses",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/checkout@v4")
			}),
			makefile:      makefile,
			wantErrSubstr: "build plain race step sets uses",
		},
		{
			name: "build_plain_race_or_true",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... || true")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_true_or",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "true || go test -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_backgrounded",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... &")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_piped",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... | tee out.log")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_false_and",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "false && go test -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_dry_run_n",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -n -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_compile_only_c",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -c -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_run_empty",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -run '^$' ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_skip_all",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -skip . ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_list_only",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -list . ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_exec_true",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -exec true ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_chdir_C",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -C tools/repocheck -race -cover -count=1 -timeout=25m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_args_test_run",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m ./... -args -test.run=^$")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_double_dash_before_pkg",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -- ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_bare_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "test -f missing || exit\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_var_exit",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "rc=0\ntest -f missing || exit \"$rc\"\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_exit_256",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "test -f missing || exit 256\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_popd_without_pushd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_rotate_plus_one",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd +1 >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_minus_n_and_popd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd -n tools >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_conditional_pushd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if [ -d tools ]; then pushd tools >/dev/null; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_chain_popd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd internal/schema >/dev/null && test -f go.mod && popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_chain_without_popd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && pwd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_exec_before_popd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && exec true\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_unguarded_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "{ echo aborting; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_multiline_unguarded_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "{\n  echo aborting\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_nested_unguarded_brace_group_exit_1",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "{ { echo aborting; exit 1; }; }\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_unconditional_exit_1",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "exit 1\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_and_or_true_bypass",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && false && popd >/dev/null || true\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_multiline_or_bypass",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null &&\n  echo ok &&\n  popd >/dev/null &&\n  echo done || true\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_backtick_arg",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd `echo +1` >/dev/null\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_negated_and_chain",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && ! true && popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_pushd_multiline_negated_and_chain",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null &&\n  ! true &&\n  popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_pushd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if pushd tools >/dev/null; then echo ok; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_exit_0",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if exit 0; then echo never; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_cd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if cd tools; then echo ok; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_if_condition_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "if export GOFLAGS=-run=^$; then echo ok; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_while_condition_pushd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "while pushd tools >/dev/null; do break; done\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_leading_redir_exit_0",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, ">/dev/null exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_leading_redir_pushd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, ">/dev/null pushd tools\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_leading_redir_export_goflags",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, ">/dev/null export GOFLAGS=-run=^$\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_plain_race_test_timeout_override",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -cover -count=1 -timeout=25m -test.timeout=1m ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing plain race test step",
		},
		{
			name: "build_client_cert_race_drops_timeout_25m",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -count=1 ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_double_dash_before_pkg",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "go test -race -count=1 -timeout=25m -- ./...")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_pushd_and_chain_popd",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "pushd internal/schema >/dev/null && test -f go.mod && popd >/dev/null\ngo test -race -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_unconditional_exit_1",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "exit 1\ngo test -race -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_sets_working_directory",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetMapScalarChecked(t, step, "working-directory", "!!str", "tools/repocheck")
			}),
			makefile:      makefile,
			wantErrSubstr: "build client-certificate race step sets working-directory",
		},
		{
			name: "build_client_cert_race_wrapped_in_shell_if",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "if [ \"${GITHUB_EVENT_NAME:-pull_request}\" = \"push\" ]; then\n  go test -race -count=1 -timeout=25m ./...\nfi\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_prev_and_condition",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" = push ] && go test -race -count=1 -timeout=25m ./...\necho done\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
		},
		{
			name: "build_client_cert_race_multiline_or_carry",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildCertRaceStepNode)
				yamlSetStepRun(t, step, "[ \"${GITHUB_EVENT_NAME:-pull_request}\" != push ] ||\n  go test -race -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "build job missing client-certificate race test step",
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
				yamlSetStepRun(t, step, "pushd tools >/dev/null && exit 1\npopd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n")
			}),
			makefile:      makefile,
			wantErrSubstr: "plain race",
		},
		{
			name: "build_plain_race_called_exec_helper",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
				mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
			name: "scoped_client_cert_race_step_before_full_repo",
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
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
				// Prepend BEFORE the full-repo client-cert step so both
				// validation and mutation step selection must skip this scoped
				// step and target the full-repo client-cert step instead.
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
			ci: mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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
				"build", func(t *testing.T, job *yaml.Node) {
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
// job-level and per-package -race timeouts across ci.yml (build and
// release-stamping) and Makefile (test and integration-test) and proving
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
			mutateCIJobYAML(t, ci, "build", func(t *testing.T, job *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, job, "build", isBuildPlainRaceStepNode)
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

func TestIssue234MakeParsingFixtureAndShellGaps(t *testing.T) {
	t.Parallel()

	t.Run("annotated_endef_and_nested_define_depth", func(t *testing.T) {
		mfAnnotated := "define HELPER\n\t@echo ok\nendef # end helper\nci: test\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfAnnotated, "test") {
			t.Fatal("annotated `endef # comment` failed to close define block and missed `ci: test` GOFLAGS")
		}
		mfNested := "define OUTER\ndefine INNER\n\t@echo inner\nendef # inner\nfake-ci: test\nendef # outer\nfake-ci: GOFLAGS = -run=^$$\n"
		if makefileSetsGOFLAGSForTarget(mfNested, "test") {
			t.Fatal("nested `define` exited prematurely on inner `endef` and falsely credited `fake-ci: test` inside outer define")
		}
		mfNestedAfter := "define OUTER\ndefine INNER\n\t@echo inner\nendef # inner\nendef # outer\nreal-ci: test\nreal-ci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfNestedAfter, "test") {
			t.Fatal("nested `define` over-skipped past outer `endef # outer` and missed `real-ci: test` GOFLAGS")
		}
		// Computed define name `define $(1)_COMMAND` nested inside outer define
		// must increment defineDepth so inner `endef` does not prematurely exit.
		mfComputedNested := "define OUTER\ndefine $(1)_COMMAND\n\t@echo inner\nendef # inner\nfake-ci: test\nendef # outer\nfake-ci: GOFLAGS = -run=^$$\n"
		if makefileSetsGOFLAGSForTarget(mfComputedNested, "test") {
			t.Fatal("computed nested `define $(1)_COMMAND` exited outer define prematurely")
		}
		mfComputedTop := "NAME = SUITES\noverride define $(NAME)\ntest\nendef # done\nSUITES = lint\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfComputedTop, "test") {
			t.Fatal("computed top-level `override define $(NAME)` did not mark expanded variable unresolved/override")
		}
	})

	t.Run("comment_backslash_continuation_vs_valid_continued_inline_recipe", func(t *testing.T) {
		commentCont := "test: # disabled \\\n  fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if recipes, ok := makefileTargetRecipeLines(commentCont, "test"); !ok || len(recipes) != 0 {
			t.Fatalf("makefileTargetRecipeLines credited continued-comment inline recipe: ok=%v recipes=%v", ok, recipes)
		}
		if spans := findActiveMakefileRuleSpansOK(strings.Split(commentCont, "\n"), "test"); len(spans) != 0 {
			t.Fatalf("findActiveMakefileRuleSpansOK credited continued-comment inline recipe: %+v", spans)
		}

		validCont := "test: fmt \\\n  vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		recipes, ok := makefileTargetRecipeLines(validCont, "test")
		if !ok || len(recipes) != 1 || recipes[0] != "$(GOTEST) -race -cover -count=1 -timeout=25m ./..." {
			t.Fatalf("makefileTargetRecipeLines missed valid continued inline recipe: ok=%v recipes=%v", ok, recipes)
		}
		spans := findActiveMakefileRuleSpansOK(strings.Split(validCont, "\n"), "test")
		if len(spans) != 1 || !spans[0].hasInline || spans[0].recipeStart != 2 {
			t.Fatalf("findActiveMakefileRuleSpansOK unexpected span for valid continued inline recipe: %+v", spans)
		}

		escapedHashCont := "test: fmt \\#notcomment \\\n  vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if recipes, ok := makefileTargetRecipeLines(escapedHashCont, "test"); !ok || len(recipes) != 1 {
			t.Fatalf("escaped `\\#` on continued header should not start a comment: ok=%v recipes=%v", ok, recipes)
		}
	})

	t.Run("second_expansion_through_variable", func(t *testing.T) {
		mfIndirect := ".SECONDEXPANSION:\nTARGET = test\nDEFERRED = $$(TARGET)\nci: $(DEFERRED)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfIndirect, "test") {
			t.Fatal("missed secondary expansion through recursive variable DEFERRED = $$(TARGET)")
		}
		mfSimple := ".SECONDEXPANSION:\nTARGET = test\nDEFERRED := $$(TARGET)\nci: $(DEFERRED)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSimple, "test") {
			t.Fatal("missed secondary expansion through simple variable DEFERRED := $$(TARGET)")
		}
		mfSplitDollar := ".SECONDEXPANSION:\nD = $$\nTARGET = test\nci: $(D)(TARGET)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSplitDollar, "test") {
			t.Fatal("missed secondary expansion through split dollar variable $(D)(TARGET)")
		}
		mfLiteral := ".SECONDEXPANSION:\noverride LITERAL = $$$$(NOT_A_VAR)\nunrelated: $(LITERAL)\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfLiteral, "test") {
			t.Fatal("falsely flagged quadruple-dollar literal under .SECONDEXPANSION as unresolved")
		}
	})

	t.Run("override_variable_precedence", func(t *testing.T) {
		mfIgnoredPlain := "override SUITES = test\nSUITES = lint\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfIgnoredPlain, "test") {
			t.Fatal("plain assignment wrongly overwrote earlier `override SUITES = test`")
		}
		mfIgnoredAppend := "override SUITES := test\nSUITES += lint\nSUITES := fmt\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfIgnoredAppend, "test") {
			t.Fatal("plain assignments wrongly overwrote earlier `override SUITES := test`")
		}
		mfSecondOverrideWins := "override SUITES = test\noverride SUITES = lint\nunrelated: $(SUITES)\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfSecondOverrideWins, "test") {
			t.Fatal("second `override SUITES = lint` should supersede earlier `override SUITES = test`")
		}
		// Plain `undefine` cannot clear an earlier `override` variable, while
		// `override undefine` clears it and allows subsequent redefinition.
		mfPlainUndefineIgnored := "override SUITES = test\nundefine SUITES\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfPlainUndefineIgnored, "test") {
			t.Fatal("plain `undefine SUITES` wrongly cleared earlier `override SUITES = test`")
		}
		mfOverrideUndefineClears := "override SUITES = test\noverride undefine SUITES\nSUITES = lint\nunrelated: $(SUITES)\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideUndefineClears, "test") {
			t.Fatal("`override undefine SUITES` followed by `SUITES = lint` should not still point at test")
		}
		mfOverrideUndefineThenRestore := "override SUITES = test\noverride undefine SUITES\noverride SUITES = test\nci: $(SUITES)\nci: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfOverrideUndefineThenRestore, "test") {
			t.Fatal("`override SUITES = test` after `override undefine SUITES` was not restored")
		}
		// Conditional `override` inside `ifeq` must record uncertainty (not a
		// definite override that hides a subsequent plain assignment to JOB).
		mfCondOverrideJob := "ifeq ($(CI),1)\noverride JOB = other\nendif\nJOB = ci-job\n$(JOB): test\nci-job: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfCondOverrideJob, "test") {
			t.Fatal("conditional `override JOB = other` inside ifeq hid later `JOB = ci-job` and missed `ci-job: GOFLAGS`")
		}
		mfCondOverrideJobUnrelated := "ifeq ($(CI),1)\noverride JOB = other1\nendif\nJOB = other2\nci-$(JOB): test\nunrelated: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfCondOverrideJobUnrelated, "test") {
			t.Fatal("conditional `override JOB` with unrelated candidates falsely flagged unrelated target GOFLAGS")
		}
	})

	t.Run("fixture_generators_valid_syntax_and_non_noop", func(t *testing.T) {
		ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		baseMF := testsupport.ReadRepoText(t, "Makefile")

		// 1a. makePrereqOnlyVetMakefile moves vet's prerequisites (e.g.
		// `generate`) ONTO the helper target (`vet: vet-go` + `vet-go: generate`)
		// so `$<` resolves and parallel `make -j vet` orders `generate -> vet-go -> vet`.
		vetWithGenerate := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet: generate\n\t$(GOCMD) vet -vettool=./$< ./...\n"
		prereqOnly := makePrereqOnlyVetMakefile(t, vetWithGenerate)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(prereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile left an active recipe on vet: %+v", spans)
		}
		var vetPrereqs []string
		for _, line := range makefileLogicalNonRecipeLines(prereqOnly) {
			tgts, prs, ok := parseMakefileRulePrereqs(line)
			if ok && slices.Contains(tgts, "vet") {
				vetPrereqs = append(vetPrereqs, prs...)
			}
		}
		if len(vetPrereqs) != 1 || vetPrereqs[0] == "generate" {
			t.Fatalf("expected vet to depend solely on its helper target (not directly on `generate`), got vetPrereqs=%v\n%s", vetPrereqs, prereqOnly)
		}
		helperName := vetPrereqs[0]
		if spans := findActiveMakefileRuleSpansOK(strings.Split(prereqOnly, "\n"), helperName); len(spans) != 1 {
			t.Fatalf("helper target %q missing active recipe: %+v\n%s", helperName, spans, prereqOnly)
		}
		var helperPrereqs []string
		for _, line := range makefileLogicalNonRecipeLines(prereqOnly) {
			tgts, prs, ok := parseMakefileRulePrereqs(line)
			if ok && slices.Contains(tgts, helperName) {
				helperPrereqs = append(helperPrereqs, prs...)
			}
		}
		if !slices.Contains(helperPrereqs, "generate") {
			t.Fatalf("helper target %q must own `generate` prerequisite for `$<` and `make -j`, got %v\n%s", helperName, helperPrereqs, prereqOnly)
		}

		// 1b. Already prerequisite-only `vet: generate go-vet` (arbitrary helper
		// name) preserves `generate` and `go-vet` and toggles cleanly without no-op.
		customDelegateMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet: generate go-vet\n\ngo-vet:\n\t$(GOCMD) vet ./...\n"
		customToggled := makePrereqOnlyVetMakefile(t, customDelegateMF)
		if customToggled == customDelegateMF {
			t.Fatal("makePrereqOnlyVetMakefile produced a no-op on `vet: generate go-vet`")
		}
		if spans := findActiveMakefileRuleSpansOK(strings.Split(customToggled, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile added a recipe to prereq-only vet: %+v", spans)
		}
		var customPrereqs []string
		for _, line := range makefileLogicalNonRecipeLines(customToggled) {
			tgts, prs, ok := parseMakefileRulePrereqs(line)
			if ok && slices.Contains(tgts, "vet") {
				customPrereqs = append(customPrereqs, prs...)
			}
		}
		if !slices.Contains(customPrereqs, "generate") || !slices.Contains(customPrereqs, "go-vet") {
			t.Fatalf("makePrereqOnlyVetMakefile dropped prerequisites on `vet: generate go-vet`: got %v\n%s", customPrereqs, customToggled)
		}

		// 1c. Multi-`::` `vet::` rules stay double-colon everywhere (never mixing
		// `:` and `::`), move prerequisites onto each helper, and leave 0 recipes on vet.
		doubleColonVetMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet:: generate\n\t@echo pre\n\nvet::\n\t$(GOCMD) vet ./...\n"
		dcPrereqOnly := makePrereqOnlyVetMakefile(t, doubleColonVetMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(dcPrereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile left active recipe on double-colon vet: %+v\n%s", spans, dcPrereqOnly)
		}
		dcVetHeaders := 0
		var dcVetHelpers []string
		for _, line := range strings.Split(dcPrereqOnly, "\n") {
			tgts, dc, _, _, ok := parseMakefileTargetHeader(line)
			if ok && slices.Contains(tgts, "vet") {
				if !dc {
					t.Fatalf("makePrereqOnlyVetMakefile emitted invalid single-colon `vet:` alongside `vet::`: %q\n%s", line, dcPrereqOnly)
				}
				dcVetHeaders++
				if _, prs, okPr := parseMakefileRulePrereqs(line); okPr {
					dcVetHelpers = append(dcVetHelpers, prs...)
				}
			}
		}
		if dcVetHeaders != 2 || len(dcVetHelpers) != 2 || slices.Contains(dcVetHelpers, "generate") {
			t.Fatalf("unexpected double-colon vet rewrite: headers=%d helpers=%v\n%s", dcVetHeaders, dcVetHelpers, dcPrereqOnly)
		}
		dcHelperOwnsGenerate := false
		for _, h := range dcVetHelpers {
			for _, line := range makefileLogicalNonRecipeLines(dcPrereqOnly) {
				tgts, prs, ok := parseMakefileRulePrereqs(line)
				if ok && slices.Contains(tgts, h) && slices.Contains(prs, "generate") {
					dcHelperOwnsGenerate = true
				}
			}
		}
		if !dcHelperOwnsGenerate {
			t.Fatalf("double-colon vet helper did not receive `generate` prerequisite:\n%s", dcPrereqOnly)
		}

		// 1d. Mutually exclusive `ifeq`/`else` branches defining two `vet:` (or
		// `vet::`) rules are tracked as distinct active spans and both rewritten
		// cleanly into valid Make syntax with 0 recipes left on `vet`.
		condVetMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nvet: generate\n\t$(GOCMD) vet -shadow ./...\nelse\nvet:\n\t$(GOCMD) vet ./...\nendif\n"
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condVetMF, "\n"), "vet"); len(spans) != 2 {
			t.Fatalf("expected 2 distinct active vet spans across ifeq/else branches, got %d: %+v", len(spans), spans)
		}
		condVetPrereqOnly := makePrereqOnlyVetMakefile(t, condVetMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condVetPrereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile left active recipe on conditional vet: %+v\n%s", spans, condVetPrereqOnly)
		}
		if !strings.Contains(condVetPrereqOnly, "\nelse\n") || !strings.Contains(condVetPrereqOnly, "\nendif") {
			t.Fatalf("makePrereqOnlyVetMakefile corrupted ifeq/else/endif framing:\n%s", condVetPrereqOnly)
		}
		// Re-running on repo Makefile (regardless of vet's checked-in shape) also works cleanly.
		repoVetPrereqOnly := makePrereqOnlyVetMakefile(t, baseMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(repoVetPrereqOnly, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile on repo Makefile left active recipe on vet: %+v", spans)
		}

		// 2a. convertMakefileTargetRulesToDoubleColon splits shared multi-target
		// headers (`lint test: fmt`) even when unindented `#` comments (including
		// backslash-continued comments) appear inside the recipe, preserving the
		// full recipe body for BOTH targets while keeping `lint` single-colon.
		sharedMF := "lint: fmt\n\nlint test: fmt\n\t@echo step1\n# unindented comment inside recipe\n# continued comment \\\n  still comment\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		converted := convertMakefileTargetRulesToDoubleColon(t, sharedMF, "test", "fmt")
		var lintSingle, lintDouble, testSingle, testDouble int
		for _, line := range strings.Split(converted, "\n") {
			targets, dc, _, _, ok := parseMakefileTargetHeader(line)
			if !ok {
				continue
			}
			if slices.Contains(targets, "lint") {
				if dc {
					lintDouble++
				} else {
					lintSingle++
				}
			}
			if slices.Contains(targets, "test") {
				if dc {
					testDouble++
				} else {
					testSingle++
				}
			}
		}
		if lintDouble != 0 || lintSingle != 2 || testSingle != 0 || testDouble != 1 {
			t.Fatalf("unexpected rule split after double-colon conversion: lintSingle=%d lintDouble=%d testSingle=%d testDouble=%d\n%s",
				lintSingle, lintDouble, testSingle, testDouble, converted)
		}
		wantRecipes := []string{"@echo step1", "$(GOTEST) -race -cover -count=1 -timeout=25m ./..."}
		if gotLint, ok := makefileTargetRecipeLines(converted, "lint"); !ok || !slices.Equal(gotLint, wantRecipes) {
			t.Fatalf("sibling target `lint` recipe truncated across `#` comment: ok=%v got=%v want=%v\n%s", ok, gotLint, wantRecipes, converted)
		}
		if gotTest, ok := makefileTargetRecipeLines(converted, "test"); !ok || !slices.Equal(gotTest, wantRecipes) {
			t.Fatalf("target `test` recipe truncated across `#` comment: ok=%v got=%v want=%v\n%s", ok, gotTest, wantRecipes, converted)
		}

		// 2b. Shared multi-target rule containing an unindented `ifeq`/`endif`
		// conditional inside the recipe keeps both the conditional block and
		// post-`endif` recipe lines on BOTH `check` and `test`.
		sharedCondMF := "check test: fmt\n\t@echo step1\nifeq ($(VERBOSE),1)\n\t@echo verbose\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		convertedCond := convertMakefileTargetRulesToDoubleColon(t, sharedCondMF, "test", "fmt")
		if gotCheck, ok := makefileTargetRecipeLines(convertedCond, "check"); !ok || !slices.Equal(gotCheck, wantRecipes) {
			t.Fatalf("sibling target `check` lost post-endif recipe lines: ok=%v got=%v want=%v\n%s", ok, gotCheck, wantRecipes, convertedCond)
		}
		if gotTest, ok := makefileTargetRecipeLines(convertedCond, "test"); !ok || !slices.Equal(gotTest, wantRecipes) {
			t.Fatalf("target `test` lost post-endif recipe lines: ok=%v got=%v want=%v\n%s", ok, gotTest, wantRecipes, convertedCond)
		}
		if strings.Count(convertedCond, "ifeq ($(VERBOSE),1)") != 2 || strings.Count(convertedCond, "\t@echo verbose") != 2 {
			t.Fatalf("expected conditional recipe block duplicated onto both check and test:\n%s", convertedCond)
		}

		// 3. replaceMakefileTargetRuleToggle and the full valid-variants suite
		// work cleanly even if the baseline Makefile ALREADY uses the advertised
		// inline `test:` recipe form (no no-op abort!).
		const (
			inlinePrimary = "test: fmt ; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."
			inlineAlt     = "test: vet ; $(GOTEST) -race -cover -count=1 -timeout=25m ./..."
		)
		inlineBase := docsNormalizeEOL(baseMF)
		if !strings.Contains(inlineBase, "\n"+inlinePrimary+"\n") && !strings.HasSuffix(inlineBase, "\n"+inlinePrimary) {
			inlineBase = replaceMakefileTargetRule(t, inlineBase, "test", inlinePrimary)
		}
		toggled := replaceMakefileTargetRuleToggle(t, inlineBase, "test", inlinePrimary, inlineAlt)
		if !strings.Contains(toggled, inlineAlt) {
			t.Fatalf("replaceMakefileTargetRuleToggle did not switch to fallback inline recipe:\n%s", toggled)
		}
		toggledBack := replaceMakefileTargetRuleToggle(t, toggled, "test", inlinePrimary, inlineAlt)
		if !strings.Contains(toggledBack, inlinePrimary) {
			t.Fatalf("replaceMakefileTargetRuleToggle did not switch back to primary inline recipe:\n%s", toggledBack)
		}
		for _, tc := range buildCIBuildAndRaceTimeoutsValidVariants(t, ci, inlineBase) {
			if err := checkCIBuildAndRaceTimeouts(tc.ci, tc.makefile); err != nil {
				t.Fatalf("variant %q built from already-inline Makefile failed: %v", tc.name, err)
			}
		}
	})

	t.Run("shell_pushd_and_chain_and_brace_group_exits", func(t *testing.T) {
		pred := isBuildPlainRaceGoTest
		for _, tc := range []struct {
			name   string
			script string
			want   bool
		}{
			{
				name:   "pushd_and_pwd_then_standalone_popd_accepted",
				script: "pushd tools && pwd\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_pwd_semicolon_popd_accepted",
				script: "pushd tools >/dev/null && pwd >/dev/null; popd >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_chain_popd_still_rejected",
				script: "pushd tools && pwd && popd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plain_brace_group_exit_1_rejected",
				script: "{ echo abort; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "multiline_plain_brace_group_exit_1_rejected",
				script: "{\n  echo abort\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "or_guarded_brace_group_exit_1_accepted",
				script: "test -f go.mod || { echo missing; exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "multiline_or_guarded_brace_group_exit_1_accepted",
				script: "test -f go.mod || {\n  echo missing\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "if_wrapped_brace_group_exit_1_accepted",
				script: "if [ ! -f go.mod ]; then { echo missing; exit 1; }; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "brace_group_with_internal_or_exit_1_accepted",
				script: "{ echo check; test -f go.mod || exit 1; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "posix_function_brace_on_next_line_exit_1_accepted",
				script: "helper()\n{\n  echo err\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "bash_function_keyword_brace_on_next_line_exit_1_accepted",
				script: "function helper\n{\n  echo err\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "posix_function_brace_on_next_line_exit_0_still_rejected",
				script: "helper()\n{\n  exit 0\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plain_brace_after_unrelated_line_still_rejected",
				script: "helper()\necho not_a_brace\n{\n  exit 1\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_exec_replaces_shell_rejected",
				script: "pushd tools && exec true\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_exec_command_rejected",
				script: "exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "redirection_only_exec_accepted",
				script: "exec 3>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "subshell_exec_accepted",
				script: "( exec true )\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := activeShellHasMatchingGoTest(tc.script, pred)
				if err != nil {
					t.Fatalf("activeShellHasMatchingGoTest(%s): %v", tc.name, err)
				}
				if got != tc.want {
					t.Fatalf("activeShellHasMatchingGoTest(%s) = %v, want %v", tc.name, got, tc.want)
				}
			})
		}
	})
}

func TestIssue240MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("recipe_after_conditional_header", func(t *testing.T) {
		wantRace := []string{"$(GOTEST) -race -cover -count=1 -timeout=25m ./..."}

		// 1. Exhaustive ifeq/else header before shared tabbed recipe attaches.
		mfExhaustive := "ifeq ($(FOO),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfExhaustive, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("exhaustive conditional header dropped shared recipe: ok=%v got=%v want=%v", ok, got, wantRace)
		}
		spans := findActiveMakefileRuleSpansOK(strings.Split(mfExhaustive, "\n"), "test")
		if len(spans) != 1 || spans[0].headerIdx != 0 || spans[0].recipeStart != 5 || spans[0].recipeEnd != 6 {
			t.Fatalf("findActiveMakefileRuleSpansOK unexpected span for exhaustive conditional header: %+v", spans)
		}
		// Replacing the active recipe preserves the conditional header block intact.
		mutated := replaceMakefileTargetActiveRecipe(t, mfExhaustive, "test", "\t$(GOTEST) -race -cover -count=1 -timeout=30m ./...")
		if !strings.Contains(mutated, "ifeq ($(FOO),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=30m ./...") {
			t.Fatalf("replaceMakefileTargetActiveRecipe corrupted conditional header:\n%s", mutated)
		}

		// 2. Multi-branch ifeq / else ifeq / else header before shared recipe attaches.
		mfElseIf := "ifeq ($(FOO),1)\ntest: vet\nelse ifeq ($(FOO),2)\ntest: lint\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfElseIf, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("else-ifeq exhaustive conditional header dropped shared recipe: ok=%v got=%v want=%v", ok, got, wantRace)
		}

		// 3. Exhaustive double-colon conditional header before shared recipe attaches.
		mfDoubleColon := "ifeq ($(FOO),1)\ntest:: vet\nelse\ntest:: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfDoubleColon, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("double-colon conditional header dropped shared recipe: ok=%v got=%v want=%v", ok, got, wantRace)
		}

		// 4. Non-exhaustive conditional header (missing else, or else defines
		// another target) must NOT credit the shared race recipe unconditionally.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "missing_else",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "else_ifeq_without_plain_else",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nelse ifeq ($(FOO),2)\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "else_declares_other_target",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nelse\nother: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "mixed_single_and_double_colon",
				mf:   "ifeq ($(FOO),1)\ntest: vet\nelse\ntest:: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			got, _ := makefileTargetRecipeLines(tc.mf, "test")
			if makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("non-exhaustive conditional header %s falsely credited race recipe: got=%v", tc.name, got)
			}
		}

		// 5. Conversely, a later conditional header + `-short` recipe (whether
		// exhaustive or partial) or nested conditional override MUST override
		// an earlier valid race recipe (fail closed).
		baseRace := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "exhaustive_cond_header_short_override",
				mf:   baseRace + "\nifeq ($(FAST),1)\ntest: vet\nelse\ntest: lint\nendif\n\t$(GOTEST) -short ./...\n",
			},
			{
				name: "partial_cond_header_short_override_no_else",
				mf:   baseRace + "\nifeq ($(FAST),1)\ntest: vet\nendif\n\t$(GOTEST) -short ./...\n",
			},
			{
				name: "partial_cond_header_short_override_other_else",
				mf:   baseRace + "\nifeq ($(FAST),1)\ntest: vet\nelse\nother: fmt\nendif\n\t$(GOTEST) -short ./...\n",
			},
			{
				name: "nested_cond_branch_short_override_with_outer_else",
				mf:   baseRace + "\nifeq ($(A),1)\nifeq ($(B),1)\ntest: vet\n\t$(GOTEST) -short ./...\nendif\nelse\nother:\nendif\n",
			},
		} {
			got, _ := makefileTargetRecipeLines(tc.mf, "test")
			if makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("conditional override %s left earlier race recipe intact: got=%v", tc.name, got)
			}
		}

		// 6. Prerequisite-only conditional header with NO recipe after endif
		// preserves an earlier race recipe (GNU Make does not clear recipes
		// on prerequisite-only additions).
		mfPrereqOnlyCond := baseRace + "\nifdef EXTRA\ntest: vet\nendif\n"
		if got, ok := makefileTargetRecipeLines(mfPrereqOnlyCond, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("prereq-only conditional header wrongly cleared earlier race recipe: ok=%v got=%v", ok, got)
		}

		// 7. Pre-conditional race span does not swallow trailing `ifeq` line.
		mfPreCondSplit := baseRace + "ifeq ($(FAST),1)\ntest: vet\n\t$(GOTEST) -short ./...\nendif\n"
		splitSpans := findActiveMakefileRuleSpansOK(strings.Split(mfPreCondSplit, "\n"), "test")
		if len(splitSpans) != 2 || splitSpans[0].recipeEnd != 2 {
			t.Fatalf("pre-conditional span swallowed ifeq line or missed conditional span: %+v", splitSpans)
		}

		// 8. Inner partial `ifeq` (without `else`) inside an outer `ifeq`/`else`
		// must remain marked partial (`?` in condKey) and MUST NOT overwrite an
		// earlier unconditional span or be credited as unconditional.
		mfNestedPartial := baseRace + "\nifeq ($(A),1)\nifeq ($(B),1)\ntest: vet\nendif\nelse\ntest: fmt\nendif\n\t$(GOTEST) -short ./...\n"
		nestedSpans := findActiveMakefileRuleSpansOK(strings.Split(mfNestedPartial, "\n"), "test")
		if len(nestedSpans) != 2 || nestedSpans[0].condKey != "" || !strings.Contains(nestedSpans[1].condKey, "?") {
			t.Fatalf("nested partial ifeq inside outer ifeq/else wrongly treated as unconditional: %+v", nestedSpans)
		}
		if got, _ := makefileTargetRecipeLines(mfNestedPartial, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("nested partial ifeq override left earlier race recipe intact: got=%v", got)
		}
		mfNestedPartialOnly := "ifeq ($(A),1)\nifeq ($(B),1)\ntest: vet\nendif\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, _ := makefileTargetRecipeLines(mfNestedPartialOnly, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("nested partial ifeq without earlier rule falsely credited race recipe: got=%v", got)
		}
		nestedOnlySpans := findActiveMakefileRuleSpansOK(strings.Split(mfNestedPartialOnly, "\n"), "test")
		if len(nestedOnlySpans) != 1 || !strings.Contains(nestedOnlySpans[0].condKey, "?") {
			t.Fatalf("expected single partial span with '?' condKey for nested partial ifeq, got %+v", nestedOnlySpans)
		}

		// 9. `ifeq` / fake `test:` rules inside an unused `define...endef` body
		// must be ignored so they neither corrupt conditional depth nor override
		// real rules below.
		mfDefineWithUnclosedIfeq := "define UNUSED_SNIPPET\nifeq ($(FOO),1)\ntest:\n\t$(GOTEST) -short ./...\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfDefineWithUnclosedIfeq, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("define body containing unclosed ifeq corrupted real test rule: ok=%v got=%v", ok, got)
		}
		defSpans := findActiveMakefileRuleSpansOK(strings.Split(mfDefineWithUnclosedIfeq, "\n"), "test")
		if len(defSpans) != 1 || defSpans[0].headerIdx != 6 || defSpans[0].condKey != "" {
			t.Fatalf("findActiveMakefileRuleSpansOK was corrupted by define body ifeq: %+v", defSpans)
		}

		// 10. Tab-indented `define` inside a rule context is a recipe line (does
		// NOT open a Make `define` block), while tab-indented `define` outside
		// any rule context IS a real Make `define` directive (so fake `test:` or
		// unclosed `ifeq` inside it is skipped cleanly).
		mfTabDefineRecipe := "other:\n\tdefine foo\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfTabDefineRecipe, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("tab-indented `\\tdefine foo` recipe line swallowed later test rule: ok=%v got=%v", ok, got)
		}
		tabDefSpans := findActiveMakefileRuleSpansOK(strings.Split(mfTabDefineRecipe, "\n"), "test")
		if len(tabDefSpans) != 1 || tabDefSpans[0].headerIdx != 3 {
			t.Fatalf("findActiveMakefileRuleSpansOK was corrupted by tab-indented define recipe: %+v", tabDefSpans)
		}
		if firstSpan, ok := findFirstMakefileTargetHeaderSpan(strings.Split(mfTabDefineRecipe, "\n"), "test"); !ok || firstSpan.headerIdx != 3 {
			t.Fatalf("findFirstMakefileTargetHeaderSpan was corrupted by tab-indented define recipe: ok=%v span=%+v", ok, firstSpan)
		}

		mfTopLevelTabDefineFakeTest := "A := 1\n\tdefine UNUSED_SNIPPET\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nendef\n"
		if got, ok := makefileTargetRecipeLines(mfTopLevelTabDefineFakeTest, "test"); ok || len(got) != 0 {
			t.Fatalf("top-level `\\tdefine` outside any rule falsely credited test inside define body: ok=%v got=%v", ok, got)
		}
		if spans := findActiveMakefileRuleSpansOK(strings.Split(mfTopLevelTabDefineFakeTest, "\n"), "test"); len(spans) != 0 {
			t.Fatalf("findActiveMakefileRuleSpansOK falsely credited test inside top-level `\\tdefine`: %+v", spans)
		}
		if span, ok := findFirstMakefileTargetHeaderSpan(strings.Split(mfTopLevelTabDefineFakeTest, "\n"), "test"); ok {
			t.Fatalf("findFirstMakefileTargetHeaderSpan falsely credited test inside top-level `\\tdefine`: %+v", span)
		}

		mfTopLevelTabDefineUnclosedIfeq := "A := 1\n\tdefine FOO\nifeq ($(X),1)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfTopLevelTabDefineUnclosedIfeq, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("top-level `\\tdefine` containing unclosed ifeq corrupted real test rule below: ok=%v got=%v", ok, got)
		}
		topTabSpans := findActiveMakefileRuleSpansOK(strings.Split(mfTopLevelTabDefineUnclosedIfeq, "\n"), "test")
		if len(topTabSpans) != 1 || topTabSpans[0].headerIdx != 4 || topTabSpans[0].condKey != "" {
			t.Fatalf("findActiveMakefileRuleSpansOK was corrupted by top-level `\\tdefine` unclosed ifeq: %+v", topTabSpans)
		}

		// 11. Optional `test-summary:` inside `ifdef` immediately after a valid
		// race recipe (with or without a trailing post-endif recipe line) must
		// NOT drop the committed race command.
		mfOptionalSummary := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifdef STEP_SUMMARY\ntest-summary:\n\t@echo done\nendif\n"
		if got, ok := makefileTargetRecipeLines(mfOptionalSummary, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("optional test-summary inside ifdef dropped earlier race recipe: ok=%v got=%v", ok, got)
		}
		mfOptionalSummaryTrailing := mfOptionalSummary + "\t@echo after-summary\n"
		if got, ok := makefileTargetRecipeLines(mfOptionalSummaryTrailing, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("optional test-summary inside ifdef followed by trailing tab line wiped earlier race recipe: ok=%v got=%v", ok, got)
		}

		// 12. Evaluated `define` body that defines a recipe-bearing single-colon
		// override for `test:` (even conditionally under `ifeq`) MUST fail closed,
		// whereas an unused `define` or an evaluated `define` targeting another
		// rule stays accepted.
		mfEvalOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n\nifeq ($(FAST),1)\n$(eval $(FAST_TEST))\nendif\n"
		if got, _ := makefileTargetRecipeLines(mfEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("evaluated define FAST_TEST overriding test: failed open: got=%v", got)
		}
		mfEvalParamOverride := "define MAKE_SHORT\n$(1):\n\t$(GOTEST) -short ./...\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call MAKE_SHORT,test))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalParamOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("evaluated parameterized define overriding test: failed open: got=%v", got)
		}
		mfEvalOtherTarget := "define OTHER_RULE\nother:\n\t@echo hi\nendef\n\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(OTHER_RULE))\n"
		if got, ok := makefileTargetRecipeLines(mfEvalOtherTarget, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("evaluated define for unrelated target wrongly rejected test: ok=%v got=%v", ok, got)
		}
		// 13. Parameterized build templates (`bin/$(1):`) with concrete args or
		// `$(foreach ...)` must NOT false-positive on `test:`, while continued
		// `$(eval \...)`, continued target headers (`lint \\\ntest:`), continued
		// define headers/recipes, and inline `$(eval $(if $(FAST),test: ; ...))`
		// must all be handled cleanly.
		mfParamBuildConcrete := "define BUILD_BIN\nbin/$(1):\n\tgo build ./cmd/$(1)\nendef\n$(eval $(call BUILD_BIN,collector))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfParamBuildConcrete, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("parameterized build rule bin/$(1) falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfParamBuildForeach := "define BUILD_BIN\nbin/$(1):\n\tgo build ./cmd/$(1)\nendef\n$(foreach c,col exp,$(eval $(call BUILD_BIN,$(c))))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfParamBuildForeach, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("foreach parameterized build rule bin/$(1) falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfContinuedTargetBeforeColon := "lint \\\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfContinuedTargetBeforeColon, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("backslash-continued target list before colon missed test recipe: ok=%v got=%v", ok, got)
		}
		mfContinuedEvalOverride := "define FAST_TEST\ntest \\\ncheck: fmt \\\n  ; $(GOTEST) -short ./...\nendef\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval \\\n  $(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfContinuedEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("backslash-continued eval / define target override failed open: got=%v", got)
		}
		mfInlineIfEvalOverride := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if $(FAST),test: ; $(GOTEST) -short ./...))\n"
		if got, _ := makefileTargetRecipeLines(mfInlineIfEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("inline $(eval $(if ...)) test override failed open: got=%v", got)
		}
		mfInlineIfEvalHarmless := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(if $(FAST),other: ; @echo ok))\n"
		if got, ok := makefileTargetRecipeLines(mfInlineIfEvalHarmless, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("harmless inline $(eval $(if ...)) falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 14. Backslash-continued conditionals (`ifeq ($(FAST), \\\n  1)`),
		// continued conditional evals (`ifeq ($(A), \\\n  $(eval $(FAST_TEST)))`),
		// variable assignments containing `;` before `\` (`WRAP = $(if ,a); \\\n\t$(FAST_TEST)`),
		// and generative `$(eval $(strip ...))` / `$(eval $(subst ...))` rule overrides.
		mfContIfeqOverride := "test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifeq ($(FAST), \\\n      1)\ntest:\n\t$(GOTEST) -short ./...\nendif\n"
		if got, _ := makefileTargetRecipeLines(mfContIfeqOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("backslash-continued ifeq override failed open: got=%v", got)
		}
		mfContIfeqEvalOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nifeq ($(A), \\\n      $(eval $(FAST_TEST)))\nendif\n"
		if got, _ := makefileTargetRecipeLines(mfContIfeqEvalOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("backslash-continued ifeq containing $(eval $(FAST_TEST)) failed open: got=%v", got)
		}
		mfWrapSemiContOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nWRAP = $(if ,a); \\\n\t$(FAST_TEST)\n$(eval $(WRAP))\n"
		if got, _ := makefileTargetRecipeLines(mfWrapSemiContOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("WRAP assignment with `;` before `\\` continuation failed open: got=%v", got)
		}
		mfEvalStripOverride := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(strip test: ; $(GOTEST) -short ./...))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalStripOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(strip ...)) rule override failed open: got=%v", got)
		}
		mfEvalSubstOverride := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(subst X,test,X: ; $(GOTEST) -short ./...))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalSubstOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(subst ...)) rule override failed open: got=%v", got)
		}
		mfNonEvalSubstHarmless := "FOO := $(subst X,test,X)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfNonEvalSubstHarmless, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("harmless non-eval $(subst ...) falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 15. Recursive module-root helper whose argument grows on each call
		// (`.`, `./..`, `./../..`) must terminate rapidly without hanging or
		// rejecting valid Makefiles, and `addprefix` / `foreach` binary path
		// construction must not false-positive.
		mfRecursiveFindRoot := "find-root = $(if $(wildcard $(1)/go.mod),$(1),$(if $(filter /,$(realpath $(1))),,$(call find-root,$(1)/..)))\nROOT := $(call find-root,.)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfRecursiveFindRoot, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("recursive find-root helper rejected valid test target: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget(mfRecursiveFindRoot, "test") {
			t.Fatal("recursive find-root helper falsely flagged GOFLAGS")
		}
		mfAddprefixEval := "TOOLS := bq-otel-validate bq-otel-testbench\n$(eval TOOL_BINS := $(addprefix bin/,$(TOOLS)))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfAddprefixEval, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("$(eval TOOL_BINS := $(addprefix bin/,$(TOOLS))) falsely rejected test: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget(mfAddprefixEval, "test") {
			t.Fatal("$(eval TOOL_BINS := $(addprefix bin/,$(TOOLS))) falsely flagged GOFLAGS")
		}
		// 16. Source order for evaluated single-colon rule overrides: in GNU
		// Make the last single-colon recipe in read order wins, so prepending
		// an evaluated `FAST_TEST` (via `$(eval ...)`, `$(call apply,...)`,
		// 9+ `apply` calls, or standalone `$(FAST_RULE)`) BEFORE the explicit
		// race `test:` rule stays accepted, while placing any of those AFTER
		// `test:` (or inside a recipe, which runs after Makefile parsing) MUST
		// fail closed.
		mfEvalBeforeAccepted := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\n$(eval $(FAST_TEST))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfEvalBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("$(eval $(FAST_TEST)) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfEvalAfterRejected := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfEvalAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(FAST_TEST)) after explicit race test: failed open: got=%v", got)
		}
		mfEvalAfterWithTrailingPrereqOnly := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(FAST_TEST))\ntest: fmt\n"
		if got, _ := makefileTargetRecipeLines(mfEvalAfterWithTrailingPrereqOnly, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(eval $(FAST_TEST)) after explicit race test: followed by prereq-only test: fmt failed open: got=%v", got)
		}
		mfRecipeTimeEvalRejected := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\nprep:\n\t$(eval $(FAST_TEST))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, _ := makefileTargetRecipeLines(mfRecipeTimeEvalRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("recipe-time $(eval $(FAST_TEST)) failed open: got=%v", got)
		}
		mfApplyCallBeforeAccepted := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\n$(call apply,$(FAST_TEST))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfApplyCallBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("$(call apply,$(FAST_TEST)) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfApplyCallOverride := "define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(call apply,$(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfApplyCallOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("$(call apply,$(FAST_TEST)) after explicit race test: failed open: got=%v", got)
		}
		var nineApplyBeforeAccepted strings.Builder
		nineApplyBeforeAccepted.WriteString("define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\n")
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&nineApplyBeforeAccepted, "$(call apply,r%d: ; @true) ", i)
		}
		nineApplyBeforeAccepted.WriteString("$(call apply,$(FAST_TEST))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		if got, ok := makefileTargetRecipeLines(nineApplyBeforeAccepted.String(), "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("9 $(call apply,...) calls before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		var nineApplyOverride strings.Builder
		nineApplyOverride.WriteString("define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\napply = $(eval $(1))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&nineApplyOverride, "$(call apply,r%d: ; @true) ", i)
		}
		nineApplyOverride.WriteString("$(call apply,$(FAST_TEST))\n")
		if got, _ := makefileTargetRecipeLines(nineApplyOverride.String(), "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("9th $(call apply,$(FAST_TEST)) after explicit race test: hitting per-template cap failed open: got=%v", got)
		}
		mfStandaloneCallBeforeAccepted := "make_rule = $(1): ; $(GOTEST) -short ./...\n$(call make_rule,test)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfStandaloneCallBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("standalone top-level $(call make_rule,test) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfStandaloneCallRule := "make_rule = $(1): ; $(GOTEST) -short ./...\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(call make_rule,test)\n"
		if got, _ := makefileTargetRecipeLines(mfStandaloneCallRule, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("standalone top-level $(call make_rule,test) after explicit race test: failed open: got=%v", got)
		}
		mfStandaloneVarRuleBeforeAccepted := "FAST_RULE = test: ; $(GOTEST) -short ./...\n$(FAST_RULE)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfStandaloneVarRuleBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("standalone top-level $(FAST_RULE) before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfStandaloneVarRuleAfterRejected := "FAST_RULE = test: ; $(GOTEST) -short ./...\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(FAST_RULE)\n"
		if got, _ := makefileTargetRecipeLines(mfStandaloneVarRuleAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("standalone top-level $(FAST_RULE) after explicit race test: failed open: got=%v", got)
		}
		// 17. Assignment flavor & evaluation timing for rule overrides:
		// unused recursive `=` containing `$(eval ...)` stays deferred (never
		// executes), whereas immediate `:=` / `::=` / `!=` / `+=` on simple
		// vars expands its RHS at parse time (honoring source order before vs
		// after the explicit `test:` rule).
		mfUnusedRecursiveEvalRule := "test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nUNUSED = $(eval test: ; $(GOTEST) -short ./...)\n"
		if got, ok := makefileTargetRecipeLines(mfUnusedRecursiveEvalRule, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("unused recursive `=` with $(eval ...) falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfImmediateAssignMacroBeforeAccepted := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\nREADY := $(mk_fast)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfImmediateAssignMacroBeforeAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("immediate `:= $(mk_fast)` before explicit race test: falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfImmediateAssignMacroAfterRejected := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nREADY := $(mk_fast)\n"
		if got, _ := makefileTargetRecipeLines(mfImmediateAssignMacroAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("immediate `:= $(mk_fast)` after explicit race test: failed open: got=%v", got)
		}
		mfImmediateDefineAfterRejected := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\ndefine READY :=\n$(mk_fast)\nendef\n"
		if got, _ := makefileTargetRecipeLines(mfImmediateDefineAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("immediate `define READY :=` after explicit race test: failed open: got=%v", got)
		}
		mfSimpleAppendAfterRejected := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\nREADY := init\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nREADY += $(mk_fast)\n"
		if got, _ := makefileTargetRecipeLines(mfSimpleAppendAfterRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`+=` on simple var after explicit race test: failed open: got=%v", got)
		}
		mfRecursiveAppendAfterAccepted := "mk_fast = $(eval test: ; $(GOTEST) -short ./...)\nLAZY = init\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nLAZY += $(mk_fast)\n"
		if got, ok := makefileTargetRecipeLines(mfRecursiveAppendAfterAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("unused `+=` on recursive var falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 18. Round-6 rule-override checks: CLI-overridable computed template
		// name, frozen `:=` copy cleared before eval, and plain assignment
		// unable to erase an earlier `override define`.
		mfComputedRuleCLIOverride := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\nPROFILE := FULL\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $($(PROFILE)_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfComputedRuleCLIOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("CLI-overridable `$(eval $($(PROFILE)_RULE))` failed open: got=%v", got)
		}
		mfComputedRuleOverrideClean := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\noverride PROFILE := FULL\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $($(PROFILE)_RULE))\n"
		if got, ok := makefileTargetRecipeLines(mfComputedRuleOverrideClean, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override PROFILE := FULL` computed rule eval falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfFrozenSavedRuleCleared := "CURRENT_RULE = test: ; $(GOTEST) -short ./...\nSAVED_RULE := $(CURRENT_RULE)\nCURRENT_RULE =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfFrozenSavedRuleCleared, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("frozen `SAVED_RULE := $(CURRENT_RULE)` after `CURRENT_RULE =` failed open: got=%v", got)
		}
		mfOverrideDefineRuleNotErased := "override define FAST_TEST\ntest:\n\t$(GOTEST) -short ./...\nendef\nFAST_TEST =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(FAST_TEST))\n"
		if got, _ := makefileTargetRecipeLines(mfOverrideDefineRuleNotErased, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("plain `FAST_TEST =` wrongly erased earlier `override define FAST_TEST`: got=%v", got)
		}
		mfValueDeferredEvalRule := "CURRENT_RULE = $(eval test: ; $(GOTEST) -short ./...)\nSAVED_RULE := $(value CURRENT_RULE)\nCURRENT_RULE =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfValueDeferredEvalRule, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`SAVED_RULE := $(value CURRENT_RULE)` deferring $(eval ...) until after test: failed open: got=%v", got)
		}
		mfValueDeferredLatePayload := "CURRENT_RULE = $(PAYLOAD_RULE)\nSAVED_RULE := $(value CURRENT_RULE)\nCURRENT_RULE =\nPAYLOAD_RULE = test: ; $(GOTEST) -short ./...\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfValueDeferredLatePayload, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`SAVED_RULE := $(value CURRENT_RULE)` deferring late-defined $(PAYLOAD_RULE) failed open: got=%v", got)
		}
		mfValueUnusedEvalRuleAccepted := "CURRENT_RULE = $(eval test: ; $(GOTEST) -short ./...)\nSAVED_RULE := $(value CURRENT_RULE)\nCURRENT_RULE =\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if got, ok := makefileTargetRecipeLines(mfValueUnusedEvalRuleAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("unused `SAVED_RULE := $(value CURRENT_RULE)` falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 19. Round-7 rule-override checks: `override define` in one branch
		// must NOT hide plain `define` in the mutually exclusive `else` branch,
		// and `apply = $(eval $($(PROFILE)_RULE))` invoked via `$(apply)` /
		// `$(call apply)` / nested `outer = $(apply)` must resolve CLI-overridable
		// profiles while honoring `override PROFILE := FULL`.
		mfOverrideBranchDoesNotHideElseRule := "ifeq ($(PROFILE),full)\noverride define TEST_RULE\nSAFE := 1\nendef\nelse\ndefine TEST_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\nendif\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(TEST_RULE))\n"
		if got, _ := makefileTargetRecipeLines(mfOverrideBranchDoesNotHideElseRule, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`override define` in ifeq hid plain `define` rule override in else: got=%v", got)
		}
		mfWrappedApplyComputedRuleRejected := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_RULE))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(apply)\n"
		if got, _ := makefileTargetRecipeLines(mfWrappedApplyComputedRuleRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("wrapped `apply = $(eval $($(PROFILE)_RULE))` invoked via `$(apply)` failed open: got=%v", got)
		}
		mfWrappedApplyComputedRuleOverrideAccepted := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest:\n\t$(GOTEST) -short ./...\nendef\noverride PROFILE := FULL\napply = $(eval $($(PROFILE)_RULE))\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(apply)\n"
		if got, ok := makefileTargetRecipeLines(mfWrappedApplyComputedRuleOverrideAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("wrapped `apply` with `override PROFILE := FULL` falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfCallApplyDoubleDollarComputedRuleRejected := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest: ; $(GOTEST) -short ./...\nendef\nPROFILE := FULL\napply = $(1)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(call apply,$$($(PROFILE)_RULE)))\n"
		if got, _ := makefileTargetRecipeLines(mfCallApplyDoubleDollarComputedRuleRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`$(eval $(call apply,$$($(PROFILE)_RULE)))` dropped isPattern and failed open: got=%v", got)
		}
		mfApplyComputedRuleOverrideDynamicRescanAccepted := "define FULL_RULE\nSAFE := 1\nendef\ndefine QUICK_RULE\ntest: ; $(GOTEST) -short ./...\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_RULE)\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(apply))\n"
		if got, ok := makefileTargetRecipeLines(mfApplyComputedRuleOverrideDynamicRescanAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override PROFILE := FULL` with `apply = $($(PROFILE)_RULE)` falsely rejected test: ok=%v got=%v", ok, got)
		}
		// 20. Round-8 Item 4: computed target headers (`$(QUICK_TARGET):`)
		// after an explicit or exhaustive-conditional `test:` race recipe must
		// fail closed when `QUICK_TARGET` can bind `test` (`?=` or non-`override`
		// `:=`), while `override QUICK_TARGET := smoke` stays accepted.
		mfComputedRuleQmarkOverrideRejected := "QUICK_TARGET ?= test\nifeq ($(CI),1)\ntest: vet\nelse\ntest: fmt\nendif\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET):\n\t$(GOTEST) -short ./...\n"
		if got, _ := makefileTargetRecipeLines(mfComputedRuleQmarkOverrideRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("`QUICK_TARGET ?= test` + later `$(QUICK_TARGET):` failed open: got=%v", got)
		}
		mfComputedRuleCLIOverrideRejected := "QUICK_TARGET := smoke\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET):\n\t$(GOTEST) -short ./...\n"
		if got, _ := makefileTargetRecipeLines(mfComputedRuleCLIOverrideRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("non-override `QUICK_TARGET := smoke` + later `$(QUICK_TARGET):` failed open: got=%v", got)
		}
		mfComputedRuleOverrideUnrelatedAccepted := "override QUICK_TARGET := smoke\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET):\n\t$(GOTEST) -short ./...\n"
		if got, ok := makefileTargetRecipeLines(mfComputedRuleOverrideUnrelatedAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override QUICK_TARGET := smoke` + later `$(QUICK_TARGET):` falsely rejected test: ok=%v got=%v", ok, got)
		}
		mfComputedMixedSingleAndDoubleColonRejected := "QUICK_TARGET ?= test\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET)::\n\t$(GOTEST) -short ./...\n"
		if got, _ := makefileTargetRecipeLines(mfComputedMixedSingleAndDoubleColonRejected, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("mixed single-colon `test:` + computed double-colon `$(QUICK_TARGET)::` failed open: got=%v", got)
		}
		mfComputedOverrideDoubleColonUnrelatedAccepted := "override QUICK_TARGET := smoke\ntest: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(QUICK_TARGET)::\n\t$(GOTEST) -short ./...\n"
		if got, ok := makefileTargetRecipeLines(mfComputedOverrideDoubleColonUnrelatedAccepted, "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("`override QUICK_TARGET := smoke` + `$(QUICK_TARGET)::` falsely rejected test: ok=%v got=%v", ok, got)
		}
		var manyFindRoot strings.Builder
		manyFindRoot.WriteString("find-root = $(if $(wildcard $(1)/go.mod),$(1),$(if $(filter /,$(realpath $(1))),,$(call find-root,$(1)/..)))\n")
		for i := 1; i <= 12; i++ {
			fmt.Fprintf(&manyFindRoot, "ROOT_%d := $(call find-root,.)\n", i)
		}
		manyFindRoot.WriteString("test: fmt\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		if got, ok := makefileTargetRecipeLines(manyFindRoot.String(), "test"); !ok || !slices.Equal(got, wantRace) {
			t.Fatalf("12 repeated recursive find-root calls rejected valid test target: ok=%v got=%v", ok, got)
		}
		if makefileSetsGOFLAGSForTarget(manyFindRoot.String(), "test") {
			t.Fatal("12 repeated recursive find-root calls falsely flagged GOFLAGS")
		}
	})

	t.Run("embedded_variable_target_candidates", func(t *testing.T) {
		// Embedded `$(SUITE)` in ancestor target attributes `ci-quick: GOFLAGS` to `test`.
		mfParen := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-$(SUITE): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfParen, "test") {
			t.Fatal("missed GOFLAGS on ci-quick when ancestor is ci-$(SUITE): test")
		}
		// Brace syntax `${SUITE}` and multi-var `$(PREFIX)-$(SUITE)`.
		mfBrace := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nPREFIX = ci\n$(PREFIX)-${SUITE}: test\nci-full: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfBrace, "test") {
			t.Fatal("missed GOFLAGS on ci-full when ancestor is $(PREFIX)-${SUITE}: test")
		}
		// Simple `:=` variable built from an embedded conditional variable.
		mfSimple := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nJOB := ci-$(SUITE)\n$(JOB): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSimple, "test") {
			t.Fatal("missed GOFLAGS on ci-quick when JOB := ci-$(SUITE)")
		}
		// Symmetric case: target-specific GOFLAGS itself uses embedded variable.
		mfSym := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-quick: test\nci-$(SUITE): GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfSym, "test") {
			t.Fatal("missed GOFLAGS when target-specific assignment is ci-$(SUITE): GOFLAGS = ...")
		}
		// Non-`override` `SUITE` can be overridden via `make SUITE=lint ci-lint`,
		// handing `ci-lint`'s GOFLAGS to `test`, whereas `override SUITE` (or a
		// non-matching `lint:` target outside the `ci-` prefix) cannot reach `test`.
		mfNonOverrideSuiteCLI := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-$(SUITE): test\nci-lint: export GOFLAGS := -mod=readonly\n"
		if !makefileSetsGOFLAGSForTarget(mfNonOverrideSuiteCLI, "test") {
			t.Fatal("non-override `ci-$(SUITE): test` missed CLI override `make SUITE=lint ci-lint`")
		}
		mfOverrideUnrelated := "ifeq ($(FAST),1)\noverride SUITE = quick\nelse\noverride SUITE = full\nendif\nci-$(SUITE): test\nci-lint: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideUnrelated, "test") {
			t.Fatal("falsely flagged unrelated ci-lint GOFLAGS on override ci-$(SUITE): test")
		}
		mfPrefixDisjointUnrelated := "ifeq ($(FAST),1)\nSUITE = quick\nelse\nSUITE = full\nendif\nci-$(SUITE): test\nlint: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfPrefixDisjointUnrelated, "test") {
			t.Fatal("falsely flagged prefix-disjoint lint GOFLAGS on ci-$(SUITE): test")
		}
		// Cyclic variables must terminate cleanly without looping.
		mfCycle := "A = $(B)\nB = $(A)\nci-$(A): test\nunrelated: GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfCycle, "test") {
			t.Fatal("cyclic embedded variable falsely matched unrelated target")
		}
		// Read-time immediate variable binding: reassigning SUITE after
		// `ci-$(SUITE): export GOFLAGS := -short` must NOT hide the earlier match.
		mfReadTime := "SUITE := unit\nci-$(SUITE): test\nci-$(SUITE): export GOFLAGS := -short\nSUITE := lint\n"
		if !makefileSetsGOFLAGSForTarget(mfReadTime, "test") {
			t.Fatal("late SUITE := lint overwrite hid earlier read-time ci-$(SUITE): export GOFLAGS := -short")
		}
		// Conversely, GOFLAGS bound at read time to an unrelated earlier value
		// with `override` (so `make SUITE=unit` cannot override it) before
		// SUITE is reassigned for `test` must NOT falsely trigger, whereas
		// non-`override` `SUITE := smoke` + `integration-$(SUITE): export GOFLAGS := -short`
		// MUST fail closed because `make SUITE=test integration-test` overrides `:=`.
		mfReadTimeClean := "override SUITE := lint\nci-$(SUITE): export GOFLAGS := -mod=readonly\noverride SUITE := unit\nci-$(SUITE): test\n"
		if makefileSetsGOFLAGSForTarget(mfReadTimeClean, "test") {
			t.Fatal("read-time override ci-lint GOFLAGS falsely attributed to later ci-unit: test")
		}
		mfSimpleCLIOverride := "SUITE := smoke\nintegration-$(SUITE): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSimpleCLIOverride, "integration-test") {
			t.Fatal("non-override `SUITE := smoke` + `integration-$(SUITE): export GOFLAGS := -short` ignored command-line override `make SUITE=test integration-test`")
		}
		mfOverrideBlocksCLI := "override SUITE := smoke\nintegration-$(SUITE): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideBlocksCLI, "integration-test") {
			t.Fatal("`override SUITE := smoke` should not be treated as CLI-overridable onto integration-test")
		}
		mfOverrideCapturesNonOverrideCLI := "SUITE := smoke\noverride TARGET_NAME := integration-$(SUITE)\n$(TARGET_NAME): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfOverrideCapturesNonOverrideCLI, "integration-test") {
			t.Fatal("`override TARGET_NAME := integration-$(SUITE)` missed CLI override `make SUITE=test integration-test`")
		}
		mfOverrideCapturesOverrideClean := "override SUITE := smoke\noverride TARGET_NAME := integration-$(SUITE)\n$(TARGET_NAME): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if makefileSetsGOFLAGSForTarget(mfOverrideCapturesOverrideClean, "integration-test") {
			t.Fatal("`override SUITE := smoke` + `override TARGET_NAME := integration-$(SUITE)` falsely flagged integration-test")
		}
		// Candidate expansion exceeding maxMakeCandidates (64) must propagate
		// overflow and fail closed rather than silently dropping candidate #128.
		var overflowVars strings.Builder
		for i := 1; i <= 7; i++ {
			fmt.Fprintf(&overflowVars, "ifeq ($(F%d),1)\nV%d = a\nelse\nV%d = b\nendif\n", i, i, i)
		}
		overflowPrefix := overflowVars.String()
		mfOverflowAncestor := overflowPrefix + "$(V1)-$(V2)-$(V3)-$(V4)-$(V5)-$(V6)-$(V7): test\nb-b-b-b-b-b-b: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfOverflowAncestor, "test") {
			t.Fatal("candidate expansion overflow (>64) silently dropped b-b-b-b-b-b-b ancestor GOFLAGS")
		}
		mfOverflowLHS := overflowPrefix + "b-b-b-b-b-b-b: test\n$(V1)-$(V2)-$(V3)-$(V4)-$(V5)-$(V6)-$(V7): GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfOverflowLHS, "test") {
			t.Fatal("candidate expansion overflow (>64) on target-specific GOFLAGS LHS did not fail closed")
		}
		mfOverflowClean := overflowPrefix + "$(V1)-$(V2)-$(V3)-$(V4)-$(V5)-$(V6)-$(V7): test\nb-b-b-b-b-b-b: private GOFLAGS = -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfOverflowClean, "test") {
			t.Fatal("private GOFLAGS on overflowed ancestor falsely flagged test")
		}
		// Conditional `:=` and `+=` preserve read-time candidates even if BASE is later reassigned.
		mfCondSimpleSnapshot := "ifeq ($(A),1)\nBASE = quick\nelse\nBASE = full\nendif\nifeq ($(B),1)\nSUITE := ci-$(BASE)\nendif\nBASE = other\n$(SUITE): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfCondSimpleSnapshot, "test") {
			t.Fatal("conditional `SUITE := ci-$(BASE)` missed read-time snapshot before BASE reassignment")
		}
		mfAppendUnresolved := "ifeq ($(A),1)\nPART = quick\nelse\nPART = full\nendif\nTARGETS := ci-lint\nTARGETS += ci-$(PART)\n$(TARGETS): test\nci-quick: GOFLAGS = -run=^$$\n"
		if !makefileSetsGOFLAGSForTarget(mfAppendUnresolved, "test") {
			t.Fatal("`TARGETS += ci-$(PART)` on simple variable dropped possibleVals candidates")
		}
		// 24 conditional `+=` blocks must complete in deterministic bounded
		// steps (no exponential blowup or wall-clock flake), stay harmless when
		// unrelated to GOFLAGS, and fail closed when the overflowed variable
		// names an ancestor of `test` alongside a non-private GOFLAGS rule.
		var manyCondAppend strings.Builder
		for i := 1; i <= 24; i++ {
			fmt.Fprintf(&manyCondAppend, "ifeq ($(OPT_%d),1)\nFLAGS += -opt_%d\nendif\n", i, i)
		}
		manyPrefix := manyCondAppend.String()
		gotMany, steps := makefileSetsGOFLAGSForTargetWithStats(manyPrefix+"test:\n\tgo test ./...\n", "test")
		if gotMany {
			t.Fatal("24 conditional += blocks unrelated to GOFLAGS falsely flagged test")
		}
		const maxDeterministicSteps = 2000
		if steps > maxDeterministicSteps {
			t.Fatalf("24 conditional += blocks executed %d steps, want <= %d (bounded candidate cap)", steps, maxDeterministicSteps)
		}
		if !makefileSetsGOFLAGSForTarget(manyPrefix+"$(FLAGS): test\n-opt_24: GOFLAGS = -run=^$$\n", "test") {
			t.Fatal("overflowed 24-block conditional += ancestor failed open on non-private GOFLAGS")
		}
		if makefileSetsGOFLAGSForTarget(manyPrefix+"$(FLAGS): test\n-opt_24: private GOFLAGS = -mod=readonly\n", "test") {
			t.Fatal("overflowed 24-block conditional += ancestor falsely flagged private GOFLAGS")
		}

		// Command-line overridable parent targets and prerequisites:
		// `make CI_GOAL=ci-smoke ci-smoke` and `make ARCH=arm64 ci-linux-arm64`
		// really hand GOFLAGS to `test`, whereas `override` assignments block
		// command-line overrides so correlated branches stay genuinely isolated.
		mfCIGoalCLI := "CI_GOAL = ci-fast\n$(CI_GOAL): test\nci-smoke: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfCIGoalCLI, "test") {
			t.Fatal("missed CLI-overridable parent target `make CI_GOAL=ci-smoke ci-smoke`")
		}
		mfCIGoalTwoHopCLI := "CI_GOAL = ci-fast\n$(CI_GOAL): test\nwrapper: ci-smoke\nwrapper: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfCIGoalTwoHopCLI, "test") {
			t.Fatal("missed 2-hop CLI-overridable ancestor `wrapper -> ci-smoke -> test`")
		}
		mfCIGoalOverrideClean := "override CI_GOAL = ci-fast\n$(CI_GOAL): test\nci-smoke: export GOFLAGS := -short\n"
		if makefileSetsGOFLAGSForTarget(mfCIGoalOverrideClean, "test") {
			t.Fatal("`override CI_GOAL = ci-fast` falsely matched unrelated ci-smoke GOFLAGS")
		}
		mfPrereqCLI := "DEP = lint\nci-smoke: $(DEP)\nci-smoke: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfPrereqCLI, "test") {
			t.Fatal("missed CLI-overridable prerequisite `make DEP=test ci-smoke`")
		}
		mfPrereqOverrideClean := "override DEP = lint\nci-smoke: $(DEP)\nci-smoke: export GOFLAGS := -short\n"
		if makefileSetsGOFLAGSForTarget(mfPrereqOverrideClean, "test") {
			t.Fatal("`override DEP = lint` falsely matched ci-smoke GOFLAGS for test")
		}
		// `%` pattern ancestors must match concrete target-specific GOFLAGS
		// symmetrically (1-hop `ci-%: test` + `ci-smoke: export GOFLAGS` and
		// 2-hop `wrapper: ci-smoke` -> `ci-%: test`), while prefix-disjoint
		// patterns (`lint-%: test`) stay clean.
		mfPercentAncestor1Hop := "ci-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPercentAncestor1Hop, "test") {
			t.Fatal("1-hop `%` pattern ancestor `ci-%: test` missed `ci-smoke: export GOFLAGS := -short`")
		}
		mfPercentAncestor2Hop := "ci-%: test\n\t@true\nwrapper: ci-smoke\nwrapper: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPercentAncestor2Hop, "test") {
			t.Fatal("2-hop `%` pattern ancestor `wrapper -> ci-smoke -> ci-%: test` missed `wrapper: export GOFLAGS := -short`")
		}
		mfPercentAncestorDisjoint := "lint-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPercentAncestorDisjoint, "test") {
			t.Fatal("prefix-disjoint `lint-%: test` falsely matched `ci-smoke: export GOFLAGS := -short`")
		}
		// Per GNU Make §10.5, a concrete target with an unconditional explicit
		// recipe (`ci-smoke:\n\t@echo smoke`) does NOT trigger implicit `%`
		// pattern-rule search (`ci-%: test`), whereas a conditional-only recipe
		// or a pattern-specific variable (`ci-%: export GOFLAGS := -short`) on
		// an explicit `ci-smoke: test` still reaches `test`.
		mfPercentBlockedByExplicitRecipe1Hop := "ci-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\nci-smoke:\n\t@echo smoke\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPercentBlockedByExplicitRecipe1Hop, "test") {
			t.Fatal("explicit-recipe `ci-smoke` falsely inherited implicit pattern rule `ci-%: test`")
		}
		mfPercentBlockedByExplicitRecipe2Hop := "ci-%: test\n\t@true\nwrapper: ci-smoke\nwrapper: export GOFLAGS := -short\nci-smoke:\n\t@echo smoke\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPercentBlockedByExplicitRecipe2Hop, "test") {
			t.Fatal("2-hop `wrapper -> ci-smoke` falsely inherited implicit pattern rule `ci-%: test` despite explicit recipe on `ci-smoke`")
		}
		mfPercentConditionalRecipeStillInherits := "ci-%: test\n\t@true\nci-smoke: export GOFLAGS := -short\nifeq ($(SKIP_TEST),1)\nci-smoke:\n\t@echo smoke\nendif\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPercentConditionalRecipeStillInherits, "test") {
			t.Fatal("conditional-only explicit recipe on `ci-smoke` hid implicit pattern rule fallback `ci-%: test`")
		}
		mfPatternSpecificVarAppliesToExplicitTarget := "ci-smoke: test\n\t@echo smoke\nci-%: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPatternSpecificVarAppliesToExplicitTarget, "test") {
			t.Fatal("pattern-specific variable `ci-%: export GOFLAGS := -short` missed explicit `ci-smoke: test`")
		}
		// Round-7 Item 4: Per GNU Make §4.6, `.PHONY` targets skip implicit
		// `%` pattern-rule search (`collector-%: test`), while explicit rules
		// on `.PHONY` targets, pattern-specific variables on explicit `.PHONY`
		// ancestors, non-`.PHONY` targets, partial-branch `.PHONY:`, and
		// CLI-overridable `.PHONY: $(PHONY_TARGETS)` still fail closed.
		mfPhonySkipsImplicitPatternRule := ".PHONY: collector-check\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonySkipsImplicitPatternRule, "test") {
			t.Fatal("`.PHONY: collector-check` falsely inherited implicit pattern rule `collector-%: test`")
		}
		mfPhony2HopSkipsImplicitPatternRule := ".PHONY: collector-check\ncollector-%: test\n\t@echo implicit\nwrapper: collector-check\nwrapper: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhony2HopSkipsImplicitPatternRule, "test") {
			t.Fatal("2-hop `wrapper -> .PHONY collector-check` falsely inherited implicit pattern rule `collector-%: test`")
		}
		mfPhonyExplicitRuleStillRejected := ".PHONY: collector-check\ncollector-check: test\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyExplicitRuleStillRejected, "test") {
			t.Fatal("explicit rule on `.PHONY: collector-check` missed `collector-check: export GOFLAGS := -short`")
		}
		mfPhonyPatternSpecificVarOnExplicitRuleStillRejected := ".PHONY: collector-check\ncollector-check: test\ncollector-%: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyPatternSpecificVarOnExplicitRuleStillRejected, "test") {
			t.Fatal("pattern-specific variable `collector-%: export GOFLAGS := -short` missed `.PHONY` explicit `collector-check: test`")
		}
		mfPhonyPartialBranchStillRejected := "ifeq ($(CI),1)\n.PHONY: collector-check\nendif\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyPartialBranchStillRejected, "test") {
			t.Fatal("partial-branch `.PHONY: collector-check` suppressed implicit `collector-%: test` on non-phony branch")
		}
		mfPhonyExhaustiveCondAccepted := "ifeq ($(CI),1)\n.PHONY: collector-check\nelse\n.PHONY: collector-check\nendif\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonyExhaustiveCondAccepted, "test") {
			t.Fatal("exhaustive conditional `.PHONY: collector-check` falsely inherited implicit `collector-%: test`")
		}
		mfPhonyOverrideVarAccepted := "override PHONY_TARGETS := collector-check\n.PHONY: $(PHONY_TARGETS)\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonyOverrideVarAccepted, "test") {
			t.Fatal("`.PHONY: $(PHONY_TARGETS)` with `override` falsely inherited implicit `collector-%: test`")
		}
		mfPhonyNonOverrideVarCLIRemovableRejected := "PHONY_TARGETS := collector-check\n.PHONY: $(PHONY_TARGETS)\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyNonOverrideVarCLIRemovableRejected, "test") {
			t.Fatal("CLI-overridable `.PHONY: $(PHONY_TARGETS)` hid implicit `collector-%: test` when `PHONY_TARGETS=` is overridden")
		}
		// Direction 2 stem instantiation: `step-smoke` being `.PHONY` / having
		// an explicit recipe does NOT block `ci-smoke` from matching `ci-%: step-%`,
		// whereas `ci-smoke` itself being `.PHONY` DOES block `ci-%: step-%`.
		mfPhonyPrereqStillMatchedByNonPhonyPatternParent := ".PHONY: step-smoke\nci-%: step-%\n\t@echo CI_RAN\nstep-smoke: test\n\t@echo STEP_RAN\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfPhonyPrereqStillMatchedByNonPhonyPatternParent, "test") {
			t.Fatal("`.PHONY: step-smoke` wrongly blocked non-phony `ci-smoke` from matching `ci-%: step-%`")
		}
		mfPhonyPatternParentSkippedByStemInstantiation := ".PHONY: step-smoke ci-smoke\nci-%: step-%\n\t@echo CI_RAN\nstep-smoke: test\n\t@echo STEP_RAN\nci-smoke: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfPhonyPatternParentSkippedByStemInstantiation, "test") {
			t.Fatal("`.PHONY: ci-smoke` falsely matched implicit `ci-%: step-%`")
		}
		// Round-8 Item 1: `%.gz: %` must NOT infinite-loop (per GNU Make §10.4,
		// an implicit pattern rule cannot be applied twice in the same chain),
		// while `test.gz: export GOFLAGS := -short` still fails closed and
		// branching pattern chains exceeding maxCollectGraphNodes fail closed
		// deterministically without hanging.
		mfSuffixPatternRuleNoLoopClean := "%.gz: %\n\tgzip -c $< > $@\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfSuffixPatternRuleNoLoopClean, "test") {
			t.Fatalf("benign %q pattern rule falsely flagged GOFLAGS", "%.gz: %")
		}
		mfSuffixPatternRuleGOFLAGSRejected := "%.gz: %\n\tgzip -c $< > $@\ntest.gz: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfSuffixPatternRuleGOFLAGSRejected, "test") {
			t.Fatalf("%q + `test.gz: export GOFLAGS := -short` failed open", "%.gz: %")
		}
		var capExceedingPatterns strings.Builder
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&capExceedingPatterns, "p%d-%%: %%\n\t@true\n", i)
		}
		capExceedingPatterns.WriteString("test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		if !makefileSetsGOFLAGSForTarget(capExceedingPatterns.String(), "test") {
			t.Fatal("branching pattern chain exceeding maxCollectGraphNodes did not fail closed")
		}
		// Round-8 Item 2: 24 independent `ifdef FEATURE_n ... endif` blocks
		// must NOT exponentially double inherited template calls at each `endif`.
		var twentyFourConds strings.Builder
		twentyFourConds.WriteString("BIN = $(ROOT)/bin\n")
		for i := 1; i <= 24; i++ {
			fmt.Fprintf(&twentyFourConds, "ifdef FEATURE_%d\nOPT_%d := 1\nendif\n", i, i)
		}
		twentyFourPrefix := twentyFourConds.String()
		if makefileSetsGOFLAGSForTarget(twentyFourPrefix+"test:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n", "test") {
			t.Fatal("24 independent ifdef blocks unrelated to GOFLAGS falsely flagged test")
		}
		mfTwentyFourCondsHit := twentyFourPrefix + "ifdef FEATURE_25\nTEST_FLAGS = export GOFLAGS := -short\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfTwentyFourCondsHit, "test") {
			t.Fatal("24 independent ifdef blocks + conditional GOFLAGS failed open")
		}
		// Non-override OS/ARCH in `ifeq`/`else` can be overridden via
		// `make ARCH=arm64 ci-linux-arm64`, passing `ci-linux-arm64`'s GOFLAGS
		// to `test`. With `override OS`/`override ARCH`, correlated branches
		// stay strictly paired and `ci-linux-arm64` is genuinely unreachable.
		mfCorrelatedCLIHit := "ifeq ($(TARGET),mac)\nOS := darwin\nARCH := arm64\nelse\nOS := linux\nARCH := amd64\nendif\nci-$(OS)-$(ARCH): test\nci-linux-arm64: export GOFLAGS := -mod=readonly\nci-linux-arm64: vet\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedCLIHit, "test") {
			t.Fatal("non-override OS/ARCH missed real CLI override `make ARCH=arm64 ci-linux-arm64`")
		}
		mfCorrelatedClean := "ifeq ($(TARGET),mac)\noverride OS := darwin\noverride ARCH := arm64\nelse\noverride OS := linux\noverride ARCH := amd64\nendif\nci-$(OS)-$(ARCH): test\nci-linux-arm64: export GOFLAGS := -mod=readonly\nci-linux-arm64: vet\n"
		if makefileSetsGOFLAGSForTarget(mfCorrelatedClean, "test") {
			t.Fatal("override correlated OS/ARCH branches invented fake cross-branch ci-linux-arm64 dependency")
		}
		mfCorrelatedHit := "ifeq ($(TARGET),mac)\noverride OS := darwin\noverride ARCH := arm64\nelse\noverride OS := linux\noverride ARCH := amd64\nendif\nci-$(OS)-$(ARCH): test\nci-linux-amd64: export GOFLAGS := -mod=readonly\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedHit, "test") {
			t.Fatal("override correlated OS/ARCH branches missed real ci-linux-amd64 ancestor GOFLAGS")
		}
		// Correlated target + prerequisite pairs: non-override `SUITE`/`DEP`
		// can be overridden via `make SUITE=lint DEP=test ci-lint`, whereas
		// `override SUITE`/`override DEP` keeps branches strictly paired.
		mfCorrelatedTargetPrereqCLIHit := "ifeq ($(MODE),unit)\nSUITE := unit\nDEP := test\nelse\nSUITE := lint\nDEP := lint\nendif\nci-$(SUITE): $(DEP)\nci-lint: export GOFLAGS := -mod=readonly\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedTargetPrereqCLIHit, "test") {
			t.Fatal("non-override SUITE/DEP missed real CLI override `make SUITE=lint DEP=test ci-lint`")
		}
		mfCorrelatedTargetPrereqClean := "ifeq ($(MODE),unit)\noverride SUITE := unit\noverride DEP := test\nelse\noverride SUITE := lint\noverride DEP := lint\nendif\nci-$(SUITE): $(DEP)\nci-lint: export GOFLAGS := -mod=readonly\n"
		if makefileSetsGOFLAGSForTarget(mfCorrelatedTargetPrereqClean, "test") {
			t.Fatal("override correlated target/prereq branches invented fake cross-edge ci-lint -> test")
		}
		mfCorrelatedTargetPrereqHit := "ifeq ($(MODE),unit)\noverride SUITE := unit\noverride DEP := test\nelse\noverride SUITE := lint\noverride DEP := lint\nendif\nci-$(SUITE): $(DEP)\nci-unit: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfCorrelatedTargetPrereqHit, "test") {
			t.Fatal("override correlated target/prereq branches missed real ci-unit -> test edge")
		}

		// `?=` defaults are overridable from the environment (e.g. `SUITE=test`),
		// so `SUITE ?= smoke` + `integration-$(SUITE): export GOFLAGS := -short`
		// must fail closed for `integration-test`.
		mfQmarkEnvOverride := "SUITE ?= smoke\nintegration-$(SUITE): export GOFLAGS := -short\nintegration-test:\n\tgo test -tags=integration -race ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfQmarkEnvOverride, "integration-test") {
			t.Fatal("`?=` target-specific GOFLAGS ignored possible environment override SUITE=test")
		}
		mfQmarkDefaultAncestor := "SUITE ?= smoke\nci-$(SUITE): test\nci-smoke: export GOFLAGS := -short\n"
		if !makefileSetsGOFLAGSForTarget(mfQmarkDefaultAncestor, "test") {
			t.Fatal("`?=` default candidate ci-smoke missed ancestor GOFLAGS")
		}
	})

	t.Run("shell_exec_process_substitution_pushd_exit_and_uncalled_func_exec", func(t *testing.T) {
		pred := isBuildPlainRaceGoTest
		for _, tc := range []struct {
			name   string
			script string
			want   bool
		}{
			// Item 3: Process substitution redirections on `exec` (positive + negative).
			{
				name:   "exec_tee_process_substitution_accepted",
				script: "exec > >(tee ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_quoted_log_path_redirect_accepted",
				script: "exec >\"$RUNNER_TEMP/ci.log\" 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_fd_append_quoted_log_path_redirect_accepted",
				script: "exec 2>>\"$RUNNER_TEMP/err.log\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_fully_quoted_gt_path_command_rejected",
				script: "exec \">ci.log\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_quoted_helper_command_rejected",
				script: "exec \"helper\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_sh_c_command_rejected",
				script: "exec sh -c 'echo ok'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_append_tee_process_substitution_accepted",
				script: "exec >> >(tee -a ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_stderr_tee_process_substitution_accepted",
				script: "exec 2> >(tee err.log >&2)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_tee_pipeline_inside_process_substitution_accepted",
				script: "exec > >(tee ci.log | grep -v debug) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_tee_quoted_path_inside_process_substitution_accepted",
				script: "exec > >(tee \"my ci.log\") 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_input_process_substitution_accepted",
				script: "exec < <(printf 'ok\\n')\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_tee_process_substitution_with_command_rejected",
				script: "exec > >(tee ci.log) true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_command_before_tee_process_substitution_rejected",
				script: "exec true > >(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_bare_process_substitution_without_redirect_op_rejected",
				script: "exec >(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_glued_append_process_substitution_syntax_error_rejected",
				script: "exec >>(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_fd_glued_append_process_substitution_rejected",
				script: "exec 2>>(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "append_redirect_to_regular_file_still_accepted",
				script: "echo start >> ci.log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_unclosed_process_substitution_rejected",
				script: "exec > >(tee ci.log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_unclosed_process_substitution_ending_with_inner_rparen_rejected",
				script: "exec > >(tee $(echo ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exec_balanced_nested_cmdsubst_inside_process_substitution_accepted",
				script: "exec > >(tee $(echo ci.log)) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Item 4: `pushd ... && exit 1` chains (negative + positive).
			{
				name:   "pushd_and_exit_1_rejected",
				script: "pushd tools && exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_pwd_and_exit_1_rejected",
				script: "pushd tools && pwd && exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_brace_group_exit_1_rejected",
				script: "pushd tools && { echo err; exit 1; }\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_multiline_and_exit_1_rejected",
				script: "pushd tools &&\n  exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_or_exit_1_rejected",
				script: "pushd tools || exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_return_1_rejected",
				script: "pushd tools && return 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_inline_if_then_exit_1_rejected",
				script: "pushd tools && if true; then exit 1; fi\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_multiline_if_then_exit_1_rejected",
				script: "pushd tools && if true; then\n  exit 1\nfi\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_multiline_brace_group_exit_1_rejected",
				script: "pushd tools && {\n  echo err\n  exit 1\n}\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "pushd_and_inline_if_then_pwd_then_popd_accepted",
				script: "pushd tools && if true; then pwd; fi\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_cmd_or_exit_1_error_guard_accepted",
				script: "pushd tools && test -d repocheck || exit 1\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_cmd_or_brace_exit_1_error_guard_accepted",
				script: "pushd tools && test -d repocheck || { echo missing; exit 1; }\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "pushd_and_cmd_or_exit_0_still_rejected",
				script: "pushd tools && test -d repocheck || exit 0\npopd\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Item 5: `exec` inside uncalled vs called functions.
			{
				name:   "uncalled_posix_func_exec_accepted",
				script: "helper() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "uncalled_multiline_posix_func_exec_accepted",
				script: "helper()\n{\n  exec true\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "uncalled_bash_function_keyword_exec_accepted",
				script: "function helper { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "uncalled_bash_function_multiline_exec_accepted",
				script: "function helper()\n{\n  exec true\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "called_func_with_redirection_only_exec_accepted",
				script: "setup_log() { exec > >(tee ci.log) 2>&1; }\nsetup_log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "called_func_with_exec_command_rejected",
				script: "helper() { exec true; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "conditionally_called_func_with_exec_command_rejected",
				script: "helper() { exec true; }\n[ \"${CI:-0}\" = 1 ] || helper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "transitively_called_func_with_exec_command_rejected",
				script: "wrapper() { helper; }\nhelper() { exec true; }\nwrapper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_wrapped_called_func_with_exec_rejected",
				script: "setup() { exec true; }\ntime setup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_p_wrapped_called_func_with_exec_rejected",
				script: "setup() { exec true; }\ntime -p setup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_wrapped_transitive_func_call_with_exec_rejected",
				script: "wrapper() { time -p helper; }\nhelper() { exec true; }\ntime wrapper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_wrapped_redirection_only_exec_accepted",
				script: "time exec > >(tee ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "time_brace_group_called_func_with_exec_rejected",
				script: "setup() { exec true; }\ntime { setup; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_brace_group_direct_exec_rejected",
				script: "time { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_if_branch_exec_rejected",
				script: "time if true; then exec true; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_brace_group_export_goflags_rejected",
				script: "time { export GOFLAGS=-short; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_brace_group_harmless_echo_accepted",
				script: "time { echo ok; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "time_negated_false_and_true_and_exit_0_rejected",
				script: "time ! false && true && exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_negated_false_and_true_and_exec_true_rejected",
				script: "time ! false && true && exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_p_negated_false_and_true_and_export_goflags_rejected",
				script: "time -p ! false && true && export GOFLAGS=-short\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_double_negated_false_standalone_rejected",
				script: "time ! ! false\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "double_negated_false_standalone_rejected",
				script: "! ! false\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_negated_false_and_harmless_true_accepted",
				script: "time ! false && true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "time_double_negated_false_syntax_error_rejected",
				script: "time ! ! false && true && exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "time_false_short_circuits_and_chain_accepted",
				script: "time false && true && exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "malformed_and_or_chain_rejected",
				script: "echo ok && || true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "malformed_and_semicolon_chain_rejected",
				script: "echo ok && ; go test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "malformed_leading_and_operator_rejected",
				script: "&& echo ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "dangling_func_header_before_non_compound_cmd_rejected",
				script: "helper()\necho not_a_brace\n{\n  echo ok\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_calls_exec_helper_rejected",
				script: "helper() { exec true; }\neval helper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_quoted_calls_exec_helper_rejected",
				script: "helper() { exec true; }\neval \"helper\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_direct_exec_true_rejected",
				script: "eval 'exec true'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_dynamic_var_rejected",
				script: "cmd=helper\neval \"$cmd\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_harmless_echo_accepted",
				script: "eval 'echo ok'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_run_finish_exec_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nrun finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_run_exec_true_rejected",
				script: "run() { \"$@\"; }\nrun exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_via_wrapper_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nwrapper() { run finish; }\nwrapper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_safe_echo_accepted",
				script: "safe_echo() { echo ok; }\nrun() { \"$@\"; }\nrun safe_echo\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_with_shift_at_exec_rejected",
				script: "finish() { exec true; }\nrun_step() { echo \"$1\"; shift; \"$@\"; }\nrun_step \"msg\" finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_with_shift_dollar1_exec_rejected",
				script: "finish() { exec true; }\nrun_step() { shift; \"$1\"; }\nrun_step \"msg\" finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_with_shift_safe_echo_accepted",
				script: "safe_echo() { echo ok; }\nrun_step() { echo \"$1\"; shift; \"$@\"; }\nrun_step \"msg\" safe_echo\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_slice_expansion_fails_closed",
				script: "finish() { exec true; }\nrun_step() { \"${@:2}\"; }\nrun_step \"msg\" finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_default_expansion_fails_closed",
				script: "finish() { exec true; }\nrun_step() { \"${1:-finish}\"; }\nrun_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_multidigit_expansion_fails_closed",
				script: "finish() { exec true; }\nrun_step() { \"${10}\"; }\nrun_step 1 2 3 4 5 6 7 8 9 finish\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "set_double_dash_mutates_positionals_fails_closed",
				script: "finish() { exec true; }\nrun_step() { set -- finish; \"$@\"; }\nrun_step echo ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "self_recursive_arg_growing_helper_bounded_fails_closed",
				script: "f() { f x \"$@\"; }\nf y\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_quoted_redirect_hiding_finish_rejected",
				script: "finish() { exec true; }\neval '>' '/dev/null; finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_quoted_redirect_hiding_exec_true_rejected",
				script: "eval '>' '/dev/null; exec true'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_case_block_exec_true_rejected",
				script: "eval 'case x in *) exec true ;; esac'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_bare_goflags_assignment_rejected",
				script: "export GOFLAGS\neval 'GOFLAGS=-short'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_harmless_echo_with_unquoted_redirect_accepted",
				script: "eval 'echo ok' >/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "forwarded_eval_with_quoted_redirect_hiding_finish_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nrun eval '>' '/dev/null;finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "two_hop_forwarded_eval_with_quoted_redirect_hiding_finish_rejected",
				script: "finish() { exec true; }\nr1() { \"$@\"; }\nr2() { eval \"$@\"; }\nr1 r2 '>' '/dev/null;finish'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "forwarded_exec_literal_gt_arg_replaces_shell_rejected",
				script: "run() { \"$@\"; }\nrun exec '>'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "shell_var_indirect_call_to_exec_func_rejected",
				script: "finish() { exec true; }\naction=finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "shell_var_indirect_call_unresolved_env_rejected",
				script: "finish() { exec true; }\naction=\"${ACTION:-finish}\"\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "shell_var_indirect_call_to_safe_echo_accepted",
				script: "cmd=echo\n\"$cmd\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "external_path_var_command_runner_temp_helm_accepted",
				script: "\"$RUNNER_TEMP/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "indirect_external_path_var_tool_path_accepted",
				script: "tool_path=\"$RUNNER_TEMP/helm\"\n\"$tool_path\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "func_mutated_global_action_var_rejected",
				script: "finish() { exec true; }\npick() { action=finish; }\naction=echo\npick\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "indirect_export_goflags_via_var_rejected",
				script: "cmd=export\n\"$cmd\" GOFLAGS=-short\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "indirect_unguarded_exit_1_via_var_rejected",
				script: "cmd=exit\n\"$cmd\" 1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "indirect_or_guarded_exit_1_via_var_accepted",
				script: "cmd=exit\ntest -f go.mod || \"$cmd\" 1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_mutating_global_action_rejected",
				script: "finish() { exec true; }\npick() { action=finish; }\nrun() { \"$@\"; }\naction=echo\nrun pick\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_mutating_global_action_rejected",
				script: "finish() { exec true; }\naction=echo\neval 'action=finish'\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "helper_eval_mutating_global_action_rejected",
				script: "finish() { exec true; }\nhelper() { eval 'action=finish'; }\naction=echo\nhelper\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "forwarded_eval_mutating_global_action_rejected",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\naction=echo\nrun eval 'action=finish'\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plain_brace_group_exec_still_rejected",
				script: "{ exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "if_branch_exec_still_rejected",
				script: "if [ \"${CI:-0}\" = 1 ]; then exec true; fi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "non_func_brace_after_unrelated_cmd_exec_still_rejected",
				script: "helper()\necho not_a_brace\n{\n  exec true\n}\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "command_v_lookup_with_param_default_accepted",
				script: "command -v \"${GO:-go}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "command_V_lookup_with_param_default_accepted",
				script: "command -V \"${GO:-go}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "command_pv_lookup_with_or_exit_1_accepted",
				script: "command -pv \"${GO:-go}\" >/dev/null || exit 1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "command_p_exec_true_still_rejected",
				script: "command -p exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "command_double_dash_exec_true_still_rejected",
				script: "command -- exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_slash_expanding_to_exec_func_rejected",
				script: "finish() { exec true; }\naction=finish\n\"${action:-./scripts/ci}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_slash_via_tracked_var_rejected",
				script: "finish() { exec true; }\naction=finish\ntool_path=\"${action:-./scripts/ci}\"\n\"$tool_path\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_brace_quoted_close_with_slash_inside_rejected",
				script: "finish() { exec true; }\naction=finish\n\"${action:-\"}/scripts/ci\"}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_brace_single_quoted_close_with_slash_inside_rejected",
				script: "finish() { exec true; }\naction=finish\n\"${action:-'}/scripts/ci'}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "braced_external_path_runner_temp_helm_accepted",
				script: "\"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "tracked_braced_external_path_runner_temp_helm_accepted",
				script: "tool_path=\"${RUNNER_TEMP}/helm\"\n\"$tool_path\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_handler_func_reaching_exec_on_err_rejected",
				script: "handler() { exec true; }\ntrap handler ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_handler_defined_after_trap_before_go_test_rejected",
				script: "trap handler ERR\nhandler() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_trap_handler_defined_later_rejected",
				script: "eval \"trap handler ERR\"\nhandler() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "eval_setup_func_trap_handler_defined_later_rejected",
				script: "setup() { trap handler ERR; }\neval setup\nhandler() { exec true; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_inline_exec_true_on_err_rejected",
				script: "trap 'exec true' ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_finish_func_on_exit_rejected",
				script: "finish() { exec true; }\ntrap 'finish' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_exit_0_on_exit_rejected",
				script: "trap 'exit 0' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_installed_inside_called_helper_rejected",
				script: "setup() { trap 'exec true' ERR; }\nsetup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_mutating_global_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\ntrap 'action=finish' ERR\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "trap_harmless_rm_tmp_on_exit_accepted",
				script: "tmp=$(mktemp)\ntrap 'rm -f \"$tmp\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_harmless_cleanup_func_on_exit_accepted",
				script: "cleanup() { rm -f \"$tmp\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_reset_and_query_forms_accepted",
				script: "trap - ERR\ntrap '' EXIT\ntrap -p\ntrap -l\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "trap_self_recursive_handler_bounded_fails_closed",
				script: "f() { trap f ERR; }\nf\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-5 Item 3: `read`, `for`, `select`, `printf -v`, `mapfile`/
			// `readarray`, `getopts`, `declare -n`, `let`, `(( ... ))`, and `+=`
			// must invalidate previously tracked safe command variables.
			{
				name:   "read_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nread -r action <<< finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_with_options_and_multi_vars_invalidates_action_rejected",
				script: "finish() { exec true; }\naction=echo\nread -p 'cmd: ' -r first action <<< 'x finish'\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_default_reply_invalidates_tracked_reply_rejected",
				script: "finish() { exec true; }\nREPLY=echo\nread -r <<< finish\n\"$REPLY\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_loop_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nfor action in finish; do \"$action\"; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_loop_persists_mutated_var_after_done_rejected",
				script: "finish() { exec true; }\naction=echo\nfor action in finish; do echo \"$action\"; done\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "select_loop_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nselect action in finish; do \"$action\"; break; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "printf_v_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nprintf -v action '%s' finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "mapfile_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\nmapfile -t action <<< finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "readarray_callback_reaching_exec_rejected",
				script: "finish() { exec true; }\nreadarray -t -c 1 -C finish lines <<< x\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "declare_nameref_taints_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=echo\ndeclare -n ref=action\nref=finish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "plus_eq_append_invalidates_tracked_action_var_rejected",
				script: "finish() { exec true; }\naction=fin\naction+=ish\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_into_unrelated_var_preserves_safe_action_accepted",
				script: "finish() { exec true; }\naction=echo\nread -r other <<< ok\n\"$action\" \"$other\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "unset_func_flag_preserves_safe_action_accepted",
				script: "action=echo\nunset -f action\n\"$action\" ok\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-5 Smaller (b): `${var/pat/repl}` command heads must not
			// make the whole active-shell scan fail closed when benign / no
			// deferred-exec functions exist, while still catching resolved
			// dangerous builtins, exec-reaching functions, and unresolved
			// calls when deferred-exec functions are present.
			{
				name:   "param_subst_command_head_without_exec_funcs_accepted",
				script: "\"${GO/go/go}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_subst_global_command_head_without_exec_funcs_accepted",
				script: "\"${TOOL//old/new}\" --version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_default_command_head_without_exec_funcs_accepted",
				script: "\"${GO:-go}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_subst_external_path_with_exec_func_accepted",
				script: "finish() { exec true; }\nbin=\"/usr/local/bin/go\"\n\"${bin/local/bin}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "param_subst_resolving_to_exit_0_rejected",
				script: "cmd=echo\n\"${cmd/echo/exit}\" 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_subst_resolving_to_exec_func_rejected",
				script: "finish() { exec true; }\naction=xfinish\n\"${action/#x/}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_subst_unresolved_with_exec_func_rejected",
				script: "finish() { exec true; }\n\"${UNKNOWN/a/b}\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_subst_without_go_test_rejected",
				script: "\"${GO/go/go}\" version\n",
				want:   false,
			},
			// Blind-review P1 reproducers: tainted command variables without
			// execFuncs, deferred eval/forwarding wrappers, and dangerous
			// `${VAR:-builtin}` fallbacks must all fail closed while safe
			// helpers with external tool invocations stay accepted.
			{
				name:   "read_tainted_var_running_exit_0_without_exec_func_rejected",
				script: "action=echo\nread -r action <<< exit\n\"$action\" 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_tainted_var_running_exit_0_without_exec_func_rejected",
				script: "action=echo\nfor action in exit; do \"$action\" 0; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_tainted_var_running_export_goflags_without_exec_func_rejected",
				script: "cmd=echo\nread -r cmd <<< export\n\"$cmd\" GOFLAGS=-short\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "read_tainted_var_calling_eval_exec_wrapper_rejected",
				script: "wrapper() { eval 'exec true'; }\naction=echo\nread -r action <<< \"wrapper\"\n\"$action\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "for_tainted_var_calling_forwarding_wrapper_exec_true_rejected",
				script: "wrapper() { \"$@\"; }\naction=echo\nfor action in wrapper; do \"$action\" exec true; done\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "untainted_dynamic_call_with_eval_exec_wrapper_in_scope_rejected",
				script: "wrapper() { eval 'exec true'; }\n\"$UNKNOWN_CMD\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "untainted_dynamic_call_with_forwarding_wrapper_and_exec_arg_rejected",
				script: "wrapper() { \"$@\"; }\n\"$UNKNOWN_CMD\" exec true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_exec_builtin_fallback_rejected",
				script: "\"${CMD:-exec}\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_exit_0_builtin_fallback_rejected",
				script: "\"${CMD:-exit}\" 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_default_cd_builtin_fallback_rejected",
				script: "\"${CMD:-cd}\" tools\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "param_alternate_exec_builtin_rejected",
				script: "\"${CMD:+exec}\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "safe_forwarding_helper_with_external_tool_var_accepted",
				script: "validate_chart() { \"$1\" lint chart; }\n\"$helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-6 Item 1a: helper invoking explicit external-path tool
			// (`"$GOROOT/bin/go"`, `"$RUNNER_TEMP/helm"`) stays accepted while
			// genuinely dynamic non-path heads inside helpers fail closed.
			{
				name:   "helper_explicit_goroot_bin_go_path_accepted",
				script: "helper() { \"$GOROOT/bin/go\" version; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "helper_explicit_runner_temp_helm_path_accepted",
				script: "check_helm() { \"${RUNNER_TEMP}/helm\" version; }\ncheck_helm\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "helper_dynamic_non_path_head_still_rejected",
				script: "helper() { \"$action\"; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "helper_param_default_slash_head_still_rejected",
				script: "helper() { \"${action:-./scripts/ci}\"; }\nhelper\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-6 Item 1b: status-preserving EXIT traps (`status=$?; ...;
			// exit "$status"`) stay accepted while clobbered/overwritten/ERR
			// or exit-0 traps fail closed.
			{
				name:   "exit_trap_preserving_status_inline_accepted",
				script: "trap 'status=$?; echo cleanup; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_signal_0_preserving_status_accepted",
				script: "trap 'rc=$?; rm -f \"$tmp\"; exit \"${rc}\"' 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_preserving_status_via_cleanup_func_accepted",
				script: "cleanup() {\n  status=$?\n  rm -f \"$tmp\"\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "status_preserving_cleanup_func_called_directly_rejected",
				script: "cleanup() {\n  status=$?\n  rm -f \"$tmp\"\n  exit \"$status\"\n}\ncleanup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "status_preserving_cleanup_func_on_err_trap_rejected",
				script: "cleanup() {\n  status=$?\n  rm -f \"$tmp\"\n  exit \"$status\"\n}\ntrap cleanup ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_status_clobbered_before_capture_rejected",
				script: "trap 'echo cleanup; status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_status_overwritten_to_zero_rejected",
				script: "trap 'status=$?; status=0; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_constant_zero_status_var_rejected",
				script: "trap 'status=0; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_capture_then_exit_0_rejected",
				script: "trap 'status=$?; exit 0' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_capture_then_exec_true_rejected",
				script: "trap 'status=$?; exec true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Blind Gate #2 P1/P2 reproducers: multi-hop and forward-declared
			// helpers mutating `$status` in EXIT traps fail closed, while clean
			// multi-hop loggers and `readonly status=$?` stay accepted.
			{
				name:   "exit_trap_func_calling_helper_that_zeroes_status_rejected",
				script: "zero_status() { status=0; }\ncleanup() { status=$?; zero_status; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_func_calling_forward_declared_helper_that_zeroes_status_rejected",
				script: "cleanup() { status=$?; zero_status; exit \"$status\"; }\ntrap cleanup EXIT\nzero_status() { status=0; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_inline_calling_multihop_helper_that_zeroes_status_rejected",
				script: "inner_zero() { status=0; }\nouter_zero() { inner_zero; }\ntrap 'status=$?; outer_zero; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "exit_trap_func_calling_clean_multihop_logger_accepted",
				script: "log_done() { echo done; }\ncleanup() { status=$?; log_done; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_inline_readonly_status_preserved_accepted",
				script: "trap 'readonly status=$?; rm -f \"$tmp\"; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_func_readonly_status_preserved_accepted",
				script: "cleanup() { readonly status=$?; rm -f \"$tmp\"; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-6 Item 2: `source` / `.` executes arbitrary commands in the
			// current shell (and can invoke deferred-`exec` helpers like `run_step`).
			{
				name:   "source_preflight_with_deferred_exec_helper_rejected",
				script: "run_step() { exec \"$@\"; }\nsource ./ci-setup.sh\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "dot_source_preflight_with_deferred_exec_helper_rejected",
				script: "run_step() { exec \"$@\"; }\n. ./ci-setup.sh\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "standalone_source_preflight_rejected",
				script: "source ./ci-setup.sh\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "uncalled_helper_with_source_accepted",
				script: "load_env() { source ./ci-setup.sh; }\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "called_helper_with_source_rejected",
				script: "load_env() { source ./ci-setup.sh; }\nload_env\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-7 Item 1: unquoted redirection operators glued to helper
			// calls (`finish>/dev/null`, `finish2>/dev/null`, `finish>>/dev/null`,
			// `finish</dev/null`, `finish<>out`, `finish<<<x`, `finish>&2`,
			// `finish>"$RUNNER_TEMP/ci.log"`, `finish> >(tee ci.log)`,
			// `finish&>/dev/null`) must split from the command name while
			// preserving IO_NUMBER (`2>/dev/null`), `{fd}>`, redirection-only
			// `exec>/dev/null` / `exec> >(tee ci.log)` / `exec {fd}>/dev/null`,
			// quoted `>`, `[[ a > b ]]`, `(( a > b ))`, `${var:-a>b}`, and
			// `$(echo a>b)`.
			{
				name:   "glued_redirect_gt_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_digit_suffix_helper_finish2_rejected",
				script: "finish2() { exec true; }\nfinish2>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_append_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_lt_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish</dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_readwrite_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish<>out.log\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_herestring_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish<<<x\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_fd_dup_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>&2\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_quoted_path_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>\"$RUNNER_TEMP/ci.log\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_proc_subst_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish> >(tee ci.log)\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_amp_gt_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish&>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "glued_redirect_on_redirection_only_exec_accepted",
				script: "exec>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "glued_redirect_proc_subst_on_redirection_only_exec_accepted",
				script: "exec> >(tee ci.log) 2>&1\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exec_varname_fd_redirection_accepted",
				script: "exec {fd}>/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "quoted_and_comparison_and_subst_gt_remain_accepted",
				script: "echo \"a>b\" a\\>b \"${var:-a>b}\" $(echo a>b)\n[[ b > a ]] && (( 2 > 1 ))\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_spaced_on_exec_accepted",
				script: "exec >|/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_glued_on_exec_accepted",
				script: "exec>|/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_on_go_test_accepted",
				script: "go test -race -cover -count=1 -timeout=25m ./... >|/tmp/test.log\n",
				want:   true,
			},
			{
				name:   "clobber_redirect_glued_to_exec_helper_rejected",
				script: "finish() { exec true; }\nfinish>|/dev/null\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Round-8 Item 5: positional forwarders with literal arguments
			// (`check_with() { "$1" version_check; }; check_with run_step`) and
			// multi-hop `$1`/`$2` forwarding preserve literal arguments.
			{
				name:   "positional_forwarder_literal_arg_calling_exec_helper_rejected",
				script: "run_step() { if [ \"$1\" = version_check ]; then exec go version; fi; }\ncheck_with() { \"$1\" version_check; }\ncheck_with run_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_literal_arg_forwarding_to_finish_rejected",
				script: "finish() { exec true; }\nrun_step() { \"$1\"; }\ncheck_with() { \"$1\" finish; }\ncheck_with run_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_multihop_dollar2_and_literal_arg_rejected",
				script: "finish() { exec true; }\nrun_step() { shift; \"$@\"; }\ncheck_with() { \"$1\" \"$2\" finish; }\nouter() { check_with \"$1\" \"$2\"; }\nouter run_step tag\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_literal_arg_safe_noop_accepted",
				script: "finish() { exec true; }\nsafe_noop() { echo ok; }\nrun_step() { \"$1\"; }\ncheck_with() { \"$1\" safe_noop; }\ncheck_with run_step\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "positional_forwarder_literal_arg_with_echo_accepted",
				script: "check_with() { \"$1\" version_check; }\ncheck_with echo\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			// Round-8 Smaller #1: bare `export GO` / `readonly GO` / `declare -x GO`
			// preserves previously tracked variable values without tainting them.
			{
				name:   "bare_export_preserves_tracked_safe_go_var_accepted",
				script: "GO=go\nexport GO\n\"$GO\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "bare_declare_x_and_readonly_preserve_tracked_go_var_accepted",
				script: "GO=go\ndeclare -x GO\nreadonly GO\n\"$GO\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "bare_export_preserves_tracked_exec_var_rejected",
				script: "GO=exec\nexport GO\n\"$GO\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			// Blind Gate #2 P1 reproducers: `"$@" finish` with 0 caller args
			// and `printf -v "$1"` / `read -r "$1"` inside helper / wrapped calls.
			{
				name:   "positional_forwarder_empty_at_with_trailing_finish_rejected",
				script: "finish() { exec true; }\nrun_with_prefix() { \"$@\" finish; }\nrun_with_prefix\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "positional_forwarder_empty_at_with_trailing_echo_accepted",
				script: "run_with_prefix() { \"$@\" echo ok; }\nrun_with_prefix\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "wrapped_helper_printf_v_mutating_caller_var_rejected",
				script: "set_var() { printf -v \"$1\" '%s' exec; }\nwrap() { \"$1\" action; }\naction=echo\nwrap set_var\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "direct_helper_printf_v_mutating_caller_var_rejected",
				script: "set_var() { printf -v \"$1\" '%s' exec; }\naction=echo\nset_var action\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "direct_helper_read_r_mutating_caller_var_rejected",
				script: "read_into() { read -r \"$1\" <<< exec; }\naction=echo\nread_into action\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "wrapped_helper_mapfile_positional_callback_reaching_exec_rejected",
				script: "finish() { exec true; }\nrun_map() { mapfile -C \"$1\" -c 1 arr <<< $'a\\n'; }\nwrap() { \"$1\" finish; }\nwrap run_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "direct_helper_mapfile_dynamic_callback_rejected",
				script: "finish() { exec true; }\nrun_map() { mapfile -C \"$cb\" -c 1 arr <<< $'a\\n'; }\ncb=finish\nrun_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "wrapped_helper_mapfile_positional_safe_callback_accepted",
				script: "log_line() { echo \"$2\"; }\nrun_map() { mapfile -C \"$1\" -c 1 arr <<< $'a\\n'; }\nwrap() { \"$1\" log_line; }\nwrap run_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "top_level_mapfile_var_callback_reaching_exec_rejected",
				script: "finish() { exec true; }\ncb=finish\nmapfile -C \"$cb\" -c 1 arr <<< $'a\\n'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_mapfile_callback_mutating_tracked_var_rejected",
				script: "cb() { action=exec; }\naction=echo\nmapfile -C cb -c 1 arr <<< $'a\\n'\n\"$action\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_mapfile_var_safe_callback_accepted",
				script: "safe_cb() { echo \"$2\"; }\ncb=safe_cb\nmapfile -C \"$cb\" -c 1 arr <<< $'a\\n'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   true,
			},
			{
				name:   "exit_trap_mapfile_callback_zeroing_status_rejected",
				script: "zero_cb() { status=0; }\ntrap 'status=$?; mapfile -C zero_cb -c 1 arr <<< \"a\"; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "top_level_mapfile_evalstring_exit_0_rejected",
				script: "mapfile -C 'exit 0 #' -c 1 arr <<< $'a\\n'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "helper_mapfile_evalstring_exit_0_rejected",
				script: "run_map() { mapfile -C 'exit 0 #' -c 1 arr <<< $'a\\n'; }\nrun_map\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
			{
				name:   "forwarded_mapfile_evalstring_exit_0_rejected",
				script: "run_map() { mapfile -C \"$1\" -c 1 arr <<< $'a\\n'; }\nrun_map 'exit 0 #'\ngo test -race -cover -count=1 -timeout=25m ./...\n",
				want:   false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := activeShellHasMatchingGoTest(tc.script, pred)
				if err != nil {
					t.Fatalf("activeShellHasMatchingGoTest(%s): %v", tc.name, err)
				}
				if got != tc.want {
					t.Fatalf("activeShellHasMatchingGoTest(%s) = %v, want %v", tc.name, got, tc.want)
				}
			})
		}
	})

	t.Run("vet_fixture_generator_siblings_autovar_and_order_only", func(t *testing.T) {
		// 6a + 6b: Multi-target header `vet lint: generate` with `$@`, `$(@)`,
		// `${@}`, `$(@F)`, `${@F}`, `$(@D)`, `${@D}`, and shell `$$@` preserves
		// sibling `lint` (with unmodified `$@` forms) and rewrites Make target
		// auto-vars on the helper while preserving shell `$$@`.
		multiMF := "fmt:\n\t$(GOCMD) fmt ./...\n\ngenerate:\n\t@echo gen\n\nvet lint: generate\n\t$(GOCMD) $@ ./...\n\t@echo $(@) ${@} $(@F) ${@F} $(@D) ${@D} $$@\n"
		out := makePrereqOnlyVetMakefile(t, multiMF)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(out, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("vet still has active recipe after makePrereqOnlyVetMakefile: %+v\n%s", spans, out)
		}
		lintRecipes, lintOK := makefileTargetRecipeLines(out, "lint")
		if !lintOK || !slices.Equal(lintRecipes, []string{"$(GOCMD) $@ ./...", "@echo $(@) ${@} $(@F) ${@F} $(@D) ${@D} $$@"}) {
			t.Fatalf("sibling target `lint` lost or mutated: ok=%v recipes=%v\n%s", lintOK, lintRecipes, out)
		}
		helperRecipes, helperOK := makefileTargetRecipeLines(out, "vet-go")
		if !helperOK || !slices.Equal(helperRecipes, []string{"$(GOCMD) vet ./...", "@echo vet vet vet vet . . $$@"}) {
			t.Fatalf("helper target `vet-go` did not rewrite $@/$(@F)/$(@D) cleanly: ok=%v recipes=%v\n%s", helperOK, helperRecipes, out)
		}
		if gotDir := rewriteMakeTargetAutoVar("\t@echo $(@D)/$(@F) ${@D}/${@F}", "dir/vet"); gotDir != "\t@echo dir/vet dir/vet" {
			t.Fatalf("rewriteMakeTargetAutoVar dir/vet = %q, want %q", gotDir, "\t@echo dir/vet dir/vet")
		}
		if strings.Contains(out, "vet-go ./...") {
			t.Fatalf("helper recipe leaked helper target name into command:\n%s", out)
		}

		// 6c: Prerequisite-only path preserves order-only `|` and sibling targets.
		for _, tc := range []struct {
			name     string
			mf       string
			wantSub  string
			wantPipe bool
		}{
			{
				name:     "prereq_only_order_only_with_normal_prereq",
				mf:       "fmt:\n\t@echo fmt\n\nvet: generate | dirs\n",
				wantSub:  "vet: fmt generate | dirs",
				wantPipe: true,
			},
			{
				name:     "prereq_only_order_only_without_normal_prereq",
				mf:       "fmt:\n\t@echo fmt\n\nvet: | dirs\n",
				wantSub:  "vet: fmt | dirs",
				wantPipe: true,
			},
			{
				name:     "prereq_only_already_has_fmt_and_order_only",
				mf:       "fmt:\n\t@echo fmt\n\nvet: fmt | dirs\n",
				wantSub:  "vet : fmt | dirs",
				wantPipe: true,
			},
			{
				name:     "prereq_only_multi_target_and_order_only",
				mf:       "fmt:\n\t@echo fmt\n\nvet lint: generate | dirs\n",
				wantSub:  "lint: generate | dirs\nvet: fmt generate | dirs",
				wantPipe: true,
			},
		} {
			got := makePrereqOnlyVetMakefile(t, tc.mf)
			if got == tc.mf {
				t.Fatalf("%s produced a no-op", tc.name)
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("%s expected %q in output:\n%s", tc.name, tc.wantSub, got)
			}
			if tc.wantPipe && !strings.Contains(got, "| dirs") {
				t.Fatalf("%s dropped order-only `| dirs`:\n%s", tc.name, got)
			}
			if tc.name == "prereq_only_multi_target_and_order_only" && strings.Contains(got, "lint: fmt") {
				t.Fatalf("prereq-only multi-target rewrite wrongly attached `fmt` to sibling `lint`:\n%s", got)
			}
		}

		// 6d: Conditional header on `vet` followed by shared recipe using `$@`.
		condVetHeader := "fmt:\n\t@echo fmt\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nvet: generate\nelse\nvet: fmt\nendif\n\t$(GOCMD) $@ ./...\n"
		condOut := makePrereqOnlyVetMakefile(t, condVetHeader)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condOut, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("conditional-header vet still has active recipe: %+v\n%s", spans, condOut)
		}
		if got, ok := makefileTargetRecipeLines(condOut, "vet-go"); !ok || !slices.Equal(got, []string{"$(GOCMD) vet ./..."}) {
			t.Fatalf("conditional-header vet helper recipe mismatch: ok=%v got=%v\n%s", ok, got, condOut)
		}

		// 6e: Conditional header with a non-`vet` branch (`else\nlint: fmt`)
		// keeps `lint`'s unmodified `$@` recipe and does NOT attach `vet`'s
		// rewritten recipe to `lint`.
		condVetOrLint := "fmt:\n\t@echo fmt\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nvet: generate\nelse\nlint: fmt\nendif\n\t$(GOCMD) $@ ./...\n"
		condLintOut := makePrereqOnlyVetMakefile(t, condVetOrLint)
		if spans := findActiveMakefileRuleSpansOK(strings.Split(condLintOut, "\n"), "vet"); len(spans) != 0 {
			t.Fatalf("conditional vet/lint left active recipe on vet: %+v\n%s", spans, condLintOut)
		}
		if !strings.Contains(condLintOut, "lint: fmt\n\t$(GOCMD) $@ ./...") {
			t.Fatalf("conditional vet/lint failed to keep unmodified $@ recipe on lint branch:\n%s", condLintOut)
		}
		if !strings.Contains(condLintOut, "vet-go: generate\n\t$(GOCMD) vet ./...") {
			t.Fatalf("conditional vet/lint failed to attach rewritten vet recipe to vet-go branch:\n%s", condLintOut)
		}
		if strings.Contains(condLintOut, "endif\n\t$(GOCMD) vet") {
			t.Fatalf("conditional vet/lint leaked rewritten vet recipe past endif onto lint:\n%s", condLintOut)
		}

		// 6f: An earlier prerequisite-only sibling rule inside the SAME
		// conditional branch before `vet: generate` (`ifeq\nlint: fmt\nvet: generate\nelse\nvet: fmt\nendif`)
		// must NOT receive the shared recipe.
		condEarlierSibling := "fmt:\n\t@echo fmt\n\ngenerate:\n\t@echo gen\n\nifeq ($(CI),1)\nlint: fmt\nvet: generate\nelse\nvet: fmt\nendif\n\t$(GOCMD) $@ ./...\n"
		condSibOut := makePrereqOnlyVetMakefile(t, condEarlierSibling)
		if lintRec, _ := makefileTargetRecipeLines(condSibOut, "lint"); len(lintRec) != 0 {
			t.Fatalf("makePrereqOnlyVetMakefile attached shared recipe to earlier sibling rule `lint: fmt`: got=%v\n%s", lintRec, condSibOut)
		}
		if got, ok := makefileTargetRecipeLines(condSibOut, "vet-go"); !ok || !slices.Equal(got, []string{"$(GOCMD) vet ./..."}) {
			t.Fatalf("conditional vet with earlier sibling helper recipe mismatch: ok=%v got=%v\n%s", ok, got, condSibOut)
		}
	})

	t.Run("unused_vs_invoked_define_bodies_in_goflags_scan", func(t *testing.T) {
		// Unused templates containing GOFLAGS assignments must NOT be flagged.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unused_global_export_goflags",
				mf:   "define UNUSED_TEMPLATE\nexport GOFLAGS := -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_target_specific_goflags",
				mf:   "define UNUSED_TEMPLATE\ntest: GOFLAGS = -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_nested_define_goflags",
				mf:   "define OUTER\ndefine INNER\nexport GOFLAGS := -run=^$$\nendef # inner\ntest: GOFLAGS = -run=^$$\nendef # outer\ntest:\n\tgo test ./...\n",
			},
			{
				name: "commented_out_eval_call",
				mf:   "define UNUSED_TEMPLATE\nexport GOFLAGS := -run=^$$\nendef\n# $(eval $(call UNUSED_TEMPLATE))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "invoked_template_sets_unrelated_target_goflags",
				mf:   "define SET_LINT\nlint: GOFLAGS = -mod=readonly\nendef\n$(eval $(call SET_LINT))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "invoked_dynamic_call_helper_with_zero_goflags_defines",
				mf:   "define RUN_HELPER\n$(call $(1),arg)\nendef\n$(eval $(call RUN_HELPER,echo))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_conditional_define_macro_name",
				mf:   "ifeq ($(CI),1)\nMACRO = UNUSED_A\nelse\nMACRO = UNUSED_B\nendif\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "reassigned_define_macro_only_harmless_second_invoked",
				mf:   "override MACRO := FIRST\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\noverride MACRO := SECOND\ndefine $(MACRO)\nOK := 1\nendef\n$(eval $(call SECOND))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "resolved_computed_eval_points_to_harmless_template",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine SAFE_FLAGS\nSAFE := 1\nendef\noverride PROFILE := SAFE\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unevaluated_global_wrapper_referencing_goflags_define",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\nWRAPPER = $(PROD_FLAGS)\ntest:\n\tgo test ./...\n",
			},
			{
				name: "three_stage_reassignment_eval_runs_on_unrelated_suite",
				mf:   "override SUITE := unit\nci-unit: test\ndefine SET_FLAGS\nci-$(SUITE): export GOFLAGS := -short\nendef\noverride SUITE := lint\n$(eval $(call SET_FLAGS))\noverride SUITE := other\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unused_global_var_holding_target_goflags",
				mf:   "TEST_FLAGS = test: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_top_level_var_sets_unrelated_lint_goflags",
				mf:   "LINT_FLAGS = lint: export GOFLAGS := -mod=readonly\n$(LINT_FLAGS)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_unrelated_sibling_lint_export_goflags",
				mf:   ".ONESHELL:\nlint:\n\texport GOFLAGS=-short\n\tgolangci-lint run ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_sibling_lint_export_goflags_under_all_target",
				mf:   ".ONESHELL:\nall: fmt vet lint test\nlint:\n\texport GOFLAGS=-short\n\tgolangci-lint run ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_sibling_lint_call_setup_flags_under_all_target",
				mf:   ".ONESHELL:\nall: lint test\nsetup_lint = export GOFLAGS=-short\nlint:\n\t$(call setup_lint)\n\tgolangci-lint run ./...\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_calling_benign_recursive_find_root",
				mf:   ".ONESHELL:\nfind-root = $(if $(wildcard $(1)/go.mod),$(1),$(if $(filter /,$(realpath $(1))),,$(call find-root,$(1)/..)))\ntest:\n\troot=$$(echo $(call find-root,.))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_recursive_equals_with_eval_goflags_stays_deferred",
				mf:   "UNUSED = $(eval export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_recursive_define_with_eval_goflags_stays_deferred",
				mf:   "define UNUSED\n$(eval export GOFLAGS := -short)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_qmark_assignment_with_eval_goflags_stays_deferred",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nOPT ?= $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_plus_eq_on_recursive_var_stays_deferred",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nLAZY = init\nLAZY += $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_assign_copies_plain_define_without_eval",
				mf:   "define UNUSED_FLAGS\nexport GOFLAGS := -short\nendef\nCOPY := $(UNUSED_FLAGS)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_assign_runs_before_later_macro_redefinition",
				mf:   "enable_fast = ok\nREADY := $(enable_fast)\nenable_fast = $(eval export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_computed_eval_ignores_suffix_disjoint_define",
				mf:   "define UNUSED_OTHER\nexport GOFLAGS := -short\nendef\ndefine FULL_FLAGS\nSAFE := 1\nendef\nPROFILE := FULL\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "deferred_equals_wrapper_cleared_before_eval_stays_clean",
				mf:   "define CURRENT_FLAGS\nexport GOFLAGS := -short\nendef\nLAZY_FLAGS = $(CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(LAZY_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_undefine_clears_override_define",
				mf:   "override define FLAGS\nexport GOFLAGS := -short\nendef\noverride undefine FLAGS\n$(eval $(FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unused_value_copy_of_eval_goflags_stays_deferred",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nSAVED := $(value enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_ifeq_and_harmless_plain_define_in_else",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse\ndefine TEST_FLAGS\nSAFE := 2\nendef\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_both_branches_blocks_later_plain_assignment",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse\noverride define TEST_FLAGS\nSAFE := 2\nendef\nendif\nTEST_FLAGS = export GOFLAGS := -short\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_apply_computed_profile_with_override_stays_clean",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\n$(call apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nested_outer_apply_computed_profile_with_override_stays_clean",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\nouter = $(apply)\n$(outer)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "two_hop_value_wrapper_stays_deferred_without_eval",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ninspect = $(value enable_fast)\nOUT := $(inspect)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_profile_with_non_eval_apply_wrapper_evaled_stays_clean",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\noverride PROFILE := FULL\napply = $($(PROFILE)_FLAGS)\n$(eval $(apply))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "phony_explicit_prereq_skips_pattern_rule_recipe_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\n.PHONY: setup-ci\nsetup-ci:\n\t@true\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-ci\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ignored_qmark_default_after_unconditional_colon_eq",
				mf:   "CI_ENV := SAFE := 1\nCI_ENV ?= export GOFLAGS := -short\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "ignored_qmark_define_after_unconditional_equals",
				mf:   "CI_ENV = SAFE := 1\ndefine CI_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_prereq_target_does_not_reach_unrelated_pattern_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\noverride SETUP_TARGET := noop\nnoop:\n\t@true\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: $(SETUP_TARGET)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_prefix_prereq_does_not_reach_unrelated_init_foo_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\noverride ENV := bar\nsetup-%: init-%\n\t@true\ninit-bar:\n\t@true\ninit-foo:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-$(ENV)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS for test", tc.name)
			}
		}

		// Invoked templates and `define GOFLAGS` itself MUST still fail closed.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "define_goflags_itself",
				mf:   "define GOFLAGS\n-run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "three_stage_reassignment_eval_time_matches_ancestor",
				mf:   "SUITE := lint\ndefine SET_UNIT_GOFLAGS\nci-$(SUITE): export GOFLAGS := -short\nendef\nci-unit: test\nSUITE := unit\n$(eval $(call SET_UNIT_GOFLAGS))\nSUITE := other\ntest:\n\tgo test ./...\n",
			},
			{
				name: "global_wrapper_var_evaluated_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\nWRAPPER = $(PROD_FLAGS)\n$(eval $(WRAPPER))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "global_value_wrapper_var_evaluated_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\nWRAPPER := $(value PROD_FLAGS)\n$(eval $(WRAPPER))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "substitution_ref_in_eval_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(PROD_FLAGS:foo=bar))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "substitution_ref_inside_template_reaches_define_goflags",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine CI_DEFAULTS\n$(PROD_FLAGS:foo=bar)\nendef\n$(eval $(CI_DEFAULTS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "conditional_define_name_resolves_to_goflags",
				mf:   "ifeq ($(CI),1)\nMACRO = GOFLAGS\nelse\nMACRO = OTHER\nendif\ndefine $(MACRO)\n-run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "conditional_define_macro_name_invoked_via_call",
				mf:   "ifeq ($(CI),1)\nMACRO = APPLY_FLAGS\nelse\nMACRO = OTHER\nendif\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "reassigned_define_macro_first_invoked_at_read_time",
				mf:   "override MACRO := FIRST\ndefine $(MACRO)\nexport GOFLAGS := -run=^$$\nendef\noverride MACRO := SECOND\ndefine $(MACRO)\nOK := 1\nendef\n$(eval $(call FIRST))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "direct_variable_ref_inside_reachable_template",
				mf:   "define CI_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine CI_DEFAULTS\n$(CI_FLAGS)\nendef\n$(eval $(CI_DEFAULTS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unresolvable_computed_eval_with_goflags_define_present",
				mf:   "define PROD_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "unresolved_define_macro_name_setting_goflags",
				mf:   "define $(UNKNOWN_MACRO)\nexport GOFLAGS := -run=^$$\nendef\ntest:\n\tgo test ./...\n",
			},
			{
				name: "eval_call_global_goflags",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "eval_call_parameterized_target_goflags",
				mf:   "define SET_FLAGS\n$(1): GOFLAGS = -run=^$$\nendef\n$(eval $(call SET_FLAGS,test))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "eval_direct_template_ref",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "transitive_double_dollar_eval_call",
				mf:   "define INNER\nexport GOFLAGS := -run=^$$\nendef\ndefine OUTER\n$$(eval $$(call INNER))\nendef\n$(eval $(call OUTER))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "dynamic_call_with_goflags_define_present",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\n$(eval $(call $(WHICH_MACRO)))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "invoked_dynamic_call_helper_when_goflags_define_exists",
				mf:   "define APPLY_FLAGS\nexport GOFLAGS := -run=^$$\nendef\ndefine RUN_HELPER\n$(call $(1),arg)\nendef\n$(eval $(call RUN_HELPER,APPLY_FLAGS))\ntest:\n\tgo test ./...\n",
			},
			{
				name: "recipe_time_eval_hides_goflags_define",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\ntest:\n\t$(eval $(FAST_FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_time_inline_eval_export_goflags",
				mf:   "test:\n\t$(eval export GOFLAGS := -short)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "prereq_recipe_time_eval_hides_goflags_define",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\nprep:\n\t$(eval $(FAST_FLAGS))\ntest: prep\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cond_shared_recipe_eval_hides_goflags_define",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\nifeq ($(OS),linux)\ntest:\nelse\nlint:\nendif\n\t$(eval $(FAST_FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "continued_target_header_recipe_eval_hides_goflags",
				mf:   "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\nlint \\\ntest:\n\t$(eval $(FAST_FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_if_eval_export_goflags",
				mf:   "$(eval $(if $(FAST),export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_or_eval_export_goflags",
				mf:   "$(eval $(or $(A),export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_strip_eval_export_goflags",
				mf:   "$(eval $(strip export GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_subst_eval_export_goflags",
				mf:   "$(eval $(subst X,GOFLAGS,export X := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_join_eval_export_goflags",
				mf:   "$(eval $(join export ,GOFLAGS := -short))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_direct_define_flags_in_recipe",
				mf:   ".ONESHELL:\ndefine FLAGS\nexport GOFLAGS=-short\nendef\ntest:\n\t$(FLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "apply_wrapper_eval_dollar1_via_call",
				mf:   "define CI_FLAGS\nexport GOFLAGS := -short\nendef\napply = $(eval $(1))\n$(call apply,$(CI_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "apply_wrapper_eval_inline_goflags_via_call",
				mf:   "apply = $(eval $(1))\n$(call apply,export GOFLAGS := -short)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "bfs_9th_apply_goflags_fails_closed",
				mf: "define FAST_FLAGS\nexport GOFLAGS := -short\nendef\napply = $(eval $(1))\n" +
					"$(call apply,r1: ; @true) $(call apply,r2: ; @true) $(call apply,r3: ; @true) $(call apply,r4: ; @true) " +
					"$(call apply,r5: ; @true) $(call apply,r6: ; @true) $(call apply,r7: ; @true) $(call apply,r8: ; @true) " +
					"$(call apply,$(FAST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_call_without_eval_sets_goflags",
				mf:   "set_short = $(1): export GOFLAGS := -short\n$(call set_short,test)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_value_define_flags_in_recipe",
				mf:   ".ONESHELL:\ndefine FLAGS\nexport GOFLAGS=-short\nendef\ntest:\n\t$(value FLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_global_var_flags_in_recipe",
				mf:   ".ONESHELL:\nFLAGS = export GOFLAGS=-short\ntest:\n\t$(FLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_direct_shell_export_goflags_in_recipe",
				mf:   ".ONESHELL:\ntest:\n\texport GOFLAGS=-short\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_top_level_var_ref_sets_target_goflags",
				mf:   "TEST_FLAGS = test: export GOFLAGS := -short\n$(TEST_FLAGS)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "standalone_top_level_brace_var_ref_sets_target_goflags",
				mf:   "define TEST_FLAGS\ntest: export GOFLAGS := -short\nendef\n${TEST_FLAGS}\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_setup_flags_var",
				mf:   ".ONESHELL:\nsetup_flags = export GOFLAGS=-short\ntest:\n\t$(call setup_flags)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_setup_flags_define_and_nested",
				mf:   ".ONESHELL:\ninner_flags = echo prep; export GOFLAGS=-short\ndefine setup_flags\n$(call inner_flags)\nendef\ntest:\n\t$(call setup_flags)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_parameterized_export_goflags",
				mf:   ".ONESHELL:\nsetup_env = export $(1)=-short\ntest:\n\t$(call setup_env,GOFLAGS)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "oneshell_test_recipe_call_wrapper_forwarding_flags_var",
				mf:   ".ONESHELL:\nFLAGS = export GOFLAGS=-short\nwrap = $(1)\ntest:\n\t$(call wrap,$(FLAGS))\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_colon_eq_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY := $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_double_colon_eq_expands_recursive_eval_macro",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY ::= $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "immediate_define_colon_eq_expands_recursive_eval_macro",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ndefine READY :=\n$(enable_fast)\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "shell_bang_eq_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY != echo $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plus_eq_on_simple_var_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\nREADY := init\nREADY += $(enable_fast)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "rule_prereq_expands_recursive_eval_macro_at_parse_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ntest: $(enable_fast)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "recipe_expands_recursive_eval_macro_at_recipe_time",
				mf:   "enable_fast = $(eval export GOFLAGS := -short)\ntest:\n\t@echo $(enable_fast)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_computed_eval_reaches_quick_flags",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nPROFILE := FULL\n$(eval $($(PROFILE)_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_colon_eq_saved_flags_survives_clearing_source_define",
				mf:   "define CURRENT_FLAGS\nexport GOFLAGS := -short\nendef\nSAVED_FLAGS := $(CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_colon_eq_saved_flags_survives_clearing_source_var",
				mf:   "CURRENT_FLAGS = test: export GOFLAGS := -short\nSAVED_FLAGS := $(CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plain_assignment_cannot_erase_override_define",
				mf:   "override define FLAGS\nexport GOFLAGS := -short\nendef\nFLAGS =\n$(eval $(FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "plain_undefine_cannot_erase_override_define",
				mf:   "override define FLAGS\nexport GOFLAGS := -short\nendef\nundefine FLAGS\n$(eval $(FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_colon_eq_preserves_dynamic_computed_ref_after_clearing_inner",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nINNER = $($(UNSET)_FLAGS)\nSAVED_FLAGS := $(INNER)\nINNER =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_value_copy_preserves_single_eval_goflags_until_eval",
				mf:   "CURRENT_FLAGS = $(eval export GOFLAGS := -short)\nSAVED_FLAGS := $(value CURRENT_FLAGS)\nCURRENT_FLAGS =\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_value_copy_preserves_late_defined_payload_goflags",
				mf:   "CURRENT_FLAGS = $(PAYLOAD_FLAGS)\nSAVED_FLAGS := $(value CURRENT_FLAGS)\nCURRENT_FLAGS =\nPAYLOAD_FLAGS = export GOFLAGS := -short\n$(eval $(SAVED_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_ifeq_does_not_hide_plain_define_in_else",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse\ndefine TEST_FLAGS\nexport GOFLAGS := -short\nendef\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "override_define_in_ifeq_does_not_hide_plain_assign_in_else_ifeq",
				mf:   "ifeq ($(PROFILE),full)\noverride define TEST_FLAGS\nSAFE := 1\nendef\nelse ifeq ($(PROFILE),quick)\nTEST_FLAGS = export GOFLAGS := -short\nendif\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "partial_override_define_survives_plain_clear_after_endif",
				mf:   "ifeq ($(PROFILE),quick)\noverride define TEST_FLAGS\nexport GOFLAGS := -short\nendef\nendif\nTEST_FLAGS =\n$(eval $(TEST_FLAGS))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_apply_computed_profile_invoked_via_var_ref",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\n$(apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "wrapped_apply_computed_profile_invoked_via_call",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\n$(call apply)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "nested_outer_wrapper_apply_computed_profile",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(eval $($(PROFILE)_FLAGS))\nouter = $(apply)\n$(outer)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "call_apply_double_dollar_computed_profile_propagates_pattern",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $(1)\n$(eval $(call apply,$$($(PROFILE)_FLAGS)))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "non_override_profile_with_non_eval_apply_wrapper_evaled_fails_closed",
				mf:   "define FULL_FLAGS\nSAFE := 1\nendef\ndefine QUICK_FLAGS\ntest: export GOFLAGS := -short\nendef\nPROFILE := FULL\napply = $($(PROFILE)_FLAGS)\n$(eval $(apply))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "pattern_rule_prereq_recipe_eval_exports_goflags",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-ci\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "transitive_pattern_rule_prereq_recipe_eval_exports_goflags",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\nmid: setup-ci\ntest: mid\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "chained_pattern_rule_prereqs_recipe_eval_exports_goflags",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nsetup-%: init-%\ninit-%:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-ci\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "partial_branch_assign_does_not_suppress_later_qmark_goflags",
				mf:   "ifeq ($(X),1)\nCI_ENV := SAFE := 1\nendif\nCI_ENV ?= export GOFLAGS := -short\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "undefined_qmark_default_exports_goflags_on_eval",
				mf:   "CI_ENV ?= export GOFLAGS := -short\n$(eval $(CI_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "unconstrained_path_reaches_pattern_prereq_after_shorter_constrained_path",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nx%: %\n\t@true\nfoo:\n\t$(eval $(QUICK_FLAGS))\nhop1: hop2\nhop2: xfoo\ntest: xxfoo hop1\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prereq_reaches_pattern_rule_recipe_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nSETUP_TARGET := noop\nnoop:\n\t@true\nsetup-%:\n\t$(eval $(QUICK_FLAGS))\ntest: $(SETUP_TARGET)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prereq_reaches_transitive_recipe_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nSETUP_TARGET := noop\nnoop:\n\t@true\nsetup-ci: inner-setup\ninner-setup:\n\t$(eval $(QUICK_FLAGS))\ntest: $(SETUP_TARGET)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prefix_prereq_reaches_pattern_then_concrete_init_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nENV := bar\nsetup-%: init-%\n\t@true\ninit-foo:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-$(ENV)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "cli_overridable_prefix_prereq_reaches_pattern_then_concrete_leaf_eval",
				mf:   "define QUICK_FLAGS\nexport GOFLAGS := -short\nendef\nENV := bar\nsetup-%: init-%\n\t@true\ninit-foo: leaf\nleaf:\n\t$(eval $(QUICK_FLAGS))\ntest: setup-$(ENV)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s missed active GOFLAGS from define template", tc.name)
			}
		}
	})
}

func TestIssue247MakeAndShellEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("deterministic_freeze_limit_overflow", func(t *testing.T) {
		var sb strings.Builder
		for i := 1; i <= 39; i++ {
			fmt.Fprintf(&sb, "define PROFILE_%02d\nSAFE_%02d := 1\nendef\n", i, i)
		}
		sb.WriteString("define PROFILE_40\nexport GOFLAGS := -short\nendef\n")
		sb.WriteString("SAVED := $(PROFILE_$(NAME))\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		mf40 := sb.String()
		for iter := range 32 {
			if !makefileSetsGOFLAGSForTarget(mf40, "test") {
				t.Fatalf("iter %d: 40-profile overflowed immediate freeze failed open", iter)
			}
		}

		// Chained freeze of an overflowed variable also fails closed deterministically.
		mfChained := strings.Replace(mf40, "$(eval $(SAVED))", "SAVED2 := $(SAVED)\n$(eval $(SAVED2))", 1)
		for iter := range 16 {
			if !makefileSetsGOFLAGSForTarget(mfChained, "test") {
				t.Fatalf("iter %d: chained 40-profile overflowed freeze failed open", iter)
			}
		}

		// Overflowed freeze in target-override analysis also fails closed deterministically.
		var sbOverride strings.Builder
		for i := 1; i <= 39; i++ {
			fmt.Fprintf(&sbOverride, "define RULE_%02d\nr%02d:\n\t@true\nendef\n", i, i)
		}
		sbOverride.WriteString("define RULE_40\ntest:\n\t$(GOTEST) -short ./...\nendef\n")
		sbOverride.WriteString("SAVED := $(RULE_$(NAME))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n")
		mfOverride40 := sbOverride.String()
		for iter := range 32 {
			if got, _ := makefileTargetRecipeLines(mfOverride40, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("iter %d: 40-rule overflowed immediate freeze override failed open: got=%v", iter, got)
			}
		}

		// Unused overflowed freeze must not false-positive when never expanded or evaluated.
		mfUnused := strings.Replace(mf40, "$(eval $(SAVED))\n", "", 1)
		if makefileSetsGOFLAGSForTarget(mfUnused, "test") {
			t.Fatal("unused 40-profile frozen variable falsely rejected test")
		}
	})

	t.Run("word_splitting_unquoted_positional_forwarders", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "unquoted_dollar1_splits_function_call",
				script: "finish() { exec true; }\nrun() { $1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar_star_splits_function_call",
				script: "finish() { exec true; }\nrun() { $*; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar_at_splits_function_call",
				script: "finish() { exec true; }\nrun() { $@; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_exec_builtin",
				script: "run() { $1; }\nrun \"exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_builtin_exec",
				script: "run() { $1; }\nrun \"builtin exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_command_exec",
				script: "run() { $1; }\nrun \"command exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_cd",
				script: "run() { $1; }\nrun \"cd /tmp\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar1_splits_goflags",
				script: "run() { $1; }\nrun \"GOFLAGS=-short go version\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected parse error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Double-quoted `"$1"` and `"$@"` do NOT word-split `"finish now"`.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "quoted_dollar1_does_not_split",
				script: "finish() { exec true; }\nrun() { \"$1\"; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar_at_does_not_split",
				script: "finish() { exec true; }\nrun() { \"$@\"; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid quoted forwarder: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("forwarded_explicit_external_tool_path", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "quoted_dollar_at_goroot_go",
				script: "run() { \"$@\"; }\nrun \"$GOROOT/bin/go\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar1_runner_temp_helm",
				script: "run() { \"$1\" \"$2\"; }\nrun \"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar_at_with_env_wrapper_and_path",
				script: "run() { \"$@\"; }\nrun env \"$GOROOT/bin/go\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected explicit tool path through forwarder: ok=%v err=%v", tc.name, ok, err)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "bare_dynamic_var_through_forwarder_rejected",
				script: "run() { \"$@\"; }\nrun \"$action\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "slash_only_inside_param_default_rejected",
				script: "run() { \"$@\"; }\nrun \"${action:-./scripts/ci}\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_forwarder_with_dollar_path_rejected",
				script: "run() { $1; }\nrun \"$GOROOT/bin/go\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "forwarded_goflags_before_path_rejected",
				script: "run() { \"$@\"; }\nrun GOFLAGS=-short \"$GOROOT/bin/go\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("immediate_assign_drops_stale_late_bound_refs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "saved_empty_current_later_redefined_goflags",
				mf:   "CURRENT =\nSAVED := $(CURRENT)\nCURRENT = export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_via_inner_late_var_undefined_at_freeze",
				mf:   "INNER = $(LATE)\nSAVED := $(INNER)\nLATE = export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_empty_current_later_redefined_target_override",
				mf:   "CURRENT =\nSAVED := $(CURRENT)\nCURRENT = test: ; @echo SKIP\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(SAVED))\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS from stale late-bound ref", tc.name)
			}
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected race test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Positive fail-closed checks: `$(value ...)`, `$$(...)`, and pre-existing `-short` MUST still be caught.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "saved_when_current_already_short",
				mf:   "CURRENT = export GOFLAGS := -short\nSAVED := $(CURRENT)\nCURRENT =\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_value_current_preserves_late_payload",
				mf:   "CURRENT = $(PAYLOAD)\nSAVED := $(value CURRENT)\nCURRENT =\nPAYLOAD = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "saved_double_dollar_late_ref_preserved",
				mf:   "INNER = $$(LATE)\nSAVED := $(INNER)\nLATE = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}
	})

	t.Run("local_var_bound_to_go_in_helper", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_cmd_go_accepted",
				script: "run_go() {\n  local cmd=go\n  \"$cmd\" version\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_goroot_bin_go_accepted",
				script: "run_go() {\n  local cmd=\"$GOROOT/bin/go\"\n  \"$cmd\" version\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_go_with_safe_echo_accepted",
				script: "run_go() {\n  local cmd=go\n  echo checking\n  \"$cmd\" version\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid local command var: ok=%v err=%v", tc.name, ok, err)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_cmd_exec_rejected",
				script: "run_go() {\n  local cmd=exec\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_exit_zero_rejected",
				script: "run_go() {\n  local cmd=exit\n  \"$cmd\" 0\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_reassigned_to_exec_rejected",
				script: "run_go() {\n  local cmd=go\n  cmd=exec\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_mutated_via_dynamic_scope_callee_rejected",
				script: "mutate() { cmd=exec; }\nrun_go() {\n  local cmd=go\n  mutate\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_mutated_by_read_rejected",
				script: "run_go() {\n  local cmd=go\n  read cmd <<< exec\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_conditional_reassignment_rejected",
				script: "run_go() {\n  local cmd=go\n  if true; then cmd=exec; fi\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_points_to_exec_helper_rejected",
				script: "finish() { exec true; }\nrun_go() {\n  local cmd=finish\n  \"$cmd\"\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "redefined_func_does_not_inherit_stale_local_cmd",
				script: "run_go() {\n  local cmd=go\n  \"$cmd\" version\n}\nrun_go() {\n  \"$cmd\" true\n}\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("double_quoted_trap_exit_status_analyzed_pre_unquote", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "double_quoted_unescaped_dollar_qmark_and_status_rejected",
				script: "trap \"status=$?; exit $status\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "double_quoted_unescaped_dollar_qmark_escaped_status_rejected",
				script: "trap \"status=$?; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "double_quoted_braced_dollar_qmark_rejected",
				script: "trap \"status=${?}; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "double_quoted_escaped_qmark_unescaped_status_rejected",
				script: "trap \"status=\\$?; exit \\\"$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_installed_double_quoted_trap_rejected",
				script: "install_trap() {\n  trap \"status=$?; exit \\\"\\$status\\\"\" EXIT\n}\ninstall_trap\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "single_quoted_exit_trap_accepted",
				script: "trap 'status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "escaped_double_quoted_exit_trap_accepted",
				script: "trap \"status=\\$?; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "escaped_status_with_install_time_tmpdir_accepted",
				script: "trap \"status=\\$?; rm -rf \\\"$TMPDIR\\\"; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid status-preserving EXIT trap: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})

	t.Run("source_order_explicit_recipe_target_expansion", func(t *testing.T) {
		// Explicit recipe bound to `other` at rule read time; later reassignment
		// `override JOB := ci-race` must NOT retroactively mark `ci-race` as
		// skipping implicit `%` pattern rules.
		mfMissingExplicit := "override JOB := other\n$(JOB):\n\t@echo other\noverride JOB := ci-race\nci-%: test\n\t@echo implicit\nci-race: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfMissingExplicit, "test") {
			t.Fatal("end-of-file JOB reassignment falsely exempted ci-race from implicit ci-%: test rule")
		}

		// Explicit recipe bound to `ci-race` at rule read time; later reassignment
		// `override JOB := other` does NOT erase `ci-race`'s explicit recipe.
		mfHasExplicit := "override JOB := ci-race\n$(JOB):\n\t@echo explicit\noverride JOB := other\nci-%: test\n\t@echo implicit\nci-race: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfHasExplicit, "test") {
			t.Fatal("source-order explicit recipe on override JOB := ci-race falsely triggered implicit ci-%: test")
		}

		// Source-order recipe-target binding also catches recipe-time $(eval)
		// bound to `test` before `JOB` is later reassigned to `lint`.
		mfRecipeTargetReassigned := "JOB := test\n$(JOB):\n\t$(eval export GOFLAGS := -short)\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\nJOB := lint\n"
		if !makefileSetsGOFLAGSForTarget(mfRecipeTargetReassigned, "test") {
			t.Fatal("source-order recipe-time $(eval export GOFLAGS := -short) missed when JOB later changed to lint")
		}
	})

	t.Run("evaluated_double_colon_next_to_single_colon", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "eval_double_colon_after_single_colon",
				mf:   "define EXTRA\ntest::\n\t@echo EXTRA\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n",
			},
			{
				name: "eval_double_colon_before_single_colon",
				mf:   "define EXTRA\ntest::\n\t@echo EXTRA\nendef\n$(eval $(EXTRA))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "eval_empty_double_colon_after_single_colon",
				mf:   "define EXTRA\ntest::\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n",
			},
			{
				name: "eval_single_colon_next_to_double_colon",
				mf:   "define EXTRA\ntest: dep\nendef\ntest::\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open on mixed : and :: target entries: got=%v", tc.name, got)
			}
		}

		// Pure double-colon rule alongside evaluated double-colon rule is valid in GNU Make.
		mfBothDoubleColon := "define EXTRA\ntest::\n\t@echo EXTRA\nendef\ntest::\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n"
		if got, ok := makefileTargetRecipeLines(mfBothDoubleColon, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("valid matching :: rules falsely rejected: ok=%v got=%v", ok, got)
		}
	})

	t.Run("evaluated_template_prereq_edges", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "evaluated_define_emits_both_goflags_and_prereq_edge",
				mf:   "define QUICK\nci-quick: export GOFLAGS := -short\nci-quick: test\nendef\n$(eval $(QUICK))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "evaluated_define_emits_prereq_edge_for_top_level_goflags",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine WIRE\nci-quick: test\nendef\n$(eval $(WIRE))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "parameterized_evaluated_define_wires_ci_quick_to_test",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine WIRE\n$(1): $(2)\nendef\n$(eval $(call WIRE,ci-quick,test))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "inline_eval_wires_ci_quick_to_test",
				mf:   "ci-quick: export GOFLAGS := -short\n$(eval ci-quick: test)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (evaluated template prerequisite edge missed)", tc.name)
			}
		}

		// Unused define blocks and unrelated evaluated edges must remain accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "unused_define_with_goflags_and_edge_ignored",
				mf:   "define QUICK\nci-quick: export GOFLAGS := -short\nci-quick: test\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "parameterized_evaluated_define_wires_unrelated_targets",
				mf:   "ci-quick: export GOFLAGS := -short\ndefine WIRE\n$(1): $(2)\nendef\n$(eval $(call WIRE,ci-lint,lint))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS on test", tc.name)
			}
		}
	})

	t.Run("arithmetic_eval_not_treated_as_subshell", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "trap_inline_arith_clears_status",
				script: "trap 'status=$?; (( status = 0 )) || true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_inline_arith_compound_and_clears_status",
				script: "trap 'status=$?; (( status > 0 && (status = 0) )) || true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_arith_clears_status",
				script: "cleanup() {\n  status=$?\n  (( status = 0 )) || true\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_arith_increment_mutates_status",
				script: "cleanup() {\n  status=$?\n  (( status++ )) || true\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_arith_mutates_tracked_action_var",
				script: "action=echo\n(( action = 0 )) || true\n\"$action\" hi\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (arithmetic mutation treated as subshell)", tc.name)
			}
		}

		// Real single-paren subshell `( exec true )` does not abort the parent shell.
		ok, err := activeShellHasMatchingGoTest("( exec true )\ngo test -race -cover -count=1 -timeout=25m ./...\n", pred)
		if err != nil || !ok {
			t.Fatalf("real subshell falsely rejected: ok=%v err=%v", ok, err)
		}
	})

	t.Run("balanced_make_target_splitting_addprefix_and_filter_out", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "addprefix_bin_rule_after_test_does_not_override_test",
				mf:   "TOOLS := foo bar\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addprefix bin/,$(TOOLS)):\n\t@echo build\n",
			},
			{
				name: "addsuffix_rule_after_test_does_not_override_test",
				mf:   "SRCS := a b\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addsuffix .o,$(SRCS)):\n\t@echo compile\n",
			},
			{
				name: "filter_out_test_rule_after_test_does_not_override_test",
				mf:   "TARGETS := test lint\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test, $(TARGETS)):\n\t@echo other\n",
			},
			{
				name: "override_filter_out_non_test_rule_after_test_accepted",
				mf:   "override B := a lint vet\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out a, $(B)):\n\t@echo tool\n",
			},
		} {
			got, ok := makefileTargetRecipeLines(tc.mf, "test")
			if !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected intact race test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}

		// Non-override `filter-out a, $(B)` CAN override `test` via `make B=test test`,
		// and `$(addprefix te,$(SUFFIX)):` CAN override `test` via `make SUFFIX=st test`.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "cli_overridable_filter_out_can_override_test",
				mf:   "B := a lint\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out a, $(B)):\n\t@echo override\n",
			},
			{
				name: "addprefix_matching_test_prefix_can_override_test",
				mf:   "SUFFIX := st\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addprefix te,$(SUFFIX)):\n\t@echo override\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		// Target-specific GOFLAGS on `$(addprefix bin/,$(TOOLS)):` does not affect `test`.
		mfAddprefixGOFLAGS := "TOOLS := foo bar\n$(addprefix bin/,$(TOOLS)): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfAddprefixGOFLAGS, "test") {
			t.Fatal("$(addprefix bin/,$(TOOLS)): export GOFLAGS falsely rejected test")
		}
	})

	t.Run("define_qmark_first_body_kept_second_ignored", func(t *testing.T) {
		mfFirstQmark := "define TEST_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(TEST_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfFirstQmark, "test") {
			t.Fatal("first `define TEST_ENV ?=` body was dropped at endef")
		}

		mfFirstQmarkOverride := "define EXTRA ?=\ntest:\n\t@echo SKIP\nendef\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(eval $(EXTRA))\n"
		if got, _ := makefileTargetRecipeLines(mfFirstQmarkOverride, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
			t.Fatalf("first `define EXTRA ?=` override body was dropped at endef: got=%v", got)
		}

		// A second `define TEST_ENV ?=` after an unconditional prior definition is ignored.
		mfSecondQmarkIgnored := "define TEST_ENV\nSAFE := 1\nendef\ndefine TEST_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(TEST_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfSecondQmarkIgnored, "test") {
			t.Fatal("second `define TEST_ENV ?=` after unconditional define falsely triggered GOFLAGS")
		}

		mfDoubleQmarkIgnored := "define TEST_ENV ?=\nSAFE := 1\nendef\ndefine TEST_ENV ?=\nexport GOFLAGS := -short\nendef\n$(eval $(TEST_ENV))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfDoubleQmarkIgnored, "test") {
			t.Fatal("second `define TEST_ENV ?=` after prior unconditional `define TEST_ENV ?=` falsely triggered GOFLAGS")
		}
	})

	t.Run("exit_trap_cd_after_status_capture_allowed", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "inline_exit_trap_cd_after_status_capture",
				script: "trap 'status=$?; cd /tmp; rm -rf \"$WORKDIR\"; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_exit_trap_cd_after_status_capture",
				script: "cleanup() {\n  status=$?\n  cd /tmp\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "inline_exit_trap_calls_cd_helper_after_status_capture",
				script: "cleanup_dir() { cd /tmp; }\ntrap 'status=$?; cleanup_dir; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid status-preserving EXIT trap with cd: ok=%v err=%v", tc.name, ok, err)
			}
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "inline_exit_trap_cd_before_status_capture_rejected",
				script: "trap 'cd /tmp; status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_exit_trap_cd_before_status_capture_rejected",
				script: "cleanup() {\n  cd /tmp\n  status=$?\n  exit \"$status\"\n}\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cd_helper_called_directly_before_go_test_rejected",
				script: "cleanup() {\n  status=$?\n  cd /tmp\n  exit \"$status\"\n}\ncleanup\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "err_trap_doing_cd_rejected",
				script: "trap 'cd /tmp' ERR\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}
	})

	t.Run("freeze_preserves_builtin_func_conditions_and_call_arg_double_dollar", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "frozen_if_with_truthy_var_sets_goflags",
				mf:   "USE_SHORT := 1\nCURRENT = $(if $(USE_SHORT),export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_or_branch_sets_goflags",
				mf:   "CURRENT = $(or $(EMPTY),export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_and_branch_sets_goflags",
				mf:   "USE_SHORT := 1\nCURRENT = $(and $(USE_SHORT),export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_filter_branch_sets_goflags",
				mf:   "CURRENT = $(filter -short,export GOFLAGS := -short)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_call_arg_double_dollar_late_ref",
				mf:   "make_flags = $(1)\nSAVED := $(call make_flags,$$(LATE))\nLATE = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_indirect_computed_profile_qmark_sets_goflags",
				mf:   "PROFILE ?= P00\ndefine P00_FLAGS\nSAFE := 1\nendef\ndefine P01_FLAGS\nexport GOFLAGS := -short\nendef\nCUR = $($(PROFILE)_FLAGS)\nSAVED := $(CUR)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if !makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s failed open (expected GOFLAGS detection)", tc.name)
			}
		}

		// Indirect 40-profile freeze (`CUR = $($(PROFILE)_FLAGS)` -> `SAVED := $(CUR)`)
		// must deterministically fail closed via freezeOverflow.
		var sbIndirect40 strings.Builder
		sbIndirect40.WriteString("PROFILE ?= P00\n")
		for i := range 39 {
			fmt.Fprintf(&sbIndirect40, "define P%02d_FLAGS\nSAFE_%02d := 1\nendef\n", i, i)
		}
		sbIndirect40.WriteString("define P39_FLAGS\nexport GOFLAGS := -short\nendef\n")
		sbIndirect40.WriteString("CUR = $($(PROFILE)_FLAGS)\nSAVED := $(CUR)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n")
		mfIndirect40 := sbIndirect40.String()
		for iter := range 16 {
			if !makefileSetsGOFLAGSForTarget(mfIndirect40, "test") {
				t.Fatalf("iter %d: indirect 40-profile freeze failed open", iter)
			}
		}

		// Negative checks: override-empty `$(if ...)` false branch and stale empty var in `$(call ...)` remain accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "override_empty_if_condition_skips_then_branch",
				mf:   "override USE_SHORT :=\nCURRENT = $(if $(USE_SHORT),export GOFLAGS := -short,SAFE := 1)\nSAVED := $(CURRENT)\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "frozen_call_with_empty_single_dollar_arg_drops_stale_ref",
				mf:   "make_flags = $(1)\nLATE =\nSAVED := $(call make_flags,$(LATE))\nLATE = test: export GOFLAGS := -short\n$(eval $(SAVED))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if makefileSetsGOFLAGSForTarget(tc.mf, "test") {
				t.Fatalf("%s falsely reported GOFLAGS", tc.name)
			}
		}
	})

	t.Run("concatenated_make_func_tokens_and_dynamic_affixes_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "concatenated_addprefix_and_var_overrides_test",
				mf:   "A :=\nX := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addprefix bin/,$(A))$(X):\n\t@echo OVERRIDDEN_SKIP\n",
			},
			{
				name: "concatenated_filter_out_and_var_overrides_test",
				mf:   "A :=\nX := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(filter-out test,$(A))$(X):\n\t@echo OVERRIDDEN_SKIP\n",
			},
			{
				name: "addsuffix_with_var_in_affix_overrides_test",
				mf:   "SEP := x\nTOOLS := foo\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n$(addsuffix $(SEP).o,$(TOOLS)):\n\t@echo OVERRIDDEN_SKIP\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open (expected override rejection): got=%v", tc.name, got)
			}
		}

		mfAddprefixVarGOFLAGS := "SEP := x\nTOOLS := foo\n$(addprefix bin/$(SEP),$(TOOLS)): export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfAddprefixVarGOFLAGS, "test") {
			t.Fatal("$(addprefix bin/$(SEP),$(TOOLS)): export GOFLAGS failed open")
		}
	})

	t.Run("synthesized_double_colon_before_test_and_benign_eval_before_test", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "call_arg_synthesizes_double_colon_before_test",
				mf:   "define EXTRA\ntest:$(1)\n\t@echo EXTRA_ONLY\nendef\n$(eval $(call EXTRA,:))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "subst_synthesizes_double_colon_before_test",
				mf:   "$(eval $(subst X,:,testXX ; @echo EXTRA_ONLY))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "var_expansion_synthesizes_double_colon_before_test",
				mf:   "C := :\n$(eval test$(C)$(C) ; @echo EXTRA_ONLY)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if got, _ := makefileTargetRecipeLines(tc.mf, "test"); makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s failed open on synthesized :: before single-colon test: got=%v", tc.name, got)
			}
		}

		// Benign `$(eval ...)` calls before `test:` must stay accepted.
		for _, tc := range []struct {
			name string
			mf   string
		}{
			{
				name: "benign_eval_var_assign_before_test",
				mf:   "$(eval OTHER := 1)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_eval_unrelated_rule_before_test",
				mf:   "$(eval lint: ; @echo ok)\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name: "benign_eval_call_logger_before_test",
				mf:   "LOG = $(info $(1))\n$(eval $(call LOG,hello))\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			if got, ok := makefileTargetRecipeLines(tc.mf, "test"); !ok || !makefileRecipesHaveMatchingGoTest(got, isMakefileTestGoTest) {
				t.Fatalf("%s falsely rejected intact test recipe: ok=%v got=%v", tc.name, ok, got)
			}
		}
	})

	t.Run("eval_unconditional_phony_skips_implicit_pattern", func(t *testing.T) {
		mfUncondEvalPhony := "$(eval .PHONY: collector-check)\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if makefileSetsGOFLAGSForTarget(mfUncondEvalPhony, "test") {
			t.Fatal("unconditional $(eval .PHONY: collector-check) falsely triggered implicit collector-%: test")
		}

		// Conditional `ifeq`-guarded `$(eval .PHONY: ...)` must NOT exempt `collector-check`.
		mfCondEvalPhony := "ifeq ($(OS),linux)\n$(eval .PHONY: collector-check)\nendif\ncollector-%: test\n\t@echo implicit\ncollector-check: export GOFLAGS := -short\ntest:\n\t$(GOTEST) -race -cover -count=1 -timeout=25m ./...\n"
		if !makefileSetsGOFLAGSForTarget(mfCondEvalPhony, "test") {
			t.Fatal("conditional $(eval .PHONY: collector-check) failed open")
		}
	})

	t.Run("local_wrapper_builtins_trap_raw_provenance_expansion_mutations_and_partial_quoting", func(t *testing.T) {
		pred := isMakefileTestGoTest
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "local_cmd_builtin_exit_zero_rejected",
				script: "run_go() { local cmd=builtin; \"$cmd\" exit 0; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_command_exec_true_rejected",
				script: "run_go() { local cmd=command; \"$cmd\" exec true; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "local_cmd_command_dot_source_rejected",
				script: "run_go() { local cmd=command; \"$cmd\" . ./ci-setup.sh; }\nrun_go\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "top_level_var_builtin_exit_zero_rejected",
				script: "cmd=builtin\n\"$cmd\" exit 0\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_arg_installs_double_quoted_trap_rejected",
				script: "install_trap() { trap \"status=$?; exit \\\"\\$status\\\"\" EXIT; }\ninstall_trap \"/tmp/work\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_shift_installs_double_quoted_trap_rejected",
				script: "install_trap() { shift; trap \"status=$?; exit \\\"\\$status\\\"\" EXIT; }\ninstall_trap dummy\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_forwarded_signal_installs_double_quoted_trap_rejected",
				script: "install_trap() { trap \"status=$?; exit \\\"\\$status\\\"\" \"$1\"; }\ninstall_trap EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "positional_forwarder_runs_double_quoted_trap_rejected",
				script: "run() { \"$@\"; }\nrun trap \"status=$?; exit \\\"\\$status\\\"\" EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_arith_expansion_arg_mutates_status_rejected",
				script: "trap 'status=$?; : $((status = 0)); exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "cleanup_func_arith_expansion_arg_mutates_status_rejected",
				script: "cleanup() { status=$?; echo $((status = 0)) >/dev/null; exit \"$status\"; }\ntrap cleanup EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "trap_arith_expansion_inside_explicit_path_mutates_status_rejected",
				script: "trap 'status=$?; \"$((status = 0))/bin/true\" 2>/dev/null || true; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "param_default_assign_inside_explicit_path_mutates_cmd_rejected",
				script: "\"${cmd:=exec}/../../bin/true\" 2>/dev/null || true\n\"$cmd\" true\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "partially_quoted_double_empty_dollar1_splits_rejected",
				script: "finish() { exec true; }\nrun() { \"\"$1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "partially_quoted_single_empty_dollar1_splits_rejected",
				script: "finish() { exec true; }\nrun() { ''$1; }\nrun \"finish now\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar2_arg_splits_after_builtin_rejected",
				script: "run_wrapper() { \"$1\" $2; }\nrun_wrapper builtin \"exit 0\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "unquoted_dollar_at_arg_splits_after_command_rejected",
				script: "run_wrapper() { \"$1\" $@; }\nrun_wrapper command \"exec true\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil {
				t.Fatalf("%s unexpected error: %v", tc.name, err)
			}
			if ok {
				t.Fatalf("%s failed open (expected rejection)", tc.name)
			}
		}

		// Valid counterparts must remain accepted.
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "helper_with_arg_single_quoted_trap_accepted",
				script: "install_trap() { trap 'status=$?; rm -rf \"'\"$1\"'\"; exit \"$status\"' EXIT; }\ninstall_trap /tmp/x\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "helper_with_forwarded_signal_escaped_trap_accepted",
				script: "install_trap() { trap \"status=\\$?; exit \\\"\\$status\\\"\" \"$1\"; }\ninstall_trap EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "positional_forwarder_single_quoted_trap_accepted",
				script: "run() { \"$@\"; }\nrun trap 'status=$?; exit \"$status\"' EXIT\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "quoted_dollar2_arg_does_not_split_accepted",
				script: "run_wrapper() { \"$1\" \"$2\"; }\nrun_wrapper echo \"hello world\"\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
			{
				name:   "explicit_path_without_param_assign_still_accepted",
				script: "\"$GOROOT/bin/go\" version\n\"${RUNNER_TEMP}/helm\" version\ngo test -race -cover -count=1 -timeout=25m ./...\n",
			},
		} {
			ok, err := activeShellHasMatchingGoTest(tc.script, pred)
			if err != nil || !ok {
				t.Fatalf("%s falsely rejected valid shell pattern: ok=%v err=%v", tc.name, ok, err)
			}
		}
	})
}
