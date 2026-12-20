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
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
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
	if strings.Contains(string(wf), "go-version-file") {
		t.Error("release.yml must pin go-version instead of resolving the go.mod minimum")
	}
	want := pinnedGoRelease(t)

	// Every actions/setup-go step in every workflow sets up the intended Go
	// release: release workflows pin go-version explicitly, while CI
	// workflows use go-version-file: go.mod (no GOTOOLCHAIN override) followed
	// by an explicit Verify Go toolchain check.
	for _, problem := range checkWorkflowGoPins(readWorkflows(t, os.DirFS(testsupport.RepoRoot(t))), want) {
		t.Error(problem)
	}

	// The toolchain line in go.mod names that release too, so local builds and
	// the workflows that set up Go from go-version-file: go.mod use it. The go
	// line stays the minimum for modules that require this one, which ignore
	// the toolchain line.
	if toolchain := testsupport.FirstCapture(`(?m)^toolchain go(\S+)$`, testsupport.ReadRepoText(t, "go.mod")); toolchain != want {
		t.Errorf("go.mod toolchain = %q, example/Dockerfile builder = %q, want the same patched release", toolchain, want)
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

// TestCheckWorkflowGoPinsRejectsLaggingSetups breaks the checked-in workflows
// in the ways a Go bump can leave one behind, and requires checkWorkflowGoPins
// to report each.
func TestCheckWorkflowGoPinsRejectsLaggingSetups(t *testing.T) {
	want := pinnedGoRelease(t)
	repo := os.DirFS(testsupport.RepoRoot(t))
	base := readWorkflows(t, repo)
	if problems := checkWorkflowGoPins(base, want); len(problems) != 0 {
		t.Fatalf("checked-in workflows: %q", problems)
	}

	// lagging is the go.mod minimum, which a step that stops pinning falls
	// back to.
	const lagging = "1.26.0"
	laggingWorkflow := "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7\n        with:\n          go-version: '" + lagging + "'\n"
	const (
		ciWorkflow      = ".github/workflows/ci.yml"
		benchFuzz       = ".github/workflows/bench-fuzz.yml"
		liveIntegration = ".github/workflows/live-integration.yml"
		testbenchParity = ".github/workflows/testbench-parity.yml"
		contribVerify   = ".github/workflows/contrib-verify.yml"
		releaseWorkflow = ".github/workflows/release.yml"
		prepareRelease  = ".github/workflows/prepare-release.yml"
	)

	setGoVersion := func(job, version string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return mutateWorkflowSetupGoStep(t, s, job, func(t *testing.T, step *yaml.Node) {
				with := yamlEnsureMapKey(step, "with")
				yamlDeleteMapKey(with, "go-version-file")
				yamlSetMapScalarChecked(t, with, "go-version", "!!str", version)
			})
		}
	}
	useGoVersionFile := func(job, file string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return mutateWorkflowSetupGoStep(t, s, job, func(t *testing.T, step *yaml.Node) {
				with := yamlEnsureMapKey(step, "with")
				yamlDeleteMapKey(with, "go-version")
				yamlSetMapScalarChecked(t, with, "go-version-file", "!!str", file)
			})
		}
	}
	dropSetupGo := func(job string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return deleteWorkflowSetupGoStep(t, s, job)
		}
	}
	makeSetupGoConditional := func(job, cond string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return mutateWorkflowSetupGoStep(t, s, job, func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", cond)
			})
		}
	}
	dropVerifyGo := func(job string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return mutateCIJobYAML(t, s, job, func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, job, isVerifyGoStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			})
		}
	}
	weakenVerifyGo := func(job string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return mutateCIJobYAML(t, s, job, func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, job, isVerifyGoStepNode)
				yamlSetStepRun(t, step, "go version\n")
			})
		}
	}
	makeVerifyGoConditional := func(job, cond string) func(t *testing.T, s string) string {
		return func(t *testing.T, s string) string {
			t.Helper()
			return mutateCIJobYAML(t, s, job, func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, job, isVerifyGoStepNode)
				yamlSetMapScalarChecked(t, step, "if", "!!str", cond)
			})
		}
	}

	for _, tc := range []struct {
		name    string
		path    string
		mutate  func(t *testing.T, s string) string // nil deletes the workflow
		wantErr string
	}{
		{
			name:    "release.yml lags the bump",
			path:    releaseWorkflow,
			mutate:  setGoVersion("release", lagging),
			wantErr: releaseWorkflow + ` job "release" sets up Go "` + lagging + `"`,
		},
		{
			name:    "prepare-release.yml uses go-version-file instead of pinning",
			path:    prepareRelease,
			mutate:  useGoVersionFile("prepare", "go.mod"),
			wantErr: prepareRelease + ` job "prepare" has an actions/setup-go step with go-version-file "go.mod"`,
		},
		{
			name:    "release.yml uses go-version-file instead of pinning",
			path:    releaseWorkflow,
			mutate:  useGoVersionFile("release", "go.mod"),
			wantErr: releaseWorkflow + ` job "release" has an actions/setup-go step with go-version-file "go.mod"`,
		},
		{
			name: "release.yml sets both go-version and go-version-file",
			path: releaseWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateWorkflowSetupGoStep(t, s, "release", func(t *testing.T, step *yaml.Node) {
					with := yamlEnsureMapKey(step, "with")
					yamlSetMapScalarChecked(t, with, "go-version-file", "!!str", "go.mod")
				})
			},
			wantErr: releaseWorkflow + ` job "release" has an actions/setup-go step with go-version-file "go.mod"`,
		},
		{
			name: "release.yml adds extra setup-go step with go-version-file",
			path: releaseWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "release", func(t *testing.T, jobNode *yaml.Node) {
					steps := yamlMustMapValue(t, jobNode, "steps")
					withNode := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(withNode, "go-version-file", "!!str", "go.mod")
					extra := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(extra, "uses", "!!str", "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0")
					yamlSetMapValue(extra, "with", withNode)
					steps.Content = append(steps.Content, extra)
				})
			},
			wantErr: releaseWorkflow + ` job "release" has an actions/setup-go step with go-version-file "go.mod"`,
		},
		{
			name:    "release.yml drops its setup-go step",
			path:    releaseWorkflow,
			mutate:  dropSetupGo("release"),
			wantErr: releaseWorkflow + ` job "release" has no unconditional actions/setup-go step pinning go-version`,
		},
		{
			name:    "release.yml makes setup-go conditional",
			path:    releaseWorkflow,
			mutate:  makeSetupGoConditional("release", "github.event_name == 'workflow_dispatch'"),
			wantErr: releaseWorkflow + ` job "release" only pins go-version in a conditional actions/setup-go step`,
		},
		{
			name:    "testbench-parity.yml reverts to hardcoded go-version",
			path:    testbenchParity,
			mutate:  setGoVersion("testbench-parity", want),
			wantErr: testbenchParity + ` job "testbench-parity" sets up Go "` + want + `" via go-version, want go-version-file: go.mod`,
		},
		{
			name:    "one contrib-verify.yml job reverts to hardcoded go-version",
			path:    contribVerify,
			mutate:  setGoVersion("verify-contrib-gates", want),
			wantErr: contribVerify + ` job "verify-contrib-gates" sets up Go "` + want + `" via go-version, want go-version-file: go.mod`,
		},
		{
			name:    "ci.yml build-core reverts to hardcoded go-version",
			path:    ciWorkflow,
			mutate:  setGoVersion(ciBuildCoreJob, want),
			wantErr: ciWorkflow + ` job "build-core" sets up Go "` + want + `" via go-version, want go-version-file: go.mod`,
		},
		{
			name:    "bench-fuzz.yml bench reverts to hardcoded go-version",
			path:    benchFuzz,
			mutate:  setGoVersion("bench", want),
			wantErr: benchFuzz + ` job "bench" sets up Go "` + want + `" via go-version, want go-version-file: go.mod`,
		},
		{
			name:    "testbench-parity.yml reads tools/go.mod instead of root go.mod",
			path:    testbenchParity,
			mutate:  useGoVersionFile("testbench-parity", "tools/go.mod"),
			wantErr: testbenchParity + ` job "testbench-parity" has an actions/setup-go step without go-version-file: go.mod`,
		},
		{
			name:    "testbench-parity.yml drops its setup-go step",
			path:    testbenchParity,
			mutate:  dropSetupGo("testbench-parity"),
			wantErr: testbenchParity + ` job "testbench-parity" has no unconditional actions/setup-go step using go-version-file: go.mod`,
		},
		{
			name:    "ci.yml terraform-apply drops its setup-go step",
			path:    ciWorkflow,
			mutate:  dropSetupGo("terraform-apply"),
			wantErr: ciWorkflow + ` job "terraform-apply" has no unconditional actions/setup-go step using go-version-file: go.mod`,
		},
		{
			name:    "ci.yml cross-os drops its setup-go step",
			path:    ciWorkflow,
			mutate:  dropSetupGo("cross-os"),
			wantErr: ciWorkflow + ` job "cross-os" has no unconditional actions/setup-go step using go-version-file: go.mod`,
		},
		{
			name:    "testbench-parity.yml makes setup-go conditional",
			path:    testbenchParity,
			mutate:  makeSetupGoConditional("testbench-parity", "github.event_name == 'push'"),
			wantErr: testbenchParity + ` job "testbench-parity" only sets go-version-file in a conditional actions/setup-go step`,
		},
		{
			name:    "ci.yml build-core makes setup-go conditional",
			path:    ciWorkflow,
			mutate:  makeSetupGoConditional(ciBuildCoreJob, "github.event_name == 'push'"),
			wantErr: ciWorkflow + ` job "build-core" only sets go-version-file in a conditional actions/setup-go step`,
		},
		{
			name:    "bench-fuzz.yml bench makes setup-go conditional while go test is unconditional",
			path:    benchFuzz,
			mutate:  makeSetupGoConditional("bench", "github.event_name == 'push'"),
			wantErr: benchFuzz + ` job "bench" only sets go-version-file in a conditional actions/setup-go step`,
		},
		{
			name:    "ci.yml build-core drops Verify Go toolchain step",
			path:    ciWorkflow,
			mutate:  dropVerifyGo(ciBuildCoreJob),
			wantErr: ciWorkflow + ` job "build-core" must run unconditional Verify Go toolchain`,
		},
		{
			name:    "testbench-parity.yml weakens Verify Go toolchain step",
			path:    testbenchParity,
			mutate:  weakenVerifyGo("testbench-parity"),
			wantErr: testbenchParity + ` job "testbench-parity" Verify Go toolchain script mismatch`,
		},
		{
			name:    "contrib-verify.yml makes Verify Go toolchain conditional",
			path:    contribVerify,
			mutate:  makeVerifyGoConditional("verify-contrib-gates", "false"),
			wantErr: contribVerify + ` job "verify-contrib-gates" must run unconditional Verify Go toolchain`,
		},
		{
			name:    "bench-fuzz.yml fuzz drops Verify Go toolchain step",
			path:    benchFuzz,
			mutate:  dropVerifyGo("fuzz"),
			wantErr: benchFuzz + ` job "fuzz" must run unconditional Verify Go toolchain`,
		},
		{
			name: "testbench-parity.yml sets step GOTOOLCHAIN=go1.27.5 on setup-go",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateWorkflowSetupGoStep(t, s, "testbench-parity", func(t *testing.T, step *yaml.Node) {
					yamlSetEnvVarChecked(t, step, "GOTOOLCHAIN", "go1.27.5")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" sets GOTOOLCHAIN="go1.27.5" with go-version-file`,
		},
		{
			name: "testbench-parity.yml sets continue-on-error on Verify Go toolchain",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "testbench-parity", isVerifyGoStepNode)
					yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" must run unconditional Verify Go toolchain`,
		},
		{
			name: "testbench-parity.yml sets shell sh on Verify Go toolchain",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "testbench-parity", isVerifyGoStepNode)
					yamlSetMapScalarChecked(t, step, "shell", "!!str", "sh")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" Verify Go toolchain step shell = "sh", want bash`,
		},
		{
			name: "testbench-parity.yml sets env GOTOOLCHAIN on Verify Go toolchain",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "testbench-parity", isVerifyGoStepNode)
					yamlSetEnvVarChecked(t, step, "GOTOOLCHAIN", "go1.27.5")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" Verify Go toolchain step cannot set working-directory or env`,
		},
		{
			name: "testbench-parity.yml sets non-GOTOOLCHAIN env on Verify Go toolchain",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "testbench-parity", isVerifyGoStepNode)
					yamlSetEnvVarChecked(t, step, "CI_DEBUG", "1")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" Verify Go toolchain step cannot set working-directory or env`,
		},
		{
			name: "testbench-parity.yml sets working-directory on Verify Go toolchain",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "testbench-parity", isVerifyGoStepNode)
					yamlSetMapScalarChecked(t, step, "working-directory", "!!str", "tools")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" Verify Go toolchain step cannot set working-directory or env`,
		},
		{
			name: "testbench-parity.yml inserts step between setup-go and Verify Go toolchain",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					steps, _, idx := yamlFindJobStep(t, jobNode, "testbench-parity", isSetupGoStepNode)
					interloper := &yaml.Node{Kind: yaml.MappingNode}
					yamlSetMapScalar(interloper, "name", "!!str", "Interloper")
					yamlSetMapScalar(interloper, "run", "!!str", "echo ok")
					steps.Content = slices.Insert(steps.Content, idx+1, interloper)
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" must run unconditional Verify Go toolchain immediately after actions/setup-go`,
		},
		{
			name: "ci.yml build-checks sets GOTOOLCHAIN=auto",
			path: ciWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, ciBuildChecksJob, func(t *testing.T, jobNode *yaml.Node) {
					yamlSetEnvVarChecked(t, jobNode, "GOTOOLCHAIN", "auto")
				})
			},
			wantErr: ciWorkflow + ` job "build-checks" sets GOTOOLCHAIN="auto" with go-version-file`,
		},
		{
			name: "ci.yml build-core sets step env GOTOOLCHAIN on non-setup-go Test step",
			path: ciWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, ciBuildCoreJob, func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, ciBuildCoreJob, isBuildCoreRaceStepNode)
					yamlSetEnvVarChecked(t, step, "GOTOOLCHAIN", "local")
				})
			},
			wantErr: ciWorkflow + ` job "build-core" step "Test" sets GOTOOLCHAIN="local"`,
		},
		{
			name: "bench-fuzz.yml bench sets lowercase step env gotoolchain on Run microbenchmarks step",
			path: benchFuzz,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", func(n *yaml.Node) bool {
						name, ok := yamlMapLookup(n, "name")
						return ok && name != nil && strings.TrimSpace(name.Value) == "Run microbenchmarks"
					})
					yamlSetEnvVarChecked(t, step, "gotoolchain", "go1.26.0")
				})
			},
			wantErr: benchFuzz + ` job "bench" step "Run microbenchmarks" sets GOTOOLCHAIN="go1.26.0"`,
		},
		{
			name: "testbench-parity.yml sets step env GOTOOLCHAIN on Run non-race testbench suite step",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "testbench-parity", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "testbench-parity", func(n *yaml.Node) bool {
						name, ok := yamlMapLookup(n, "name")
						return ok && name != nil && strings.TrimSpace(name.Value) == "Run non-race testbench suite"
					})
					yamlSetEnvVarChecked(t, step, "GOTOOLCHAIN", "auto")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" step "Run non-race testbench suite" sets GOTOOLCHAIN="auto"`,
		},
		{
			name: "testbench-parity.yml sets workflow defaults.run.working-directory",
			path: testbenchParity,
			mutate: func(t *testing.T, s string) string {
				return mutateWorkflowRootYAML(t, s, func(t *testing.T, root *yaml.Node) {
					yamlSetJobDefaultRunScalarChecked(t, root, "working-directory", "!!str", "tools")
				})
			},
			wantErr: testbenchParity + ` job "testbench-parity" Verify Go toolchain step inherits non-root workflow defaults.run.working-directory "tools"`,
		},
		{
			name: "ci.yml sets workflow defaults.run.working-directory",
			path: ciWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateWorkflowRootYAML(t, s, func(t *testing.T, root *yaml.Node) {
					yamlSetJobDefaultRunScalarChecked(t, root, "working-directory", "!!str", "example")
				})
			},
			wantErr: ciWorkflow + ` job "build-core" Verify Go toolchain step inherits non-root workflow defaults.run.working-directory "example"`,
		},
		{
			name: "bench-fuzz.yml sets job defaults.run.working-directory on bench",
			path: benchFuzz,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "bench", func(t *testing.T, jobNode *yaml.Node) {
					yamlSetJobDefaultRunScalarChecked(t, jobNode, "working-directory", "!!str", "tools")
				})
			},
			wantErr: benchFuzz + ` job "bench" Verify Go toolchain step inherits non-root job defaults.run.working-directory "tools"`,
		},
		{
			name: "contrib-verify.yml sets job defaults.run.working-directory on verify-contrib-gates",
			path: contribVerify,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "verify-contrib-gates", func(t *testing.T, jobNode *yaml.Node) {
					yamlSetJobDefaultRunScalarChecked(t, jobNode, "working-directory", "!!str", "tools")
				})
			},
			wantErr: contribVerify + ` job "verify-contrib-gates" Verify Go toolchain step inherits non-root job defaults.run.working-directory "tools"`,
		},
		{
			name: "ci.yml sets step env GOTOOLCHAIN on unnamed checkout step",
			path: ciWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, ciBuildCoreJob, func(t *testing.T, jobNode *yaml.Node) {
					steps := yamlMustMapValue(t, jobNode, "steps")
					yamlSetEnvVarChecked(t, steps.Content[0], "GOTOOLCHAIN", "local")
				})
			},
			wantErr: ciWorkflow + ` job "build-core" step "step[0]" sets GOTOOLCHAIN="local"`,
		},
		{
			name: "ci.yml non-Go job sets job env GOTOOLCHAIN",
			path: ciWorkflow,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "terraform", func(t *testing.T, jobNode *yaml.Node) {
					yamlSetEnvVarChecked(t, jobNode, "GOTOOLCHAIN", "local")
				})
			},
			wantErr: ciWorkflow + ` job "terraform" sets GOTOOLCHAIN="local"`,
		},
		{
			name:    "live-integration.yml reads another go.mod",
			path:    liveIntegration,
			mutate:  useGoVersionFile("live-integration", "tools/go.mod"),
			wantErr: `live-integration.yml job "live-integration" has an actions/setup-go step with neither go-version`,
		},
		{
			name:    "live-integration.yml reads absolute /go.mod",
			path:    liveIntegration,
			mutate:  useGoVersionFile("live-integration", "/go.mod"),
			wantErr: `live-integration.yml job "live-integration" has an actions/setup-go step with neither go-version`,
		},
		{
			name:    "live-integration.yml reads parent ../go.mod",
			path:    liveIntegration,
			mutate:  useGoVersionFile("live-integration", "../go.mod"),
			wantErr: `live-integration.yml job "live-integration" has an actions/setup-go step with neither go-version`,
		},
		{
			name:    "live-integration.yml reads trailing-slash go.mod/",
			path:    liveIntegration,
			mutate:  useGoVersionFile("live-integration", "go.mod/"),
			wantErr: `live-integration.yml job "live-integration" has an actions/setup-go step with neither go-version`,
		},
		{
			name: "live-integration.yml sets workflow GOTOOLCHAIN=local with go-version-file",
			path: liveIntegration,
			mutate: func(t *testing.T, s string) string {
				return mutateWorkflowRootYAML(t, s, func(t *testing.T, root *yaml.Node) {
					yamlSetEnvVarChecked(t, root, "GOTOOLCHAIN", "local")
				})
			},
			wantErr: `live-integration.yml job "live-integration" sets GOTOOLCHAIN="local" with go-version-file`,
		},
		{
			name: "live-integration.yml sets job GOTOOLCHAIN=local with go-version-file",
			path: liveIntegration,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "live-integration", func(t *testing.T, jobNode *yaml.Node) {
					yamlSetEnvVarChecked(t, jobNode, "GOTOOLCHAIN", "local")
				})
			},
			wantErr: `live-integration.yml job "live-integration" sets GOTOOLCHAIN="local" with go-version-file`,
		},
		{
			name: "live-integration.yml sets step GOTOOLCHAIN=local with go-version-file",
			path: liveIntegration,
			mutate: func(t *testing.T, s string) string {
				return mutateWorkflowSetupGoStep(t, s, "live-integration", func(t *testing.T, step *yaml.Node) {
					yamlSetEnvVarChecked(t, step, "GOTOOLCHAIN", "local")
				})
			},
			wantErr: `live-integration.yml job "live-integration" sets GOTOOLCHAIN="local" with go-version-file`,
		},
		{
			name: "bench-fuzz.yml sets job GOTOOLCHAIN=path with go-version-file",
			path: benchFuzz,
			mutate: func(t *testing.T, s string) string {
				return mutateCIJobYAML(t, s, "fuzz", func(t *testing.T, jobNode *yaml.Node) {
					yamlSetEnvVarChecked(t, jobNode, "GOTOOLCHAIN", "path")
				})
			},
			wantErr: `bench-fuzz.yml job "fuzz" sets GOTOOLCHAIN="path" with go-version-file`,
		},
		{
			name:    "a new workflow pins a lagging release",
			path:    ".github/workflows/new.yml",
			mutate:  func(*testing.T, string) string { return laggingWorkflow },
			wantErr: `new.yml job "build" sets up Go "` + lagging + `"`,
		},
		{
			name:    "testbench-parity.yml is deleted",
			path:    testbenchParity,
			wantErr: testbenchParity + " is missing",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workflows := maps.Clone(base)
			if tc.mutate == nil {
				delete(workflows, tc.path)
			} else if workflows[tc.path] = tc.mutate(t, base[tc.path]); workflows[tc.path] == base[tc.path] {
				t.Fatalf("mutating %s had no effect", tc.path)
			}
			problems := checkWorkflowGoPins(workflows, want)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantErr) }) {
				t.Fatalf("problems = %q, want one containing %q", problems, tc.wantErr)
			}
		})
	}

	t.Run("go-version-file accepts both go.mod and ./go.mod", func(t *testing.T) {
		for _, spelling := range []string{"go.mod", "./go.mod"} {
			t.Run(spelling, func(t *testing.T) {
				workflows := maps.Clone(base)
				workflows[".github/workflows/custom.yml"] = "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7\n        with:\n          go-version-file: " + spelling + "\n"
				if problems := checkWorkflowGoPins(workflows, want); len(problems) != 0 {
					t.Fatalf("go-version-file: %s reported problems = %q, want none", spelling, problems)
				}
			})
		}
		workflows := maps.Clone(base)
		workflows[liveIntegration] = useGoVersionFile("live-integration", "./go.mod")(t, base[liveIntegration])
		if problems := checkWorkflowGoPins(workflows, want); len(problems) != 0 {
			t.Fatalf("live-integration.yml with ./go.mod reported problems = %q, want none", problems)
		}
	})

	t.Run("root defaults.run.working-directory is accepted on Verify Go toolchain jobs", func(t *testing.T) {
		workflows := maps.Clone(base)
		workflows[testbenchParity] = mutateWorkflowRootYAML(t, base[testbenchParity], func(t *testing.T, root *yaml.Node) {
			yamlSetJobDefaultRunScalarChecked(t, root, "working-directory", "!!str", ".")
		})
		if problems := checkWorkflowGoPins(workflows, want); len(problems) != 0 {
			t.Fatalf("root defaults.run.working-directory reported problems = %q, want none", problems)
		}
	})

	t.Run("GOTOOLCHAIN=local is accepted with literal go-version or auto override", func(t *testing.T) {
		workflows := maps.Clone(base)
		workflows[releaseWorkflow] = mutateWorkflowRootYAML(t, base[releaseWorkflow], func(t *testing.T, root *yaml.Node) {
			yamlSetEnvVarChecked(t, root, "GOTOOLCHAIN", "local")
		})
		if problems := checkWorkflowGoPins(workflows, want); len(problems) != 0 {
			t.Fatalf("literal go-version with workflow GOTOOLCHAIN=local reported problems = %q, want none", problems)
		}

		for _, override := range []string{"auto", ""} {
			workflows := maps.Clone(base)
			withLocal := mutateWorkflowRootYAML(t, base[liveIntegration], func(t *testing.T, root *yaml.Node) {
				yamlSetEnvVarChecked(t, root, "GOTOOLCHAIN", "local")
			})
			workflows[liveIntegration] = mutateWorkflowSetupGoStep(t, withLocal, "live-integration", func(t *testing.T, step *yaml.Node) {
				yamlSetEnvVarChecked(t, step, "GOTOOLCHAIN", override)
			})
			if problems := checkWorkflowGoPins(workflows, want); len(problems) != 0 {
				t.Fatalf("step GOTOOLCHAIN=%q override reported problems = %q, want none", override, problems)
			}
		}
	})

	t.Run("mutations stay effective when step name, quoting, and blank lines change", func(t *testing.T) {
		reformatted := strings.ReplaceAll(base[testbenchParity], "name: Set up Go", "name: Install Go")
		reformatted = strings.ReplaceAll(reformatted, "go-version-file: go.mod", `go-version-file: "./go.mod"`)
		reformatted = strings.ReplaceAll(reformatted, "\n\n", "\n")
		if reformatted == base[testbenchParity] {
			t.Fatal("reformatting testbench-parity.yml had no effect")
		}
		workflows := maps.Clone(base)
		workflows[testbenchParity] = reformatted
		if problems := checkWorkflowGoPins(workflows, want); len(problems) != 0 {
			t.Fatalf("reformatted testbench-parity.yml reported problems = %q, want none", problems)
		}
		for _, tc := range []struct {
			name    string
			mutate  func(t *testing.T, s string) string
			wantErr string
		}{
			{
				name:    "hardcoded go-version",
				mutate:  setGoVersion("testbench-parity", want),
				wantErr: testbenchParity + ` job "testbench-parity" sets up Go "` + want + `" via go-version`,
			},
			{
				name:    "non-root go-version-file",
				mutate:  useGoVersionFile("testbench-parity", "tools/go.mod"),
				wantErr: testbenchParity + ` job "testbench-parity" has an actions/setup-go step without go-version-file: go.mod`,
			},
			{
				name:    "drop setup-go",
				mutate:  dropSetupGo("testbench-parity"),
				wantErr: testbenchParity + ` job "testbench-parity" has no unconditional actions/setup-go step using go-version-file: go.mod`,
			},
			{
				name:    "conditional setup-go",
				mutate:  makeSetupGoConditional("testbench-parity", "github.event_name == 'push'"),
				wantErr: testbenchParity + ` job "testbench-parity" only sets go-version-file in a conditional actions/setup-go step`,
			},
			{
				name:    "drop verify-go",
				mutate:  dropVerifyGo("testbench-parity"),
				wantErr: testbenchParity + ` job "testbench-parity" must run unconditional Verify Go toolchain`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mut := maps.Clone(workflows)
				mut[testbenchParity] = tc.mutate(t, reformatted)
				problems := checkWorkflowGoPins(mut, want)
				if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantErr) }) {
					t.Fatalf("problems = %q, want one containing %q", problems, tc.wantErr)
				}
			})
		}
	})

	t.Run("readWorkflows lists .yml and .yaml files only", func(t *testing.T) {
		fsys := fstest.MapFS{
			".github/workflows/added.yaml": &fstest.MapFile{Data: []byte(laggingWorkflow)},
			".github/workflows/notes.md":   &fstest.MapFile{Data: []byte(laggingWorkflow)},
		}
		for name, raw := range base {
			fsys[name] = &fstest.MapFile{Data: []byte(raw)}
		}
		workflows := readWorkflows(t, fsys)
		if got, wantLen := len(workflows), len(base)+1; got != wantLen {
			t.Fatalf("readWorkflows returned %d workflows, want %d (every checked-in workflow plus added.yaml)", got, wantLen)
		}
		wantErr := `added.yaml job "build" sets up Go "` + lagging + `"`
		if problems := checkWorkflowGoPins(workflows, want); !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, wantErr) }) {
			t.Fatalf("problems = %q, want one containing %q", problems, wantErr)
		}
	})
}

func isSetupGoStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	uses, ok := yamlMapLookup(step, "uses")
	return ok && uses != nil && strings.HasPrefix(uses.Value, "actions/setup-go@")
}

func isVerifyGoStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	name, ok := yamlMapLookup(step, "name")
	return ok && name != nil && strings.TrimSpace(name.Value) == verifyGoToolchainStepName
}

func yamlEnsureMapKey(parent *yaml.Node, key string) *yaml.Node {
	if existing, ok := yamlMapLookup(parent, key); ok {
		yamlDereferenceAlias(existing)
		return existing
	}
	m := &yaml.Node{Kind: yaml.MappingNode}
	yamlSetMapValue(parent, key, m)
	return m
}

func mutateWorkflowSetupGoStep(t *testing.T, rawYAML, jobName string, mutateStep func(t *testing.T, step *yaml.Node)) string {
	t.Helper()
	return mutateCIJobYAML(t, rawYAML, jobName, func(t *testing.T, jobNode *yaml.Node) {
		_, step, _ := yamlFindJobStep(t, jobNode, jobName, isSetupGoStepNode)
		mutateStep(t, step)
	})
}

func deleteWorkflowSetupGoStep(t *testing.T, rawYAML, jobName string) string {
	t.Helper()
	return mutateCIJobYAML(t, rawYAML, jobName, func(t *testing.T, jobNode *yaml.Node) {
		steps, _, idx := yamlFindJobStep(t, jobNode, jobName, isSetupGoStepNode)
		steps.Content = slices.Delete(steps.Content, idx, idx+1)
	})
}

func mutateWorkflowRootYAML(t *testing.T, rawYAML string, mutate func(t *testing.T, root *yaml.Node)) string {
	t.Helper()
	doc := parseWorkflowYAMLNode(t, rawYAML)
	if len(doc.Content) == 0 {
		t.Fatal("empty workflow YAML document")
	}
	before, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling baseline workflow: %v", err)
	}
	mutate(t, doc.Content[0])
	after, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling mutated workflow: %v", err)
	}
	if string(after) == string(before) {
		t.Fatal("mutateWorkflowRootYAML produced a no-op mutation")
	}
	return string(after)
}

func TestGoBuilderRelease(t *testing.T) {
	for _, tc := range []struct {
		name, dockerfile, want string
	}{
		{
			name:       "platform flag, digest and stage name",
			dockerfile: "ARG TARGETOS=linux\nFROM --platform=${TARGETOS}/${TARGETARCH} golang:1.28.1-bookworm@sha256:" + strings.Repeat("a", 64) + " AS builder\nFROM gcr.io/distroless/base-debian12:nonroot\n",
			want:       "1.28.1",
		},
		{
			name:       "comment naming another release is ignored",
			dockerfile: "# Built with golang:9.9.9-bookworm before.\nFROM docker.io/library/golang:1.28.1-alpine AS builder\n",
			want:       "1.28.1",
		},
		{
			name:       "registry port and non-golang stage containing golang substring",
			dockerfile: "FROM localhost:5000/golang:1.28.1-alpine AS builder\nFROM gcr.io/example/my-golang:latest AS runtime\n",
			want:       "1.28.1",
		},
		{
			name:       "backslash-continued FROM instruction",
			dockerfile: "FROM \\\n  --platform=${TARGETOS}/${TARGETARCH} \\\n  golang:1.28.1-bookworm AS builder\n",
			want:       "1.28.1",
		},
		{name: "no golang builder", dockerfile: "FROM gcr.io/distroless/base-debian12:nonroot\n"},
		{name: "floating minor tag", dockerfile: "FROM golang:1.28-bookworm AS builder\n"},
		{name: "trailing dash without variant", dockerfile: "FROM golang:1.28.1- AS builder\n"},
		{name: "two golang builders", dockerfile: "FROM golang:1.28.1-bookworm AS a\nFROM golang:1.27.5-bookworm AS b\n"},
		{name: "pinned builder plus floating minor golang stage", dockerfile: "FROM golang:1.28.1-bookworm AS a\nFROM golang:1.28-bookworm AS b\n"},
		{name: "pinned builder plus latest golang stage", dockerfile: "FROM golang:1.28.1-bookworm AS a\nFROM golang:latest AS b\n"},
		{name: "pinned builder plus untagged golang stage", dockerfile: "FROM golang:1.28.1-bookworm AS a\nFROM golang AS b\n"},
		{name: "pinned builder plus unhyphenated golang stage", dockerfile: "FROM golang:1.28.1-bookworm AS a\nFROM golang:1.28.1 AS b\n"},
		{name: "pinned builder plus digest-only golang stage", dockerfile: "FROM golang:1.28.1-bookworm AS a\nFROM golang@sha256:" + strings.Repeat("b", 64) + " AS b\n"},
		{name: "pinned builder plus lowercase from registry floating golang stage", dockerfile: "FROM golang:1.28.1-bookworm AS a\nfrom docker.io/library/golang:alpine AS b\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := goBuilderRelease(tc.dockerfile)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("goBuilderRelease = %q, want an error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("goBuilderRelease = %q, %v, want %q", got, err, tc.want)
			}
		})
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

func terraformViewSchemaContractProblems(mainTF string) []string {
	var problems []string
	for _, tc := range terraformDedupViewSpecs {
		if problem := terraformViewSQLProblem(mainTF, tc); problem != "" {
			problems = append(problems, problem)
		}
	}

	// Verify explicit PARTITION BY keys for spans and metrics alongside full SQL parity.
	spansDedupBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "otel_spans_dedup"`)
	spansDedupSection := testsupport.FirstCapture(`(?s)PARTITION BY(.*?)ORDER BY`, spansDedupBlock)
	if spansDedupSection == "" {
		problems = append(problems, "could not find otel_spans_dedup PARTITION BY clause")
	} else if !strings.Contains(spansDedupSection, "start_time_unix_nano") {
		problems = append(problems, "otel_spans_dedup PARTITION BY must include start_time_unix_nano")
	}

	metricsDedupBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "otel_metrics_dedup"`)
	metricsDedupSection := testsupport.FirstCapture(`(?s)PARTITION BY(.*?)ORDER BY`, metricsDedupBlock)
	if metricsDedupSection == "" {
		problems = append(problems, "could not find otel_metrics_dedup PARTITION BY clause")
	} else if !strings.Contains(metricsDedupSection, "metric_type") {
		problems = append(problems, "otel_metrics_dedup PARTITION BY must include metric_type")
	}

	// gen_ai views must use LIKE 'gen_ai.%' (single %), not 'gen_ai.%%'.
	for _, view := range []string{"v_gen_ai_logs", "v_gen_ai_metrics"} {
		section := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+view+`"`)
		if section == "" {
			problems = append(problems, fmt.Sprintf("could not find %s view in main.tf", view))
			continue
		}
		if strings.Contains(section, "gen_ai.%%") {
			problems = append(problems, fmt.Sprintf("%s must use LIKE 'gen_ai.%%' (single percent), not 'gen_ai.%%%%'", view))
		}
		if !strings.Contains(section, "gen_ai.%") {
			problems = append(problems, fmt.Sprintf("%s must contain LIKE 'gen_ai.%%'", view))
		}
	}

	// v_gen_ai_spans must not have backslash-escaped error.type.
	spansSection := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "v_gen_ai_spans"`)
	if spansSection == "" {
		problems = append(problems, "could not find v_gen_ai_spans view in main.tf")
	} else {
		if strings.Contains(spansSection, "\\") {
			problems = append(problems, "v_gen_ai_spans must not backslash-escape JSON paths in heredocs")
		}
		if !strings.Contains(spansSection, "$.\"error.type\"") {
			problems = append(problems, "v_gen_ai_spans must reference error.type with $.\"error.type\" (no backslash escaping in heredoc)")
		}
	}
	return problems
}

// TestTerraformViewQueriesMatchSchemaContract asserts that all three dedup
// views in main.tf match the schema contract (otel_spans_dedup,
// otel_logs_dedup, and otel_metrics_dedup including ORDER BY), and that gen_ai
// views use LIKE 'gen_ai.%' (single %, not %%).
func TestTerraformViewQueriesMatchSchemaContract(t *testing.T) {
	text := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, p := range terraformViewSchemaContractProblems(text) {
		t.Error(p)
	}
}

func TestTerraformViewQueriesMatchSchemaContractRejectsMutations(t *testing.T) {
	base := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, tc := range terraformDedupOrderByMutations {
		t.Run(tc.name, func(t *testing.T) {
			mutated := mutateTerraformDedupOrderBy(base, tc.spec.resource, tc.newOrder)
			if mutated == base {
				t.Fatalf("mutation %s did not modify %s block in deploy/terraform/main.tf", tc.name, tc.spec.resource)
			}
			wantSub := fmt.Sprintf("Terraform view %s SQL does not match exporter view SQL", tc.spec.resource)
			got := terraformViewSchemaContractProblems(mutated)
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
				t.Fatalf("terraformViewSchemaContractProblems(%s) = %v, want problem containing %q", tc.name, got, wantSub)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		resource string
		old      string
		repl     string
		wantSub  string
	}{
		{
			name:     "drops_logs_dedup_insert_id_null_guard",
			resource: "otel_logs_dedup",
			old:      "insert_id IS NULL OR ROW_NUMBER()",
			repl:     "ROW_NUMBER()",
			wantSub:  "Terraform view otel_logs_dedup SQL does not match exporter view SQL",
		},
		{
			name:     "drops_metrics_dedup_metric_type",
			resource: "otel_metrics_dedup",
			old:      "metric_type,\n",
			repl:     "",
			wantSub:  "otel_metrics_dedup PARTITION BY must include metric_type",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := replaceTerraformViewBlock(base, tc.resource, tc.old, tc.repl)
			if mutated == base {
				t.Fatalf("mutation %s did not modify %s block in deploy/terraform/main.tf", tc.name, tc.resource)
			}
			got := terraformViewSchemaContractProblems(mutated)
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
				t.Fatalf("terraformViewSchemaContractProblems(%s) = %v, want problem containing %q", tc.name, got, tc.wantSub)
			}
		})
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

// pinnedGoRelease returns the patched Go release that the example/Dockerfile
// builder stage runs. Every workflow that sets up Go uses the same release
// (TestReleaseBuildUsesPinnedPatchedGoAndStampedVersion), so tests compare
// setup-go pins with it rather than with a literal that each bump must edit.
func pinnedGoRelease(t testing.TB) string {
	t.Helper()
	release, err := goBuilderRelease(testsupport.ReadRepoText(t, "example/Dockerfile"))
	if err != nil {
		t.Fatalf("example/Dockerfile: %v", err)
	}
	return release
}

var (
	pinnedGoBuilderTagRE = regexp.MustCompile(`^(\d+\.\d+\.\d+)-[^/\s]+$`)
	unconditionalGoCmdRE = regexp.MustCompile(`\bgo\s+(?:test|build|vet|run|install|mod|generate)\b`)
)

// dockerfileLogicalLines normalizes line endings and joins backslash-continued
// non-comment Dockerfile instructions into logical lines.
func dockerfileLogicalLines(dockerfile string) []string {
	normalized := strings.ReplaceAll(dockerfile, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	rawLines := strings.Split(normalized, "\n")

	var (
		lines      []string
		cur        strings.Builder
		continuing bool
	)
	for _, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lineCont := strings.HasSuffix(trimmed, `\`)
		piece := trimmed
		if lineCont {
			piece = strings.TrimRight(strings.TrimSuffix(trimmed, `\`), " \t")
		}
		if continuing && cur.Len() > 0 && piece != "" {
			cur.WriteByte(' ')
		}
		cur.WriteString(piece)
		if lineCont {
			continuing = true
			continue
		}
		lines = append(lines, cur.String())
		cur.Reset()
		continuing = false
	}
	if continuing && cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

// goBuilderRelease returns the patched Go release of the golang builder stage
// of a Dockerfile, which must have exactly one golang FROM stage and pin it to
// <major>.<minor>.<patch>-<variant>.
func goBuilderRelease(dockerfile string) (string, error) {
	var (
		golangStages int
		releases     []string
		unpinned     []string
	)
	for _, line := range dockerfileLogicalLines(dockerfile) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		idx := 1
		for idx < len(fields) && strings.HasPrefix(fields[idx], "--") {
			idx++
		}
		if idx >= len(fields) {
			continue
		}
		image := fields[idx]
		noDigest, _, _ := strings.Cut(image, "@")
		lastSlash := strings.LastIndex(noDigest, "/")
		tail := noDigest[lastSlash+1:]
		name, tag, _ := strings.Cut(tail, ":")
		if !strings.EqualFold(name, "golang") {
			continue
		}
		golangStages++
		if m := pinnedGoBuilderTagRE.FindStringSubmatch(tag); len(m) == 2 {
			releases = append(releases, m[1])
		} else {
			unpinned = append(unpinned, image)
		}
	}
	if len(unpinned) > 0 {
		return "", fmt.Errorf("found unpinned FROM golang stage(s) %q (total golang stages = %d), want exactly 1 pinned FROM golang:<major>.<minor>.<patch>-<variant>", unpinned, golangStages)
	}
	if golangStages != 1 {
		return "", fmt.Errorf("found %d FROM golang:<major>.<minor>.<patch>-<variant> builder stages, want exactly 1", golangStages)
	}
	return releases[0], nil
}

// goPinnedWorkflowJobs lists release workflow jobs that must pin the patched Go
// release explicitly with go-version rather than reading go-version-file
// (supply-chain boundary). Every setup-go step in these workflows pins go-version
// explicitly, and each listed job has an unconditional pinning step.
var goPinnedWorkflowJobs = []struct {
	path string
	jobs []string
}{
	{".github/workflows/prepare-release.yml", []string{"prepare"}},
	{".github/workflows/release.yml", []string{"release", "publish-go-package"}},
}

// goVersionFileWorkflowJobs lists CI workflow jobs that must select Go from the
// repository root go.mod via go-version-file: go.mod (no hardcoded go-version
// and no GOTOOLCHAIN override) and immediately verify `go version` against go.mod.
// Conditional live workflows (collector-soak.yml and live-integration.yml)
// gate actions/setup-go behind `if: steps.check-config.outputs.configured == 'true'`
// so unconfigured scheduled runs skip Go setup; they are verified by the
// fallback checkWorkflowGoPins branch rather than requiring an unconditional
// Verify Go toolchain step here.
var goVersionFileWorkflowJobs = []struct {
	path string
	jobs []string
}{
	{".github/workflows/bench-fuzz.yml", []string{"bench", "fuzz"}},
	{".github/workflows/ci.yml", []string{"apidiff", ciBuildChecksJob, ciBuildCoreJob, ciBuildTestbenchJob, ciBuildRepocheckJob, ciBuildClientCertJob, "lint", "vulncheck", "terraform-apply", "release-stamping", "cross-os"}},
	{".github/workflows/contrib-verify.yml", []string{"verify-contrib-gates", "verify-contrib-gates-pr", "verify-contrib-floating-main"}},
	{".github/workflows/testbench-parity.yml", []string{"testbench-parity"}},
}

// readWorkflows returns the text of every workflow file in .github/workflows of
// repo, keyed by its repository-relative path. Listing the directory, rather
// than naming files, means a workflow added later is checked too.
func readWorkflows(t *testing.T, repo fs.FS) map[string]string {
	t.Helper()
	const dir = ".github/workflows"
	entries, err := fs.ReadDir(repo, dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	workflows := map[string]string{}
	for _, entry := range entries {
		if ext := filepath.Ext(entry.Name()); entry.IsDir() || (ext != ".yml" && ext != ".yaml") {
			continue
		}
		name := dir + "/" + entry.Name()
		raw, err := fs.ReadFile(repo, name)
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		workflows[name] = string(raw)
	}
	if len(workflows) == 0 {
		t.Fatalf("found no workflow files in %s", dir)
	}
	return workflows
}

// setupGoStep is an actions/setup-go step of a workflow job, with its index,
// go-version, go-version-file, step condition, and effective GOTOOLCHAIN env
// value it sees.
type setupGoStep struct {
	idx                                                int
	job, ifCond, goVersion, goVersionFile, gotoolchain string
	hasGOTOOLCHAIN                                     bool
}

type workflowGoJobInfo struct {
	name                      string
	workflowDefaultWorkingDir string
	jobDefaultWorkingDir      string
	workflowEnv               map[string]any
	jobEnv                    map[string]any
	steps                     []crossOSMatrixStep
	setupSteps                []setupGoStep
	hasUnconditionalGo        bool
}

// effectiveEnvValue resolves key across GitHub Actions env layers ordered from
// broadest (workflow) to narrowest (step). Matching is case-insensitive with
// exact-case preference within a layer; a narrower layer setting "" or null
// overrides a wider layer.
func effectiveEnvValue(key string, layers ...map[string]any) (string, bool) {
	var (
		val   string
		found bool
	)
	for _, layer := range layers {
		if len(layer) == 0 {
			continue
		}
		if raw, ok := layer[key]; ok {
			found = true
			if raw == nil {
				val = ""
			} else {
				val = strings.TrimSpace(fmt.Sprint(raw))
			}
			continue
		}
		for _, k := range slices.Sorted(maps.Keys(layer)) {
			if strings.EqualFold(k, key) {
				found = true
				if layer[k] == nil {
					val = ""
				} else {
					val = strings.TrimSpace(fmt.Sprint(layer[k]))
				}
				break
			}
		}
	}
	return val, found
}

// runInvokesGo reports whether a workflow run script invokes a Go subcommand on
// any non-comment line.
func runInvokesGo(script string) bool {
	normalized := strings.ReplaceAll(script, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if unconditionalGoCmdRE.MatchString(trimmed) {
			return true
		}
	}
	return false
}

// isRootGoModPath reports whether raw names the repository root go.mod (such as
// "go.mod" or "./go.mod") without path traversal, absolute prefixes, or a
// trailing slash.
func isRootGoModPath(raw string) bool {
	if raw == "" || strings.HasSuffix(raw, "/") || strings.Contains(raw, "..") {
		return false
	}
	return path.Clean(raw) == "go.mod"
}

func stringAnyMap(m map[string]string) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// workflowGoJobs returns Go setup metadata for every job in a workflow, ordered
// by job name.
func workflowGoJobs(raw string) ([]workflowGoJobInfo, error) {
	var workflow struct {
		Defaults crossOSMatrixRunDefaults `yaml:"defaults"`
		Env      map[string]any           `yaml:"env"`
		Jobs     map[string]struct {
			Defaults crossOSMatrixRunDefaults `yaml:"defaults"`
			Env      map[string]any           `yaml:"env"`
			Steps    []crossOSMatrixStep      `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &workflow); err != nil {
		return nil, err
	}
	var jobs []workflowGoJobInfo
	for _, name := range slices.Sorted(maps.Keys(workflow.Jobs)) {
		job := workflow.Jobs[name]
		info := workflowGoJobInfo{
			name:                      name,
			workflowDefaultWorkingDir: workflow.Defaults.Run.WorkingDirectory,
			jobDefaultWorkingDir:      job.Defaults.Run.WorkingDirectory,
			workflowEnv:               workflow.Env,
			jobEnv:                    job.Env,
			steps:                     job.Steps,
		}
		for i, step := range job.Steps {
			var ifCond string
			if step.If != nil {
				ifCond = strings.TrimSpace(fmt.Sprint(step.If))
			}
			if ifCond == "" && step.Run != "" && runInvokesGo(step.Run) {
				info.hasUnconditionalGo = true
			}
			if !strings.HasPrefix(step.Uses, "actions/setup-go@") {
				continue
			}
			s := setupGoStep{
				idx:    i,
				job:    name,
				ifCond: ifCond,
			}
			if v := step.With["go-version"]; v != nil {
				s.goVersion = fmt.Sprint(v)
			}
			if v := step.With["go-version-file"]; v != nil {
				s.goVersionFile = fmt.Sprint(v)
			}
			if tc, ok := effectiveEnvValue("GOTOOLCHAIN", workflow.Env, job.Env, stringAnyMap(step.Env)); ok {
				s.gotoolchain = tc
				s.hasGOTOOLCHAIN = true
			}
			info.setupSteps = append(info.setupSteps, s)
		}
		jobs = append(jobs, info)
	}
	return jobs, nil
}

// checkWorkflowGoPins verifies every actions/setup-go step in workflows (text
// keyed by repository-relative path):
//   - Workflows in goPinnedWorkflowJobs must pin go-version to want and must not
//     use go-version-file.
//   - Workflows in goVersionFileWorkflowJobs must use go-version-file: go.mod
//     with no GOTOOLCHAIN env override at workflow, job, or step scope, and
//     every listed job must run an unconditional Verify Go toolchain step
//     immediately after actions/setup-go without inheriting a non-root
//     workflow or job defaults.run.working-directory.
//   - Any remaining workflow may either pin go-version to want or use
//     go-version-file: go.mod without a non-auto GOTOOLCHAIN override, and must
//     not rely solely on a conditional actions/setup-go step when running Go
//     unconditionally.
func checkWorkflowGoPins(workflows map[string]string, want string) []string {
	mustPin := map[string]bool{}
	mustPinJob := map[[2]string]bool{}
	for _, w := range goPinnedWorkflowJobs {
		mustPin[w.path] = true
		for _, job := range w.jobs {
			mustPinJob[[2]string{w.path, job}] = true
		}
	}
	mustUseGoVersionFile := map[string]bool{}
	mustUseGoVersionFileJob := map[[2]string]bool{}
	for _, w := range goVersionFileWorkflowJobs {
		mustUseGoVersionFile[w.path] = true
		for _, job := range w.jobs {
			mustUseGoVersionFileJob[[2]string{w.path, job}] = true
		}
	}
	var problems []string
	pinnedJobs := map[[2]string]bool{}
	conditionalPinnedJobs := map[[2]string]string{}
	versionFileJobs := map[[2]string]bool{}
	conditionalVersionFileJobs := map[[2]string]string{}
	for _, wfPath := range slices.Sorted(maps.Keys(workflows)) {
		jobs, err := workflowGoJobs(workflows[wfPath])
		if err != nil {
			problems = append(problems, fmt.Sprintf("unmarshaling %s: %v", wfPath, err))
			continue
		}
		for _, job := range jobs {
			jobKey := [2]string{wfPath, job.name}
			var (
				hasUnconditionalSetup bool
				firstConditionalIf    string
			)
			for _, step := range job.setupSteps {
				if step.ifCond == "" {
					hasUnconditionalSetup = true
				} else if firstConditionalIf == "" {
					firstConditionalIf = step.ifCond
				}
				switch {
				case mustPin[wfPath]:
					if step.goVersionFile != "" {
						problems = append(problems, fmt.Sprintf("%s job %q has an actions/setup-go step with go-version-file %q, want explicit go-version: %q only", wfPath, step.job, step.goVersionFile, want))
					}
					if step.goVersion == "" {
						problems = append(problems, fmt.Sprintf("%s job %q has an actions/setup-go step without go-version, want go-version: %q", wfPath, step.job, want))
						continue
					}
					if step.ifCond == "" {
						pinnedJobs[jobKey] = true
					} else if conditionalPinnedJobs[jobKey] == "" {
						conditionalPinnedJobs[jobKey] = step.ifCond
					}
					if step.goVersion != want {
						problems = append(problems, fmt.Sprintf("%s job %q sets up Go %q, example/Dockerfile builder = %q, want the same patched release", wfPath, step.job, step.goVersion, want))
					}
				case mustUseGoVersionFile[wfPath]:
					switch {
					case step.goVersion != "":
						problems = append(problems, fmt.Sprintf("%s job %q sets up Go %q via go-version, want go-version-file: go.mod", wfPath, step.job, step.goVersion))
					case !isRootGoModPath(step.goVersionFile):
						problems = append(problems, fmt.Sprintf("%s job %q has an actions/setup-go step without go-version-file: go.mod (got %q)", wfPath, step.job, step.goVersionFile))
					case step.hasGOTOOLCHAIN:
						problems = append(problems, fmt.Sprintf("%s job %q sets GOTOOLCHAIN=%q with go-version-file %q; remove GOTOOLCHAIN override so go.mod toolchain %q is enforced directly", wfPath, step.job, step.gotoolchain, step.goVersionFile, want))
					default:
						if step.ifCond == "" {
							versionFileJobs[jobKey] = true
							if !isRootWorkingDirectory(job.workflowDefaultWorkingDir) {
								problems = append(problems, fmt.Sprintf("%s job %q %s step inherits non-root workflow defaults.run.working-directory %q", wfPath, job.name, verifyGoToolchainStepName, job.workflowDefaultWorkingDir))
							}
							if !isRootWorkingDirectory(job.jobDefaultWorkingDir) {
								problems = append(problems, fmt.Sprintf("%s job %q %s step inherits non-root job defaults.run.working-directory %q", wfPath, job.name, verifyGoToolchainStepName, job.jobDefaultWorkingDir))
							}
							if step.idx+1 >= len(job.steps) {
								problems = append(problems, fmt.Sprintf("%s job %q must run unconditional %s immediately after actions/setup-go", wfPath, job.name, verifyGoToolchainStepName))
							} else if verifyErr := verifyGoToolchainStepError(job.steps[step.idx+1], wfPath, job.name); verifyErr != nil {
								problems = append(problems, verifyErr.Error())
							}
						} else if conditionalVersionFileJobs[jobKey] == "" {
							conditionalVersionFileJobs[jobKey] = step.ifCond
						}
					}
				case step.goVersion != "":
					if step.ifCond == "" {
						pinnedJobs[jobKey] = true
					} else if conditionalPinnedJobs[jobKey] == "" {
						conditionalPinnedJobs[jobKey] = step.ifCond
					}
					if step.goVersion != want {
						problems = append(problems, fmt.Sprintf("%s job %q sets up Go %q, example/Dockerfile builder = %q, want the same patched release", wfPath, step.job, step.goVersion, want))
					}
				case !isRootGoModPath(step.goVersionFile):
					problems = append(problems, fmt.Sprintf("%s job %q has an actions/setup-go step with neither go-version: %q nor go-version-file: go.mod", wfPath, step.job, want))
				case step.gotoolchain != "" && step.gotoolchain != "auto":
					problems = append(problems, fmt.Sprintf("%s job %q sets GOTOOLCHAIN=%q with go-version-file %q, so actions/setup-go may not select toolchain %q; pin go-version: %q instead", wfPath, step.job, step.gotoolchain, step.goVersionFile, want, want))
				}
			}
			if mustUseGoVersionFile[wfPath] {
				if len(job.setupSteps) == 0 {
					if tc, ok := effectiveEnvValue("GOTOOLCHAIN", job.workflowEnv, job.jobEnv); ok {
						problems = append(problems, fmt.Sprintf("%s job %q sets GOTOOLCHAIN=%q; remove GOTOOLCHAIN override so go.mod toolchain %q is enforced directly", wfPath, job.name, tc, want))
					}
				}
				for i, step := range job.steps {
					if strings.HasPrefix(step.Uses, "actions/setup-go@") {
						continue
					}
					if tc, ok := effectiveEnvValue("GOTOOLCHAIN", stringAnyMap(step.Env)); ok {
						stepLabel := strings.TrimSpace(step.Name)
						if stepLabel == "" {
							stepLabel = fmt.Sprintf("step[%d]", i)
						}
						problems = append(problems, fmt.Sprintf("%s job %q step %q sets GOTOOLCHAIN=%q; remove GOTOOLCHAIN override so go.mod toolchain %q is enforced directly", wfPath, job.name, stepLabel, tc, want))
					}
				}
			}
			if !mustPinJob[jobKey] && !mustUseGoVersionFileJob[jobKey] && len(job.setupSteps) > 0 && !hasUnconditionalSetup && job.hasUnconditionalGo {
				problems = append(problems, fmt.Sprintf("%s job %q runs Go unconditionally, but its actions/setup-go step is conditional (if: %s); remove if: from actions/setup-go or guard the Go steps", wfPath, job.name, firstConditionalIf))
			}
		}
	}
	for _, w := range goPinnedWorkflowJobs {
		if _, ok := workflows[w.path]; !ok {
			problems = append(problems, fmt.Sprintf("%s is missing", w.path))
			continue
		}
		for _, job := range w.jobs {
			jobKey := [2]string{w.path, job}
			if !pinnedJobs[jobKey] {
				if cond := conditionalPinnedJobs[jobKey]; cond != "" {
					problems = append(problems, fmt.Sprintf("%s job %q only pins go-version in a conditional actions/setup-go step (if: %s); want an unconditional actions/setup-go step pinning go-version", w.path, job, cond))
				} else {
					problems = append(problems, fmt.Sprintf("%s job %q has no unconditional actions/setup-go step pinning go-version", w.path, job))
				}
			}
		}
	}
	for _, w := range goVersionFileWorkflowJobs {
		if _, ok := workflows[w.path]; !ok {
			problems = append(problems, fmt.Sprintf("%s is missing", w.path))
			continue
		}
		for _, job := range w.jobs {
			jobKey := [2]string{w.path, job}
			if !versionFileJobs[jobKey] {
				if cond := conditionalVersionFileJobs[jobKey]; cond != "" {
					problems = append(problems, fmt.Sprintf("%s job %q only sets go-version-file in a conditional actions/setup-go step (if: %s); want an unconditional actions/setup-go step using go-version-file: go.mod", w.path, job, cond))
				} else {
					problems = append(problems, fmt.Sprintf("%s job %q has no unconditional actions/setup-go step using go-version-file: go.mod", w.path, job))
				}
			}
		}
	}
	return problems
}

// contribStableV1Version computes the v1.x Contrib module-set version paired
// with a v0.x Collector release (e.g. v0.167.0 -> v1.6.0 for pkg/ottl and
// processor/transformprocessor, offset 161).
func contribStableV1Version(t *testing.T, collectorVersion string) string {
	t.Helper()
	m := regexp.MustCompile(`^v0\.(\d+)\.(\d+)$`).FindStringSubmatch(collectorVersion)
	if m == nil {
		t.Fatalf("unexpected collector version %q (want v0.<minor>.<patch>)", collectorVersion)
	}
	minor, err := strconv.Atoi(m[1])
	if err != nil || minor < 161 {
		t.Fatalf("cannot derive contrib v1.x version from collector version %q", collectorVersion)
	}
	return fmt.Sprintf("v1.%d.%s", minor-161, m[2])
}

// The Collector release is pinned in several places that no tool bumps
// together: the Makefile, both OCB manifests, the example Dockerfile, the soak
// builder script and runbook, and the CI and release workflows. go.mod is the
// source of truth. A pin that lags it
// builds the custom distribution from a different Collector than the one the
// exporter's own tests ran against, and leaves the stock image that CI compares
// the example against on another release than the builder.
func TestCollectorPinsStayInLockstepWithGoMod(t *testing.T) {
	collectorVersion, confmapVersion := testsupport.CollectorVersionsFromGoMod(t, "go.mod")
	contribV1Version := contribStableV1Version(t, collectorVersion)

	if got := testsupport.FirstCapture(`(?m)^OCB_VERSION \?= (\S+)$`, testsupport.ReadRepoText(t, "Makefile")); got != collectorVersion {
		t.Errorf("Makefile OCB_VERSION = %q, want %q from go.mod", got, collectorVersion)
	}

	builderPin := regexp.MustCompile(`go\.opentelemetry\.io/collector/cmd/builder@(v\d+\.\d+\.\d+)`)
	for _, path := range []string{"example/Dockerfile", ".github/workflows/ci.yml", ".github/workflows/release.yml", "scripts/run_collector_soak.sh", "deploy/soak/README.md"} {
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
			case module == "go.opentelemetry.io/collector/receiver/otlpreceiver":
				want = confmapVersion
				collectorModules++
			case module == "github.com/open-telemetry/opentelemetry-collector-contrib/processor/transformprocessor":
				want = contribV1Version
				collectorModules++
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

// TestDependabotAllowsIndirectOTelModules verifies that the gomod Dependabot
// entry allows direct dependencies plus indirect go.opentelemetry.io/otel/*
// modules and groups them under opentelemetry so indirect OTel SDK/exporter
// modules do not lag behind direct OTel minor bumps.
func TestDependabotAllowsIndirectOTelModules(t *testing.T) {
	var doc struct {
		Updates []struct {
			PackageEcosystem string `yaml:"package-ecosystem"`
			Allow            []struct {
				DependencyName string `yaml:"dependency-name"`
				DependencyType string `yaml:"dependency-type"`
			} `yaml:"allow"`
			Groups map[string]struct {
				Patterns []string `yaml:"patterns"`
			} `yaml:"groups"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/dependabot.yml")), &doc); err != nil {
		t.Fatalf("parsing .github/dependabot.yml: %v", err)
	}
	var foundGomod bool
	for _, u := range doc.Updates {
		if u.PackageEcosystem != "gomod" {
			continue
		}
		foundGomod = true
		var hasDirect, hasIndirectOTel bool
		for _, a := range u.Allow {
			if a.DependencyName == "" && a.DependencyType == "direct" {
				hasDirect = true
			}
			if a.DependencyName == "go.opentelemetry.io/otel/*" && a.DependencyType == "indirect" {
				hasIndirectOTel = true
			}
		}
		if !hasDirect {
			t.Error("gomod dependabot allow list missing {dependency-type: direct}")
		}
		if !hasIndirectOTel {
			t.Error("gomod dependabot allow list missing {dependency-name: go.opentelemetry.io/otel/*, dependency-type: indirect}")
		}
		otelGroup, ok := u.Groups["opentelemetry"]
		if !ok || !slices.Contains(otelGroup.Patterns, "go.opentelemetry.io/*") {
			t.Errorf("gomod dependabot opentelemetry group patterns = %v, want go.opentelemetry.io/*", otelGroup.Patterns)
		}
	}
	if !foundGomod {
		t.Fatal(".github/dependabot.yml missing gomod entry")
	}
}

// TestDependabotConfiguresCooldown verifies that every Dependabot update entry
// configures a release cooldown of at least 7 days so automated dependency PRs
// wait out supply-chain and regression windows (matching zizmor's
// dependabot-cooldown check), and at most the 90 days Dependabot accepts.
func TestDependabotConfiguresCooldown(t *testing.T) {
	for _, problem := range checkDependabotCooldown(testsupport.ReadRepoText(t, ".github/dependabot.yml")) {
		t.Error(problem)
	}

	entry := func(days string) string {
		return "version: 2\nupdates:\n  - package-ecosystem: gomod\n    directory: /\n    cooldown:\n      default-days: " + days + "\n"
	}
	for _, tc := range []struct {
		name, raw string
		wantOK    bool
	}{
		{name: "7 days", raw: entry("7"), wantOK: true},
		{name: "90 days", raw: entry("90"), wantOK: true},
		{name: "YAML anchor integer", raw: "version: 2\nx-days: &days 7\nupdates:\n  - package-ecosystem: gomod\n    directory: /\n    cooldown:\n      default-days: *days\n", wantOK: true},
		{name: "6 days", raw: entry("6")},
		{name: "91 days", raw: entry("91")},
		{name: "90.5 float", raw: entry("90.5")},
		{name: "90.9 float", raw: entry("90.9")},
		{name: "89.9 float", raw: entry("89.9")},
		{name: "90.0 float", raw: entry("90.0")},
		{name: "quoted integer", raw: entry(`"90"`)},
		{name: "quoted float", raw: entry(`"90.5"`)},
		{name: "explicit int tag on float", raw: entry("!!int 90.5")},
		{name: "boolean value", raw: entry("true")},
		{name: "null value", raw: entry("null")},
		{name: "sequence value", raw: entry("[7]")},
		{name: "no cooldown", raw: "version: 2\nupdates:\n  - package-ecosystem: gomod\n    directory: /\n"},
		{name: "no updates", raw: "version: 2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if problems := checkDependabotCooldown(tc.raw); (len(problems) == 0) != tc.wantOK {
				t.Fatalf("checkDependabotCooldown = %q, want ok = %v", problems, tc.wantOK)
			}
		})
	}
}

// checkDependabotCooldown reports every update entry of the dependabot.yml text
// raw whose cooldown.default-days is not an integer from 7 to 90 days.
func checkDependabotCooldown(raw string) []string {
	var doc struct {
		Updates []struct {
			PackageEcosystem string `yaml:"package-ecosystem"`
			Cooldown         struct {
				DefaultDays yaml.Node `yaml:"default-days"`
			} `yaml:"cooldown"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return []string{fmt.Sprintf("parsing dependabot.yml: %v", err)}
	}
	if len(doc.Updates) == 0 {
		return []string{"dependabot.yml has no updates entries"}
	}
	var problems []string
	for i := range doc.Updates {
		u := &doc.Updates[i]
		if u.Cooldown.DefaultDays.Kind == 0 {
			problems = append(problems, fmt.Sprintf("updates[%d] (%s) is missing cooldown.default-days, want integer 7 to 90", i, u.PackageEcosystem))
			continue
		}
		node := resolveYAMLAliasReadOnly(&u.Cooldown.DefaultDays)
		if node == nil || node.Kind != yaml.ScalarNode || node.ShortTag() != "!!int" {
			var tag, val string
			if node != nil {
				tag, val = node.ShortTag(), node.Value
			}
			problems = append(problems, fmt.Sprintf("updates[%d] (%s) cooldown.default-days = %q (%s), want integer 7 to 90", i, u.PackageEcosystem, val, tag))
			continue
		}
		var days int
		if err := node.Decode(&days); err != nil {
			problems = append(problems, fmt.Sprintf("updates[%d] (%s) cooldown.default-days = %q: %v", i, u.PackageEcosystem, node.Value, err))
			continue
		}
		if days < 7 || days > 90 {
			problems = append(problems, fmt.Sprintf("updates[%d] (%s) cooldown.default-days = %d, want 7 to 90", i, u.PackageEcosystem, days))
		}
	}
	return problems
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
	subCleanRE      *regexp.Regexp
	subSuffixRE     *regexp.Regexp
	subPrefix       string
	subFastMaxLen   int
	subSlowCap      int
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

	subMatch := regexp.MustCompile(`(?s)otel_alerts_subscription_name\s*=\s*\(\s*` +
		`can\(regex\("([^"]+)",\s*var\.dataset_id\)\)\s*&&\s*!can\(regex\("([^"]+)",\s*var\.dataset_id\)\)\s*&&\s*` +
		`length\("([a-z0-9-]+)\$\{var\.dataset_id\}"\)\s*<=\s*([0-9]+)\s*` +
		`\?\s*"([a-z0-9-]+)\$\{var\.dataset_id\}"\s*` +
		`:\s*"([a-z0-9-]+)\$\{trim\(substr\(local\.cq_dataset_slug,\s*0,\s*min\(length\(local\.cq_dataset_slug\),\s*([0-9]+)\)\),\s*"-"\)\}-\$\{local\.cq_dataset_hash\}"\s*\)`).FindStringSubmatch(cqLocals)
	if len(subMatch) != 8 {
		t.Fatalf("could not parse otel_alerts_subscription_name from main.tf locals:\n%s", cqLocals)
	}
	if subMatch[3] != subMatch[5] || subMatch[3] != subMatch[6] {
		t.Fatalf("otel_alerts_subscription_name prefixes disagree: %q vs %q vs %q", subMatch[3], subMatch[5], subMatch[6])
	}
	subFastMaxLen, _ := strconv.Atoi(subMatch[4])
	subSlowCap, _ := strconv.Atoi(subMatch[7])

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
		subCleanRE:      regexp.MustCompile(subMatch[1]),
		subSuffixRE:     regexp.MustCompile(subMatch[2]),
		subPrefix:       subMatch[3],
		subFastMaxLen:   subFastMaxLen,
		subSlowCap:      subSlowCap,
	}
}

func (s cqNameSpec) derive(datasetID string) (reservation, topic, sub string) {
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

	fastSub := s.subPrefix + datasetID
	if s.subCleanRE.MatchString(datasetID) && !s.subSuffixRE.MatchString(datasetID) && len(fastSub) <= s.subFastMaxLen {
		sub = fastSub
	} else {
		prefix := slug
		if len(prefix) > s.subSlowCap {
			prefix = prefix[:s.subSlowCap]
		}
		prefix = strings.Trim(prefix, "-")
		sub = s.subPrefix + prefix + "-" + hash
	}
	return reservation, topic, sub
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
		{"continuous_query_autoscale_max_slots", "number", "0"},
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
		"var.continuous_query_slot_capacity >= 0",
		"var.continuous_query_slot_capacity <= 500",
		"var.continuous_query_slot_capacity % 50 == 0",
	} {
		if !strings.Contains(slotBlock, want) {
			t.Errorf("continuous_query_slot_capacity validation missing %q:\n%s", want, slotBlock)
		}
	}
	autoBlock := testsupport.TerraformBlock(vars, `variable "continuous_query_autoscale_max_slots"`)
	for _, want := range []string{
		"var.continuous_query_autoscale_max_slots >= 0",
		"var.continuous_query_autoscale_max_slots <= 500",
		"var.continuous_query_autoscale_max_slots % 50 == 0",
	} {
		if !strings.Contains(autoBlock, want) {
			t.Errorf("continuous_query_autoscale_max_slots validation missing %q:\n%s", want, autoBlock)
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
		`data "google_project" "continuous_queries"`,
		`resource "google_bigquery_table_iam_member" "pubsub_alerts_writer"`,
		`resource "google_bigquery_table_iam_member" "pubsub_alerts_metadata_viewer"`,
		`resource "google_pubsub_subscription" "otel_alerts_bq"`,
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

	alertsSub := testsupport.TerraformBlock(mainTF, `resource "google_pubsub_subscription" "otel_alerts_bq"`)
	if got := testsupport.TerraformAttribute(alertsSub, "name"); got != "local.otel_alerts_subscription_name" {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq sets name = %q, want local.otel_alerts_subscription_name", got)
	}
	if got := testsupport.TerraformAttribute(alertsSub, "topic"); got != "google_pubsub_topic.otel_alerts[0].id" {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq sets topic = %q, want google_pubsub_topic.otel_alerts[0].id", got)
	}
	if !strings.Contains(alertsSub, "expiration_policy {") {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq missing expiration_policy block (would silently expire after 31 quiet days):\n%s", alertsSub)
	}
	if got := testsupport.TerraformAttribute(alertsSub, "ttl"); got != `""` {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq expiration_policy.ttl = %q, want \"\"", got)
	}
	if !strings.Contains(alertsSub, "bigquery_config {") {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq missing bigquery_config block:\n%s", alertsSub)
	}
	if got := testsupport.TerraformAttribute(alertsSub, "use_table_schema"); got != "true" {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq sets use_table_schema = %q, want true", got)
	}
	if got := testsupport.TerraformAttribute(alertsSub, "drop_unknown_fields"); got != "false" {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq sets drop_unknown_fields = %q, want false", got)
	}
	wantTable := `"${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_alerts[0].table_id}"`
	if got := testsupport.TerraformAttribute(alertsSub, "table"); got != wantTable {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq bigquery_config.table = %q, want %s", got, wantTable)
	}
	for _, wantDep := range []string{
		"google_bigquery_table_iam_member.pubsub_alerts_writer",
		"google_bigquery_table_iam_member.pubsub_alerts_metadata_viewer",
	} {
		if !strings.Contains(alertsSub, wantDep) {
			t.Errorf("google_pubsub_subscription.otel_alerts_bq depends_on missing %s:\n%s", wantDep, alertsSub)
		}
	}
	if !strings.Contains(alertsSub, `!can(regex("^(?i)goog", local.otel_alerts_subscription_name))`) {
		t.Errorf("google_pubsub_subscription.otel_alerts_bq missing Pub/Sub subscription name precondition:\n%s", alertsSub)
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
	for _, want := range []string{
		`dynamic "autoscale"`,
		"for_each = var.continuous_query_autoscale_max_slots > 0 ? [1] : []",
		"max_slots = var.continuous_query_autoscale_max_slots",
		"var.continuous_query_slot_capacity > 0 || var.continuous_query_autoscale_max_slots > 0",
		"var.continuous_query_slot_capacity + var.continuous_query_autoscale_max_slots <= 500",
	} {
		if !strings.Contains(reservation, want) {
			t.Errorf("continuous_queries reservation missing %q:\n%s", want, reservation)
		}
	}

	assignment := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_reservation_assignment" "continuous_queries"`)
	if got := testsupport.TerraformAttribute(assignment, "job_type"); got != `"CONTINUOUS"` {
		t.Errorf("continuous_queries reservation assignment sets job_type = %q, want \"CONTINUOUS\"", got)
	}

	wantRoles := map[string]string{
		`resource "google_bigquery_table_iam_member" "pubsub_alerts_writer"`:             `"roles/bigquery.dataEditor"`,
		`resource "google_bigquery_table_iam_member" "pubsub_alerts_metadata_viewer"`:    `"roles/bigquery.metadataViewer"`,
		`resource "google_bigquery_dataset_iam_member" "continuous_queries_viewer"`:      `"roles/bigquery.dataViewer"`,
		`resource "google_bigquery_table_iam_member" "continuous_queries_alerts_writer"`: `"roles/bigquery.dataEditor"`,
		`resource "google_pubsub_topic_iam_member" "continuous_queries_publisher"`:       `"roles/pubsub.publisher"`,
		`resource "google_pubsub_topic_iam_member" "continuous_queries_pubsub_viewer"`:   `"roles/pubsub.viewer"`,
		`resource "google_project_iam_member" "continuous_queries_jobs"`:                 `"roles/bigquery.jobUser"`,
	}
	for header, wantRole := range wantRoles {
		block := testsupport.TerraformBlock(mainTF, header)
		if got := testsupport.TerraformAttribute(block, "role"); got != wantRole {
			t.Errorf("%s sets role = %q, want %s", header, got, wantRole)
		}
		if strings.Contains(header, "pubsub_alerts_") {
			wantMember := `"serviceAccount:service-${data.google_project.continuous_queries[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"`
			if got := testsupport.TerraformAttribute(block, "member"); got != wantMember {
				t.Errorf("%s sets member = %q, want %s", header, got, wantMember)
			}
			if got := testsupport.TerraformAttribute(block, "table_id"); got != "google_bigquery_table.otel_alerts[0].table_id" {
				t.Errorf("%s sets table_id = %q, want google_bigquery_table.otel_alerts[0].table_id", header, got)
			}
		}
	}

	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	for _, outName := range []string{
		"otel_alerts_table_id",
		"otel_alerts_pubsub_topic_id",
		"otel_alerts_pubsub_subscription_id",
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
		subPrecondRE := testsupport.FirstCapture(`can\(regex\("([^"]+)",\s*local\.otel_alerts_subscription_name\)\)`, alertsSub)
		subNoGoogRE := testsupport.FirstCapture(`!can\(regex\("([^"]+)",\s*local\.otel_alerts_subscription_name\)\)`, alertsSub)
		if resPrecondRE == "" || topicPrecondRE == "" || topicNoGoogRE == "" || subPrecondRE == "" || subNoGoogRE == "" {
			t.Fatalf("missing precondition regexes in main.tf (res=%q, topic=%q, nogoog=%q, sub=%q, subNoGoog=%q)", resPrecondRE, topicPrecondRE, topicNoGoogRE, subPrecondRE, subNoGoogRE)
		}
		resRE := regexp.MustCompile(resPrecondRE)
		topicRE := regexp.MustCompile(topicPrecondRE)
		googRE := regexp.MustCompile(topicNoGoogRE)
		subRE := regexp.MustCompile(subPrecondRE)
		subGoogRE := regexp.MustCompile(subNoGoogRE)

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
		seenSub := map[string]string{}
		for _, ds := range datasets {
			res, topic, sub := spec.derive(ds)
			if !resRE.MatchString(res) || len(res) > 64 {
				t.Errorf("dataset_id %q produced invalid reservation name %q (len=%d)", ds, res, len(res))
			}
			if !topicRE.MatchString(topic) || googRE.MatchString(topic) || len(topic) > 255 {
				t.Errorf("dataset_id %q produced invalid topic name %q (len=%d)", ds, topic, len(topic))
			}
			if !subRE.MatchString(sub) || subGoogRE.MatchString(sub) || len(sub) > 255 {
				t.Errorf("dataset_id %q produced invalid subscription name %q (len=%d)", ds, sub, len(sub))
			}
			if ds == "otel" && (res != "otel-cq-otel" || topic != "otel-alerts-otel" || sub != "otel-alerts-bq-otel") {
				t.Errorf("dataset_id %q = (%q, %q, %q), want (\"otel-cq-otel\", \"otel-alerts-otel\", \"otel-alerts-bq-otel\")", ds, res, topic, sub)
			}
			if tfDir != "" {
				tfCtx, tfCancel := context.WithTimeout(context.Background(), 60*time.Second)
				cmd := newBoundedCommand(tfCtx, tfBin, "-chdir="+tfDir, "console", "-var=dataset_id="+ds)
				cmd.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1")
				cmd.Stdin = strings.NewReader("jsonencode([local.continuous_query_reservation_name, local.otel_alerts_topic_name, local.otel_alerts_subscription_name])\n")
				out, err := cmd.CombinedOutput()
				tfCancel()
				if err != nil {
					t.Fatalf("terraform console for dataset_id %q failed: %v\n%s", ds, err, out)
				}
				var encoded string
				if err := json.Unmarshal(bytes.TrimSpace(out), &encoded); err != nil {
					t.Fatalf("unquoting terraform console output %q: %v", out, err)
				}
				var hclTriple [3]string
				if err := json.Unmarshal([]byte(encoded), &hclTriple); err != nil {
					t.Fatalf("unmarshaling terraform console JSON %q: %v", encoded, err)
				}
				if hclTriple[0] != res || hclTriple[1] != topic || hclTriple[2] != sub {
					t.Errorf("terraform console for %q = (%q, %q, %q), parsed spec derived (%q, %q, %q)", ds, hclTriple[0], hclTriple[1], hclTriple[2], res, topic, sub)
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
			if prev, exists := seenSub[sub]; exists {
				t.Errorf("subscription name collision between %q and %q: %q", prev, ds, sub)
			}
			seenSub[sub] = ds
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
