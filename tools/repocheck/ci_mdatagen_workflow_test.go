// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const ciMdatagenVerifyStepName = "Verify generated files are up to date"

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// extractCIMdatagenVerifyRun validates the metadata of the mdatagen drift-check
// step in ci.yml's build-checks job and returns its run script and effective
// shell ("" for GitHub Actions' default `bash -e` or "bash" for `-eo pipefail`).
func extractCIMdatagenVerifyRun(ciYAML string) (runScript, effShell string, err error) {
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
		return "", "", fmt.Errorf("unmarshaling ci.yml: %w", err)
	}
	job, ok := wf.Jobs[ciBuildChecksJob]
	if !ok {
		return "", "", fmt.Errorf("ci.yml is missing the %s job", ciBuildChecksJob)
	}
	if !unconditionalReleaseStep(job.If) {
		return "", "", fmt.Errorf("ci.yml %s job must run unconditionally, got if=%v", ciBuildChecksJob, job.If)
	}
	if continueOnErrorSet(job.ContinueOnError) {
		return "", "", fmt.Errorf("ci.yml %s job must not set continue-on-error (%v)", ciBuildChecksJob, job.ContinueOnError)
	}

	var (
		step  ciWorkflowStep
		count int
	)
	for _, s := range job.Steps {
		if strings.TrimSpace(s.Name) == ciMdatagenVerifyStepName {
			step = s
			count++
		}
	}
	if count != 1 {
		return "", "", fmt.Errorf("ci.yml %s job defines step %q %d times, want 1", ciBuildChecksJob, ciMdatagenVerifyStepName, count)
	}

	effShell = firstNonEmpty(step.Shell, job.Defaults.Run.Shell, wf.Defaults.Run.Shell)
	effDir := firstNonEmpty(step.WorkingDirectory, job.Defaults.Run.WorkingDirectory, wf.Defaults.Run.WorkingDirectory)
	switch {
	case step.Uses != "":
		return "", "", fmt.Errorf("ci.yml %q step must use run, not uses=%q", ciMdatagenVerifyStepName, step.Uses)
	case !unconditionalReleaseStep(step.If):
		return "", "", fmt.Errorf("ci.yml %q step must run unconditionally, got if=%v", ciMdatagenVerifyStepName, step.If)
	case continueOnErrorSet(step.ContinueOnError):
		return "", "", fmt.Errorf("ci.yml %q step must not set continue-on-error (%v)", ciMdatagenVerifyStepName, step.ContinueOnError)
	case !prepareReleaseGateShellAllowed(effShell):
		return "", "", fmt.Errorf("ci.yml %q step uses disallowed shell %q", ciMdatagenVerifyStepName, effShell)
	case !isRootWorkingDirectory(effDir):
		return "", "", fmt.Errorf("ci.yml %q step uses non-root working-directory %q", ciMdatagenVerifyStepName, effDir)
	case len(wf.Env)+len(job.Env)+len(step.Env) != 0:
		return "", "", fmt.Errorf("ci.yml %q step must not depend on env (workflow %v, job %v, step %v)", ciMdatagenVerifyStepName, wf.Env, job.Env, step.Env)
	case strings.TrimSpace(step.Run) == "":
		return "", "", fmt.Errorf("ci.yml %q step has an empty run script", ciMdatagenVerifyStepName)
	case strings.Contains(step.Run, "${{"):
		return "", "", fmt.Errorf("ci.yml %q step must not interpolate GitHub Actions expressions (${{) in run", ciMdatagenVerifyStepName)
	}
	return step.Run, effShell, nil
}

func TestCIMdatagenVerifyWorkflowMetadata(t *testing.T) {
	ciYAML := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	if _, _, err := extractCIMdatagenVerifyRun(ciYAML); err != nil {
		t.Fatalf("extractCIMdatagenVerifyRun(ci.yml): %v", err)
	}

	wfStepYAML := func(wfExtra, jobExtra, stepExtra string) string {
		return wfExtra + "jobs:\n  build-checks:\n" + jobExtra + "    steps:\n      - name: " + ciMdatagenVerifyStepName + "\n" + stepExtra
	}
	for _, tc := range []struct {
		name, yaml, want string
	}{
		{"missing_job", "jobs:\n  other:\n    steps:\n      - name: " + ciMdatagenVerifyStepName + "\n        run: make mdatagen\n", "missing the build-checks job"},
		{"job_if_false", wfStepYAML("", "    if: false\n", "        run: make mdatagen\n"), "must run unconditionally"},
		{"job_continue_on_error", wfStepYAML("", "    continue-on-error: true\n", "        run: make mdatagen\n"), "continue-on-error"},
		{"missing_step", "jobs:\n  build-checks:\n    steps:\n      - name: Build\n        run: go build ./...\n", "0 times, want 1"},
		{"duplicate_step", wfStepYAML("", "", "        run: make mdatagen\n      - name: "+ciMdatagenVerifyStepName+"\n        run: make mdatagen\n"), "2 times, want 1"},
		{"step_if_false", wfStepYAML("", "", "        if: false\n        run: make mdatagen\n"), "must run unconditionally"},
		{"continue_on_error", wfStepYAML("", "", "        continue-on-error: true\n        run: make mdatagen\n"), "continue-on-error"},
		{"step_shell_sh", wfStepYAML("", "", "        shell: sh\n        run: make mdatagen\n"), "disallowed shell"},
		{"job_default_shell_sh", wfStepYAML("", "    defaults:\n      run:\n        shell: sh\n", "        run: make mdatagen\n"), "disallowed shell"},
		{"wf_default_shell_sh", wfStepYAML("defaults:\n  run:\n    shell: sh\n", "", "        run: make mdatagen\n"), "disallowed shell"},
		{"non_root_workdir", wfStepYAML("", "", "        working-directory: tools\n        run: make mdatagen\n"), "working-directory"},
		{"job_default_workdir", wfStepYAML("", "    defaults:\n      run:\n        working-directory: tools\n", "        run: make mdatagen\n"), "working-directory"},
		{"wf_default_workdir", wfStepYAML("defaults:\n  run:\n    working-directory: tools\n", "", "        run: make mdatagen\n"), "working-directory"},
		{"wf_env", wfStepYAML("env:\n  MAKEFLAGS: -n\n", "", "        run: make mdatagen\n"), "must not depend on env"},
		{"job_env", wfStepYAML("", "    env:\n      MAKEFLAGS: -n\n", "        run: make mdatagen\n"), "must not depend on env"},
		{"step_env", wfStepYAML("", "", "        env:\n          MDATAGEN_FILES: metadata.yaml\n        run: make mdatagen\n"), "must not depend on env"},
		{"uses_step", wfStepYAML("", "", "        uses: actions/checkout@v4\n"), "must use run"},
		{"empty_run", wfStepYAML("", "", "        run: \"   \"\n"), "empty run script"},
		{"gha_expression_in_run", wfStepYAML("", "", "        run: \"if [ '${{ true }}' != 'true' ]; then make mdatagen; fi\"\n"), "must not interpolate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := extractCIMdatagenVerifyRun(tc.yaml); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("extractCIMdatagenVerifyRun(%s) = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}
