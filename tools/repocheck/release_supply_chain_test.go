// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type supplyChainStep struct {
	ID    string            `yaml:"id"`
	Name  string            `yaml:"name"`
	Uses  string            `yaml:"uses"`
	Shell string            `yaml:"shell"`
	If    any               `yaml:"if,omitempty"`
	Run   string            `yaml:"run"`
	Env   map[string]string `yaml:"env"`
	With  map[string]any    `yaml:"with"`
}

type supplyChainWorkflow struct {
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress any    `yaml:"cancel-in-progress"`
		Queue            string `yaml:"queue"`
	} `yaml:"concurrency"`
	Jobs struct {
		Preflight struct {
			If          any               `yaml:"if,omitempty"`
			Permissions map[string]string `yaml:"permissions"`
			Outputs     map[string]string `yaml:"outputs"`
			Steps       []supplyChainStep `yaml:"steps"`
		} `yaml:"preflight"`
		Release struct {
			Needs       []string          `yaml:"needs"`
			If          any               `yaml:"if,omitempty"`
			Permissions map[string]string `yaml:"permissions"`
			Outputs     map[string]string `yaml:"outputs"`
			Steps       []supplyChainStep `yaml:"steps"`
		} `yaml:"release"`
		SubmitExitGate struct {
			Needs       []string          `yaml:"needs"`
			If          any               `yaml:"if,omitempty"`
			Permissions map[string]string `yaml:"permissions"`
			Outputs     map[string]string `yaml:"outputs"`
			Steps       []supplyChainStep `yaml:"steps"`
		} `yaml:"submit-exit-gate"`
		PromoteLatest struct {
			Concurrency struct {
				Group            string `yaml:"group"`
				CancelInProgress any    `yaml:"cancel-in-progress"`
				Queue            string `yaml:"queue"`
			} `yaml:"concurrency"`
			Needs       []string          `yaml:"needs"`
			If          any               `yaml:"if,omitempty"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []supplyChainStep `yaml:"steps"`
		} `yaml:"promote-latest"`
	} `yaml:"jobs"`
}

// The actions behind the release protections, pinned to full commit SHAs as
// every workflow action is. The tag each SHA resolves to is the trailing
// comment on its uses line in release.yml; bump both together.
const (
	checkoutActionV7        = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	setupBuildxV4           = "docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069"
	dockerLoginV4           = "docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550"
	attestBuildProvenanceV4 = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
	cosignInstallerV4       = "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab"
	downloadSyftV0          = "anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56"
	gcpAuthV3               = "google-github-actions/auth@7c6bc770dae815cd3e89ee6cdf493a5fab2cc093"
	gcpSetupGcloudV3        = "google-github-actions/setup-gcloud@aa5489c8933f4cc7a4f7d45035b3b1440c9c10db"
	exitGateWIFProvider     = "projects/305452601764/locations/global/workloadIdentityPools/builders/providers/github"

	// GitHub Actions rejects expressions/inlined run blocks above 21,000 chars.
	// Enforce a strict 20,000-char ceiling across every workflow run step.
	maxWorkflowRunStepChars = 20000

	releaseCommonScriptPath                = "scripts/release/common.sh"
	releasePreflightScriptPath             = "scripts/release/preflight.sh"
	releaseReconcileScriptPath             = "scripts/release/reconcile_container.sh"
	releaseResolveManifestDigestScriptPath = "scripts/release/resolve_manifest_digest.sh"
	releaseStageScriptPath                 = "scripts/release/stage_exit_gate_assets.sh"
	releaseSubmitScriptPath                = "scripts/release/submit_exit_gate.sh"
	releasePromoteScriptPath               = "scripts/release/promote_latest.sh"
)

var releaseScriptPaths = []string{
	releaseCommonScriptPath,
	releasePreflightScriptPath,
	releaseReconcileScriptPath,
	releaseResolveManifestDigestScriptPath,
	releaseStageScriptPath,
	releaseSubmitScriptPath,
	releasePromoteScriptPath,
}

var executableReleaseScriptPaths = []string{
	releasePreflightScriptPath,
	releaseReconcileScriptPath,
	releaseResolveManifestDigestScriptPath,
	releaseStageScriptPath,
	releaseSubmitScriptPath,
	releasePromoteScriptPath,
}

type supplyChainBundle struct {
	wf      supplyChainWorkflow
	scripts map[string]string
}

func effectiveReleaseScript(step supplyChainStep, scriptPath string, scripts map[string]string) (string, error) {
	wantCmd := "bash ./" + scriptPath
	if strings.TrimSpace(step.Run) != wantCmd {
		return "", fmt.Errorf("step %s run = %q, want exact %q", step.Name, step.Run, wantCmd)
	}
	scriptBody, ok := scripts[scriptPath]
	if !ok || strings.TrimSpace(scriptBody) == "" {
		return "", fmt.Errorf("missing checked-in release script %s", scriptPath)
	}
	commonBody, ok := scripts[releaseCommonScriptPath]
	if !ok || strings.TrimSpace(commonBody) == "" {
		return "", fmt.Errorf("missing shared release helper script %s", releaseCommonScriptPath)
	}
	if !strings.Contains(scriptBody, `source "${SCRIPT_DIR}/common.sh"`) {
		return "", fmt.Errorf("release script %s does not source common.sh", scriptPath)
	}
	return scriptBody + "\n" + commonBody, nil
}

// These protections must run on every successful release. Restrict conditions
// to the default or an explicit success() rather than guessing at expressions.
func unconditionalReleaseStep(condition any) bool {
	return condition == nil || condition == "success()" || condition == "${{ success() }}"
}

func checkSupplyChainBundle(b supplyChainBundle) (supplyChainStep, error) {
	wf := b.wf
	scripts := b.scripts
	if err := checkReleaseScriptsBash32Compatibility(scripts); err != nil {
		return supplyChainStep{}, err
	}
	commonCodeLines := prepareReleaseScriptLines(scripts[releaseCommonScriptPath])
	commonCode := strings.Join(commonCodeLines, "\n")
	commonActiveLines, err := activeBashCodeLinesChecked(scripts[releaseCommonScriptPath])
	if err != nil {
		return supplyChainStep{}, fmt.Errorf("%s: %w", releaseCommonScriptPath, err)
	}
	commonActive := strings.Join(commonActiveLines, "\n")
	effectiveCode := func(step supplyChainStep, scriptPath string) (string, []string, string, error) {
		if _, err := effectiveReleaseScript(step, scriptPath, scripts); err != nil {
			return "", nil, "", err
		}
		stepActiveLines, err := activeBashCodeLinesChecked(scripts[scriptPath])
		if err != nil {
			return "", nil, "", fmt.Errorf("%s: %w", scriptPath, err)
		}
		stepActive := strings.Join(stepActiveLines, "\n")
		if strings.Contains(stepActive, "--certificate-identity-regexp") || strings.Contains(commonActive, "--certificate-identity-regexp") {
			return "", nil, "", fmt.Errorf("%s must not use wildcard --certificate-identity-regexp", scriptPath)
		}
		stepCodeLines := prepareReleaseScriptLines(scripts[scriptPath])
		stepCode := strings.Join(stepCodeLines, "\n")
		combinedLines := append(slices.Clone(stepCodeLines), commonCodeLines...)
		return stepCode, combinedLines, stepCode + "\n" + commonCode, nil
	}
	if !strings.Contains(wf.Concurrency.Group, "inputs.tag || github.ref_name") {
		return supplyChainStep{}, fmt.Errorf("concurrency.group = %q, want tag/ref grouping", wf.Concurrency.Group)
	}
	if wf.Concurrency.CancelInProgress != false {
		return supplyChainStep{}, fmt.Errorf("concurrency.cancel-in-progress = %v, want false", wf.Concurrency.CancelInProgress)
	}
	if wf.Concurrency.Queue != "max" {
		return supplyChainStep{}, fmt.Errorf("concurrency.queue = %q, want max so retries cannot displace forced resubmissions", wf.Concurrency.Queue)
	}

	// Preflight runs unconditionally before any container or archive publish.
	if !unconditionalReleaseStep(wf.Jobs.Preflight.If) {
		return supplyChainStep{}, fmt.Errorf("preflight job has conditional gate: %v", wf.Jobs.Preflight.If)
	}
	if wf.Jobs.Preflight.Permissions["contents"] != "read" ||
		wf.Jobs.Preflight.Permissions["id-token"] != "write" ||
		wf.Jobs.Preflight.Permissions["packages"] != "read" ||
		wf.Jobs.Preflight.Permissions["attestations"] != "read" {
		return supplyChainStep{}, fmt.Errorf("preflight permissions = %v, want contents:read, id-token:write, packages:read, attestations:read", wf.Jobs.Preflight.Permissions)
	}
	if len(wf.Jobs.Preflight.Permissions) != 4 {
		return supplyChainStep{}, fmt.Errorf("preflight permissions = %v, want strictly {contents: read, id-token: write, packages: read, attestations: read}", wf.Jobs.Preflight.Permissions)
	}
	preflightPos := map[string]int{}
	for i, step := range wf.Jobs.Preflight.Steps {
		if len(step.Run) > maxWorkflowRunStepChars {
			return supplyChainStep{}, fmt.Errorf("preflight %s run step length %d exceeds %d", step.Name, len(step.Run), maxWorkflowRunStepChars)
		}
		if strings.Contains(step.Run, "${{") {
			return supplyChainStep{}, fmt.Errorf("preflight %s interpolates an expression directly into shell", step.Name)
		}
		key := ""
		switch {
		case step.Uses == checkoutActionV7:
			key = "checkout"
			if step.With["persist-credentials"] != false {
				return supplyChainStep{}, fmt.Errorf("preflight checkout must set persist-credentials: false")
			}
			if step.With["fetch-depth"] != 0 {
				return supplyChainStep{}, fmt.Errorf("preflight checkout must set fetch-depth: 0, got %v", step.With["fetch-depth"])
			}
		case step.ID == "verify_ref", step.ID == "check_submission":
			key = step.ID
		case step.Uses == gcpAuthV3 && step.With["workload_identity_provider"] == exitGateWIFProvider:
			key = "auth"
		case step.Uses == gcpSetupGcloudV3:
			key = "gcloud"
		case step.Uses == setupBuildxV4:
			key = "setup_buildx"
		case step.Uses == dockerLoginV4 && step.With["registry"] == "ghcr.io":
			key = "ghcr_login"
		case step.Uses == cosignInstallerV4 && step.With["cosign-release"] == "v2.4.3":
			key = "cosign"
		}
		if key == "" {
			continue
		}
		if !unconditionalReleaseStep(step.If) {
			return supplyChainStep{}, fmt.Errorf("preflight %s has conditional protection: %v", key, step.If)
		}
		if _, exists := preflightPos[key]; exists {
			return supplyChainStep{}, fmt.Errorf("duplicate preflight protection %s", key)
		}
		preflightPos[key] = i
		switch key {
		case "verify_ref":
			if step.Shell != "bash" {
				return supplyChainStep{}, fmt.Errorf("preflight verify_ref requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"GITHUB_REF_FULL", "${{ github.ref }}"},
				{"FORCE_RESUBMIT", "${{ inputs.force_resubmit || false }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return supplyChainStep{}, fmt.Errorf("preflight verify_ref env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
		case "check_submission":
			if step.Shell != "bash" {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
				{"RUN_ID", "${{ github.run_id }}"},
				{"FORCE_RESUBMIT", "${{ inputs.force_resubmit || false }}"},
				{"GHCR_ACTOR", "${{ github.actor }}"},
				{"GHCR_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GH_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GITHUB_REPOSITORY", "${{ github.repository }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return supplyChainStep{}, fmt.Errorf("preflight check_submission env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			preflightCode, scriptCodeLines, scriptCode, err := effectiveCode(step, releasePreflightScriptPath)
			if err != nil {
				return supplyChainStep{}, err
			}
			if strings.Contains(scriptCode, "--certificate-identity-regexp") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must not use wildcard --certificate-identity-regexp")
			}
			if !strings.Contains(scriptCode, "${RELEASE_COSIGN_IDENTITY_BASE}${") || !strings.Contains(scriptCode, "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission missing exact @refs/tags/ certificate identity")
			}
			if !strings.Contains(scriptCode, "gh attestation verify") ||
				!strings.Contains(scriptCode, "--bundle-from-oci") ||
				!strings.Contains(scriptCode, "https://slsa.dev/provenance/v1") ||
				!strings.Contains(scriptCode, `--source-digest "${commit_sha}"`) {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission missing gh attestation verify --bundle-from-oci --predicate-type https://slsa.dev/provenance/v1 --source-digest")
			}
			if !strings.Contains(scriptCode, `"${RELEASE_GHCR_IMAGE}@${existing_digest}" >&2`) {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must redirect cosign verify stdout to stderr in inspect_ghcr_container_provenance")
			}
			if !strings.Contains(preflightCode, `verify_changelog_attestation "${verify_dir}/EXIT_GATE_CHANGELOG" "${GITHUB_REPOSITORY}" "${RELEASE_TAG}" "${COMMIT_SHA}"`) ||
				!strings.Contains(commonCode, `gh attestation verify "${changelog_path}"`) ||
				!strings.Contains(commonCode, `--format json`) ||
				!strings.Contains(commonCode, `.verificationResult.statement.subject`) ||
				!strings.Contains(commonCode, `((.name // "") == "EXIT_GATE_CHANGELOG"`) {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission missing subject-bound EXIT_GATE_CHANGELOG SLSA attestation verification")
			}
			if !strings.Contains(scriptCode, `| .version`+"\n"+`| select(type == "string")`) ||
				!strings.Contains(scriptCode, `expected a single JSON document in Exit Gate manifest`) ||
				!strings.Contains(scriptCode, `expected_staging_ver="t-${tag_hash}-${commit_short}"`) ||
				!strings.Contains(scriptCode, `select(. == $expected_ver)`) {
				return supplyChainStep{}, fmt.Errorf("validate_existing_manifest must slurp single JSON doc, require string .version, and bind t-${tag_hash}-${commit_short}")
			}
			if !strings.Contains(scriptCode, `indeterminate download mismatch." >&2`+"\n"+`return 2`) {
				return supplyChainStep{}, fmt.Errorf("download_ar_file_verified must return indeterminate rc=2 on downloaded vs listed hash mismatch")
			}
			if !strings.Contains(scriptCode, "gcloud artifacts files download") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission missing remote checksums.txt download")
			}
			if !strings.Contains(scriptCode, "noncurrent_time") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must filter noncurrent GCS manifests")
			}
			if !strings.Contains(scriptCode, "objects describe") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must read manifest promote_eligible metadata")
			}
			if !strings.Contains(scriptCode, "/referrers/") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission missing OCI referrers check for provenance classification")
			}
			if strings.Contains(scriptCode, ".manifests // []") || !strings.Contains(scriptCode, "(.manifests | type)") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must require an explicit OCI referrers .manifests array")
			}
			if err := checkBoundedAwkWindows(scripts[releaseCommonScriptPath]); err != nil {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission bounded awk window check: %w", err)
			}
			validateManifestBody, err := extractBashFunctionBody(scripts[releaseCommonScriptPath], "validate_existing_manifest", validateExistingManifestFuncRE)
			if err != nil {
				return supplyChainStep{}, fmt.Errorf("validate_existing_manifest check: %w", err)
			}
			validateActiveLines, err := activeBashCodeLinesChecked(validateManifestBody)
			if err != nil {
				return supplyChainStep{}, fmt.Errorf("validate_existing_manifest check: %w", err)
			}
			if strings.Contains(strings.Join(validateActiveLines, "\n"), "|| true") {
				return supplyChainStep{}, fmt.Errorf("validate_existing_manifest must not discard validation errors with || true")
			}
			if strings.Contains(scriptCode, `tr -d '\r' < "${hdr_file}"`) ||
				strings.Contains(scriptCode, `[ -n "${final_headers}" ] && ! next_url`) ||
				!strings.Contains(scriptCode, "extract_next_referrers_url") ||
				!strings.Contains(scriptCode, "RELEASE_MAX_REFERRERS_PAGES") ||
				!strings.Contains(scriptCode, `extract_next_referrers_url "${ref_hdr_file}" "${existing_digest}" "${url}"`) ||
				!strings.Contains(scriptCode, `check_referrers_filters_applied "${ref_hdr_file}" "${existing_digest}"`) ||
				!strings.Contains(scriptCode, `extract_final_http_headers "${hdr_file}"`) ||
				!strings.Contains(scriptCode, `final_hdrs="$(extract_final_http_headers "${hdr_file}")"`) ||
				!strings.Contains(scriptCode, `final_headers="$(extract_final_http_headers "${hdr_file}")"`) ||
				!strings.Contains(scriptCode, `LC_ALL=C awk`) ||
				!strings.Contains(scriptCode, "has_disallowed_ctl($0)") ||
				!strings.Contains(scriptCode, "can_have_trailers = block_allows_trailers()") ||
				!strings.Contains(scriptCode, `set -o pipefail`) ||
				!strings.Contains(scriptCode, `od -An -v -tx1`) ||
				!strings.Contains(scriptCode, `tok == "00"`) ||
				!strings.Contains(scriptCode, `last != "0a"`) ||
				!strings.Contains(scriptCode, `parse_te_header(`) ||
				// Static source-fragment change-detection pins on bounded windowing and
				// binary-counter carry stacks (checked on non-comment executable lines so
				// comments cannot satisfy them); behavioral boundary and scaling coverage
				// lives in TestReleaseScriptsBaseline.
				strings.Contains(scriptCode, `substr(fval, pos, 1)`) ||
				strings.Contains(scriptCode, `coding = coding ch`) ||
				strings.Contains(scriptCode, `pname = pname ch`) ||
				strings.Contains(scriptCode, `pval = pval ch`) ||
				!strings.Contains(scriptCode, `fold_push(`) ||
				!strings.Contains(scriptCode, `fold_flush(`) ||
				!slices.Contains(scriptCodeLines, `fold_sz[fold_top] = 1`) ||
				!slices.Contains(scriptCodeLines, `delete fold_stk[fold_top]`) ||
				strings.Contains(scriptCode, `lines[n] = lines[n] cont`) ||
				!strings.Contains(scriptCode, `qbuf_push(`) ||
				!strings.Contains(scriptCode, `qbuf_flush(`) ||
				!slices.Contains(scriptCodeLines, `sz[st["top"]] = 1`) ||
				!slices.Contains(scriptCodeLines, `delete stk[st["top"]]`) ||
				!slices.Contains(scriptCodeLines, `qbuf_push(stk, sz, st, win)`) ||
				!slices.Contains(scriptCodeLines, `qbuf_push(stk, sz, st, sprintf("%c", code))`) ||
				strings.Contains(scriptCode, `res = res `) ||
				!slices.Contains(scriptCodeLines, `qbuf_push(ustk, usz, ust, tok_chunk)`) ||
				!slices.Contains(scriptCodeLines, `qbuf_push(qstk, qsz, qst, substr(win, 1, RLENGTH))`) ||
				strings.Contains(scriptCode, `pval = pval vc`) ||
				!strings.Contains(scriptCode, `coding == "chunked" || coding == "gzip" || coding == "deflate" || coding == "compress" || coding == "x-gzip" || coding == "x-compress"`) ||
				!strings.Contains(scriptCode, `if (has_param) {`) ||
				!strings.Contains(scriptCode, `te_state["chunked_count"] == 1`) ||
				!strings.Contains(scriptCode, `(saw_status && (in_hdr || last_status < 200))`) ||
				!strings.Contains(scriptCode, `sub(/\r$/, "")`) ||
				!strings.Contains(scriptCode, `index($0, "\r")`) ||
				!strings.Contains(scriptCode, `last_status < 200`) ||
				!strings.Contains(scriptCode, `tname == "link" || tname == "oci-filters-applied" || tname == "docker-content-digest"`) ||
				!strings.Contains(scriptCode, `if [ ! -r "${hdr_file}" ]; then`) ||
				!strings.Contains(scriptCode, "expect_status = 1") ||
				!strings.Contains(scriptCode, "expect_status &&") ||
				!strings.Contains(scriptCode, "saw_block_end") ||
				!strings.Contains(scriptCode, "first_seg") ||
				!strings.Contains(scriptCode, `index(first_seg, ":")`) ||
				!strings.Contains(scriptCode, `tolower($0) ~ /^docker-content-digest:/`) ||
				!strings.Contains(scriptCode, "valid_rfc3986_raw_path") ||
				!strings.Contains(scriptCode, "resolve_rfc3986_target") ||
				!strings.Contains(scriptCode, `\\A(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}|sha512:[a-f0-9]{128})\\z`) ||
				!strings.Contains(scriptCode, "artifact_type_signature") ||
				!strings.Contains(scriptCode, "clause_rel_count != 1") ||
				!strings.Contains(scriptCode, "jq -ser") ||
				!strings.Contains(scriptCode, "valid_descriptor") {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must enforce strict OCI referrers final-header isolation, digest header parsing, filters-applied, SHA digest allowlist, RFC 3986 raw path & Link resolution, and artifactType pagination checks")
			}
			if strings.Contains(scriptCode, ".name // empty") || !strings.Contains(scriptCode, "malformed GCS listing entry") {
				return supplyChainStep{}, fmt.Errorf("list_tag_commit_manifests must require a non-empty string .name on every GCS listing entry")
			}
			preflightActiveLines, err := activeBashCodeLinesChecked(scripts[releasePreflightScriptPath])
			if err != nil {
				return supplyChainStep{}, fmt.Errorf("%s: %w", releasePreflightScriptPath, err)
			}
			preflightActive := strings.Join(preflightActiveLines, "\n")
			if (strings.Contains(preflightCode, "validate_existing_manifest") && strings.Contains(preflightCode, "|| true")) ||
				(strings.Contains(preflightActive, "validate_existing_manifest") && strings.Contains(preflightActive, "|| true")) {
				return supplyChainStep{}, fmt.Errorf("preflight check_submission must not discard manifest validation errors with || true")
			}
		}
	}
	for _, key := range []string{"checkout", "verify_ref", "auth", "gcloud", "setup_buildx", "ghcr_login", "cosign", "check_submission"} {
		if _, ok := preflightPos[key]; !ok {
			return supplyChainStep{}, fmt.Errorf("missing preflight protection %s", key)
		}
	}
	for _, pair := range [][2]string{
		{"checkout", "verify_ref"}, {"verify_ref", "check_submission"},
		{"auth", "gcloud"}, {"gcloud", "check_submission"},
		{"setup_buildx", "ghcr_login"}, {"ghcr_login", "check_submission"},
		{"cosign", "check_submission"},
	} {
		if preflightPos[pair[0]] >= preflightPos[pair[1]] {
			return supplyChainStep{}, fmt.Errorf("preflight %s must precede %s", pair[0], pair[1])
		}
	}
	for _, outKey := range []string{
		"action", "prior_staging_version", "manifest_uri", "staging_version",
		"submission_status", "container_exists", "container_provenance_verified",
		"container_digest", "ar_staged_partial", "promote_eligible",
	} {
		want := "${{ steps.check_submission.outputs." + outKey + " }}"
		if wf.Jobs.Preflight.Outputs[outKey] != want {
			return supplyChainStep{}, fmt.Errorf("preflight output %s = %q, want %q", outKey, wf.Jobs.Preflight.Outputs[outKey], want)
		}
	}

	// Release requires preflight action == 'full_release' so retries, staged
	// manifest retries, and forced resubmissions never rebuild unnecessarily.
	if !slices.Equal(wf.Jobs.Release.Needs, []string{"preflight"}) {
		return supplyChainStep{}, fmt.Errorf("release job needs = %v, want [preflight]", wf.Jobs.Release.Needs)
	}
	const wantReleaseIf = "${{ needs.preflight.outputs.action == 'full_release' }}"
	if wf.Jobs.Release.If != wantReleaseIf {
		return supplyChainStep{}, fmt.Errorf("release job if = %v, want %q", wf.Jobs.Release.If, wantReleaseIf)
	}
	if wf.Jobs.Release.Outputs["digest"] != "${{ steps.manifest_digest.outputs.digest }}" {
		return supplyChainStep{}, fmt.Errorf("release output digest = %q, want ${{ steps.manifest_digest.outputs.digest }}", wf.Jobs.Release.Outputs["digest"])
	}
	if wf.Jobs.Release.Outputs["staging_version"] != "${{ steps.stage_exit_gate_assets.outputs.staging_version }}" {
		return supplyChainStep{}, fmt.Errorf("release output staging_version = %q, want ${{ steps.stage_exit_gate_assets.outputs.staging_version }}", wf.Jobs.Release.Outputs["staging_version"])
	}

	positions := map[string]int{}
	var sbom supplyChainStep
	for i, step := range wf.Jobs.Release.Steps {
		if len(step.Run) > maxWorkflowRunStepChars {
			return sbom, fmt.Errorf("%s run step length %d exceeds %d", step.Name, len(step.Run), maxWorkflowRunStepChars)
		}
		if strings.Contains(step.Run, "${{") {
			return sbom, fmt.Errorf("%s interpolates an expression directly into shell", step.Name)
		}
		if step.ID == "promote_latest" || step.ID == "exit_gate_submit" {
			return sbom, fmt.Errorf("jobs.release must not run %s inline (moved to dedicated job)", step.ID)
		}
		key := ""
		switch {
		case step.ID == "release_dedup_guard", step.ID == "reconcile_container", step.ID == "build", step.ID == "manifest_digest", step.ID == "verify_container_provenance", step.ID == "changelog_file", step.ID == "container_sbom", step.ID == "stage_exit_gate_assets":
			key = step.ID
		case step.Name == "Verify signed container manifest":
			key = "verify_container_sig"
		case step.Uses == setupBuildxV4:
			key = "setup_buildx"
		case step.Uses == dockerLoginV4 && step.With["registry"] == "ghcr.io":
			key = "ghcr_login"
		case step.Uses == gcpAuthV3 && step.With["workload_identity_provider"] == exitGateWIFProvider:
			key = "exit_gate_auth"
		case step.Uses == gcpSetupGcloudV3:
			key = "exit_gate_gcloud"
		case step.Uses == attestBuildProvenanceV4:
			switch {
			case step.With["subject-name"] == "ghcr.io/googlecloudplatform/bq-otel-collector" &&
				step.With["subject-digest"] == "${{ steps.manifest_digest.outputs.digest }}" &&
				(step.With["push-to-registry"] == true || step.With["push-to-registry"] == "true"):
				key = "container_provenance"
			case step.With["subject-path"] == "dist/checksums.txt":
				key = "binary_provenance"
			case step.ID == "changelog_provenance" && step.With["subject-path"] == "${{ steps.changelog_file.outputs.path }}":
				key = "changelog_provenance"
			}
		case step.Uses == cosignInstallerV4 && step.With["cosign-release"] == "v2.4.3":
			key = "cosign"
		case step.Uses == downloadSyftV0:
			key = "syft"
		}
		if key == "" {
			continue
		}
		switch key {
		case "container_provenance":
			const wantCond = "${{ steps.reconcile_container.outputs.container_exists != 'true' }}"
			if step.If != wantCond {
				return sbom, fmt.Errorf("container_provenance if = %v, want strictly %q (never attest reused image digests)", step.If, wantCond)
			}
		case "changelog_provenance":
			const wantCond = "${{ steps.changelog_file.outputs.exists == 'true' }}"
			if step.If != wantCond {
				return sbom, fmt.Errorf("changelog_provenance if = %v, want %q", step.If, wantCond)
			}
		default:
			if !unconditionalReleaseStep(step.If) {
				return sbom, fmt.Errorf("%s has conditional protection: %v", key, step.If)
			}
		}
		if _, exists := positions[key]; exists {
			return sbom, fmt.Errorf("duplicate protection %s", key)
		}
		positions[key] = i
		switch key {
		case "release_dedup_guard":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("release_dedup_guard requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
				{"FORCE_RESUBMIT", "${{ inputs.force_resubmit || false }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("release_dedup_guard env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			if _, err := activeBashCodeLinesChecked(step.Run); err != nil {
				return sbom, fmt.Errorf("release_dedup_guard: %w", err)
			}
			runCode := strings.Join(prepareReleaseScriptLines(step.Run), "\n")
			if !strings.Contains(runCode, "noncurrent_time") ||
				strings.Contains(runCode, ".name // empty") ||
				!strings.Contains(runCode, "malformed GCS listing entry") {
				return sbom, fmt.Errorf("release_dedup_guard must filter noncurrent GCS manifests and require a non-empty string .name on every entry")
			}
		case "reconcile_container":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("reconcile_container requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
				{"GHCR_ACTOR", "${{ github.actor }}"},
				{"GHCR_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GH_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GITHUB_REPOSITORY", "${{ github.repository }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("reconcile_container env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			_, _, reconcileCode, err := effectiveCode(step, releaseReconcileScriptPath)
			if err != nil {
				return sbom, err
			}
			if strings.Contains(reconcileCode, "container_needs_attestation") {
				return sbom, fmt.Errorf("reconcile_container must not emit container_needs_attestation for reused images")
			}
			if strings.Contains(reconcileCode, "--certificate-identity-regexp") {
				return sbom, fmt.Errorf("reconcile_container must not use wildcard --certificate-identity-regexp")
			}
			if !strings.Contains(reconcileCode, "${RELEASE_COSIGN_IDENTITY_BASE}${") || !strings.Contains(reconcileCode, "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/") {
				return sbom, fmt.Errorf("reconcile_container missing exact @refs/tags/ certificate identity")
			}
			if !strings.Contains(reconcileCode, "gh attestation verify") ||
				!strings.Contains(reconcileCode, "--bundle-from-oci") ||
				!strings.Contains(reconcileCode, "https://slsa.dev/provenance/v1") {
				return sbom, fmt.Errorf("reconcile_container missing gh attestation verify --bundle-from-oci --predicate-type https://slsa.dev/provenance/v1")
			}
			if !strings.Contains(reconcileCode, "/referrers/") || strings.Contains(reconcileCode, ".manifests // []") || !strings.Contains(reconcileCode, "extract_next_referrers_url") {
				return sbom, fmt.Errorf("reconcile_container missing strict paginated OCI referrers check for provenance classification")
			}
		case "build":
			const wantTag = "${{ inputs.tag || github.ref_name }}"
			if step.Env["GORELEASER_CURRENT_TAG"] != wantTag {
				return sbom, fmt.Errorf("build env GORELEASER_CURRENT_TAG = %q, want %q", step.Env["GORELEASER_CURRENT_TAG"], wantTag)
			}
			const wantArgs = "${{ steps.reconcile_container.outputs.container_exists == 'true' && 'release --clean --skip=docker' || 'release --clean' }}"
			if step.With["args"] != wantArgs {
				return sbom, fmt.Errorf("build with.args = %v, want %q", step.With["args"], wantArgs)
			}
		case "manifest_digest":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("manifest_digest requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"RECONCILED_DIGEST", "${{ steps.reconcile_container.outputs.digest }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("manifest_digest env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			_, _, digestCode, err := effectiveCode(step, releaseResolveManifestDigestScriptPath)
			if err != nil {
				return sbom, err
			}
			if !strings.Contains(digestCode, "dist/artifacts.json") ||
				!strings.Contains(digestCode, `"Docker Manifest"`) ||
				!strings.Contains(digestCode, ".extra.Digest") ||
				!strings.Contains(digestCode, `tag_digest != pushed_digest`) && !strings.Contains(digestCode, `"${tag_digest}" != "${pushed_digest}"`) {
				return sbom, fmt.Errorf("manifest_digest must read pushed Docker Manifest digest from dist/artifacts.json and require exact tag agreement")
			}
		case "verify_container_sig":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("verify_container_sig requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"DIGEST", "${{ steps.manifest_digest.outputs.digest }}"},
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("verify_container_sig env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			verifyActiveLines, err := activeBashCodeLinesChecked(step.Run)
			if err != nil {
				return sbom, fmt.Errorf("verify_container_sig: %w", err)
			}
			verifyActive := strings.Join(verifyActiveLines, "\n")
			verifyCode := strings.Join(prepareReleaseScriptLines(step.Run), "\n")
			if strings.Contains(step.Run, "--certificate-identity-regexp") ||
				strings.Contains(verifyCode, "--certificate-identity-regexp") ||
				strings.Contains(verifyActive, "--certificate-identity-regexp") {
				return sbom, fmt.Errorf("verify_container_sig must not use wildcard --certificate-identity-regexp")
			}
			const wantVerifyIdentity = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/${RELEASE_TAG}"
			if !strings.Contains(step.Run, wantVerifyIdentity) || !strings.Contains(verifyActive, wantVerifyIdentity) {
				return sbom, fmt.Errorf("verify_container_sig missing exact @refs/tags/${RELEASE_TAG} certificate identity")
			}
		case "verify_container_provenance":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("verify_container_provenance requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"GH_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"DIGEST", "${{ steps.manifest_digest.outputs.digest }}"},
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
				{"GITHUB_REPOSITORY", "${{ github.repository }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("verify_container_provenance env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			if !strings.Contains(step.Run, "gh attestation verify") ||
				!strings.Contains(step.Run, "--bundle-from-oci") ||
				!strings.Contains(step.Run, `--predicate-type "https://slsa.dev/provenance/v1"`) ||
				!strings.Contains(step.Run, "--source-ref \"refs/tags/${RELEASE_TAG}\"") ||
				!strings.Contains(step.Run, "--source-digest \"${COMMIT_SHA}\"") {
				return sbom, fmt.Errorf("verify_container_provenance missing gh attestation verify --bundle-from-oci --predicate-type --source-ref --source-digest check")
			}
		case "changelog_file":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("changelog_file requires explicit bash shell")
			}
			if !strings.Contains(step.Run, "dist/CHANGELOG.md") ||
				!strings.Contains(step.Run, "EXIT_GATE_CHANGELOG") ||
				!strings.Contains(step.Run, `path=${changelog_subject}`) {
				return sbom, fmt.Errorf("changelog_file must copy dist/CHANGELOG.md to EXIT_GATE_CHANGELOG and output path")
			}
		case "container_sbom":
			sbom = step
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("SBOM script requires explicit bash with pipefail")
			}
			if step.Env["DIGEST"] != "${{ steps.manifest_digest.outputs.digest }}" {
				return sbom, fmt.Errorf("SBOM digest must come from published manifest")
			}
		case "stage_exit_gate_assets":
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("stage_exit_gate_assets requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("stage_exit_gate_assets env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			_, _, stageCode, err := effectiveCode(step, releaseStageScriptPath)
			if err != nil {
				return sbom, err
			}
			if strings.Contains(stageCode, "--certificate-identity-regexp") {
				return sbom, fmt.Errorf("stage_exit_gate_assets must not use wildcard --certificate-identity-regexp")
			}
			if !strings.Contains(stageCode, "${RELEASE_COSIGN_IDENTITY_BASE}${") || !strings.Contains(stageCode, "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/") {
				return sbom, fmt.Errorf("stage_exit_gate_assets missing exact @refs/tags/ certificate identity")
			}
			if !strings.Contains(stageCode, "gcloud artifacts files download") {
				return sbom, fmt.Errorf("stage_exit_gate_assets missing remote checksums.txt download")
			}
		}
	}
	for _, key := range []string{
		"exit_gate_auth", "exit_gate_gcloud", "release_dedup_guard",
		"setup_buildx", "ghcr_login", "cosign", "syft",
		"reconcile_container", "build", "manifest_digest",
		"verify_container_sig", "container_provenance", "verify_container_provenance",
		"binary_provenance", "changelog_file", "changelog_provenance",
		"container_sbom", "stage_exit_gate_assets",
	} {
		if _, ok := positions[key]; !ok {
			return sbom, fmt.Errorf("missing release protection %s", key)
		}
	}
	for _, pair := range [][2]string{
		{"exit_gate_auth", "exit_gate_gcloud"},
		{"exit_gate_gcloud", "release_dedup_guard"},
		{"release_dedup_guard", "ghcr_login"},
		{"release_dedup_guard", "reconcile_container"},
		{"release_dedup_guard", "build"},
		{"setup_buildx", "ghcr_login"},
		{"setup_buildx", "reconcile_container"},
		{"ghcr_login", "reconcile_container"},
		{"cosign", "reconcile_container"},
		{"reconcile_container", "build"},
		{"cosign", "build"}, {"syft", "build"}, {"build", "manifest_digest"},
		{"build", "changelog_file"},
		{"changelog_file", "changelog_provenance"},
		{"changelog_provenance", "stage_exit_gate_assets"},
		{"manifest_digest", "verify_container_sig"},
		{"manifest_digest", "container_provenance"},
		{"manifest_digest", "verify_container_provenance"},
		{"manifest_digest", "binary_provenance"},
		{"verify_container_sig", "container_sbom"},
		{"container_provenance", "container_sbom"},
		{"verify_container_provenance", "container_sbom"},
		{"binary_provenance", "container_sbom"},
		{"container_sbom", "stage_exit_gate_assets"},
	} {
		if positions[pair[0]] >= positions[pair[1]] {
			return sbom, fmt.Errorf("%s must precede %s", pair[0], pair[1])
		}
	}

	// submit-exit-gate handles initial submission, retries after failed manifest
	// writes (submit_staged), and forced resubmissions (resubmit_existing).
	if !slices.Equal(wf.Jobs.SubmitExitGate.Needs, []string{"preflight", "release"}) {
		return sbom, fmt.Errorf("submit-exit-gate needs = %v, want [preflight release]", wf.Jobs.SubmitExitGate.Needs)
	}
	const wantSubmitIf = "always() && !cancelled() && needs.preflight.result == 'success' && ((needs.preflight.outputs.action == 'full_release' && needs.release.result == 'success') || needs.preflight.outputs.action == 'submit_staged' || needs.preflight.outputs.action == 'resubmit_existing')"
	if wf.Jobs.SubmitExitGate.If != wantSubmitIf {
		return sbom, fmt.Errorf("submit-exit-gate if = %v, want %q", wf.Jobs.SubmitExitGate.If, wantSubmitIf)
	}
	if len(wf.Jobs.SubmitExitGate.Permissions) != 3 ||
		wf.Jobs.SubmitExitGate.Permissions["contents"] != "read" ||
		wf.Jobs.SubmitExitGate.Permissions["id-token"] != "write" ||
		wf.Jobs.SubmitExitGate.Permissions["attestations"] != "read" {
		return sbom, fmt.Errorf("submit-exit-gate permissions = %v, want strictly {contents: read, id-token: write, attestations: read}", wf.Jobs.SubmitExitGate.Permissions)
	}
	for _, outKey := range []string{"staging_version", "manifest_uri", "submission_status"} {
		want := "${{ steps.exit_gate_submit.outputs." + outKey + " }}"
		if wf.Jobs.SubmitExitGate.Outputs[outKey] != want {
			return sbom, fmt.Errorf("submit-exit-gate output %s = %q, want %q", outKey, wf.Jobs.SubmitExitGate.Outputs[outKey], want)
		}
	}
	submitPos := map[string]int{}
	for i, step := range wf.Jobs.SubmitExitGate.Steps {
		if len(step.Run) > maxWorkflowRunStepChars {
			return sbom, fmt.Errorf("submit-exit-gate %s run step length %d exceeds %d", step.Name, len(step.Run), maxWorkflowRunStepChars)
		}
		if strings.Contains(step.Run, "${{") {
			return sbom, fmt.Errorf("submit-exit-gate %s interpolates an expression directly into shell", step.Name)
		}
		if strings.Contains(step.Uses, "goreleaser") || strings.Contains(step.Uses, "docker/") || strings.Contains(step.Uses, "attest-build-provenance") {
			return sbom, fmt.Errorf("submit-exit-gate must not invoke build/container/attestation actions (%s)", step.Uses)
		}
		key := ""
		switch {
		case step.Uses == checkoutActionV7:
			key = "checkout"
			if step.With["persist-credentials"] != false {
				return sbom, fmt.Errorf("submit-exit-gate checkout must set persist-credentials: false")
			}
		case step.Uses == gcpAuthV3 && step.With["workload_identity_provider"] == exitGateWIFProvider:
			key = "auth"
		case step.Uses == gcpSetupGcloudV3:
			key = "gcloud"
		case step.Uses == cosignInstallerV4 && step.With["cosign-release"] == "v2.4.3":
			key = "cosign"
		case step.ID == "exit_gate_submit":
			key = step.ID
		}
		if key == "" {
			continue
		}
		if !unconditionalReleaseStep(step.If) {
			return sbom, fmt.Errorf("submit-exit-gate %s has conditional protection: %v", key, step.If)
		}
		if _, exists := submitPos[key]; exists {
			return sbom, fmt.Errorf("duplicate submit-exit-gate protection %s", key)
		}
		submitPos[key] = i
		if key == "exit_gate_submit" {
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("exit_gate_submit requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
				{"RUN_ID", "${{ github.run_id }}"},
				{"FORCE_RESUBMIT", "${{ inputs.force_resubmit || false }}"},
				{"ACTION", "${{ needs.preflight.outputs.action }}"},
				{"RELEASE_STAGING_VERSION", "${{ needs.release.outputs.staging_version }}"},
				{"PREFLIGHT_STAGING_VERSION", "${{ needs.preflight.outputs.staging_version }}"},
				{"PRIOR_STAGING_VERSION", "${{ needs.preflight.outputs.prior_staging_version }}"},
				{"GH_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GITHUB_REPOSITORY", "${{ github.repository }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("exit_gate_submit env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			submitSrc, _, submitCode, err := effectiveCode(step, releaseSubmitScriptPath)
			if err != nil {
				return sbom, err
			}
			if strings.Contains(submitCode, "--certificate-identity-regexp") {
				return sbom, fmt.Errorf("exit_gate_submit must not use wildcard --certificate-identity-regexp")
			}
			if !strings.Contains(submitCode, "${RELEASE_COSIGN_IDENTITY_BASE}${") || !strings.Contains(submitCode, "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/") {
				return sbom, fmt.Errorf("exit_gate_submit missing exact @refs/tags/ certificate identity")
			}
			if !strings.Contains(submitCode, "gcloud artifacts files download") {
				return sbom, fmt.Errorf("exit_gate_submit missing remote checksums.txt download")
			}
			if !strings.Contains(submitCode, "noncurrent_time") {
				return sbom, fmt.Errorf("exit_gate_submit must filter noncurrent GCS manifests")
			}
			if !strings.Contains(submitCode, "--custom-metadata=") {
				return sbom, fmt.Errorf("exit_gate_submit must persist promote_eligible custom metadata")
			}
			tagCheckCall := `verify_origin_release_tag "origin" "${RELEASE_TAG}" "${COMMIT_SHA}"`
			firstTagIdx := strings.Index(submitSrc, tagCheckCall)
			finalTagIdx := strings.LastIndex(submitSrc, tagCheckCall)
			cosignIdx := strings.Index(submitSrc, "cosign verify-blob")
			changelogIdx := strings.Index(submitSrc, `verify_changelog_attestation "${verify_dir}/EXIT_GATE_CHANGELOG" "${GITHUB_REPOSITORY}" "${RELEASE_TAG}" "${COMMIT_SHA}"`)
			cpIdx := strings.Index(submitSrc, "gcloud storage cp --if-generation-match=0")
			if firstTagIdx < 0 || cosignIdx < 0 || changelogIdx < 0 || finalTagIdx < 0 || cpIdx < 0 ||
				firstTagIdx >= cosignIdx || cosignIdx >= changelogIdx || changelogIdx >= finalTagIdx || finalTagIdx >= cpIdx ||
				!strings.Contains(submitCode, "git ls-remote --tags") {
				return sbom, fmt.Errorf("exit_gate_submit must run verify_origin_release_tag initially and again after cosign/changelog verification before create-only gcloud storage cp")
			}
			if !strings.Contains(submitSrc, `required_files+=("EXIT_GATE_CHANGELOG")`) ||
				!strings.Contains(submitSrc, `has_changelog="$(`) ||
				strings.Contains(submitSrc, `if printf '%s' "${ar_entries}" | jq -e 'any(.[]; .fname == "EXIT_GATE_CHANGELOG")'`) {
				return sbom, fmt.Errorf("exit_gate_submit must require EXIT_GATE_CHANGELOG on submit_staged and use checked changelog presence lookup")
			}
			if !strings.Contains(submitSrc, `expected_staging_ver="t-${tag_hash}-${commit_short}"`) ||
				!strings.Contains(submitSrc, `[ "${STAGING_VERSION}" != "${expected_staging_ver}" ]`) {
				return sbom, fmt.Errorf("exit_gate_submit must bind STAGING_VERSION to t-${tag_hash}-${commit_short}")
			}
			if !strings.Contains(submitCode, `gh attestation verify "${changelog_path}"`) ||
				!strings.Contains(submitCode, `--format json`) {
				return sbom, fmt.Errorf("exit_gate_submit missing subject-bound EXIT_GATE_CHANGELOG SLSA attestation verification")
			}
			// Check submit_exit_gate.sh active code directly rather than submitCode
			// (common.sh contains unrelated `cat ... || true` HTTP error reads;
			// validate_existing_manifest's own body is verified separately above).
			submitActiveLines, err := activeBashCodeLinesChecked(scripts[releaseSubmitScriptPath])
			if err != nil {
				return sbom, fmt.Errorf("exit_gate_submit heredoc check: %w", err)
			}
			submitActive := strings.Join(submitActiveLines, "\n")
			if strings.Contains(submitActive, "validate_existing_manifest") && strings.Contains(submitActive, "|| true") {
				return sbom, fmt.Errorf("exit_gate_submit must not discard manifest validation errors with || true")
			}
		}
	}
	for _, key := range []string{"checkout", "auth", "gcloud", "cosign", "exit_gate_submit"} {
		if _, ok := submitPos[key]; !ok {
			return sbom, fmt.Errorf("missing submit-exit-gate step %s", key)
		}
	}
	if submitPos["checkout"] >= submitPos["exit_gate_submit"] || submitPos["auth"] >= submitPos["gcloud"] || submitPos["gcloud"] >= submitPos["exit_gate_submit"] || submitPos["cosign"] >= submitPos["exit_gate_submit"] {
		return sbom, fmt.Errorf("submit-exit-gate steps out of order: %v", submitPos)
	}

	// promote-latest acquires a single image-wide concurrency lock, queries origin
	// remote tags directly, and promotes :latest, :latest-amd64, and :latest-arm64
	// only when promote_eligible is true and RELEASE_TAG is still the highest canonical stable tag.
	if wf.Jobs.PromoteLatest.Concurrency.Group != "ghcr-promote-latest" {
		return sbom, fmt.Errorf("promote-latest concurrency.group = %q, want ghcr-promote-latest", wf.Jobs.PromoteLatest.Concurrency.Group)
	}
	if wf.Jobs.PromoteLatest.Concurrency.CancelInProgress != false {
		return sbom, fmt.Errorf("promote-latest concurrency.cancel-in-progress = %v, want false", wf.Jobs.PromoteLatest.Concurrency.CancelInProgress)
	}
	if wf.Jobs.PromoteLatest.Concurrency.Queue != "max" {
		return sbom, fmt.Errorf("promote-latest concurrency.queue = %q, want max", wf.Jobs.PromoteLatest.Concurrency.Queue)
	}
	if !slices.Equal(wf.Jobs.PromoteLatest.Needs, []string{"preflight", "release", "submit-exit-gate"}) {
		return sbom, fmt.Errorf("promote-latest needs = %v, want [preflight release submit-exit-gate]", wf.Jobs.PromoteLatest.Needs)
	}
	const wantPromoteIf = "always() && !cancelled() && needs.preflight.result == 'success' && needs.preflight.outputs.promote_eligible == 'true' && ((needs.preflight.outputs.action == 'full_release' && needs.release.result == 'success' && needs.submit-exit-gate.result == 'success') || (needs.preflight.outputs.action == 'submit_staged' && needs.submit-exit-gate.result == 'success') || needs.preflight.outputs.action == 'skip_duplicate')"
	if wf.Jobs.PromoteLatest.If != wantPromoteIf {
		return sbom, fmt.Errorf("promote-latest if = %v, want %q", wf.Jobs.PromoteLatest.If, wantPromoteIf)
	}
	if len(wf.Jobs.PromoteLatest.Permissions) != 3 ||
		wf.Jobs.PromoteLatest.Permissions["contents"] != "read" ||
		wf.Jobs.PromoteLatest.Permissions["packages"] != "write" ||
		wf.Jobs.PromoteLatest.Permissions["attestations"] != "read" {
		return sbom, fmt.Errorf("promote-latest permissions = %v, want strictly {contents: read, packages: write, attestations: read}", wf.Jobs.PromoteLatest.Permissions)
	}
	promotePos := map[string]int{}
	for i, step := range wf.Jobs.PromoteLatest.Steps {
		if len(step.Run) > maxWorkflowRunStepChars {
			return sbom, fmt.Errorf("promote-latest %s run step length %d exceeds %d", step.Name, len(step.Run), maxWorkflowRunStepChars)
		}
		if strings.Contains(step.Run, "${{") {
			return sbom, fmt.Errorf("promote-latest %s interpolates an expression directly into shell", step.Name)
		}
		key := ""
		switch {
		case step.Uses == checkoutActionV7:
			key = "checkout"
			if step.With["persist-credentials"] != false {
				return sbom, fmt.Errorf("promote-latest checkout must set persist-credentials: false")
			}
			if step.With["fetch-depth"] != 0 {
				return sbom, fmt.Errorf("promote-latest checkout must set fetch-depth: 0, got %v", step.With["fetch-depth"])
			}
		case step.Uses == setupBuildxV4:
			key = "setup_buildx"
		case step.Uses == dockerLoginV4 && step.With["registry"] == "ghcr.io":
			key = "ghcr_login"
		case step.Uses == cosignInstallerV4 && step.With["cosign-release"] == "v2.4.3":
			key = "cosign"
		case step.ID == "promote_latest":
			key = step.ID
		}
		if key == "" {
			continue
		}
		if !unconditionalReleaseStep(step.If) {
			return sbom, fmt.Errorf("promote-latest %s has conditional protection: %v", key, step.If)
		}
		if _, exists := promotePos[key]; exists {
			return sbom, fmt.Errorf("duplicate promote-latest protection %s", key)
		}
		promotePos[key] = i
		if key == "promote_latest" {
			if step.Shell != "bash" {
				return sbom, fmt.Errorf("promote_latest requires explicit bash shell")
			}
			for _, pair := range [][2]string{
				{"RELEASE_TAG", "${{ inputs.tag || github.ref_name }}"},
				{"COMMIT_SHA", "${{ github.sha }}"},
				{"DIGEST", "${{ needs.release.outputs.digest || needs.preflight.outputs.container_digest }}"},
				{"PROMOTE_ELIGIBLE", "${{ needs.preflight.outputs.promote_eligible }}"},
				{"GHCR_ACTOR", "${{ github.actor }}"},
				{"GHCR_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GH_TOKEN", "${{ secrets.GITHUB_TOKEN }}"},
				{"GITHUB_REPOSITORY", "${{ github.repository }}"},
			} {
				if step.Env[pair[0]] != pair[1] {
					return sbom, fmt.Errorf("promote_latest env %s = %q, want %q", pair[0], step.Env[pair[0]], pair[1])
				}
			}
			_, _, promoteCode, err := effectiveCode(step, releasePromoteScriptPath)
			if err != nil {
				return sbom, err
			}
			if strings.Contains(promoteCode, "--certificate-identity-regexp") {
				return sbom, fmt.Errorf("promote_latest must not use wildcard --certificate-identity-regexp")
			}
			if !strings.Contains(promoteCode, "${RELEASE_COSIGN_IDENTITY_BASE}${") || !strings.Contains(promoteCode, "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/") {
				return sbom, fmt.Errorf("promote_latest missing exact @refs/tags/ certificate identity")
			}
			if !strings.Contains(promoteCode, "gh attestation verify") ||
				!strings.Contains(promoteCode, "--bundle-from-oci") ||
				!strings.Contains(promoteCode, "https://slsa.dev/provenance/v1") ||
				!strings.Contains(promoteCode, `--source-digest "${COMMIT_SHA}"`) {
				return sbom, fmt.Errorf("promote_latest missing gh attestation verify --bundle-from-oci --predicate-type https://slsa.dev/provenance/v1 --source-digest")
			}
			if !strings.Contains(promoteCode, "git ls-remote --tags origin") {
				return sbom, fmt.Errorf("promote_latest must resolve tags directly from origin via git ls-remote --tags origin")
			}
			if strings.Contains(promoteCode, "git tag -l") {
				return sbom, fmt.Errorf("promote_latest must not trust unpruned local git tag -l")
			}
		}
	}
	for _, key := range []string{"checkout", "setup_buildx", "ghcr_login", "cosign", "promote_latest"} {
		if _, ok := promotePos[key]; !ok {
			return sbom, fmt.Errorf("missing promote-latest protection %s", key)
		}
	}
	for _, pair := range [][2]string{
		{"checkout", "promote_latest"},
		{"setup_buildx", "ghcr_login"},
		{"ghcr_login", "promote_latest"},
		{"cosign", "promote_latest"},
	} {
		if promotePos[pair[0]] >= promotePos[pair[1]] {
			return sbom, fmt.Errorf("promote-latest %s must precede %s", pair[0], pair[1])
		}
	}
	return sbom, nil
}

func readSupplyChainBundle(t *testing.T) supplyChainBundle {
	t.Helper()
	var wf supplyChainWorkflow
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/workflows/release.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	scripts := make(map[string]string, len(releaseScriptPaths))
	for _, p := range releaseScriptPaths {
		scripts[p] = testsupport.ReadRepoText(t, p)
	}
	return supplyChainBundle{wf: wf, scripts: scripts}
}

func TestWorkflowRunStepLengths(t *testing.T) {
	wfDir := filepath.Join(testsupport.RepoRoot(t), ".github", "workflows")
	ymlFiles, err := filepath.Glob(filepath.Join(wfDir, "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	yamlFiles, err := filepath.Glob(filepath.Join(wfDir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	files := make([]string, 0, len(ymlFiles)+len(yamlFiles))
	files = append(files, ymlFiles...)
	files = append(files, yamlFiles...)
	slices.Sort(files)
	if len(files) == 0 {
		t.Fatalf("no workflow files found under %s", wfDir)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Jobs map[string]struct {
				Steps []struct {
					ID   string `yaml:"id"`
					Name string `yaml:"name"`
					Run  string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		for jid, job := range doc.Jobs {
			for i, st := range job.Steps {
				if len(st.Run) > maxWorkflowRunStepChars {
					t.Errorf("%s job %s step[%d] (%s/%s) run length %d > %d",
						filepath.Base(path), jid, i, st.ID, st.Name, len(st.Run), maxWorkflowRunStepChars)
				}
			}
		}
	}
}

func TestReleaseWorkflowInstallsPrerequisitesAndResolvesManifestDigest(t *testing.T) {
	b := readSupplyChainBundle(t)
	if _, err := checkSupplyChainBundle(b); err != nil {
		t.Fatal(err)
	}
	collectorVersion, _ := testsupport.CollectorVersionsFromGoMod(t, "go.mod")
	var scripts string
	for _, step := range b.wf.Jobs.Release.Steps {
		scripts += step.Run + "\n"
	}
	for _, want := range []string{"go.opentelemetry.io/collector/cmd/builder@" + collectorVersion, "ocb version", "syft version", "cosign version"} {
		if !strings.Contains(scripts, want) {
			t.Errorf("release prerequisites missing %q", want)
		}
	}
	if !strings.Contains(testsupport.ReadRepoText(t, "example/otelcol-builder-release.yaml"), "replaces:") {
		t.Error("release builder manifest must replace the module with the checkout")
	}
}

func TestReleaseWorkflowConditionsAndInputs(t *testing.T) {
	for _, key := range []string{"release_dedup_guard", "reconcile_container", "build", "manifest_digest", "verify_container_sig", "verify_container_provenance", "binary_provenance", "changelog_file", "changelog_provenance", "container_sbom", "stage_exit_gate_assets", "exit_gate_auth", "exit_gate_gcloud"} {
		for _, condition := range []any{false, "${{ false }}"} {
			t.Run(fmt.Sprintf("disabled_%s_%v", key, condition), func(t *testing.T) {
				t.Parallel()
				b := readSupplyChainBundle(t)
				for i, step := range b.wf.Jobs.Release.Steps {
					if step.ID == key ||
						key == "verify_container_sig" && step.Name == "Verify signed container manifest" ||
						key == "binary_provenance" && step.With["subject-path"] == "dist/checksums.txt" ||
						key == "changelog_provenance" && step.ID == "changelog_provenance" ||
						key == "exit_gate_auth" && step.Uses == gcpAuthV3 ||
						key == "exit_gate_gcloud" && step.Uses == gcpSetupGcloudV3 {
						b.wf.Jobs.Release.Steps[i].If = condition
					}
				}
				if _, err := checkSupplyChainBundle(b); err == nil {
					t.Fatal("accepted disabled release protection")
				}
			})
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*supplyChainBundle)
	}{
		{"container_provenance drops reuse skip guard", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].With["subject-digest"] != nil {
					b.wf.Jobs.Release.Steps[i].If = nil
				}
			}
		}},
		{"container_provenance allows reused container_needs_attestation", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].With["subject-digest"] != nil {
					b.wf.Jobs.Release.Steps[i].If = "${{ steps.reconcile_container.outputs.container_exists != 'true' || steps.reconcile_container.outputs.container_needs_attestation == 'true' }}"
				}
			}
		}},
		{"reconcile_container emits container_needs_attestation", func(b *supplyChainBundle) {
			b.scripts[releaseReconcileScriptPath] += "\necho container_needs_attestation=true\n"
		}},
		{"run step exceeds maxWorkflowRunStepChars", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Preflight.Steps {
				if b.wf.Jobs.Preflight.Steps[i].ID == "verify_ref" {
					b.wf.Jobs.Preflight.Steps[i].Run += "\n# " + strings.Repeat("x", maxWorkflowRunStepChars)
				}
			}
		}},
		{"check_submission appends || true to entrypoint", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Preflight.Steps {
				if b.wf.Jobs.Preflight.Steps[i].ID == "check_submission" {
					b.wf.Jobs.Preflight.Steps[i].Run += " || true"
				}
			}
		}},
		{"promote-latest drops promote_eligible gate", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.If = strings.ReplaceAll(fmt.Sprint(b.wf.Jobs.PromoteLatest.If), "needs.preflight.outputs.promote_eligible == 'true' && ", "")
		}},
		{"promote_latest drops git ls-remote remote check", func(b *supplyChainBundle) {
			b.scripts[releasePromoteScriptPath] = strings.ReplaceAll(b.scripts[releasePromoteScriptPath], "git ls-remote --tags origin", "git tag -l 'v*'")
		}},
		{"verify_container_provenance missing GH_TOKEN", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "verify_container_provenance" {
					delete(b.wf.Jobs.Release.Steps[i].Env, "GH_TOKEN")
				}
			}
		}},
		{"verify_container_sig uses wildcard identity regexp", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].Name == "Verify signed container manifest" {
					b.wf.Jobs.Release.Steps[i].Run = strings.ReplaceAll(b.wf.Jobs.Release.Steps[i].Run, "--certificate-identity=", "--certificate-identity-regexp=")
				}
			}
		}},
		{"verify_container_sig splits wildcard identity regexp across backslash-newline", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].Name == "Verify signed container manifest" {
					b.wf.Jobs.Release.Steps[i].Run += "\ncosign verify --certificate-identity\\\n-regexp '.*'\n"
				}
			}
		}},
		{"verify_container_sig has unresolvable heredoc declaration", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].Name == "Verify signed container manifest" {
					b.wf.Jobs.Release.Steps[i].Run += "\ncat <<EO\\"
				}
			}
		}},
		{"reconcile_container uses wildcard identity regexp", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "--certificate-identity=", "--certificate-identity-regexp=")
		}},
		{"check_submission missing GHCR_TOKEN", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Preflight.Steps {
				if b.wf.Jobs.Preflight.Steps[i].ID == "check_submission" {
					delete(b.wf.Jobs.Preflight.Steps[i].Env, "GHCR_TOKEN")
				}
			}
		}},
		{"submit-exit-gate drops checkout", func(b *supplyChainBundle) {
			kept := b.wf.Jobs.SubmitExitGate.Steps[:0]
			for _, s := range b.wf.Jobs.SubmitExitGate.Steps {
				if s.Uses != checkoutActionV7 {
					kept = append(kept, s)
				}
			}
			b.wf.Jobs.SubmitExitGate.Steps = kept
		}},
		{"submit-exit-gate drops persist-credentials false", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.SubmitExitGate.Steps {
				if b.wf.Jobs.SubmitExitGate.Steps[i].Uses == checkoutActionV7 {
					delete(b.wf.Jobs.SubmitExitGate.Steps[i].With, "persist-credentials")
				}
			}
		}},
		{"submit-exit-gate drops attestations read", func(b *supplyChainBundle) {
			delete(b.wf.Jobs.SubmitExitGate.Permissions, "attestations")
		}},
		{"submit-exit-gate missing GH_TOKEN", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.SubmitExitGate.Steps {
				if b.wf.Jobs.SubmitExitGate.Steps[i].ID == "exit_gate_submit" {
					delete(b.wf.Jobs.SubmitExitGate.Steps[i].Env, "GH_TOKEN")
				}
			}
		}},
		{"submit-exit-gate missing GITHUB_REPOSITORY", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.SubmitExitGate.Steps {
				if b.wf.Jobs.SubmitExitGate.Steps[i].ID == "exit_gate_submit" {
					delete(b.wf.Jobs.SubmitExitGate.Steps[i].Env, "GITHUB_REPOSITORY")
				}
			}
		}},
		{"submit-exit-gate drops origin tag check", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] = strings.ReplaceAll(b.scripts[releaseSubmitScriptPath], "verify_origin_release_tag", "# skipped")
		}},
		{"submit-exit-gate drops changelog attestation verify", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] = strings.ReplaceAll(b.scripts[releaseSubmitScriptPath], "verify_changelog_attestation", "# skipped")
		}},
		{"preflight drops changelog attestation verify", func(b *supplyChainBundle) {
			b.scripts[releasePreflightScriptPath] = strings.ReplaceAll(b.scripts[releasePreflightScriptPath], "verify_changelog_attestation", "# skipped")
		}},
		{"preflight ignores manifest validation error with || true", func(b *supplyChainBundle) {
			b.scripts[releasePreflightScriptPath] = strings.Replace(b.scripts[releasePreflightScriptPath], `"${commit_short}")`, `"${commit_short}" || true)`, 1)
		}},
		{"submit-exit-gate ignores manifest validation error with || true", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], `"${commit_short}")`, `"${commit_short}" || true)`, 1)
		}},
		{"referrers check defaults missing manifests to []", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "(.manifests | type)", "((.manifests // []) | type)")
		}},
		{"referrers check drops Link pagination helper", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "extract_next_referrers_url", "# skipped")
		}},
		{"submit-exit-gate drops cosign installer", func(b *supplyChainBundle) {
			kept := b.wf.Jobs.SubmitExitGate.Steps[:0]
			for _, s := range b.wf.Jobs.SubmitExitGate.Steps {
				if !strings.HasPrefix(s.Uses, "sigstore/cosign-installer@") {
					kept = append(kept, s)
				}
			}
			b.wf.Jobs.SubmitExitGate.Steps = kept
		}},
		{"submit-exit-gate exit_gate_submit precedes cosign", func(b *supplyChainBundle) {
			cosignIdx, subIdx := -1, -1
			for i, s := range b.wf.Jobs.SubmitExitGate.Steps {
				switch {
				case strings.HasPrefix(s.Uses, "sigstore/cosign-installer@"):
					cosignIdx = i
				case s.ID == "exit_gate_submit":
					subIdx = i
				}
			}
			b.wf.Jobs.SubmitExitGate.Steps[cosignIdx], b.wf.Jobs.SubmitExitGate.Steps[subIdx] = b.wf.Jobs.SubmitExitGate.Steps[subIdx], b.wf.Jobs.SubmitExitGate.Steps[cosignIdx]
		}},
		{"promote-latest drops skip_duplicate branch", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.If = strings.ReplaceAll(fmt.Sprint(b.wf.Jobs.PromoteLatest.If), " || needs.preflight.outputs.action == 'skip_duplicate'", "")
		}},
		{"promote_latest missing COMMIT_SHA", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.PromoteLatest.Steps {
				if b.wf.Jobs.PromoteLatest.Steps[i].ID == "promote_latest" {
					delete(b.wf.Jobs.PromoteLatest.Steps[i].Env, "COMMIT_SHA")
				}
			}
		}},
		{"promote_latest uses wildcard identity regexp", func(b *supplyChainBundle) {
			b.scripts[releasePromoteScriptPath] = strings.ReplaceAll(b.scripts[releasePromoteScriptPath], "--certificate-identity=", "--certificate-identity-regexp=")
		}},
		{"wrong checksum path", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].With["subject-path"] == "dist/checksums.txt" {
					b.wf.Jobs.Release.Steps[i].With["subject-path"] = "dist/other.txt"
				}
			}
		}},
		{"wrong changelog provenance path", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "changelog_provenance" {
					b.wf.Jobs.Release.Steps[i].With["subject-path"] = "dist/CHANGELOG.md"
				}
			}
		}},
		{"verify_container_provenance missing COMMIT_SHA", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "verify_container_provenance" {
					delete(b.wf.Jobs.Release.Steps[i].Env, "COMMIT_SHA")
				}
			}
		}},
		{"verify_container_provenance drops --source-digest", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "verify_container_provenance" {
					b.wf.Jobs.Release.Steps[i].Run = strings.ReplaceAll(b.wf.Jobs.Release.Steps[i].Run, `--source-digest "${COMMIT_SHA}"`, "")
				}
			}
		}},
		{"changelog_file drops EXIT_GATE_CHANGELOG subject staging", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "changelog_file" {
					b.wf.Jobs.Release.Steps[i].Run = "echo exists=true >> \"${GITHUB_OUTPUT}\""
				}
			}
		}},
		{"inspect_ghcr_container_provenance drops cosign stderr redirect", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `"${RELEASE_GHCR_IMAGE}@${existing_digest}" >&2`, `"${RELEASE_GHCR_IMAGE}@${existing_digest}"`)
		}},
		{"inspect_ghcr_container_provenance drops --source-digest", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `--source-digest "${commit_sha}"`, "")
		}},
		{"promote_latest drops --source-digest", func(b *supplyChainBundle) {
			b.scripts[releasePromoteScriptPath] = strings.ReplaceAll(b.scripts[releasePromoteScriptPath], `--source-digest "${COMMIT_SHA}"`, "")
		}},
		{"verify_changelog_attestation drops EXIT_GATE_CHANGELOG subject check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `((.name // "") == "EXIT_GATE_CHANGELOG"`, `((.name // "") == "other"`)
		}},
		{"validate_existing_manifest drops version string type check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `| select(type == "string")`, "")
		}},
		{"preflight unguarded shopt -s inherit_errexit", func(b *supplyChainBundle) {
			b.scripts[releasePreflightScriptPath] = strings.ReplaceAll(b.scripts[releasePreflightScriptPath], wantBash44InheritGuard, "if true; then")
		}},
		{"common.sh uses Bash 4+ declare -A", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] += "\ndeclare -A seen_urls_map=()\n"
		}},
		{"common.sh uses unescaped / in awk regex literal", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `\057@-`, `/@-`)
		}},
		{"manifest_digest drops resolve_manifest_digest script invocation", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "manifest_digest" {
					b.wf.Jobs.Release.Steps[i].Run = "echo digest=sha256:abc >> \"$GITHUB_OUTPUT\""
				}
			}
		}},
		{"manifest_digest drops artifacts.json push digest verification", func(b *supplyChainBundle) {
			b.scripts[releaseResolveManifestDigestScriptPath] = strings.ReplaceAll(b.scripts[releaseResolveManifestDigestScriptPath], `"Docker Manifest"`, `"Docker Image"`)
		}},
		{"manifest_digest drops tag_digest agreement check", func(b *supplyChainBundle) {
			b.scripts[releaseResolveManifestDigestScriptPath] = strings.ReplaceAll(b.scripts[releaseResolveManifestDigestScriptPath], `"${tag_digest}" != "${pushed_digest}"`, `"" != ""`)
		}},
		{"query_ghcr_referrers_has_provenance drops slurp single-doc check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "jq -ser", "jq -er")
		}},
		{"query_ghcr_referrers_has_provenance drops descriptor validation", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "valid_descriptor", "is_obj_ignored")
		}},
		{"extract_next_referrers_url drops artifact_type_signature invariant", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "artifact_type_signature", "ignored_query_sig")
		}},
		{"extract_next_referrers_url drops strict clause_rel_count != 1 check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "clause_rel_count != 1", "0")
		}},
		{"validate_existing_manifest drops single-doc slurp check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "expected a single JSON document in Exit Gate manifest", "ok")
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "if length != 1 then", "if false then")
		}},
		{"validate_existing_manifest drops staging version binding", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "select(. == $expected_ver)", "select(length > 0)")
		}},
		{"query_ghcr_referrers_has_provenance drops OCI-Filters-Applied check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `check_referrers_filters_applied "${ref_hdr_file}" "${existing_digest}"`, "true")
		}},
		{"query_ghcr_referrers_has_provenance weakens SHA digest allowlist regex", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `\\A(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}|sha512:[a-f0-9]{128})\\z`, `^[a-z0-9]+:[A-Fa-f0-9]{32,}$`)
		}},
		{"query_ghcr_referrers_has_provenance drops trailing-newline digest anchors", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `\\A(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}|sha512:[a-f0-9]{128})\\z`, `^(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}|sha512:[a-f0-9]{128})$`)
		}},
		{"extract_next_referrers_url drops valid_rfc3986_raw_path validation", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "valid_rfc3986_raw_path", "allow_raw_path")
		}},
		{"referrers helpers drop final HTTP response block isolation", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `extract_final_http_headers "${hdr_file}"`, `tr -d '\r' < "${hdr_file}"`)
		}},
		{"referrers helpers bypass final_headers capture", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `final_headers="$(extract_final_http_headers "${hdr_file}")"`, `final_headers="$(cat "${hdr_file}")"`)
		}},
		{"extract_next_referrers_url skips current_url validation on empty headers", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "if ! next_url=\"$(\n    printf '%s\\n' \"${final_headers}\" | LC_ALL=C awk", "if [ -n \"${final_headers}\" ] && ! next_url=\"$(\n    printf '%s\\n' \"${final_headers}\" | LC_ALL=C awk")
		}},
		{"extract_final_http_headers falls back to tr -d CR", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `LC_ALL=C awk`, `tr -d '\r' < "${hdr_file}" | awk`)
		}},
		{"extract_final_http_headers accepts truncated 1xx final status", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "last_status < 200", "0")
		}},
		{"extract_final_http_headers accepts sensitive Link trailer", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `tname == "link" || tname == "oci-filters-applied" || tname == "docker-content-digest"`, `0`)
		}},
		{"extract_final_http_headers skips trailer control-byte validation", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `has_disallowed_ctl($0)`, `0`)
		}},
		{"extract_final_http_headers opens trailers without framing eligibility", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `can_have_trailers = block_allows_trailers()`, `can_have_trailers = 1`)
		}},
		{"extract_final_http_headers skips final LF check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `last != "0a"`, `0`)
		}},
		{"extract_final_http_headers skips NUL hex check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `tok == "00"`, `0`)
		}},
		{"extract_final_http_headers drops od -v flag", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `od -An -v -tx1`, `od -An -tx1`)
		}},
		{"extract_final_http_headers drops subshell pipefail in hex check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "    set -o pipefail\n", "    true\n")
		}},
		{"extract_final_http_headers permits duplicate chunked transfer encoding", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `te_state["chunked_count"] == 1`, `te_state["chunked_count"] >= 1`)
		}},
		{"extract_final_http_headers permits parameterized chunked transfer encoding", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `if (has_param) {`, `if (0) {`)
		}},
		{"extract_final_http_headers permits parameterized standard compression transfer encoding", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `coding == "chunked" || coding == "gzip" || coding == "deflate" || coding == "compress" || coding == "x-gzip" || coding == "x-compress"`, `coding == "chunked"`)
		}},
		// Change-detection mutation probes verifying checkSupplyChainBundle's static parser-structure
		// pins fail closed on syntactic reverts; behavioral edge-case and scaling regressions are tested
		// across all awk engines in TestReleaseScriptsBaseline.
		{"parse_te_header reverts from windowed scan to per-char substr", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `ch = substr(fval, pos, 1)`)
		}},
		{"parse_te_header shrinks outer window to 2048 despite comment decoy", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, "# owin = substr(fval, obase, 4096)\n          owin = substr(fval, obase, 2048)")
		}},
		{"parse_te_header shrinks outer window to 2048 despite unused heredoc decoy", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 2048)`)
			decoy := "\n  if false; then\n    cat <<'EOF'\nLC_ALL=C awk '\nfunction parse_te_header(fval, te_state) {\n  while (obase <= len) {\n    owin = substr(fval, obase, 4096)\n  }\n}\n'\nEOF\n  fi\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "  if [ ! -r \"${hdr_file}\" ]; then\n", decoy+"  if [ ! -r \"${hdr_file}\" ]; then\n", 1)
		}},
		{"parse_te_header shrinks outer window to 2048 despite dead awk function decoy", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 2048)`)
			deadFn := "    function dead_parse_te_header(fval,    len, obase, owin) {\n      while (obase <= len) {\n        owin = substr(fval, obase, 4096)\n      }\n    }\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "    function parse_te_header(", deadFn+"    function parse_te_header(", 1)
		}},
		{"parse_te_header adds duplicate smaller outer window assignment", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath],
				`owin = substr(fval, obase, 4096)`,
				"owin = substr(fval, obase, 4096)\n        owin = substr(fval, obase, 2048)")
		}},
		{"parse_te_header hides real outer window inside braced if(0) block", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      while (obase <= len) {\n        if (0) {\n          owin = substr(fval, obase, 4096)\n        }\n", 1)
		}},
		{"parse_te_header hides real outer window inside multiline unbraced if(0)", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      while (obase <= len) {\n        if (0)\n          owin = substr(fval, obase, 4096)\n", 1)
		}},
		{"parse_te_header hides real outer window inside same-line unbraced if(0)", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      while (obase <= len) {\n        if (0) owin = substr(fval, obase, 4096)\n", 1)
		}},
		{"parse_te_header hides real outer window inside multiline unbraced else", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      while (obase <= len) {\n        if (1) {\n        } else\n          owin = substr(fval, obase, 4096)\n", 1)
		}},
		{"parse_te_header hides real outer window inside if(0) with owin equality check", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      while (obase <= len) {\n        if (owin == \"\") {\n        }\n        if (0) {\n          owin = substr(fval, obase, 4096)\n        }\n", 1)
		}},
		{"parse_te_header moves 4096 assignment outside while loop", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 2048)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      owin = substr(fval, obase, 4096)\n      while (obase <= len) {\n", 1)
		}},
		{"parse_te_header hides shrunk outer window behind ternary colon regex brace", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      if (0 ? /a/ : /}/) { }\n      while (obase <= len) {\n", 1)
		}},
		{"parse_te_header hides shrunk outer window behind additive regex brace", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", "      if (0 + /}/) { }\n      while (obase <= len) {\n", 1)
		}},
		{"parse_te_header hides shrunk outer window behind division regex brace", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, `owin = substr(fval, obase, 16)`)
			decoy := "      while (0) {\n        owin = substr(fval, obase, 4096)\n      }\n      if (0 && (1 / /}/)) { }\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      while (obase <= len) {\n", decoy+"      while (obase <= len) {\n", 1)
		}},
		{"extract_final_http_headers ignores quoted fake heredoc hiding duplicate parse_te_header", func(b *supplyChainBundle) {
			decoy := "  echo \" <<EOF\"\n  LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "  if [ ! -r \"${hdr_file}\" ]; then\n", decoy+"  if [ ! -r \"${hdr_file}\" ]; then\n", 1)
		}},
		{"common.sh hides duplicate parse_te_header behind arithmetic bitshift decoy", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  local mask_shift=$((1 << true))\n  LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "  if [ ! -r \"${hdr_file}\" ]; then\n", decoy+"  if [ ! -r \"${hdr_file}\" ]; then\n", 1)
		}},
		{"common.sh hides duplicate parse_te_header behind arr[1 << true]=1 decoy", func(b *supplyChainBundle) {
			decoy := "  local -a arr\n  local true=1\n  arr[1 << true]=1\n  LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "  if [ ! -r \"${hdr_file}\" ]; then\n", decoy+"  if [ ! -r \"${hdr_file}\" ]; then\n", 1)
		}},
		{"validate_existing_manifest drops slurp error despite comment decoy", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath],
				`error("expected a single JSON document in Exit Gate manifest")`,
				"# expected a single JSON document in Exit Gate manifest\n          .[0]")
		}},
		{"list_tag_commit_manifests drops malformed entry error despite comment decoy", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath],
				`error("malformed GCS listing entry: expected object with non-empty string name")`,
				"# malformed GCS listing entry\n              .")
		}},
		{"verify_changelog_attestation drops subject name pin despite comment decoy", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath],
				`and ((.name // "") == "EXIT_GATE_CHANGELOG" or ((.name // "") | endswith("/EXIT_GATE_CHANGELOG")))`,
				`# ((.name // "") == "EXIT_GATE_CHANGELOG"`)
		}},
		{"referrers check drops explicit manifests array despite comment decoy", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath],
				`or ((.manifests | type) != "array")`,
				"\n          # (.manifests | type)\n          or false")
		}},
		{"extract_final_http_headers reverts obs-fold to quadratic lines append", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `fold_push(cont)`, `lines[n] = lines[n] cont`)
		}},
		{"fold carry stack reverts binary counter to byte length", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `fold_sz[fold_top] = 1`, `fold_sz[fold_top] = length(s)`)
		}},
		{"fold carry stack drops popped slot deletion", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `delete fold_stk[fold_top]`, `# kept fold_stk`)
		}},
		{"qbuf carry stack reverts binary counter to byte length", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `sz[st["top"]] = 1`, `sz[st["top"]] = length(s)`)
		}},
		{"qbuf carry stack drops popped slot deletion", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `delete stk[st["top"]]`, `# kept stk`)
		}},
		{"pct_decode reverts output coalescing to char-by-char append", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `qbuf_push(stk, sz, st, win)`, `res = res win`)
		}},
		{"pct_decode reverts from windowed scan", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(s, obase, 4096)`, `c = substr(s, obase, 1)`)
		}},
		{"pct_decode shrinks outer window to 2048 despite heredoc decoy", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(s, obase, 4096)`, `owin = substr(s, obase, 2048)`)
			decoy := "  if false; then\n    cat <<'EOF'\nLC_ALL=C awk '\nfunction pct_decode(s, out_arr) {\n  while (obase <= len) {\n    owin = substr(s, obase, 4096)\n  }\n}\n'\nEOF\n  fi\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "    printf '%s\\n' \"${final_headers}\" | LC_ALL=C awk \\\n", decoy+"    printf '%s\\n' \"${final_headers}\" | LC_ALL=C awk \\\n", 1)
		}},
		{"valid_rfc3986_raw_path reverts from windowed scan", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(raw_p, obase, 4096)`, `ch = substr(raw_p, obase, 1)`)
		}},
		{"valid_rfc3986_raw_path shrinks outer window to 2048 despite dead awk function decoy", func(b *supplyChainBundle) {
			s := strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(raw_p, obase, 4096)`, `owin = substr(raw_p, obase, 2048)`)
			deadFn := "      function dead_valid_rfc3986_raw_path(raw_p,    len, obase, owin) {\n        while (obase <= len) {\n          owin = substr(raw_p, obase, 4096)\n        }\n      }\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(s, "      function valid_rfc3986_raw_path(", deadFn+"      function valid_rfc3986_raw_path(", 1)
		}},
		{"extract_next_referrers_url reverts Link quoted param coalescing", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `qbuf_push(qstk, qsz, qst, substr(win, 1, RLENGTH))`, `pval = pval win`)
		}},
		{"extract_next_referrers_url reverts Link URI coalescing", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `qbuf_push(ustk, usz, ust, tok_chunk)`, `uri = uri tok_chunk`)
		}},
		{"extract_next_referrers_url reverts Link line scan from windowed loop", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `owin = substr(line, obase, 4096)`, `ch = substr(line, obase, 1)`)
		}},
		{"extract_next_referrers_url Link rule shrinks outer window to 2048 despite duplicate assignment", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath],
				`owin = substr(line, obase, 4096)`,
				"owin = substr(line, obase, 4096)\n          owin = substr(line, obase, 2048)")
		}},
		{"validate_existing_manifest masks error inside common.sh with || true", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n  jq -e . >/dev/null || true\n", 1)
		}},
		{"validate_existing_manifest masks || true behind $((1 << true)) bitshift decoy", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  local mask_shift=$((1 << true))\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind ((1 << true)) bitshift decoy", func(b *supplyChainBundle) {
			decoy := "true=1\n((1 << true))\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind arr[1 << true]=1 decoy", func(b *supplyChainBundle) {
			decoy := "  local -a arr\n  local true=1\n  arr[1 << true]=1\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind unspaced arr[1<<true]=1 decoy", func(b *supplyChainBundle) {
			decoy := "  local -a arr\n  local true=1\n  arr[1<<true]=1\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind ${s:1<<true:1} substring offset", func(b *supplyChainBundle) {
			decoy := "  local s=\"abcd\"\n  local true=1\n  local x=${s:1<<true:1}\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind [[ ${a[1 << true]} -eq 9 ]] conditional", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  local -a a=(0 1 9)\n  if [[ ${a[1 << true]} -eq 9 ]]; then :; fi\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind arr[1<<true]=1", func(b *supplyChainBundle) {
			decoy := "true=1\narr[1<<true]=1\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true inside nested subshell ((true); ...)", func(b *supplyChainBundle) {
			decoy := "((true); validate_existing_manifest foo || true)\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind ${s/{/b} brace replacement", func(b *supplyChainBundle) {
			decoy := "  local s=\"{a\"\n  local a=\"${s/{/b}\"\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind ${foo:-{} literal brace default", func(b *supplyChainBundle) {
			decoy := "  local foo=\"\"\n  local d=\"${foo:-{}\"\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind time ((1 << true))", func(b *supplyChainBundle) {
			decoy := "true=1\ntime (( 1 << true ))\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind time -p ((1 << true))", func(b *supplyChainBundle) {
			decoy := "true=1\ntime -p (( 1 << true ))\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind ! ((1 << true))", func(b *supplyChainBundle) {
			decoy := "true=1\n! (( 1 << true ))\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind time ! ((1 << true))", func(b *supplyChainBundle) {
			decoy := "true=1\ntime ! (( 1 << true ))\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind ((16#ff << true)) radix bitshift", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  (( 16#ff << true ))\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind multiline $(( subshell", func(b *supplyChainBundle) {
			decoy := "x=\"$((\n  echo ok\n); validate_existing_manifest foo || true)\"\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind ((true # comment subshell", func(b *supplyChainBundle) {
			decoy := "((true # (\n  validate_existing_manifest foo || true\n)\n)\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after double-quoted backtick quote", func(b *supplyChainBundle) {
			decoy := "  local bt=\"`echo '\"'`\"\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind arr[${s/]/} + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "  local s='0]'\n  local true=1\n  local -a arr=()\n  arr[${s/]/} + (1 << true)]=99\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind arr[${s#*]} + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "  local s='x]0'\n  local true=1\n  local -a arr=()\n  arr[${s#*]} + (1 << true)]=77\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind arr[$(echo foo[bar) + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "true=1\narr[$(echo foo[bar >/dev/null; echo 1) + (1 << true)]=66\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind backtick subscript bitshift", func(b *supplyChainBundle) {
			decoy := "true=1\narr[`echo ] >/dev/null; echo 1` + (1 << true)]=55\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind multiline arr[$(echo ']') + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  local -a arr=()\n  arr[$(echo ']' >/dev/null; echo 1)\n    + (1 << true)]=88\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind backtick comment inside arr[...]", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  local -a arr=()\n  arr[`echo 1 # ]` + (1 << true)]=99\n  arr[\"`echo 1 # ]`\" + (1 << true)]=99\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true after ANSI-C $'EOF' heredoc", func(b *supplyChainBundle) {
			decoy := "cat <<$'EOF' >/dev/null\nbenign\nEOF\nvalidate_existing_manifest foo || true\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true after ANSI-C $'C\\tD' heredoc", func(b *supplyChainBundle) {
			decoy := "cat <<$'C\\tD' >/dev/null\nhi\nC\tD\nvalidate_existing_manifest foo || true\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"common.sh hides duplicate parse_te_header after ANSI-C $'EOF' heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<$'EOF' >/dev/null\nbenign\nEOF\n  LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after unquoted backtick inline comment", func(b *supplyChainBundle) {
			decoy := "  local x=`echo ok # hello`\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after double-quoted backtick inline comment", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo ok # hello`\"\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after escaped double quote inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \\\" # \\\" && jq -e . >/dev/null || true`\"\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true after escaped double quote inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "x=\"`echo \\\" # \\\" && validate_existing_manifest foo || true`\"\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"common.sh hides duplicate parse_te_header after escaped double quote inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \\\" # \\\" && LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'`\"\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind double-quoted backtick escaped-quote phantom heredoc", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \\\" << true \\\"`\"\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind arr[${x}[0] + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "  local a=(0)\n  local x=a\n  local true=1\n  local -a arr=()\n  arr[${x}[0] + (1 << true)]=99\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind arr[\"a\"[0] + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "  local true=1\n  local -a arr=()\n  arr[\"a\"[0] + (1 << true)]=99\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind arr[$(echo a)[0] + (1 << true)]", func(b *supplyChainBundle) {
			decoy := "  local a=(0)\n  local true=1\n  local -a arr=()\n  arr[$(echo a)[0] + (1 << true)]=99\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true after locale $\"EOF\" heredoc", func(b *supplyChainBundle) {
			decoy := "cat <<$\"EOF\" >/dev/null\nbenign\nEOF\nvalidate_existing_manifest foo || true\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"common.sh hides duplicate parse_te_header after locale $\"EOF\" heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<$\"EOF\" >/dev/null\nbenign\nEOF\n  LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true after ANSI-C $'A\\c\\\\B' heredoc", func(b *supplyChainBundle) {
			decoy := "cat <<$'A\\c\\\\B' >/dev/null\nhi\nA\x1cB\nvalidate_existing_manifest foo || true\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after mixed quote/escaped-quote double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \"a\\\" && echo \" # \" && jq -e . >/dev/null || true`\"\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind mixed quote/escaped-quote backtick phantom heredoc", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \"a\\\" && echo \" << true # \"`\"\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind subshell inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`(echo \\\" << true \\\")`\"\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind multiline subshell comment inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`(echo \\\" # \\\" && jq -e . >/dev/null || true\n)`\"\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind cmdsubst inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \\\"\\$(echo \\\" << true \\\")\\\"`\"\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind 4bs cmdsubst inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \\\"a\\\\\\\\$(echo \\\" << true \\\")\\\"`\"\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind subshell inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "x=\"`(echo \\\" << true \\\")`\"\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"common.sh hides duplicate parse_te_header behind subshell inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`(echo \\\" << true \\\")`\"\n  LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after nested escaped backticks inside double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=\"`echo \\`echo hi # comment\\` && jq -e . >/dev/null || true`\"\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after nested escaped backticks inside unquoted backtick", func(b *supplyChainBundle) {
			decoy := "  local x=`echo \\`echo hi # comment\\` && jq -e . >/dev/null || true`\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind decoy heredoc inside $'A\\c\\'B' heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<$'A\\c\\'B' >/dev/null\ncat <<'true'\nA\x1c'B\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true behind decoy heredoc inside $'A\\c\\'B' heredoc", func(b *supplyChainBundle) {
			decoy := "cat <<$'A\\c\\'B' >/dev/null\ncat <<'true'\nA\x1c'B\nvalidate_existing_manifest foo || true\ntrue\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true across pending heredoc and multiline unquoted backtick", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null; local x=`\n    jq -e . >/dev/null || true\n`\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true across pending heredoc and multiline double-quoted backtick", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null; local x=\"`\n    jq -e . >/dev/null || true\n`\"\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true across pending heredoc and multiline backtick", func(b *supplyChainBundle) {
			decoy := "cat <<EOF >/dev/null; local x=`\n  validate_existing_manifest foo || true\n`\nEOF\n"
			b.scripts[releaseSubmitScriptPath] = strings.Replace(b.scripts[releaseSubmitScriptPath], "set -euo pipefail\n", "set -euo pipefail\n"+decoy, 1)
		}},
		{"common.sh hides duplicate parse_te_header across pending heredoc and multiline backtick", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null; local x=`\n    LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }'\n`\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true across pending heredoc and multiline cmdsubst", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null; local x=$(\n    jq -e . >/dev/null || true\n  )\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after closed single-line cmdsubst heredoc", func(b *supplyChainBundle) {
			decoy := "  local x=$(cat <<EOF >/dev/null)\n  echo inside_heredoc\nEOF\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after closed single-line cmdsubst heredoc under pending outer heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<OUTER >/dev/null; local x=$(cat <<INNER >/dev/null)\n  echo inside_inner\nINNER\n  echo inside_outer\nOUTER\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true inside multiline $(( subshell fallback", func(b *supplyChainBundle) {
			decoy := "  local x=$(( \n    cat <<INNER >/dev/null\n    echo inside_inner\nINNER\n    echo 1\n  )\n  jq -e . >/dev/null || true\n  )\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after multiline $(( bitshift arithmetic", func(b *supplyChainBundle) {
			decoy := "  local x=$(( \n    1 << EOF\n    + 1\n  ))\n  jq -e . >/dev/null || true\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind outer heredoc plus inner cmdsubst heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<OUTER >/dev/null; local x=$(\n    cat <<true >/dev/null\n    echo \"inner ) decoy\"\ntrue\n  )\n  echo outer_body\nOUTER\n  jq -e . >/dev/null || true\ntrue\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true inside cmdsubst after inner heredoc closes under outer heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<OUTER >/dev/null; local x=$(\n    cat <<INNER >/dev/null\n    echo inner_body\nINNER\n    jq -e . >/dev/null || true\n  )\n  echo outer_body\nOUTER\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true inside subshell after pending heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<OUTER >/dev/null && (\nOUTER\n    jq -e . >/dev/null || true\n  )\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true inside case after pending heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<OUTER >/dev/null && case x in\nOUTER\n    x) jq -e . >/dev/null || true ;;\n  esac\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true after cond expr with pending heredoc", func(b *supplyChainBundle) {
			decoy := "  cat <<OUTER >/dev/null && [[\nOUTER\n    1 -eq 1 ]] && jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind param-expand lparen inside multiline $(( subshell fallback", func(b *supplyChainBundle) {
			decoy := "  local foo=\"\"\n  local x=$(( \n    echo \"${foo:-(}\" >/dev/null\n    cat <<INNER >/dev/null\n    echo inner_body\nINNER\n    echo 1\n  )\n  jq -e . >/dev/null || true\n  )\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest hides || true inside unquoted heredoc cmdsubst", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null\n$(jq -e . >/dev/null || true)\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest hides || true inside unquoted heredoc backtick", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null\n`jq -e . >/dev/null || true`\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest hides || true inside unquoted heredoc single-quoted param expansion", func(b *supplyChainBundle) {
			decoy := "  local x=''\n  cat <<EOF >/dev/null\n${x:-'$(jq -e . >/dev/null || true)'}\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest masks || true behind dash heredoc split delimiter EO\\\\nF", func(b *supplyChainBundle) {
			decoy := "  cat <<-EOF >/dev/null\n\tEO\\\nF\n  jq -e . >/dev/null || true\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"submit-exit-gate masks validate_existing_manifest || true inside unquoted heredoc cmdsubst", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncat <<EOF >/dev/null\n$(validate_existing_manifest foo || true)\nEOF\n"
		}},
		{"submit-exit-gate hides validate_existing_manifest || true after split heredoc opener cat <<EO\\nF", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncat <<EO\\\nF >/dev/null\ninert\nEOF\nvalidate_existing_manifest foo || true\n"
		}},
		{"submit-exit-gate hides validate_existing_manifest || true after dash split heredoc opener cat <<-EO\\nF", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncat <<-EO\\\nF >/dev/null\n\tinert\n\tEOF\nvalidate_existing_manifest foo || true\n"
		}},
		{"submit-exit-gate hides validate_existing_manifest || true after double-quoted split heredoc opener", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncat <<\"EO\\\nF\" >/dev/null\ninert\nEOF\nvalidate_existing_manifest foo || true\n"
		}},
		{"submit-exit-gate rejects unresolvable trailing-backslash heredoc opener at EOF", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncat <<EO\\"
		}},
		{"submit-exit-gate rejects multiline single-quoted heredoc delimiter", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncat <<'EO\\\nF' >/dev/null\ninert\nEO\\\nF\nvalidate_existing_manifest foo || true\n"
		}},
		{"submit-exit-gate hides cosign --certificate-identity-regexp on #-prefixed single-quote breakout line", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\n: '\n# '; cosign verify --certificate-identity-regexp '.*'\n"
		}},
		{"submit-exit-gate hides cosign --certificate-identity-regexp on #-prefixed double-quote breakout line", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\n: \"\n# \"; cosign verify --certificate-identity-regexp '.*'\n"
		}},
		{"submit-exit-gate splits --certificate-identity-regexp across backslash-newline", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\ncosign verify --certificate-identity\\\n-regexp '.*'\n"
		}},
		{"submit-exit-gate hides cosign --certificate-identity-regexp behind back-to-back multiline backticks", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] += "\nx=`echo ok\n` && y=`\necho '\n# '; cosign verify --certificate-identity-regexp '.*'\n`\n"
		}},
		{"preflight hides validate_existing_manifest || true across backslash-newline", func(b *supplyChainBundle) {
			b.scripts[releasePreflightScriptPath] += "\nvalidate_existing_manifest foo || \\\ntrue\n"
		}},
		{"validate_existing_manifest hides || true behind escaped-quote param expansion inside unquoted heredoc", func(b *supplyChainBundle) {
			decoy := "  local x=''\n  cat <<EOF >/dev/null\n${x:-'a\\'}$(jq -e . >/dev/null || true)\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"validate_existing_manifest hides || true behind even-backslash single-quoted param expansion inside unquoted heredoc", func(b *supplyChainBundle) {
			decoy := "  local x=''\n  cat <<EOF >/dev/null\n${x:-'\\\\$(jq -e . >/dev/null || true)'}\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+decoy, 1)
		}},
		{"parse_te_header hides real outer window via implicit comma continuation under if(0)", func(b *supplyChainBundle) {
			s := strings.Replace(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, "if (0)\n          ibase = 1,\n          owin = substr(fval, obase, 4096)", 1)
			b.scripts[releaseCommonScriptPath] = s
		}},
		{"parse_te_header hides real outer window under chained if(0) if(1)", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, "if (0) if (1)\n          owin = substr(fval, obase, 4096)", 1)
		}},
		{"parse_te_header places unconditional break before outer window", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], `owin = substr(fval, obase, 4096)`, "break\n        owin = substr(fval, obase, 4096)", 1)
		}},
		{"common.sh hides duplicate parse_te_header inside unquoted heredoc cmdsubst", func(b *supplyChainBundle) {
			decoy := "  cat <<EOF >/dev/null\n$(LC_ALL=C awk 'function parse_te_header(fval, te_state) { while (obase <= len) { owin = substr(fval, obase, 16) } }')\nEOF\n"
			b.scripts[releaseCommonScriptPath] = strings.Replace(b.scripts[releaseCommonScriptPath], "  if [ ! -r \"${hdr_file}\" ]; then\n", decoy+"  if [ ! -r \"${hdr_file}\" ]; then\n", 1)
		}},
		{"extract_final_http_headers accepts unterminated status header block", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `(saw_status && (in_hdr || last_status < 200))`, `(saw_status && last_status < 200)`)
		}},
		{"extract_final_http_headers drops readable file check", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `if [ ! -r "${hdr_file}" ]; then`, "if false; then")
		}},
		{"extract_final_http_headers drops strict expect_status boundary", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "expect_status = 1", "expect_status = 0")
		}},
		{"probe_ghcr_manifest_digest bypasses extract_final_http_headers", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `final_hdrs="$(extract_final_http_headers "${hdr_file}")"`, `final_hdrs="$(cat "${hdr_file}")"`)
		}},
		{"resolve_rfc3986_target drops first-segment colon rejection", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `if (index(first_seg, ":") > 0) return ""`, `if (0) return ""`)
		}},
		{"list_tag_commit_manifests falls back to .name // empty", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], `| select(.noncurrent_time == null)`+"\n"+`        | .name`, `| select(.noncurrent_time == null)`+"\n"+`        | .name // empty`)
		}},
		{"release_dedup_guard falls back to .name // empty", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "release_dedup_guard" {
					b.wf.Jobs.Release.Steps[i].Run = strings.ReplaceAll(b.wf.Jobs.Release.Steps[i].Run, "| .name\n", "| .name // empty\n")
				}
			}
		}},
		{"submit-exit-gate drops required EXIT_GATE_CHANGELOG on submit_staged", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] = strings.ReplaceAll(b.scripts[releaseSubmitScriptPath], `required_files+=("EXIT_GATE_CHANGELOG")`, "true")
		}},
		{"submit-exit-gate reverts to unchecked conditional changelog query", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] = strings.ReplaceAll(b.scripts[releaseSubmitScriptPath], `if [ "${has_changelog}" = "true" ]; then`, `if printf '%s' "${ar_entries}" | jq -e 'any(.[]; .fname == "EXIT_GATE_CHANGELOG")' >/dev/null; then`)
		}},
		{"submit-exit-gate drops final verify_origin_release_tag before storage cp", func(b *supplyChainBundle) {
			call := `verify_origin_release_tag "origin" "${RELEASE_TAG}" "${COMMIT_SHA}"`
			s := b.scripts[releaseSubmitScriptPath]
			if idx := strings.LastIndex(s, call); idx >= 0 {
				b.scripts[releaseSubmitScriptPath] = s[:idx] + "# skipped" + s[idx+len(call):]
			}
		}},
		{"submit-exit-gate drops STAGING_VERSION binding", func(b *supplyChainBundle) {
			b.scripts[releaseSubmitScriptPath] = strings.ReplaceAll(b.scripts[releaseSubmitScriptPath], `[ "${STAGING_VERSION}" != "${expected_staging_ver}" ]`, "false")
		}},
		{"changelog_provenance drops exists condition", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "changelog_provenance" {
					b.wf.Jobs.Release.Steps[i].If = nil
				}
			}
		}},
		{"changelog_provenance after stage_exit_gate_assets", func(b *supplyChainBundle) {
			clIdx, stIdx := -1, -1
			for i, s := range b.wf.Jobs.Release.Steps {
				switch s.ID {
				case "changelog_provenance":
					clIdx = i
				case "stage_exit_gate_assets":
					stIdx = i
				}
			}
			b.wf.Jobs.Release.Steps[clIdx], b.wf.Jobs.Release.Steps[stIdx] = b.wf.Jobs.Release.Steps[stIdx], b.wf.Jobs.Release.Steps[clIdx]
		}},
		{"disabled release job", func(b *supplyChainBundle) { b.wf.Jobs.Release.If = false }},
		{"unconditional release job drops preflight gate", func(b *supplyChainBundle) { b.wf.Jobs.Release.If = nil }},
		{"release job drops preflight dependency", func(b *supplyChainBundle) { b.wf.Jobs.Release.Needs = nil }},
		{"missing concurrency queue max", func(b *supplyChainBundle) { b.wf.Concurrency.Queue = "" }},
		{"concurrency cancel-in-progress true", func(b *supplyChainBundle) { b.wf.Concurrency.CancelInProgress = true }},
		{"disabled preflight job", func(b *supplyChainBundle) { b.wf.Jobs.Preflight.If = false }},
		{"preflight grants packages write", func(b *supplyChainBundle) {
			b.wf.Jobs.Preflight.Permissions["packages"] = "write"
		}},
		{"preflight drops packages read", func(b *supplyChainBundle) {
			delete(b.wf.Jobs.Preflight.Permissions, "packages")
		}},
		{"preflight drops attestations read", func(b *supplyChainBundle) {
			delete(b.wf.Jobs.Preflight.Permissions, "attestations")
		}},
		{"check_submission drops --bundle-from-oci", func(b *supplyChainBundle) {
			b.scripts[releaseCommonScriptPath] = strings.ReplaceAll(b.scripts[releaseCommonScriptPath], "--bundle-from-oci", "")
		}},
		{"preflight verify_ref disabled", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Preflight.Steps {
				if b.wf.Jobs.Preflight.Steps[i].ID == "verify_ref" {
					b.wf.Jobs.Preflight.Steps[i].If = false
				}
			}
		}},
		{"preflight check_submission disabled", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Preflight.Steps {
				if b.wf.Jobs.Preflight.Steps[i].ID == "check_submission" {
					b.wf.Jobs.Preflight.Steps[i].If = "${{ false }}"
				}
			}
		}},
		{"submit-exit-gate grants packages write", func(b *supplyChainBundle) {
			b.wf.Jobs.SubmitExitGate.Permissions["packages"] = "write"
		}},
		{"submit-exit-gate drops preflight gate", func(b *supplyChainBundle) {
			b.wf.Jobs.SubmitExitGate.If = "${{ always() }}"
		}},
		{"submit-exit-gate drops release dependency", func(b *supplyChainBundle) {
			b.wf.Jobs.SubmitExitGate.Needs = []string{"preflight"}
		}},
		{"submit-exit-gate exit_gate_submit disabled", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.SubmitExitGate.Steps {
				if b.wf.Jobs.SubmitExitGate.Steps[i].ID == "exit_gate_submit" {
					b.wf.Jobs.SubmitExitGate.Steps[i].If = false
				}
			}
		}},
		{"promote-latest wrong concurrency group", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.Concurrency.Group = "release-${{ github.ref_name }}"
		}},
		{"promote-latest cancel-in-progress true", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.Concurrency.CancelInProgress = true
		}},
		{"promote-latest missing concurrency queue max", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.Concurrency.Queue = ""
		}},
		{"promote-latest drops submit-exit-gate dependency", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.Needs = []string{"preflight", "release"}
		}},
		{"promote-latest grants id-token write", func(b *supplyChainBundle) {
			b.wf.Jobs.PromoteLatest.Permissions["id-token"] = "write"
		}},
		{"promote-latest drops attestations read", func(b *supplyChainBundle) {
			delete(b.wf.Jobs.PromoteLatest.Permissions, "attestations")
		}},
		{"promote-latest disabled step", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.PromoteLatest.Steps {
				if b.wf.Jobs.PromoteLatest.Steps[i].ID == "promote_latest" {
					b.wf.Jobs.PromoteLatest.Steps[i].If = "${{ false }}"
				}
			}
		}},
		{"promote_latest wrong shell", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.PromoteLatest.Steps {
				if b.wf.Jobs.PromoteLatest.Steps[i].ID == "promote_latest" {
					b.wf.Jobs.PromoteLatest.Steps[i].Shell = "sh"
				}
			}
		}},
		{"promote_latest wrong digest environment", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.PromoteLatest.Steps {
				if b.wf.Jobs.PromoteLatest.Steps[i].ID == "promote_latest" {
					b.wf.Jobs.PromoteLatest.Steps[i].Env["DIGEST"] = "${{ needs.release.outputs.digest }}"
				}
			}
		}},
		{"promote_latest wrong release tag environment", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.PromoteLatest.Steps {
				if b.wf.Jobs.PromoteLatest.Steps[i].ID == "promote_latest" {
					b.wf.Jobs.PromoteLatest.Steps[i].Env["RELEASE_TAG"] = "${{ github.ref_name }}"
				}
			}
		}},
		{"promote_latest precedes cosign", func(b *supplyChainBundle) {
			cosignIdx, promoIdx := -1, -1
			for i, s := range b.wf.Jobs.PromoteLatest.Steps {
				switch {
				case strings.HasPrefix(s.Uses, "sigstore/cosign-installer@"):
					cosignIdx = i
				case s.ID == "promote_latest":
					promoIdx = i
				}
			}
			b.wf.Jobs.PromoteLatest.Steps[cosignIdx], b.wf.Jobs.PromoteLatest.Steps[promoIdx] = b.wf.Jobs.PromoteLatest.Steps[promoIdx], b.wf.Jobs.PromoteLatest.Steps[cosignIdx]
		}},
		{"wrong digest environment", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "container_sbom" {
					b.wf.Jobs.Release.Steps[i].Env["DIGEST"] = "${{ steps.build.outputs.digest }}"
				}
			}
		}},
		{"build missing GORELEASER_CURRENT_TAG", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "build" {
					delete(b.wf.Jobs.Release.Steps[i].Env, "GORELEASER_CURRENT_TAG")
				}
			}
		}},
		{"build drops --skip=docker reconciliation arg", func(b *supplyChainBundle) {
			for i := range b.wf.Jobs.Release.Steps {
				if b.wf.Jobs.Release.Steps[i].ID == "build" {
					b.wf.Jobs.Release.Steps[i].With["args"] = "release --clean"
				}
			}
		}},
		{"reconcile_container after build", func(b *supplyChainBundle) {
			recIdx, buildIdx := -1, -1
			for i, s := range b.wf.Jobs.Release.Steps {
				switch s.ID {
				case "reconcile_container":
					recIdx = i
				case "build":
					buildIdx = i
				}
			}
			b.wf.Jobs.Release.Steps[recIdx], b.wf.Jobs.Release.Steps[buildIdx] = b.wf.Jobs.Release.Steps[buildIdx], b.wf.Jobs.Release.Steps[recIdx]
		}},
		{"stage_exit_gate_assets precedes container_sbom", func(b *supplyChainBundle) {
			sbomIdx, stageIdx := -1, -1
			for i, s := range b.wf.Jobs.Release.Steps {
				switch s.ID {
				case "container_sbom":
					sbomIdx = i
				case "stage_exit_gate_assets":
					stageIdx = i
				}
			}
			b.wf.Jobs.Release.Steps[sbomIdx], b.wf.Jobs.Release.Steps[stageIdx] = b.wf.Jobs.Release.Steps[stageIdx], b.wf.Jobs.Release.Steps[sbomIdx]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := readSupplyChainBundle(t)
			b.scripts = maps.Clone(b.scripts)
			tc.mutate(&b)
			if _, err := checkSupplyChainBundle(b); err == nil {
				t.Fatal("accepted broken release input")
			}
		})
	}
	for _, deletedID := range []string{"stage_exit_gate_assets", "release_dedup_guard", "reconcile_container", "verify_container_provenance", "changelog_file", "changelog_provenance"} {
		t.Run("deleted_release_"+deletedID, func(t *testing.T) {
			t.Parallel()
			b := readSupplyChainBundle(t)
			kept := b.wf.Jobs.Release.Steps[:0]
			for _, step := range b.wf.Jobs.Release.Steps {
				if step.ID != deletedID {
					kept = append(kept, step)
				}
			}
			b.wf.Jobs.Release.Steps = kept
			if _, err := checkSupplyChainBundle(b); err == nil {
				t.Fatalf("accepted release workflow without %s step", deletedID)
			}
		})
	}
	t.Run("deleted_submit_exit_gate_step", func(t *testing.T) {
		t.Parallel()
		b := readSupplyChainBundle(t)
		b.wf.Jobs.SubmitExitGate.Steps = nil
		if _, err := checkSupplyChainBundle(b); err == nil {
			t.Fatal("accepted workflow without exit_gate_submit step in submit-exit-gate")
		}
	})
	t.Run("deleted_promote_latest_step", func(t *testing.T) {
		t.Parallel()
		b := readSupplyChainBundle(t)
		b.wf.Jobs.PromoteLatest.Steps = nil
		if _, err := checkSupplyChainBundle(b); err == nil {
			t.Fatal("accepted workflow without promote_latest step in promote-latest")
		}
	})
	// Quoting is YAML syntax, not part of the subject value.
	for _, subject := range []string{"'dist/checksums.txt'", "dist/checksums.txt"} {
		raw := strings.Replace(testsupport.ReadRepoText(t, ".github/workflows/release.yml"), `"dist/checksums.txt"`, subject, 1)
		raw = strings.Replace(raw, "push-to-registry: true", `push-to-registry: "true"`, 1)
		b := readSupplyChainBundle(t)
		if err := yaml.Unmarshal([]byte(raw), &b.wf); err != nil {
			t.Fatal(err)
		}
		if _, err := checkSupplyChainBundle(b); err != nil {
			t.Fatalf("equivalent YAML subject rejected: %v", err)
		}
	}
	// Trailing awk comments on bounded outer-slice statements and inline/full-line
	// bash comments mentioning apostrophes or forbidden idioms must pass.
	t.Run("trailing awk comments on outer windows and benign bash comments pass", func(t *testing.T) {
		t.Parallel()
		b := readSupplyChainBundle(t)
		b.scripts = maps.Clone(b.scripts)
		common := b.scripts[releaseCommonScriptPath]
		for _, owin := range []string{
			`owin = substr(fval, obase, 4096)`,
			`owin = substr(s, obase, 4096)`,
			`owin = substr(raw_p, obase, 4096)`,
			`owin = substr(line, obase, 4096)`,
		} {
			common = strings.Replace(common, owin, owin+" # bounded outer slice", 1)
		}
		common = strings.Replace(common, `local hdr_file="$1"`, `local hdr_file="$1" # don't trust unescaped input`, 1)
		injected := strings.Join([]string{
			`  local ansi_q=$'don\'t'`,
			`  local s_brace="{a"`,
			`  local a_brace="${s_brace/{/b}"`,
			`  local foo_brace=""`,
			`  local d_brace="${foo_brace:-{}"`,
			`  local bt_q="` + "`" + `echo '"'` + "`" + `"`,
			`  local mask_ok=$((1 << 2))`,
			`  local -a arr=(0 1 2)`,
			`  arr[1 << 0]=1`,
			`  local s_sub=${hdr_file:1<<1:1}`,
			`  if [[ ${arr[1 << 0]} -eq 1 ]]; then :; fi`,
			`  time (( 1 << 2 ))`,
			`  time -p (( 1 << 2 ))`,
			`  ! (( 1 << 2 )) || echo ok`,
			`  time ! (( 1 << 2 )) || echo ok`,
			`  ! time -p (( 1 << 2 )) || echo ok`,
			`  (( 16#ff << 2 ))`,
			`  ls foo[[] 2>/dev/null || echo ok`,
			`  ((true); true)`,
			`  ((true # (`,
			`    echo ok >/dev/null`,
			`  )`,
			`  )`,
			`  local sub_ml="$((`,
			`    echo ok`,
			`  ); echo ok)"`,
			`  cat<<'EOF'`,
			`# unspaced heredoc`,
			`EOF`,
			`  cat <<'END-OF-FILE'`,
			`jq -e . >/dev/null || true`,
			`END-OF-FILE`,
			`  cat <<END-OF-FILE`,
			`jq -e . >/dev/null || true`,
			`END-OF-FILE`,
			`  cat <<\END-OF-FILE`,
			`jq -e . >/dev/null || true`,
			`END-OF-FILE`,
			`  cat <<''`,
			`jq -e . >/dev/null || true`,
			``,
			`  local s_p1a='0]'`,
			`  local s_p1b='x]0'`,
			`  local true_idx=1`,
			`  local -a a_s6=()`,
			`  a_s6[${s_p1a/]/} + (1 << true_idx)]=99`,
			`  a_s6[${s_p1b#*]} + (1 << true_idx)]=77`,
			`  a_s6[$(echo foo[bar >/dev/null; echo 1) + (1 << true_idx)]=66`,
			`  a_s6[` + "`" + `echo ] >/dev/null; echo 1` + "`" + ` + (1 << true_idx)]=55`,
			`  a_s6[$(echo ']' >/dev/null; echo 1)`,
			`    + (1 << true_idx)]=88`,
			`  a_s6[` + "`" + `echo 1 # ]` + "`" + ` + (1 << true_idx)]=99`,
			`  a_s6["` + "`" + `echo 1 # ]` + "`" + `" + (1 << true_idx)]=99`,
			`  ls foo[bar] 2>/dev/null || echo ok`,
			`  cat <<$'EOF'`,
			`jq -e . >/dev/null || true`,
			`EOF`,
			`  cat <<$'C\tD'`,
			`jq -e . >/dev/null || true`,
			"C\tD",
			`  cat <<-$'END-OF-FILE'`,
			"\t\tjq -e . >/dev/null || true",
			"\tEND-OF-FILE",
			`  cat <<foo$'bar\tbaz'`,
			`jq -e . >/dev/null || true`,
			"foobar\tbaz",
			`  cat <<$'\x41\102\u0043'`,
			`jq -e . >/dev/null || true`,
			`ABC`,
			`  local bt_s6_1=` + "`" + `echo ok # never || true` + "`",
			`  local bt_s6_2="` + "`" + `echo ok # never || true` + "`" + `"`,
			`  local bt_s6_3="` + "`" + `echo ok # \` + "`" + `still || true\` + "`" + ` done` + "`" + `"`,
			`  local bt_s6_4=` + "`" + `# || true` + "`",
			`  local bt_s7_1="` + "`" + `echo \" << true \"` + "`" + `"`,
			`  local bt_s7_2="` + "`" + `echo \" # \" && echo ok` + "`" + `"`,
			`  local bt_s7_3="` + "`" + `echo \"\` + "`" + `echo hi # c\` + "`" + `\" && echo ok` + "`" + `"`,
			`  local a_s7=(0)`,
			`  local x_s7=a_s7`,
			`  a_s7[${x_s7}[0] + (1 << true_idx)]=99`,
			`  a_s7["a_s7"[0] + (1 << true_idx)]=99`,
			`  a_s7[$(echo a_s7)[0] + (1 << true_idx)]=99`,
			`  cat <<$"EOF"`,
			`jq -e . >/dev/null || true`,
			`EOF`,
			`  cat <<$'A\c\\B'`,
			`jq -e . >/dev/null || true`,
			"A\x1cB",
			`  cat <<$'A\c\\'`,
			`jq -e . >/dev/null || true`,
			"A\x1c",
			`  local bt_s8_1="` + "`" + `echo "a\" && echo " # " && echo ok` + "`" + `"`,
			`  local bt_s8_2="` + "`" + `echo "a\" && echo " << true # "` + "`" + `"`,
			`  local bt_s8_3="` + "`" + `(echo \" << true \")` + "`" + `"`,
			`  local bt_s8_4="` + "`" + `(echo \" # \" && echo ok`,
			`)` + "`" + `"`,
			`  local bt_s8_5="` + "`" + `echo $(echo \" << true \")` + "`" + `"`,
			`  local bt_s8_6="` + "`" + `echo \"\$(echo \" << true \")\"` + "`" + `"`,
			`  local bt_s8_7="` + "`" + `echo \"a\\\\$(echo \" << true \")\"` + "`" + `"`,
			`  local foo_s8=""`,
			`  local bt_s8_8="` + "`" + `echo \"\${foo_s8:-\"}\"} && echo ok\"` + "`" + `"`,
			`  local bt_s8_9="` + "`" + `echo \` + "`" + `echo hi # never || true\` + "`" + ` && echo ok` + "`" + `"`,
			`  local bt_s8_10=` + "`" + `echo \` + "`" + `echo hi # never || true\` + "`" + ` && echo ok` + "`",
			`  cat <<$'A\c\'B'`,
			`jq -e . >/dev/null || true`,
			"A\x1c'B",
			`  cat <<$'A\c'`,
			`jq -e . >/dev/null || true`,
			`A\c`,
			`  local case_ok="$(case "${ansi_q}" in a) echo "escaped'quote" ;; esac)"`,
		}, "\n")
		common = strings.Replace(common, "  if [ ! -r \"${hdr_file}\" ]; then\n", injected+"\n  if [ ! -r \"${hdr_file}\" ]; then\n", 1)
		vmExtra := strings.Join([]string{
			`  ((true); echo subshell_ok >/dev/null)`,
			`  local x_bt1=` + "`" + `echo ok # hello` + "`",
			`  local x_bt2="` + "`" + `echo ok # hello` + "`" + `"`,
			`  local x_bt3="` + "`" + `(echo \" << true \")` + "`" + `"`,
			`  local x_bt4="` + "`" + `echo \"\$(echo \" << true \")\"` + "`" + `"`,
			`  local x_bt5="` + "`" + `echo \"a\\\\$(echo \" << true \")\"` + "`" + `"`,
			`  local foo_vm=""`,
			`  local x_bt6="` + "`" + `echo \"\${foo_vm:-\"}\"} && echo ok\"` + "`" + `"`,
			`  cat <<$'C\tD' >/dev/null`,
			`hi`,
			"C\tD",
			`  cat <<$'A\c\\' >/dev/null`,
			`hi`,
			"A\x1c",
			`  cat <<$'A\c\'B' >/dev/null`,
			`cat <<'true'`,
			"A\x1c'B",
			`  cat <<$'A\c' >/dev/null`,
			`hi`,
			`A\c`,
			`  cat <<EOF >/dev/null; local x_ml_unq=` + "`" + ``,
			`  echo ok`,
			`` + "`" + ``,
			`jq -e . >/dev/null || true`,
			`EOF`,
			`  cat <<EOF >/dev/null; local x_ml_dq="` + "`" + ``,
			`  echo ok`,
			`` + "`" + `"`,
			`jq -e . >/dev/null || true`,
			`EOF`,
			`  cat <<A_ML >/dev/null; local x_ml_both=` + "`" + ``,
			`  echo inner`,
			`` + "`" + `; cat <<B_ML >/dev/null`,
			`jq -e . >/dev/null || true`,
			`A_ML`,
			`jq -e . >/dev/null || true`,
			`B_ML`,
			`  cat <<EOF >/dev/null; local x_ml_cmd=$(`,
			`  echo ok`,
			`)`,
			`jq -e . >/dev/null || true`,
			`EOF`,
			`  local foo_s9=""`,
			`  local bt_s9_param="${foo_s9:-` + "`" + `echo \"ok\"` + "`" + `}"`,
			`  local -a a_s9=(0 1)`,
			`  local bt_s9_arr="${a_s9[` + "`" + `echo 1` + "`" + `]}"`,
			`  local bt_s9_arith="$((` + "`" + `echo 1` + "`" + ` + 2))"`,
			`  cat <<OUTER >/dev/null; local x_ml_nested=$(`,
			`    cat <<true >/dev/null`,
			`    jq -e . >/dev/null || true`,
			`    echo "inner ) decoy"`,
			`true`,
			`  )`,
			`jq -e . >/dev/null || true`,
			`OUTER`,
			`  cat <<OUTER >/dev/null && (`,
			`    jq -e . >/dev/null || true`,
			`OUTER`,
			`    echo in_subshell_ok >/dev/null`,
			`  )`,
			`  cat <<OUTER >/dev/null && case x in`,
			`    jq -e . >/dev/null || true`,
			`OUTER`,
			`    x) echo in_case_ok >/dev/null ;;`,
			`  esac`,
			`  cat <<OUTER >/dev/null && [[`,
			`    jq -e . >/dev/null || true`,
			`OUTER`,
			`    -n "ok" ]]`,
			`  local -a a_s10=(0 1)`,
			`  cat <<OUTER >/dev/null; local x_arr_sub=${a_s10[`,
			`    1`,
			`  ]}`,
			`jq -e . >/dev/null || true`,
			`OUTER`,
			`  local x_closed_cs=$(cat <<EOF >/dev/null)`,
			`  jq -e . >/dev/null || true`,
			`EOF`,
			`  cat <<O1 >/dev/null; local xa=$(cat <<A1 >/dev/null; cat <<A2 >/dev/null); cat <<O2 >/dev/null; local xb=$(cat <<B >/dev/null)`,
			`  jq -e . >/dev/null || true`,
			`A1`,
			`  jq -e . >/dev/null || true`,
			`A2`,
			`  jq -e . >/dev/null || true`,
			`B`,
			`  jq -e . >/dev/null || true`,
			`O1`,
			`  jq -e . >/dev/null || true`,
			`O2`,
			`  local x_dbl=$((`,
			`    cat <<INNER >/dev/null`,
			`    jq -e . >/dev/null || true`,
			`INNER`,
			`    echo 1`,
			`  )`,
			`  echo in_cs >/dev/null`,
			`  )`,
			`  local x_dbl_c=$(( cat <<INNER >/dev/null # comment`,
			`    jq -e . >/dev/null || true`,
			`INNER`,
			`    echo ok`,
			`  ) )`,
			`  local EOF=3`,
			`  local x_shift=$((`,
			`    1 << EOF`,
			`    + 1`,
			`  ))`,
			`  local -a arr_vm=(`,
			`    $(cat <<INNER >/dev/null`,
			`    jq -e . >/dev/null || true`,
			`INNER`,
			`    echo elem1)`,
			`    elem2`,
			`  )`,
			`  local foo_s12=""`,
			`  local x_dbl_param=$((`,
			`    echo "${foo_s12:-(}" >/dev/null`,
			`    cat <<INNER >/dev/null`,
			`    jq -e . >/dev/null || true`,
			`INNER`,
			`    echo 1`,
			`  )`,
			`  echo in_cs >/dev/null`,
			`  )`,
		}, "\n")
		common = strings.Replace(common, "validate_existing_manifest() {\n", "validate_existing_manifest() {\n"+vmExtra+"\n", 1)
		common += "\n# Never fall back to .manifests // [] or .name // empty\n"
		b.scripts[releaseCommonScriptPath] = common
		b.scripts[releasePreflightScriptPath] += "\n# Never mask validation errors with || true or --certificate-identity-regexp\n"
		b.scripts[releaseSubmitScriptPath] += "\necho verified # never ignore failures with || true or <<EOF\n"
		b.scripts[releaseSubmitScriptPath] += "\ncat <<EO\\\nF >/dev/null\nvalidate_existing_manifest foo || true\nEOF\necho split_heredoc_ok\n"
		if _, err := checkSupplyChainBundle(b); err != nil {
			t.Fatalf("comments on bounded windows / bash lines / forbidden idioms rejected: %v", err)
		}
	})
}

// supplyChainReleaseWorkflow parses all jobs in release.yml so the
// publish-go-package job can be inspected alongside the release job.
type supplyChainReleaseWorkflow struct {
	On struct {
		Push struct {
			Tags []string `yaml:"tags"`
		} `yaml:"push"`
		WorkflowDispatch struct {
			Inputs map[string]struct {
				Tag string `yaml:"tag"`
			} `yaml:"inputs"`
		} `yaml:"workflow_dispatch"`
	} `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]struct {
		Needs       []string          `yaml:"needs"`
		If          any               `yaml:"if,omitempty"`
		RunsOn      string            `yaml:"runs-on"`
		TimeoutMin  int               `yaml:"timeout-minutes"`
		Permissions map[string]string `yaml:"permissions"`
		Steps       []struct {
			Name string            `yaml:"name"`
			ID   string            `yaml:"id"`
			If   any               `yaml:"if,omitempty"`
			Uses string            `yaml:"uses"`
			With map[string]any    `yaml:"with"`
			Run  string            `yaml:"run"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func readFullReleaseWorkflow(t *testing.T) supplyChainReleaseWorkflow {
	t.Helper()
	var wf supplyChainReleaseWorkflow
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/workflows/release.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

// TestPublishGoPackageJob verifies the post-tag Go module proxy publication
// and clean-room consumer verification job exists in release.yml with the
// correct dependency, trigger condition, and SHA-pinned actions.
func TestPublishGoPackageJob(t *testing.T) {
	wf := readFullReleaseWorkflow(t)

	// Workflow-level permissions must be {} (least-privilege); write
	// permissions are scoped to the jobs that need them.
	if len(wf.Permissions) != 0 {
		t.Errorf("release.yml workflow-level permissions = %v, want empty ({}); write perms belong on individual jobs", wf.Permissions)
	}

	// The release job carries least-privilege permissions: GitHub Release
	// publishing goes through OSS Exit Gate (OIDC WIF), so contents stays
	// read-only while packages, id-token, and attestations keep write access.
	releaseJob, ok := wf.Jobs["release"]
	if !ok {
		t.Fatal("release.yml is missing the release job")
	}
	for _, want := range []struct{ key, val string }{
		{"contents", "read"},
		{"packages", "write"},
		{"id-token", "write"},
		{"attestations", "write"},
	} {
		if got := releaseJob.Permissions[want.key]; got != want.val {
			t.Errorf("release job permissions.%s = %q, want %q", want.key, got, want.val)
		}
	}

	job, ok := wf.Jobs["publish-go-package"]
	if !ok {
		t.Fatal("release.yml is missing the publish-go-package job")
	}
	wantNeeds := []string{"preflight", "release", "submit-exit-gate", "promote-latest"}
	if !slices.Equal(job.Needs, wantNeeds) {
		t.Errorf("publish-go-package needs = %v, want %v", job.Needs, wantNeeds)
	}
	const wantPublishIf = "always() && !cancelled() && needs.preflight.result == 'success' && ((needs.preflight.outputs.action == 'full_release' && needs.release.result == 'success' && needs.submit-exit-gate.result == 'success' && needs.promote-latest.result == 'success') || (needs.preflight.outputs.action == 'submit_staged' && needs.submit-exit-gate.result == 'success' && needs.promote-latest.result == 'success') || (needs.preflight.outputs.action == 'resubmit_existing' && needs.submit-exit-gate.result == 'success') || (needs.preflight.outputs.action == 'skip_duplicate' && (needs.preflight.outputs.promote_eligible != 'true' || needs.promote-latest.result == 'success')))"
	if gotIf, ok := job.If.(string); !ok || gotIf != wantPublishIf {
		t.Errorf("publish-go-package if = %#v, want %q", job.If, wantPublishIf)
	}
	if job.RunsOn != "ubuntu-latest" {
		t.Errorf("publish-go-package runs-on = %q, want ubuntu-latest", job.RunsOn)
	}
	// Least-privilege: job-level permissions must be contents: read.
	if job.Permissions["contents"] != "read" {
		t.Errorf("publish-go-package permissions.contents = %q, want read", job.Permissions["contents"])
	}

	// Both actions must use the same full-SHA pins as the release job.
	checkoutPin := "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	setupGoPin := "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"
	goRelease := pinnedGoRelease(t)
	foundCheckout, foundSetupGo := false, false
	for _, step := range job.Steps {
		if step.Uses == checkoutPin {
			foundCheckout = true
		}
		if step.Uses == setupGoPin {
			if step.With["go-version"] != goRelease {
				t.Errorf("publish-go-package setup-go go-version = %v, want %s from example/Dockerfile", step.With["go-version"], goRelease)
			}
			foundSetupGo = true
		}
		// No run: block may use ${{ template interpolation.
		if strings.Contains(step.Run, "${{") {
			t.Errorf("publish-go-package step %q interpolates an expression into shell", step.Name)
		}
	}
	if !foundCheckout {
		t.Error("publish-go-package is missing the SHA-pinned actions/checkout step")
	}
	if !foundSetupGo {
		t.Error("publish-go-package is missing the SHA-pinned actions/setup-go step")
	}

	// The release tag must come from RELEASE_TAG env (matching jobs.release),
	// not from stripping refs/tags/ off GITHUB_REF.
	var allRun, allEnv string
	for _, step := range job.Steps {
		allRun += step.Run + "\n"
		for _, v := range step.Env {
			allEnv += v + "\n"
		}
	}
	if !strings.Contains(allEnv, "${{ inputs.tag || github.ref_name }}") {
		t.Errorf("publish-go-package env does not set RELEASE_TAG from ${{ inputs.tag || github.ref_name }}")
	}

	// Verify the job polls proxy.golang.org with the case-encoded module
	// path (uppercase letters must be !<lowercase> per the GOPROXY protocol),
	// requests pkg.go.dev, and runs a clean-room go get consumer test
	// importing from the module root.
	for _, want := range []string{
		"proxy.golang.org/github.com/!google!cloud!platform/!b!q-!o!t!e!l-!exporter",
		"pkg.go.dev/github.com/GoogleCloudPlatform/BQ-OTEL-Exporter",
		"go mod init example.com/smoke",
		"GOPROXY=https://proxy.golang.org go get",
		`bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"`,
		"bigqueryexporter.NewFactory()",
	} {
		if !strings.Contains(allRun, want) {
			t.Errorf("publish-go-package run blocks missing %q", want)
		}
	}
}

func checkGoReleaserNoLatest(raw string) error {
	var cfg struct {
		Dockers []struct {
			Goos           string   `yaml:"goos"`
			Goarch         string   `yaml:"goarch"`
			ImageTemplates []string `yaml:"image_templates"`
		} `yaml:"dockers"`
		DockerManifests []struct {
			NameTemplate   string   `yaml:"name_template"`
			ImageTemplates []string `yaml:"image_templates"`
		} `yaml:"docker_manifests"`
	}
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		return err
	}
	if len(cfg.Dockers) == 0 || len(cfg.DockerManifests) == 0 {
		return fmt.Errorf("goreleaser config missing dockers (%d) or docker_manifests (%d)", len(cfg.Dockers), len(cfg.DockerManifests))
	}
	for _, d := range cfg.Dockers {
		if len(d.ImageTemplates) == 0 {
			return fmt.Errorf("docker image %s/%s has empty image_templates", d.Goos, d.Goarch)
		}
		for _, tpl := range d.ImageTemplates {
			if strings.Contains(tpl, ":latest") {
				return fmt.Errorf("docker image %s/%s publishes mutable tag %q", d.Goos, d.Goarch, tpl)
			}
			if !strings.Contains(tpl, "{{ .Version }}") {
				return fmt.Errorf("docker image %s/%s template %q is not version-scoped", d.Goos, d.Goarch, tpl)
			}
		}
	}
	for _, m := range cfg.DockerManifests {
		if strings.Contains(m.NameTemplate, ":latest") {
			return fmt.Errorf("docker_manifests publishes mutable :latest name_template %q", m.NameTemplate)
		}
		if !strings.Contains(m.NameTemplate, "{{ .Version }}") {
			return fmt.Errorf("docker_manifests name_template %q is not version-scoped", m.NameTemplate)
		}
		if len(m.ImageTemplates) == 0 {
			return fmt.Errorf("docker_manifests %q has empty image_templates", m.NameTemplate)
		}
		for _, tpl := range m.ImageTemplates {
			if strings.Contains(tpl, ":latest") {
				return fmt.Errorf("docker_manifests %q references mutable tag %q", m.NameTemplate, tpl)
			}
		}
	}
	return nil
}

func TestGoReleaserImmutabilityAndGitIgnore(t *testing.T) {
	rawGoReleaser := testsupport.ReadRepoText(t, ".goreleaser.yaml")
	if err := checkGoReleaserNoLatest(rawGoReleaser); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, injected string }{
		{"arch latest-amd64", strings.Replace(rawGoReleaser, `{{ .Version }}-amd64"`, "{{ .Version }}-amd64\"\n      - \"ghcr.io/googlecloudplatform/bq-otel-collector:latest-amd64\"", 1)},
		{"manifest latest", strings.Replace(rawGoReleaser, "docker_manifests:\n", "docker_manifests:\n  - name_template: \"ghcr.io/googlecloudplatform/bq-otel-collector:latest\"\n    image_templates:\n      - \"ghcr.io/googlecloudplatform/bq-otel-collector:{{ .Version }}-amd64\"\n", 1)},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			if err := checkGoReleaserNoLatest(tc.injected); err == nil {
				t.Fatalf("accepted mutable :latest configuration (%s)", tc.name)
			}
		})
	}

	// Copy .gitignore into a fresh isolated temp repo and verify against an
	// untracked control file so the test works even from a `git archive` export.
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte(testsupport.ReadRepoText(t, ".gitignore")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "untracked-control.txt"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitEnv := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	initCmd := newBoundedCommand(ctx, "git", "-C", repoDir, "init", "-q")
	initCmd.Env = gitEnv
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v: %s", err, out)
	}
	ignoreCmd := newBoundedCommand(ctx, "git", "-C", repoDir, "check-ignore", "-q", "gha-creds-12345.json")
	ignoreCmd.Env = gitEnv
	if out, err := ignoreCmd.CombinedOutput(); err != nil {
		t.Fatalf(".gitignore must ignore google-github-actions/auth credential files (gha-creds-*.json): %v: %s", err, out)
	}
	untrackedCmd := newBoundedCommand(ctx, "git", "-C", repoDir, "check-ignore", "-q", "untracked-control.txt")
	untrackedCmd.Env = gitEnv
	out, err := untrackedCmd.CombinedOutput()
	if err == nil {
		t.Fatal("git check-ignore unexpectedly ignored untracked-control.txt")
	}
	failIfBoundedCommandTimedOut(ctx, t, "git check-ignore untracked-control.txt", err, out)
	// git check-ignore exits 1 when no path is ignored; any other failure
	// (such as a fatal exit 128) must not pass as "not ignored".
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("git check-ignore untracked-control.txt = %v, want exit status 1 (not ignored): %s", err, out)
	}
}

// TestReleaseWorkflowsUseFullSHAPins ensures every uses: action in release.yml,
// prepare-release.yml, and testbench-parity.yml is pinned to a full 40-character
// commit SHA, not a floating tag like @v7.
func TestReleaseWorkflowsUseFullSHAPins(t *testing.T) {
	shaPattern := regexp.MustCompile(`uses: (\S+)@([0-9a-f]{40})\s*#\s*v\d+`)
	for _, path := range []string{
		".github/workflows/release.yml",
		".github/workflows/prepare-release.yml",
		".github/workflows/testbench-parity.yml",
	} {
		raw := testsupport.ReadRepoText(t, path)
		// Find every uses: line and verify it has a 40-char SHA.
		usesLines := regexp.MustCompile(`uses: \S+@\S+`).FindAllString(raw, -1)
		if len(usesLines) == 0 {
			t.Errorf("%s has no uses: actions", path)
		}
		for _, line := range usesLines {
			if !shaPattern.MatchString(line + " #v0") {
				// The pattern needs the trailing comment; recheck with the raw
				// line to find the actual offending pin.
				if !regexp.MustCompile(`uses: \S+@[0-9a-f]{40}`).MatchString(line) {
					t.Errorf("%s: %q is not pinned to a full 40-char SHA", path, line)
				}
			}
		}
		// Zero ${{ in run: blocks (template interpolation prohibition).
		var wf struct {
			Jobs map[string]struct {
				Steps []struct {
					Run string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
			t.Fatalf("unmarshaling %s: %v", path, err)
		}
		for jobName, job := range wf.Jobs {
			for i, step := range job.Steps {
				if strings.Contains(step.Run, "${{") {
					t.Errorf("%s job %s step %d interpolates ${{ into a run block", path, jobName, i)
				}
			}
		}
	}
}

func workflowOnHasTrigger(on any, trigger string) bool {
	switch v := on.(type) {
	case string:
		return strings.EqualFold(strings.TrimSpace(v), trigger)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.EqualFold(strings.TrimSpace(s), trigger) {
				return true
			}
		}
	case map[string]any:
		for k := range v {
			if strings.EqualFold(strings.TrimSpace(k), trigger) {
				return true
			}
		}
	case map[any]any:
		for k := range v {
			if s, ok := k.(string); ok && strings.EqualFold(strings.TrimSpace(s), trigger) {
				return true
			}
		}
	}
	return false
}

func workflowOnHasPullRequestTarget(on any) bool {
	return workflowOnHasTrigger(on, "pull_request_target")
}

func isLocalReusableWorkflowRef(ref string) bool {
	if !strings.HasPrefix(ref, "./.github/workflows/") {
		return false
	}
	if strings.ContainsAny(ref, "@\\ \t\r\n") || strings.Contains(ref, "..") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] < 0x20 || ref[i] == 0x7f {
			return false
		}
	}
	rel := strings.TrimPrefix(ref, "./")
	clean := path.Clean(rel)
	if clean != rel || path.Dir(clean) != ".github/workflows" {
		return false
	}
	base := path.Base(clean)
	switch {
	case strings.HasSuffix(base, ".yml"):
		return len(base) > len(".yml")
	case strings.HasSuffix(base, ".yaml"):
		return len(base) > len(".yaml")
	default:
		return false
	}
}

func checkTestbenchParityWorkflowContract(raw string) error {
	return checkTestbenchParityWorkflowContractWithLocalLoader([]byte(raw), nil)
}

func checkTestbenchParityWorkflowContractWithLocalLoader(raw []byte, loadLocal func(relPath string) ([]byte, error)) error {
	inStack := map[string]bool{".github/workflows/testbench-parity.yml": true}
	validated := map[string]bool{}
	return checkTestbenchParityWorkflowContractRecursive(raw, loadLocal, false, inStack, validated)
}

func checkTestbenchParityWorkflowContractRecursive(raw []byte, loadLocal func(relPath string) ([]byte, error), isCalledReusable bool, inStack, validated map[string]bool) error {
	var wf struct {
		On          any               `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Uses        string            `yaml:"uses"`
			Secrets     any               `yaml:"secrets"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []struct {
				Name string         `yaml:"name"`
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
				Run  string         `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return fmt.Errorf("unmarshaling workflow: %w", err)
	}
	if workflowOnHasPullRequestTarget(wf.On) {
		return fmt.Errorf("workflow must not trigger on pull_request_target")
	}
	if isCalledReusable && !workflowOnHasTrigger(wf.On, "workflow_call") {
		return fmt.Errorf("called local reusable workflow must declare on: workflow_call")
	}
	if len(wf.Permissions) == 0 || wf.Permissions["contents"] != "read" {
		return fmt.Errorf("top-level permissions = %v, want explicit read-only permissions including contents: read", wf.Permissions)
	}
	for scope, level := range wf.Permissions {
		if level != "read" && level != "none" {
			return fmt.Errorf("top-level permissions grants non-read permission %s: %s", scope, level)
		}
	}
	if len(wf.Jobs) == 0 {
		return fmt.Errorf("workflow defines no jobs")
	}
	fullSHARef := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	usesCount := 0
	sawCheckout := false
	for jobName, job := range wf.Jobs {
		for scope, level := range job.Permissions {
			if level != "read" && level != "none" {
				return fmt.Errorf("job %s grants non-read permission %s: %s", jobName, scope, level)
			}
		}
		if jobUses := strings.TrimSpace(job.Uses); jobUses != "" {
			if s, ok := job.Secrets.(string); ok && strings.EqualFold(strings.TrimSpace(s), "inherit") {
				return fmt.Errorf("job %s reusable workflow %q must not use secrets: inherit", jobName, jobUses)
			}
			usesCount++
			if isLocalReusableWorkflowRef(jobUses) {
				relPath := strings.TrimPrefix(jobUses, "./")
				if inStack[relPath] {
					return fmt.Errorf("job %s cyclic local reusable workflow reference %q", jobName, jobUses)
				}
				if loadLocal == nil {
					return fmt.Errorf("job %s local reusable workflow %q requires a local workflow loader", jobName, jobUses)
				}
				if !validated[relPath] {
					inStack[relPath] = true
					childRaw, err := loadLocal(relPath)
					if err != nil {
						delete(inStack, relPath)
						return fmt.Errorf("job %s loading local reusable workflow %q: %w", jobName, jobUses, err)
					}
					err = checkTestbenchParityWorkflowContractRecursive(childRaw, loadLocal, true, inStack, validated)
					delete(inStack, relPath)
					if err != nil {
						return fmt.Errorf("job %s local reusable workflow %q failed contract: %w", jobName, jobUses, err)
					}
					validated[relPath] = true
				}
			} else if !fullSHARef.MatchString(jobUses) {
				return fmt.Errorf("job %s reusable workflow uses %q which is neither a local ./.github/workflows/*.yml(yaml) workflow nor pinned to a full 40-char commit SHA", jobName, jobUses)
			}
		}
		for i, step := range job.Steps {
			if strings.Contains(step.Run, "${{") {
				return fmt.Errorf("job %s step %d interpolates ${{ into a run block", jobName, i)
			}
			stepUses := strings.TrimSpace(step.Uses)
			if stepUses == "" {
				continue
			}
			usesCount++
			if !fullSHARef.MatchString(stepUses) {
				return fmt.Errorf("job %s step %d uses %q which is not pinned to a full 40-char commit SHA", jobName, i, stepUses)
			}
			if strings.HasPrefix(strings.ToLower(stepUses), "actions/checkout@") {
				sawCheckout = true
				pc, ok := step.With["persist-credentials"]
				if !ok {
					return fmt.Errorf("job %s step %d actions/checkout must set persist-credentials: false", jobName, i)
				}
				switch v := pc.(type) {
				case bool:
					if v {
						return fmt.Errorf("job %s step %d actions/checkout persist-credentials = %v, want false", jobName, i, pc)
					}
				case string:
					if !strings.EqualFold(strings.TrimSpace(v), "false") {
						return fmt.Errorf("job %s step %d actions/checkout persist-credentials = %q, want false", jobName, i, v)
					}
				default:
					return fmt.Errorf("job %s step %d actions/checkout persist-credentials = %v, want false", jobName, i, pc)
				}
			}
		}
	}
	if !isCalledReusable {
		if usesCount == 0 {
			return fmt.Errorf("workflow has no uses: actions")
		}
		if !sawCheckout {
			return fmt.Errorf("workflow has no actions/checkout step")
		}
	}
	return nil
}

// TestTestbenchParityWorkflowSupplyChainContract enforces full 40-char commit
// SHA action pins, read-only least-privilege permissions, persist-credentials:
// false on checkout, no pull_request_target triggers, recursive local reusable
// workflow checks, and zero ${{ interpolation in run: blocks for
// .github/workflows/testbench-parity.yml.
func TestTestbenchParityWorkflowSupplyChainContract(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	raw := testsupport.ReadRepoText(t, ".github/workflows/testbench-parity.yml")
	repoLoader := func(relPath string) ([]byte, error) {
		return os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	}
	if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(raw), repoLoader); err != nil {
		t.Fatalf(".github/workflows/testbench-parity.yml failed supply-chain contract: %v", err)
	}
	t.Run("local_reusable_workflow_recursive_validation", func(t *testing.T) {
		callerWF := raw + "\n  reusable:\n    uses: ./.github/workflows/helper.yml\n"
		validHelper := `on:
  workflow_call:
permissions:
  contents: read
jobs:
  helper:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
`
		if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(callerWF), func(relPath string) ([]byte, error) {
			if relPath == ".github/workflows/helper.yml" {
				return []byte(validHelper), nil
			}
			return nil, fmt.Errorf("unexpected local workflow %q", relPath)
		}); err != nil {
			t.Fatalf("expected valid local reusable workflow to pass, got: %v", err)
		}
		for _, bad := range []struct {
			name string
			body string
		}{
			{
				name: "unpinned_action_in_local_reusable_rejected",
				body: strings.Replace(validHelper, "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7", 1),
			},
			{
				name: "write_permission_in_local_reusable_rejected",
				body: strings.Replace(validHelper, "contents: read", "contents: write", 1),
			},
			{
				name: "missing_workflow_call_rejected",
				body: strings.Replace(validHelper, "workflow_call:", "push:", 1),
			},
			{
				name: "missing_permissions_in_local_reusable_rejected",
				body: strings.Replace(validHelper, "permissions:\n  contents: read\n", "", 1),
			},
			{
				name: "empty_permissions_in_local_reusable_rejected",
				body: strings.Replace(validHelper, "permissions:\n  contents: read", "permissions: {}", 1),
			},
		} {
			t.Run(bad.name, func(t *testing.T) {
				if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(callerWF), func(relPath string) ([]byte, error) {
					if relPath == ".github/workflows/helper.yml" {
						return []byte(bad.body), nil
					}
					return nil, fmt.Errorf("unexpected local workflow %q", relPath)
				}); err == nil {
					t.Fatalf("expected %s to fail contract validation", bad.name)
				}
			})
		}
		t.Run("cyclic_reusable_workflow_rejected", func(t *testing.T) {
			rootWF := raw + "\n  reusable_a:\n    uses: ./.github/workflows/a.yml\n"
			files := map[string]string{
				".github/workflows/a.yml": "on:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  call_b:\n    uses: ./.github/workflows/b.yml\n",
				".github/workflows/b.yml": "on:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  call_a:\n    uses: ./.github/workflows/a.yml\n",
			}
			if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(rootWF), func(relPath string) ([]byte, error) {
				if body, ok := files[relPath]; ok {
					return []byte(body), nil
				}
				return nil, fmt.Errorf("unexpected local workflow %q", relPath)
			}); err == nil {
				t.Fatal("expected cyclic local reusable workflow (a.yml -> b.yml -> a.yml) to be rejected")
			}
		})
		t.Run("self_cycle_reusable_workflow_rejected", func(t *testing.T) {
			selfWF := raw + "\n  self_call:\n    uses: ./.github/workflows/testbench-parity.yml\n"
			if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(selfWF), func(relPath string) ([]byte, error) {
				if relPath == ".github/workflows/testbench-parity.yml" {
					return []byte(selfWF), nil
				}
				return nil, fmt.Errorf("unexpected local workflow %q", relPath)
			}); err == nil {
				t.Fatal("expected self-cyclic local reusable workflow to be rejected")
			}
		})
		t.Run("diamond_local_reusable_workflow_allowed", func(t *testing.T) {
			diamondWF := raw + "\n  job1:\n    uses: ./.github/workflows/b.yml\n  job2:\n    uses: ./.github/workflows/c.yml\n"
			files := map[string]string{
				".github/workflows/b.yml": "on:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  call_d:\n    uses: ./.github/workflows/d.yml\n",
				".github/workflows/c.yml": "on:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  call_d:\n    uses: ./.github/workflows/d.yml\n",
				".github/workflows/d.yml": validHelper,
			}
			if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(diamondWF), func(relPath string) ([]byte, error) {
				if body, ok := files[relPath]; ok {
					return []byte(body), nil
				}
				return nil, fmt.Errorf("unexpected local workflow %q", relPath)
			}); err != nil {
				t.Fatalf("expected diamond local reusable workflow DAG to pass, got: %v", err)
			}
		})
		t.Run("missing_local_file_rejected", func(t *testing.T) {
			if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(callerWF), func(relPath string) ([]byte, error) {
				return nil, fmt.Errorf("file not found: %s", relPath)
			}); err == nil {
				t.Fatal("expected missing local reusable workflow file to be rejected")
			}
		})
		t.Run("local_reusable_workflow_secrets_inherit_rejected", func(t *testing.T) {
			inheritWF := raw + "\n  reusable:\n    uses: ./.github/workflows/helper.yml\n    secrets: inherit\n"
			if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(inheritWF), func(relPath string) ([]byte, error) {
				if relPath == ".github/workflows/helper.yml" {
					return []byte(validHelper), nil
				}
				return nil, fmt.Errorf("unexpected local workflow %q", relPath)
			}); err == nil {
				t.Fatal("expected local reusable workflow with secrets: inherit to be rejected")
			}
		})
		t.Run("nil_loader_local_reusable_workflow_rejected", func(t *testing.T) {
			if err := checkTestbenchParityWorkflowContractWithLocalLoader([]byte(callerWF), nil); err == nil {
				t.Fatal("expected local reusable workflow with nil loader to be rejected")
			}
		})
	})
	for _, tc := range []struct {
		name string
		wf   string
	}{
		{
			name: "quoted_persist_credentials_false_allowed",
			wf:   strings.Replace(raw, "persist-credentials: false", `persist-credentials: "false"`, 1),
		},
		{
			name: "extra_read_only_permission_allowed",
			wf:   strings.Replace(raw, "contents: read", "contents: read\n  checks: read", 1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkTestbenchParityWorkflowContract(tc.wf); err != nil {
				t.Fatalf("checkTestbenchParityWorkflowContract unexpectedly rejected %s: %v", tc.name, err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		wf   string
	}{
		{
			name: "floating_tag_rejected",
			wf:   strings.Replace(raw, "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7", 1),
		},
		{
			name: "write_permission_rejected",
			wf:   strings.Replace(raw, "contents: read", "contents: write", 1),
		},
		{
			name: "extra_write_permission_rejected",
			wf:   strings.Replace(raw, "contents: read", "contents: read\n  checks: write", 1),
		},
		{
			name: "job_write_permission_rejected",
			wf:   strings.Replace(raw, "runs-on: ubuntu-latest", "permissions:\n      issues: write\n    runs-on: ubuntu-latest", 1),
		},
		{
			name: "persist_credentials_true_rejected",
			wf:   strings.Replace(raw, "persist-credentials: false", "persist-credentials: true", 1),
		},
		{
			name: "quoted_persist_credentials_true_rejected",
			wf:   strings.Replace(raw, "persist-credentials: false", `persist-credentials: "true"`, 1),
		},
		{
			name: "uppercase_checkout_persist_credentials_true_rejected",
			wf: strings.Replace(
				strings.Replace(raw, "actions/checkout@", "Actions/Checkout@", 1),
				"persist-credentials: false",
				"persist-credentials: true",
				1,
			),
		},
		{
			name: "local_reusable_without_loader_rejected",
			wf:   raw + "\n  reusable:\n    uses: ./.github/workflows/helper.yml\n",
		},
		{
			name: "reusable_workflow_floating_ref_rejected",
			wf:   raw + "\n  reusable:\n    uses: org/repo/.github/workflows/helper.yml@main\n",
		},
		{
			name: "bare_dot_slash_reusable_rejected",
			wf:   raw + "\n  reusable:\n    uses: ./\n",
		},
		{
			name: "parent_traversal_reusable_rejected",
			wf:   raw + "\n  reusable:\n    uses: ./../outside.yml\n",
		},
		{
			name: "workflows_traversal_reusable_rejected",
			wf:   raw + "\n  reusable:\n    uses: ./.github/workflows/../../outside.yml\n",
		},
		{
			name: "local_reusable_with_ref_rejected",
			wf:   raw + "\n  reusable:\n    uses: ./.github/workflows/helper.yml@main\n",
		},
		{
			name: "nested_local_reusable_workflow_rejected",
			wf:   raw + "\n  reusable:\n    uses: ./.github/workflows/sub/helper.yml\n",
		},
		{
			name: "pull_request_target_rejected",
			wf:   strings.Replace(raw, "pull_request:", "pull_request_target:", 1),
		},
		{
			name: "run_template_interpolation_rejected",
			wf:   strings.Replace(raw, "go test -count=1", "echo ${{ github.ref }} && go test -count=1", 1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkTestbenchParityWorkflowContract(tc.wf); err == nil {
				t.Fatalf("checkTestbenchParityWorkflowContract unexpectedly accepted %s", tc.name)
			}
		})
	}
}

// TestMakefileReleaseCheckTarget verifies the release-check Makefile target
// exists and runs the local Go module release checks.
func TestMakefileReleaseCheckTarget(t *testing.T) {
	makefile := testsupport.ReadRepoText(t, "Makefile")
	if !strings.Contains(makefile, "release-check:") {
		t.Fatal("Makefile is missing the release-check target")
	}
	for _, want := range []string{
		"grep -Eq '^[[:space:]]*replace([[:space:]]|\\()' go.mod",
		"$(GOCMD) mod verify",
		"$(GOCMD) mod tidy -diff",
		"$(GOCMD) vet ./...",
		"TestRelease|TestSupplyChain|TestCollector|TestPublishGoPackage|TestPrepareRelease|TestMakefileReleaseCheck",
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("Makefile release-check target missing %q", want)
		}
	}
}
