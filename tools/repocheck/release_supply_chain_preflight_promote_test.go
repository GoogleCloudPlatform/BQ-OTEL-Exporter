// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const releaseImage = "ghcr.io/googlecloudplatform/bq-otel-collector"

var releaseChildDigests = map[string]string{
	"linux/amd64": "sha256:" + strings.Repeat("a", 64),
	"linux/arm64": "sha256:" + strings.Repeat("b", 64),
}

func releaseIndex(t *testing.T) string {
	t.Helper()
	var manifests []any
	for _, arch := range []string{"arm64", "amd64"} { // Deliberately not sorted.
		manifests = append(manifests, map[string]any{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    releaseChildDigests["linux/"+arch],
			"platform":  map[string]string{"os": "linux", "architecture": arch},
		})
	}
	manifests = append(manifests, map[string]any{
		"mediaType": "application/vnd.oci.image.manifest.v1+json",
		"digest":    "sha256:" + strings.Repeat("d", 64),
		"platform":  map[string]string{"os": "unknown", "architecture": "unknown"},
	})
	raw, err := json.Marshal(map[string]any{"manifests": manifests})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Run the actual workflow shell with offline recording commands. Syft emits
// different inventories per platform; cosign snapshots each predicate at the
// moment it is attached/attested, so reusing the wrong file is observable.
func replayContainerSBOM(t *testing.T, script, index string) error {
	t.Helper()
	_, err := replayContainerSBOMWithCommands(t, script, index)
	return err
}

func replayContainerSBOMWithCommands(t *testing.T, script, index string) ([][]string, error) {
	t.Helper()
	dir := t.TempDir()
	stageReleaseScripts(t, dir)
	for _, name := range []string{"bin", "dist", "predicates"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, data string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("index.json", index, 0o600)
	for name, script := range map[string]string{
		"docker": `cat "$RELEASE_TEST_DIR/index.json"`,
		"syft": `source=$1
platform=""; output=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --platform) shift; platform=$1 ;;
    -o) shift; output=${1#spdx-json=} ;;
  esac
  shift
done
printf '{"source":"%s","packages":[{"name":"%s-package"}]}\n' "$source" "$platform" > "$output"`,
		"cosign": `mode=$1
file=""; subject=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --sbom|--predicate) shift; file=$1 ;;
  esac
  subject=$1
  shift
done
cp "$file" "$RELEASE_TEST_DIR/predicates/${mode}-${subject##*@}.json"`,
	} {
		write("bin/"+name, "#!/bin/sh\nset -eu\nprintf '"+name+"\\t' >> \"$RELEASE_TEST_DIR/commands\"\nprintf '%s\\t' \"$@\" >> \"$RELEASE_TEST_DIR/commands\"\nprintf '\\n' >> \"$RELEASE_TEST_DIR/commands\"\n"+script+"\n", 0o700)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script)
	cmd.Dir = dir
	cmd.Env = cleanBashEnv(
		"PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"RELEASE_TEST_DIR="+dir,
		"DIGEST=sha256:"+strings.Repeat("c", 64),
	)
	readCommands := func() ([][]string, error) {
		raw, err := os.ReadFile(filepath.Join(dir, "commands"))
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSuffix(string(raw), "\n")
		if trimmed == "" {
			return nil, nil
		}
		var cmds [][]string
		for _, line := range strings.Split(trimmed, "\n") {
			cmds = append(cmds, strings.Split(strings.TrimSuffix(line, "\t"), "\t"))
		}
		return cmds, nil
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		failIfBoundedCommandTimedOut(ctx, t, "SBOM script", err, output)
		got, _ := readCommands()
		return got, fmt.Errorf("SBOM script failed: %w: %s", err, output)
	}
	got, err := readCommands()
	if err != nil {
		return nil, fmt.Errorf("SBOM script executed no release commands: %w", err)
	}
	want := [][]string{{"docker", "buildx", "imagetools", "inspect", releaseImage + "@sha256:" + strings.Repeat("c", 64), "--raw"}}
	for _, platform := range []string{"linux/arm64", "linux/amd64"} {
		digest := releaseChildDigests[platform]
		subject := releaseImage + "@" + digest
		file := "dist/container-" + strings.ReplaceAll(platform, "/", "-") + ".spdx.json"
		want = append(want,
			[]string{"syft", "registry:" + subject, "--platform", platform, "-o", "spdx-json=" + file},
			[]string{"cosign", "attach", "sbom", "--sbom", file, "--type", "spdx", subject},
			[]string{"cosign", "attest", "--predicate", file, "--type", "spdxjson", "--yes", subject})
		for _, mode := range []string{"attach", "attest"} {
			raw, err := os.ReadFile(filepath.Join(dir, "predicates", mode+"-"+digest+".json"))
			if err != nil {
				return got, fmt.Errorf("missing %s predicate for %s child: %w", mode, platform, err)
			}
			var inventory struct {
				Source   string                  `json:"source"`
				Packages []struct{ Name string } `json:"packages"`
			}
			if err := json.Unmarshal(raw, &inventory); err != nil {
				return got, err
			}
			if inventory.Source != "registry:"+subject || len(inventory.Packages) != 1 || inventory.Packages[0].Name != platform+"-package" {
				return got, fmt.Errorf("%s predicate for %s describes another image: %s", mode, subject, raw)
			}
		}
	}
	// Independent platform operations may run in either order.
	canonical := func(commands [][]string) []string {
		result := make([]string, 0, len(commands))
		for _, args := range commands {
			result = append(result, strings.Join(args, "\t"))
		}
		slices.Sort(result)
		return result
	}
	if !slices.Equal(canonical(got), canonical(want)) {
		return got, fmt.Errorf("release commands = %q, want %q", got, want)
	}
	return got, nil
}

func TestReleaseContainerSBOMSubjects(t *testing.T) {
	step, err := checkSupplyChainBundle(readSupplyChainBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Dockers []struct{ Goos, Goarch string }
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".goreleaser.yaml")), &config); err != nil {
		t.Fatal(err)
	}
	var platforms []string
	for _, image := range config.Dockers {
		platforms = append(platforms, image.Goos+"/"+image.Goarch)
	}
	slices.Sort(platforms)
	if !slices.Equal(platforms, []string{"linux/amd64", "linux/arm64"}) {
		t.Fatalf("released platforms %v differ from SBOM fixtures; update workflow and fixtures together", platforms)
	}
	if err := replayContainerSBOM(t, step.Run, releaseIndex(t)); err != nil {
		t.Fatal(err)
	}
	spaced := strings.ReplaceAll(strings.ReplaceAll(step.Run, "syft ", "syft   "), "cosign ", "cosign   ")
	if err := replayContainerSBOM(t, spaced, releaseIndex(t)); err != nil {
		t.Fatalf("equivalent shell whitespace rejected: %v", err)
	}

	for _, tc := range []struct {
		name  string
		extra []map[string]any
	}{
		{
			name: "platformless_oci_11_in_toto_attestation",
			extra: []map[string]any{
				{
					"mediaType":    "application/vnd.oci.image.manifest.v1+json",
					"artifactType": "application/vnd.in-toto+json",
					"digest":       "sha256:" + strings.Repeat("1", 64),
					"size":         512,
					"annotations": map[string]string{
						"vnd.docker.reference.type":   "attestation-manifest",
						"vnd.docker.reference.digest": releaseChildDigests["linux/amd64"],
					},
				},
			},
		},
		{
			name: "platformless_oci_11_artifactType_only",
			extra: []map[string]any{
				{
					"mediaType":    "application/vnd.oci.image.manifest.v1+json",
					"artifactType": "application/vnd.in-toto+json",
					"digest":       "sha256:" + strings.Repeat("2", 64),
				},
			},
		},
		{
			name: "buildx_unknown_attestation",
			extra: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    "sha256:" + strings.Repeat("3", 64),
					"platform":  map[string]string{"os": "unknown", "architecture": "unknown"},
				},
			},
		},
	} {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			rawIndex := buildOCIImageIndex(t, append(standardReleasePlatformDescriptors(), tc.extra...)...)
			if err := replayContainerSBOM(t, step.Run, rawIndex); err != nil {
				t.Fatalf("%s rejected valid index: %v", tc.name, err)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		extra map[string]any
	}{
		{
			name: "malformed_platformless_without_attestation_metadata",
			extra: map[string]any{
				"mediaType": "application/vnd.oci.image.manifest.v1+json",
				"digest":    "sha256:" + strings.Repeat("8", 64),
			},
		},
		{
			name: "platformless_ordinary_image_config_artifactType",
			extra: map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.oci.image.config.v1+json",
				"digest":       "sha256:" + strings.Repeat("9", 64),
			},
		},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			rawIndex := buildOCIImageIndex(t, append(standardReleasePlatformDescriptors(), tc.extra)...)
			cmds, err := replayContainerSBOMWithCommands(t, step.Run, rawIndex)
			if err == nil {
				t.Fatalf("%s unexpectedly succeeded", tc.name)
			}
			if !strings.Contains(err.Error(), "expected one image each for linux/amd64 and linux/arm64") {
				t.Fatalf("%s err = %v, want platform validation error", tc.name, err)
			}
			for _, args := range cmds {
				if len(args) > 0 && (args[0] == "syft" || args[0] == "cosign") {
					t.Fatalf("%s ran %q after invalid OCI index; want zero syft/cosign invocations", tc.name, args)
				}
			}
		})
	}
}

func TestReleaseContainerSBOMRejectsBrokenScripts(t *testing.T) {
	step, err := checkSupplyChainBundle(readSupplyChainBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, script, index string }{
		{"commented commands", "# " + strings.ReplaceAll(step.Run, "\n", "\n# "), releaseIndex(t)},
		{"wrong registry with decoy", strings.ReplaceAll(step.Run, releaseImage, "example.com/wrong") + "\n# " + releaseImage, releaseIndex(t)},
		{"wrong attachment with decoy", strings.Replace(step.Run, `--type spdx "${IMAGE}@${child_digest}"`, `--type spdx "example.com/wrong@${child_digest}"`, 1) + "\n# " + strings.ReplaceAll(step.Run, "\n", "\n# "), releaseIndex(t)},
		{"missing arm64 child", step.Run, strings.ReplaceAll(releaseIndex(t), `"architecture":"arm64"`, `"architecture":"s390x"`)},
		{"invalid child digest", step.Run, strings.ReplaceAll(releaseIndex(t), releaseChildDigests["linux/arm64"], "sha256:bad")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := replayContainerSBOM(t, tc.script, tc.index); err == nil {
				t.Fatal("accepted broken SBOM script or index")
			}
		})
	}
}

// TestReleasePreflightAndResubmitExitGate replays the release.yml preflight,
// container-reconciliation, dedup-guard, and exit-gate submission bash scripts
// against isolated per-subtest temp stores. Independent subtests run in
// parallel to cut wall time on multi-core hosts; low-core hosts (such as
// GOMAXPROCS=2) or full `-race` runs over ./tools/repocheck/... should still
// pass `-timeout=15m` or `-timeout=25m` (matching Makefile and
// .github/workflows/ci.yml).
func TestReleasePreflightAndResubmitExitGate(t *testing.T) {
	b := readSupplyChainBundle(t)
	if _, err := checkSupplyChainBundle(b); err != nil {
		t.Fatal(err)
	}
	wf := b.wf
	verifyRefStep := findJobStep(t, "preflight", wf.Jobs.Preflight.Steps, "verify_ref")
	checkSubmissionStep := findJobStep(t, "preflight", wf.Jobs.Preflight.Steps, "check_submission")
	releaseDedupGuardStep := findJobStep(t, "release", wf.Jobs.Release.Steps, "release_dedup_guard")
	reconcileContainerStep := findJobStep(t, "release", wf.Jobs.Release.Steps, "reconcile_container")
	stageAssetsStep := findJobStep(t, "release", wf.Jobs.Release.Steps, "stage_exit_gate_assets")
	submitStep := findJobStep(t, "submit-exit-gate", wf.Jobs.SubmitExitGate.Steps, "exit_gate_submit")

	t.Run("verify_ref_rejects_branch_or_mismatched_tag_before_publishing", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		gitEnv := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		runGit := func(args ...string) string {
			t.Helper()
			gitCtx, gitCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer gitCancel()
			cmd := newBoundedCommand(gitCtx, "git", args...)
			cmd.Dir = repoDir
			cmd.Env = gitEnv
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
			}
			return strings.TrimSpace(string(out))
		}
		runGit("init", "-b", "main")
		runGit("config", "user.name", "Test")
		runGit("config", "user.email", "test@example.com")
		if err := os.WriteFile(filepath.Join(repoDir, "version.txt"), []byte("0.2.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "version.txt")
		runGit("commit", "-m", "v0.2.0")
		runGit("tag", "v0.2.0")
		v020SHA := runGit("rev-parse", "HEAD")

		if err := os.WriteFile(filepath.Join(repoDir, "version.txt"), []byte("0.3.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "version.txt")
		runGit("commit", "-m", "v0.3.0")
		runGit("tag", "v0.3.0")
		runGit("tag", "v01.0.0")

		execVerify := func(tag, refFull, forceResubmit string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", verifyRefStep.Run)
			cmd.Dir = repoDir
			cmd.Env = cleanBashEnv(
				"GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_CONFIG_SYSTEM=/dev/null",
				"RELEASE_TAG="+tag,
				"GITHUB_REF_FULL="+refFull,
				"FORCE_RESUBMIT="+forceResubmit,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				failIfBoundedCommandTimedOut(ctx, t, "verify_ref script", err, out)
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		}

		if err := execVerify("v0.2.0", "refs/heads/main", "true"); err == nil {
			t.Fatal("accepted refs/heads/main for tag v0.2.0")
		} else {
			want := `gh workflow run release.yml --ref "v0.2.0" -f tag="v0.2.0" -f force_resubmit=true`
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("mismatch error = %q, want %q", err.Error(), want)
			}
		}

		// Invalid semver, leading-zero semver, and missing tag must fail closed.
		if err := execVerify("v0.2", "refs/tags/v0.2", "false"); err == nil {
			t.Fatal("accepted invalid semver tag v0.2")
		}
		if err := execVerify("v01.0.0", "refs/tags/v01.0.0", "false"); err == nil {
			t.Fatal("accepted leading-zero semver tag v01.0.0")
		}
		if err := execVerify("v9.9.9", "refs/tags/v9.9.9", "false"); err == nil {
			t.Fatal("accepted nonexistent tag v9.9.9")
		}

		runGit("checkout", "refs/tags/v0.2.0")
		if got := runGit("rev-parse", "HEAD"); got != v020SHA {
			t.Fatalf("checkout HEAD = %s, want %s", got, v020SHA)
		}
		if err := execVerify("v0.2.0", "refs/tags/v0.2.0", "true"); err != nil {
			t.Fatalf("matching tag checkout rejected: %v", err)
		}
		if err := execVerify("v0.2.0", "refs/heads/main", "false"); err == nil {
			t.Fatal("accepted refs/heads/main even at matching commit")
		}
	})

	t.Run("preflight_and_submit_exit_gate_prevent_latest_regression", func(t *testing.T) {
		t.Parallel()
		storeDir := t.TempDir()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)

		runPreflight := func(opts exitGateReplayOpts) exitGateReplayResult {
			opts.storeDir = storeDir
			if opts.tag == "" {
				opts.tag = "v0.2.0"
			}
			opts.commitSHA = commitSHA
			return runWorkflowBashScript(t, checkSubmissionStep.Run, opts, false)
		}

		// 1. Fresh tag -> preflight chooses full_release, stage + submit creates
		// primary manifest with deterministic t-... version.
		preFresh := runPreflight(exitGateReplayOpts{runID: "10", forceResubmit: "false"})
		if preFresh.err != nil || preFresh.outputs["action"] != "full_release" || preFresh.outputs["container_exists"] != "false" || preFresh.outputs["promote_eligible"] != "true" {
			t.Fatalf("fresh preflight = (%v, %v), want action=full_release container_exists=false promote_eligible=true", preFresh.err, preFresh.outputs)
		}
		initSubmit := replayFullReleaseSubmit(t, stageAssetsStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:      storeDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "10",
			forceResubmit: "false",
		})
		if initSubmit.err != nil {
			t.Fatalf("initial submit failed: %v", initSubmit.err)
		}

		// 2. Ordinary retry skips in preflight, reports wantVer, and preserves promote_eligible=true.
		preRetry := runPreflight(exitGateReplayOpts{runID: "10", forceResubmit: "false"})
		if preRetry.err != nil {
			t.Fatalf("retry preflight failed: %v", preRetry.err)
		}
		if preRetry.outputs["action"] != "skip_duplicate" ||
			preRetry.outputs["submission_status"] != "already_submitted" ||
			preRetry.outputs["staging_version"] != wantVer ||
			preRetry.outputs["promote_eligible"] != "true" {
			t.Fatalf("retry preflight outputs = %v, want action=skip_duplicate already_submitted %q promote_eligible=true", preRetry.outputs, wantVer)
		}
		wantCmd := `gh workflow run release.yml --ref "v0.2.0" -f tag="v0.2.0" -f force_resubmit=true`
		if !strings.Contains(preRetry.summary, wantCmd) {
			t.Fatalf("retry preflight summary missing %q:\n%s", wantCmd, preRetry.summary)
		}

		// Fail-closed: an unreadable manifest at the expected key during ordinary
		// retry must abort preflight rather than skipping the release as duplicate.
		preRetryNoCat := runPreflight(exitGateReplayOpts{runID: "10", forceResubmit: "false", catError: true})
		if preRetryNoCat.err == nil {
			t.Fatalf("retry preflight failed open when existing manifest could not be read: outputs=%v", preRetryNoCat.outputs)
		}
		if len(preRetryNoCat.outputs) != 0 {
			t.Fatalf("retry preflight emitted outputs despite unreadable manifest: %v", preRetryNoCat.outputs)
		}

		// Describe error on existing manifest fails closed rather than guessing promote_eligible.
		preRetryDescribeErr := runPreflight(exitGateReplayOpts{
			runID: "10", forceResubmit: "false",
			dockerEnv: map[string]string{"EXIT_GATE_DESCRIBE_ERROR": "1"},
		})
		if preRetryDescribeErr.err == nil {
			t.Fatalf("preflight failed open when objects describe errored: outputs=%v", preRetryDescribeErr.outputs)
		}

		// 3. Force-resubmitting routes to resubmit_existing (promote_eligible=false) ->
		// submit-exit-gate writes -r20.json with promote_eligible=false metadata.
		preForce := runPreflight(exitGateReplayOpts{runID: "20", forceResubmit: "true"})
		if preForce.err != nil {
			t.Fatalf("forced preflight failed: %v", preForce.err)
		}
		if preForce.outputs["action"] != "resubmit_existing" || preForce.outputs["prior_staging_version"] != wantVer || preForce.outputs["promote_eligible"] != "false" || !strings.HasSuffix(preForce.outputs["manifest_uri"], "-r20.json") {
			t.Fatalf("forced preflight outputs = %v, want action=resubmit_existing prior_staging_version=%q promote_eligible=false -r20.json", preForce.outputs, wantVer)
		}

		resub := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "20",
			forceResubmit:       "true",
			action:              "resubmit_existing",
			priorStagingVersion: preForce.outputs["prior_staging_version"],
		})
		if resub.err != nil {
			t.Fatalf("submit-exit-gate resubmit failed: %v", resub.err)
		}
		if resub.outputs["submission_status"] != "submitted" || resub.outputs["staging_version"] != wantVer {
			t.Fatalf("resub outputs = %v, want submitted %q", resub.outputs, wantVer)
		}
		for _, cmd := range resub.commands {
			if strings.HasPrefix(cmd, "artifacts generic upload") {
				t.Fatalf("submit-exit-gate must not re-upload AR packages: %s", cmd)
			}
		}
		assertExitGateManifest(t, resub.manifest, "v0.2.0", wantVer, false)
		stored := readStoreManifest(t, storeDir, resub.outputs["manifest_uri"])
		assertExitGateManifest(t, stored, "v0.2.0", wantVer, false)

		// 4. Rerunning forced dispatch RUN_ID=20 skips duplicate in BOTH preflight
		// (preserving promote_eligible=false so :latest* is NOT moved!) and submit-exit-gate.
		preForceRerun := runPreflight(exitGateReplayOpts{runID: "20", forceResubmit: "true"})
		if preForceRerun.err != nil || preForceRerun.outputs["action"] != "skip_duplicate" || preForceRerun.outputs["staging_version"] != wantVer || preForceRerun.outputs["promote_eligible"] != "false" {
			t.Fatalf("forced rerun preflight = (%v, %v), want skip_duplicate %q promote_eligible=false", preForceRerun.err, preForceRerun.outputs, wantVer)
		}
		resubRerun := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "20",
			forceResubmit:       "true",
			action:              "resubmit_existing",
			priorStagingVersion: wantVer,
		})
		if resubRerun.err != nil || resubRerun.outputs["submission_status"] != "already_submitted" || resubRerun.outputs["staging_version"] != wantVer {
			t.Fatalf("resubmit rerun = (%v, %v), want already_submitted %q", resubRerun.err, resubRerun.outputs, wantVer)
		}
		for _, cmd := range resubRerun.commands {
			if strings.HasPrefix(cmd, "storage cp") || strings.HasPrefix(cmd, "artifacts generic upload") {
				t.Fatalf("resubmit rerun attempted upload: %s", cmd)
			}
		}

		// 5. Fresh forced dispatch RUN_ID=21 submits -r21.json reusing wantVer.
		preForceNext := runPreflight(exitGateReplayOpts{runID: "21", forceResubmit: "true"})
		if preForceNext.err != nil || preForceNext.outputs["action"] != "resubmit_existing" || !strings.HasSuffix(preForceNext.outputs["manifest_uri"], "-r21.json") {
			t.Fatalf("fresh forced dispatch preflight = (%v, %v), want resubmit_existing -r21.json", preForceNext.err, preForceNext.outputs)
		}
		resubNext := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "21",
			forceResubmit:       "true",
			action:              "resubmit_existing",
			priorStagingVersion: preForceNext.outputs["prior_staging_version"],
		})
		if resubNext.err != nil {
			t.Fatalf("submit-exit-gate RUN_ID=21 failed: %v", resubNext.err)
		}
		assertExitGateManifest(t, resubNext.manifest, "v0.2.0", wantVer, false)
		if got := listStoreManifests(t, storeDir); len(got) != 3 {
			t.Fatalf("stored manifests = %v, want 3 (primary, -r20.json, -r21.json)", got)
		}

		// 6. Fail-closed: if manifest exists during force_resubmit=true but cannot be
		// read from GCS, preflight fails rather than falling back to full_release.
		preFailClosed := runPreflight(exitGateReplayOpts{runID: "22", forceResubmit: "true", catError: true})
		if preFailClosed.err == nil {
			t.Fatalf("preflight fell back instead of failing closed when manifest cat errored; outputs=%v", preFailClosed.outputs)
		}
	})

	t.Run("preflight_routes_retry_after_failed_manifest_write_to_submit_staged", func(t *testing.T) {
		t.Parallel()
		storeDir := t.TempDir()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)
		wantDigest := "sha256:" + strings.Repeat("c", 64)
		seedCompleteARVersion(t, storeDir, "v0.2.0", wantVer, true)

		pre := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir:      storeDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "30",
			forceResubmit: "false",
			dockerEnv: map[string]string{
				"FAKE_OCI_DEFAULT_CODE":       "200",
				"FAKE_OCI_DEFAULT_DIGEST":     wantDigest,
				"FAKE_OCI_DIGEST_HEADER_NAME": "docker-content-digest",
			},
		}, false)
		if pre.err != nil {
			t.Fatalf("submit_staged preflight failed: %v", pre.err)
		}
		if pre.outputs["action"] != "submit_staged" ||
			pre.outputs["staging_version"] != wantVer ||
			pre.outputs["container_exists"] != "true" ||
			pre.outputs["container_digest"] != wantDigest ||
			pre.outputs["ar_staged_partial"] != "false" {
			t.Fatalf("submit_staged preflight outputs = %v", pre.outputs)
		}
		if len(pre.cosignCalls) != 2 || pre.cosignCalls[0][0] != "verify" || pre.cosignCalls[1][0] != "verify-blob" {
			t.Fatalf("expected cosign verify + verify-blob in preflight, got %q", pre.cosignCalls)
		}
		if len(pre.ghCalls) != 2 ||
			pre.ghCalls[0][0] != "attestation" || pre.ghCalls[0][1] != "verify" || !strings.HasPrefix(pre.ghCalls[0][2], "oci://") || !slices.Contains(pre.ghCalls[0], "--source-digest") ||
			pre.ghCalls[1][0] != "attestation" || pre.ghCalls[1][1] != "verify" || !strings.HasSuffix(pre.ghCalls[1][2], "/EXIT_GATE_CHANGELOG") || !slices.Contains(pre.ghCalls[1], "--source-digest") {
			t.Fatalf("expected 2 gh attestation verify calls with --source-digest (OCI image + EXIT_GATE_CHANGELOG) in preflight, got %q", pre.ghCalls)
		}

		// Verify reconcile_container also cleanly consumes cosign verify JSON stdout
		// and passes --source-digest when reusing an attested container.
		reconcileStep := findReleaseStep(t, "reconcile_container")
		recOK := runWorkflowBashScript(t, reconcileStep.Run, exitGateReplayOpts{
			tag:       "v0.2.0",
			commitSHA: commitSHA,
			dockerEnv: map[string]string{
				"FAKE_OCI_DEFAULT_CODE":       "200",
				"FAKE_OCI_DEFAULT_DIGEST":     wantDigest,
				"FAKE_OCI_DIGEST_HEADER_NAME": "docker-content-digest",
			},
		}, false)
		if recOK.err != nil || recOK.outputs["container_exists"] != "true" || recOK.outputs["digest"] != wantDigest {
			t.Fatalf("reconcile_container with verified image = (%v, %v), want container_exists=true digest=%s", recOK.err, recOK.outputs, wantDigest)
		}
		if len(recOK.ghCalls) != 1 || !slices.Contains(recOK.ghCalls[0], "--source-digest") || !slices.Contains(recOK.ghCalls[0], commitSHA) {
			t.Fatalf("reconcile_container gh attestation verify missing --source-digest: %q", recOK.ghCalls)
		}

		sub := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "30",
			forceResubmit:       "false",
			action:              "submit_staged",
			preflightStagingVer: pre.outputs["staging_version"],
		})
		if sub.err != nil || sub.outputs["submission_status"] != "submitted" {
			t.Fatalf("submit-exit-gate after submit_staged = (%v, %v), want submitted", sub.err, sub.outputs)
		}
		assertExitGateManifest(t, sub.manifest, "v0.2.0", wantVer, false)
	})

	t.Run("preflight_and_reconcile_container_partial_and_fail_closed_cases", func(t *testing.T) {
		t.Parallel()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		otherSHA := "fedcba9876543210fedcba9876543210fedcba98"
		wantDigest := "sha256:" + strings.Repeat("c", 64)
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)

		// Verified GHCR container for exact commit & version + partial AR -> full_release
		// with container_exists=true and ar_staged_partial=true; reconcile_container
		// returns container_exists=true + digest so GoReleaser skips docker rebuild/push.
		partialStore := t.TempDir()
		seedARFiles(t, partialStore, wantVer, requiredArchiveFiles("v0.2.0")[:3])
		prePartial := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir:      partialStore,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "40",
			forceResubmit: "false",
			dockerEnv: map[string]string{
				"FAKE_OCI_DEFAULT_CODE":   "200",
				"FAKE_OCI_DEFAULT_DIGEST": wantDigest,
			},
		}, false)
		if prePartial.err != nil {
			t.Fatalf("partial AR preflight failed: %v", prePartial.err)
		}
		if prePartial.outputs["action"] != "full_release" ||
			prePartial.outputs["container_exists"] != "true" ||
			prePartial.outputs["container_digest"] != wantDigest ||
			prePartial.outputs["ar_staged_partial"] != "true" {
			t.Fatalf("partial AR preflight outputs = %v", prePartial.outputs)
		}

		// Unexpected file in AR is flagged ar_staged_partial=true rather than complete.
		extraARStore := t.TempDir()
		seedCompleteARVersion(t, extraARStore, "v0.2.0", wantVer, false)
		if err := os.WriteFile(filepath.Join(extraARStore, "ar", wantVer, "unexpected.bin"), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		preExtra := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir:      extraARStore,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "40",
			forceResubmit: "false",
		}, false)
		if preExtra.err != nil || preExtra.outputs["action"] != "full_release" || preExtra.outputs["ar_staged_partial"] != "true" {
			t.Fatalf("unexpected-file AR preflight = (%v, %v), want action=full_release ar_staged_partial=true", preExtra.err, preExtra.outputs)
		}

		recOK := runWorkflowBashScript(t, reconcileContainerStep.Run, exitGateReplayOpts{
			tag:       "v0.2.0",
			commitSHA: commitSHA,
			dockerEnv: map[string]string{
				"LC_ALL":                         "en_US.UTF-8",
				"LANG":                           "en_US.UTF-8",
				"FAKE_OCI_DEFAULT_CODE":          "200",
				"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
				"FAKE_OCI_DIGEST_HEADER_NAME":    "docker-content-digest",
				"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.1",
				"FAKE_OCI_MANIFEST_PRE_HEADERS":  "HTTP/1.1 103 Early Hints\r\nDocker-Content-Digest: sha256:" + strings.Repeat("9", 64) + "\r\n\r\n",
				"FAKE_OCI_MANIFEST_RAW_HEADERS":  "X-Note: caf\xe9\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\n\r\nServer-Timing: origin;\r\n dur=7\r\n",
			},
		}, false)
		if recOK.err != nil || recOK.outputs["container_exists"] != "true" || recOK.outputs["digest"] != wantDigest {
			t.Fatalf("reconcile_container = (%v, %v), want container_exists=true digest=%s", recOK.err, recOK.outputs, wantDigest)
		}
		if len(recOK.ghCalls) != 1 || len(recOK.cosignCalls) != 1 {
			t.Fatalf("reconcile_container reuse expected 1 cosign + 1 gh call, got cosign=%q gh=%q", recOK.cosignCalls, recOK.ghCalls)
		}

		recMissing := runWorkflowBashScript(t, reconcileContainerStep.Run, exitGateReplayOpts{
			tag:       "v0.2.0",
			commitSHA: commitSHA,
		}, false)
		if recMissing.err != nil || recMissing.outputs["container_exists"] != "false" || recMissing.outputs["digest"] != "" {
			t.Fatalf("reconcile_container on 404 = (%v, %v), want container_exists=false empty digest", recMissing.err, recMissing.outputs)
		}

		// Fail-closed checks in BOTH preflight.check_submission and release.reconcile_container.
		failCases := []struct {
			name        string
			dockerEnv   map[string]string
			wantErrText string
		}{
			{
				name: "different_commit_owns_ghcr_tag",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_DOCKER_ARM64_COMMIT": otherSHA,
				},
			},
			{
				name: "wrong_version_label_owns_ghcr_tag",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":     "200",
					"FAKE_OCI_DEFAULT_DIGEST":   wantDigest,
					"FAKE_DOCKER_ARM64_VERSION": "0.2.0-rc.1",
				},
			},
			{
				name: "http_500_containing_404_substring_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE": "500",
					"FAKE_OCI_DEFAULT_BODY": "upstream error 404 manifest unknown",
				},
			},
			{
				name: "http_404_html_not_manifest_unknown_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE": "404",
					"FAKE_OCI_DEFAULT_BODY": "<html>404 Not Found</html>",
				},
			},
			{
				name: "http_404_empty_errors_array_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE": "404",
					"FAKE_OCI_DEFAULT_BODY": `{"errors":[]}`,
				},
			},
			{
				name: "http_403_unauthorized_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE": "403",
					"FAKE_OCI_DEFAULT_BODY": "unauthorized",
				},
			},
			{
				name: "http_200_missing_digest_header_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":   "200",
					"FAKE_OCI_DEFAULT_DIGEST": "",
				},
			},
			{
				name: "http_103_digest_ignored_when_200_missing_digest_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        "",
					"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_MANIFEST_PRE_HEADERS":  "HTTP/1.1 103 Early Hints\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\n",
				},
			},
			{
				name: "http_200_conflicting_digest_headers_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":         "200",
					"FAKE_OCI_DEFAULT_DIGEST":       wantDigest,
					"FAKE_OCI_MANIFEST_RAW_HEADERS": "Docker-Content-Digest: sha256:" + strings.Repeat("9", 64) + "\r\n",
				},
			},
			{
				name: "http_200_midblock_http2_custom_header_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":         "200",
					"FAKE_OCI_DEFAULT_DIGEST":       wantDigest,
					"FAKE_OCI_MANIFEST_RAW_HEADERS": "HTTP/2-Custom: foo\r\n",
				},
			},
			{
				name: "http_200_docker_content_digest_trailer_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
					"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_MANIFEST_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\nDocker-Content-Digest: " + wantDigest + "\r\n",
				},
			},
			{
				name: "http_200_http11_cl0_stray_trailer_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
					"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_MANIFEST_RAW_HEADERS":  "Content-Length: 0\r\n\r\nServer-Timing: origin;dur=7\r\n",
				},
			},
			{
				name: "http_200_chunked_empty_trailer_closed_then_stray_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
					"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_MANIFEST_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\n\r\nServer-Timing: origin;dur=7\r\n",
				},
			},
			{
				name: "http_200_chunked_trailer_del_control_byte_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
					"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_MANIFEST_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\nServer-Timing: a\x7fb\r\n",
				},
			},
			{
				name: "http_200_http10_chunked_stray_trailer_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
					"FAKE_OCI_MANIFEST_HTTP_VERSION": "HTTP/1.0",
					"FAKE_OCI_MANIFEST_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\nServer-Timing: origin;dur=7\r\n",
				},
			},
			{
				name: "http_200_embedded_cr_header_name_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":         "200",
					"FAKE_OCI_DEFAULT_DIGEST":       wantDigest,
					"FAKE_OCI_MANIFEST_RAW_HEADERS": "X-Met\rric: v\r\n",
				},
			},
			{
				name: "http_200_double_cr_header_fails_closed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":         "200",
					"FAKE_OCI_DEFAULT_DIGEST":       wantDigest,
					"FAKE_OCI_MANIFEST_RAW_HEADERS": "X-Note: v\r\r\n",
				},
			},
			{
				name: "unsigned_or_cosign_verify_failed_emits_recovery_guidance",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":   "200",
					"FAKE_OCI_DEFAULT_DIGEST": wantDigest,
					"FAKE_COSIGN_FAIL":        "1",
				},
				wantErrText: "delete the unsigned package version",
			},
			{
				name: "gh_attestation_verify_failed",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "1",
				},
			},
		}
		for _, tc := range failCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				preFail := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
					tag:           "v0.2.0",
					commitSHA:     commitSHA,
					runID:         "41",
					forceResubmit: "false",
					dockerEnv:     tc.dockerEnv,
				}, false)
				if preFail.err == nil {
					t.Fatalf("preflight failed open for %s: outputs=%v", tc.name, preFail.outputs)
				}
				if tc.wantErrText != "" && !strings.Contains(preFail.err.Error(), tc.wantErrText) {
					t.Fatalf("preflight error for %s missing %q: %v", tc.name, tc.wantErrText, preFail.err)
				}
				recFail := runWorkflowBashScript(t, reconcileContainerStep.Run, exitGateReplayOpts{
					tag:       "v0.2.0",
					commitSHA: commitSHA,
					dockerEnv: tc.dockerEnv,
				}, false)
				if recFail.err == nil {
					t.Fatalf("reconcile_container failed open for %s: outputs=%v", tc.name, recFail.outputs)
				}
				if tc.wantErrText != "" && !strings.Contains(recFail.err.Error(), tc.wantErrText) {
					t.Fatalf("reconcile_container error for %s missing %q: %v", tc.name, tc.wantErrText, recFail.err)
				}
			})
		}

		// Complete AR that fails cosign verify-blob or archive SHA-256 verification fails closed in preflight.
		corruptARStore := t.TempDir()
		seedCompleteARVersion(t, corruptARStore, "v0.2.0", wantVer, true)
		if err := os.WriteFile(filepath.Join(corruptARStore, "ar", wantVer, "otelcol-bq_0.2.0_linux_amd64.tar.gz"), []byte("tampered\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if res := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: corruptARStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "42", forceResubmit: "false",
		}, false); res.err == nil {
			t.Fatalf("preflight failed open on tampered AR archive: outputs=%v", res.outputs)
		}

		badSigStore := t.TempDir()
		seedCompleteARVersion(t, badSigStore, "v0.2.0", wantVer, true)
		if res := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: badSigStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "42", forceResubmit: "false",
			dockerEnv: map[string]string{"FAKE_COSIGN_VERIFY_BLOB_FAIL": "1"},
		}, false); res.err == nil {
			t.Fatalf("preflight failed open on AR cosign verify-blob error: outputs=%v", res.outputs)
		}

		// AR missing EXIT_GATE_CHANGELOG (only 13 files) routes to full_release (ar_staged_partial=true)
		// rather than short-circuiting to submit_staged and dropping release notes.
		noCLStore := t.TempDir()
		seedCompleteARVersion(t, noCLStore, "v0.2.0", wantVer, false)
		preNoCL := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: noCLStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "42", forceResubmit: "false",
			dockerEnv: map[string]string{
				"FAKE_OCI_DEFAULT_CODE":   "200",
				"FAKE_OCI_DEFAULT_DIGEST": wantDigest,
			},
		}, false)
		if preNoCL.err != nil || preNoCL.outputs["action"] != "full_release" || preNoCL.outputs["ar_staged_partial"] != "true" {
			t.Fatalf("13-file AR without changelog = (%v, %v), want action=full_release ar_staged_partial=true", preNoCL.err, preNoCL.outputs)
		}

		arErr := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "42",
			forceResubmit: "false",
			arListError:   true,
		}, false)
		if arErr.err == nil {
			t.Fatalf("preflight failed open on AR files list error: outputs=%v", arErr.outputs)
		}

		// Confirmed missing container provenance (verified Cosign + commit/version labels,
		// missing gh attestation, and zero SLSA/ambiguous referrers across all pages) must
		// NOT reuse and attest the existing image digest: both preflight and
		// reconcile_container emit container_exists=false with empty digest so full
		// release rebuilds, signs, and freshly attests the new digest.
		completeARStore := t.TempDir()
		seedCompleteARVersion(t, completeARStore, "v0.2.0", wantVer, true)
		for _, sub := range []string{"gcs", "gcs_noncurrent"} {
			if err := os.MkdirAll(filepath.Join(completeARStore, sub), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		sbomPage1 := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","size":512,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json","annotations":{"dev.sigstore.bundle.predicateType":"https://spdx.dev/Document"}}]}`
		sbomPage2 := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`
		slsaPage := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":512,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json","annotations":{"dev.sigstore.bundle.predicateType":"https://slsa.dev/provenance/v1"}}]}`
		initialRefURL := "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest
		page2RefURL := initialRefURL + "?page=2"
		recordedCurlReferrersURLs := func(calls [][]string) []string {
			var urls []string
			for _, args := range calls {
				for _, arg := range args {
					if (strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://")) && strings.Contains(arg, "/referrers/") {
						urls = append(urls, arg)
					}
				}
			}
			return urls
		}
		if multiGot := recordedCurlReferrersURLs([][]string{{"curl", "-sS", initialRefURL, page2RefURL}}); !slices.Equal(multiGot, []string{initialRefURL, page2RefURL}) {
			t.Fatalf("recordedCurlReferrersURLs multi-URL invocation = %q, want [%q %q]", multiGot, initialRefURL, page2RefURL)
		}
		for _, refTC := range []struct {
			name        string
			env         map[string]string
			wantRefURLs []string
		}{
			{
				name: "empty_referrers",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_BODY": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
				},
				wantRefURLs: []string{initialRefURL},
			},
			{
				name: "sbom_only_referrer",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_BODY": sbomPage1,
				},
				wantRefURLs: []string{initialRefURL},
			},
			{
				name: "paginated_sbom_only_referrers",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + "|" + "200|" + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=sbom1>; rel="next"`,
						wantDigest + "?last=sbom1|200|" + sbomPage2 + "|",
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, initialRefURL + "?last=sbom1"},
			},
			{
				name: "paginated_opaque_colon_slash_token",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + "|" + "200|" + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=sha256:abcd1234&cursor=sha256:1234/page2>; rel="next"`,
						wantDigest + "?last=sha256:abcd1234&cursor=sha256:1234/page2|200|" + sbomPage2 + "|",
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, initialRefURL + "?last=sha256:abcd1234&cursor=sha256:1234/page2"},
			},
			{
				name: "paginated_quoted_semicolon_extension_param",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; title="a;b"; rel="next"`,
						wantDigest + "?page=2|200|" + sbomPage2 + "|",
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "paginated_query_relative_next_link",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<?page=2>; rel="next"`,
						wantDigest + "?page=2|200|" + sbomPage2 + "|",
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "paginated_dot_relative_and_parent_with_comma_cursor",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<./` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + sbomPage2 + `|<../referrers/` + wantDigest + `?cursor=a,b>; rel="next"`,
						wantDigest + `?cursor=a,b|200|` + sbomPage2 + `|`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL, initialRefURL + "?cursor=a,b"},
			},
			{
				name: "valid_sha512_sbom_descriptor",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_BODY": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha512:` + strings.Repeat("a", 128) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantRefURLs: []string{initialRefURL},
			},
			{
				name: "paginated_valid_pct_escape_dot_relative",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<./part%20ok/../` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + sbomPage2 + `|`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "early_hints_103_filtered_header_and_bad_link_ignored_before_clean_200",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_PRE_HEADERS":  `HTTP/1.1 103 Early Hints\r\nOCI-Filters-Applied: artifactType\r\nLink: </bad>; rel="next"\r\n\r\n`,
				},
				wantRefURLs: []string{initialRefURL},
			},
			{
				name: "continue_100_before_200_with_valid_link",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<?page=2>; rel="next"||` + `HTTP/1.1 100 Continue\r\n\r\n`,
						wantDigest + `?page=2|200|` + sbomPage2 + `|`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "paginated_dot_colon_first_segment_relative",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<./1:part/../` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + sbomPage2 + `|`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "folded_link_and_whitespace_only_continuation",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||X-Note: alpha\r\n   \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>;\r\n   rel="next"`,
						wantDigest + `?page=2|200|` + sbomPage2 + `|`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "single_space_fold_before_link_paginates",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||X-Fold: a\r\n \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + sbomPage2 + `|`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "harmless_chunked_server_timing_trailer_and_obstext_with_locale",
				env: map[string]string{
					"LC_ALL":                          "en_US.UTF-8",
					"LANG":                            "en_US.UTF-8",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||X-Note: caf\xe9\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"\r\n\r\nServer-Timing: origin;\r\n dur=7`,
						wantDigest + `?page=2|200|` + sbomPage2 + `||Transfer-Encoding: chunked\r\n\r\nServer-Timing: page2;dur=3`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "harmless_chunked_trailing_comma_and_empty_repeat_walks_both_pages",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Transfer-Encoding: chunked\r\nTransfer-Encoding:\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"\r\n\r\nServer-Timing: origin;dur=7`,
						wantDigest + `?page=2|200|` + sbomPage2 + `||Transfer-Encoding: , gzip , , chunked , \r\n\r\nServer-Timing: page2;dur=3`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "harmless_chunked_comma_trailer_walks_both_pages",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Transfer-Encoding: chunked,\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"\r\n\r\nServer-Timing: origin;dur=7`,
						wantDigest + `?page=2|200|` + sbomPage2 + `||Transfer-Encoding: chunked,   \r\n\r\nServer-Timing: page2;dur=3`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "harmless_http2_server_timing_trailer_without_te",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/2",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Link: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"\r\n\r\nServer-Timing: origin;\tdur=7`,
						wantDigest + `?page=2|200|` + sbomPage2 + `||Server-Timing: page2;dur=3`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "harmless_parameterized_earlier_te_with_quoted_comma_walks_both_pages",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Transfer-Encoding: x-custom;q=0, example;mode="a\"b,c";v=1, chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"\r\n\r\nServer-Timing: origin;dur=7`,
						wantDigest + `?page=2|200|` + sbomPage2 + `||Transfer-Encoding: example;mode="a,b", chunked\r\n\r\nServer-Timing: page2;dur=3`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
			{
				name: "harmless_obs_fold_and_empty_quoted_te_walks_both_pages",
				env: map[string]string{
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Transfer-Encoding: example;a="foo\r\n bar", chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"\r\n\r\nServer-Timing: origin;dur=7`,
						wantDigest + `?page=2|200|` + sbomPage2 + `||Transfer-Encoding: example;mode="", chunked\r\n\r\nServer-Timing: page2;dur=3`,
					}, "\n"),
				},
				wantRefURLs: []string{initialRefURL, page2RefURL},
			},
		} {
			t.Run("missing_provenance_recovery_"+refTC.name, func(t *testing.T) {
				t.Parallel()
				if refTC.wantRefURLs == nil {
					t.Fatalf("missing_provenance_recovery (%s) must define wantRefURLs", refTC.name)
				}
				env := map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
				}
				maps.Copy(env, refTC.env)
				preMiss := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
					storeDir: completeARStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "43", forceResubmit: "false",
					dockerEnv: env,
				}, false)
				if preMiss.err != nil ||
					preMiss.outputs["action"] != "full_release" ||
					preMiss.outputs["container_exists"] != "false" ||
					preMiss.outputs["container_provenance_verified"] != "false" ||
					preMiss.outputs["container_digest"] != "" {
					t.Fatalf("missing provenance preflight (%s) = (%v, %v), want action=full_release container_exists=false container_provenance_verified=false empty digest", refTC.name, preMiss.err, preMiss.outputs)
				}
				if gotURLs := recordedCurlReferrersURLs(preMiss.curlCalls); !slices.Equal(gotURLs, refTC.wantRefURLs) {
					t.Fatalf("missing provenance preflight (%s) referrers URLs = %q, want %q (all curlCalls=%q)", refTC.name, gotURLs, refTC.wantRefURLs, preMiss.curlCalls)
				}
				recMiss := runWorkflowBashScript(t, reconcileContainerStep.Run, exitGateReplayOpts{
					tag: "v0.2.0", commitSHA: commitSHA, dockerEnv: env,
				}, false)
				if recMiss.err != nil ||
					recMiss.outputs["container_exists"] != "false" ||
					recMiss.outputs["digest"] != "" {
					t.Fatalf("missing provenance reconcile_container (%s) = (%v, %v), want container_exists=false empty digest", refTC.name, recMiss.err, recMiss.outputs)
				}
				if gotURLs := recordedCurlReferrersURLs(recMiss.curlCalls); !slices.Equal(gotURLs, refTC.wantRefURLs) {
					t.Fatalf("missing provenance reconcile_container (%s) referrers URLs = %q, want %q (all curlCalls=%q)", refTC.name, gotURLs, refTC.wantRefURLs, recMiss.curlCalls)
				}
			})
		}

		// A digest containing HTTP-status-like digits (403, 502) must NOT trigger a
		// false lookup error when gh prints "no attestations found for subject
		// oci://...@sha256:403502...", whereas a genuine HTTP 502 lookup failure
		// on that same digest still fails closed.
		statusDigitsDigest := "sha256:403502" + strings.Repeat("c", 58)
		statusDigitsRefURL := "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/" + statusDigitsDigest
		t.Run("missing_provenance_recovery_digest_with_status_digits", func(t *testing.T) {
			t.Parallel()
			env := map[string]string{
				"FAKE_OCI_DEFAULT_CODE":    "200",
				"FAKE_OCI_DEFAULT_DIGEST":  statusDigitsDigest,
				"FAKE_GH_ATTESTATION_FAIL": "missing",
				"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
			}
			wantStatusDigitsRefURLs := []string{statusDigitsRefURL}
			preMiss := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
				storeDir: completeARStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "45", forceResubmit: "false",
				dockerEnv: env,
			}, false)
			if preMiss.err != nil ||
				preMiss.outputs["action"] != "full_release" ||
				preMiss.outputs["container_exists"] != "false" ||
				preMiss.outputs["container_provenance_verified"] != "false" ||
				preMiss.outputs["container_digest"] != "" {
				t.Fatalf("missing provenance preflight (statusDigitsDigest) = (%v, %v), want action=full_release container_exists=false container_provenance_verified=false empty digest", preMiss.err, preMiss.outputs)
			}
			if gotURLs := recordedCurlReferrersURLs(preMiss.curlCalls); !slices.Equal(gotURLs, wantStatusDigitsRefURLs) {
				t.Fatalf("missing provenance preflight (statusDigitsDigest) referrers URLs = %q, want %q (all curlCalls=%q)", gotURLs, wantStatusDigitsRefURLs, preMiss.curlCalls)
			}
			recMiss := runWorkflowBashScript(t, reconcileContainerStep.Run, exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA, dockerEnv: env,
			}, false)
			if recMiss.err != nil ||
				recMiss.outputs["container_exists"] != "false" ||
				recMiss.outputs["digest"] != "" {
				t.Fatalf("missing provenance reconcile_container (statusDigitsDigest) = (%v, %v), want container_exists=false empty digest", recMiss.err, recMiss.outputs)
			}
			if gotURLs := recordedCurlReferrersURLs(recMiss.curlCalls); !slices.Equal(gotURLs, wantStatusDigitsRefURLs) {
				t.Fatalf("missing provenance reconcile_container (statusDigitsDigest) referrers URLs = %q, want %q (all curlCalls=%q)", gotURLs, wantStatusDigitsRefURLs, recMiss.curlCalls)
			}
		})

		// Build a >20 page pagination chain to ensure unbounded referrers fail closed.
		var overMaxRoutes []string
		var overMaxWantURLs []string
		for p := 1; p <= 21; p++ {
			suffix := wantDigest
			if p > 1 {
				suffix = fmt.Sprintf("%s?p=%d", wantDigest, p)
			}
			if p <= 20 {
				overMaxWantURLs = append(overMaxWantURLs, "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/"+suffix)
			}
			nextLink := fmt.Sprintf(`</v2/googlecloudplatform/bq-otel-collector/referrers/%s?p=%d>; rel="next"`, wantDigest, p+1)
			overMaxRoutes = append(overMaxRoutes, suffix+"|200|"+sbomPage2+"|"+nextLink)
		}

		errPatExistingProv := exactErrorLineRegexp(fmt.Sprintf(
			"::error::Container %s@%s has existing provenance/Sigstore referrer(s) in GHCR, yet verification failed (Error: no attestations found for subject oci://%s@%s); failing closed.",
			releaseImage, wantDigest, releaseImage, wantDigest,
		))
		errPatAttest403 := exactErrorLineRegexp(fmt.Sprintf(
			"::error::Attestation verification lookup failed for %s@%s: HTTP 403 Forbidden: Resource not accessible by integration",
			releaseImage, wantDigest,
		))
		errPatAttest502 := exactErrorLineRegexp(fmt.Sprintf(
			"::error::Attestation verification lookup failed for %s@%s: HTTP 502 Bad Gateway fetching attestations for oci://%s@%s",
			releaseImage, statusDigitsDigest, releaseImage, statusDigitsDigest,
		))
		errPatInvalidJSON := func(firstBodyLine string) *regexp.Regexp {
			return exactErrorLineRegexp(fmt.Sprintf(
				"::error::Invalid or incomplete GHCR OCI referrers JSON for '%s': %s",
				wantDigest, firstBodyLine,
			))
		}
		errPatMalformedLink := exactErrorLineRegexp(fmt.Sprintf(
			"::error::Malformed or untrusted Link pagination header in GHCR referrers response for '%s'.",
			wantDigest,
		))
		errPatFiltersApplied := exactErrorLineRegexp(fmt.Sprintf(
			"::error::GHCR OCI referrers response for '%s' unexpectedly reported filtering (OCI-Filters-Applied: artifactType); treating lookup as indeterminate.",
			wantDigest,
		))
		errPatMalformedHeaders := exactErrorLineRegexp(fmt.Sprintf(
			"::error::Malformed HTTP response headers while checking OCI-Filters-Applied for '%s'.",
			wantDigest,
		))
		errPatCyclicLink := exactErrorLineRegexp(fmt.Sprintf(
			"::error::Detected cyclic Link pagination in GHCR referrers for '%s': %s",
			wantDigest, initialRefURL,
		))
		errPatExceededPages := exactErrorLineRegexp(fmt.Sprintf(
			"::error::GHCR OCI referrers pagination exceeded 20 pages for '%s'; failing closed.",
			wantDigest,
		))
		errPatHTTP500 := exactErrorLineRegexp(fmt.Sprintf(
			`::error::GHCR OCI referrers query returned HTTP 500 for '%s' ({"errors":[{"code":"INTERNAL"}]}); failing closed.`,
			wantDigest,
		))

		// Ambiguous, invalid, incomplete, or transient-error provenance classification MUST fail closed.
		for _, badRef := range []struct {
			name           string
			env            map[string]string
			wantErrPattern *regexp.Regexp
			wantRefURLs    []string
		}{
			{
				name: "slsa_provenance_referrer_exists_but_verify_failed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  slsaPage,
				},
				wantErrPattern: errPatExistingProv,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "unannotated_sigstore_referrer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","size":256,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}]}`,
				},
				wantErrPattern: errPatExistingProv,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "incomplete_referrers_missing_manifests_field_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_null_descriptor_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[null]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[null]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_empty_object_descriptor_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_missing_size_descriptor_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_non_string_annotation_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","size":256,"annotations":{"dev.sigstore.bundle.predicateType":123}}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","size":256,"annotations":{"dev.sigstore.bundle.predicateType":123}}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_concatenated_multi_doc_index_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  slsaPage + "\n" + `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
				},
				wantErrPattern: errPatInvalidJSON(slsaPage),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_paginated_page1_sbom_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=sbom>; rel="next"`,
						wantDigest + `?last=sbom|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatExistingProv,
				wantRefURLs:    []string{initialRefURL, initialRefURL + "?last=sbom"},
			},
			{
				name: "referrers_paginated_query_relative_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatExistingProv,
				wantRefURLs:    []string{initialRefURL, page2RefURL},
			},
			{
				name: "referrers_paginated_opaque_colon_slash_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=sha256:abcd1234&cursor=sha256:1234/page2>; rel="next"`,
						wantDigest + `?last=sha256:abcd1234&cursor=sha256:1234/page2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatExistingProv,
				wantRefURLs:    []string{initialRefURL, initialRefURL + "?last=sha256:abcd1234&cursor=sha256:1234/page2"},
			},
			{
				name: "referrers_malformed_rel_trailing_junk_hiding_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"junk`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_malformed_rel_trailing_garbage_hiding_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next" garbage`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_malformed_rel_double_equals_hiding_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel==next`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_empty_param_name_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; =foo; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_missing_rel_param_hiding_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; title="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_quoted_semicolon_inside_rel_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next;foo"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_duplicate_rel_in_clause_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="prev"; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_continuation_adds_artifactType_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<?page=2&artifactType=application/spdx+json>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_continuation_adds_pct_artifactType_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<?page=2&%61rtifactType=application/spdx+json>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "oci_filters_applied_empty_index_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":          "200",
					"FAKE_OCI_DEFAULT_DIGEST":        wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":       "missing",
					"FAKE_OCI_REFERRERS_BODY":        `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
					"FAKE_OCI_REFERRERS_RAW_HEADERS": "OCI-Filters-Applied: artifactType",
				},
				wantErrPattern: errPatFiltersApplied,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "oci_filters_applied_lowercase_page2_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<?page=2>; rel="next"`,
						wantDigest + `?page=2|200|{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}||oci-filters-applied: artifactType`,
					}, "\n"),
				},
				wantErrPattern: errPatFiltersApplied,
				wantRefURLs:    []string{initialRefURL, page2RefURL},
			},
			{
				name: "referrers_truncated_sha256_digest_on_page2_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<?page=2>; rel="next"`,
						wantDigest + `?page=2|200|{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:` + strings.Repeat("a", 32) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}|`,
					}, "\n"),
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:` + strings.Repeat("a", 32) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL, page2RefURL},
			},
			{
				name: "referrers_uppercase_sha256_digest_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:` + strings.Repeat("A", 64) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:` + strings.Repeat("A", 64) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_truncated_sha512_digest_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha512:` + strings.Repeat("a", 64) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha512:` + strings.Repeat("a", 64) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_disallowed_digest_algorithm_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256-evil:` + strings.Repeat("a", 64) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256-evil:` + strings.Repeat("a", 64) + `","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_sha256_trailing_newline_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:` + strings.Repeat("a", 64) + `\n","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:` + strings.Repeat("a", 64) + `\n","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_sha384_trailing_newline_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha384:` + strings.Repeat("a", 96) + `\n","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha384:` + strings.Repeat("a", 96) + `\n","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_sha512_trailing_newline_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha512:` + strings.Repeat("a", 128) + `\n","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`,
				},
				wantErrPattern: errPatInvalidJSON(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha512:` + strings.Repeat("a", 128) + `\n","size":256,"artifactType":"application/vnd.example.sbom+json"}]}`),
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "early_hints_103_clean_before_200_oci_filters_applied_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_BODY":         `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_PRE_HEADERS":  "HTTP/1.1 103 Early Hints\r\n\r\n",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "OCI-Filters-Applied: artifactType",
				},
				wantErrPattern: errPatFiltersApplied,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_dot_relative_bad_pct_zz_escape_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<./part%ZZ/../` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_abs_path_bad_pct_zz_escape_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `</v2/googlecloudplatform/bq-otel-collector/referrers/part%ZZ/../` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_https_url_bad_pct_zz_escape_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/part%ZZ/../` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_network_path_short_pct2_escape_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<//ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/part%2/../` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_dot_relative_nul_pct00_escape_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<./part%00/../` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_dot_relative_illegal_brackets_path_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<./part[bad]/../` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_parent_traversal_escape_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<../other/` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_bare_digest_colon_relative_link_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<` + wantDigest + `?cursor=a,b>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_fragment_in_next_link_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<./` + wantDigest + `?page=2#frag>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_relative_link_adds_artifactType_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<./` + wantDigest + `?page=2&artifactType=application/spdx+json>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_protocol_relative_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<//evil.example/v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_empty_rel_quoted_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=next>; rel=""`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_empty_rel_unquoted_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=next>; rel=`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_bare_rel_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?last=next>; rel`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_malformed_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `garbage-link-header`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_untrusted_host_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `<https://evil.example/v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_wrong_digest_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `</v2/googlecloudplatform/bq-otel-collector/referrers/sha256:` + strings.Repeat("0", 64) + `>; rel="next"`,
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_cyclic_link_header_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_BODY":  sbomPage1,
					"FAKE_OCI_REFERRERS_LINK":  `</v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `>; rel="next"`,
				},
				wantErrPattern: errPatCyclicLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_exceeds_max_pages_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":     "200",
					"FAKE_OCI_DEFAULT_DIGEST":   wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":  "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join(overMaxRoutes, "\n"),
				},
				wantErrPattern: errPatExceededPages,
				wantRefURLs:    overMaxWantURLs,
			},
			{
				name: "referrers_http_500_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_CODE":  "500",
					"FAKE_OCI_REFERRERS_BODY":  `{"errors":[{"code":"INTERNAL"}]}`,
				},
				wantErrPattern: errPatHTTP500,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "gh_403_lookup_error_even_with_empty_referrers_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "403",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"manifests":[]}`,
				},
				wantErrPattern: errPatAttest403,
				wantRefURLs:    []string{},
			},
			{
				name: "gh_502_lookup_error_on_status_digits_digest_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  statusDigitsDigest,
					"FAKE_GH_ATTESTATION_FAIL": "502",
					"FAKE_OCI_REFERRERS_BODY":  `{"schemaVersion":2,"manifests":[]}`,
				},
				wantErrPattern: errPatAttest502,
				wantRefURLs:    []string{},
			},
			{
				name: "referrers_colon_first_segment_relative_link_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":    "200",
					"FAKE_OCI_DEFAULT_DIGEST":  wantDigest,
					"FAKE_GH_ATTESTATION_FAIL": "missing",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `|<1:part/../` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedLink,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_whitespace_continuation_before_filters_applied_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "X-Note: alpha\r\n   \r\nOCI-Filters-Applied: artifactType",
					"FAKE_OCI_REFERRERS_BODY":         `{"schemaVersion":2,"manifests":[]}`,
				},
				wantErrPattern: errPatFiltersApplied,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_midblock_http2_custom_before_filters_applied_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "OCI-Filters-Applied: artifactType\r\nHTTP/2-Custom: foo",
					"FAKE_OCI_REFERRERS_BODY":         `{"schemaVersion":2,"manifests":[]}`,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_single_space_fold_before_filters_applied_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "X-Fold: a\r\n \r\nOCI-Filters-Applied: artifactType",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatFiltersApplied,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_single_space_fold_before_link_page2_provenance_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||X-Fold: a\r\n \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatExistingProv,
				wantRefURLs:    []string{initialRefURL, page2RefURL},
			},
			{
				name: "referrers_chunked_link_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Transfer-Encoding: chunked\r\n\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_chunked_filters_applied_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\nOCI-Filters-Applied: artifactType",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_sensitive_link_after_harmless_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_ROUTES": strings.Join([]string{
						wantDigest + `|200|` + sbomPage1 + `||Transfer-Encoding: chunked\r\n\r\nServer-Timing: x\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/` + wantDigest + `?page=2>; rel="next"`,
						wantDigest + `?page=2|200|` + slsaPage + `|`,
					}, "\n"),
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_http11_cl0_stray_field_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Content-Length: 2\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_chunked_empty_trailer_closed_then_stray_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_trailer_vt_control_byte_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked\r\n\r\nServer-Timing: ok\r\n \x0bcont",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_midblock_http2_colon_x_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "OCI-Filters-Applied: artifactType\r\nHTTP/2: x",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_gzip_comma_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: gzip,\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_empty_only_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: , ,\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_duplicate_chunked_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_two_chunked_headers_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked\r\nTransfer-Encoding: Chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_malformed_before_chunked_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: bad coding, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_parameterized_chunked_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked;q=1\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_unclosed_quoted_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: example;mode=\"unclosed, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_badparam_before_chunked_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: example;badparam, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_chunked_not_final_after_quoted_param_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: chunked, example;mode=\"a,b\"\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_gzip_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: gzip;q=0, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_deflate_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: deflate;level=1, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_compress_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: compress;v=1, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_x_gzip_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: x-gzip;q=0, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_x_compress_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: x-compress;v=1, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_mixed_case_gzip_param_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: GZip;q=0, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_quotes_across_fields_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: example;a=\"foo\r\nTransfer-Encoding: bar\", chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
			{
				name: "referrers_te_empty_token_val_trailer_fails_closed",
				env: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":           "200",
					"FAKE_OCI_DEFAULT_DIGEST":         wantDigest,
					"FAKE_GH_ATTESTATION_FAIL":        "missing",
					"FAKE_OCI_REFERRERS_HTTP_VERSION": "HTTP/1.1",
					"FAKE_OCI_REFERRERS_RAW_HEADERS":  "Transfer-Encoding: example;mode=, chunked\r\n\r\nServer-Timing: origin;dur=7",
					"FAKE_OCI_REFERRERS_BODY":         sbomPage1,
				},
				wantErrPattern: errPatMalformedHeaders,
				wantRefURLs:    []string{initialRefURL},
			},
		} {
			t.Run("provenance_fail_closed_"+badRef.name, func(t *testing.T) {
				t.Parallel()
				if badRef.wantErrPattern == nil {
					t.Fatalf("badRef case %s must define wantErrPattern", badRef.name)
				}
				if badRef.wantRefURLs == nil {
					t.Fatalf("badRef case %s must define wantRefURLs", badRef.name)
				}
				preRes := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
					tag: "v0.2.0", commitSHA: commitSHA, runID: "44", forceResubmit: "false", dockerEnv: badRef.env,
				}, false)
				if preRes.err == nil {
					t.Fatalf("preflight failed open for %s: outputs=%v", badRef.name, preRes.outputs)
				}
				if ok, gotErrLines := matchGitHubErrorLines(preRes.combinedOut, badRef.wantErrPattern); !ok {
					t.Fatalf("preflight error lines for %s = %q, want single line matching %s (raw err=%v)", badRef.name, gotErrLines, badRef.wantErrPattern, preRes.err)
				}
				if gotURLs := recordedCurlReferrersURLs(preRes.curlCalls); !slices.Equal(gotURLs, badRef.wantRefURLs) {
					t.Fatalf("preflight (%s) referrers URLs = %q, want %q (all curlCalls=%q)", badRef.name, gotURLs, badRef.wantRefURLs, preRes.curlCalls)
				}
				recRes := runWorkflowBashScript(t, reconcileContainerStep.Run, exitGateReplayOpts{
					tag: "v0.2.0", commitSHA: commitSHA, dockerEnv: badRef.env,
				}, false)
				if recRes.err == nil {
					t.Fatalf("reconcile_container failed open for %s: outputs=%v", badRef.name, recRes.outputs)
				}
				if ok, gotErrLines := matchGitHubErrorLines(recRes.combinedOut, badRef.wantErrPattern); !ok {
					t.Fatalf("reconcile_container error lines for %s = %q, want single line matching %s (raw err=%v)", badRef.name, gotErrLines, badRef.wantErrPattern, recRes.err)
				}
				if gotURLs := recordedCurlReferrersURLs(recRes.curlCalls); !slices.Equal(gotURLs, badRef.wantRefURLs) {
					t.Fatalf("reconcile_container (%s) referrers URLs = %q, want %q (all curlCalls=%q)", badRef.name, gotURLs, badRef.wantRefURLs, recRes.curlCalls)
				}
			})
		}
	})

	t.Run("legacy_manifest_without_custom_metadata_handles_null_describe", func(t *testing.T) {
		t.Parallel()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)
		tagSum := sha256.Sum256([]byte("v0.2.0"))
		tagHash := hex.EncodeToString(tagSum[:])[:12]
		commitShort := commitSHA[:12]
		manifestBody := fmt.Sprintf(`{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":%q}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, wantVer)

		// Legacy primary manifest without .meta: gcloud storage objects describe
		// outputs "null", so preflight falls back to promote_eligible=true on
		// normal reruns and promote_eligible=false on force_resubmit=true.
		primaryStore := t.TempDir()
		primaryObj := fmt.Sprintf("bq-otel-exporter/githubreleases/manifests/manifest-%s-%s.json", tagHash, commitShort)
		writeStoreManifest(t, primaryStore, primaryObj, manifestBody)

		preNormal := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: primaryStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "300", forceResubmit: "false",
		}, false)
		if preNormal.err != nil || preNormal.outputs["action"] != "skip_duplicate" || preNormal.outputs["staging_version"] != wantVer || preNormal.outputs["promote_eligible"] != "true" {
			t.Fatalf("legacy primary normal rerun = (%v, %v), want action=skip_duplicate staging_version=%q promote_eligible=true", preNormal.err, preNormal.outputs, wantVer)
		}

		preForce := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: primaryStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "301", forceResubmit: "true",
		}, false)
		if preForce.err != nil || preForce.outputs["action"] != "resubmit_existing" || preForce.outputs["prior_staging_version"] != wantVer || preForce.outputs["promote_eligible"] != "false" {
			t.Fatalf("legacy primary forced rerun = (%v, %v), want action=resubmit_existing prior_staging_version=%q promote_eligible=false", preForce.err, preForce.outputs, wantVer)
		}

		// Legacy forced manifest (-r99.json) without .meta or primary: both normal
		// and forced reruns fall back to promote_eligible=false cleanly.
		forcedStore := t.TempDir()
		forcedObj := fmt.Sprintf("bq-otel-exporter/githubreleases/manifests/manifest-%s-%s-r99.json", tagHash, commitShort)
		writeStoreManifest(t, forcedStore, forcedObj, manifestBody)

		preForcedNormal := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: forcedStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "302", forceResubmit: "false",
		}, false)
		if preForcedNormal.err != nil || preForcedNormal.outputs["action"] != "skip_duplicate" || preForcedNormal.outputs["staging_version"] != wantVer || preForcedNormal.outputs["promote_eligible"] != "false" {
			t.Fatalf("legacy forced-only normal rerun = (%v, %v), want action=skip_duplicate staging_version=%q promote_eligible=false", preForcedNormal.err, preForcedNormal.outputs, wantVer)
		}

		preForcedSameRun := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: forcedStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "99", forceResubmit: "true",
		}, false)
		if preForcedSameRun.err != nil || preForcedSameRun.outputs["action"] != "skip_duplicate" || preForcedSameRun.outputs["staging_version"] != wantVer || preForcedSameRun.outputs["promote_eligible"] != "false" {
			t.Fatalf("legacy forced-only same-run rerun = (%v, %v), want action=skip_duplicate staging_version=%q promote_eligible=false", preForcedSameRun.err, preForcedSameRun.outputs, wantVer)
		}

		preForcedNewRun := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: forcedStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "303", forceResubmit: "true",
		}, false)
		if preForcedNewRun.err != nil || preForcedNewRun.outputs["action"] != "resubmit_existing" || preForcedNewRun.outputs["prior_staging_version"] != wantVer || preForcedNewRun.outputs["promote_eligible"] != "false" {
			t.Fatalf("legacy forced-only new-run rerun = (%v, %v), want action=resubmit_existing prior_staging_version=%q promote_eligible=false", preForcedNewRun.err, preForcedNewRun.outputs, wantVer)
		}
	})

	t.Run("preflight_detects_existing_forced_manifest_when_primary_absent", func(t *testing.T) {
		t.Parallel()
		storeDir := t.TempDir()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)

		tagSum := sha256.Sum256([]byte("v0.2.0"))
		decoyObj := fmt.Sprintf("bq-otel-exporter/githubreleases/manifests/manifest-%s-%s-other.json",
			hex.EncodeToString(tagSum[:])[:12], commitSHA[:12])
		writeStoreManifest(t, storeDir, decoyObj, `{"publish_all":false}`)

		runPreflight := func(runID, force string) exitGateReplayResult {
			return runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
				storeDir:      storeDir,
				tag:           "v0.2.0",
				commitSHA:     commitSHA,
				runID:         runID,
				forceResubmit: force,
			}, false)
		}

		pre101 := runPreflight("101", "true")
		if pre101.err != nil || pre101.outputs["action"] != "full_release" || pre101.outputs["promote_eligible"] != "true" {
			t.Fatalf("pre101 = (%v, %v), want action=full_release promote_eligible=true", pre101.err, pre101.outputs)
		}
		sub101 := replayFullReleaseSubmit(t, stageAssetsStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:      storeDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "101",
			forceResubmit: "true",
		})
		if sub101.err != nil || !strings.HasSuffix(sub101.outputs["manifest_uri"], "-r101.json") {
			t.Fatalf("sub101 = (%v, %v), want submitted -r101.json", sub101.err, sub101.outputs)
		}
		pre101Rerun := runPreflight("101", "true")
		if pre101Rerun.err != nil || pre101Rerun.outputs["action"] != "skip_duplicate" || pre101Rerun.outputs["promote_eligible"] != "true" {
			t.Fatalf("pre101Rerun = (%v, %v), want skip_duplicate promote_eligible=true", pre101Rerun.err, pre101Rerun.outputs)
		}

		pre102 := runPreflight("102", "true")
		if pre102.err != nil || pre102.outputs["action"] != "resubmit_existing" || pre102.outputs["prior_staging_version"] != wantVer || pre102.outputs["promote_eligible"] != "false" {
			t.Fatalf("pre102 = (%v, %v), want action=resubmit_existing prior_staging_version=%q promote_eligible=false", pre102.err, pre102.outputs, wantVer)
		}
		sub102 := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "102",
			forceResubmit:       "true",
			action:              "resubmit_existing",
			priorStagingVersion: pre102.outputs["prior_staging_version"],
		})
		if sub102.err != nil || !strings.HasSuffix(sub102.outputs["manifest_uri"], "-r102.json") {
			t.Fatalf("sub102 = (%v, %v), want submitted -r102.json", sub102.err, sub102.outputs)
		}
		pre102Rerun := runPreflight("102", "true")
		if pre102Rerun.err != nil || pre102Rerun.outputs["action"] != "skip_duplicate" || pre102Rerun.outputs["promote_eligible"] != "false" {
			t.Fatalf("pre102Rerun = (%v, %v), want skip_duplicate promote_eligible=false", pre102Rerun.err, pre102Rerun.outputs)
		}

		pre103 := runPreflight("103", "false")
		if pre103.err != nil || pre103.outputs["action"] != "skip_duplicate" || pre103.outputs["staging_version"] != wantVer {
			t.Fatalf("pre103 = (%v, %v), want action=skip_duplicate staging_version=%q", pre103.err, pre103.outputs, wantVer)
		}
	})

	t.Run("ignores_noncurrent_archived_manifests_on_versioned_bucket", func(t *testing.T) {
		t.Parallel()
		storeDir := t.TempDir()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)
		tagSum := sha256.Sum256([]byte("v0.2.0"))
		primaryObj := fmt.Sprintf("bq-otel-exporter/githubreleases/manifests/manifest-%s-%s.json",
			hex.EncodeToString(tagSum[:])[:12], commitSHA[:12])
		writeNoncurrentStoreManifest(t, storeDir, primaryObj, `{"publish_all":false}`)

		preFalse := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: storeDir, tag: "v0.2.0", commitSHA: commitSHA, runID: "201", forceResubmit: "false",
		}, false)
		if preFalse.err != nil || preFalse.outputs["action"] != "full_release" {
			t.Fatalf("preflight (false) treated noncurrent manifest as live: err=%v outputs=%v", preFalse.err, preFalse.outputs)
		}
		preTrue := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: storeDir, tag: "v0.2.0", commitSHA: commitSHA, runID: "202", forceResubmit: "true",
		}, false)
		if preTrue.err != nil || preTrue.outputs["action"] != "full_release" || preTrue.outputs["promote_eligible"] != "true" {
			t.Fatalf("preflight (true) treated noncurrent manifest as live: err=%v outputs=%v", preTrue.err, preTrue.outputs)
		}
		guardRes := runWorkflowBashScript(t, releaseDedupGuardStep.Run, exitGateReplayOpts{
			storeDir: storeDir, tag: "v0.2.0", commitSHA: commitSHA, runID: "201", forceResubmit: "false",
		}, false)
		if guardRes.err != nil {
			t.Fatalf("release_dedup_guard blocked on noncurrent manifest: %v", guardRes.err)
		}
		seedCompleteARVersion(t, storeDir, "v0.2.0", wantVer, true)
		subRes := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir: storeDir, tag: "v0.2.0", commitSHA: commitSHA, runID: "201", forceResubmit: "false",
			action: "full_release", releaseStagingVersion: wantVer,
		})
		if subRes.err != nil || subRes.outputs["submission_status"] != "submitted" {
			t.Fatalf("exit_gate_submit skipped live submit due to noncurrent manifest: err=%v outputs=%v", subRes.err, subRes.outputs)
		}
	})

	t.Run("release_dedup_guard_blocks_rerun_failed_jobs_before_goreleaser", func(t *testing.T) {
		t.Parallel()
		storeDir := t.TempDir()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"

		runGuard := func(guardStoreDir, force string) error {
			res := runWorkflowBashScript(t, releaseDedupGuardStep.Run, exitGateReplayOpts{
				storeDir:      guardStoreDir,
				tag:           "v0.2.0",
				commitSHA:     commitSHA,
				runID:         "1",
				forceResubmit: force,
			}, false)
			return res.err
		}

		if err := runGuard(storeDir, "false"); err != nil {
			t.Fatalf("guard blocked clean false release: %v", err)
		}
		if err := runGuard(storeDir, "true"); err != nil {
			t.Fatalf("guard blocked clean true release: %v", err)
		}

		// Once -r101.json exists (even without primary manifest!), "Re-run failed jobs"
		// on jobs.release must fail closed BEFORE GoReleaser runs.
		if res := replayFullReleaseSubmit(t, stageAssetsStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:      storeDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "101",
			forceResubmit: "true",
		}); res.err != nil {
			t.Fatalf("forced seed submit failed: %v", res.err)
		}
		for _, force := range []string{"false", "true"} {
			if err := runGuard(storeDir, force); err == nil {
				t.Fatalf("guard (force=%s) allowed jobs.release despite existing -r101.json", force)
			}
		}

		// Use a fresh empty store so ordinary submission actually writes only the
		// primary manifest rather than being skipped by the pre-existing -r101.json.
		primaryStoreDir := t.TempDir()
		res := replayFullReleaseSubmit(t, stageAssetsStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:      primaryStoreDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "102",
			forceResubmit: "false",
		})
		if res.err != nil {
			t.Fatalf("primary seed submit failed: %v", res.err)
		}
		if res.outputs["submission_status"] != "submitted" {
			t.Fatalf("primary seed submission_status = %q, want submitted", res.outputs["submission_status"])
		}
		tagSum := sha256.Sum256([]byte("v0.2.0"))
		wantPrimaryManifest := fmt.Sprintf("manifest-%s-%s.json", hex.EncodeToString(tagSum[:])[:12], commitSHA[:12])
		if got := listStoreManifests(t, primaryStoreDir); !slices.Equal(got, []string{wantPrimaryManifest}) {
			t.Fatalf("primary seed manifests = %v, want exact single [%s]", got, wantPrimaryManifest)
		}
		for _, force := range []string{"false", "true"} {
			if err := runGuard(primaryStoreDir, force); err == nil {
				t.Fatalf("guard (force=%s) allowed jobs.release despite existing primary manifest", force)
			}
		}
	})

	t.Run("gcs_listing_rejects_missing_or_invalid_entry_names", func(t *testing.T) {
		t.Parallel()
		commitSHA := "0123456789abcdef0123456789abcdef01234567"
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)

		// Real empty array [] still clears preflight, dedup guard, and submit-exit-gate.
		cleanStore := t.TempDir()
		seedCompleteARVersion(t, cleanStore, "v0.2.0", wantVer, true)
		if pre := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: cleanStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "1201", forceResubmit: "false",
			dockerEnv: map[string]string{"EXIT_GATE_LIST_JSON": "[]"},
		}, false); pre.err != nil || pre.outputs["action"] != "full_release" {
			t.Fatalf("empty GCS listing [] failed preflight: err=%v outputs=%v", pre.err, pre.outputs)
		}
		if guard := runWorkflowBashScript(t, releaseDedupGuardStep.Run, exitGateReplayOpts{
			storeDir: cleanStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "1201", forceResubmit: "false",
			dockerEnv: map[string]string{"EXIT_GATE_LIST_JSON": "[]"},
		}, false); guard.err != nil {
			t.Fatalf("empty GCS listing [] failed release_dedup_guard: %v", guard.err)
		}
		if sub := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir: cleanStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "1201", forceResubmit: "false",
			action: "full_release", releaseStagingVersion: wantVer,
			dockerEnv: map[string]string{"EXIT_GATE_LIST_JSON": "[]"},
		}); sub.err != nil || sub.outputs["submission_status"] != "submitted" {
			t.Fatalf("empty GCS listing [] failed submit-exit-gate: err=%v outputs=%v", sub.err, sub.outputs)
		}

		for _, tc := range []struct {
			name string
			json string
		}{
			{"empty_object_entry", "[{}]"},
			{"empty_string_name", `[{"name":""}]`},
			{"null_name", `[{"name":null}]`},
			{"numeric_name", `[{"name":123}]`},
			{"null_entry", `[null]`},
			{"archived_unnamed_entry", `[{"noncurrent_time":"2026-01-01T00:00:00Z"}]`},
			{"archived_mixed_named_and_unnamed_entries", `[{"name":"manifest-ok.json","noncurrent_time":"2026-01-01T00:00:00Z"},{"noncurrent_time":"2026-01-02T00:00:00Z"}]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				badStore := t.TempDir()
				seedCompleteARVersion(t, badStore, "v0.2.0", wantVer, true)
				env := map[string]string{"EXIT_GATE_LIST_JSON": tc.json}
				if pre := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
					storeDir: badStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "1202", forceResubmit: "false",
					dockerEnv: env,
				}, false); pre.err == nil {
					t.Fatalf("preflight accepted malformed GCS listing %s: outputs=%v", tc.json, pre.outputs)
				}
				if guard := runWorkflowBashScript(t, releaseDedupGuardStep.Run, exitGateReplayOpts{
					storeDir: badStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "1202", forceResubmit: "false",
					dockerEnv: env,
				}, false); guard.err == nil {
					t.Fatalf("release_dedup_guard accepted malformed GCS listing %s", tc.json)
				}
				sub := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
					storeDir: badStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "1202", forceResubmit: "false",
					action: "full_release", releaseStagingVersion: wantVer,
					dockerEnv: env,
				})
				if sub.err == nil || len(listStoreManifests(t, badStore)) != 0 {
					t.Fatalf("submit-exit-gate accepted malformed GCS listing %s: err=%v manifests=%v", tc.json, sub.err, listStoreManifests(t, badStore))
				}
			})
		}
	})
}

type promoteLatestReplayOpts struct {
	localTags          []string
	annotatedTags      []string
	originTags         []string
	withdrawOriginTags []string
	retagOriginTag     string
	releaseTag         string
	commitSHA          string
	digest             string
	promoteEligible    string
	withOrigin         bool
	dockerEnv          map[string]string
}

type promoteLatestReplayResult struct {
	out         string
	dockerCalls [][]string
	cosignCalls [][]string
	curlCalls   [][]string
	ghCalls     [][]string
	err         error
}

func replayPromoteLatestFull(t *testing.T, script string, opts promoteLatestReplayOpts) promoteLatestReplayResult {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	originDir := filepath.Join(dir, "origin.git")
	seedDir := filepath.Join(dir, "seed")
	repoDir := filepath.Join(dir, "repo")
	for _, sub := range []string{binDir, originDir, seedDir} {
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFakeDockerAndCosign(t, binDir)
	dockerLogPath := filepath.Join(dir, "docker_calls")
	cosignLogPath := filepath.Join(dir, "cosign_calls")
	curlLogPath := filepath.Join(dir, "curl_calls")
	ghLogPath := filepath.Join(dir, "gh_calls")
	gitEnv := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	runGit := func(workDir string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := newBoundedCommand(ctx, "git", args...)
		cmd.Dir = workDir
		cmd.Env = gitEnv
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v: %s", args, workDir, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	if opts.withOrigin {
		runGit(originDir, "init", "--bare", "-b", "main")
		runGit(seedDir, "init", "-b", "main")
		runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "init")
		for _, tag := range opts.localTags {
			runGit(seedDir, "tag", tag)
		}
		for _, tag := range opts.annotatedTags {
			runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "tag", "-a", tag, "-m", "release "+tag)
		}
		runGit(seedDir, "remote", "add", "origin", originDir)
		runGit(seedDir, "push", "origin", "main", "--tags")
		runGit(dir, "clone", originDir, repoDir)
		// Mutate origin AFTER repoDir checked out, simulating stalled older releases,
		// withdrawn tags deleted from origin, or tags re-pointed to another commit.
		for _, tag := range opts.originTags {
			runGit(seedDir, "tag", tag)
		}
		if len(opts.originTags) > 0 {
			runGit(seedDir, "push", "origin", "--tags")
		}
		for _, tag := range opts.withdrawOriginTags {
			runGit(seedDir, "push", "origin", "--delete", tag)
		}
		if opts.retagOriginTag != "" {
			runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "moved")
			runGit(seedDir, "tag", "-f", opts.retagOriginTag)
			runGit(seedDir, "push", "--force", "origin", "refs/tags/"+opts.retagOriginTag)
		}
	} else {
		if err := os.Mkdir(repoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit(repoDir, "init", "-b", "main")
		runGit(repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "init")
		for _, tag := range opts.localTags {
			runGit(repoDir, "tag", tag)
		}
	}
	stageReleaseScripts(t, repoDir)

	commitSHA := opts.commitSHA
	if commitSHA == "" {
		commitSHA = runGit(repoDir, "rev-parse", "HEAD")
	}
	promoteEligible := opts.promoteEligible
	if promoteEligible == "" {
		promoteEligible = "true"
	}

	envMap := map[string]string{
		"PATH":                      binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"GIT_CONFIG_GLOBAL":         "/dev/null",
		"GIT_CONFIG_SYSTEM":         "/dev/null",
		"RELEASE_TAG":               opts.releaseTag,
		"COMMIT_SHA":                commitSHA,
		"DIGEST":                    opts.digest,
		"PROMOTE_ELIGIBLE":          promoteEligible,
		"GHCR_ACTOR":                "octocat",
		"GHCR_TOKEN":                "test-ghcr-token",
		"GH_TOKEN":                  "test-gh-token",
		"GITHUB_REPOSITORY":         "GoogleCloudPlatform/BQ-OTEL-Exporter",
		"FAKE_DOCKER_LOG":           dockerLogPath,
		"FAKE_COSIGN_LOG":           cosignLogPath,
		"FAKE_CURL_LOG":             curlLogPath,
		"FAKE_GH_LOG":               ghLogPath,
		"FAKE_ORIGIN_DIR":           originDir,
		"FAKE_DOCKER_DIGEST":        opts.digest,
		"FAKE_DOCKER_RAW_JSON":      releaseIndex(t),
		"FAKE_DOCKER_AMD64_DIGEST":  releaseChildDigests["linux/amd64"],
		"FAKE_DOCKER_ARM64_DIGEST":  releaseChildDigests["linux/arm64"],
		"FAKE_DOCKER_AMD64_COMMIT":  commitSHA,
		"FAKE_DOCKER_ARM64_COMMIT":  commitSHA,
		"FAKE_DOCKER_AMD64_VERSION": strings.TrimPrefix(opts.releaseTag, "v"),
		"FAKE_DOCKER_ARM64_VERSION": strings.TrimPrefix(opts.releaseTag, "v"),
		"FAKE_OCI_DEFAULT_CODE":     "404",
		"FAKE_OCI_DEFAULT_DIGEST":   "",
		"FAKE_OCI_DEFAULT_BODY":     `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`,
	}
	for k, v := range opts.dockerEnv {
		envMap[k] = v
	}
	extraEnv := make([]string, 0, len(envMap))
	for _, k := range slices.Sorted(maps.Keys(envMap)) {
		extraEnv = append(extraEnv, k+"="+envMap[k])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script)
	cmd.Dir = repoDir
	cmd.Env = cleanBashEnv(extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		failIfBoundedCommandTimedOut(ctx, t, "promote-latest script", err, out)
	}
	return promoteLatestReplayResult{
		out:         string(out),
		dockerCalls: readTabLog(t, dockerLogPath),
		cosignCalls: readTabLog(t, cosignLogPath),
		curlCalls:   readTabLog(t, curlLogPath),
		ghCalls:     readTabLog(t, ghLogPath),
		err:         err,
	}
}

func replayPromoteLatest(t *testing.T, script string, opts promoteLatestReplayOpts) (string, [][]string, [][]string, error) {
	t.Helper()
	res := replayPromoteLatestFull(t, script, opts)
	return res.out, res.dockerCalls, res.cosignCalls, res.err
}

func dockerCreateCalls(calls [][]string) [][]string {
	var created [][]string
	for _, args := range calls {
		if len(args) >= 3 && args[0] == "buildx" && args[1] == "imagetools" && args[2] == "create" {
			created = append(created, args)
		}
	}
	return created
}

func TestReleasePromoteLatestStep(t *testing.T) {
	step := findPromoteLatestStep(t)
	validDigest := "sha256:" + strings.Repeat("e", 64)
	amd64Digest := releaseChildDigests["linux/amd64"]
	arm64Digest := releaseChildDigests["linux/arm64"]

	wantCreateCalls := [][]string{
		{"buildx", "imagetools", "create", "-t", releaseImage + ":latest", releaseImage + "@" + validDigest},
		{"buildx", "imagetools", "create", "--prefer-index=false", "-t", releaseImage + ":latest-amd64", releaseImage + "@" + amd64Digest},
		{"buildx", "imagetools", "create", "--prefer-index=false", "-t", releaseImage + ":latest-arm64", releaseImage + "@" + arm64Digest},
	}

	t.Run("promotes_newest_stable_all_three_aliases_after_cosign_verify", func(t *testing.T) {
		out, dockerCalls, cosignCalls, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.1.0", "v0.2.0", "v0.3.0", "v0.4.0-rc.1"},
			releaseTag: "v0.3.0",
			digest:     validDigest,
			withOrigin: true,
		})
		if err != nil {
			t.Fatalf("promote_latest failed: %v\n%s", err, out)
		}
		if len(cosignCalls) != 1 || cosignCalls[0][0] != "verify" {
			t.Fatalf("expected 1 cosign verify before promotion, got %q", cosignCalls)
		}
		created := dockerCreateCalls(dockerCalls)
		if !slices.EqualFunc(created, wantCreateCalls, slices.Equal[[]string]) {
			t.Fatalf("docker create calls = %q, want %q", created, wantCreateCalls)
		}
	})

	t.Run("stalled_older_release_refreshes_remote_tags_and_skips", func(t *testing.T) {
		out, dockerCalls, cosignCalls, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.2.0"},
			originTags: []string{"v0.3.0"},
			releaseTag: "v0.2.0",
			digest:     validDigest,
			withOrigin: true,
		})
		if err != nil {
			t.Fatalf("older release returned non-zero: %v\n%s", err, out)
		}
		if len(dockerCreateCalls(dockerCalls)) != 0 || len(cosignCalls) != 0 {
			t.Fatalf("stalled older release promoted despite newer origin tag: docker=%q cosign=%q", dockerCalls, cosignCalls)
		}
		if !strings.Contains(out, "v0.3.0") {
			t.Errorf("expected skip message mentioning highest tag v0.3.0, got: %s", out)
		}
	})

	t.Run("ignores_leading_zero_decoy_and_skips_leading_zero_release_tag", func(t *testing.T) {
		out, dockerCalls, _, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v1.0.0", "v02.0.0"},
			releaseTag: "v1.0.0",
			digest:     validDigest,
			withOrigin: true,
		})
		if err != nil {
			t.Fatalf("v1.0.0 with leading-zero decoy failed: %v\n%s", err, out)
		}
		if created := dockerCreateCalls(dockerCalls); !slices.EqualFunc(created, wantCreateCalls, slices.Equal[[]string]) {
			t.Fatalf("leading-zero decoy suppressed v1.0.0 promotion: created=%q", created)
		}

		outZero, callsZero, _, errZero := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v01.0.0"},
			releaseTag: "v01.0.0",
			digest:     validDigest,
			withOrigin: true,
		})
		if errZero != nil || len(dockerCreateCalls(callsZero)) != 0 {
			t.Fatalf("leading-zero RELEASE_TAG should skip without invoking docker: err=%v calls=%q out=%s", errZero, callsZero, outZero)
		}
	})

	t.Run("arbitrary_precision_semver_beyond_uint64", func(t *testing.T) {
		smaller := "v99999999999999999999999999.0.0"
		larger := "v100000000000000000000000000.0.0"
		outSmall, callsSmall, _, errSmall := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{smaller, larger},
			releaseTag: smaller,
			digest:     validDigest,
			withOrigin: true,
		})
		if errSmall != nil || len(dockerCreateCalls(callsSmall)) != 0 {
			t.Fatalf("smaller >64-bit tag should skip: err=%v calls=%q out=%s", errSmall, callsSmall, outSmall)
		}
		outLarge, callsLarge, _, errLarge := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{smaller, larger},
			releaseTag: larger,
			digest:     validDigest,
			withOrigin: true,
		})
		if errLarge != nil || len(dockerCreateCalls(callsLarge)) != 3 {
			t.Fatalf("larger >64-bit tag should promote all 3 aliases: err=%v calls=%q out=%s", errLarge, callsLarge, outLarge)
		}
	})

	t.Run("numeric_semver_v0_10_0_beats_v0_9_0", func(t *testing.T) {
		outOlder, callsOlder, _, errOlder := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.9.0", "v0.10.0"},
			releaseTag: "v0.9.0",
			digest:     validDigest,
			withOrigin: true,
		})
		if errOlder != nil || len(dockerCreateCalls(callsOlder)) != 0 {
			t.Fatalf("v0.9.0 should skip: err=%v calls=%q out=%s", errOlder, callsOlder, outOlder)
		}
		outNewer, callsNewer, _, errNewer := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.9.0", "v0.10.0"},
			releaseTag: "v0.10.0",
			digest:     validDigest,
			withOrigin: true,
		})
		if errNewer != nil || len(dockerCreateCalls(callsNewer)) != 3 {
			t.Fatalf("v0.10.0 should promote all 3 aliases: err=%v calls=%q out=%s", errNewer, callsNewer, outNewer)
		}
	})

	t.Run("skips_prerelease_tag", func(t *testing.T) {
		out, calls, _, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0", "v0.4.0-rc.1"},
			releaseTag: "v0.4.0-rc.1",
			digest:     validDigest,
			withOrigin: true,
		})
		if err != nil {
			t.Fatalf("prerelease tag returned non-zero: %v\n%s", err, out)
		}
		if len(calls) != 0 {
			t.Fatalf("docker invoked for prerelease tag: %q", calls)
		}
		if !strings.Contains(out, "not a canonical stable") {
			t.Errorf("expected skip reason for prerelease, got: %s", out)
		}
	})

	t.Run("rejects_invalid_digest", func(t *testing.T) {
		_, calls, cosignCalls, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     "sha256:bad",
			withOrigin: true,
		})
		if err == nil {
			t.Fatal("accepted invalid digest")
		}
		if len(calls) != 0 || len(cosignCalls) != 0 {
			t.Fatalf("invoked docker/cosign on invalid digest: docker=%q cosign=%q", calls, cosignCalls)
		}
	})

	t.Run("fails_closed_when_cosign_verify_fails", func(t *testing.T) {
		_, calls, _, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     validDigest,
			withOrigin: true,
			dockerEnv:  map[string]string{"FAKE_COSIGN_FAIL": "1"},
		})
		if err == nil {
			t.Fatal("promoted despite failed cosign verify")
		}
		if len(dockerCreateCalls(calls)) != 0 {
			t.Fatalf("docker create invoked despite failed cosign verify: %q", calls)
		}
	})

	t.Run("fails_closed_when_platform_missing", func(t *testing.T) {
		_, calls, _, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     validDigest,
			withOrigin: true,
			dockerEnv: map[string]string{
				"FAKE_DOCKER_RAW_JSON": strings.ReplaceAll(releaseIndex(t), `"architecture":"arm64"`, `"architecture":"s390x"`),
			},
		})
		if err == nil {
			t.Fatal("promoted despite missing arm64 child manifest")
		}
		if len(dockerCreateCalls(calls)) != 0 {
			t.Fatalf("docker create invoked despite missing platform: %q", calls)
		}
	})

	t.Run("fails_closed_when_git_fetch_fails", func(t *testing.T) {
		_, calls, cosignCalls, err := replayPromoteLatest(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     validDigest,
			withOrigin: false,
		})
		if err == nil {
			t.Fatal("accepted missing origin remote without failing closed")
		}
		if len(dockerCreateCalls(calls)) != 0 || len(cosignCalls) != 0 {
			t.Fatalf("promoted when git fetch failed: docker=%q cosign=%q", calls, cosignCalls)
		}
	})

	t.Run("skip_duplicate_recovers_missing_and_stale_aliases_for_highest_stable_tag", func(t *testing.T) {
		staleDigest := "sha256:" + strings.Repeat("f", 64)
		routes := strings.Join([]string{
			"0.3.0|200|" + validDigest + "|",
			"latest|200|" + validDigest + "|",
			"latest-amd64|404||" + `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`,
			"latest-arm64|200|" + staleDigest + "|",
		}, "\n")
		res := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.2.0", "v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     "",
			withOrigin: true,
			dockerEnv: map[string]string{
				"FAKE_OCI_ROUTES": routes,
			},
		})
		if res.err != nil {
			t.Fatalf("skip_duplicate alias reconciliation failed: %v\n%s", res.err, res.out)
		}
		if len(res.cosignCalls) != 1 || res.cosignCalls[0][0] != "verify" {
			t.Fatalf("expected 1 cosign verify, got %q", res.cosignCalls)
		}
		if len(res.ghCalls) != 1 || res.ghCalls[0][0] != "attestation" || res.ghCalls[0][1] != "verify" || !slices.Contains(res.ghCalls[0], "--source-digest") {
			t.Fatalf("expected 1 gh attestation verify with --source-digest, got %q", res.ghCalls)
		}
		wantCreated := [][]string{
			{"buildx", "imagetools", "create", "--prefer-index=false", "-t", releaseImage + ":latest-amd64", releaseImage + "@" + amd64Digest},
			{"buildx", "imagetools", "create", "--prefer-index=false", "-t", releaseImage + ":latest-arm64", releaseImage + "@" + arm64Digest},
		}
		if created := dockerCreateCalls(res.dockerCalls); !slices.EqualFunc(created, wantCreated, slices.Equal[[]string]) {
			t.Fatalf("reconciled aliases = %q, want ONLY missing/stale [latest-amd64, latest-arm64]: %q", created, wantCreated)
		}
	})

	t.Run("skip_duplicate_older_tag_exits_zero_without_ghcr_calls", func(t *testing.T) {
		res := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.2.0"},
			originTags: []string{"v0.3.0"},
			releaseTag: "v0.2.0",
			digest:     "",
			withOrigin: true,
		})
		if res.err != nil {
			t.Fatalf("older skip_duplicate failed: %v\n%s", res.err, res.out)
		}
		if len(res.curlCalls) != 0 || len(res.dockerCalls) != 0 || len(res.cosignCalls) != 0 || len(res.ghCalls) != 0 {
			t.Fatalf("older skip_duplicate touched GHCR/cosign/gh: curl=%q docker=%q cosign=%q gh=%q", res.curlCalls, res.dockerCalls, res.cosignCalls, res.ghCalls)
		}
	})

	t.Run("skip_duplicate_fails_closed_when_highest_tag_absent_in_ghcr", func(t *testing.T) {
		res := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     "",
			withOrigin: true,
		})
		if res.err == nil {
			t.Fatalf("skip_duplicate succeeded despite missing :0.3.0 in GHCR:\n%s", res.out)
		}
	})

	t.Run("fails_closed_on_attestation_version_label_or_alias_probe_error", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			dockerEnv map[string]string
		}{
			{
				name:      "gh_attestation_verify_fails",
				dockerEnv: map[string]string{"FAKE_GH_ATTESTATION_FAIL": "1"},
			},
			{
				name:      "gh_attestation_missing_must_still_fail_closed_in_promote_latest",
				dockerEnv: map[string]string{"FAKE_GH_ATTESTATION_FAIL": "missing", "FAKE_OCI_REFERRERS_BODY": `{"schemaVersion":2,"manifests":[]}`},
			},
			{
				name:      "child_version_label_mismatch",
				dockerEnv: map[string]string{"FAKE_DOCKER_ARM64_VERSION": "0.3.0-rc.1"},
			},
			{
				name: "alias_probe_http_500_containing_404",
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE": "500",
					"FAKE_OCI_DEFAULT_BODY": "error 404 manifest unknown",
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
					localTags:  []string{"v0.3.0"},
					releaseTag: "v0.3.0",
					digest:     validDigest,
					withOrigin: true,
					dockerEnv:  tc.dockerEnv,
				})
				if res.err == nil {
					t.Fatalf("promote_latest failed open for %s:\n%s", tc.name, res.out)
				}
				if len(dockerCreateCalls(res.dockerCalls)) != 0 {
					t.Fatalf("promote_latest created aliases despite failure %s: %q", tc.name, res.dockerCalls)
				}
			})
		}
	})

	t.Run("promotes_annotated_stable_tag_via_peeled_commit_and_rejects_withdrawn_or_moved_tag", func(t *testing.T) {
		resAnnotated := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			annotatedTags: []string{"v0.3.0"},
			localTags:     []string{"v0.2.0"},
			releaseTag:    "v0.3.0",
			digest:        validDigest,
			withOrigin:    true,
		})
		if resAnnotated.err != nil {
			t.Fatalf("annotated tag promotion failed: %v\n%s", resAnnotated.err, resAnnotated.out)
		}
		if created := dockerCreateCalls(resAnnotated.dockerCalls); !slices.EqualFunc(created, wantCreateCalls, slices.Equal[[]string]) {
			t.Fatalf("annotated tag created = %q, want %q", created, wantCreateCalls)
		}

		resWithdrawn := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:          []string{"v0.2.0", "v0.3.0"},
			withdrawOriginTags: []string{"v0.3.0"},
			releaseTag:         "v0.3.0",
			digest:             validDigest,
			withOrigin:         true,
		})
		if resWithdrawn.err == nil {
			t.Fatalf("withdrawn tag on origin was promoted:\n%s", resWithdrawn.out)
		}
		if len(dockerCreateCalls(resWithdrawn.dockerCalls)) != 0 || len(resWithdrawn.cosignCalls) != 0 {
			t.Fatalf("withdrawn tag invoked cosign/docker create: docker=%q cosign=%q", resWithdrawn.dockerCalls, resWithdrawn.cosignCalls)
		}

		resRetagged := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:      []string{"v0.2.0", "v0.3.0"},
			retagOriginTag: "v0.3.0",
			releaseTag:     "v0.3.0",
			digest:         validDigest,
			withOrigin:     true,
		})
		if resRetagged.err == nil {
			t.Fatalf("retagged tag on origin pointing to different commit was promoted:\n%s", resRetagged.out)
		}
		if len(dockerCreateCalls(resRetagged.dockerCalls)) != 0 || len(resRetagged.cosignCalls) != 0 {
			t.Fatalf("retagged tag invoked cosign/docker create: docker=%q cosign=%q", resRetagged.dockerCalls, resRetagged.cosignCalls)
		}
	})

	t.Run("skips_promotion_when_promote_eligible_false", func(t *testing.T) {
		res := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:       []string{"v0.3.0"},
			releaseTag:      "v0.3.0",
			digest:          validDigest,
			promoteEligible: "false",
			withOrigin:      true,
		})
		if res.err != nil {
			t.Fatalf("promote_eligible=false failed: %v\n%s", res.err, res.out)
		}
		if len(res.dockerCalls) != 0 || len(res.cosignCalls) != 0 || len(res.ghCalls) != 0 || len(res.curlCalls) != 0 {
			t.Fatalf("promote_eligible=false touched GHCR/cosign/gh: docker=%q cosign=%q gh=%q curl=%q", res.dockerCalls, res.cosignCalls, res.ghCalls, res.curlCalls)
		}
	})

	t.Run("catches_tag_withdrawn_midflight_between_cosign_verify_and_alias_create", func(t *testing.T) {
		res := replayPromoteLatestFull(t, step.Run, promoteLatestReplayOpts{
			localTags:  []string{"v0.3.0"},
			releaseTag: "v0.3.0",
			digest:     validDigest,
			withOrigin: true,
			dockerEnv: map[string]string{
				"FAKE_COSIGN_WITHDRAW_TAG": "v0.3.0",
			},
		})
		if res.err == nil {
			t.Fatalf("promoted tag withdrawn midflight after cosign verify:\n%s", res.out)
		}
		if len(res.cosignCalls) != 1 {
			t.Fatalf("expected initial check to pass and reach cosign verify (1 call), got %q", res.cosignCalls)
		}
		if len(dockerCreateCalls(res.dockerCalls)) != 0 {
			t.Fatalf("created aliases despite midflight tag withdrawal: %q", res.dockerCalls)
		}
	})
}
