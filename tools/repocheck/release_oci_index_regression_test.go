// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func buildOCIImageIndex(t *testing.T, descriptors ...map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests":     descriptors,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func standardReleasePlatformDescriptors() []map[string]any {
	return []map[string]any{
		{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    releaseChildDigests["linux/arm64"],
			"platform":  map[string]string{"os": "linux", "architecture": "arm64"},
		},
		{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    releaseChildDigests["linux/amd64"],
			"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
		},
	}
}

func TestReleaseOCIIndexAcceptsAttestationAndArtifactDescriptors(t *testing.T) {
	reconcileStep := findReleaseStep(t, "reconcile_container")
	promoteStep := findPromoteLatestStep(t)

	const commitSHA = "0123456789abcdef0123456789abcdef01234567"
	wantDigest := "sha256:" + strings.Repeat("e", 64)
	wantCreateCalls := [][]string{
		{"buildx", "imagetools", "create", "-t", releaseImage + ":latest", releaseImage + "@" + wantDigest},
		{"buildx", "imagetools", "create", "--prefer-index=false", "-t", releaseImage + ":latest-amd64", releaseImage + "@" + releaseChildDigests["linux/amd64"]},
		{"buildx", "imagetools", "create", "--prefer-index=false", "-t", releaseImage + ":latest-arm64", releaseImage + "@" + releaseChildDigests["linux/arm64"]},
	}

	cases := []struct {
		name  string
		extra []map[string]any
	}{
		{
			name: "platformless_oci_11_attestation_with_artifactType_and_annotation",
			extra: []map[string]any{
				{
					"mediaType":    "application/vnd.oci.image.manifest.v1+json",
					"artifactType": "application/vnd.in-toto+json",
					"digest":       "sha256:" + strings.Repeat("1", 64),
					"size":         512,
					"annotations": map[string]string{
						"vnd.docker.reference.type": "attestation-manifest",
					},
				},
			},
		},
		{
			name: "platformless_attestation_annotation_only",
			extra: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    "sha256:" + strings.Repeat("2", 64),
					"annotations": map[string]string{
						"vnd.docker.reference.type": "attestation-manifest",
					},
				},
			},
		},
		{
			name: "platformless_oci_11_artifactType_only",
			extra: []map[string]any{
				{
					"mediaType":    "application/vnd.oci.image.manifest.v1+json",
					"artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json",
					"digest":       "sha256:" + strings.Repeat("3", 64),
				},
			},
		},
		{
			name: "mixed_buildx_unknown_and_oci_oras_artifacts",
			extra: []map[string]any{
				{
					"digest":   "sha256:" + strings.Repeat("4", 64),
					"platform": map[string]string{"os": "unknown", "architecture": "unknown"},
				},
				{
					"digest":   "sha256:" + strings.Repeat("5", 64),
					"platform": map[string]string{"os": "unknown"},
				},
				{
					"mediaType": "application/vnd.oci.artifact.manifest.v1+json",
					"digest":    "sha256:" + strings.Repeat("6", 64),
				},
				{
					"mediaType": "application/vnd.cncf.oras.artifact.manifest.v1+json",
					"digest":    "sha256:" + strings.Repeat("7", 64),
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			descriptors := append(standardReleasePlatformDescriptors(), tc.extra...)
			rawIndex := buildOCIImageIndex(t, descriptors...)

			rec := runWorkflowBashScript(t, reconcileStep.Run, exitGateReplayOpts{
				tag:       "v0.3.0",
				commitSHA: commitSHA,
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":       "200",
					"FAKE_OCI_DEFAULT_DIGEST":     wantDigest,
					"FAKE_OCI_DIGEST_HEADER_NAME": "docker-content-digest",
					"FAKE_DOCKER_RAW_JSON":        rawIndex,
				},
			}, false)
			if rec.err != nil || rec.outputs["container_exists"] != "true" || rec.outputs["digest"] != wantDigest {
				t.Fatalf("reconcile_container(%s) = (err=%v, outputs=%v), want container_exists=true digest=%s", tc.name, rec.err, rec.outputs, wantDigest)
			}

			out, dockerCalls, _, err := replayPromoteLatest(t, promoteStep.Run, promoteLatestReplayOpts{
				localTags:  []string{"v0.3.0"},
				releaseTag: "v0.3.0",
				digest:     wantDigest,
				withOrigin: true,
				dockerEnv: map[string]string{
					"FAKE_DOCKER_RAW_JSON": rawIndex,
				},
			})
			if err != nil {
				t.Fatalf("promote_latest(%s) failed: %v\n%s", tc.name, err, out)
			}
			if created := dockerCreateCalls(dockerCalls); !slices.EqualFunc(created, wantCreateCalls, slices.Equal[[]string]) {
				t.Fatalf("promote_latest(%s) docker create calls = %q, want %q", tc.name, created, wantCreateCalls)
			}
		})
	}
}

func TestReleaseOCIIndexRejectsMalformedOrUnexpectedDescriptors(t *testing.T) {
	reconcileStep := findReleaseStep(t, "reconcile_container")
	promoteStep := findPromoteLatestStep(t)

	const commitSHA = "0123456789abcdef0123456789abcdef01234567"
	const wantErrSubstr = "expected one image each for linux/amd64 and linux/arm64"
	wantDigest := "sha256:" + strings.Repeat("e", 64)

	validAttestation := map[string]any{
		"mediaType":    "application/vnd.oci.image.manifest.v1+json",
		"artifactType": "application/vnd.in-toto+json",
		"digest":       "sha256:" + strings.Repeat("1", 64),
		"annotations": map[string]string{
			"vnd.docker.reference.type": "attestation-manifest",
		},
	}

	cases := []struct {
		name        string
		rawIndex    string
		descriptors []map[string]any
	}{
		{
			name:     "missing_manifests_array",
			rawIndex: `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":null}`,
		},
		{
			name: "malformed_platformless_non_attestation_manifest",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType": "application/vnd.oci.image.manifest.v1+json",
				"digest":    "sha256:" + strings.Repeat("8", 64),
			}),
		},
		{
			name: "platformless_empty_artifactType",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "",
				"digest":       "sha256:" + strings.Repeat("9", 64),
			}),
		},
		{
			name: "platformless_whitespace_artifactType",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "   ",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "spoofed_partial_unknown_platform",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"digest":   "sha256:" + strings.Repeat("f", 64),
				"platform": map[string]string{"os": "unknown", "architecture": "amd64"},
			}),
		},
		{
			name: "empty_platform_object_even_with_artifactType",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("7", 64),
				"platform":     map[string]string{},
			}),
		},
		{
			name: "unexpected_extra_platform_with_artifactType",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("6", 64),
				"platform":     map[string]string{"os": "linux", "architecture": "386"},
			}),
		},
		{
			name: "missing_arm64_with_valid_attestation",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
				validAttestation,
			},
		},
		{
			name: "duplicate_amd64_with_valid_attestation",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
				validAttestation,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rawIndex := tc.rawIndex
			if rawIndex == "" {
				rawIndex = buildOCIImageIndex(t, tc.descriptors...)
			}

			rec := runWorkflowBashScript(t, reconcileStep.Run, exitGateReplayOpts{
				tag:       "v0.3.0",
				commitSHA: commitSHA,
				dockerEnv: map[string]string{
					"FAKE_OCI_DEFAULT_CODE":       "200",
					"FAKE_OCI_DEFAULT_DIGEST":     wantDigest,
					"FAKE_OCI_DIGEST_HEADER_NAME": "docker-content-digest",
					"FAKE_DOCKER_RAW_JSON":        rawIndex,
				},
			}, false)
			if rec.err == nil {
				t.Fatalf("reconcile_container(%s) unexpectedly succeeded: outputs=%v", tc.name, rec.outputs)
			}
			if !strings.Contains(rec.err.Error(), wantErrSubstr) {
				t.Fatalf("reconcile_container(%s) err = %v, want substring %q", tc.name, rec.err, wantErrSubstr)
			}
			if rec.outputs["container_exists"] != "" {
				t.Fatalf("reconcile_container(%s) emitted container_exists=%q on failure", tc.name, rec.outputs["container_exists"])
			}

			out, dockerCalls, _, err := replayPromoteLatest(t, promoteStep.Run, promoteLatestReplayOpts{
				localTags:  []string{"v0.3.0"},
				releaseTag: "v0.3.0",
				digest:     wantDigest,
				withOrigin: true,
				dockerEnv: map[string]string{
					"FAKE_DOCKER_RAW_JSON": rawIndex,
				},
			})
			if err == nil {
				t.Fatalf("promote_latest(%s) unexpectedly succeeded:\n%s", tc.name, out)
			}
			if !strings.Contains(out, wantErrSubstr) {
				t.Fatalf("promote_latest(%s) output missing %q:\n%s", tc.name, wantErrSubstr, out)
			}
			if created := dockerCreateCalls(dockerCalls); len(created) != 0 {
				t.Fatalf("promote_latest(%s) created tags despite invalid index: %q", tc.name, created)
			}
		})
	}
}
