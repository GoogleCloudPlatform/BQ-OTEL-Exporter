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
		name        string
		descriptors []map[string]any
		extra       []map[string]any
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
						"vnd.docker.reference.type":   "attestation-manifest",
						"vnd.docker.reference.digest": releaseChildDigests["linux/amd64"],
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
						"vnd.docker.reference.type":   "attestation-manifest",
						"vnd.docker.reference.digest": releaseChildDigests["linux/arm64"],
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
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    "sha256:" + strings.Repeat("4", 64),
					"platform":  map[string]string{"os": "unknown", "architecture": "unknown"},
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
		{
			name: "arm64_v8_variant_and_docker_manifest_v2",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]string{"os": "linux", "architecture": "arm64", "variant": "v8"},
				},
				{
					"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := tc.descriptors
			if len(base) == 0 {
				base = standardReleasePlatformDescriptors()
			}
			descriptors := slices.Concat(base, tc.extra)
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
			"vnd.docker.reference.type":   "attestation-manifest",
			"vnd.docker.reference.digest": releaseChildDigests["linux/amd64"],
		},
	}
	validRawIndex := buildOCIImageIndex(t, standardReleasePlatformDescriptors()...)

	cases := []struct {
		name        string
		useRawIndex bool
		rawIndex    string
		descriptors []map[string]any
	}{
		{
			name:        "missing_manifests_array",
			useRawIndex: true,
			rawIndex:    `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":null}`,
		},
		{
			name:        "empty_raw_index_input",
			useRawIndex: true,
			rawIndex:    "",
		},
		{
			name:        "concatenated_multi_json_stream",
			useRawIndex: true,
			rawIndex:    validRawIndex + "\n" + validRawIndex,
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
			name: "platformless_artifactType_trailing_whitespace",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.example+json trailing",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_extra_slash",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.example+json/extra",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_trailing_newline",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.example+json\n",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_embedded_newline",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.example+json\nextra",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_oci_image_config",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.oci.image.config.v1+json",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_docker_image_config",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.docker.container.image.v1+json",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_oci_image_manifest",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.oci.image.manifest.v1+json",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_oci_image_index",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.oci.image.index.v1+json",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_docker_manifest_v2",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.docker.distribution.manifest.v2+json",
				"digest":       "sha256:" + strings.Repeat("5", 64),
			}),
		},
		{
			name: "platformless_artifactType_docker_manifest_list_v2",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.docker.distribution.manifest.list.v2+json",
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
		{
			name: "bogus_reference_type_alone",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType": "application/vnd.oci.image.manifest.v1+json",
				"digest":    "sha256:" + strings.Repeat("2", 64),
				"annotations": map[string]string{
					"vnd.docker.reference.type":   "other-ref",
					"vnd.docker.reference.digest": releaseChildDigests["linux/amd64"],
				},
			}),
		},
		{
			name: "bogus_reference_type_with_valid_artifactType",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("2", 64),
				"annotations": map[string]string{
					"vnd.docker.reference.type":   "other-ref",
					"vnd.docker.reference.digest": releaseChildDigests["linux/amd64"],
				},
			}),
		},
		{
			name: "attestation_manifest_missing_reference_digest",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("2", 64),
				"annotations": map[string]string{
					"vnd.docker.reference.type": "attestation-manifest",
				},
			}),
		},
		{
			name: "attestation_manifest_dangling_reference_digest",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("2", 64),
				"annotations": map[string]string{
					"vnd.docker.reference.type":   "attestation-manifest",
					"vnd.docker.reference.digest": "sha256:" + strings.Repeat("9", 64),
				},
			}),
		},
		{
			name: "skipped_non_artifact_media_type",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.example.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("3", 64),
			}),
		},
		{
			name: "skipped_invalid_digest",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType": "application/vnd.oci.image.manifest.v1+json",
				"digest":    "sha256:bad",
				"platform":  map[string]string{"os": "unknown", "architecture": "unknown"},
			}),
		},
		{
			name: "skipped_non_string_annotation_value",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("3", 64),
				"annotations":  map[string]any{"custom": 123},
			}),
		},
		{
			name: "explicit_null_platform_with_valid_artifactType",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType":    "application/vnd.oci.image.manifest.v1+json",
				"artifactType": "application/vnd.in-toto+json",
				"digest":       "sha256:" + strings.Repeat("3", 64),
				"platform":     nil,
			}),
		},
		{
			name: "unknown_os_without_architecture",
			descriptors: append(standardReleasePlatformDescriptors(), map[string]any{
				"mediaType": "application/vnd.oci.image.manifest.v1+json",
				"digest":    "sha256:" + strings.Repeat("5", 64),
				"platform":  map[string]string{"os": "unknown"},
			}),
		},
		{
			name: "platform_bearing_amd64_artifactType",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]string{"os": "linux", "architecture": "arm64"},
				},
				{
					"mediaType":    "application/vnd.oci.image.manifest.v1+json",
					"artifactType": "application/vnd.in-toto+json",
					"digest":       releaseChildDigests["linux/amd64"],
					"platform":     map[string]string{"os": "linux", "architecture": "amd64"},
				},
			},
		},
		{
			name: "platform_bearing_amd64_artifact_media_type",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]string{"os": "linux", "architecture": "arm64"},
				},
				{
					"mediaType": "application/vnd.oci.artifact.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
			},
		},
		{
			name: "platform_bearing_amd64_reference_type_annotation",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]string{"os": "linux", "architecture": "arm64"},
				},
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
					"annotations": map[string]string{
						"vnd.docker.reference.type":   "attestation-manifest",
						"vnd.docker.reference.digest": releaseChildDigests["linux/arm64"],
					},
				},
			},
		},
		{
			name: "incompatible_amd64_variant",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]string{"os": "linux", "architecture": "arm64"},
				},
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64", "variant": "v4"},
				},
			},
		},
		{
			name: "incompatible_arm64_variant_v7",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]string{"os": "linux", "architecture": "arm64", "variant": "v7"},
				},
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
			},
		},
		{
			name: "non_string_arm64_variant",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/arm64"],
					"platform":  map[string]any{"os": "linux", "architecture": "arm64", "variant": 8},
				},
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
			},
		},
		{
			name: "kept_invalid_sha256_digest",
			descriptors: []map[string]any{
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    "sha256:bad",
					"platform":  map[string]string{"os": "linux", "architecture": "arm64"},
				},
				{
					"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest":    releaseChildDigests["linux/amd64"],
					"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rawIndex := tc.rawIndex
			if !tc.useRawIndex {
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
