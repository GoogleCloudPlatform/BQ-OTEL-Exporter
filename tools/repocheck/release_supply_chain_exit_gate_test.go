// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type exitGateReplayOpts struct {
	storeDir              string
	tag                   string
	commitSHA             string
	runID                 string
	forceResubmit         string
	action                string
	releaseStagingVersion string
	preflightStagingVer   string
	priorStagingVersion   string
	omitArchive           string
	extraDistFiles        []string
	extraChecksum         string
	omitChecksumLine      string
	malformDigestFor      string
	tamperFile            string
	emptySig              bool
	includeChangelog      bool
	existingManifest      string
	existingJSON          string
	listError             bool
	catError              bool
	arListError           bool
	arDeleteError         bool
	arDownloadError       bool
	withOrigin            bool
	annotatedTag          bool
	retagOrigin           bool
	withdrawOriginTag     bool
	dockerEnv             map[string]string
	extraBins             map[string]string
}

type exitGateReplayResult struct {
	err         error
	combinedOut string
	commands    []string
	dockerCalls [][]string
	cosignCalls [][]string
	curlCalls   [][]string
	ghCalls     [][]string
	stagedFiles []string
	manifest    map[string]any
	outputs     map[string]string
	summary     string
}

func extractGitHubErrorLines(output string) []string {
	var lines []string
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if strings.HasPrefix(line, "::error::") {
			lines = append(lines, line)
		}
	}
	return lines
}

func exactErrorLineRegexp(line string) *regexp.Regexp {
	return regexp.MustCompile("^" + regexp.QuoteMeta(line) + "$")
}

func matchGitHubErrorLines(output string, wantPattern *regexp.Regexp) (bool, []string) {
	errLines := extractGitHubErrorLines(output)
	if wantPattern == nil || len(errLines) != 1 {
		return false, errLines
	}
	return wantPattern.MatchString(errLines[0]), errLines
}

func TestGitHubErrorLineMatchingPrecision(t *testing.T) {
	wantMsg := "Malformed HTTP response headers while checking OCI-Filters-Applied for 'sha256:" + strings.Repeat("a", 64) + "'."
	wantPat := exactErrorLineRegexp("::error::" + wantMsg)

	if ok, _ := matchGitHubErrorLines("::error::"+wantMsg, wantPat); !ok {
		t.Fatalf("exact ::error:: line unexpectedly failed to match %s", wantPat)
	}
	for _, tc := range []struct {
		name string
		out  string
	}{
		{name: "notice_only", out: "::notice::" + wantMsg},
		{name: "plain_stderr_without_prefix", out: "stderr: " + wantMsg},
		{name: "error_mismatch_with_matching_notice", out: "::error::Different error\n::notice::" + wantMsg},
		{name: "error_with_suffix", out: "::error::" + wantMsg + " extra"},
		{name: "error_with_prefix", out: "prefix ::error::" + wantMsg},
		{name: "multiple_error_lines", out: "::error::" + wantMsg + "\n::error::unexpected second error"},
		{name: "empty_output", out: ""},
	} {
		if ok, errLines := matchGitHubErrorLines(tc.out, wantPat); ok {
			t.Fatalf("%s falsely satisfied ::error:: matcher (errLines=%q, out=%q)", tc.name, errLines, tc.out)
		}
	}
}

const gcpFakeGcloudStub = `#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$EXIT_GATE_TEST_DIR/gcloud.log"
bucket_prefix="gs://oss-exit-gate-prod-projects-bucket/"
gcs_root="$EXIT_GATE_STORE_DIR/gcs"
ar_root="$EXIT_GATE_STORE_DIR/ar"
	gcs_noncurrent_root="$EXIT_GATE_STORE_DIR/gcs_noncurrent"
mkdir -p "$gcs_root" "$gcs_noncurrent_root" "$ar_root"

obj_path_for_uri() {
  local uri="$1"
  printf '%s' "${uri#${bucket_prefix}}"
}

if [[ "$1" == "storage" && "$2" == "objects" && "$3" == "list" ]]; then
  if [[ "${EXIT_GATE_LIST_ERROR:-0}" == "1" ]]; then
    echo "ERROR: (gcloud.storage.objects.list) PERMISSION_DENIED" >&2
    exit 1
  fi
  uri="$4"
  fmt=""
  for arg in "$@"; do
    case "$arg" in
      --format=*) fmt="${arg#--format=}" ;;
    esac
  done
  obj="$(obj_path_for_uri "$uri")"
  dir_rel="$(dirname "$obj")"
  pat="$(basename "$obj")"
  found_any=0
  if [[ "$fmt" == json* ]]; then
    if [[ -n "${EXIT_GATE_LIST_JSON:-}" ]]; then
      printf '%s\n' "${EXIT_GATE_LIST_JSON}"
      exit 0
    fi
    entries_tmp="$(mktemp)"
    if [[ -d "$gcs_root/$dir_rel" ]]; then
      while IFS= read -r match_file; do
        [ -n "$match_file" ] || continue
        [[ "$match_file" == *.meta ]] && continue
        jq -n --arg name "${match_file#$gcs_root/}" '{name: $name}' >> "$entries_tmp"
        found_any=1
      done < <(find "$gcs_root/$dir_rel" -maxdepth 1 -type f -name "$pat" | LC_ALL=C sort)
    fi
    if [[ -d "$gcs_noncurrent_root/$dir_rel" ]]; then
      while IFS= read -r match_file; do
        [ -n "$match_file" ] || continue
        [[ "$match_file" == *.meta ]] && continue
        jq -n --arg name "${match_file#$gcs_noncurrent_root/}" '{name: $name, noncurrent_time: "2026-11-21T12:00:00Z"}' >> "$entries_tmp"
      done < <(find "$gcs_noncurrent_root/$dir_rel" -maxdepth 1 -type f -name "$pat" | LC_ALL=C sort)
    fi
    if [[ "$found_any" -eq 0 && -n "${EXIT_GATE_EXISTING_MANIFEST:-}" ]]; then
      jq -n --arg name "${EXIT_GATE_EXISTING_MANIFEST}" '{name: $name}' >> "$entries_tmp"
    fi
    jq -s '.' "$entries_tmp"
    rm -f "$entries_tmp"
    exit 0
  fi
  if [[ -d "$gcs_root/$dir_rel" ]]; then
    while IFS= read -r match_file; do
      [ -n "$match_file" ] || continue
      [[ "$match_file" == *.meta ]] && continue
      echo "${match_file#$gcs_root/}"
      found_any=1
    done < <(find "$gcs_root/$dir_rel" -maxdepth 1 -type f -name "$pat" | LC_ALL=C sort)
  fi
  if [[ "$found_any" -eq 0 && -n "${EXIT_GATE_EXISTING_MANIFEST:-}" ]]; then
    echo "${EXIT_GATE_EXISTING_MANIFEST}"
  fi
  exit 0
fi

if [[ "$1" == "storage" && "$2" == "objects" && "$3" == "describe" ]]; then
  if [[ "${EXIT_GATE_DESCRIBE_ERROR:-0}" == "1" ]]; then
    echo "ERROR: (gcloud.storage.objects.describe) PERMISSION_DENIED" >&2
    exit 1
  fi
  uri="$4"
  obj="$(obj_path_for_uri "$uri")"
  if [[ ! -f "$gcs_root/$obj" ]]; then
    if [[ -n "${EXIT_GATE_EXISTING_MANIFEST:-}" && "$obj" == "${EXIT_GATE_EXISTING_MANIFEST}" ]]; then
      printf 'null\n'
      exit 0
    fi
    echo "ERROR: (gcloud.storage.objects.describe) NotFound: $uri" >&2
    exit 1
  fi
  if [[ -n "${EXIT_GATE_DESCRIBE_BODY:-}" ]]; then
    printf '%s\n' "${EXIT_GATE_DESCRIBE_BODY}"
    exit 0
  fi
  if [[ -f "$gcs_root/$obj.meta" ]]; then
    cat "$gcs_root/$obj.meta"
  else
    printf 'null\n'
  fi
  exit 0
fi

if [[ "$1" == "storage" && "$2" == "cat" ]]; then
  if [[ "${EXIT_GATE_CAT_ERROR:-0}" == "1" ]]; then
    echo "ERROR: (gcloud.storage.cat) PERMISSION_DENIED" >&2
    exit 1
  fi
  uri="$3"
  obj="$(obj_path_for_uri "$uri")"
  if [[ -f "$gcs_root/$obj" ]]; then
    cat "$gcs_root/$obj"
    exit 0
  fi
  echo "ERROR: (gcloud.storage.cat) NotFound: $uri" >&2
  exit 1
fi

if [[ "$1" == "artifacts" && "$2" == "files" && "$3" == "list" ]]; then
  if [[ "${EXIT_GATE_AR_LIST_ERROR:-0}" == "1" ]]; then
    echo "ERROR: (gcloud.artifacts.files.list) PERMISSION_DENIED" >&2
    exit 1
  fi
  ver=""
  fmt=""
  for arg in "$@"; do
    case "$arg" in
      --version=*) ver="${arg#--version=}" ;;
      --format=*) fmt="${arg#--format=}" ;;
    esac
  done
  if [[ "$fmt" == "json" ]]; then
    if [[ "${EXIT_GATE_AR_MISSING_HASH:-0}" == "1" ]]; then
      printf '[{"name":"projects/oss-exit-gate-prod/locations/us/repositories/bq-otel-exporter--githubreleases/files/bq-otel-exporter:%s:checksums.txt"}]\n' "$ver"
      exit 0
    fi
    if [[ -n "$ver" && -d "$ar_root/$ver" ]]; then
      entries_tmp="$(mktemp)"
      while IFS= read -r f; do
        [ -n "$f" ] || continue
        base="$(basename "$f")"
        sha="$(sha256sum "$f" | awk '{ print $1 }')"
        if [[ "${EXIT_GATE_AR_UPPERCASE_HEX:-0}" == "1" ]]; then
          sha="$(printf '%s' "$sha" | tr 'a-f' 'A-F')"
        elif [[ "${EXIT_GATE_AR_BASE64_STD:-0}" == "1" ]]; then
          hex_esc=""
          for ((hi=0; hi<64; hi+=2)); do
            hex_esc+="\\x${sha:hi:2}"
          done
          sha="$(printf '%b' "$hex_esc" | base64 | tr -d '\r\n')"
        elif [[ "${EXIT_GATE_AR_BASE64_URL:-0}" == "1" ]]; then
          hex_esc=""
          for ((hi=0; hi<64; hi+=2)); do
            hex_esc+="\\x${sha:hi:2}"
          done
          sha="$(printf '%b' "$hex_esc" | base64 | tr -d '\r\n=' | tr '+/' '-_')"
        elif [[ "${EXIT_GATE_AR_BAD_BASE64:-0}" == "1" ]]; then
          sha="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="
        fi
        res_name="projects/oss-exit-gate-prod/locations/us/repositories/bq-otel-exporter--githubreleases/files/bq-otel-exporter:${ver}:${base}"
        if [[ "${EXIT_GATE_AR_PERCENT3A:-0}" == "1" ]]; then
          res_name="projects/oss-exit-gate-prod/locations/us/repositories/bq-otel-exporter--githubreleases/files/bq-otel-exporter%3A${ver}%3A${base}"
        fi
        jq -n --arg name "$res_name" --arg sha "$sha" '{name: $name, hashes: [{type: "SHA256", value: $sha}]}' >> "$entries_tmp"
      done < <(find "$ar_root/$ver" -maxdepth 1 -type f | LC_ALL=C sort)
      jq -s '.' "$entries_tmp"
      rm -f "$entries_tmp"
    else
      printf '[]\n'
    fi
    exit 0
  fi
  if [[ -n "$ver" && -d "$ar_root/$ver" ]]; then
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      base="$(basename "$f")"
      echo "projects/oss-exit-gate-prod/locations/us/repositories/bq-otel-exporter--githubreleases/files/bq-otel-exporter:${ver}:${base}"
    done < <(find "$ar_root/$ver" -maxdepth 1 -type f | LC_ALL=C sort)
  fi
  exit 0
fi

if [[ "$1" == "artifacts" && "$2" == "files" && "$3" == "download" ]]; then
  if [[ "${EXIT_GATE_AR_DOWNLOAD_ERROR:-0}" == "1" ]]; then
    echo "ERROR: (gcloud.artifacts.files.download) PERMISSION_DENIED" >&2
    exit 1
  fi
  shift 3
  dest=""
  local_fn=""
  allow_ow=0
  res_name=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --destination=*) dest="${1#--destination=}" ;;
      --local-filename=*) local_fn="${1#--local-filename=}" ;;
      --allow-overwrite) allow_ow=1 ;;
      --project=*|--location=*|--repository=*) ;;
      --*) echo "ERROR: unexpected download flag: $1" >&2; exit 2 ;;
      *) res_name="$1" ;;
    esac
    shift
  done
  if [[ -z "$dest" || -z "$res_name" ]]; then
    echo "ERROR: missing destination or resource name" >&2
    exit 2
  fi
  tail_part="${res_name##*/}"
  tail_part="${tail_part//%3A/:}"
  ver="${tail_part#*:}"
  base="${ver#*:}"
  ver="${ver%%:*}"
  if [[ ! -f "$ar_root/$ver/$base" ]]; then
    echo "ERROR: (gcloud.artifacts.files.download) NOT_FOUND: $res_name" >&2
    exit 1
  fi
  out_name="${local_fn:-$base}"
  if [[ -e "$dest/$out_name" && "$allow_ow" -ne 1 ]]; then
    echo "ERROR: destination exists without --allow-overwrite" >&2
    exit 1
  fi
  if [[ -n "${EXIT_GATE_AR_CORRUPT_DOWNLOAD_FILE:-}" && "$base" == "${EXIT_GATE_AR_CORRUPT_DOWNLOAD_FILE}" ]]; then
    printf 'tampered-downloaded-bytes\n' > "$dest/$out_name"
    exit 0
  fi
  cp "$ar_root/$ver/$base" "$dest/$out_name"
  exit 0
fi

if [[ "$1" == "artifacts" && "$2" == "versions" && "$3" == "delete" ]]; then
  if [[ "${EXIT_GATE_AR_DELETE_ERROR:-0}" == "1" ]]; then
    echo "ERROR: (gcloud.artifacts.versions.delete) PERMISSION_DENIED" >&2
    exit 1
  fi
  ver="${4:-}"
  if [[ -z "$ver" || "$ver" == --* ]]; then
    echo "ERROR: missing positional version for delete: $*" >&2
    exit 2
  fi
  if [[ ! -d "$ar_root/$ver" ]]; then
    echo "ERROR: (gcloud.artifacts.versions.delete) NOT_FOUND: $ver" >&2
    exit 1
  fi
  rm -rf "$ar_root/$ver"
  exit 0
fi

if [[ "$1" == "artifacts" && "$2" == "generic" && "$3" == "upload" ]]; then
  src=""
  ver="unknown"
  for arg in "$@"; do
    case "$arg" in
      --source-directory=*) src="${arg#--source-directory=}" ;;
      --version=*) ver="${arg#--version=}" ;;
    esac
  done
  ls -1 "$src" | LC_ALL=C sort > "$EXIT_GATE_TEST_DIR/staged.txt"
  mkdir -p "$ar_root/$ver"
  cp -a "$src/." "$ar_root/$ver/"
  exit 0
fi

if [[ "$1" == "storage" && "$2" == "cp" ]]; then
  if_gen_zero=0
  custom_meta=""
  src=""
  dst=""
  for arg in "$@"; do
    case "$arg" in
      --if-generation-match=0) if_gen_zero=1 ;;
      --custom-metadata=*) custom_meta="${arg#--custom-metadata=}" ;;
      storage|cp) ;;
      gs://*) dst="$arg" ;;
      *)
        if [[ -f "$arg" ]]; then
          src="$arg"
        fi
        ;;
    esac
  done
  if [[ -z "$src" || -z "$dst" ]]; then
    echo "ERROR: bad cp args: $*" >&2
    exit 2
  fi
  obj="$(obj_path_for_uri "$dst")"
  if [[ "$if_gen_zero" -eq 1 && -f "$gcs_root/$obj" ]]; then
    echo "ERROR: (gcloud.storage.cp) HTTPError 412: At least one of the pre-conditions you specified did not hold." >&2
    exit 1
  fi
  mkdir -p "$(dirname "$gcs_root/$obj")"
  cp "$src" "$gcs_root/$obj"
  cp "$src" "$EXIT_GATE_TEST_DIR/uploaded_manifest.json"
  if [[ -n "$custom_meta" ]]; then
    meta_k="${custom_meta%%=*}"
    meta_v="${custom_meta#*=}"
    jq -n --arg k "$meta_k" --arg v "$meta_v" '{custom_fields: {($k): $v}}' > "$gcs_root/$obj.meta"
  fi
  exit 0
fi

echo "unexpected gcloud invocation: $*" >&2
exit 2
`

const fakeDockerStub = `#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${FAKE_DOCKER_LOG:-}" ]]; then
  printf '%s\t' "$@" >> "${FAKE_DOCKER_LOG}"
  printf '\n' >> "${FAKE_DOCKER_LOG}"
fi
if [[ "${1:-}" == "buildx" && "${2:-}" == "imagetools" && "${3:-}" == "inspect" ]]; then
  ref="${4:-}"
  shift 4
  raw=0
  fmt=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --raw) raw=1 ;;
      --format) shift; fmt="${1:-}" ;;
    esac
    shift
  done
  if [[ "$raw" -eq 1 ]]; then
    printf '%s\n' "${FAKE_DOCKER_RAW_JSON}"
    exit 0
  fi
  if [[ "$fmt" == *"Manifest.Digest"* ]]; then
    if [[ "${FAKE_DOCKER_INSPECT_NOT_FOUND:-0}" == "1" ]]; then
      echo "ERROR: ${ref}: not found" >&2
      exit 1
    fi
    if [[ -n "${FAKE_DOCKER_INSPECT_ERR:-}" ]]; then
      echo "${FAKE_DOCKER_INSPECT_ERR}" >&2
      exit 1
    fi
    printf '%s\n' "${FAKE_DOCKER_DIGEST}"
    exit 0
  fi
  if [[ "$fmt" == *"org.opencontainers.image.revision"* ]]; then
    case "$ref" in
      *"${FAKE_DOCKER_AMD64_DIGEST}"*) printf '%s\n' "${FAKE_DOCKER_AMD64_COMMIT}" ;;
      *"${FAKE_DOCKER_ARM64_DIGEST}"*) printf '%s\n' "${FAKE_DOCKER_ARM64_COMMIT}" ;;
      *) echo "ERROR: unknown child digest $ref" >&2; exit 1 ;;
    esac
    exit 0
  fi
  if [[ "$fmt" == *"org.opencontainers.image.version"* ]]; then
    case "$ref" in
      *"${FAKE_DOCKER_AMD64_DIGEST}"*) printf '%s\n' "${FAKE_DOCKER_AMD64_VERSION:-}" ;;
      *"${FAKE_DOCKER_ARM64_DIGEST}"*) printf '%s\n' "${FAKE_DOCKER_ARM64_VERSION:-}" ;;
      *) echo "ERROR: unknown child digest $ref" >&2; exit 1 ;;
    esac
    exit 0
  fi
fi
if [[ "${1:-}" == "buildx" && "${2:-}" == "imagetools" && "${3:-}" == "create" ]]; then
  exit 0
fi
echo "unexpected docker invocation: $*" >&2
exit 2
`

const fakeCosignVerifyStub = `#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${FAKE_COSIGN_LOG:-}" ]]; then
  printf '%s\t' "$@" >> "${FAKE_COSIGN_LOG}"
  printf '\n' >> "${FAKE_COSIGN_LOG}"
fi
for arg in "$@"; do
  case "$arg" in
    --certificate-identity-regexp*)
      echo "ERROR: forbidden wildcard --certificate-identity-regexp: $arg" >&2
      exit 1
      ;;
    --certificate-identity=*)
      got_ident="${arg#--certificate-identity=}"
      if [[ -n "${RELEASE_TAG:-}" ]]; then
        want_ident="https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/.github/workflows/release.yml@refs/tags/${RELEASE_TAG}"
        if [[ "$got_ident" != "$want_ident" ]]; then
          echo "ERROR: cosign identity mismatch: got $got_ident want $want_ident" >&2
          exit 1
        fi
      fi
      ;;
  esac
done
if [[ "${1:-}" == "verify" ]]; then
  if [[ -n "${FAKE_ORIGIN_DIR:-}" && -n "${FAKE_COSIGN_WITHDRAW_TAG:-}" ]]; then
    git -C "${FAKE_ORIGIN_DIR}" update-ref -d "refs/tags/${FAKE_COSIGN_WITHDRAW_TAG}"
  fi
  if [[ "${FAKE_COSIGN_FAIL:-0}" == "1" ]]; then
    echo "Error: no matching signatures" >&2
    exit 1
  fi
  # Real cosign verify emits a leading blank line followed by JSON on stdout.
  printf '\n[{"critical":{"identity":{"docker-reference":"ghcr.io/googlecloudplatform/bq-otel-collector"}}}]\n'
  exit 0
fi
if [[ "${1:-}" == "verify-blob" ]]; then
  cert_file=""
  sig_file=""
  blob_file=""
  shift
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --certificate) shift; cert_file="${1:-}" ;;
      --signature) shift; sig_file="${1:-}" ;;
      *) blob_file="$1" ;;
    esac
    shift
  done
  if [[ -z "$cert_file" || -z "$sig_file" || -z "$blob_file" || ! -s "$cert_file" || ! -s "$sig_file" || ! -f "$blob_file" ]]; then
    echo "Error: missing or empty verify-blob inputs" >&2
    exit 1
  fi
  if [[ "${FAKE_COSIGN_VERIFY_BLOB_FAIL:-0}" == "1" ]]; then
    echo "Error: verify-blob signature verification failed" >&2
    exit 1
  fi
  exit 0
fi
echo "unexpected cosign invocation: $*" >&2
exit 2
`

const fakeCurlStub = `#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${FAKE_CURL_LOG:-}" ]]; then
  printf '%s\t' "$@" >> "${FAKE_CURL_LOG}"
  printf '\n' >> "${FAKE_CURL_LOG}"
fi
hdr_from_stdin=0
hdr_out=""
body_out=""
write_fmt=""
url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -H)
      shift
      if [[ "${1:-}" == "@-" ]]; then
        hdr_from_stdin=1
      elif [[ "${1:-}" == Authorization:* ]]; then
        echo "ERROR: Authorization header must be sent via -H @- stdin, not argv" >&2
        exit 2
      fi
      ;;
    -D) shift; hdr_out="${1:-}" ;;
    -o) shift; body_out="${1:-}" ;;
    -w) shift; write_fmt="${1:-}" ;;
    --connect-timeout|--max-time) shift ;;
    -fsS|-sS) ;;
    http://*|https://*) url="$1" ;;
    *) echo "unexpected curl arg: $1" >&2; exit 2 ;;
  esac
  shift
done
stdin_hdr=""
if [[ "$hdr_from_stdin" -eq 1 ]]; then
  stdin_hdr="$(cat)"
fi
if [[ "$url" == "https://ghcr.io/token?"* ]]; then
  if [[ "$stdin_hdr" != Authorization:\ Basic\ * ]]; then
    echo "ERROR: token request missing Authorization: Basic via stdin" >&2
    exit 2
  fi
  if [[ "${FAKE_CURL_TOKEN_FAIL:-0}" == "1" ]]; then
    echo "curl: (22) The requested URL returned error: 401" >&2
    exit 22
  fi
  printf '{"token":"test-ghcr-token"}\n'
  exit 0
fi
if [[ "$url" == https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/manifests/* ]]; then
  if [[ "$stdin_hdr" != Authorization:\ Bearer\ * ]]; then
    echo "ERROR: manifest request missing Authorization: Bearer via stdin" >&2
    exit 2
  fi
  if [[ "${FAKE_OCI_CURL_NET_ERR:-0}" == "1" ]]; then
    echo "curl: (7) Failed to connect" >&2
    exit 7
  fi
  tag_ref="${url##*/manifests/}"
  default_manifest_unknown_body='{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}'
  route_code="${FAKE_OCI_DEFAULT_CODE:-404}"
  route_digest="${FAKE_OCI_DEFAULT_DIGEST:-}"
  route_body="${FAKE_OCI_DEFAULT_BODY:-$default_manifest_unknown_body}"
  route_hdr_name="${FAKE_OCI_DIGEST_HEADER_NAME:-Docker-Content-Digest}"
  route_pre_hdr="${FAKE_OCI_MANIFEST_PRE_HEADERS:-}"
  route_raw_hdr="${FAKE_OCI_MANIFEST_RAW_HEADERS:-}"
  route_http_ver="${FAKE_OCI_MANIFEST_HTTP_VERSION:-HTTP/2}"
  if [[ -n "${FAKE_OCI_ROUTES:-}" ]]; then
    while IFS='|' read -r r_ref r_code r_digest r_body; do
      [[ -n "$r_ref" ]] || continue
      if [[ "$r_ref" == "$tag_ref" ]]; then
        route_code="$r_code"
        route_digest="$r_digest"
        route_body="$r_body"
        break
      fi
    done <<< "${FAKE_OCI_ROUTES}"
  fi
  if [[ -n "$hdr_out" ]]; then
    : > "$hdr_out"
    if [[ -n "${route_pre_hdr}" ]]; then
      printf '%b' "${route_pre_hdr}" >> "$hdr_out"
    fi
    printf '%s %s\r\ncontent-type: application/vnd.oci.image.index.v1+json\r\n' "$route_http_ver" "$route_code" >> "$hdr_out"
    if [[ -n "$route_digest" ]]; then
      printf '%s: %s\r\n' "$route_hdr_name" "$route_digest" >> "$hdr_out"
    fi
    if [[ -n "${route_raw_hdr}" ]]; then
      printf '%b' "${route_raw_hdr}" >> "$hdr_out"
    fi
    printf '\r\n' >> "$hdr_out"
  fi
  if [[ -n "$body_out" ]]; then
    printf '%s' "$route_body" > "$body_out"
  fi
  if [[ "$write_fmt" == "%{http_code}" ]]; then
    printf '%s' "$route_code"
  fi
  exit 0
fi
if [[ "$url" == https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/* ]]; then
  if [[ "$stdin_hdr" != Authorization:\ Bearer\ * ]]; then
    echo "ERROR: referrers request missing Authorization: Bearer via stdin" >&2
    exit 2
  fi
  if [[ "${FAKE_OCI_REFERRERS_NET_ERR:-0}" == "1" ]]; then
    echo "curl: (7) Failed to connect" >&2
    exit 7
  fi
  ref_code="${FAKE_OCI_REFERRERS_CODE:-200}"
  default_ref_body='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.artifact.manifest.v1+json","digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","size":512,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json","annotations":{"dev.sigstore.bundle.predicateType":"https://slsa.dev/provenance/v1"}}]}'
  ref_body="${FAKE_OCI_REFERRERS_BODY:-$default_ref_body}"
  ref_link="${FAKE_OCI_REFERRERS_LINK:-}"
  ref_raw_hdr="${FAKE_OCI_REFERRERS_RAW_HEADERS:-}"
  ref_pre_hdr="${FAKE_OCI_REFERRERS_PRE_HEADERS:-}"
  ref_http_ver="${FAKE_OCI_REFERRERS_HTTP_VERSION:-HTTP/2}"
  if [[ -n "${FAKE_OCI_REFERRERS_ROUTES:-}" ]]; then
    route_matched=0
    while IFS='|' read -r r_key r_code r_body r_link r_hdr r_pre; do
      [[ -n "$r_key" ]] || continue
      if [[ "$url" == "$r_key" || "$url" == "https://ghcr.io$r_key" || "$url" == "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/$r_key" ]]; then
        ref_code="$r_code"
        ref_body="$r_body"
        ref_link="${r_link:-}"
        ref_raw_hdr="${r_hdr:-${FAKE_OCI_REFERRERS_RAW_HEADERS:-}}"
        ref_pre_hdr="${r_pre:-${FAKE_OCI_REFERRERS_PRE_HEADERS:-}}"
        route_matched=1
        break
      fi
    done <<< "${FAKE_OCI_REFERRERS_ROUTES}"
    if [[ "$route_matched" -eq 0 ]]; then
      ref_code="404"
      ref_body='{"errors":[{"code":"UNEXPECTED_REFERRERS_ROUTE","message":"unexpected referrers route"}]}'
      ref_link=""
      ref_raw_hdr=""
      ref_pre_hdr=""
    fi
  fi
  if [[ -n "$hdr_out" ]]; then
    : > "$hdr_out"
    if [[ -n "${ref_pre_hdr}" ]]; then
      printf '%b' "${ref_pre_hdr}" >> "$hdr_out"
    fi
    printf '%s %s\r\ncontent-type: application/vnd.oci.image.index.v1+json\r\n' "$ref_http_ver" "$ref_code" >> "$hdr_out"
    if [[ -n "$ref_link" ]]; then
      if [[ "$ref_link" == [Ll][Ii][Nn][Kk]:* ]]; then
        printf '%s\r\n' "$ref_link" >> "$hdr_out"
      else
        printf 'Link: %s\r\n' "$ref_link" >> "$hdr_out"
      fi
    fi
    if [[ -n "${ref_raw_hdr}" ]]; then
      printf '%b\r\n' "${ref_raw_hdr}" >> "$hdr_out"
    fi
    printf '\r\n' >> "$hdr_out"
  fi
  if [[ -n "$body_out" ]]; then
    printf '%s' "$ref_body" > "$body_out"
  fi
  if [[ "$write_fmt" == "%{http_code}" ]]; then
    printf '%s' "$ref_code"
  fi
  exit 0
fi
echo "unexpected curl URL: $url" >&2
exit 2
`

const fakeGhStub = `#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${FAKE_GH_LOG:-}" ]]; then
  printf '%s\t' "$@" >> "${FAKE_GH_LOG}"
  printf '\n' >> "${FAKE_GH_LOG}"
fi
if [[ "${1:-}" == "attestation" && "${2:-}" == "verify" ]]; then
  shift 2
  subject="${1:-}"
  shift || true
  repo=""
  signer=""
  source_ref=""
  source_digest=""
  predicate_type=""
  format_out=""
  bundle_from_oci=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --bundle-from-oci) bundle_from_oci=1 ;;
      --predicate-type) shift; predicate_type="${1:-}" ;;
      --repo) shift; repo="${1:-}" ;;
      --signer-workflow) shift; signer="${1:-}" ;;
      --source-ref) shift; source_ref="${1:-}" ;;
      --source-digest) shift; source_digest="${1:-}" ;;
      --format) shift; format_out="${1:-}" ;;
      *) echo "unexpected gh attestation verify arg: $1" >&2; exit 2 ;;
    esac
    shift
  done
  if [[ "$predicate_type" != "https://slsa.dev/provenance/v1" ]]; then
    echo "ERROR: gh attestation verify must pass --predicate-type https://slsa.dev/provenance/v1" >&2
    exit 2
  fi
  if [[ -z "$subject" || -z "$repo" || "$signer" != "${repo}/.github/workflows/release.yml" ]]; then
    echo "ERROR: invalid gh attestation verify arguments" >&2
    exit 2
  fi
  if [[ -z "$source_digest" ]]; then
    echo "ERROR: gh attestation verify must pass --source-digest" >&2
    exit 2
  fi
  if [[ -n "${RELEASE_TAG:-}" && "$source_ref" != "refs/tags/${RELEASE_TAG}" ]]; then
    echo "ERROR: gh attestation source-ref mismatch: $source_ref != refs/tags/${RELEASE_TAG}" >&2
    exit 1
  fi
  if [[ -n "${COMMIT_SHA:-}" && "$source_digest" != "${COMMIT_SHA}" ]]; then
    echo "ERROR: gh attestation source-digest mismatch: $source_digest != ${COMMIT_SHA}" >&2
    exit 1
  fi
  if [[ "$subject" == oci://* ]]; then
    if [[ "$bundle_from_oci" -ne 1 ]]; then
      echo "ERROR: gh attestation verify on OCI image must pass --bundle-from-oci" >&2
      exit 2
    fi
    case "${FAKE_GH_ATTESTATION_FAIL:-0}" in
      1)
        echo "ERROR: failed to verify attestation" >&2
        exit 1
        ;;
      missing)
        echo "Error: no attestations found for subject ${subject}" >&2
        exit 1
        ;;
      403)
        echo "HTTP 403 Forbidden: Resource not accessible by integration" >&2
        exit 1
        ;;
      502)
        echo "HTTP 502 Bad Gateway fetching attestations for ${subject}" >&2
        exit 1
        ;;
    esac
    exit 0
  fi

  if [[ "$bundle_from_oci" -ne 0 ]]; then
    echo "ERROR: --bundle-from-oci must not be passed when verifying file subject ${subject}" >&2
    exit 2
  fi
  if [[ ! -f "$subject" ]]; then
    echo "ERROR: attestation subject file does not exist: ${subject}" >&2
    exit 1
  fi
  if [[ "${FAKE_GH_CHANGELOG_ATTESTATION_FAIL:-0}" == "1" ]]; then
    echo "ERROR: failed to verify file attestation for ${subject}" >&2
    exit 1
  fi
  actual_sha="$(sha256sum "${subject}" | awk '{ print tolower($1) }')"
  if [[ -n "${FAKE_GH_ATTESTED_CHANGELOG_SHA256:-}" ]]; then
    if [[ "${actual_sha}" != "${FAKE_GH_ATTESTED_CHANGELOG_SHA256}" ]]; then
      echo "Error: no attestations found matching file ${subject} (sha256:${actual_sha})" >&2
      exit 1
    fi
  fi
  if [[ "$format_out" == "json" ]]; then
    subj_name="${FAKE_GH_ATTESTED_SUBJECT_NAME:-$(basename "${subject}")}"
    subj_sha="${FAKE_GH_JSON_SUBJECT_SHA256:-${actual_sha}}"
    jq -cn --arg name "$subj_name" --arg sha "$subj_sha" \
      '[{verificationResult:{statement:{predicateType:"https://slsa.dev/provenance/v1",subject:[{name:$name,digest:{sha256:$sha}}]}}}]'
  fi
  exit 0
fi
echo "unexpected gh invocation: $*" >&2
exit 2
`

const fakeGitOriginStub = `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "ls-remote" && "${2:-}" == "--tags" && "${3:-}" == "origin" ]]; then
  if [[ "${FAKE_GIT_LS_REMOTE_FAIL:-0}" == "1" ]]; then
    echo "fatal: could not read from remote repository" >&2
    exit 128
  fi
  if [[ -n "${FAKE_GIT_ORIGIN_TAG_COMMIT:-}" ]]; then
    printf '%s\trefs/tags/%s\n' "${FAKE_GIT_ORIGIN_TAG_COMMIT}" "${RELEASE_TAG}"
  elif [[ "${FAKE_GIT_ORIGIN_MISSING:-0}" != "1" ]]; then
    printf '%s\trefs/tags/%s\n' "${COMMIT_SHA}" "${RELEASE_TAG}"
  fi
  exit 0
fi
echo "unexpected fake git invocation: $*" >&2
exit 2
`

func stageReleaseScripts(t *testing.T, workDir string) {
	t.Helper()
	relDir := filepath.Join(workDir, "scripts", "release")
	if err := os.MkdirAll(relDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, rel := range releaseScriptPaths {
		mode := os.FileMode(0o644)
		if slices.Contains(executableReleaseScriptPaths, rel) {
			mode = 0o755
		}
		data := testsupport.ReadRepoText(t, rel)
		if err := os.WriteFile(filepath.Join(relDir, filepath.Base(rel)), []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
}

func writeFakeGcloud(t *testing.T, binDir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(binDir, "gcloud"), []byte(gcpFakeGcloudStub), 0o700); err != nil {
		t.Fatal(err)
	}
}

func writeFakeDockerAndCosign(t *testing.T, binDir string) {
	t.Helper()
	for name, body := range map[string]string{
		"docker": fakeDockerStub,
		"cosign": fakeCosignVerifyStub,
		"curl":   fakeCurlStub,
		"gh":     fakeGhStub,
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func deterministicStagingVersion(tag, commitSHA string) string {
	tagSum := sha256.Sum256([]byte(tag))
	return fmt.Sprintf("t-%s-%s", hex.EncodeToString(tagSum[:])[:12], commitSHA[:12])
}

func requiredArchiveFiles(tag string) []string {
	version := strings.TrimPrefix(tag, "v")
	archives := []string{
		fmt.Sprintf("otelcol-bq_%s_linux_amd64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_linux_arm64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_darwin_amd64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_darwin_arm64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_windows_amd64.zip", version),
	}
	files := make([]string, 0, 13)
	for _, arch := range archives {
		files = append(files, arch, arch+".sbom.json")
	}
	return append(files, "checksums.txt", "checksums.txt.sig", "checksums.txt.pem")
}

func seedARFiles(t *testing.T, storeDir, ver string, files []string) {
	t.Helper()
	verDir := filepath.Join(storeDir, "ar", ver)
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(verDir, f), []byte("data-"+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func seedCompleteARVersion(t *testing.T, storeDir, tag, ver string, includeChangelog bool) {
	t.Helper()
	tmp := t.TempDir()
	prepareFakeDistDir(t, tmp, exitGateReplayOpts{tag: tag, includeChangelog: includeChangelog})
	verDir := filepath.Join(storeDir, "ar", ver)
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(tmp, "dist"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		dstName := entry.Name()
		if dstName == "CHANGELOG.md" {
			dstName = "EXIT_GATE_CHANGELOG"
		}
		data, err := os.ReadFile(filepath.Join(tmp, "dist", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(verDir, dstName), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func listStoreARFiles(t *testing.T, storeDir, ver string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(storeDir, "ar", ver))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names
}

func assertExitGateManifest(t *testing.T, m map[string]any, wantTag, wantVersion string, wantPrerelease bool) {
	t.Helper()
	if m == nil {
		t.Fatal("manifest is nil")
	}
	pubAll, ok := m["publish_all"].(bool)
	if !ok || pubAll {
		t.Fatalf("manifest.publish_all = %v (%T), want false", m["publish_all"], m["publish_all"])
	}
	groups, ok := m["publishing_groups"].([]any)
	if !ok || len(groups) != 1 {
		t.Fatalf("manifest.publishing_groups = %v, want single group", m["publishing_groups"])
	}
	groupMap, ok := groups[0].(map[string]any)
	if !ok {
		t.Fatalf("publishing_groups[0] has unexpected type %T", groups[0])
	}
	pkgs, ok := groupMap["packages"].([]any)
	if !ok || len(pkgs) != 1 {
		t.Fatalf("publishing_groups[0].packages = %v, want single package", groupMap["packages"])
	}
	pkgMap, ok := pkgs[0].(map[string]any)
	if !ok {
		t.Fatalf("packages[0] has unexpected type %T", pkgs[0])
	}
	if pkgMap["name"] != "bq-otel-exporter" || pkgMap["version"] != wantVersion {
		t.Fatalf("packages[0] = %v, want {name:bq-otel-exporter version:%q}", pkgMap, wantVersion)
	}
	if wantVersion == wantTag {
		t.Fatalf("test bug: wantVersion %q equals release tag", wantVersion)
	}
	rcMap, ok := m["registry_config"].(map[string]any)
	if !ok {
		t.Fatalf("manifest missing registry_config: %v", m)
	}
	ghMap, ok := rcMap["github_releases"].(map[string]any)
	if !ok {
		t.Fatalf("registry_config missing github_releases: %v", rcMap)
	}
	wantTitle := "otelcol-bq " + strings.TrimPrefix(wantTag, "v")
	if ghMap["tag"] != wantTag || ghMap["name"] != wantTitle || ghMap["is_draft"] != true || ghMap["is_prerelease"] != wantPrerelease {
		t.Fatalf("unexpected github_releases = %v, want tag=%q name=%q is_draft=true is_prerelease=%v", ghMap, wantTag, wantTitle, wantPrerelease)
	}
}

func manifestRelativeObjectPath(manifestURI string) string {
	return strings.TrimPrefix(manifestURI, "gs://oss-exit-gate-prod-projects-bucket/")
}

func listStoreManifests(t *testing.T, storeDir string) []string {
	t.Helper()
	manifestsDir := filepath.Join(storeDir, "gcs", "bq-otel-exporter", "githubreleases", "manifests")
	entries, err := os.ReadDir(manifestsDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names
}

func readStoreManifest(t *testing.T, storeDir, manifestURI string) map[string]any {
	t.Helper()
	p := filepath.Join(storeDir, "gcs", filepath.FromSlash(manifestRelativeObjectPath(manifestURI)))
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("reading stored manifest %s: %v", manifestURI, err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshaling stored manifest %s: %v", manifestURI, err)
	}
	return m
}

func writeStoreManifest(t *testing.T, storeDir, objRelPath, rawJSON string) {
	t.Helper()
	p := filepath.Join(storeDir, "gcs", filepath.FromSlash(objRelPath))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rawJSON), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeNoncurrentStoreManifest(t *testing.T, storeDir, objRelPath, rawJSON string) {
	t.Helper()
	p := filepath.Join(storeDir, "gcs_noncurrent", filepath.FromSlash(objRelPath))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rawJSON), 0o600); err != nil {
		t.Fatal(err)
	}
}

func findJobStep(t *testing.T, jobName string, steps []supplyChainStep, stepID string) supplyChainStep {
	t.Helper()
	for _, step := range steps {
		if step.ID == stepID {
			return step
		}
	}
	t.Fatalf("release.yml job %s missing %s step", jobName, stepID)
	return supplyChainStep{}
}

func findReleaseStep(t *testing.T, stepID string) supplyChainStep {
	t.Helper()
	b := readSupplyChainBundle(t)
	if _, err := checkSupplyChainBundle(b); err != nil {
		t.Fatal(err)
	}
	return findJobStep(t, "release", b.wf.Jobs.Release.Steps, stepID)
}

func findSubmitExitGateStep(t *testing.T) supplyChainStep {
	t.Helper()
	b := readSupplyChainBundle(t)
	if _, err := checkSupplyChainBundle(b); err != nil {
		t.Fatal(err)
	}
	return findJobStep(t, "submit-exit-gate", b.wf.Jobs.SubmitExitGate.Steps, "exit_gate_submit")
}

func findPromoteLatestStep(t *testing.T) supplyChainStep {
	t.Helper()
	b := readSupplyChainBundle(t)
	if _, err := checkSupplyChainBundle(b); err != nil {
		t.Fatal(err)
	}
	return findJobStep(t, "promote-latest", b.wf.Jobs.PromoteLatest.Steps, "promote_latest")
}

func readTabLog(t *testing.T, path string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var calls [][]string
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line != "" {
			calls = append(calls, strings.Split(strings.TrimSuffix(line, "\t"), "\t"))
		}
	}
	return calls
}

func prepareFakeDistDir(t *testing.T, dir string, opts exitGateReplayOpts) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, "dist"), 0o700); err != nil {
		t.Fatal(err)
	}
	version := strings.TrimPrefix(opts.tag, "v")
	archives := []string{
		fmt.Sprintf("otelcol-bq_%s_linux_amd64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_linux_arm64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_darwin_amd64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_darwin_arm64.tar.gz", version),
		fmt.Sprintf("otelcol-bq_%s_windows_amd64.zip", version),
	}
	writeFile := func(rel, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var checksumLines []string
	for _, arch := range archives {
		if arch != opts.omitArchive {
			archData := "archive-bytes-" + arch + "\n"
			writeFile(filepath.Join("dist", arch), archData)
			sum := sha256.Sum256([]byte(archData))
			digest := hex.EncodeToString(sum[:])
			if arch == opts.malformDigestFor {
				digest = digest[:len(digest)-1]
			}
			if arch == opts.tamperFile {
				writeFile(filepath.Join("dist", arch), archData+"tampered")
			}
			if arch != opts.omitChecksumLine {
				checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", digest, arch))
			}
		}
		sbom := arch + ".sbom.json"
		sbomData := `{"bom":"` + arch + `"}` + "\n"
		writeFile(filepath.Join("dist", sbom), sbomData)
		sum := sha256.Sum256([]byte(sbomData))
		if sbom != opts.omitChecksumLine {
			checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", hex.EncodeToString(sum[:]), sbom))
		}
	}
	for _, extra := range opts.extraDistFiles {
		writeFile(filepath.Join("dist", extra), "extra-"+extra+"\n")
	}
	if opts.extraChecksum != "" {
		checksumLines = append(checksumLines, strings.Repeat("a", 64)+"  "+opts.extraChecksum)
	}
	writeFile("dist/checksums.txt", strings.Join(checksumLines, "\n")+"\n")
	if opts.emptySig {
		writeFile("dist/checksums.txt.sig", "")
	} else {
		writeFile("dist/checksums.txt.sig", "sig-bytes\n")
	}
	writeFile("dist/checksums.txt.pem", "pem-bytes\n")
	if opts.includeChangelog {
		writeFile("dist/CHANGELOG.md", "## Release notes\n")
	}
}

func runWorkflowBashScript(t *testing.T, script string, opts exitGateReplayOpts, withDist bool) exitGateReplayResult {
	t.Helper()
	dir := t.TempDir()
	storeDir := opts.storeDir
	if storeDir == "" {
		storeDir = filepath.Join(dir, "store")
	}
	for _, name := range []string{"bin", "runner_temp"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stageReleaseScripts(t, dir)
	if withDist {
		prepareFakeDistDir(t, dir, opts)
	}
	if opts.existingManifest != "" && opts.existingJSON != "" {
		writeStoreManifest(t, storeDir, opts.existingManifest, opts.existingJSON)
	}

	writeFakeGcloud(t, filepath.Join(dir, "bin"))
	writeFakeDockerAndCosign(t, filepath.Join(dir, "bin"))
	for binName, binBody := range opts.extraBins {
		if err := os.WriteFile(filepath.Join(dir, "bin", binName), []byte(binBody), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	commitSHA := opts.commitSHA
	if opts.withOrigin {
		originDir := filepath.Join(dir, "origin.git")
		seedDir := filepath.Join(dir, "seed")
		for _, sub := range []string{originDir, seedDir} {
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		gitEnv := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		runGit := func(workDir string, args ...string) string {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
		runGit(originDir, "init", "--bare", "-b", "main")
		runGit(seedDir, "init", "-b", "main")
		runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "init")
		if opts.annotatedTag {
			runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "tag", "-a", opts.tag, "-m", "release "+opts.tag)
		} else {
			runGit(seedDir, "tag", opts.tag)
		}
		runGit(seedDir, "remote", "add", "origin", originDir)
		runGit(seedDir, "push", "origin", "main", "--tags")
		if commitSHA == "" {
			commitSHA = runGit(seedDir, "rev-parse", "HEAD")
		}
		runGit(dir, "init", "-q", "-b", "main")
		runGit(dir, "remote", "add", "origin", originDir)
		if opts.withdrawOriginTag {
			runGit(seedDir, "push", "origin", "--delete", opts.tag)
		}
		if opts.retagOrigin {
			runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "moved")
			runGit(seedDir, "tag", "-f", opts.tag)
			runGit(seedDir, "push", "--force", "origin", "refs/tags/"+opts.tag)
		}
	} else {
		if err := os.WriteFile(filepath.Join(dir, "bin", "git"), []byte(fakeGitOriginStub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	outPath := filepath.Join(dir, "github_output")
	sumPath := filepath.Join(dir, "github_summary")
	for _, p := range []string{outPath, sumPath} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	boolFlag := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	action := opts.action
	if action == "" {
		action = "full_release"
	}
	dockerLogPath := filepath.Join(dir, "docker.log")
	cosignLogPath := filepath.Join(dir, "cosign.log")
	curlLogPath := filepath.Join(dir, "curl.log")
	ghLogPath := filepath.Join(dir, "gh.log")
	envMap := map[string]string{
		"PATH":                          filepath.Join(dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"GIT_CONFIG_GLOBAL":             "/dev/null",
		"GIT_CONFIG_SYSTEM":             "/dev/null",
		"RUNNER_TEMP":                   filepath.Join(dir, "runner_temp"),
		"GITHUB_OUTPUT":                 outPath,
		"GITHUB_STEP_SUMMARY":           sumPath,
		"RELEASE_TAG":                   opts.tag,
		"COMMIT_SHA":                    commitSHA,
		"RUN_ID":                        opts.runID,
		"FORCE_RESUBMIT":                opts.forceResubmit,
		"ACTION":                        action,
		"RELEASE_STAGING_VERSION":       opts.releaseStagingVersion,
		"PREFLIGHT_STAGING_VERSION":     opts.preflightStagingVer,
		"PRIOR_STAGING_VERSION":         opts.priorStagingVersion,
		"GHCR_ACTOR":                    "octocat",
		"GHCR_TOKEN":                    "test-ghcr-token",
		"GH_TOKEN":                      "test-gh-token",
		"GITHUB_REPOSITORY":             "GoogleCloudPlatform/BQ-OTEL-Exporter",
		"EXIT_GATE_TEST_DIR":            dir,
		"EXIT_GATE_STORE_DIR":           storeDir,
		"EXIT_GATE_EXISTING_MANIFEST":   opts.existingManifest,
		"EXIT_GATE_LIST_ERROR":          boolFlag(opts.listError),
		"EXIT_GATE_CAT_ERROR":           boolFlag(opts.catError),
		"EXIT_GATE_AR_LIST_ERROR":       boolFlag(opts.arListError),
		"EXIT_GATE_AR_DOWNLOAD_ERROR":   boolFlag(opts.arDownloadError),
		"EXIT_GATE_AR_DELETE_ERROR":     boolFlag(opts.arDeleteError),
		"FAKE_DOCKER_LOG":               dockerLogPath,
		"FAKE_COSIGN_LOG":               cosignLogPath,
		"FAKE_CURL_LOG":                 curlLogPath,
		"FAKE_GH_LOG":                   ghLogPath,
		"FAKE_DOCKER_DIGEST":            "sha256:" + strings.Repeat("c", 64),
		"FAKE_DOCKER_RAW_JSON":          releaseIndex(t),
		"FAKE_DOCKER_AMD64_DIGEST":      releaseChildDigests["linux/amd64"],
		"FAKE_DOCKER_ARM64_DIGEST":      releaseChildDigests["linux/arm64"],
		"FAKE_DOCKER_AMD64_COMMIT":      commitSHA,
		"FAKE_DOCKER_ARM64_COMMIT":      commitSHA,
		"FAKE_DOCKER_AMD64_VERSION":     strings.TrimPrefix(opts.tag, "v"),
		"FAKE_DOCKER_ARM64_VERSION":     strings.TrimPrefix(opts.tag, "v"),
		"FAKE_DOCKER_INSPECT_NOT_FOUND": "1",
		"FAKE_OCI_DEFAULT_CODE":         "404",
		"FAKE_OCI_DEFAULT_DIGEST":       "",
		"FAKE_OCI_DEFAULT_BODY":         `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`,
	}
	for k, v := range opts.dockerEnv {
		envMap[k] = v
	}
	extraEnv := make([]string, 0, len(envMap))
	for _, k := range slices.Sorted(maps.Keys(envMap)) {
		extraEnv = append(extraEnv, k+"="+envMap[k])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", script)
	cmd.Dir = dir
	cmd.Env = cleanBashEnv(extraEnv...)
	combined, err := cmd.CombinedOutput()
	res := exitGateReplayResult{
		combinedOut: string(combined),
		outputs:     map[string]string{},
		dockerCalls: readTabLog(t, dockerLogPath),
		cosignCalls: readTabLog(t, cosignLogPath),
		curlCalls:   readTabLog(t, curlLogPath),
		ghCalls:     readTabLog(t, ghLogPath),
	}
	if err != nil {
		failIfBoundedCommandTimedOut(ctx, t, "workflow bash script", err, combined)
		res.err = fmt.Errorf("%w: %s", err, combined)
	}
	if raw, rerr := os.ReadFile(filepath.Join(dir, "gcloud.log")); rerr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line != "" {
				res.commands = append(res.commands, line)
			}
		}
	}
	if raw, rerr := os.ReadFile(filepath.Join(dir, "staged.txt")); rerr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line != "" {
				res.stagedFiles = append(res.stagedFiles, line)
			}
		}
	}
	if raw, rerr := os.ReadFile(filepath.Join(dir, "uploaded_manifest.json")); rerr == nil {
		var m map[string]any
		if uerr := json.Unmarshal(raw, &m); uerr != nil {
			t.Fatalf("uploaded manifest is invalid JSON: %v", uerr)
		}
		res.manifest = m
	}
	if raw, rerr := os.ReadFile(outPath); rerr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				res.outputs[k] = v
			}
		}
	}
	if raw, rerr := os.ReadFile(sumPath); rerr == nil {
		res.summary = string(raw)
	}
	return res
}

func replayStageAssets(t *testing.T, script string, opts exitGateReplayOpts) exitGateReplayResult {
	t.Helper()
	return runWorkflowBashScript(t, script, opts, true)
}

func replaySubmitExitGate(t *testing.T, script string, opts exitGateReplayOpts) exitGateReplayResult {
	t.Helper()
	return runWorkflowBashScript(t, script, opts, false)
}

func replayFullReleaseSubmit(t *testing.T, stageScript, submitScript string, opts exitGateReplayOpts) exitGateReplayResult {
	t.Helper()
	if opts.storeDir == "" {
		opts.storeDir = t.TempDir()
	}
	stageRes := replayStageAssets(t, stageScript, opts)
	if stageRes.err != nil {
		return stageRes
	}
	submitOpts := opts
	submitOpts.action = "full_release"
	submitOpts.releaseStagingVersion = stageRes.outputs["staging_version"]
	subRes := replaySubmitExitGate(t, submitScript, submitOpts)
	subRes.stagedFiles = stageRes.stagedFiles
	subRes.commands = append(stageRes.commands, subRes.commands...)
	return subRes
}

func TestReleaseExitGateSubmitScript(t *testing.T) {
	// Ensure .goreleaser.yaml disables direct GitHub release publishing whenever
	// Exit Gate handles publishing so the two paths cannot collide.
	var gr struct {
		Release struct {
			Disable bool `yaml:"disable"`
		} `yaml:"release"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".goreleaser.yaml")), &gr); err != nil {
		t.Fatal(err)
	}
	if !gr.Release.Disable {
		t.Fatal(".goreleaser.yaml must set release.disable: true when publishing via OSS Exit Gate")
	}

	stageStep := findReleaseStep(t, "stage_exit_gate_assets")
	submitStep := findSubmitExitGateStep(t)
	arVersionPattern := regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	commitSHA := "0123456789abcdef0123456789abcdef01234567"

	t.Run("stable_release_with_changelog", func(t *testing.T) {
		storeDir := t.TempDir()
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)
		res := replayFullReleaseSubmit(t, stageStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:         storeDir,
			tag:              "v0.2.0",
			commitSHA:        commitSHA,
			runID:            "987654321",
			forceResubmit:    "false",
			extraDistFiles:   []string{"otelcol-bq_0.2.0_linux_amd64_debug.tar.gz"},
			includeChangelog: true,
		})
		if res.err != nil {
			t.Fatalf("stable release replay failed: %v", res.err)
		}
		if len(res.stagedFiles) != 14 {
			t.Fatalf("staged file count = %d (%v), want 14 (13 assets + EXIT_GATE_CHANGELOG)", len(res.stagedFiles), res.stagedFiles)
		}
		if got := res.outputs["staging_version"]; got != wantVer || !arVersionPattern.MatchString(got) {
			t.Fatalf("staging_version = %q, want deterministic %q", got, wantVer)
		}
		if got := res.outputs["submission_status"]; got != "submitted" {
			t.Fatalf("submission_status = %q, want submitted", got)
		}
		if !strings.Contains(strings.Join(res.commands, "\n"), "storage cp --if-generation-match=0") {
			t.Errorf("expected create-only --if-generation-match=0 upload; commands=%v", res.commands)
		}
		if !strings.Contains(res.summary, "SUBMITTED (PENDING EXIT GATE)") {
			t.Errorf("summary missing pending Exit Gate marker: %q", res.summary)
		}
		assertExitGateManifest(t, res.manifest, "v0.2.0", wantVer, false)
	})

	t.Run("uppercase_prerelease_and_long_tag_stay_bounded_lowercase_in_ar", func(t *testing.T) {
		for _, tag := range []string{
			"v1.2.3-RC.1",
			"v1.2.3-RC." + strings.Repeat("a", 130),
		} {
			wantVer := deterministicStagingVersion(tag, commitSHA)
			res := replayFullReleaseSubmit(t, stageStep.Run, submitStep.Run, exitGateReplayOpts{
				tag:           tag,
				commitSHA:     commitSHA,
				runID:         "111222333",
				forceResubmit: "false",
			})
			if res.err != nil {
				t.Fatalf("tag %q failed: %v", tag, res.err)
			}
			ver := res.outputs["staging_version"]
			if ver != wantVer || !arVersionPattern.MatchString(ver) || len(ver) > 128 {
				t.Fatalf("tag %q produced invalid AR staging version %q (want %q)", tag, ver, wantVer)
			}
			if len(res.stagedFiles) != 13 {
				t.Fatalf("staged file count without changelog = %d, want 13", len(res.stagedFiles))
			}
			assertExitGateManifest(t, res.manifest, tag, wantVer, true)
		}
	})

	t.Run("stage_assets_skips_complete_ar_and_repairs_partial_or_unexpected_ar", func(t *testing.T) {
		storeDir := t.TempDir()
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		req := requiredArchiveFiles("v0.2.0")

		// Seed complete verified 13-file AR package -> stage_exit_gate_assets skips delete & upload.
		seedCompleteARVersion(t, storeDir, "v0.2.0", ver, false)
		completeRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:  storeDir,
			tag:       "v0.2.0",
			commitSHA: commitSHA,
		})
		if completeRes.err != nil {
			t.Fatalf("complete AR staging check failed: %v", completeRes.err)
		}
		if completeRes.outputs["staging_version"] != ver {
			t.Fatalf("staging_version = %q, want %q", completeRes.outputs["staging_version"], ver)
		}
		for _, cmd := range completeRes.commands {
			if strings.HasPrefix(cmd, "artifacts versions delete") || strings.HasPrefix(cmd, "artifacts generic upload") {
				t.Fatalf("complete AR version unexpectedly mutated AR: %s", cmd)
			}
		}

		// Partial AR package (missing checksums.txt.pem) -> deletes partial version
		// and cleanly uploads all 13 verified files.
		partialStore := t.TempDir()
		seedARFiles(t, partialStore, ver, req[:5])
		repairRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:  partialStore,
			tag:       "v0.2.0",
			commitSHA: commitSHA,
		})
		if repairRes.err != nil {
			t.Fatalf("partial AR repair failed: %v", repairRes.err)
		}
		cmdJoined := strings.Join(repairRes.commands, "\n")
		delIdx := strings.Index(cmdJoined, "artifacts versions delete "+ver)
		upIdx := strings.Index(cmdJoined, "artifacts generic upload")
		if delIdx < 0 || upIdx < 0 || delIdx >= upIdx {
			t.Fatalf("expected delete before upload when repairing partial AR, commands:\n%s", cmdJoined)
		}
		if got := listStoreARFiles(t, partialStore, ver); len(got) != 13 {
			t.Fatalf("repaired AR file count = %d (%v), want 13", len(got), got)
		}

		// AR package with unexpected extra file -> deletes poisoned version and re-uploads exact inventory.
		extraStore := t.TempDir()
		seedCompleteARVersion(t, extraStore, "v0.2.0", ver, false)
		if err := os.WriteFile(filepath.Join(extraStore, "ar", ver, "rogue.tar.gz"), []byte("rogue\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		extraRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:  extraStore,
			tag:       "v0.2.0",
			commitSHA: commitSHA,
		})
		if extraRes.err != nil {
			t.Fatalf("unexpected-file AR repair failed: %v", extraRes.err)
		}
		if got := listStoreARFiles(t, extraStore, ver); len(got) != 13 || slices.Contains(got, "rogue.tar.gz") {
			t.Fatalf("repaired AR files = %v, want exact 13 without rogue.tar.gz", got)
		}

		// Local build produced dist/CHANGELOG.md, but existing AR only has the 13
		// core files (missing EXIT_GATE_CHANGELOG) -> deletes and uploads 14 files.
		missingCLStore := t.TempDir()
		seedCompleteARVersion(t, missingCLStore, "v0.2.0", ver, false)
		missingCLRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:         missingCLStore,
			tag:              "v0.2.0",
			commitSHA:        commitSHA,
			includeChangelog: true,
		})
		if missingCLRes.err != nil {
			t.Fatalf("missing EXIT_GATE_CHANGELOG repair failed: %v", missingCLRes.err)
		}
		if got := listStoreARFiles(t, missingCLStore, ver); len(got) != 14 || !slices.Contains(got, "EXIT_GATE_CHANGELOG") {
			t.Fatalf("repaired AR files = %v, want 14 including EXIT_GATE_CHANGELOG", got)
		}

		// AR has stale EXIT_GATE_CHANGELOG with wrong digest while dist/CHANGELOG.md
		// exists -> deletes stale version and uploads matching changelog.
		staleCLStore := t.TempDir()
		seedCompleteARVersion(t, staleCLStore, "v0.2.0", ver, true)
		if err := os.WriteFile(filepath.Join(staleCLStore, "ar", ver, "EXIT_GATE_CHANGELOG"), []byte("stale changelog\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		staleCLRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:         staleCLStore,
			tag:              "v0.2.0",
			commitSHA:        commitSHA,
			includeChangelog: true,
		})
		if staleCLRes.err != nil {
			t.Fatalf("stale EXIT_GATE_CHANGELOG repair failed: %v", staleCLRes.err)
		}
		gotCL, err := os.ReadFile(filepath.Join(staleCLStore, "ar", ver, "EXIT_GATE_CHANGELOG"))
		if err != nil || string(gotCL) != "## Release notes\n" {
			t.Fatalf("repaired EXIT_GATE_CHANGELOG = (%q, %v), want fresh release notes", string(gotCL), err)
		}

		// Local build has empty/absent changelog, while AR still holds an unexpected
		// leftover EXIT_GATE_CHANGELOG -> repairs back to 13 exact files.
		leftoverCLStore := t.TempDir()
		seedCompleteARVersion(t, leftoverCLStore, "v0.2.0", ver, true)
		leftoverRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:         leftoverCLStore,
			tag:              "v0.2.0",
			commitSHA:        commitSHA,
			includeChangelog: false,
		})
		if leftoverRes.err != nil {
			t.Fatalf("leftover EXIT_GATE_CHANGELOG repair failed: %v", leftoverRes.err)
		}
		if got := listStoreARFiles(t, leftoverCLStore, ver); len(got) != 13 || slices.Contains(got, "EXIT_GATE_CHANGELOG") {
			t.Fatalf("repaired AR files = %v, want exact 13 without EXIT_GATE_CHANGELOG", got)
		}
	})

	t.Run("stage_assets_preserves_complete_package_on_cosign_verifier_outage", func(t *testing.T) {
		storeDir := t.TempDir()
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		seedCompleteARVersion(t, storeDir, "v0.2.0", ver, true)

		res := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:         storeDir,
			tag:              "v0.2.0",
			commitSHA:        commitSHA,
			includeChangelog: true,
			dockerEnv:        map[string]string{"FAKE_COSIGN_VERIFY_BLOB_FAIL": "1"},
		})
		if res.err == nil {
			t.Fatal("stage_exit_gate_assets succeeded despite cosign verify-blob outage")
		}
		if !strings.Contains(res.err.Error(), "staged package preserved") {
			t.Fatalf("expected indeterminate verifier preservation message, got: %v", res.err)
		}
		for _, cmd := range res.commands {
			if strings.HasPrefix(cmd, "artifacts versions delete") || strings.HasPrefix(cmd, "artifacts generic upload") {
				t.Fatalf("verifier outage wiped or re-uploaded complete AR package: %s", cmd)
			}
		}
		if got := listStoreARFiles(t, storeDir, ver); len(got) != 14 {
			t.Fatalf("preserved AR file count = %d (%v), want all 14 files intact", len(got), got)
		}
	})

	t.Run("dedup_skips_duplicate_upload_on_retry_and_uses_existing_staging_version", func(t *testing.T) {
		storeDir := t.TempDir()
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)
		first := replayFullReleaseSubmit(t, stageStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:      storeDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "987654321",
			forceResubmit: "false",
		})
		if first.err != nil {
			t.Fatalf("initial submit failed: %v", first.err)
		}
		res := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "987654321",
			forceResubmit:       "false",
			action:              "submit_staged",
			preflightStagingVer: wantVer,
		})
		if res.err != nil {
			t.Fatalf("dedup retry failed: %v", res.err)
		}
		if res.outputs["submission_status"] != "already_submitted" {
			t.Fatalf("submission_status = %q, want already_submitted", res.outputs["submission_status"])
		}
		if res.outputs["staging_version"] != wantVer {
			t.Fatalf("staging_version on duplicate retry = %q, want %q", res.outputs["staging_version"], wantVer)
		}
		for _, cmd := range res.commands {
			if strings.HasPrefix(cmd, "artifacts generic upload") || strings.HasPrefix(cmd, "storage cp") {
				t.Fatalf("duplicate retry must not upload AR package or manifest: %s", cmd)
			}
		}
		wantCmd := `gh workflow run release.yml --ref "v0.2.0" -f tag="v0.2.0" -f force_resubmit=true`
		if !strings.Contains(res.summary, "ALREADY SUBMITTED (SKIPPED DUPLICATE)") || !strings.Contains(res.summary, wantCmd) {
			t.Errorf("summary missing duplicate skip note or full --ref dispatch command %q:\n%s", wantCmd, res.summary)
		}
	})

	t.Run("rejects_unreadable_corrupt_or_mismatched_existing_manifest", func(t *testing.T) {
		checkSubmissionStep := findJobStep(t, "preflight", readSupplyChainBundle(t).wf.Jobs.Preflight.Steps, "check_submission")
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		tagSum := sha256.Sum256([]byte("v0.2.0"))
		tagHash := hex.EncodeToString(tagSum[:])[:12]
		commitShort := commitSHA[:12]
		existingPrimary := fmt.Sprintf("bq-otel-exporter/githubreleases/manifests/manifest-%s-%s.json", tagHash, commitShort)
		existingForced := fmt.Sprintf("bq-otel-exporter/githubreleases/manifests/manifest-%s-%s-r987654321.json", tagHash, commitShort)
		validBody := fmt.Sprintf(`{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":%q}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, ver)
		wrongCommitVer := "t-" + tagHash + "-ffffffffffff"
		wrongTagHashVer := "t-000000000000-" + commitShort

		for _, tc := range []struct {
			name     string
			manifest string
			jsonBody string
			catErr   bool
			force    string
		}{
			{"unreadable_primary", existingPrimary, "", true, "false"},
			{"corrupt_empty_object_primary", existingPrimary, "{}", false, "false"},
			{"wrong_tag_primary", existingPrimary, fmt.Sprintf(`{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":%q}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.9.9","is_draft":true,"is_prerelease":false}}}`, ver), false, "false"},
			{"wrong_package_primary", existingPrimary, fmt.Sprintf(`{"publish_all":false,"publishing_groups":[{"packages":[{"name":"other-pkg","version":%q}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, ver), false, "false"},
			{"boolean_version_primary", existingPrimary, `{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":true}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, false, "false"},
			{"numeric_version_primary", existingPrimary, `{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":17}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, false, "false"},
			{"corrupt_empty_object_forced", existingForced, "{}", false, "true"},
			{"multi_doc_trailing_empty_object_primary", existingPrimary, validBody + "\n{}", false, "false"},
			{"multi_doc_trailing_publish_all_true_primary", existingPrimary, validBody + "\n" + `{"publish_all":true}`, false, "false"},
			{"multi_doc_trailing_empty_object_forced", existingForced, validBody + "\n{}", false, "true"},
			{"wrong_commit_staging_version_primary", existingPrimary, fmt.Sprintf(`{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":%q}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, wrongCommitVer), false, "false"},
			{"wrong_tag_hash_staging_version_primary", existingPrimary, fmt.Sprintf(`{"publish_all":false,"publishing_groups":[{"packages":[{"name":"bq-otel-exporter","version":%q}]}],"registry_config":{"github_releases":{"name":"otelcol-bq 0.2.0","tag":"v0.2.0","is_draft":true,"is_prerelease":false}}}`, wrongTagHashVer), false, "false"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				subRes := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
					tag:                   "v0.2.0",
					commitSHA:             commitSHA,
					runID:                 "987654321",
					forceResubmit:         tc.force,
					action:                "full_release",
					releaseStagingVersion: ver,
					existingManifest:      tc.manifest,
					existingJSON:          tc.jsonBody,
					catError:              tc.catErr,
				})
				if subRes.err == nil {
					t.Fatalf("submit-exit-gate accepted %s manifest: outputs=%v", tc.name, subRes.outputs)
				}
				for _, cmd := range subRes.commands {
					if strings.HasPrefix(cmd, "storage cp") {
						t.Fatalf("submit-exit-gate wrote manifest despite %s failure: %s", tc.name, cmd)
					}
				}
				preRes := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
					tag:              "v0.2.0",
					commitSHA:        commitSHA,
					runID:            "987654321",
					forceResubmit:    tc.force,
					existingManifest: tc.manifest,
					existingJSON:     tc.jsonBody,
					catError:         tc.catErr,
				}, false)
				if preRes.err == nil {
					t.Fatalf("preflight accepted %s manifest: outputs=%v", tc.name, preRes.outputs)
				}
			})
		}

		t.Run("multi_doc_objects_describe_promote_eligible_fails_closed", func(t *testing.T) {
			preMultiDesc := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
				tag:              "v0.2.0",
				commitSHA:        commitSHA,
				runID:            "987654321",
				forceResubmit:    "false",
				existingManifest: existingPrimary,
				existingJSON:     validBody,
				dockerEnv: map[string]string{
					"EXIT_GATE_DESCRIBE_BODY": "{}\n" + `{"custom_fields":{"promote_eligible":"true"}}`,
				},
			}, false)
			if preMultiDesc.err == nil {
				t.Fatalf("preflight accepted multi-doc objects describe output: outputs=%v", preMultiDesc.outputs)
			}
		})
	})

	t.Run("verify_origin_tag_blocks_moved_or_withdrawn_tag_in_submit_exit_gate", func(t *testing.T) {
		okStore := t.TempDir()
		// Real bare origin repository with an annotated v0.2.0 tag -> succeeds.
		// Leave commitSHA empty so runWorkflowBashScript resolves the seeded commit
		// dynamically, and derive expected staging_version from the result.
		okRes := runWorkflowBashScript(t, stageStep.Run, exitGateReplayOpts{
			storeDir:     okStore,
			tag:          "v0.2.0",
			runID:        "801",
			withOrigin:   true,
			annotatedTag: true,
		}, true)
		if okRes.err != nil {
			t.Fatalf("stage with real annotated origin failed: %v", okRes.err)
		}

		realGitBin, err := exec.LookPath("git")
		if err != nil {
			t.Fatalf("looking up real git: %v", err)
		}

		// Seed complete AR under a fixed real commit in an isolated bare repo test,
		// testing both pre-start mutation and mid-flight TOCTOU mutation between
		// initial verify_origin_release_tag and final verify_origin_release_tag.
		type realOriginSubmitResult struct {
			res        exitGateReplayResult
			gitCalls   [][]string
			cosignLog  [][]string
			ghLogCalls [][]string
		}
		runRealOriginSubmit := func(t *testing.T, retag, withdraw, midFlight bool) realOriginSubmitResult {
			t.Helper()
			dir := t.TempDir()
			originDir := filepath.Join(dir, "origin.git")
			seedDir := filepath.Join(dir, "seed")
			for _, sub := range []string{originDir, seedDir} {
				if err := os.Mkdir(sub, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			runGit := func(workDir string, args ...string) string {
				t.Helper()
				gitCtx, gitCancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer gitCancel()
				cmd := newBoundedCommand(gitCtx, realGitBin, args...)
				cmd.Dir = workDir
				cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v: %s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			runGit(originDir, "init", "--bare", "-b", "main")
			runGit(seedDir, "init", "-b", "main")
			runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "v0.2.0")
			runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "tag", "-a", "v0.2.0", "-m", "release v0.2.0")
			runGit(seedDir, "remote", "add", "origin", originDir)
			runGit(seedDir, "push", "origin", "main", "--tags")
			taggedSHA := runGit(seedDir, "rev-parse", "HEAD")

			storeDir := t.TempDir()
			ver := deterministicStagingVersion("v0.2.0", taggedSHA)
			seedCompleteARVersion(t, storeDir, "v0.2.0", ver, true)

			if !midFlight && withdraw {
				runGit(seedDir, "push", "origin", "--delete", "v0.2.0")
			}
			if !midFlight && retag {
				runGit(seedDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-m", "moved tag")
				runGit(seedDir, "tag", "-f", "v0.2.0")
				runGit(seedDir, "push", "--force", "origin", "refs/tags/v0.2.0")
			}

			// Run submit_exit_gate.sh with cwd containing origin remote pointing at originDir.
			workDir := t.TempDir()
			binDir := filepath.Join(workDir, "bin")
			runnerTemp := filepath.Join(workDir, "runner_temp")
			for _, name := range []string{binDir, runnerTemp} {
				if err := os.Mkdir(name, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			stageReleaseScripts(t, workDir)
			writeFakeGcloud(t, binDir)
			writeFakeDockerAndCosign(t, binDir)
			gitLogPath := filepath.Join(workDir, "git.log")
			cosignLogPath := filepath.Join(workDir, "cosign.log")
			ghLogPath := filepath.Join(workDir, "gh.log")
			gitWrapper := `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "ls-remote" && -n "${TOCTOU_GIT_LOG:-}" ]]; then
  printf '%s\t' "$@" >> "${TOCTOU_GIT_LOG}"
  printf '\n' >> "${TOCTOU_GIT_LOG}"
fi
exec "${TOCTOU_REAL_GIT}" "$@"
`
			if err := os.WriteFile(filepath.Join(binDir, "git"), []byte(gitWrapper), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(binDir, "gh"), filepath.Join(binDir, "gh.real")); err != nil {
				t.Fatal(err)
			}
			ghWrapper := `#!/usr/bin/env bash
set -euo pipefail
"$(dirname "$0")/gh.real" "$@"
if [[ "${TOCTOU_MIDFLIGHT:-0}" == "1" && "${1:-}" == "attestation" && "${2:-}" == "verify" && "${3:-}" == */EXIT_GATE_CHANGELOG ]]; then
  if [[ "${TOCTOU_ACTION:-}" == "withdraw" ]]; then
    "${TOCTOU_REAL_GIT}" -C "${TOCTOU_SEED_DIR}" push origin --delete "${RELEASE_TAG}" >/dev/null 2>&1
  elif [[ "${TOCTOU_ACTION:-}" == "retag" ]]; then
    "${TOCTOU_REAL_GIT}" -C "${TOCTOU_SEED_DIR}" -c user.name=Test -c user.email=test@example.com commit --allow-empty -m "moved tag" >/dev/null 2>&1
    "${TOCTOU_REAL_GIT}" -C "${TOCTOU_SEED_DIR}" tag -f "${RELEASE_TAG}" >/dev/null 2>&1
    "${TOCTOU_REAL_GIT}" -C "${TOCTOU_SEED_DIR}" push --force origin "refs/tags/${RELEASE_TAG}" >/dev/null 2>&1
  fi
fi
`
			if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghWrapper), 0o700); err != nil {
				t.Fatal(err)
			}
			runGit(workDir, "init", "-q", "-b", "main")
			runGit(workDir, "remote", "add", "origin", originDir)

			outPath := filepath.Join(workDir, "github_output")
			sumPath := filepath.Join(workDir, "github_summary")
			for _, p := range []string{outPath, sumPath} {
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			toctouAction := ""
			if midFlight {
				if withdraw {
					toctouAction = "withdraw"
				} else if retag {
					toctouAction = "retag"
				}
			}
			midFlag := "0"
			if midFlight {
				midFlag = "1"
			}
			stepCtx, stepCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer stepCancel()
			cmd := newBoundedBashCommand(stepCtx, "--noprofile", "--norc", "-c", submitStep.Run)
			cmd.Dir = workDir
			cmd.Env = cleanBashEnv(
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_CONFIG_SYSTEM=/dev/null",
				"RUNNER_TEMP="+runnerTemp,
				"GITHUB_OUTPUT="+outPath,
				"GITHUB_STEP_SUMMARY="+sumPath,
				"RELEASE_TAG=v0.2.0",
				"COMMIT_SHA="+taggedSHA,
				"RUN_ID=805",
				"FORCE_RESUBMIT=false",
				"ACTION=submit_staged",
				"PREFLIGHT_STAGING_VERSION="+ver,
				"GH_TOKEN=test-gh-token",
				"GITHUB_REPOSITORY=GoogleCloudPlatform/BQ-OTEL-Exporter",
				"EXIT_GATE_TEST_DIR="+workDir,
				"EXIT_GATE_STORE_DIR="+storeDir,
				"FAKE_COSIGN_LOG="+cosignLogPath,
				"FAKE_GH_LOG="+ghLogPath,
				"TOCTOU_REAL_GIT="+realGitBin,
				"TOCTOU_GIT_LOG="+gitLogPath,
				"TOCTOU_SEED_DIR="+seedDir,
				"TOCTOU_MIDFLIGHT="+midFlag,
				"TOCTOU_ACTION="+toctouAction,
			)
			out, err := cmd.CombinedOutput()
			var res exitGateReplayResult
			if err != nil {
				failIfBoundedCommandTimedOut(stepCtx, t, "submit_staged script", err, out)
				res.err = fmt.Errorf("%w: %s", err, out)
			}
			if raw, rerr := os.ReadFile(filepath.Join(workDir, "gcloud.log")); rerr == nil {
				for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
					if line != "" {
						res.commands = append(res.commands, line)
					}
				}
			}
			if raw, rerr := os.ReadFile(outPath); rerr == nil {
				res.outputs = map[string]string{}
				for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
					if k, v, ok := strings.Cut(line, "="); ok {
						res.outputs[k] = v
					}
				}
			}
			if listStoreManifests(t, storeDir) != nil {
				res.stagedFiles = listStoreManifests(t, storeDir)
			}
			return realOriginSubmitResult{
				res:        res,
				gitCalls:   readTabLog(t, gitLogPath),
				cosignLog:  readTabLog(t, cosignLogPath),
				ghLogCalls: readTabLog(t, ghLogPath),
			}
		}

		resValid := runRealOriginSubmit(t, false, false, false)
		if resValid.res.err != nil || resValid.res.outputs["submission_status"] != "submitted" || len(resValid.res.stagedFiles) != 1 || len(resValid.gitCalls) != 2 {
			t.Fatalf("real annotated origin submit failed: err=%v outputs=%v manifests=%v gitCalls=%d", resValid.res.err, resValid.res.outputs, resValid.res.stagedFiles, len(resValid.gitCalls))
		}
		resMoved := runRealOriginSubmit(t, true, false, false)
		if resMoved.res.err == nil || len(resMoved.res.stagedFiles) != 0 {
			t.Fatalf("moved origin tag submitted manifest: err=%v manifests=%v", resMoved.res.err, resMoved.res.stagedFiles)
		}
		resDeleted := runRealOriginSubmit(t, false, true, false)
		if resDeleted.res.err == nil || len(resDeleted.res.stagedFiles) != 0 {
			t.Fatalf("withdrawn origin tag submitted manifest: err=%v manifests=%v", resDeleted.res.err, resDeleted.res.stagedFiles)
		}
		for _, toctouCase := range []struct {
			name     string
			retag    bool
			withdraw bool
		}{
			{"midflight_retag_between_initial_check_and_upload", true, false},
			{"midflight_withdraw_between_initial_check_and_upload", false, true},
		} {
			t.Run(toctouCase.name, func(t *testing.T) {
				got := runRealOriginSubmit(t, toctouCase.retag, toctouCase.withdraw, true)
				if got.res.err == nil {
					t.Fatalf("%s unexpectedly succeeded: outputs=%v", toctouCase.name, got.res.outputs)
				}
				if len(got.res.stagedFiles) != 0 {
					t.Fatalf("%s uploaded manifest despite TOCTOU tag mutation: %v", toctouCase.name, got.res.stagedFiles)
				}
				for _, cmd := range got.res.commands {
					if strings.HasPrefix(cmd, "storage cp") {
						t.Fatalf("%s reached gcloud storage cp despite final tag check: %s", toctouCase.name, cmd)
					}
				}
				if len(got.cosignLog) == 0 || len(got.ghLogCalls) == 0 {
					t.Fatalf("%s aborted before artifact/changelog verification completed (cosign=%v gh=%v)", toctouCase.name, got.cosignLog, got.ghLogCalls)
				}
				if len(got.gitCalls) != 2 {
					t.Fatalf("%s expected 2 git ls-remote calls (initial + final), got %d (%v)", toctouCase.name, len(got.gitCalls), got.gitCalls)
				}
			})
		}
	})

	t.Run("changelog_attestation_verified_on_staged_retry_and_rejects_tampered_or_unattested", func(t *testing.T) {
		checkSubmissionStep := findJobStep(t, "preflight", readSupplyChainBundle(t).wf.Jobs.Preflight.Steps, "check_submission")
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		wantDigest := "sha256:" + strings.Repeat("c", 64)
		clSum := sha256.Sum256([]byte("## Release notes\n"))
		goodCLDigest := hex.EncodeToString(clSum[:])
		otherCLDigest := strings.Repeat("f", 64)

		storeDir := t.TempDir()
		seedCompleteARVersion(t, storeDir, "v0.2.0", ver, true)

		// Matching attested EXIT_GATE_CHANGELOG passes preflight submit_staged and both submit-exit-gate modes.
		preOK := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
			storeDir: storeDir, tag: "v0.2.0", commitSHA: commitSHA, runID: "901", forceResubmit: "false",
			dockerEnv: map[string]string{
				"FAKE_OCI_DEFAULT_CODE":             "200",
				"FAKE_OCI_DEFAULT_DIGEST":           wantDigest,
				"FAKE_GH_ATTESTED_CHANGELOG_SHA256": goodCLDigest,
			},
		}, false)
		if preOK.err != nil || preOK.outputs["action"] != "submit_staged" {
			t.Fatalf("attested changelog preflight = (%v, %v), want action=submit_staged", preOK.err, preOK.outputs)
		}
		sawCLAttest := false
		for _, call := range preOK.ghCalls {
			if len(call) >= 3 && call[0] == "attestation" && call[1] == "verify" && strings.HasSuffix(call[2], "/EXIT_GATE_CHANGELOG") {
				if !slices.Contains(call, "--source-digest") || !slices.Contains(call, commitSHA) || !slices.Contains(call, "--format") {
					t.Fatalf("preflight changelog attestation call missing --source-digest or --format json: %q", call)
				}
				sawCLAttest = true
			}
		}
		if !sawCLAttest {
			t.Fatalf("preflight did not call gh attestation verify on EXIT_GATE_CHANGELOG: %q", preOK.ghCalls)
		}

		for _, actionMode := range []string{"submit_staged", "resubmit_existing"} {
			modeStore := t.TempDir()
			seedCompleteARVersion(t, modeStore, "v0.2.0", ver, true)
			forceVal := "false"
			if actionMode == "resubmit_existing" {
				forceVal = "true"
			}
			subOK := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
				storeDir:            modeStore,
				tag:                 "v0.2.0",
				commitSHA:           commitSHA,
				runID:               "902",
				forceResubmit:       forceVal,
				action:              actionMode,
				preflightStagingVer: ver,
				priorStagingVersion: ver,
				dockerEnv:           map[string]string{"FAKE_GH_ATTESTED_CHANGELOG_SHA256": goodCLDigest},
			})
			if subOK.err != nil || subOK.outputs["submission_status"] != "submitted" {
				t.Fatalf("attested changelog %s submit = (%v, %v), want submitted", actionMode, subOK.err, subOK.outputs)
			}

			// If EXIT_GATE_CHANGELOG is swapped, unattested, or backed only by a
			// differently named subject (e.g. checksums.txt) or wrong commit digest,
			// submit-exit-gate must fail closed before writing manifest.
			for _, badCase := range []struct {
				name string
				env  map[string]string
			}{
				{
					name: "wrong_attested_digest",
					env:  map[string]string{"FAKE_GH_ATTESTED_CHANGELOG_SHA256": otherCLDigest},
				},
				{
					name: "unattested",
					env:  map[string]string{"FAKE_GH_CHANGELOG_ATTESTATION_FAIL": "1"},
				},
				{
					name: "wrong_subject_name_checksums_txt",
					env: map[string]string{
						"FAKE_GH_ATTESTED_CHANGELOG_SHA256": goodCLDigest,
						"FAKE_GH_ATTESTED_SUBJECT_NAME":     "checksums.txt",
					},
				},
				{
					name: "wrong_json_subject_digest",
					env: map[string]string{
						"FAKE_GH_ATTESTED_CHANGELOG_SHA256": goodCLDigest,
						"FAKE_GH_ATTESTED_SUBJECT_NAME":     "EXIT_GATE_CHANGELOG",
						"FAKE_GH_JSON_SUBJECT_SHA256":       otherCLDigest,
					},
				},
			} {
				badStore := t.TempDir()
				seedCompleteARVersion(t, badStore, "v0.2.0", ver, true)
				subBad := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
					storeDir:            badStore,
					tag:                 "v0.2.0",
					commitSHA:           commitSHA,
					runID:               "903",
					forceResubmit:       forceVal,
					action:              actionMode,
					preflightStagingVer: ver,
					priorStagingVersion: ver,
					dockerEnv:           badCase.env,
				})
				if subBad.err == nil || len(listStoreManifests(t, badStore)) != 0 {
					t.Fatalf("submit-exit-gate (%s/%s) failed open on compromised changelog: err=%v manifests=%v", actionMode, badCase.name, subBad.err, listStoreManifests(t, badStore))
				}
			}
		}

		// Preflight must also fail closed if EXIT_GATE_CHANGELOG fails digest, subject name, or source-digest verification.
		for _, preBadCase := range []struct {
			name string
			env  map[string]string
		}{
			{
				name: "wrong_attested_digest",
				env:  map[string]string{"FAKE_GH_ATTESTED_CHANGELOG_SHA256": otherCLDigest},
			},
			{
				name: "wrong_subject_name_checksums_txt",
				env: map[string]string{
					"FAKE_GH_ATTESTED_CHANGELOG_SHA256": goodCLDigest,
					"FAKE_GH_ATTESTED_SUBJECT_NAME":     "checksums.txt",
				},
			},
			{
				name: "wrong_json_subject_digest",
				env: map[string]string{
					"FAKE_GH_ATTESTED_CHANGELOG_SHA256": goodCLDigest,
					"FAKE_GH_ATTESTED_SUBJECT_NAME":     "EXIT_GATE_CHANGELOG",
					"FAKE_GH_JSON_SUBJECT_SHA256":       otherCLDigest,
				},
			},
		} {
			env := map[string]string{
				"FAKE_OCI_DEFAULT_CODE":   "200",
				"FAKE_OCI_DEFAULT_DIGEST": wantDigest,
			}
			maps.Copy(env, preBadCase.env)
			if preBad := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
				storeDir: storeDir, tag: "v0.2.0", commitSHA: commitSHA, runID: "904", forceResubmit: "false",
				dockerEnv: env,
			}, false); preBad.err == nil {
				t.Fatalf("preflight failed open on compromised changelog (%s): outputs=%v", preBadCase.name, preBad.outputs)
			}
		}

		// Release with no generated changelog (13 AR files) succeeds cleanly in
		// resubmit_existing and full_release, whereas submit_staged MUST fail closed
		// when EXIT_GATE_CHANGELOG is missing.
		noCLStore := t.TempDir()
		seedCompleteARVersion(t, noCLStore, "v0.2.0", ver, false)
		subNoCL := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir: noCLStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "905", forceResubmit: "true",
			action: "resubmit_existing", priorStagingVersion: ver,
			dockerEnv: map[string]string{"FAKE_GH_CHANGELOG_ATTESTATION_FAIL": "1"},
		})
		if subNoCL.err != nil || subNoCL.outputs["submission_status"] != "submitted" {
			t.Fatalf("13-file release without changelog failed resubmit_existing submit-exit-gate: (%v, %v)", subNoCL.err, subNoCL.outputs)
		}
		fullNoCLStore := t.TempDir()
		seedCompleteARVersion(t, fullNoCLStore, "v0.2.0", ver, false)
		subFullNoCL := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir: fullNoCLStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "906", forceResubmit: "false",
			action: "full_release", releaseStagingVersion: ver,
		})
		if subFullNoCL.err != nil || subFullNoCL.outputs["submission_status"] != "submitted" {
			t.Fatalf("13-file full_release without changelog failed submit-exit-gate: (%v, %v)", subFullNoCL.err, subFullNoCL.outputs)
		}

		stagedNoCLStore := t.TempDir()
		seedCompleteARVersion(t, stagedNoCLStore, "v0.2.0", ver, false)
		subStagedNoCL := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir: stagedNoCLStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "907", forceResubmit: "false",
			action: "submit_staged", preflightStagingVer: ver,
		})
		if subStagedNoCL.err == nil || len(listStoreManifests(t, stagedNoCLStore)) != 0 {
			t.Fatalf("submit_staged succeeded without required EXIT_GATE_CHANGELOG: err=%v manifests=%v", subStagedNoCL.err, listStoreManifests(t, stagedNoCLStore))
		}

		// Query/parse error while checking EXIT_GATE_CHANGELOG presence must fail
		// closed across all actions and never skip changelog verification.
		realJQBin, jqErr := exec.LookPath("jq")
		if jqErr != nil {
			t.Fatalf("looking up real jq: %v", jqErr)
		}
		buildFailChangelogJQShim := func(jqBin string) string {
			return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  if [[ "$arg" == *'any(.[]; .fname == "EXIT_GATE_CHANGELOG")'* ]]; then
    echo "jq: simulated changelog inspection error" >&2
    exit 5
  fi
done
exec %s "$@"
`, posixSingleQuote(jqBin))
		}
		failChangelogJQ := buildFailChangelogJQShim(realJQBin)
		for _, mode := range []string{"full_release", "submit_staged", "resubmit_existing"} {
			jqErrStore := t.TempDir()
			seedCompleteARVersion(t, jqErrStore, "v0.2.0", ver, true)
			forceVal := "false"
			if mode == "resubmit_existing" {
				forceVal = "true"
			}
			subJQErr := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
				storeDir: jqErrStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "908", forceResubmit: forceVal,
				action: mode, releaseStagingVersion: ver, preflightStagingVer: ver, priorStagingVersion: ver,
				extraBins: map[string]string{"jq": failChangelogJQ},
			})
			if subJQErr.err == nil || len(listStoreManifests(t, jqErrStore)) != 0 ||
				!strings.Contains(subJQErr.combinedOut, "simulated changelog inspection error") {
				t.Fatalf("submit-exit-gate (%s) failed open or aborted before changelog jq query: err=%v manifests=%v out=%s",
					mode, subJQErr.err, listStoreManifests(t, jqErrStore), subJQErr.combinedOut)
			}
		}

		// Ensure the failChangelogJQ shim quotes paths containing $, backticks,
		// single quotes, and spaces without shell expansion under set -euo pipefail.
		advDir := filepath.Join(t.TempDir(), "tmp$dollar `echo pwned` 'q' space")
		if err := os.MkdirAll(advDir, 0o755); err != nil {
			t.Fatal(err)
		}
		advJQTarget := filepath.Join(advDir, "jq$bin `echo pwned` 'q' space")
		if err := os.Symlink(realJQBin, advJQTarget); err != nil {
			t.Fatal(err)
		}
		advJQShim := filepath.Join(advDir, "jq")
		if err := os.WriteFile(advJQShim, []byte(buildFailChangelogJQShim(advJQTarget)), 0o700); err != nil {
			t.Fatal(err)
		}
		passCtx, passCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer passCancel()
		passOut, passErr := newBoundedCommand(passCtx, advJQShim, "-n", "42").CombinedOutput()
		if passErr != nil {
			failIfBoundedCommandTimedOut(passCtx, t, "adv failChangelogJQ pass-through", passErr, passOut)
			t.Fatalf("failChangelogJQ pass-through with adversarial path failed: %v\n%s", passErr, passOut)
		}
		if strings.TrimSpace(string(passOut)) != "42" {
			t.Fatalf("failChangelogJQ pass-through output = %q, want 42", string(passOut))
		}
		verifyFailChangelogJQProbe := func(tb testing.TB, shimPath string, timeout time.Duration) {
			tb.Helper()
			failCtx, failCancel := context.WithTimeout(tb.Context(), timeout)
			defer failCancel()
			failOut, failErr := newBoundedCommand(failCtx, shimPath, `any(.[]; .fname == "EXIT_GATE_CHANGELOG")`).CombinedOutput()
			failIfBoundedCommandTimedOut(failCtx, tb, "adv failChangelogJQ rejection", failErr, failOut)
			var exitErr *exec.ExitError
			isExit5 := errors.As(failErr, &exitErr) && exitErr.ExitCode() == 5
			hasSimErr := strings.Contains(string(failOut), "simulated changelog inspection error")
			if !isExit5 || !hasSimErr {
				tb.Fatalf("got (%v, %q), want exit code 5 with simulated error", failErr, string(failOut))
			}
		}
		verifyFailChangelogJQProbe(t, advJQShim, 10*time.Second)

		// Prove a hanging shim that prints the marker and sleeps
		// is caught as a bounded-command timeout rather than
		// accepted as an exit-5 rejection.
		timeoutJQShim := filepath.Join(advDir, "jq-timeout")
		timeoutShimBody := strings.Replace(buildFailChangelogJQShim(advJQTarget), "exit 5", "sleep 30", 1)
		if err := os.WriteFile(timeoutJQShim, []byte(timeoutShimBody), 0o700); err != nil {
			t.Fatal(err)
		}
		timeoutFatalled, timeoutMsg := runWithFatalCapture(t, func(tb testing.TB) {
			verifyFailChangelogJQProbe(tb, timeoutJQShim, 1*time.Second)
		})
		hasTimeoutDiag := strings.Contains(timeoutMsg, "adv failChangelogJQ rejection timed out or was canceled")
		hasTimeoutMarker := strings.Contains(timeoutMsg, "simulated changelog inspection error")
		if !timeoutFatalled || !hasTimeoutDiag || !hasTimeoutMarker {
			t.Fatalf("got fatalled=%v msg=%q, want loud timeout Fatalf with marker", timeoutFatalled, timeoutMsg)
		}

		// Mismatched STAGING_VERSION binding is rejected across all submit modes.
		wrongVer := "t-000000000000-" + commitSHA[:12]
		for _, mode := range []string{"full_release", "submit_staged", "resubmit_existing"} {
			badVerStore := t.TempDir()
			seedCompleteARVersion(t, badVerStore, "v0.2.0", wrongVer, true)
			subBadVer := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
				storeDir: badVerStore, tag: "v0.2.0", commitSHA: commitSHA, runID: "909", forceResubmit: "false",
				action: mode, releaseStagingVersion: wrongVer, preflightStagingVer: wrongVer, priorStagingVersion: wrongVer,
			})
			if subBadVer.err == nil || len(listStoreManifests(t, badVerStore)) != 0 {
				t.Fatalf("submit-exit-gate (%s) accepted mismatched STAGING_VERSION %q: err=%v manifests=%v", mode, wrongVer, subBadVer.err, listStoreManifests(t, badVerStore))
			}
		}
	})

	t.Run("force_resubmit_keys_manifest_on_run_id_only_so_rerun_skips_duplicate", func(t *testing.T) {
		storeDir := t.TempDir()
		wantVer := deterministicStagingVersion("v0.2.0", commitSHA)
		run1Attempt1 := replayFullReleaseSubmit(t, stageStep.Run, submitStep.Run, exitGateReplayOpts{
			storeDir:      storeDir,
			tag:           "v0.2.0",
			commitSHA:     commitSHA,
			runID:         "101",
			forceResubmit: "true",
		})
		if run1Attempt1.err != nil {
			t.Fatalf("forced run 101 attempt 1 failed: %v", run1Attempt1.err)
		}
		if !strings.HasSuffix(run1Attempt1.outputs["manifest_uri"], "-r101.json") {
			t.Fatalf("manifest_uri = %q, want -r101.json (keyed by run_id)", run1Attempt1.outputs["manifest_uri"])
		}
		assertExitGateManifest(t, run1Attempt1.manifest, "v0.2.0", wantVer, false)

		run1Attempt2 := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "101",
			forceResubmit:       "true",
			action:              "resubmit_existing",
			priorStagingVersion: wantVer,
		})
		if run1Attempt2.err != nil {
			t.Fatalf("forced run 101 attempt 2 failed: %v", run1Attempt2.err)
		}
		if run1Attempt2.outputs["submission_status"] != "already_submitted" || run1Attempt2.outputs["staging_version"] != wantVer {
			t.Fatalf("forced rerun outputs = %v, want already_submitted %q", run1Attempt2.outputs, wantVer)
		}
		for _, cmd := range run1Attempt2.commands {
			if strings.HasPrefix(cmd, "artifacts generic upload") || strings.HasPrefix(cmd, "storage cp") {
				t.Fatalf("forced rerun attempted duplicate upload: %s", cmd)
			}
		}
		if got := listStoreManifests(t, storeDir); len(got) != 1 || !strings.HasSuffix(got[0], "-r101.json") {
			t.Fatalf("stored manifests after forced rerun = %v, want single -r101.json manifest", got)
		}

		// Fresh RUN_ID=102 submits -r102.json reusing wantVer.
		run2 := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "102",
			forceResubmit:       "true",
			action:              "resubmit_existing",
			priorStagingVersion: wantVer,
		})
		if run2.err != nil {
			t.Fatalf("fresh forced dispatch 102 failed: %v", run2.err)
		}
		if run2.outputs["submission_status"] != "submitted" || !strings.HasSuffix(run2.outputs["manifest_uri"], "-r102.json") {
			t.Fatalf("run2 outputs = %v, want submitted manifest ending in -r102.json", run2.outputs)
		}
		assertExitGateManifest(t, run2.manifest, "v0.2.0", wantVer, false)
		if got := listStoreManifests(t, storeDir); len(got) != 2 {
			t.Fatalf("stored manifests after fresh forced dispatch = %v, want 2 manifests (-r101.json and -r102.json)", got)
		}
	})

	t.Run("submit_staged_submits_verified_ar_package_and_fails_when_ar_empty", func(t *testing.T) {
		storeDir := t.TempDir()
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		seedCompleteARVersion(t, storeDir, "v0.2.0", ver, true)

		res := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            storeDir,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "555",
			forceResubmit:       "false",
			action:              "submit_staged",
			preflightStagingVer: ver,
			dockerEnv: map[string]string{
				"EXIT_GATE_AR_PERCENT3A":     "1",
				"EXIT_GATE_AR_UPPERCASE_HEX": "1",
			},
		})
		if res.err != nil {
			t.Fatalf("submit_staged failed: %v", res.err)
		}
		if res.outputs["submission_status"] != "submitted" || res.outputs["staging_version"] != ver {
			t.Fatalf("submit_staged outputs = %v, want submitted %q", res.outputs, ver)
		}
		assertExitGateManifest(t, res.manifest, "v0.2.0", ver, false)

		emptyStore := t.TempDir()
		missingAR := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			storeDir:            emptyStore,
			tag:                 "v0.2.0",
			commitSHA:           commitSHA,
			runID:               "556",
			forceResubmit:       "false",
			action:              "submit_staged",
			preflightStagingVer: ver,
		})
		if missingAR.err == nil {
			t.Fatal("submit_staged succeeded despite missing AR package files")
		}
		for _, cmd := range missingAR.commands {
			if strings.HasPrefix(cmd, "storage cp") {
				t.Fatalf("submit_staged wrote manifest despite missing AR package: %s", cmd)
			}
		}
	})

	t.Run("ar_base64_sha256_std_and_url_accepted_across_preflight_stage_and_submit", func(t *testing.T) {
		checkSubmissionStep := findJobStep(t, "preflight", readSupplyChainBundle(t).wf.Jobs.Preflight.Steps, "check_submission")
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		wantDigest := "sha256:" + strings.Repeat("c", 64)

		for _, tc := range []struct {
			name   string
			envKey string
		}{
			{"standard_padded_base64", "EXIT_GATE_AR_BASE64_STD"},
			{"urlsafe_unpadded_base64", "EXIT_GATE_AR_BASE64_URL"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				storeDir := t.TempDir()
				seedCompleteARVersion(t, storeDir, "v0.2.0", ver, true)
				env := map[string]string{
					tc.envKey:                 "1",
					"FAKE_OCI_DEFAULT_CODE":   "200",
					"FAKE_OCI_DEFAULT_DIGEST": wantDigest,
				}
				pre := runWorkflowBashScript(t, checkSubmissionStep.Run, exitGateReplayOpts{
					storeDir:      storeDir,
					tag:           "v0.2.0",
					commitSHA:     commitSHA,
					runID:         "701",
					forceResubmit: "false",
					dockerEnv:     env,
				}, false)
				if pre.err != nil || pre.outputs["action"] != "submit_staged" {
					t.Fatalf("preflight (%s) = (%v, %v), want action=submit_staged", tc.name, pre.err, pre.outputs)
				}

				stageRes := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
					storeDir:         storeDir,
					tag:              "v0.2.0",
					commitSHA:        commitSHA,
					includeChangelog: true,
					dockerEnv:        map[string]string{tc.envKey: "1"},
				})
				if stageRes.err != nil {
					t.Fatalf("stage_exit_gate_assets (%s) failed: %v", tc.name, stageRes.err)
				}
				for _, cmd := range stageRes.commands {
					if strings.HasPrefix(cmd, "artifacts versions delete") || strings.HasPrefix(cmd, "artifacts generic upload") {
						t.Fatalf("stage_exit_gate_assets (%s) unexpectedly mutated valid AR: %s", tc.name, cmd)
					}
				}

				subRes := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
					storeDir:            storeDir,
					tag:                 "v0.2.0",
					commitSHA:           commitSHA,
					runID:               "701",
					forceResubmit:       "false",
					action:              "submit_staged",
					preflightStagingVer: ver,
					dockerEnv:           map[string]string{tc.envKey: "1"},
				})
				if subRes.err != nil || subRes.outputs["submission_status"] != "submitted" {
					t.Fatalf("submit_exit_gate (%s) = (%v, %v), want submitted", tc.name, subRes.err, subRes.outputs)
				}
				assertExitGateManifest(t, subRes.manifest, "v0.2.0", ver, false)
			})
		}
	})
}

func TestReleaseExitGateSubmitRejectsBrokenInputs(t *testing.T) {
	stageStep := findReleaseStep(t, "stage_exit_gate_assets")
	submitStep := findSubmitExitGateStep(t)
	commitSHA := "0123456789abcdef0123456789abcdef01234567"
	for _, tc := range []struct {
		name string
		opts exitGateReplayOpts
	}{
		{
			name: "malformed_checksum_digest_line",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				malformDigestFor: "otelcol-bq_0.2.0_linux_amd64.tar.gz",
			},
		},
		{
			name: "tampered_archive_checksum_mismatch",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				tamperFile: "otelcol-bq_0.2.0_linux_amd64.tar.gz",
			},
		},
		{
			name: "missing_windows_zip_masked_by_extra_archive",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				omitArchive:    "otelcol-bq_0.2.0_windows_amd64.zip",
				extraDistFiles: []string{"otelcol-bq_0.2.0_linux_amd64_debug.tar.gz"},
			},
		},
		{
			name: "missing_sbom_entry_in_checksums",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				omitChecksumLine: "otelcol-bq_0.2.0_windows_amd64.zip.sbom.json",
			},
		},
		{
			name: "extra_entry_in_checksums",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				extraChecksum: "otelcol-bq_0.2.0_linux_amd64_debug.tar.gz",
			},
		},
		{
			name: "empty_signature_file",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				emptySig: true,
			},
		},
		{
			name: "ar_files_list_permission_error",
			opts: exitGateReplayOpts{
				tag: "v0.2.0", commitSHA: commitSHA,
				arListError: true,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := replayStageAssets(t, stageStep.Run, tc.opts)
			if res.err == nil {
				t.Fatalf("accepted broken asset staging case %q; commands=%v", tc.name, res.commands)
			}
			for _, cmd := range res.commands {
				if strings.HasPrefix(cmd, "artifacts generic upload") || strings.HasPrefix(cmd, "artifacts versions delete") {
					t.Fatalf("broken case %q mutated AR despite failure: %s", tc.name, cmd)
				}
			}
		})
	}

	t.Run("gcs_list_permission_error_in_submit_exit_gate", func(t *testing.T) {
		res := replaySubmitExitGate(t, submitStep.Run, exitGateReplayOpts{
			tag:                   "v0.2.0",
			commitSHA:             commitSHA,
			runID:                 "1",
			forceResubmit:         "false",
			action:                "full_release",
			releaseStagingVersion: deterministicStagingVersion("v0.2.0", commitSHA),
			listError:             true,
		})
		if res.err == nil {
			t.Fatal("accepted broken submit-exit-gate with GCS list error")
		}
		for _, cmd := range res.commands {
			if strings.HasPrefix(cmd, "storage cp") {
				t.Fatalf("submit-exit-gate wrote manifest despite list error: %s", cmd)
			}
		}
	})

	t.Run("ar_download_permission_error_fails_closed_before_delete_in_stage_assets", func(t *testing.T) {
		storeDir := t.TempDir()
		ver := deterministicStagingVersion("v0.2.0", commitSHA)
		seedCompleteARVersion(t, storeDir, "v0.2.0", ver, false)
		res := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
			storeDir:        storeDir,
			tag:             "v0.2.0",
			commitSHA:       commitSHA,
			arDownloadError: true,
		})
		if res.err == nil {
			t.Fatal("stage_exit_gate_assets deleted or succeeded despite AR download permission error")
		}
		for _, cmd := range res.commands {
			if strings.HasPrefix(cmd, "artifacts versions delete") || strings.HasPrefix(cmd, "artifacts generic upload") {
				t.Fatalf("stage_exit_gate_assets mutated AR despite download error: %s", cmd)
			}
		}
	})

	t.Run("ar_downloaded_file_digest_mismatch_fails_closed_before_delete_in_stage_assets", func(t *testing.T) {
		for _, fname := range []string{"checksums.txt", "checksums.txt.sig", "checksums.txt.pem"} {
			t.Run(fname, func(t *testing.T) {
				storeDir := t.TempDir()
				ver := deterministicStagingVersion("v0.2.0", commitSHA)
				seedCompleteARVersion(t, storeDir, "v0.2.0", ver, false)
				res := replayStageAssets(t, stageStep.Run, exitGateReplayOpts{
					storeDir:  storeDir,
					tag:       "v0.2.0",
					commitSHA: commitSHA,
					dockerEnv: map[string]string{"EXIT_GATE_AR_CORRUPT_DOWNLOAD_FILE": fname},
				})
				if res.err == nil {
					t.Fatalf("stage_exit_gate_assets succeeded despite downloaded %s disagreeing with AR listing", fname)
				}
				for _, cmd := range res.commands {
					if strings.HasPrefix(cmd, "artifacts versions delete") || strings.HasPrefix(cmd, "artifacts generic upload") {
						t.Fatalf("stage_exit_gate_assets deleted/re-uploaded AR on indeterminate download mismatch for %s: %s", fname, cmd)
					}
				}
			})
		}
	})

	t.Run("submit_exit_gate_rejects_broken_or_unverified_remote_ar", func(t *testing.T) {
		ver := deterministicStagingVersion("v0.2.0", commitSHA)

		cases := []struct {
			name  string
			setup func(*testing.T, string) exitGateReplayOpts
		}{
			{
				name: "partial_package_checksums_only",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedARFiles(t, s, ver, []string{"checksums.txt"})
					return exitGateReplayOpts{storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "1", forceResubmit: "false", action: "submit_staged", preflightStagingVer: ver}
				},
			},
			{
				name: "unexpected_extra_file_in_ar",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedCompleteARVersion(t, s, "v0.2.0", ver, true)
					if err := os.WriteFile(filepath.Join(s, "ar", ver, "unexpected.bin"), []byte("x\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return exitGateReplayOpts{storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "2", forceResubmit: "false", action: "submit_staged", preflightStagingVer: ver}
				},
			},
			{
				name: "tampered_remote_archive_sha256_mismatch",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedCompleteARVersion(t, s, "v0.2.0", ver, true)
					target := filepath.Join(s, "ar", ver, "otelcol-bq_0.2.0_linux_amd64.tar.gz")
					if err := os.WriteFile(target, []byte("corrupted-remote-bytes\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return exitGateReplayOpts{storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "3", forceResubmit: "false", action: "submit_staged", preflightStagingVer: ver}
				},
			},
			{
				name: "cosign_verify_blob_failure",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedCompleteARVersion(t, s, "v0.2.0", ver, true)
					return exitGateReplayOpts{
						storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "4", forceResubmit: "false",
						action: "submit_staged", preflightStagingVer: ver,
						dockerEnv: map[string]string{"FAKE_COSIGN_VERIFY_BLOB_FAIL": "1"},
					}
				},
			},
			{
				name: "ar_missing_sha256_hash_metadata",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedCompleteARVersion(t, s, "v0.2.0", ver, true)
					return exitGateReplayOpts{
						storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "5", forceResubmit: "false",
						action: "submit_staged", preflightStagingVer: ver,
						dockerEnv: map[string]string{"EXIT_GATE_AR_MISSING_HASH": "1"},
					}
				},
			},
			{
				name: "ar_invalid_base64_sha256_padding_bits",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedCompleteARVersion(t, s, "v0.2.0", ver, true)
					return exitGateReplayOpts{
						storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "6", forceResubmit: "false",
						action: "submit_staged", preflightStagingVer: ver,
						dockerEnv: map[string]string{"EXIT_GATE_AR_BAD_BASE64": "1"},
					}
				},
			},
			{
				name: "ar_base64_tampered_remote_archive_sha256_mismatch",
				setup: func(t *testing.T, s string) exitGateReplayOpts {
					seedCompleteARVersion(t, s, "v0.2.0", ver, true)
					target := filepath.Join(s, "ar", ver, "otelcol-bq_0.2.0_linux_amd64.tar.gz")
					if err := os.WriteFile(target, []byte("corrupted-remote-bytes\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return exitGateReplayOpts{
						storeDir: s, tag: "v0.2.0", commitSHA: commitSHA, runID: "7", forceResubmit: "false",
						action: "submit_staged", preflightStagingVer: ver,
						dockerEnv: map[string]string{"EXIT_GATE_AR_BASE64_STD": "1"},
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s := t.TempDir()
				res := replaySubmitExitGate(t, submitStep.Run, tc.setup(t, s))
				if res.err == nil {
					t.Fatalf("submit-exit-gate accepted broken AR (%s)", tc.name)
				}
				for _, cmd := range res.commands {
					if strings.HasPrefix(cmd, "storage cp") {
						t.Fatalf("submit-exit-gate wrote manifest despite broken AR (%s): %s", tc.name, cmd)
					}
				}
			})
		}
	})
}

func TestReleaseResolveManifestDigestStep(t *testing.T) {
	step := findReleaseStep(t, "manifest_digest")
	pushedDigest := "sha256:" + strings.Repeat("b", 64)
	staleDigest := "sha256:" + strings.Repeat("a", 64)
	reconciledDigest := "sha256:" + strings.Repeat("c", 64)

	runResolve := func(t *testing.T, releaseTag, reconciled, artifactsJSON, dockerTagDigest string, dockerFail bool) (map[string]string, error) {
		t.Helper()
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		if err := os.Mkdir(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		stageReleaseScripts(t, dir)
		writeFakeDockerAndCosign(t, binDir)
		outPath := filepath.Join(dir, "github_output")
		if err := os.WriteFile(outPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if artifactsJSON != "" {
			distDir := filepath.Join(dir, "dist")
			if err := os.Mkdir(distDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(distDir, "artifacts.json"), []byte(artifactsJSON), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		notFoundFlag := "0"
		if dockerFail {
			notFoundFlag = "1"
		}
		stepCtx, stepCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stepCancel()
		cmd := newBoundedBashCommand(stepCtx, "--noprofile", "--norc", "-c", step.Run)
		cmd.Dir = dir
		cmd.Env = cleanBashEnv(
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"GITHUB_OUTPUT="+outPath,
			"RELEASE_TAG="+releaseTag,
			"RECONCILED_DIGEST="+reconciled,
			"FAKE_DOCKER_INSPECT_NOT_FOUND="+notFoundFlag,
			"FAKE_DOCKER_DIGEST="+dockerTagDigest,
			"FAKE_DOCKER_RAW_JSON="+releaseIndex(t),
		)
		out, err := cmd.CombinedOutput()
		outputs := map[string]string{}
		if raw, rerr := os.ReadFile(outPath); rerr == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					outputs[k] = v
				}
			}
		}
		if err != nil {
			failIfBoundedCommandTimedOut(stepCtx, t, "resolve_digest script", err, out)
			return outputs, fmt.Errorf("%w: %s", err, out)
		}
		return outputs, nil
	}

	validArtifacts, err := json.Marshal([]map[string]any{
		{
			"name": releaseImage + ":0.2.0-amd64",
			"type": "Docker Image",
			"extra": map[string]any{
				"Digest": staleDigest,
			},
		},
		{
			"name": releaseImage + ":0.2.0",
			"type": "Docker Manifest",
			"extra": map[string]any{
				"Digest": pushedDigest,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("pushed_manifest_digest_matches_tag_succeeds", func(t *testing.T) {
		outputs, runErr := runResolve(t, "v0.2.0", "", string(validArtifacts), pushedDigest, false)
		if runErr != nil || outputs["digest"] != pushedDigest {
			t.Fatalf("resolve_manifest_digest = (%v, %v), want digest=%s", runErr, outputs, pushedDigest)
		}
	})

	t.Run("stale_tag_disagrees_with_pushed_manifest_fails_closed", func(t *testing.T) {
		outputs, runErr := runResolve(t, "v0.2.0", "", string(validArtifacts), staleDigest, false)
		if runErr == nil || len(outputs) != 0 {
			t.Fatalf("resolve_manifest_digest accepted stale tag digest: err=%v outputs=%v", runErr, outputs)
		}
		if !strings.Contains(runErr.Error(), staleDigest) || !strings.Contains(runErr.Error(), pushedDigest) {
			t.Fatalf("expected error naming both tag digest and pushed digest, got: %v", runErr)
		}
	})

	t.Run("reconciled_digest_path_succeeds_without_artifacts_json", func(t *testing.T) {
		outputs, runErr := runResolve(t, "v0.2.0", reconciledDigest, "", "", true)
		if runErr != nil || outputs["digest"] != reconciledDigest {
			t.Fatalf("resolve_manifest_digest with RECONCILED_DIGEST = (%v, %v), want %s", runErr, outputs, reconciledDigest)
		}
	})

	for _, bad := range []struct {
		name          string
		reconciled    string
		artifactsJSON string
	}{
		{name: "missing_artifacts_json", artifactsJSON: ""},
		{name: "empty_artifacts_array", artifactsJSON: "[]"},
		{name: "missing_docker_manifest_type", artifactsJSON: fmt.Sprintf(`[{"name":"%s:0.2.0","type":"Docker Image","extra":{"Digest":%q}}]`, releaseImage, pushedDigest)},
		{name: "duplicate_docker_manifest", artifactsJSON: fmt.Sprintf(`[{"name":"%s:0.2.0","type":"Docker Manifest","extra":{"Digest":%q}},{"name":"%s:0.2.0","type":"Docker Manifest","extra":{"Digest":%q}}]`, releaseImage, pushedDigest, releaseImage, pushedDigest)},
		{name: "malformed_digest", artifactsJSON: fmt.Sprintf(`[{"name":"%s:0.2.0","type":"Docker Manifest","extra":{"Digest":"not-a-digest"}}]`, releaseImage)},
		{name: "invalid_reconciled_digest", reconciled: "bad-digest"},
	} {
		t.Run("rejects_"+bad.name, func(t *testing.T) {
			outputs, runErr := runResolve(t, "v0.2.0", bad.reconciled, bad.artifactsJSON, pushedDigest, false)
			if runErr == nil || len(outputs) != 0 {
				t.Fatalf("%s failed open: err=%v outputs=%v", bad.name, runErr, outputs)
			}
		})
	}
}
