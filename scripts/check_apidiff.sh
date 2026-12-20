#!/usr/bin/env bash
# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0
#
# Checks the public root Go package ('.') for incompatible exported API changes
# against a baseline Git ref using golang.org/x/exp/cmd/apidiff.
# Subpackages (internal/..., cmd/..., tools/...) are intentionally excluded.
# Scope & assumptions: evaluates the active Go host GOOS/GOARCH build tags, and
# APIDIFF_VERSION is coupled to the golang.org/x/exp pin in go.mod.

set -euo pipefail
unset CDPATH

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

readonly APIDIFF_MODULE_PATH="golang.org/x/exp/cmd/apidiff"
readonly APIDIFF_VERSION="v0.0.0-20261204235906-32bfc6760be1"
readonly APIDIFF_TOOL="${APIDIFF_MODULE_PATH}@${APIDIFF_VERSION}"

usage() {
  cat <<'EOF'
Usage: scripts/check_apidiff.sh --baseline <git-ref> [--repo <dir>]

Checks ONLY the public root Go package ('.') for incompatible exported API
changes relative to <git-ref> (excluding internal/..., cmd/..., and tools/...).
Evaluates using the active Go host GOOS/GOARCH build tags; APIDIFF_VERSION is
coupled to the golang.org/x/exp version pinned in go.mod.

Options:
  --baseline <git-ref>  Required baseline Git ref (tag, commit SHA, or branch)
  --repo <dir>          Target repository root (default: parent of scripts/)
  -h, --help            Show this help message and exit

Environment:
  APIDIFF_BIN           Optional path or command name of an apidiff binary to
                        use instead of `go run golang.org/x/exp/cmd/apidiff@...`
                        (enables hermetic offline runs with GOPROXY=off).
EOF
}

BASELINE_REF=""
REPO_ROOT="${DEFAULT_REPO_ROOT}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --baseline)
      if [[ $# -lt 2 ]]; then
        printf 'ERROR: --baseline requires an argument\n' >&2
        exit 2
      fi
      BASELINE_REF="$2"
      shift 2
      ;;
    --baseline=*)
      BASELINE_REF="${1#--baseline=}"
      shift
      ;;
    --repo)
      if [[ $# -lt 2 ]]; then
        printf 'ERROR: --repo requires an argument\n' >&2
        exit 2
      fi
      REPO_ROOT="$2"
      shift 2
      ;;
    --repo=*)
      REPO_ROOT="${1#--repo=}"
      shift
      ;;
    --)
      shift
      if [[ $# -gt 0 ]]; then
        printf 'ERROR: unexpected positional arguments: %s\n' "$*" >&2
        exit 2
      fi
      ;;
    -*)
      printf 'ERROR: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
    *)
      printf 'ERROR: unexpected positional argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${BASELINE_REF}" ]]; then
  printf 'ERROR: --baseline <git-ref> is required\n' >&2
  usage >&2
  exit 2
fi
if [[ "${BASELINE_REF}" == -* ]]; then
  printf 'ERROR: --baseline ref must not start with "-": %q\n' "${BASELINE_REF}" >&2
  exit 2
fi
SPACE_CNTRL_RE='[[:space:][:cntrl:]]'
if [[ "${BASELINE_REF}" =~ ${SPACE_CNTRL_RE} ]]; then
  printf 'ERROR: --baseline ref must not contain whitespace or control characters: %q\n' "${BASELINE_REF}" >&2
  exit 2
fi

if [[ -z "${REPO_ROOT}" || ! -d "${REPO_ROOT}" ]]; then
  printf 'ERROR: repository directory does not exist: %q\n' "${REPO_ROOT}" >&2
  exit 2
fi
REPO_ROOT="$(cd -- "${REPO_ROOT}" && pwd)"
if [[ ! -f "${REPO_ROOT}/go.mod" ]]; then
  printf 'ERROR: repository root %q does not contain go.mod\n' "${REPO_ROOT}" >&2
  exit 2
fi

for required_cmd in git tar mktemp; do
  if ! command -v "${required_cmd}" >/dev/null 2>&1; then
    printf 'ERROR: required command %q was not found in PATH\n' "${required_cmd}" >&2
    exit 2
  fi
done

# Isolate repository discovery, baseline git operations, and Go tool invocations
# from ambient hook/worktree/workspace overrides.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR GIT_ALTERNATE_OBJECT_DIRECTORIES
export GOWORK=off

if ! git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
  printf 'ERROR: %q is not a git repository\n' "${REPO_ROOT}" >&2
  exit 2
fi

if [[ -n "${APIDIFF_BIN:-}" ]]; then
  if [[ "${APIDIFF_BIN}" == */* ]]; then
    if [[ ! -f "${APIDIFF_BIN}" || ! -x "${APIDIFF_BIN}" ]]; then
      printf 'ERROR: APIDIFF_BIN %q is not an executable file\n' "${APIDIFF_BIN}" >&2
      exit 2
    fi
    apidiff_dir="$(cd -- "$(dirname -- "${APIDIFF_BIN}")" && pwd)"
    APIDIFF_BIN="${apidiff_dir%/}/$(basename -- "${APIDIFF_BIN}")"
  else
    APIDIFF_RESOLVED="$(command -v -- "${APIDIFF_BIN}" 2>/dev/null || true)"
    if [[ -z "${APIDIFF_RESOLVED}" ]]; then
      printf 'ERROR: APIDIFF_BIN %q was not found in PATH\n' "${APIDIFF_BIN}" >&2
      exit 2
    fi
    if [[ "${APIDIFF_RESOLVED}" != */* || ! -f "${APIDIFF_RESOLVED}" || ! -x "${APIDIFF_RESOLVED}" ]]; then
      printf 'ERROR: APIDIFF_BIN %q must resolve to an executable file (got %q)\n' "${APIDIFF_BIN}" "${APIDIFF_RESOLVED}" >&2
      exit 2
    fi
    apidiff_dir="$(cd -- "$(dirname -- "${APIDIFF_RESOLVED}")" && pwd)"
    APIDIFF_BIN="${apidiff_dir%/}/$(basename -- "${APIDIFF_RESOLVED}")"
  fi
elif ! command -v go >/dev/null 2>&1; then
  printf 'ERROR: go command not found in PATH and APIDIFF_BIN is unset\n' >&2
  exit 2
fi

if ! BASELINE_COMMIT="$(git -C "${REPO_ROOT}" rev-parse --verify "${BASELINE_REF}^{commit}" 2>/dev/null)"; then
  printf 'ERROR: baseline git ref %q could not be resolved to a commit in %q\n' "${BASELINE_REF}" "${REPO_ROOT}" >&2
  exit 1
fi
COMMIT_HEX_RE='^[0-9a-fA-F]{40,64}$'
if [[ ! "${BASELINE_COMMIT}" =~ ${COMMIT_HEX_RE} ]]; then
  printf 'ERROR: resolved baseline commit %q is invalid\n' "${BASELINE_COMMIT}" >&2
  exit 1
fi

BASE_TMPDIR="${TMPDIR:-/tmp}"
if [[ ! -d "${BASE_TMPDIR}" ]]; then
  printf 'ERROR: TMPDIR directory does not exist: %q\n' "${BASE_TMPDIR}" >&2
  exit 2
fi
BASE_TMPDIR="$(cd -- "${BASE_TMPDIR}" && pwd)"
export TMPDIR="${BASE_TMPDIR}"
TMP_DIR="$(mktemp -d "${BASE_TMPDIR%/}/check_apidiff.XXXXXX")"
cleanup() {
  if [[ -n "${TMP_DIR:-}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

BASELINE_DIR="${TMP_DIR}/baseline"
OLD_EXPORT="${TMP_DIR}/baseline.export"
NEW_EXPORT="${TMP_DIR}/current.export"
mkdir -p "${BASELINE_DIR}"

git -C "${REPO_ROOT}" archive --format=tar "${BASELINE_COMMIT}" | tar -xf - -C "${BASELINE_DIR}"
if [[ ! -f "${BASELINE_DIR}/go.mod" ]]; then
  printf 'ERROR: baseline %q (%s) does not contain go.mod\n' "${BASELINE_REF}" "${BASELINE_COMMIT}" >&2
  exit 1
fi

run_apidiff() {
  if [[ -n "${APIDIFF_BIN:-}" ]]; then
    "${APIDIFF_BIN}" "$@"
  else
    go run "${APIDIFF_TOOL}" "$@"
  fi
}

(
  cd -- "${BASELINE_DIR}"
  run_apidiff -w "${OLD_EXPORT}" .
)
(
  cd -- "${REPO_ROOT}"
  run_apidiff -w "${NEW_EXPORT}" .
)

if [[ ! -s "${OLD_EXPORT}" || ! -s "${NEW_EXPORT}" ]]; then
  printf 'ERROR: apidiff -w produced empty or missing export data (%s, %s)\n' \
    "${OLD_EXPORT}" "${NEW_EXPORT}" >&2
  exit 1
fi

INCOMPAT_STDERR="${TMP_DIR}/incompat.stderr"
INCOMPAT_STATUS=0
INCOMPAT_OUT="$(run_apidiff -incompatible "${OLD_EXPORT}" "${NEW_EXPORT}" 2>"${INCOMPAT_STDERR}")" || INCOMPAT_STATUS=$?
if [[ "${INCOMPAT_STATUS}" -ne 0 ]]; then
  if [[ -s "${INCOMPAT_STDERR}" ]]; then
    cat "${INCOMPAT_STDERR}" >&2
  fi
  if [[ -n "${INCOMPAT_OUT//[[:space:]]/}" ]]; then
    printf '%s\n' "${INCOMPAT_OUT}" >&2
  fi
  printf 'ERROR: apidiff -incompatible failed with exit code %d\n' "${INCOMPAT_STATUS}" >&2
  exit "${INCOMPAT_STATUS}"
fi
if [[ -s "${INCOMPAT_STDERR}" ]]; then
  cat "${INCOMPAT_STDERR}" >&2
fi
TRIMMED_INCOMPAT="${INCOMPAT_OUT//[[:space:]]/}"
if [[ -n "${TRIMMED_INCOMPAT}" ]]; then
  {
    printf 'ERROR: incompatible exported API changes detected in root package "." against %s (%s):\n' \
      "${BASELINE_REF}" "${BASELINE_COMMIT}"
    printf '%s\n' "${INCOMPAT_OUT}"
  } >&2
  exit 1
fi

printf 'OK: no incompatible exported API changes in root package "." against %s (%s).\n' \
  "${BASELINE_REF}" "${BASELINE_COMMIT}"
