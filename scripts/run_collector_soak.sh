#!/usr/bin/env bash
# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SOAK_TARGET="${SOAK_TARGET:-bqfake}"
case "${SOAK_TARGET}" in
  bqfake|live)
    ;;
  *)
    printf 'error: unsupported SOAK_TARGET %q (must be "bqfake" or "live")\n' "${SOAK_TARGET}" >&2
    exit 2
    ;;
esac

SOAK_EPHEMERAL_DATASET="${SOAK_EPHEMERAL_DATASET:-0}"
case "${SOAK_EPHEMERAL_DATASET}" in
  0|1)
    ;;
  *)
    printf 'error: SOAK_EPHEMERAL_DATASET must be "0" or "1", got %q\n' "${SOAK_EPHEMERAL_DATASET}" >&2
    exit 2
    ;;
esac
if [[ "${SOAK_EPHEMERAL_DATASET}" == "1" && "${SOAK_TARGET}" != "live" ]]; then
  printf 'error: SOAK_EPHEMERAL_DATASET=1 requires SOAK_TARGET=live (got %q)\n' "${SOAK_TARGET}" >&2
  exit 2
fi

SOAK_VERIFY_THRESHOLDS="${SOAK_VERIFY_THRESHOLDS:-0}"
case "${SOAK_VERIFY_THRESHOLDS}" in
  0|1)
    ;;
  *)
    printf 'error: SOAK_VERIFY_THRESHOLDS must be "0" or "1", got %q\n' "${SOAK_VERIFY_THRESHOLDS}" >&2
    exit 2
    ;;
esac

SOAK_REQUIRE_EXTENDED_METRICS="${SOAK_REQUIRE_EXTENDED_METRICS:-0}"
case "${SOAK_REQUIRE_EXTENDED_METRICS}" in
  0|1)
    ;;
  *)
    printf 'error: SOAK_REQUIRE_EXTENDED_METRICS must be "0" or "1", got %q\n' "${SOAK_REQUIRE_EXTENDED_METRICS}" >&2
    exit 2
    ;;
esac

if [[ "${SOAK_VERIFY_THRESHOLDS}" == "1" ]]; then
  if [[ -z "${SOAK_JSON_OUT:-}" || -z "${SOAK_JSON_OUT//[[:space:]]/}" ]]; then
    printf 'error: SOAK_JSON_OUT must be set when SOAK_VERIFY_THRESHOLDS=1\n' >&2
    exit 2
  fi
fi

if [[ -n "${SOAK_JSON_OUT:-}" && $# -gt 0 ]]; then
  for _arg in "$@"; do
    case "${_arg}" in
      --)
        break
        ;;
      -json-out|--json-out|-json-out=*|--json-out=*)
        printf 'error: do not pass %q when SOAK_JSON_OUT is set (use SOAK_JSON_OUT to control the report path)\n' "${_arg}" >&2
        exit 2
        ;;
    esac
  done
fi

SOAK_SIGNALS="${SOAK_SIGNALS:-logs}"
_compact_signals="${SOAK_SIGNALS//[[:space:]]/}"
if [[ -z "${_compact_signals}" ]]; then
  printf 'error: SOAK_SIGNALS must not be empty\n' >&2
  exit 2
fi

IFS=',' read -r -a _raw_signals <<< "${_compact_signals}"
_clean_signals=()
_seen_signals=","
for _sig in "${_raw_signals[@]}"; do
  [[ -z "${_sig}" ]] && continue
  case "${_sig}" in
    traces|logs|metrics)
      if [[ "${_seen_signals}" == *",${_sig},"* ]]; then
        printf 'error: duplicate signal %q in SOAK_SIGNALS\n' "${_sig}" >&2
        exit 2
      fi
      _seen_signals="${_seen_signals}${_sig},"
      _clean_signals+=("${_sig}")
      ;;
    *)
      printf 'error: unsupported signal %q in SOAK_SIGNALS (must be traces, logs, or metrics)\n' "${_sig}" >&2
      exit 2
      ;;
  esac
done
if [[ "${#_clean_signals[@]}" -eq 0 ]]; then
  printf 'error: SOAK_SIGNALS must list at least one signal\n' >&2
  exit 2
fi
SOAK_SIGNALS="$(IFS=','; printf '%s' "${_clean_signals[*]}")"

if [[ -z "${SOAK_WORKLOAD_PROFILE:-}" ]]; then
  if [[ "${SOAK_SIGNALS}" == "logs" ]]; then
    SOAK_WORKLOAD_PROFILE="access-logs"
  else
    SOAK_WORKLOAD_PROFILE="genai-mixed"
  fi
fi
case "${SOAK_WORKLOAD_PROFILE}" in
  access-logs)
    if [[ "${SOAK_SIGNALS}" != "logs" ]]; then
      printf 'error: SOAK_WORKLOAD_PROFILE="access-logs" only supports SOAK_SIGNALS="logs", got %q\n' "${SOAK_SIGNALS}" >&2
      exit 2
    fi
    ;;
  genai-mixed)
    ;;
  *)
    printf 'error: unsupported SOAK_WORKLOAD_PROFILE %q (must be "access-logs" or "genai-mixed")\n' "${SOAK_WORKLOAD_PROFILE}" >&2
    exit 2
    ;;
esac

if [[ -z "${COLLECTOR_CONFIG:-}" ]]; then
  if [[ "${SOAK_SIGNALS}" == "logs" ]]; then
    COLLECTOR_CONFIG="example/otel-collector-high-volume-logs.yaml"
  else
    COLLECTOR_CONFIG="example/otel-collector-config.yml"
  fi
fi

LIVE_ARGS=()
if [[ "${SOAK_TARGET}" == "live" ]]; then
  if [[ -z "${BQ_PROJECT:-}" || -z "${BQ_PROJECT//[[:space:]]/}" ]]; then
    printf 'error: BQ_PROJECT must be set when SOAK_TARGET=live\n' >&2
    exit 2
  fi
  LIVE_ARGS+=("-collector-allow-live" "-project=${BQ_PROJECT}" "-location=${BQ_LOCATION:-US}")
  if [[ "${SOAK_EPHEMERAL_DATASET}" == "1" ]]; then
    if [[ -n "${BQ_DATASET:-}" && -n "${BQ_DATASET//[[:space:]]/}" ]]; then
      printf 'error: BQ_DATASET must not be set when SOAK_EPHEMERAL_DATASET=1\n' >&2
      exit 2
    fi
    LIVE_ARGS+=("-ephemeral-dataset")
  else
    if [[ -z "${BQ_DATASET:-}" || -z "${BQ_DATASET//[[:space:]]/}" ]]; then
      printf 'error: BQ_DATASET must be set when SOAK_TARGET=live (or set SOAK_EPHEMERAL_DATASET=1)\n' >&2
      exit 2
    fi
    LIVE_ARGS+=("-dataset=${BQ_DATASET}")
  fi
fi

DEFAULT_COLLECTOR_BIN="./otelcol-bq-dist/otelcol-bq"
if [[ -z "${COLLECTOR_BIN:-}" || "${COLLECTOR_BIN}" == "${DEFAULT_COLLECTOR_BIN}" ]]; then
  REBUILD_VALUE="${REBUILD_COLLECTOR:-1}"
  if [[ "${REBUILD_VALUE}" == "1" || ! -x "${DEFAULT_COLLECTOR_BIN}" ]]; then
    go run go.opentelemetry.io/collector/cmd/builder@v0.166.0 --config=example/otelcol-builder.yaml
  else
    printf 'Reusing existing Collector binary: %s (set REBUILD_COLLECTOR=1 to rebuild from current sources)\n' "${DEFAULT_COLLECTOR_BIN}" >&2
  fi
else
  if [[ "${REBUILD_COLLECTOR:-0}" == "1" ]]; then
    go run go.opentelemetry.io/collector/cmd/builder@v0.166.0 --config=example/otelcol-builder.yaml
  fi
  printf 'Using custom Collector binary: %s\n' "${COLLECTOR_BIN}" >&2
fi

TESTBENCH_ARGS=(
  -mode=collector
  -collector-bin="${COLLECTOR_BIN:-${DEFAULT_COLLECTOR_BIN}}"
  -collector-config="${COLLECTOR_CONFIG}"
  -workload-profile="${SOAK_WORKLOAD_PROFILE}"
)

if [[ "${SOAK_WORKLOAD_PROFILE}" == "access-logs" || -n "${RESOURCE_ATTRS:-}" ]]; then
  TESTBENCH_ARGS+=(-resource-attrs="${RESOURCE_ATTRS:-16}")
fi

TESTBENCH_ARGS+=(
  -signals="${SOAK_SIGNALS}"
  -soak
  -duration="${SOAK_DURATION:-65s}"
  -max-procs="${COLLECTOR_GOMAXPROCS:-4}"
  -batch-size="${SOAK_BATCH_SIZE:-500}"
  -workers="${SOAK_WORKERS:-4}"
  -stream-pool-size="${SOAK_STREAM_POOL_SIZE:-8}"
  -connection-pool-size="${SOAK_CONNECTION_POOL_SIZE:-8}"
  -max-inflight-requests="${SOAK_MAX_INFLIGHT_REQUESTS:-32}"
  -max-request-bytes="${SOAK_MAX_REQUEST_BYTES:-8388608}"
)

if [[ "${#LIVE_ARGS[@]}" -gt 0 ]]; then
  TESTBENCH_ARGS+=("${LIVE_ARGS[@]}")
fi

if [[ -n "${SOAK_JSON_OUT:-}" ]]; then
  TESTBENCH_ARGS+=(-json-out="${SOAK_JSON_OUT}")
fi

go run ./cmd/bq-otel-testbench "${TESTBENCH_ARGS[@]}" ${1+"$@"}

if [[ "${SOAK_VERIFY_THRESHOLDS}" == "1" ]]; then
  SOAK_TARGET="${SOAK_TARGET}" \
    SOAK_EXPECTED_SIGNALS="${SOAK_EXPECTED_SIGNALS:-${SOAK_SIGNALS}}" \
    SOAK_REQUIRE_EXTENDED_METRICS="${SOAK_REQUIRE_EXTENDED_METRICS}" \
    "${SCRIPT_DIR}/check_soak_thresholds.sh" "${SOAK_JSON_OUT}"
fi
