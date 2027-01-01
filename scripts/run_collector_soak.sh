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
if [[ "${SOAK_REQUIRE_EXTENDED_METRICS}" == "1" && "${SOAK_VERIFY_THRESHOLDS}" != "1" ]]; then
  printf 'error: SOAK_REQUIRE_EXTENDED_METRICS=1 requires SOAK_VERIFY_THRESHOLDS=1 (got %q)\n' "${SOAK_VERIFY_THRESHOLDS}" >&2
  exit 2
fi

SOAK_REQUIRE_GOROUTINE_DELTA_SET=0
if [[ "${SOAK_REQUIRE_GOROUTINE_DELTA+x}" == "x" ]]; then
  SOAK_REQUIRE_GOROUTINE_DELTA_SET=1
  case "${SOAK_REQUIRE_GOROUTINE_DELTA}" in
    0|1)
      ;;
    *)
      printf 'error: SOAK_REQUIRE_GOROUTINE_DELTA must be "0" or "1", got %q\n' "${SOAK_REQUIRE_GOROUTINE_DELTA}" >&2
      exit 2
      ;;
  esac
  if [[ "${SOAK_REQUIRE_GOROUTINE_DELTA}" == "1" && "${SOAK_VERIFY_THRESHOLDS}" != "1" ]]; then
    printf 'error: SOAK_REQUIRE_GOROUTINE_DELTA=1 requires SOAK_VERIFY_THRESHOLDS=1 (got %q)\n' "${SOAK_VERIFY_THRESHOLDS}" >&2
    exit 2
  fi
fi

SOAK_FAULT_SCHEDULE="${SOAK_FAULT_SCHEDULE:-}"
if [[ -n "${SOAK_FAULT_SCHEDULE}" && -z "${SOAK_FAULT_SCHEDULE//[[:space:]]/}" ]]; then
  printf 'error: SOAK_FAULT_SCHEDULE must not be whitespace-only\n' >&2
  exit 2
fi

SOAK_RECONCILE_BQ="${SOAK_RECONCILE_BQ:-0}"
case "${SOAK_RECONCILE_BQ}" in
  0|1)
    ;;
  *)
    printf 'error: SOAK_RECONCILE_BQ must be "0" or "1", got %q\n' "${SOAK_RECONCILE_BQ}" >&2
    exit 2
    ;;
esac

if [[ "${SOAK_REQUIRE_BQ_RECONCILIATION+x}" == "x" ]]; then
  case "${SOAK_REQUIRE_BQ_RECONCILIATION}" in
    0|1)
      ;;
    *)
      printf 'error: SOAK_REQUIRE_BQ_RECONCILIATION must be "0" or "1", got %q\n' "${SOAK_REQUIRE_BQ_RECONCILIATION}" >&2
      exit 2
      ;;
  esac
  if [[ "${SOAK_REQUIRE_BQ_RECONCILIATION}" == "1" && "${SOAK_VERIFY_THRESHOLDS}" != "1" ]]; then
    printf 'error: SOAK_REQUIRE_BQ_RECONCILIATION=1 requires SOAK_VERIFY_THRESHOLDS=1 (got %q)\n' "${SOAK_VERIFY_THRESHOLDS}" >&2
    exit 2
  fi
fi

_check_testbench_value_flag() {
  local _arg="$1"
  _skip_next_arg=0
  case "${_arg}" in
    -mode|--mode|-collector-bin|--collector-bin|-collector-config|--collector-config|\
    -signals|--signals|-workload-profile|--workload-profile|-resource-attrs|--resource-attrs|\
    -rate|--rate|-duration|--duration|-max-procs|--max-procs|\
    -cpuprofile|--cpuprofile|-memprofile|--memprofile|\
    -batch-size|--batch-size|-workers|--workers|\
    -stream-pool-size|--stream-pool-size|-stream-pool-sweep|--stream-pool-sweep|\
    -connection-pool-size|--connection-pool-size|-max-inflight-requests|--max-inflight-requests|\
    -max-request-bytes|--max-request-bytes|-compression|--compression|-payload-bytes|--payload-bytes|\
    -offload-dir|--offload-dir|-offload-gcs-bucket|--offload-gcs-bucket|-offload-threshold-bytes|--offload-threshold-bytes|\
    -simulate-ack-delay|--simulate-ack-delay|-simulate-throttle-every|--simulate-throttle-every|\
    -fault-schedule|--fault-schedule|-call-timeout|--call-timeout|\
    -project|--project|-dataset|--dataset|-location|--location|-format|--format|-json-out|--json-out)
      _skip_next_arg=1
      ;;
  esac
}

_extra_reconcile_bq=0
if [[ $# -gt 0 ]]; then
  _skip_next_arg=0
  for _arg in "$@"; do
    if [[ "${_skip_next_arg}" == "1" ]]; then
      _skip_next_arg=0
      continue
    fi
    case "${_arg}" in
      -|--)
        break
        ;;
      -*)
        ;;
      *)
        # Go's flag package stops flag parsing at the first positional argument.
        break
        ;;
    esac
    if [[ -n "${SOAK_FAULT_SCHEDULE}" ]]; then
      case "${_arg}" in
        -fault-schedule|--fault-schedule|-fault-schedule=*|--fault-schedule=*)
          printf 'error: do not pass %q when SOAK_FAULT_SCHEDULE is set (use SOAK_FAULT_SCHEDULE to control fault injection)\n' "${_arg}" >&2
          exit 2
          ;;
      esac
    fi
    if [[ "${SOAK_RECONCILE_BQ}" == "1" ]]; then
      case "${_arg}" in
        -reconcile-bq|--reconcile-bq|-reconcile-bq=*|--reconcile-bq=*)
          printf 'error: do not pass %q when SOAK_RECONCILE_BQ=1 (use SOAK_RECONCILE_BQ to control BigQuery reconciliation)\n' "${_arg}" >&2
          exit 2
          ;;
      esac
    else
      case "${_arg}" in
        -reconcile-bq|--reconcile-bq|\
        -reconcile-bq=1|--reconcile-bq=1|\
        -reconcile-bq=t|--reconcile-bq=t|\
        -reconcile-bq=T|--reconcile-bq=T|\
        -reconcile-bq=true|--reconcile-bq=true|\
        -reconcile-bq=TRUE|--reconcile-bq=TRUE|\
        -reconcile-bq=True|--reconcile-bq=True)
          _extra_reconcile_bq=1
          ;;
        -reconcile-bq=0|--reconcile-bq=0|\
        -reconcile-bq=f|--reconcile-bq=f|\
        -reconcile-bq=F|--reconcile-bq=F|\
        -reconcile-bq=false|--reconcile-bq=false|\
        -reconcile-bq=FALSE|--reconcile-bq=FALSE|\
        -reconcile-bq=False|--reconcile-bq=False)
          _extra_reconcile_bq=0
          ;;
      esac
    fi
    _check_testbench_value_flag "${_arg}"
  done
fi

if [[ "${SOAK_REQUIRE_BQ_RECONCILIATION:-0}" == "1" && "${SOAK_RECONCILE_BQ}" != "1" && "${_extra_reconcile_bq}" != "1" ]]; then
  printf 'error: SOAK_REQUIRE_BQ_RECONCILIATION=1 requires SOAK_RECONCILE_BQ=1 (or -reconcile-bq)\n' >&2
  exit 2
fi

if [[ "${SOAK_VERIFY_THRESHOLDS}" == "1" ]]; then
  if [[ -z "${SOAK_JSON_OUT:-}" || -z "${SOAK_JSON_OUT//[[:space:]]/}" ]]; then
    printf 'error: SOAK_JSON_OUT must be set when SOAK_VERIFY_THRESHOLDS=1\n' >&2
    exit 2
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    printf 'error: python3 is required when SOAK_VERIFY_THRESHOLDS=1\n' >&2
    exit 2
  fi
  # Unset or empty SOAK_EXPECTED_SIGNALS falls back to SOAK_SIGNALS below.
  # When non-empty, skip blank comma-separated segments (e.g. ",logs,," or
  # "traces,,logs"); config parsing fails only on duplicates or zero signals.
  if [[ -n "${SOAK_EXPECTED_SIGNALS:-}" ]]; then
    python3 - "${SOAK_EXPECTED_SIGNALS}" <<'PY'
import sys

raw = sys.argv[1]
seen = set()
for part in raw.split(","):
    sig = part.strip()
    if not sig:
        continue
    if sig in seen:
        print(
            f"soak threshold config error: duplicate signal {sig!r} in SOAK_EXPECTED_SIGNALS",
            file=sys.stderr,
        )
        sys.exit(2)
    seen.add(sig)
if not seen:
    print(
        f"soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got {raw!r}",
        file=sys.stderr,
    )
    sys.exit(2)
PY
  fi
elif [[ -n "${SOAK_JSON_OUT:-}" && -z "${SOAK_JSON_OUT//[[:space:]]/}" ]]; then
  printf 'error: SOAK_JSON_OUT must not be whitespace-only\n' >&2
  exit 2
fi

if [[ -n "${SOAK_JSON_OUT:-}" && $# -gt 0 ]]; then
  _skip_next_arg=0
  for _arg in "$@"; do
    if [[ "${_skip_next_arg}" == "1" ]]; then
      _skip_next_arg=0
      continue
    fi
    case "${_arg}" in
      -|--)
        break
        ;;
      -*)
        ;;
      *)
        break
        ;;
    esac
    case "${_arg}" in
      -json-out|--json-out|-json-out=*|--json-out=*)
        printf 'error: do not pass %q when SOAK_JSON_OUT is set (use SOAK_JSON_OUT to control the report path)\n' "${_arg}" >&2
        exit 2
        ;;
    esac
    _check_testbench_value_flag "${_arg}"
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

SOAK_DURATION="${SOAK_DURATION:-65s}"
SOAK_JOB_TIMEOUT_MINUTES="${SOAK_JOB_TIMEOUT_MINUTES:-}"

if [[ -z "${SOAK_DURATION}" || "${SOAK_DURATION}" != "${SOAK_DURATION//[[:space:]]/}" ]]; then
  printf 'error: invalid SOAK_DURATION %q: must be a Go duration >= 60s with no whitespace (e.g. 65s, 15m)\n' "${SOAK_DURATION}" >&2
  exit 2
fi

_need_python_duration_check=1
if [[ -z "${SOAK_JOB_TIMEOUT_MINUTES}" ]]; then
  _ascii_int_dur_re='^([0123456789]{1,15})(ns|us|ms|s|m|h)$'
  if [[ "${SOAK_DURATION}" =~ $_ascii_int_dur_re ]]; then
    _need_python_duration_check=0
    _dur_num=$((10#${BASH_REMATCH[1]}))
    _dur_unit="${BASH_REMATCH[2]}"
    _dur_ok=0
    case "${_dur_unit}" in
      h|m)
        if (( _dur_num >= 1 )); then _dur_ok=1; fi
        ;;
      s)
        if (( _dur_num >= 60 )); then _dur_ok=1; fi
        ;;
      ms)
        if (( _dur_num >= 60000 )); then _dur_ok=1; fi
        ;;
      us)
        if (( _dur_num >= 60000000 )); then _dur_ok=1; fi
        ;;
      ns)
        if (( _dur_num >= 60000000000 )); then _dur_ok=1; fi
        ;;
    esac
    if [[ "${_dur_ok}" -ne 1 ]]; then
      printf 'error: SOAK_DURATION %q must be finite and >= 60s\n' "${SOAK_DURATION}" >&2
      exit 2
    fi
  elif [[ "${SOAK_DURATION}" != *µs* && "${SOAK_DURATION}" != *μs* ]]; then
    _ascii_dur_chars_re='^[0123456789.nsumh]+$'
    if [[ ! "${SOAK_DURATION}" =~ $_ascii_dur_chars_re ]]; then
      printf 'error: invalid SOAK_DURATION %q: must be a positive Go duration >= 60s (e.g. 60s, 15m, 1h5m)\n' "${SOAK_DURATION}" >&2
      exit 2
    fi
  fi
fi

if [[ "${_need_python_duration_check}" -eq 1 ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    printf 'error: python3 is required to validate compound/fractional SOAK_DURATION (%q) or SOAK_JOB_TIMEOUT_MINUTES\n' "${SOAK_DURATION}" >&2
    exit 2
  fi
  python3 - "${SOAK_DURATION}" "${#_clean_signals[@]}" "${SOAK_SIGNALS}" "${SOAK_JOB_TIMEOUT_MINUTES}" <<'PY'
import math
import re
import sys

raw_dur = sys.argv[1]
sig_count = int(sys.argv[2])
signals_csv = sys.argv[3]
raw_timeout_min = sys.argv[4]

if not raw_dur or raw_dur != raw_dur.strip() or any(ch.isspace() for ch in raw_dur):
    print(
        f"error: invalid SOAK_DURATION {raw_dur!r}: must be a Go duration >= 60s with no whitespace (e.g. 65s, 15m)",
        file=sys.stderr,
    )
    sys.exit(2)

unit_s = {
    "ns": 1e-9,
    "us": 1e-6,
    "µs": 1e-6,
    "μs": 1e-6,
    "ms": 1e-3,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
}
token_re = r'(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|µs|μs|ms|s|m|h)'
if not re.fullmatch(f'(?:{token_re})+', raw_dur):
    print(
        f"error: invalid SOAK_DURATION {raw_dur!r}: must be a positive Go duration >= 60s (e.g. 60s, 15m, 1h5m)",
        file=sys.stderr,
    )
    sys.exit(2)

dur_s = 0.0
for num_str, unit in re.findall(r'([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)', raw_dur):
    dur_s += float(num_str) * unit_s[unit]
if not math.isfinite(dur_s) or dur_s < 60.0:
    print(
        f"error: SOAK_DURATION {raw_dur!r} ({dur_s}s) must be finite and >= 60s",
        file=sys.stderr,
    )
    sys.exit(2)

if raw_timeout_min:
    if (
        raw_timeout_min != raw_timeout_min.strip()
        or any(ch.isspace() for ch in raw_timeout_min)
        or not re.fullmatch(r'(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)', raw_timeout_min)
    ):
        print(
            f"error: invalid SOAK_JOB_TIMEOUT_MINUTES {raw_timeout_min!r}: must be a positive number of minutes",
            file=sys.stderr,
        )
        sys.exit(2)
    timeout_min = float(raw_timeout_min)
    headroom_s = 900.0
    if not math.isfinite(timeout_min) or timeout_min * 60.0 <= headroom_s:
        print(
            f"error: SOAK_JOB_TIMEOUT_MINUTES {raw_timeout_min!r} must exceed 15m setup/build/drain headroom",
            file=sys.stderr,
        )
        sys.exit(2)
    budget_s = timeout_min * 60.0 - headroom_s
    warmup_s = min(max(dur_s / 10.0, 0.1), 5.0)
    total_s = sig_count * (dur_s + warmup_s)
    if total_s > budget_s:
        print(
            f"error: requested SOAK_DURATION={raw_dur} across {sig_count} signal(s) ({signals_csv}) "
            f"requires {total_s:.0f}s (including {warmup_s:.1f}s warmup per signal), exceeding the "
            f"{budget_s:.0f}s measurement budget ({raw_timeout_min}m job timeout minus 15m setup/build/drain headroom)",
            file=sys.stderr,
        )
        sys.exit(2)
PY
fi

if [[ -n "${SOAK_JOB_TIMEOUT_MINUTES}" && $# -gt 0 ]]; then
  _skip_next_arg=0
  for _arg in "$@"; do
    if [[ "${_skip_next_arg}" == "1" ]]; then
      _skip_next_arg=0
      continue
    fi
    case "${_arg}" in
      -|--)
        break
        ;;
      -*)
        ;;
      *)
        break
        ;;
    esac
    case "${_arg}" in
      -duration|--duration|-duration=*|--duration=*|-signals|--signals|-signals=*|--signals=*|-stream-pool-sweep|--stream-pool-sweep|-stream-pool-sweep=*|--stream-pool-sweep=*)
        printf 'error: do not pass %q when SOAK_JOB_TIMEOUT_MINUTES is set (use SOAK_DURATION and SOAK_SIGNALS without stream-pool sweeps so the job budget check remains authoritative)\n' "${_arg}" >&2
        exit 2
        ;;
    esac
    _check_testbench_value_flag "${_arg}"
  done
fi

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
if [[ -z "${COLLECTOR_BIN:-}" || "${COLLECTOR_BIN}" == "${DEFAULT_COLLECTOR_BIN}" || "${COLLECTOR_BIN}" == "otelcol-bq-dist/otelcol-bq" || "${COLLECTOR_BIN}" == "${REPO_ROOT}/otelcol-bq-dist/otelcol-bq" ]]; then
  REBUILD_VALUE="${REBUILD_COLLECTOR:-1}"
  if [[ "${REBUILD_VALUE}" == "1" || ! -x "${DEFAULT_COLLECTOR_BIN}" ]]; then
    go run go.opentelemetry.io/collector/cmd/builder@v0.167.0 --config=example/otelcol-builder.yaml
  else
    printf 'Reusing existing Collector binary: %s (set REBUILD_COLLECTOR=1 to rebuild from current sources)\n' "${DEFAULT_COLLECTOR_BIN}" >&2
  fi
else
  if [[ "${REBUILD_COLLECTOR:-0}" == "1" ]]; then
    printf 'error: REBUILD_COLLECTOR=1 cannot be combined with custom COLLECTOR_BIN %q (builder writes %q; unset COLLECTOR_BIN to rebuild the default binary or set REBUILD_COLLECTOR=0 to use the custom binary)\n' "${COLLECTOR_BIN}" "${DEFAULT_COLLECTOR_BIN}" >&2
    exit 2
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

if [[ -n "${SOAK_FAULT_SCHEDULE}" ]]; then
  TESTBENCH_ARGS+=(-fault-schedule="${SOAK_FAULT_SCHEDULE}")
fi

if [[ "${SOAK_RECONCILE_BQ}" == "1" ]]; then
  TESTBENCH_ARGS+=(-reconcile-bq)
fi

if [[ -n "${SOAK_JSON_OUT:-}" ]]; then
  if [[ "${SOAK_VERIFY_THRESHOLDS}" == "1" ]] && [[ -f "${SOAK_JSON_OUT}" || -L "${SOAK_JSON_OUT}" ]]; then
    rm -f -- "${SOAK_JSON_OUT}"
  fi
  TESTBENCH_ARGS+=(-json-out="${SOAK_JSON_OUT}")
fi

go run ./cmd/bq-otel-testbench "${TESTBENCH_ARGS[@]}" ${1+"$@"}

if [[ "${SOAK_VERIFY_THRESHOLDS}" == "1" ]]; then
  # Unset or empty SOAK_EXPECTED_SIGNALS falls back to SOAK_SIGNALS.
  _req_bq_reconcile="${SOAK_RECONCILE_BQ}"
  if [[ "${SOAK_REQUIRE_BQ_RECONCILIATION+x}" == "x" ]]; then
    _req_bq_reconcile="${SOAK_REQUIRE_BQ_RECONCILIATION}"
  fi
  _check_env=(
    SOAK_TARGET="${SOAK_TARGET}"
    SOAK_EXPECTED_SIGNALS="${SOAK_EXPECTED_SIGNALS:-${SOAK_SIGNALS}}"
    SOAK_REQUIRE_EXTENDED_METRICS="${SOAK_REQUIRE_EXTENDED_METRICS}"
    SOAK_REQUIRE_BQ_RECONCILIATION="${_req_bq_reconcile}"
  )
  if [[ "${SOAK_REQUIRE_GOROUTINE_DELTA_SET}" == "1" ]]; then
    _check_env+=(SOAK_REQUIRE_GOROUTINE_DELTA="${SOAK_REQUIRE_GOROUTINE_DELTA}")
  fi
  env "${_check_env[@]}" "${SCRIPT_DIR}/check_soak_thresholds.sh" "${SOAK_JSON_OUT}"
fi
