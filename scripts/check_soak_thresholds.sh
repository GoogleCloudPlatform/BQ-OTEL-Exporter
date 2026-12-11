#!/usr/bin/env bash
# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0
#
# Verifies soak pass bars against a bq-otel-testbench BenchmarkReport JSON file.
#
# Enforced unconditionally against today's bq-otel-testbench JSON schema:
#   - Zero batch failures, zero rejected/quarantined rows, clean drain
#     (incomplete_drain=false, empty drain_warning), zero missing/unexpected/
#     unexplained-replay rows.
#   - In bqfake mode: reconciled=true, unique_delivery_verified=true,
#     matched_rows == records_submitted, delivered_rows == records_submitted.
#   - In live mode (mode=live or mode=collector + collector_allow_live=true):
#     delivered_rows == records_submitted and
#     telemetry.acknowledged_rows >= records_submitted (bq-otel-testbench omits
#     bqfake-only reconciled/matched_rows fields in live mode).
#   - Memory sampling succeeded (peak_rss_unavailable != true) and peak RSS is
#     bounded (0 < peak_rss_mb <= SOAK_MAX_PEAK_RSS_MIB, sys_mb > 0).
#
# Enforced whenever present in the JSON report, or required fail-closed when
# SOAK_REQUIRE_EXTENDED_METRICS=1 (or when SOAK_MAX_RSS_SLOPE_MIB_PER_HR /
# SOAK_MAX_RSS_DRIFT_PCT / SOAK_PROMETHEUS_METRICS_FILE are explicitly set):
#   - Post-warmup RSS growth slope < 5 MiB/hr and end-to-end drift < 5%.
#   - Zero goroutine/FD leak deltas (goroutine_delta == 0, fd_delta == 0).
#   - Zero unresolved results (telemetry.unresolved_results == 0 and/or
#     otelcol_exporter_bigquery_unresolved_results == 0 in scraped metrics).

set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'usage: %s <soak-report.json>\n' "$0" >&2
  exit 2
fi

REPORT_PATH="$1"
if [[ ! -f "${REPORT_PATH}" ]]; then
  printf 'error: soak report file not found: %s\n' "${REPORT_PATH}" >&2
  exit 1
fi

python3 - "${REPORT_PATH}" <<'PY'
import json
import math
import os
import re
import sys


def env_float(name: str, default: float) -> tuple[float, bool]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default, False
    val = float(raw)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {raw!r}")
    return val, True


def is_finite_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def is_exact_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def main() -> int:
    report_path = sys.argv[1]
    try:
        max_rss_slope, explicit_slope = env_float("SOAK_MAX_RSS_SLOPE_MIB_PER_HR", 5.0)
        max_rss_drift_pct, explicit_drift = env_float("SOAK_MAX_RSS_DRIFT_PCT", 5.0)
        max_peak_rss_mib, _ = env_float("SOAK_MAX_PEAK_RSS_MIB", 512.0)
    except ValueError as exc:
        print(f"soak threshold config error: {exc}", file=sys.stderr)
        return 2

    req_ext_raw = os.environ.get("SOAK_REQUIRE_EXTENDED_METRICS", "0").strip()
    if req_ext_raw not in ("0", "1"):
        print(f"soak threshold config error: SOAK_REQUIRE_EXTENDED_METRICS must be '0' or '1', got {req_ext_raw!r}", file=sys.stderr)
        return 2
    require_extended = req_ext_raw == "1"

    env_target = os.environ.get("SOAK_TARGET", "").strip()
    if env_target not in ("", "bqfake", "live"):
        print(f"soak threshold config error: SOAK_TARGET must be 'bqfake' or 'live', got {env_target!r}", file=sys.stderr)
        return 2

    try:
        with open(report_path, "r", encoding="utf-8") as fh:
            report = json.load(fh)
    except Exception as exc:
        print(f"failed to parse soak report {report_path}: {exc}", file=sys.stderr)
        return 1

    if not isinstance(report, dict):
        print("soak report top-level JSON value must be an object", file=sys.stderr)
        return 1

    cfg = report.get("config")
    if not isinstance(cfg, dict):
        cfg = {}
    cfg_mode = str(cfg.get("mode", "")).strip()
    cfg_allow_live = cfg.get("collector_allow_live") is True
    report_is_live = (cfg_mode == "live") or (cfg_mode == "collector" and cfg_allow_live)

    if env_target == "live" and not report_is_live:
        print(
            f"soak report config mismatch: SOAK_TARGET=live but report config has mode={cfg_mode!r}, collector_allow_live={cfg_allow_live!r}",
            file=sys.stderr,
        )
        return 1
    if env_target == "bqfake" and report_is_live:
        print(
            f"soak report config mismatch: SOAK_TARGET=bqfake but report config has mode={cfg_mode!r}, collector_allow_live={cfg_allow_live!r}",
            file=sys.stderr,
        )
        return 1

    results = report.get("results")
    if not isinstance(results, list) or len(results) == 0:
        print("soak report has no results", file=sys.stderr)
        return 1

    failures = []
    seen_signals = set()

    for idx, res in enumerate(results):
        if not isinstance(res, dict):
            failures.append(f"results[{idx}] is not a JSON object")
            continue
        sig = str(res.get("signal", "")).strip() or f"results[{idx}]"
        seen_signals.add(sig)

        batches_failed = res.get("batches_failed", 0)
        if not is_exact_int(batches_failed) or batches_failed != 0:
            failures.append(f"{sig}: batches_failed={batches_failed!r}, want 0")

        submitted = res.get("records_submitted", 0)
        if not is_exact_int(submitted) or submitted <= 0:
            failures.append(f"{sig}: records_submitted={submitted!r}, want > 0")

        missing_rows = res.get("missing_rows", 0)
        if not is_exact_int(missing_rows) or missing_rows != 0:
            failures.append(f"{sig}: missing_rows={missing_rows!r}, want 0")

        unexpected_rows = res.get("unexpected_rows", 0)
        if not is_exact_int(unexpected_rows) or unexpected_rows != 0:
            failures.append(f"{sig}: unexpected_rows={unexpected_rows!r}, want 0")

        unexplained_replays = res.get("unexplained_replay_rows", 0)
        if not is_exact_int(unexplained_replays) or unexplained_replays != 0:
            failures.append(f"{sig}: unexplained_replay_rows={unexplained_replays!r}, want 0")

        delivered = res.get("delivered_rows", 0)
        matched = res.get("matched_rows", 0)
        if is_exact_int(submitted) and submitted > 0:
            if not is_exact_int(delivered) or delivered < submitted:
                failures.append(f"{sig}: delivered_rows={delivered!r} < records_submitted={submitted}")

        reconciled = res.get("reconciled", False)
        unique_verified = res.get("unique_delivery_verified", False)
        if not report_is_live:
            if reconciled is not True:
                failures.append(f"{sig}: reconciled={reconciled!r}, want true (bqfake mode)")
            if unique_verified is not True:
                failures.append(f"{sig}: unique_delivery_verified={unique_verified!r}, want true (bqfake mode)")
            if is_exact_int(submitted) and submitted > 0 and (not is_exact_int(matched) or matched != submitted):
                failures.append(f"{sig}: matched_rows={matched!r} != records_submitted={submitted}")
        elif reconciled is True:
            if unique_verified is not True:
                failures.append(f"{sig}: unique_delivery_verified={unique_verified!r}, want true when reconciled=true")
            if is_exact_int(submitted) and submitted > 0 and (not is_exact_int(matched) or matched != submitted):
                failures.append(f"{sig}: matched_rows={matched!r} != records_submitted={submitted}")

        if res.get("incomplete_drain") is True:
            failures.append(f"{sig}: incomplete_drain=true (drain_warning={res.get('drain_warning')!r})")
        drain_warning = res.get("drain_warning", "")
        if isinstance(drain_warning, str) and drain_warning.strip():
            failures.append(f"{sig}: non-empty drain_warning={drain_warning!r}")

        mem = res.get("memory")
        if not isinstance(mem, dict):
            failures.append(f"{sig}: missing memory summary object")
        else:
            if mem.get("peak_rss_unavailable") is True:
                failures.append(f"{sig}: memory.peak_rss_unavailable=true")
            peak_rss = mem.get("peak_rss_mb")
            sys_mb = mem.get("sys_mb")
            if not is_finite_num(peak_rss) or peak_rss <= 0:
                failures.append(f"{sig}: memory.peak_rss_mb={peak_rss!r}, want > 0")
            elif peak_rss > max_peak_rss_mib:
                failures.append(f"{sig}: memory.peak_rss_mb={peak_rss:.2f} exceeds cap {max_peak_rss_mib:.2f} MiB")
            if not is_finite_num(sys_mb) or sys_mb <= 0:
                failures.append(f"{sig}: memory.sys_mb={sys_mb!r}, want > 0")

            rss_slope = mem.get("rss_slope_mb_per_hr", res.get("rss_slope_mb_per_hr"))
            rss_drift_pct = mem.get("rss_drift_pct", res.get("rss_drift_pct"))
            rss_start = mem.get("rss_start_mb", res.get("rss_start_mb"))
            elapsed_s = res.get("elapsed_seconds", 0)

            has_slope_evidence = False
            has_drift_evidence = False

            if rss_slope is not None:
                has_slope_evidence = True
                if not is_finite_num(rss_slope) or rss_slope >= max_rss_slope:
                    failures.append(f"{sig}: rss_slope_mb_per_hr={rss_slope!r} >= {max_rss_slope:.2f} MiB/hr")

            if rss_drift_pct is not None:
                has_drift_evidence = True
                if not is_finite_num(rss_drift_pct) or rss_drift_pct >= max_rss_drift_pct:
                    failures.append(f"{sig}: rss_drift_pct={rss_drift_pct!r} >= {max_rss_drift_pct:.2f}%")

            if rss_start is not None:
                if not is_finite_num(rss_start) or rss_start <= 0:
                    failures.append(f"{sig}: rss_start_mb={rss_start!r}, want positive finite number")
                elif is_finite_num(sys_mb):
                    delta_mb = sys_mb - rss_start
                    if is_finite_num(elapsed_s) and elapsed_s > 0:
                        has_slope_evidence = True
                        derived_slope = delta_mb / (elapsed_s / 3600.0)
                        if derived_slope >= max_rss_slope:
                            failures.append(f"{sig}: derived RSS slope {derived_slope:.2f} MiB/hr >= {max_rss_slope:.2f} MiB/hr")
                    has_drift_evidence = True
                    derived_drift_pct = (delta_mb / rss_start) * 100.0
                    if derived_drift_pct >= max_rss_drift_pct:
                        failures.append(f"{sig}: derived RSS drift {derived_drift_pct:.2f}% >= {max_rss_drift_pct:.2f}%")

            if (require_extended or explicit_slope) and not has_slope_evidence:
                failures.append(f"{sig}: RSS slope check requested but report lacks rss_slope_mb_per_hr and rss_start_mb")
            if (require_extended or explicit_drift) and not has_drift_evidence:
                failures.append(f"{sig}: RSS drift check requested but report lacks rss_drift_pct and rss_start_mb")

            for leak_field in ("goroutine_delta", "fd_delta"):
                val = mem.get(leak_field, res.get(leak_field))
                if val is not None:
                    if not is_exact_int(val) or val != 0:
                        failures.append(f"{sig}: {leak_field}={val!r}, want 0")
                elif require_extended:
                    failures.append(f"{sig}: SOAK_REQUIRE_EXTENDED_METRICS=1 but report lacks {leak_field}")

        telem = res.get("telemetry")
        if not isinstance(telem, dict):
            failures.append(f"{sig}: missing telemetry snapshot object")
        else:
            acked = telem.get("acknowledged_rows", 0)
            if report_is_live and is_exact_int(submitted) and submitted > 0:
                if not is_exact_int(acked) or acked < submitted:
                    failures.append(f"{sig}: telemetry.acknowledged_rows={acked!r} < records_submitted={submitted}")
            for zero_field in ("rejected_rows", "quarantined_rows"):
                val = telem.get(zero_field, 0)
                if not is_exact_int(val) or val != 0:
                    failures.append(f"{sig}: telemetry.{zero_field}={val!r}, want 0")
            if "unresolved_results" in telem:
                val = telem["unresolved_results"]
                if not is_exact_int(val) or val != 0:
                    failures.append(f"{sig}: telemetry.unresolved_results={val!r}, want 0")
            elif require_extended:
                failures.append(f"{sig}: SOAK_REQUIRE_EXTENDED_METRICS=1 but report lacks telemetry.unresolved_results")

    expected_raw = os.environ.get("SOAK_EXPECTED_SIGNALS", "").strip()
    if expected_raw:
        expected = [s.strip() for s in expected_raw.split(",") if s.strip()]
        for sig in expected:
            if sig not in seen_signals:
                failures.append(f"missing expected signal {sig!r} in soak report results (saw {sorted(seen_signals)})")

    prom_path = os.environ.get("SOAK_PROMETHEUS_METRICS_FILE", "").strip()
    if prom_path:
        try:
            with open(prom_path, "r", encoding="utf-8") as fh:
                prom_lines = fh.readlines()
        except Exception as exc:
            failures.append(f"failed to read SOAK_PROMETHEUS_METRICS_FILE {prom_path}: {exc}")
            prom_lines = None
        if prom_lines is not None:
            sample_re = re.compile(r"^otelcol_exporter_bigquery_unresolved_results(?:\{[^}]*\})?\s+([^\s#]+)")
            matched_samples = 0
            for line in prom_lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = sample_re.match(line)
                if not m:
                    continue
                matched_samples += 1
                try:
                    val = float(m.group(1))
                except ValueError:
                    failures.append(f"invalid otelcol_exporter_bigquery_unresolved_results sample: {line!r}")
                    continue
                if not math.isfinite(val) or val != 0.0:
                    failures.append(f"otelcol_exporter_bigquery_unresolved_results={val} != 0 ({line!r})")
            if matched_samples == 0:
                failures.append("SOAK_PROMETHEUS_METRICS_FILE contained no otelcol_exporter_bigquery_unresolved_results sample")

    if failures:
        print("Soak threshold verification FAILED:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    mode_label = "live" if report_is_live else "bqfake"
    print(f"Soak threshold verification PASSED ({mode_label}) for signals: {','.join(sorted(seen_signals))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
