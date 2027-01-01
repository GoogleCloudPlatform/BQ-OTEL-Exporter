#!/usr/bin/env bash
# Copyright 2026 Google LLC
# SPDX-License-Identifier: Apache-2.0
#
# Verifies soak pass bars against a bq-otel-testbench BenchmarkReport JSON file.
#
# Enforced unconditionally against today's bq-otel-testbench JSON schema:
#   - Run is a completed soak (`config.soak == true`, `config.duration >= 60s`
#     in nanoseconds, and every signal's `elapsed_seconds` covers the
#     configured measurement window).
#   - Every signal listed in config.signals (required) and in
#     SOAK_EXPECTED_SIGNALS (when non-empty) is present in results. Blank
#     comma-separated entries (e.g. ",logs,," or "traces,,logs") are skipped;
#     config parsing fails only on duplicates or zero usable signals.
#   - Zero batch failures, zero rejected/quarantined rows, clean drain
#     (incomplete_drain=false, empty drain_warning), zero missing/unexpected/
#     unexplained-replay rows.
#   - In bqfake mode: reconciled=true, unique_delivery_verified=true,
#     matched_rows == records_submitted, delivered_rows == records_submitted,
#     and telemetry.acknowledged_rows == records_submitted with
#     telemetry.replayed_rows == 0 (unless fault simulation is configured on a
#     unique_delivery_verified=true run with observed retries or
#     uncertain-commit faults, in which case replayed_rows must stay within the
#     observed uncertain-commit / delayed-ack retry bound and
#     acknowledged_rows <= delivered_rows + replayed_rows).
#   - In live mode (mode=live or mode=collector + collector_allow_live=true):
#     delivered_rows == records_submitted,
#     telemetry.acknowledged_rows == records_submitted, and
#     telemetry.replayed_rows == 0 (bq-otel-testbench omits bqfake-only
#     reconciled/matched_rows fields in live mode).
#   - Memory sampling succeeded (peak_rss_unavailable != true) and peak RSS is
#     bounded (0 < peak_rss_mb <= SOAK_MAX_PEAK_RSS_MIB, sys_mb > 0).
#
# Enforced whenever present in the JSON report, or required fail-closed when
# SOAK_REQUIRE_EXTENDED_METRICS=1 (or when SOAK_MAX_RSS_SLOPE_MIB_PER_HR /
# SOAK_MAX_RSS_DRIFT_PCT / SOAK_PROMETHEUS_METRICS_FILE are explicitly set):
#   - Post-warmup RSS growth slope < 5 MiB/hr and end-to-end drift < 5%.
#   - No goroutine/FD leaks (goroutine_delta <= 0, fd_delta <= 0; negative
#     deltas from post-warmup idle connection reclamation pass, matching
#     negative RSS slope/drift). SOAK_REQUIRE_GOROUTINE_DELTA defaults to
#     SOAK_REQUIRE_EXTENDED_METRICS ("1" when extended metrics are required,
#     "0" otherwise); setting SOAK_REQUIRE_GOROUTINE_DELTA=0 allows an omitted
#     goroutine_delta when a Collector build does not expose a goroutine gauge
#     on /metrics while still failing closed if goroutine_delta is present and
#     positive (> 0) or invalid.
#   - Zero unresolved results: telemetry.unresolved_results == 0 in JSON (when
#     present, or required when SOAK_REQUIRE_EXTENDED_METRICS=1), and
#     otelcol_exporter_bigquery_unresolved_results == 0 in
#     SOAK_PROMETHEUS_METRICS_FILE (or absent when at least one always-emitted
#     exporter series proves the scrape, since healthy timeout-free runs omit
#     delta=0).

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
    if name not in os.environ:
        return default, False
    raw = os.environ[name].strip()
    if not raw:
        raise ValueError(f"{name} must not be blank when set")
    val = float(raw)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {raw!r}")
    return val, True


def is_finite_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def is_exact_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def lookup_optional(primary: dict, secondary: dict, key: str):
    if key in primary:
        return True, primary[key]
    if key in secondary:
        return True, secondary[key]
    return False, None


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

    if "SOAK_REQUIRE_GOROUTINE_DELTA" in os.environ:
        req_goroutine_raw = os.environ["SOAK_REQUIRE_GOROUTINE_DELTA"].strip()
        if req_goroutine_raw not in ("0", "1"):
            print(
                f"soak threshold config error: SOAK_REQUIRE_GOROUTINE_DELTA must be '0' or '1', got {req_goroutine_raw!r}",
                file=sys.stderr,
            )
            return 2
        require_goroutine_delta = req_goroutine_raw == "1"
    else:
        require_goroutine_delta = require_extended

    req_bq_rec_raw = os.environ.get("SOAK_REQUIRE_BQ_RECONCILIATION", "0").strip()
    if req_bq_rec_raw not in ("0", "1"):
        print(
            f"soak threshold config error: SOAK_REQUIRE_BQ_RECONCILIATION must be '0' or '1', got {req_bq_rec_raw!r}",
            file=sys.stderr,
        )
        return 2
    require_bq_reconciliation = req_bq_rec_raw == "1"

    env_target = os.environ.get("SOAK_TARGET", "").strip()
    if env_target not in ("", "bqfake", "live"):
        print(f"soak threshold config error: SOAK_TARGET must be 'bqfake' or 'live', got {env_target!r}", file=sys.stderr)
        return 2

    # Unset or empty SOAK_EXPECTED_SIGNALS is ignored (config.signals still
    # applies). Individual blank comma-separated segments (e.g. ",logs,," or
    # "traces,,logs") are skipped; config parsing fails only on duplicate
    # trimmed entries or zero usable signals.
    expected_raw = os.environ.get("SOAK_EXPECTED_SIGNALS", "")
    expected_signals = []
    if expected_raw:
        seen_expected = set()
        for part in expected_raw.split(","):
            s = part.strip()
            if not s:
                continue
            if s in seen_expected:
                print(
                    f"soak threshold config error: duplicate signal {s!r} in SOAK_EXPECTED_SIGNALS",
                    file=sys.stderr,
                )
                return 2
            seen_expected.add(s)
            expected_signals.append(s)
        if not expected_signals:
            print(
                f"soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got {expected_raw!r}",
                file=sys.stderr,
            )
            return 2

    prom_path = None
    if "SOAK_PROMETHEUS_METRICS_FILE" in os.environ:
        prom_path = os.environ["SOAK_PROMETHEUS_METRICS_FILE"].strip()
        if not prom_path:
            print(
                "soak threshold config error: SOAK_PROMETHEUS_METRICS_FILE must not be blank when set",
                file=sys.stderr,
            )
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
        print("soak report missing config object", file=sys.stderr)
        return 1
    raw_mode = cfg.get("mode")
    if not isinstance(raw_mode, str) or raw_mode.strip() not in ("bqfake", "live", "collector"):
        print(
            f"soak report invalid config.mode={raw_mode!r}, want one of 'bqfake', 'live', or 'collector'",
            file=sys.stderr,
        )
        return 1
    cfg_mode = raw_mode.strip()
    raw_allow_live = cfg.get("collector_allow_live", False)
    if not isinstance(raw_allow_live, bool):
        print(
            f"soak report invalid config.collector_allow_live={raw_allow_live!r}, want boolean",
            file=sys.stderr,
        )
        return 1
    cfg_allow_live = raw_allow_live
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
    signal_step_count = {}
    signal_submitted = {}
    has_per_result_bq_rec = False
    top_bq_rec = report.get("bq_reconciliation")

    def rec_obj_is_verified(rec_obj):
        if not isinstance(rec_obj, dict):
            return False
        if rec_obj.get("enabled") is not True or rec_obj.get("passed") is not True:
            return False
        rec_failures = rec_obj.get("failures")
        if rec_failures is not None and (not isinstance(rec_failures, list) or len(rec_failures) > 0):
            return False
        if "unresolved_results" not in rec_obj:
            return False
        rec_unres = rec_obj["unresolved_results"]
        if not is_exact_int(rec_unres) or rec_unres != 0:
            return False
        return True

    def table_verifies_step(tbl, sig_name, expected_dedup):
        if not isinstance(tbl, dict):
            return False
        tname = tbl.get("table")
        return (
            tbl.get("signal") == sig_name
            and isinstance(tname, str)
            and tname.endswith("_dedup")
            and tbl.get("passed") is True
            and is_exact_int(tbl.get("sampled_checksums"))
            and tbl["sampled_checksums"] > 0
            and tbl.get("matched_checksums") == tbl["sampled_checksums"]
            and is_exact_int(tbl.get("expected_rows"))
            and is_exact_int(tbl.get("observed_rows"))
            and tbl["expected_rows"] == expected_dedup
            and tbl["observed_rows"] == tbl["expected_rows"]
        )

    def signal_has_verified_live_bq_rec(sig_name, res_obj, step_idx, exp_sub, exp_quar):
        if not (report_is_live and cfg_reconcile_bq):
            return False
        if not is_exact_int(exp_sub) or exp_sub <= 0:
            return False
        q_val = exp_quar if is_exact_int(exp_quar) and exp_quar >= 0 else 0
        expected_dedup = max(0, exp_sub - q_val)
        if "bq_reconciliation" in res_obj and res_obj["bq_reconciliation"] is not None:
            rec_obj = res_obj["bq_reconciliation"]
            if not rec_obj_is_verified(rec_obj):
                return False
            tbls = rec_obj.get("tables")
            if not isinstance(tbls, list):
                return False
            dedup_tbls = [
                tbl
                for tbl in tbls
                if isinstance(tbl, dict)
                and isinstance(tbl.get("table"), str)
                and tbl["table"].endswith("_dedup")
            ]
            if any(tbl.get("signal") != sig_name for tbl in dedup_tbls):
                return False
            return len(dedup_tbls) == 1 and table_verifies_step(dedup_tbls[0], sig_name, expected_dedup)
        if not rec_obj_is_verified(top_bq_rec):
            return False
        tbls = top_bq_rec.get("tables")
        if not isinstance(tbls, list):
            return False
        sig_tbls = [
            tbl
            for tbl in tbls
            if isinstance(tbl, dict)
            and tbl.get("signal") == sig_name
            and isinstance(tbl.get("table"), str)
            and tbl["table"].endswith("_dedup")
        ]
        if step_idx < 0 or step_idx >= len(sig_tbls):
            return False
        return table_verifies_step(sig_tbls[step_idx], sig_name, expected_dedup)

    if "soak" not in cfg:
        failures.append("missing config.soak, want true (-soak run required)")
    elif cfg["soak"] is not True:
        failures.append(f"invalid config.soak={cfg['soak']!r}, want true (-soak run required)")

    raw_allow_partial = cfg.get("allow_partial_failures", False)
    if not isinstance(raw_allow_partial, bool) or raw_allow_partial is not False:
        failures.append(
            f"invalid config.allow_partial_failures={raw_allow_partial!r}, want false for soak pass-bar verification"
        )

    raw_sim_ack_delay = cfg.get("simulate_ack_delay", 0)
    sim_ack_delay = 0
    if not is_exact_int(raw_sim_ack_delay) or raw_sim_ack_delay < 0:
        failures.append(
            f"invalid config.simulate_ack_delay={raw_sim_ack_delay!r}, want non-negative integer nanoseconds"
        )
    else:
        sim_ack_delay = raw_sim_ack_delay

    raw_sim_throttle = cfg.get("simulate_throttle_every", 0)
    sim_throttle = 0
    if not is_exact_int(raw_sim_throttle) or raw_sim_throttle < 0:
        failures.append(
            f"invalid config.simulate_throttle_every={raw_sim_throttle!r}, want non-negative integer"
        )
    else:
        sim_throttle = raw_sim_throttle

    raw_fault_schedule = cfg.get("fault_schedule", "")
    fault_schedule_str = ""
    if not isinstance(raw_fault_schedule, str):
        failures.append(
            f"invalid config.fault_schedule={raw_fault_schedule!r}, want string"
        )
    else:
        fault_schedule_str = raw_fault_schedule.strip()

    raw_reconcile_bq = cfg.get("reconcile_bq", False)
    cfg_reconcile_bq = False
    if not isinstance(raw_reconcile_bq, bool):
        failures.append(
            f"invalid config.reconcile_bq={raw_reconcile_bq!r}, want boolean"
        )
    else:
        cfg_reconcile_bq = raw_reconcile_bq

    legacy_fault_sim_configured = sim_ack_delay > 0 or sim_throttle > 0
    if report_is_live and legacy_fault_sim_configured:
        failures.append(
            "invalid config: simulate_ack_delay and simulate_throttle_every are only supported in bqfake mode"
        )
        legacy_fault_sim_configured = False
    fault_sim_configured = legacy_fault_sim_configured or (not report_is_live and bool(fault_schedule_str))

    expected_duration_s = None
    if "duration" not in cfg:
        failures.append("missing config.duration, want integer nanoseconds >= 60000000000 (60s)")
    else:
        raw_duration = cfg["duration"]
        if not is_exact_int(raw_duration) or raw_duration < 60_000_000_000:
            failures.append(
                f"invalid config.duration={raw_duration!r}, want integer nanoseconds >= 60000000000 (60s)"
            )
        else:
            try:
                dur_s = raw_duration / 1e9
            except OverflowError:
                dur_s = float("inf")
            if not math.isfinite(dur_s):
                failures.append(f"invalid config.duration={raw_duration!r}, overflows finite seconds")
            else:
                expected_duration_s = dur_s

    cfg_signals = []
    if "signals" not in cfg:
        failures.append("missing config.signals, want non-empty list of signal names")
    else:
        raw_cfg_signals = cfg["signals"]
        if not isinstance(raw_cfg_signals, list) or len(raw_cfg_signals) == 0:
            failures.append(
                f"invalid config.signals={raw_cfg_signals!r}, want non-empty list of signal names"
            )
        else:
            seen_cfg_signals = set()
            for idx, raw_sig in enumerate(raw_cfg_signals):
                if not isinstance(raw_sig, str) or not raw_sig.strip():
                    failures.append(
                        f"invalid config.signals[{idx}]={raw_sig!r}, want non-empty string"
                    )
                    continue
                sig = raw_sig.strip()
                if sig in seen_cfg_signals:
                    failures.append(f"duplicate signal {sig!r} in config.signals")
                    continue
                seen_cfg_signals.add(sig)
                cfg_signals.append(sig)

    for idx, res in enumerate(results):
        if not isinstance(res, dict):
            failures.append(f"results[{idx}] is not a JSON object")
            continue
        raw_sig = res.get("signal")
        sig_step_idx = -1
        if not isinstance(raw_sig, str) or not raw_sig.strip():
            sig = f"results[{idx}]"
            failures.append(f"{sig}: invalid signal={raw_sig!r}, want non-empty string")
        else:
            sig = raw_sig.strip()
            seen_signals.add(sig)
            sig_step_idx = signal_step_count.get(sig, 0)
            signal_step_count[sig] = sig_step_idx + 1

        elapsed_s = None
        if "elapsed_seconds" not in res:
            failures.append(f"{sig}: missing elapsed_seconds, want positive finite number")
        else:
            raw_elapsed = res["elapsed_seconds"]
            if not is_finite_num(raw_elapsed) or raw_elapsed <= 0:
                failures.append(f"{sig}: invalid elapsed_seconds={raw_elapsed!r}, want positive finite number")
            else:
                elapsed_s = raw_elapsed
                if expected_duration_s is not None:
                    min_elapsed_s = max(expected_duration_s - 5.0, expected_duration_s * 0.95)
                    if elapsed_s < min_elapsed_s:
                        failures.append(
                            f"{sig}: elapsed_seconds={elapsed_s:.2f} < minimum {min_elapsed_s:.2f}s "
                            f"for configured soak duration {expected_duration_s:.2f}s (interrupted/incomplete soak)"
                        )

        batches_failed = res.get("batches_failed")
        if not is_exact_int(batches_failed) or batches_failed != 0:
            failures.append(f"{sig}: batches_failed={batches_failed!r}, want 0")

        submitted = res.get("records_submitted")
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
            elif delivered != submitted:
                failures.append(f"{sig}: delivered_rows={delivered!r} != records_submitted={submitted}")
        elif not is_exact_int(delivered) or delivered < 0:
            failures.append(f"{sig}: invalid delivered_rows={delivered!r}, want non-negative integer")

        reconciled = res.get("reconciled", False)
        unique_verified = res.get("unique_delivery_verified", False)
        if not isinstance(reconciled, bool):
            failures.append(f"{sig}: invalid reconciled={reconciled!r}, want boolean")
        if not isinstance(unique_verified, bool):
            failures.append(f"{sig}: invalid unique_delivery_verified={unique_verified!r}, want boolean")
        if not report_is_live:
            if isinstance(reconciled, bool) and reconciled is not True:
                failures.append(f"{sig}: reconciled={reconciled!r}, want true (bqfake mode)")
            if isinstance(unique_verified, bool) and unique_verified is not True:
                failures.append(f"{sig}: unique_delivery_verified={unique_verified!r}, want true (bqfake mode)")
            if is_exact_int(submitted) and submitted > 0 and (not is_exact_int(matched) or matched != submitted):
                failures.append(f"{sig}: matched_rows={matched!r} != records_submitted={submitted}")
        elif reconciled is True:
            if isinstance(unique_verified, bool) and unique_verified is not True:
                failures.append(f"{sig}: unique_delivery_verified={unique_verified!r}, want true when reconciled=true")
            if is_exact_int(submitted) and submitted > 0 and (not is_exact_int(matched) or matched != submitted):
                failures.append(f"{sig}: matched_rows={matched!r} != records_submitted={submitted}")

        incomplete_drain = res.get("incomplete_drain", False)
        if not isinstance(incomplete_drain, bool):
            failures.append(f"{sig}: invalid incomplete_drain={incomplete_drain!r}, want boolean")
        elif incomplete_drain:
            failures.append(f"{sig}: incomplete_drain=true (drain_warning={res.get('drain_warning')!r})")
        drain_warning = res.get("drain_warning", "")
        if not isinstance(drain_warning, str):
            failures.append(f"{sig}: invalid drain_warning={drain_warning!r}, want string")
        elif drain_warning.strip():
            failures.append(f"{sig}: non-empty drain_warning={drain_warning!r}")

        mem = res.get("memory")
        if not isinstance(mem, dict):
            failures.append(f"{sig}: missing memory summary object")
        else:
            peak_rss_unavail = mem.get("peak_rss_unavailable", False)
            if not isinstance(peak_rss_unavail, bool):
                failures.append(
                    f"{sig}: invalid memory.peak_rss_unavailable={peak_rss_unavail!r}, want boolean"
                )
            elif peak_rss_unavail:
                failures.append(f"{sig}: memory.peak_rss_unavailable=true")
            peak_rss = mem.get("peak_rss_mb")
            sys_mb = mem.get("sys_mb")
            if not is_finite_num(peak_rss) or peak_rss <= 0:
                failures.append(f"{sig}: memory.peak_rss_mb={peak_rss!r}, want > 0")
            elif peak_rss > max_peak_rss_mib:
                failures.append(f"{sig}: memory.peak_rss_mb={peak_rss:.2f} exceeds cap {max_peak_rss_mib:.2f} MiB")
            if not is_finite_num(sys_mb) or sys_mb <= 0:
                failures.append(f"{sig}: memory.sys_mb={sys_mb!r}, want > 0")

            has_rss_slope, rss_slope = lookup_optional(mem, res, "rss_slope_mb_per_hr")
            has_rss_drift, rss_drift_pct = lookup_optional(mem, res, "rss_drift_pct")
            has_rss_start, rss_start = lookup_optional(mem, res, "rss_start_mb")
            has_rss_end, rss_end = lookup_optional(mem, res, "rss_end_mb")

            has_slope_evidence = False
            has_drift_evidence = False

            if has_rss_slope:
                has_slope_evidence = True
                if not is_finite_num(rss_slope) or rss_slope >= max_rss_slope:
                    failures.append(f"{sig}: rss_slope_mb_per_hr={rss_slope!r} >= {max_rss_slope:.2f} MiB/hr")

            if has_rss_drift:
                has_drift_evidence = True
                if not is_finite_num(rss_drift_pct) or rss_drift_pct >= max_rss_drift_pct:
                    failures.append(f"{sig}: rss_drift_pct={rss_drift_pct!r} >= {max_rss_drift_pct:.2f}%")

            valid_rss_end = None
            if has_rss_end:
                if not is_finite_num(rss_end) or rss_end <= 0:
                    failures.append(f"{sig}: rss_end_mb={rss_end!r}, want positive finite number")
                else:
                    valid_rss_end = rss_end

            if has_rss_start:
                if not is_finite_num(rss_start) or rss_start <= 0:
                    failures.append(f"{sig}: rss_start_mb={rss_start!r}, want positive finite number")
                else:
                    # In collector mode, memory.sys_mb records the Collector subprocess's
                    # final RSS; in single-process modes it is Go MemStats.Sys, so only use
                    # sys_mb as the fallback end-RSS when config.mode == "collector" and
                    # rss_end_mb was omitted rather than explicitly malformed.
                    end_mb = valid_rss_end
                    if end_mb is None and not has_rss_end and cfg_mode == "collector" and is_finite_num(sys_mb):
                        end_mb = sys_mb
                    if end_mb is not None:
                        delta_mb = end_mb - rss_start
                        if not has_slope_evidence and elapsed_s is not None:
                            has_slope_evidence = True
                            derived_slope = delta_mb / (elapsed_s / 3600.0)
                            if derived_slope >= max_rss_slope:
                                failures.append(
                                    f"{sig}: derived RSS slope {derived_slope:.2f} MiB/hr >= {max_rss_slope:.2f} MiB/hr"
                                )
                        if not has_drift_evidence:
                            has_drift_evidence = True
                            derived_drift_pct = (delta_mb / rss_start) * 100.0
                            if derived_drift_pct >= max_rss_drift_pct:
                                failures.append(
                                    f"{sig}: derived RSS drift {derived_drift_pct:.2f}% >= {max_rss_drift_pct:.2f}%"
                                )

            if (require_extended or explicit_slope) and not has_slope_evidence:
                failures.append(
                    f"{sig}: RSS slope check requested but report lacks rss_slope_mb_per_hr "
                    "(and rss_start_mb/rss_end_mb to derive it)"
                )
            if (require_extended or explicit_drift) and not has_drift_evidence:
                failures.append(
                    f"{sig}: RSS drift check requested but report lacks rss_drift_pct "
                    "(and rss_start_mb/rss_end_mb to derive it)"
                )

            for leak_field, require_field in (
                ("goroutine_delta", require_goroutine_delta),
                ("fd_delta", require_extended),
            ):
                has_leak, val = lookup_optional(mem, res, leak_field)
                if has_leak:
                    if not is_exact_int(val) or val > 0:
                        failures.append(f"{sig}: {leak_field}={val!r}, want <= 0")
                elif require_field:
                    if leak_field == "goroutine_delta" and not require_extended:
                        failures.append(f"{sig}: SOAK_REQUIRE_GOROUTINE_DELTA=1 but report lacks {leak_field}")
                    else:
                        failures.append(f"{sig}: SOAK_REQUIRE_EXTENDED_METRICS=1 but report lacks {leak_field}")

        telem = res.get("telemetry")
        res_raw_quar = 0
        if not isinstance(telem, dict):
            failures.append(f"{sig}: missing telemetry snapshot object")
        else:
            res_raw_quar = telem.get("quarantined_rows", 0)
            retries = telem.get("retries", 0)
            valid_retries = is_exact_int(retries) and retries >= 0
            if not valid_retries:
                failures.append(f"{sig}: invalid telemetry.retries={retries!r}, want non-negative integer")

            replayed_rows = telem.get("replayed_rows", 0)
            valid_replayed = is_exact_int(replayed_rows) and replayed_rows >= 0
            if not valid_replayed:
                failures.append(f"{sig}: invalid telemetry.replayed_rows={replayed_rows!r}, want non-negative integer")

            obs_uncertain_faults = res.get("observed_uncertain_commit_faults", 0)
            valid_uncertain_faults = is_exact_int(obs_uncertain_faults) and obs_uncertain_faults >= 0
            if not valid_uncertain_faults:
                failures.append(
                    f"{sig}: invalid observed_uncertain_commit_faults={obs_uncertain_faults!r}, want non-negative integer"
                )

            obs_uncertain_rows = res.get("observed_uncertain_commit_rows", 0)
            valid_uncertain_rows = is_exact_int(obs_uncertain_rows) and obs_uncertain_rows >= 0
            if not valid_uncertain_rows:
                failures.append(
                    f"{sig}: invalid observed_uncertain_commit_rows={obs_uncertain_rows!r}, want non-negative integer"
                )

            obs_delayed_faults = res.get("observed_delayed_ack_faults", 0)
            valid_delayed_faults = is_exact_int(obs_delayed_faults) and obs_delayed_faults >= 0
            if not valid_delayed_faults:
                failures.append(
                    f"{sig}: invalid observed_delayed_ack_faults={obs_delayed_faults!r}, want non-negative integer"
                )

            batch_size = res.get("batch_size", 0)
            valid_batch_size = is_exact_int(batch_size) and batch_size >= 0
            if not valid_batch_size:
                failures.append(f"{sig}: invalid batch_size={batch_size!r}, want non-negative integer")

            fs_summary = res.get("fault_schedule_summary")
            sched_replay_events = 0
            sched_restarts = 0
            if isinstance(fs_summary, dict):
                raw_restarts = fs_summary.get("restarts_completed", 0)
                if is_exact_int(raw_restarts) and raw_restarts > 0:
                    sched_restarts = raw_restarts
                inj_map = fs_summary.get("injected_by_kind")
                if isinstance(inj_map, dict):
                    for k in ("stream_drop", "write_429", "write_503"):
                        kv = inj_map.get(k, 0)
                        if is_exact_int(kv) and kv > 0:
                            sched_replay_events += kv
                sched_replay_events += sched_restarts

            observed_fault_or_retry = (
                (valid_retries and retries > 0)
                or (valid_uncertain_faults and obs_uncertain_faults > 0)
                or sched_replay_events > 0
            )
            raw_quar = telem.get("quarantined_rows", 0)
            live_bq_rec_verified = signal_has_verified_live_bq_rec(sig, res, sig_step_idx, submitted, raw_quar)
            if isinstance(raw_sig, str) and raw_sig.strip() and is_exact_int(submitted) and submitted > 0:
                signal_submitted.setdefault(sig, []).append((
                    idx,
                    submitted,
                    raw_quar if is_exact_int(raw_quar) and raw_quar >= 0 else 0,
                ))
            replay_allowed = (
                (fault_sim_configured and (unique_verified is True) and observed_fault_or_retry)
                or (live_bq_rec_verified and observed_fault_or_retry)
            )

            acked = telem.get("acknowledged_rows")
            restart_unobs = res.get("restart_unobserved_acks", 0)
            valid_restart_unobs = is_exact_int(restart_unobs) and restart_unobs >= 0
            if not valid_restart_unobs:
                failures.append(
                    f"{sig}: invalid restart_unobserved_acks={restart_unobs!r}, want non-negative integer"
                )
                restart_unobs = 0
            # Post-verification identity: credit SIGTERM-flushed acks missed by the
            # final Prometheus scrape only when restarts_completed > 0, sink or
            # bq_reconciliation independently proves completeness, and
            # acknowledged_rows + restart_unobserved_acks == records_submitted.
            restart_ack_verified = (
                sched_restarts > 0
                and restart_unobs > 0
                and (live_bq_rec_verified or (unique_verified is True))
                and is_exact_int(acked)
                and acked >= 0
                and is_exact_int(submitted)
                and submitted > 0
                and (acked + restart_unobs == submitted)
            )
            if restart_unobs > 0 and not restart_ack_verified:
                failures.append(
                    f"{sig}: unverified restart_unobserved_acks={restart_unobs!r} (requires restarts_completed>0, verified sink/bq_reconciliation, and acknowledged_rows + restart_unobserved_acks == records_submitted)"
                )
            if not is_exact_int(acked) or acked < 0:
                failures.append(f"{sig}: invalid telemetry.acknowledged_rows={acked!r}, want non-negative integer")
            elif is_exact_int(submitted) and submitted > 0:
                if acked < submitted:
                    if not restart_ack_verified:
                        failures.append(f"{sig}: telemetry.acknowledged_rows={acked!r} < records_submitted={submitted}")
                elif not replay_allowed and acked != submitted:
                    failures.append(f"{sig}: telemetry.acknowledged_rows={acked!r} != records_submitted={submitted}")
                elif replay_allowed and is_exact_int(delivered) and valid_replayed and acked > delivered + replayed_rows:
                    failures.append(
                        f"{sig}: telemetry.acknowledged_rows={acked!r} > delivered_rows + telemetry.replayed_rows ({delivered + replayed_rows})"
                    )

            if valid_replayed and replayed_rows != 0:
                if not replay_allowed:
                    failures.append(f"{sig}: telemetry.replayed_rows={replayed_rows!r}, want 0")
                elif valid_uncertain_rows and valid_delayed_faults and valid_retries and valid_batch_size:
                    max_allowed_replays = obs_uncertain_rows
                    if (obs_delayed_faults > 0 or live_bq_rec_verified) and retries > 0 and batch_size > 0:
                        max_allowed_replays += retries * batch_size
                    if sched_replay_events > 0 and batch_size > 0:
                        workers = res.get("workers", 1)
                        w_mult = workers if is_exact_int(workers) and workers > 0 else 1
                        max_allowed_replays += sched_restarts * w_mult * batch_size
                        max_allowed_replays += (sched_replay_events - sched_restarts) * batch_size
                    if replayed_rows > max_allowed_replays:
                        failures.append(
                            f"{sig}: telemetry.replayed_rows={replayed_rows!r} exceeds allowed fault-simulation bound {max_allowed_replays}"
                        )

            for zero_field in ("rejected_rows", "quarantined_rows"):
                val = telem.get(zero_field)
                if not is_exact_int(val) or val != 0:
                    failures.append(f"{sig}: telemetry.{zero_field}={val!r}, want 0")
            if "unresolved_results" in telem:
                val = telem["unresolved_results"]
                if not is_exact_int(val) or val != 0:
                    failures.append(f"{sig}: telemetry.unresolved_results={val!r}, want 0")
            elif require_extended:
                failures.append(f"{sig}: SOAK_REQUIRE_EXTENDED_METRICS=1 but report lacks telemetry.unresolved_results")

        if "bq_reconciliation" in res and res["bq_reconciliation"] is not None:
            has_per_result_bq_rec = True
            res_bq_rec = res["bq_reconciliation"]
            res_ctx = f"{sig} (results[{idx}])"
            if not isinstance(res_bq_rec, dict):
                failures.append(
                    f"{res_ctx}: invalid per-result bq_reconciliation={res_bq_rec!r}, want JSON object"
                )
            else:
                if res_bq_rec.get("enabled") is not True:
                    failures.append(
                        f"{res_ctx}: bq_reconciliation.enabled={res_bq_rec.get('enabled')!r}, want true"
                    )
                res_rec_failures = res_bq_rec.get("failures")
                if res_bq_rec.get("passed") is not True:
                    detail = (
                        f" ({'; '.join(str(x) for x in res_rec_failures)})"
                        if isinstance(res_rec_failures, list) and res_rec_failures
                        else ""
                    )
                    failures.append(
                        f"{res_ctx}: bq_reconciliation.passed={res_bq_rec.get('passed')!r}, want true{detail}"
                    )
                if res_rec_failures is not None and not isinstance(res_rec_failures, list):
                    failures.append(
                        f"{res_ctx}: invalid bq_reconciliation.failures={res_rec_failures!r}, want list"
                    )
                elif isinstance(res_rec_failures, list) and len(res_rec_failures) > 0 and res_bq_rec.get("passed") is True:
                    failures.append(
                        f"{res_ctx}: bq_reconciliation reported non-empty failures despite passed=true: {res_rec_failures!r}"
                    )
                if "unresolved_results" not in res_bq_rec:
                    failures.append(f"{res_ctx}: bq_reconciliation missing unresolved_results, want 0")
                else:
                    res_rec_unres = res_bq_rec["unresolved_results"]
                    if not is_exact_int(res_rec_unres) or res_rec_unres != 0:
                        failures.append(
                            f"{res_ctx}: bq_reconciliation.unresolved_results={res_rec_unres!r}, want 0"
                        )
                if "rss_drift_pct" in res_bq_rec and res_bq_rec["rss_drift_pct"] is not None:
                    res_rec_drift = res_bq_rec["rss_drift_pct"]
                    if not is_finite_num(res_rec_drift) or res_rec_drift >= max_rss_drift_pct:
                        failures.append(
                            f"{res_ctx}: bq_reconciliation.rss_drift_pct={res_rec_drift!r} >= {max_rss_drift_pct:.2f}%"
                        )
                res_rec_tables = res_bq_rec.get("tables")
                res_sig_dedup_tbls = []
                res_quar_tbls = []
                if not isinstance(res_rec_tables, list) or len(res_rec_tables) == 0:
                    failures.append(f"{res_ctx}: bq_reconciliation.tables must be a non-empty list")
                else:
                    for tidx, tbl in enumerate(res_rec_tables):
                        if not isinstance(tbl, dict):
                            failures.append(
                                f"{res_ctx}: bq_reconciliation.tables[{tidx}] must be an object"
                            )
                            continue
                        tname = tbl.get("table", f"tables[{tidx}]")
                        tsig = tbl.get("signal", "")
                        if tbl.get("passed") is not True:
                            failures.append(
                                f"{res_ctx}: bq_reconciliation table {tname!r} failed (passed={tbl.get('passed')!r})"
                            )
                        exp_r = tbl.get("expected_rows")
                        obs_r = tbl.get("observed_rows")
                        if not is_exact_int(exp_r) or not is_exact_int(obs_r) or exp_r < 0 or obs_r != exp_r:
                            failures.append(
                                f"{res_ctx}: bq_reconciliation table {tname!r}: observed_rows={obs_r!r} != expected_rows={exp_r!r}"
                            )
                        samp_c = tbl.get("sampled_checksums", 0)
                        match_c = tbl.get("matched_checksums", 0)
                        if not is_exact_int(samp_c) or not is_exact_int(match_c) or samp_c < 0 or match_c != samp_c:
                            failures.append(
                                f"{res_ctx}: bq_reconciliation table {tname!r}: matched_checksums={match_c!r} != sampled_checksums={samp_c!r}"
                            )
                        if isinstance(tname, str) and tname.endswith("_dedup"):
                            if not isinstance(tsig, str) or not tsig.strip():
                                failures.append(
                                    f"{res_ctx}: bq_reconciliation table {tname!r} missing valid signal"
                                )
                            elif isinstance(raw_sig, str) and raw_sig.strip() and tsig.strip() != sig:
                                failures.append(
                                    f"{res_ctx}: bq_reconciliation has unexpected *_dedup table {tname!r} for signal {tsig.strip()!r}"
                                )
                            else:
                                res_sig_dedup_tbls.append(tbl)
                                if not is_exact_int(samp_c) or samp_c <= 0:
                                    failures.append(
                                        f"{res_ctx}: bq_reconciliation table {tname!r}: sampled_checksums={samp_c!r}, want > 0"
                                    )
                        if (isinstance(tsig, str) and tsig.strip() == "quarantine") or (
                            isinstance(tname, str) and "quarantine" in tname and not tname.endswith("_dedup")
                        ):
                            res_quar_tbls.append(tbl)
                if isinstance(raw_sig, str) and raw_sig.strip() and is_exact_int(submitted) and submitted > 0:
                    res_q_val = res_raw_quar if is_exact_int(res_raw_quar) and res_raw_quar >= 0 else 0
                    want_res_dedup = max(0, submitted - res_q_val)
                    if len(res_sig_dedup_tbls) != 1:
                        failures.append(
                            f"{res_ctx}: bq_reconciliation *_dedup table count mismatch: got {len(res_sig_dedup_tbls)}, want 1"
                        )
                    elif not table_verifies_step(res_sig_dedup_tbls[0], sig, want_res_dedup):
                        dt = res_sig_dedup_tbls[0]
                        failures.append(
                            f"{res_ctx}: bq_reconciliation *_dedup rows mismatch: "
                            f"expected_rows={dt.get('expected_rows')!r}, observed_rows={dt.get('observed_rows')!r}, "
                            f"want {want_res_dedup} (submitted={submitted} - quarantined={res_q_val})"
                        )
                    if "expected_admitted_rows" in res_bq_rec:
                        res_exp_adm = res_bq_rec["expected_admitted_rows"]
                        if not is_exact_int(res_exp_adm) or res_exp_adm != submitted:
                            failures.append(
                                f"{res_ctx}: bq_reconciliation.expected_admitted_rows={res_exp_adm!r} != {submitted}"
                            )
                    if "observed_dedup_rows" in res_bq_rec:
                        res_obs_dedup = res_bq_rec["observed_dedup_rows"]
                        if not is_exact_int(res_obs_dedup) or res_obs_dedup != want_res_dedup:
                            failures.append(
                                f"{res_ctx}: bq_reconciliation.observed_dedup_rows={res_obs_dedup!r} != {want_res_dedup}"
                            )
                    res_exp_quar = res_bq_rec.get("expected_quarantined_rows", 0)
                    if not is_exact_int(res_exp_quar) or res_exp_quar < 0:
                        failures.append(
                            f"{res_ctx}: bq_reconciliation.expected_quarantined_rows={res_exp_quar!r}, want non-negative integer"
                        )
                    want_res_quar = max(
                        res_q_val,
                        res_exp_quar if is_exact_int(res_exp_quar) and res_exp_quar >= 0 else 0,
                    )
                    if "observed_quarantined_rows" in res_bq_rec:
                        res_obs_quar = res_bq_rec["observed_quarantined_rows"]
                        if not is_exact_int(res_obs_quar) or res_obs_quar != want_res_quar:
                            failures.append(
                                f"{res_ctx}: bq_reconciliation.observed_quarantined_rows={res_obs_quar!r} != {want_res_quar}"
                            )
                    if want_res_quar > 0 and len(res_quar_tbls) == 0:
                        failures.append(
                            f"{res_ctx}: bq_reconciliation missing otel_quarantine table entry despite non-zero quarantined_rows"
                        )
                    elif len(res_quar_tbls) > 0:
                        rq_exp_vals = [t.get("expected_rows") for t in res_quar_tbls]
                        rq_obs_vals = [t.get("observed_rows") for t in res_quar_tbls]
                        if not all(is_exact_int(v) for v in rq_exp_vals) or not all(is_exact_int(v) for v in rq_obs_vals):
                            failures.append(
                                f"{res_ctx}: bq_reconciliation otel_quarantine rows mismatch: expected_rows={rq_exp_vals!r}, observed_rows={rq_obs_vals!r}, want {want_res_quar}"
                            )
                        else:
                            rq_exp = sum(rq_exp_vals)
                            rq_obs = sum(rq_obs_vals)
                            if rq_exp != want_res_quar or rq_obs != want_res_quar:
                                failures.append(
                                    f"{res_ctx}: bq_reconciliation otel_quarantine rows mismatch: expected_rows={rq_exp!r}, observed_rows={rq_obs!r}, want {want_res_quar}"
                                )

    for sig in cfg_signals:
        if sig not in seen_signals:
            failures.append(
                f"missing configured signal {sig!r} from config.signals in soak report results (saw {sorted(seen_signals)})"
            )

    if cfg_signals:
        cfg_signal_set = set(cfg_signals)
        for extra_sig in sorted(seen_signals - cfg_signal_set):
            failures.append(
                f"unexpected unconfigured signal {extra_sig!r} in soak report results (config.signals={cfg_signals})"
            )

    if len(cfg_signals) > 1:
        step_counts = {s: signal_step_count.get(s, 0) for s in cfg_signals}
        if len(set(step_counts.values())) > 1:
            failures.append(
                f"asymmetric per-signal sweep step counts across config.signals: {step_counts} (partial/interrupted sweep)"
            )
    elif len(signal_step_count) > 1:
        if len(set(signal_step_count.values())) > 1:
            failures.append(
                f"asymmetric per-signal sweep step counts in soak report results: {dict(sorted(signal_step_count.items()))} (partial/interrupted sweep)"
            )

    for sig in expected_signals:
        if sig not in seen_signals:
            failures.append(
                f"missing expected signal {sig!r} in soak report results (saw {sorted(seen_signals)})"
            )

    has_bq_rec = ("bq_reconciliation" in report and report["bq_reconciliation"] is not None) or has_per_result_bq_rec
    if require_bq_reconciliation or cfg_reconcile_bq or has_bq_rec:
        bq_rec = report.get("bq_reconciliation")
        if not isinstance(bq_rec, dict):
            failures.append(
                "missing or invalid bq_reconciliation object (required when SOAK_REQUIRE_BQ_RECONCILIATION=1 or config.reconcile_bq=true)"
            )
        else:
            if bq_rec.get("enabled") is not True:
                failures.append(f"bq_reconciliation.enabled={bq_rec.get('enabled')!r}, want true")
            if bq_rec.get("passed") is not True:
                rec_fail_list = bq_rec.get("failures")
                detail = f" ({'; '.join(str(x) for x in rec_fail_list)})" if isinstance(rec_fail_list, list) and rec_fail_list else ""
                failures.append(f"bq_reconciliation.passed={bq_rec.get('passed')!r}, want true{detail}")
            rec_tables = bq_rec.get("tables")
            dedup_by_signal = {}
            quarantine_tbls = []
            if not isinstance(rec_tables, list) or len(rec_tables) == 0:
                failures.append("bq_reconciliation.tables must be a non-empty list")
            else:
                for tidx, tbl in enumerate(rec_tables):
                    if not isinstance(tbl, dict):
                        failures.append(f"bq_reconciliation.tables[{tidx}] must be an object")
                        continue
                    tname = tbl.get("table", f"tables[{tidx}]")
                    tsig = tbl.get("signal", "")
                    if tbl.get("passed") is not True:
                        failures.append(f"bq_reconciliation table {tname!r} failed (passed={tbl.get('passed')!r})")
                    exp_r = tbl.get("expected_rows")
                    obs_r = tbl.get("observed_rows")
                    if not is_exact_int(exp_r) or not is_exact_int(obs_r) or exp_r < 0 or obs_r != exp_r:
                        failures.append(
                            f"bq_reconciliation table {tname!r}: observed_rows={obs_r!r} != expected_rows={exp_r!r}"
                        )
                    samp_c = tbl.get("sampled_checksums", 0)
                    match_c = tbl.get("matched_checksums", 0)
                    if not is_exact_int(samp_c) or not is_exact_int(match_c) or samp_c < 0 or match_c != samp_c:
                        failures.append(
                            f"bq_reconciliation table {tname!r}: matched_checksums={match_c!r} != sampled_checksums={samp_c!r}"
                        )
                    if isinstance(tname, str) and tname.endswith("_dedup"):
                        if not isinstance(tsig, str) or not tsig.strip():
                            failures.append(
                                f"bq_reconciliation table {tname!r} missing valid signal"
                            )
                        else:
                            dedup_by_signal.setdefault(tsig.strip(), []).append(tbl)
                            if not is_exact_int(samp_c) or samp_c <= 0:
                                failures.append(
                                    f"bq_reconciliation table {tname!r}: sampled_checksums={samp_c!r}, want > 0"
                                )
                    if (isinstance(tsig, str) and tsig.strip() == "quarantine") or (
                        isinstance(tname, str) and "quarantine" in tname and not tname.endswith("_dedup")
                    ):
                        quarantine_tbls.append(tbl)
            total_quar_rows = sum(
                q for entries in signal_submitted.values() for _, _, q in entries
            )
            exp_quar_total = bq_rec.get("expected_quarantined_rows", 0)
            if not is_exact_int(exp_quar_total) or exp_quar_total < 0:
                failures.append(
                    f"bq_reconciliation.expected_quarantined_rows={exp_quar_total!r}, want non-negative integer"
                )
            want_quar = max(
                total_quar_rows,
                exp_quar_total if is_exact_int(exp_quar_total) and exp_quar_total >= 0 else 0,
            )
            obs_quar_total = bq_rec.get("observed_quarantined_rows", 0)
            if not is_exact_int(obs_quar_total) or obs_quar_total != want_quar:
                failures.append(
                    f"bq_reconciliation.observed_quarantined_rows={obs_quar_total!r} != {want_quar}"
                )
            if want_quar > 0 and len(quarantine_tbls) == 0:
                failures.append(
                    "bq_reconciliation missing otel_quarantine table entry despite non-zero quarantined_rows"
                )
            elif len(quarantine_tbls) > 0:
                q_exp_vals = [t.get("expected_rows") for t in quarantine_tbls]
                q_obs_vals = [t.get("observed_rows") for t in quarantine_tbls]
                if not all(is_exact_int(v) for v in q_exp_vals) or not all(is_exact_int(v) for v in q_obs_vals):
                    failures.append(
                        f"bq_reconciliation otel_quarantine rows mismatch: expected_rows={q_exp_vals!r}, observed_rows={q_obs_vals!r}, want {want_quar}"
                    )
                else:
                    q_exp = sum(q_exp_vals)
                    q_obs = sum(q_obs_vals)
                    if q_exp != want_quar or q_obs != want_quar:
                        failures.append(
                            f"bq_reconciliation otel_quarantine rows mismatch: expected_rows={q_exp!r}, observed_rows={q_obs!r}, want {want_quar}"
                        )
            for extra_dedup_sig in sorted(set(dedup_by_signal) - set(signal_submitted)):
                failures.append(
                    f"bq_reconciliation has unexpected *_dedup table entry for unsubmitted signal {extra_dedup_sig!r}"
                )
            total_submitted = 0
            total_want_dedup = 0
            for sig_name, entries in sorted(signal_submitted.items()):
                for _, sub_rows, quar_rows in entries:
                    total_submitted += sub_rows
                    total_want_dedup += max(0, sub_rows - quar_rows)
                dedup_tbls = dedup_by_signal.get(sig_name, [])
                if len(dedup_tbls) == 0:
                    failures.append(
                        f"bq_reconciliation missing *_dedup table entry for signal {sig_name!r}"
                    )
                    continue
                if len(dedup_tbls) != len(entries):
                    failures.append(
                        f"bq_reconciliation signal {sig_name!r} *_dedup table count mismatch: "
                        f"got {len(dedup_tbls)}, want {len(entries)} (matching results entries)"
                    )
                    continue
                for step_idx, (res_idx, sub_rows, quar_rows) in enumerate(entries):
                    dedup_tbl = dedup_tbls[step_idx]
                    want_dedup = max(0, sub_rows - quar_rows)
                    got_exp = dedup_tbl.get("expected_rows")
                    got_obs = dedup_tbl.get("observed_rows")
                    if not is_exact_int(got_exp) or got_exp != want_dedup or not is_exact_int(got_obs) or got_obs != want_dedup:
                        step_label = f" (step {step_idx}, results[{res_idx}])" if len(entries) > 1 else ""
                        failures.append(
                            f"bq_reconciliation signal {sig_name!r}{step_label} *_dedup rows mismatch: "
                            f"expected_rows={got_exp!r}, observed_rows={got_obs!r}, want {want_dedup} "
                            f"(submitted={sub_rows} - quarantined={quar_rows})"
                        )
            exp_admitted = bq_rec.get("expected_admitted_rows")
            obs_dedup = bq_rec.get("observed_dedup_rows")
            if not is_exact_int(exp_admitted) or exp_admitted != total_submitted:
                failures.append(
                    f"bq_reconciliation.expected_admitted_rows={exp_admitted!r} != {total_submitted}"
                )
            if not is_exact_int(obs_dedup) or obs_dedup != total_want_dedup:
                failures.append(
                    f"bq_reconciliation.observed_dedup_rows={obs_dedup!r} != {total_want_dedup}"
                )
            tot_samp = bq_rec.get("sampled_checksum_count")
            tot_match = bq_rec.get("matched_checksum_count")
            if not is_exact_int(tot_samp) or tot_samp <= 0:
                failures.append(
                    f"bq_reconciliation.sampled_checksum_count={tot_samp!r}, want > 0"
                )
            elif not is_exact_int(tot_match) or tot_match != tot_samp:
                failures.append(
                    f"bq_reconciliation.matched_checksum_count={tot_match!r} != sampled_checksum_count={tot_samp!r}"
                )
            if "unresolved_results" not in bq_rec:
                failures.append("bq_reconciliation missing unresolved_results, want 0")
            else:
                rec_unres = bq_rec["unresolved_results"]
                if not is_exact_int(rec_unres) or rec_unres != 0:
                    failures.append(f"bq_reconciliation.unresolved_results={rec_unres!r}, want 0")
            if "rss_drift_pct" in bq_rec and bq_rec["rss_drift_pct"] is not None:
                rec_drift = bq_rec["rss_drift_pct"]
                if not is_finite_num(rec_drift) or rec_drift >= max_rss_drift_pct:
                    failures.append(
                        f"bq_reconciliation.rss_drift_pct={rec_drift!r} >= {max_rss_drift_pct:.2f}%"
                    )
            rec_failures = bq_rec.get("failures")
            if rec_failures is not None and not isinstance(rec_failures, list):
                failures.append(f"invalid bq_reconciliation.failures={rec_failures!r}, want list")
            elif isinstance(rec_failures, list) and len(rec_failures) > 0 and bq_rec.get("passed") is True:
                failures.append(f"bq_reconciliation reported non-empty failures despite passed=true: {rec_failures!r}")

    if prom_path is not None:
        try:
            with open(prom_path, "r", encoding="utf-8") as fh:
                prom_lines = fh.readlines()
        except Exception as exc:
            failures.append(f"failed to read SOAK_PROMETHEUS_METRICS_FILE {prom_path}: {exc}")
            prom_lines = None
        if prom_lines is not None:
            # RecordUnresolvedResults omits delta=0, so a healthy timeout-free
            # run never emits otelcol_exporter_bigquery_unresolved_results.
            # Require at least one always-emitted exporter series so an empty
            # or unrelated scrape still fails closed, treat an absent
            # unresolved_results series as 0, and fail on any present non-zero
            # or malformed sample (including quoted '}' inside label values).
            label_set = r'(?:\{(?:[^{}"\\]|"(?:\\.|[^"\\])*")*\})?'
            prom_tail = r'\s+([^\s#]+)(?:\s+[+-]?\d+(?:\.\d+)?)?\s*(?:#.*)?$'
            exporter_prefix_re = re.compile(
                r'^otelcol_exporter_bigquery_(?:acknowledged_rows(?:_total)?|inflight_requests)(?=$|[\s{])'
            )
            exporter_series_re = re.compile(
                r'^otelcol_exporter_bigquery_(?:acknowledged_rows(?:_total)?|inflight_requests)'
                + label_set
                + prom_tail
            )
            unresolved_prefix_re = re.compile(
                r'^otelcol_exporter_bigquery_unresolved_results(?=$|[\s{_])'
            )
            unresolved_re = re.compile(
                r'^otelcol_exporter_bigquery_unresolved_results'
                + label_set
                + prom_tail
            )
            exporter_samples = 0
            for line in prom_lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if exporter_prefix_re.match(line):
                    em = exporter_series_re.match(line)
                    if not em:
                        failures.append(f"invalid exporter metric sample in SOAK_PROMETHEUS_METRICS_FILE: {line!r}")
                        continue
                    try:
                        eval_num = float(em.group(1))
                    except ValueError:
                        failures.append(f"invalid exporter metric sample in SOAK_PROMETHEUS_METRICS_FILE: {line!r}")
                        continue
                    if not math.isfinite(eval_num):
                        failures.append(f"non-finite exporter metric sample in SOAK_PROMETHEUS_METRICS_FILE: {line!r}")
                        continue
                    exporter_samples += 1
                    continue
                if unresolved_prefix_re.match(line):
                    m = unresolved_re.match(line)
                    if not m:
                        failures.append(f"invalid otelcol_exporter_bigquery_unresolved_results sample: {line!r}")
                        continue
                    try:
                        val = float(m.group(1))
                    except ValueError:
                        failures.append(f"invalid otelcol_exporter_bigquery_unresolved_results sample: {line!r}")
                        continue
                    if not math.isfinite(val) or val != 0.0:
                        failures.append(f"otelcol_exporter_bigquery_unresolved_results={val} != 0 ({line!r})")
            if exporter_samples == 0:
                failures.append(
                    "SOAK_PROMETHEUS_METRICS_FILE contained no exporter series "
                    "(expected otelcol_exporter_bigquery_acknowledged_rows[_total] or "
                    "otelcol_exporter_bigquery_inflight_requests)"
                )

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
