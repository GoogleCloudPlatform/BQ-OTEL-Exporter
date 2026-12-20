# 72-Hour Multi-Signal Fault-Injection Soak Certification Runbook

This runbook documents how to execute, verify, and tear down a **72-hour**
multi-signal (traces, logs, and metrics) soak certification on **GCE** or
**GKE** using `bq-otel-testbench`, `scripts/run_collector_soak.sh`, and
`scripts/check_soak_thresholds.sh`.

> **Important:** Live 72-hour GCP soak runs incur BigQuery Storage Write API,
> BigQuery storage/query, GCS offload, and GCE/GKE compute charges. Execute live
> runs only with an approved GCP project budget and complete the teardown
> checklist immediately after capturing the certification report.

## Pass Bar & Certification Criteria

A 72-hour certification run passes only when **all** of the following checks
succeed:

1. **Zero silent data loss across all signals:** `100%` of admitted
   non-rejected records reconcile in BigQuery across `otel_spans_dedup`,
   `otel_logs_dedup`, `otel_metrics_dedup`, and `otel_quarantine` (exact row
   counts plus deterministic sampled SHA-256 payload checksums via
   `-reconcile-bq`).
2. **Bounded memory & zero leaks:** Steady-state RSS drift `< 5%`, post-warmup
   RSS slope `< 5 MiB/hr`, `fd_delta <= 0`, and `goroutine_delta <= 0`.
3. **Zero stuck Write API futures:** `unresolved_results == 0` in both the JSON
   report (`telemetry.unresolved_results` and
   `bq_reconciliation.unresolved_results`) and the Collector Prometheus scrape.
4. **Full fault-injection resilience:** Zero unrecovered batch failures across
   both verification layers:
   - Offline `bqfake` (`72h-ga` / `smoke` / `collector-smoke`): exporter-path
     Write API `write_429`/`write_503` throttling and `stream_drop`
     disconnects, harness pre-`Consume*` offloader `gcs_429`/`gcs_503` retry
     recovery, loopback auth-proxy upstream `cred_refresh` bearer token
     rotation, and (`collector-smoke`) Collector `collector_restart` with
     `file_storage` replay against `bqfake`.
   - Live `collector` (`72h-ga-live`): Collector `collector_restart` rolling
     restarts replaying persistent `sending_queue` buffers backed by
     `file_storage`, natural ~1h OAuth2 credential refresh via GCE metadata /
     GKE Workload Identity Federation, plus optional external egress fault proxy
     for live Write API/GCS network faults.

## Prerequisites

- A dedicated GCP project (`BQ_PROJECT`) with:
  - BigQuery Storage Write API (`bigquerystorage.googleapis.com`) and BigQuery
    API (`bigquery.googleapis.com`) enabled.
  - A GCS bucket (passed via `-offload-gcs-bucket`) for payload offload
    exercises (optional if testing Write API only, required for full
    `gcs_429`/`gcs_503` coverage).
  - Workload Identity Federation (GKE) or an attached GCE service account with
    `roles/bigquery.dataEditor`, `roles/bigquery.jobUser`, and
    `roles/storage.objectAdmin` (scoped to the offload GCS bucket).
- Go 1.26+, Python 3.10+, and `bash` available on the load-driver host.
- Collector config configured with persistent `sending_queue` backed by
  `file_storage`. Neither `example/otel-collector-config.yml` nor
  `example/otel-collector-high-volume-logs.yaml` enables `file_storage` by
  default, and `bq-otel-testbench` fails closed if `collector_restart` is
  scheduled without `sending_queue.storage` referencing an active
  `file_storage*` extension. Save a persistent-queue Collector config (for
  example `/etc/otelcol-bq/soak-persistent-queue.yaml`) enabling:

  ```yaml
  extensions:
    health_check:
      endpoint: 127.0.0.1:13133
    file_storage:
      directory: /var/lib/otelcol-bq/queue
      compaction:
        on_rebound: true
  receivers:
    otlp:
      protocols:
        grpc:
          endpoint: 127.0.0.1:4317
  exporters:
    bigquery:
      project: ${env:BQ_PROJECT}
      dataset: ${env:BQ_DATASET}
      sending_queue:
        enabled: true
        storage: file_storage
        sizer: requests
        queue_size: 10000
      retry_on_failure:
        enabled: true
  service:
    extensions: [health_check, file_storage]
    pipelines:
      traces:
        receivers: [otlp]
        exporters: [bigquery]
      logs:
        receivers: [otlp]
        exporters: [bigquery]
      metrics:
        receivers: [otlp]
        exporters: [bigquery]
  ```
- See [Load Testbench and Sizing Runbook](../../docs/operator-guides/load-testbench-and-sizing.md)
  for full flag semantics and sizing guidance.

## Fault Schedule Presets & Grammar (`-fault-schedule`)

`-fault-schedule` is **OFF by default** (`""`). Enable it with a preset name or
a comma-separated list of `<kind>@<interval>[:<duration>]` rules:

| Preset | Rules | Intended Use |
|--------|-------|--------------|
| `72h-ga` | `write_429@30m,write_503@1h,stream_drop@2h,gcs_429@4h,gcs_503@4h,cred_refresh@50m` | Offline `-mode=bqfake -offload-dir=...` 72-hour fault-cadence schedule (all in-process Write API, GCS offload, stream drop, and gRPC bearer token rotation hooks) |
| `72h-ga-live` | `collector_restart@6h` | Live `-mode=collector -collector-allow-live` in-process schedule (GCP ADC/WIF naturally rotates OAuth2 tokens every ~1h; pair with an external egress fault proxy for live Write API/GCS faults) |
| `smoke` | `write_429@80ms,write_503@110ms,gcs_429@90ms,gcs_503@130ms,stream_drop@100ms,cred_refresh@70ms` | Fast offline `-mode=bqfake -offload-dir=...` multi-signal fault, offload, and gRPC token-rotation verification |
| `collector-smoke` | `write_429@120ms,write_503@180ms,stream_drop@160ms,collector_restart@220ms` | Offline `-mode=collector` rolling-restart & `file_storage` replay verification against `bqfake` |

Supported rule kinds:

- `write_429` — Storage Write API `RESOURCE_EXHAUSTED` (HTTP 429) throttle (`bqfake` only; use an egress proxy in live mode).
- `write_503` — Storage Write API `UNAVAILABLE` (HTTP 503) transient error (`bqfake` only; use an egress proxy in live mode).
- `gcs_429` — GCS offload HTTP 429 throttle (`-mode=bqfake -offload-dir` only; use an egress proxy in live mode).
- `gcs_503` — GCS offload HTTP 503 transient error (`-mode=bqfake -offload-dir` only; use an egress proxy in live mode).
- `stream_drop` — Abrupt bidirectional `AppendRows` stream disconnect (`bqfake` only; use an egress proxy in live mode).
- `cred_refresh` — Deterministic gRPC bearer token rotation (`-mode=bqfake` only via loopback auth proxy; live GCE/GKE runs exercise natural ~1h GCP ADC/WIF OAuth2 token rotation instead).
- `collector_restart` — Controlled Collector rolling restart preserving the
  `file_storage` queue directory so `sending_queue` replays in-flight batches
  (requires `-mode=collector` and persistent `sending_queue.storage: file_storage`).
  Graceful `SIGTERM` flush during `collector_restart` is POSIX-only (on Windows,
  `stopCollectorProcess` terminates the subprocess via `Process.Kill()`).

## Option A: Running on GCE (Single Dedicated VM)

Provision a dedicated `c3-standard-8` (or `n2-standard-8`) GCE VM with a
persistent SSD mounted at `/var/lib/otelcol-bq/queue` for `file_storage` and
attached service account credentials (ADC rotates OAuth2 tokens automatically
every ~1h on live runs).

> **Wall-clock & continuous-soak note:** `bq-otel-testbench` executes signals
> listed in `SOAK_SIGNALS` sequentially. For a true **72-hour continuous
> multi-signal certification**, launch three single-signal invocations
> (`traces`, `logs`, `metrics`) in parallel with `SOAK_DURATION="72h"` and
> dedicated `SOAK_JSON_OUT` files (primary recipe below). Because
> `bq-otel-testbench -mode=collector` isolates each subprocess's `file_storage`
> queue and compaction directories under `os.TempDir()`, exporting
> `TMPDIR="/var/lib/otelcol-bq/queue"` places every parallel signal's persistent
> queue on the mounted SSD without needing per-signal YAML rewrites (ensure
> `/var/lib/otelcol-bq/queue` is not mounted `noexec` if invoking `go run`, or
> pre-build the `bq-otel-testbench` binary outside `TMPDIR`). An optional
> lower-cost sequential alternative (`24h` per signal = `72h` combined wall
> clock) is also provided.

```bash
# 1. Build the Collector binary once on the GCE VM
go run go.opentelemetry.io/collector/cmd/builder@v0.166.0 \
  --config=example/otelcol-builder.yaml

# 2. Primary recipe: 72-hour continuous parallel multi-signal soak (traces,
#    logs, and metrics concurrently for 72h each) inside tmux/screen.
#    For live Write API/GCS 429/503 and stream-drop injection, route Collector
#    egress through a fault proxy aligned to the 72h-ga cadence.
export BQ_PROJECT="your-gcp-project-id"
export BQ_LOCATION="US"
export TMPDIR="/var/lib/otelcol-bq/queue"
export COLLECTOR_CONFIG="/etc/otelcol-bq/soak-persistent-queue.yaml"
export SOAK_TARGET="live"
export SOAK_EPHEMERAL_DATASET="1"
export SOAK_WORKLOAD_PROFILE="genai-mixed"
export SOAK_DURATION="72h"
export SOAK_FAULT_SCHEDULE="72h-ga-live"
export SOAK_RECONCILE_BQ="1"
export SOAK_VERIFY_THRESHOLDS="1"
export SOAK_REQUIRE_EXTENDED_METRICS="1"
export REBUILD_COLLECTOR="0"

mkdir -p "${TMPDIR}"
for sig in traces logs metrics; do
  (
    SOAK_SIGNALS="${sig}" \
    SOAK_JSON_OUT="/var/tmp/soak-72h-gce-${sig}.json" \
    ./scripts/run_collector_soak.sh \
      -rate=5000 \
      -batch-size=500 \
      -workers=4 \
      -stream-pool-size=8 \
      -connection-pool-size=8 \
      -payload-bytes=8192 \
      -unique-payloads \
      -offload-gcs-bucket="your-soak-offload-bucket" \
      -offload-threshold-bytes=4096
  ) &
done
wait
```

Optional sequential single-process variant (`24h` per signal, `72h` combined
wall clock):

```bash
BQ_PROJECT="your-gcp-project-id" \
BQ_LOCATION="US" \
TMPDIR="/var/lib/otelcol-bq/queue" \
COLLECTOR_CONFIG="/etc/otelcol-bq/soak-persistent-queue.yaml" \
SOAK_TARGET="live" \
SOAK_EPHEMERAL_DATASET="1" \
SOAK_WORKLOAD_PROFILE="genai-mixed" \
SOAK_SIGNALS="traces,logs,metrics" \
SOAK_DURATION="24h" \
SOAK_FAULT_SCHEDULE="72h-ga-live" \
SOAK_RECONCILE_BQ="1" \
SOAK_VERIFY_THRESHOLDS="1" \
SOAK_REQUIRE_EXTENDED_METRICS="1" \
REBUILD_COLLECTOR="0" \
SOAK_JSON_OUT="/var/tmp/soak-72h-gce-sequential.json" \
./scripts/run_collector_soak.sh \
  -rate=5000 \
  -batch-size=500 \
  -workers=4 \
  -stream-pool-size=8 \
  -connection-pool-size=8 \
  -payload-bytes=8192 \
  -unique-payloads \
  -offload-gcs-bucket="your-soak-offload-bucket" \
  -offload-threshold-bytes=4096
```

`scripts/run_collector_soak.sh` automatically invokes
`scripts/check_soak_thresholds.sh` at completion with
`SOAK_REQUIRE_EXTENDED_METRICS=1` and `SOAK_REQUIRE_BQ_RECONCILIATION=1`.

> **GCS offload volume, cost & bucket ramp note:** Running `-payload-bytes=8192 -unique-payloads`
> at `-rate=5000` with `-offload-threshold-bytes=4096` uploads one unique 8 KiB
> object per eligible span/log record (~1.3 billion objects / ~9.66 TiB
> (~10.6 TB) per signal over 72 hours, or ~2.6 billion objects / ~19.3 TiB
> (~21.2 TB) across parallel `traces` and `logs`), incurring significant GCS
> Class A operation and temporary storage
> charges and requiring bucket write QPS ramp-up (GCS scales newly created
> buckets gradually from ~1,000 writes/s). Before launching a live 72-hour run:
> 1. Use a **dedicated soak bucket** and attach a **pre-launch 1-day object
>    expiration lifecycle rule** (`age: 1` day) so objects expire automatically
>    and never accumulate across retries.
> 2. Warm up / ramp bucket write QPS before jumping straight to `5000` unique
>    writes/s per signal, or omit `-unique-payloads` / raise
>    `-offload-threshold-bytes` (or lower `-rate`) when certifying Write API
>    stability at lower GCS Class A cost.

## Option B: Running on GKE (StatefulSet + Persistent `file_storage`)

When certifying in GKE, you can run either a cluster-level `StatefulSet` soak
using the repository Helm chart in
[deploy/helm/bigquery-otel-collector](../helm/bigquery-otel-collector)
(with `persistentQueue.enabled=true` to render a `StatefulSet` with per-pod
`volumeClaimTemplates` backing `extensions.file_storage` and
`sending_queue.storage: file_storage`) or an automated `bq-otel-testbench`
certification run inside a dedicated GKE soak pod:

1. **Collector deployment (Helm `StatefulSet`):** Enable `persistentQueue.enabled=true`
   for PVC-backed `file_storage`, configure Workload Identity Federation on the
   Collector Kubernetes ServiceAccount, and expose Prometheus metrics on
   `:8888/metrics`.
2. **Rolling restarts & network faults:**
   - Schedule periodic `kubectl rollout restart statefulset/<release-name>`
     every 6 hours (matching `collector_restart@6h`) to exercise `sending_queue`
     checkpointing and `file_storage` replay across pod restarts.
   - Inject periodic Write API/GCS 429/503 and TCP stream drops via an egress
     fault proxy or Envoy sidecar aligned to the `72h-ga` cadence; Workload
     Identity Federation naturally refreshes short-lived OAuth2 tokens (~1h).
3. **Load driver & reconciliation:**
   - **Cluster-level `StatefulSet` soak:** `bq-otel-testbench` does not target a
     remote OTLP Service (`-mode=collector` manages a local `-collector-bin`
     subprocess on loopback). To drive traffic against a GKE `StatefulSet`
     Service, run a dedicated OTLP load generator (such as `telemetrygen`)
     against the Collector Service and verify BigQuery table counts and
     Collector Prometheus metrics (`otelcol_exporter_bigquery_unresolved_results == 0`).
   - **Automated `bq-otel-testbench` certification pod:** Run
     `scripts/run_collector_soak.sh` inside a dedicated GKE soak pod (with a
     PVC mounted at `/var/lib/otelcol-bq/queue`, Workload Identity Federation
     enabled, and the local Collector binary) setting
     `BQ_PROJECT`, `BQ_LOCATION="US"`,
     `SOAK_EPHEMERAL_DATASET=1` (or `BQ_DATASET`),
     `TMPDIR=/var/lib/otelcol-bq/queue`,
     `COLLECTOR_CONFIG=/etc/otelcol-bq/soak-persistent-queue.yaml`,
     `SOAK_TARGET=live`, `SOAK_WORKLOAD_PROFILE=genai-mixed`,
     `SOAK_SIGNALS="traces"` (or parallel per-signal pods for `traces`, `logs`,
     `metrics`), `SOAK_DURATION=72h` (explicitly set so it never defaults to
     `65s`), `SOAK_JSON_OUT=/var/tmp/soak-72h-gke-<signal>.json`,
     `SOAK_FAULT_SCHEDULE=72h-ga-live`, `SOAK_RECONCILE_BQ=1`,
     `SOAK_VERIFY_THRESHOLDS=1`, and `SOAK_REQUIRE_EXTENDED_METRICS=1`. Always
     set `SOAK_RECONCILE_BQ=1` (instead of passing `-reconcile-bq` as a trailing
     argument) so `scripts/run_collector_soak.sh` automatically enforces
     `SOAK_REQUIRE_BQ_RECONCILIATION=1`.
   - To re-verify an archived JSON report alongside a captured Collector
     Prometheus scrape (`SOAK_PROMETHEUS_METRICS_FILE`), run:

```bash
SOAK_TARGET=live \
SOAK_EXPECTED_SIGNALS=traces,logs,metrics \
SOAK_REQUIRE_EXTENDED_METRICS=1 \
SOAK_REQUIRE_BQ_RECONCILIATION=1 \
SOAK_PROMETHEUS_METRICS_FILE=/var/tmp/collector-final-metrics.prom \
./scripts/check_soak_thresholds.sh /var/tmp/soak-72h-gke-report.json
```

## Offline Pre-Flight Dry Run (`bqfake`)

Before spending GCP quota on a 72-hour run, validate the full harness,
fault-injection scheduler, gRPC bearer token rotation, GCS offload faults,
rolling restart replay, and reconciliation gates offline in seconds:

```bash
# In-process multi-signal fault + offload + gRPC cred_refresh + reconciliation smoke test
# (-unique-payloads -offload-threshold-bytes=256 -payload-bytes=1024 guarantees
# continuous non-deduplicated offloads and consumed gcs_429/gcs_503 faults)
go run ./cmd/bq-otel-testbench \
  -mode=bqfake \
  -signals=traces,logs,metrics \
  -unique-payloads \
  -offload-dir=/tmp/bq-soak-offload-smoke \
  -offload-threshold-bytes=256 \
  -payload-bytes=1024 \
  -fault-schedule=smoke \
  -reconcile-bq \
  -duration=5s

# Collector rolling-restart + file_storage replay smoke test
# (pass a Collector config with extensions.file_storage and sending_queue.storage: file_storage)
COLLECTOR_CONFIG=/etc/otelcol-bq/soak-persistent-queue.yaml \
SOAK_TARGET=bqfake \
SOAK_SIGNALS=logs \
SOAK_DURATION=65s \
SOAK_FAULT_SCHEDULE=collector-smoke \
SOAK_RECONCILE_BQ=1 \
SOAK_VERIFY_THRESHOLDS=1 \
SOAK_REQUIRE_EXTENDED_METRICS=1 \
SOAK_JSON_OUT=/tmp/soak-collector-smoke.json \
./scripts/run_collector_soak.sh
```

## Certification Report Template (`docs/benchmarks/v1.0.0-soak-certification.md`)

After passing both the offline fault matrix and the live 72-hour run, record
the sanitized summary (no credentials, tokens, or internal-only hostnames) in
`docs/benchmarks/v1.0.0-soak-certification.md` using the template below:

```markdown
# v1.0.0 72-Hour Multi-Signal Soak Certification Report

- **Date (UTC):** YYYY-MM-DD to YYYY-MM-DD
- **Commit SHA:** `<git-sha>`
- **Environment:** GCE (`c3-standard-8`, `us-central1`) / GKE (`1.31`, Autopilot/Standard)
- **Live Schedule:** `72h-ga-live` (`collector_restart@6h` + native GCP ADC/WIF ~1h OAuth2 rotation + optional egress fault proxy)
- **Signals:** `traces,logs,metrics`
- **Duration:** `72h` steady-state (+ warmup discard)

## Part 1: Offline Fault Matrix Verification (`bqfake` / `collector-smoke`)

> Note: Offline `bqfake` (`smoke` / `72h-ga`) verifies exporter-path Write API
> `write_429`/`write_503`/`stream_drop`, harness pre-`Consume*` offloader
> `gcs_429`/`gcs_503` retry recovery, and loopback auth-proxy upstream
> `cred_refresh` rotation. Live GCE/GKE runs (`72h-ga-live` in Part 2) verify
> `collector_restart` rolling restarts with `file_storage` replay plus real GCP
> ADC/WIF OAuth2 token rotation (~1h TTL), and pair with an external egress
> fault proxy when exercising live Write API/GCS network faults.

| Scenario | Preset | Faults Exercised & Recovered | Checksums Matched | Status |
|---|---|---|---|---|
| In-process multi-signal + offload | `smoke` | `write_429=N, write_503=N, gcs_429=N, gcs_503=N, stream_drop=N, cred_refresh=N` | `96 / 96` | PASS |
| Collector rolling restart + `file_storage` | `collector-smoke` | `write_429=N, write_503=N, stream_drop=N, collector_restart=N` | `32 / 32` | PASS |

## Part 2: Live 72-Hour GCE/GKE Soak Summary Metrics

| Signal | Admitted Rows | Dedup View Observed | Quarantined (Exp/Obs) | Checksums Matched | Achieved Rows/s | P99 Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `traces` | 0 | 0 (`otel_spans_dedup`) | 0 / 0 | 32 / 32 | 0.0 | 0.0 |
| `logs` | 0 | 0 (`otel_logs_dedup`) | 0 / 0 | 32 / 32 | 0.0 | 0.0 |
| `metrics` | 0 | 0 (`otel_metrics_dedup`) | 0 / 0 | 32 / 32 | 0.0 | 0.0 |
| `quarantine` | — | 0 (`otel_quarantine`) | 0 / 0 | — | — | — |

## Stability & Leak Verification

| Gate | Threshold | Observed | Status |
|---|---|---|---|
| RSS Drift (`rss_drift_pct`) | `< 5%` | `0.00%` | PASS |
| RSS Slope (`rss_slope_mb_per_hr`) | `< 5.0 MiB/hr` | `0.00 MiB/hr` | PASS |
| File Descriptor Delta (`fd_delta`) | `<= 0` | `0` | PASS |
| Goroutine Delta (`goroutine_delta`) | `<= 0` | `0` | PASS |
| Unresolved Write API Results (`unresolved_results`) | `== 0` | `0` | PASS |
| Rolling Restarts & Egress Faults Recovered | `100%` | `collector_restart=N` (plus egress proxy counts if configured; ~72 native ADC/WIF OAuth2 refreshes) | PASS |
```

## Teardown & Cost-Control Checklist

Complete every step after archiving `SOAK_JSON_OUT` and updating
`docs/benchmarks/v1.0.0-soak-certification.md`:

- [ ] Confirm ephemeral BigQuery dataset deletion (`ephemeral_dataset_deleted: true`
      in the JSON report). If a persistent dataset was used, drop it with
      `bq rm -r -f -d "${BQ_PROJECT}:${BQ_DATASET}"`.
- [ ] Purge temporary offloaded objects in the offload GCS bucket passed to
      `-offload-gcs-bucket` (or verify the bucket lifecycle policy expires
      objects within 1 day).
- [ ] Delete the GCE soak VM (`gcloud compute instances delete ...`) or scale
      down / uninstall the GKE soak namespace (`kubectl delete namespace otel-soak`)
      including `PersistentVolumeClaim` disks used for `file_storage`.
- [ ] Verify zero lingering BigQuery Storage Write API traffic or unexpected
      billing spikes in Cloud Monitoring.
