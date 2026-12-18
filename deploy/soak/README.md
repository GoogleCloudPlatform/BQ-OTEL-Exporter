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
   periodic Write API 429/503 throttling, GCS offload 429/503 throttling,
   bidirectional stream drops, credential rotation/refresh cycles, and
   Collector rolling restarts replaying persistent `sending_queue` buffers
   backed by `file_storage`.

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
  ```
- See [Load Testbench and Sizing Runbook](../../docs/operator-guides/load-testbench-and-sizing.md)
  for full flag semantics and sizing guidance.

## Fault Schedule Presets & Grammar (`-fault-schedule`)

`-fault-schedule` is **OFF by default** (`""`). Enable it with a preset name or
a comma-separated list of `<kind>@<interval>[:<duration>]` rules:

| Preset | Rules | Intended Use |
|--------|-------|--------------|
| `72h-ga` | `write_429@30m:2m,write_503@1h:1m,gcs_429@45m:1m,gcs_503@2h:1m,stream_drop@20m,cred_refresh@50m,collector_restart@6h` | Full 72-hour GA fault-cadence reference (combine `72h-ga-live` with an egress fault proxy for Write API/GCS faults) |
| `72h-ga-live` | `cred_refresh@50m,collector_restart@6h` | Live `-mode=collector -collector-allow-live` in-process schedule (no fake-only Write/GCS hooks) |
| `smoke` | `write_429@80ms,write_503@110ms,gcs_429@90ms,gcs_503@130ms,stream_drop@100ms,cred_refresh@70ms` | Offline `bqfake` multi-signal fault + local offload (`-offload-dir`) verification |
| `collector-smoke` | `write_429@120ms,write_503@180ms,stream_drop@160ms,cred_refresh@140ms,collector_restart@220ms` | Offline Collector rolling-restart & `file_storage` replay verification |

Supported rule kinds:

- `write_429` — Storage Write API `RESOURCE_EXHAUSTED` (HTTP 429) throttle (`bqfake` only; use an egress proxy in live mode).
- `write_503` — Storage Write API `UNAVAILABLE` (HTTP 503) transient error (`bqfake` only; use an egress proxy in live mode).
- `gcs_429` — GCS offload HTTP 429 throttle (`-mode=bqfake -offload-dir` only; use an egress proxy in live mode).
- `gcs_503` — GCS offload HTTP 503 transient error (`-mode=bqfake -offload-dir` only; use an egress proxy in live mode).
- `stream_drop` — Abrupt bidirectional `AppendRows` stream disconnect (`bqfake` only; use an egress proxy in live mode).
- `cred_refresh` — Credential rotation / OAuth token refresh trigger.
- `collector_restart` — Controlled Collector rolling restart preserving the
  `file_storage` queue directory so `sending_queue` replays in-flight batches
  (requires `-mode=collector` and persistent `sending_queue.storage: file_storage`).

## Option A: Running on GCE (Single Dedicated VM)

Provision a dedicated `c3-standard-8` (or `n2-standard-8`) GCE VM with a
persistent SSD mounted at `/var/lib/otelcol-bq/queue` for `file_storage` and
attached service account credentials.

> **Wall-clock note:** `bq-otel-testbench` executes signals listed in
> `SOAK_SIGNALS` sequentially. Setting `SOAK_SIGNALS="traces,logs,metrics"`
> with `SOAK_DURATION="24h"` runs a combined **72-hour** multi-signal soak
> (`24h` per signal + warmup/drain). To run **72 hours per signal
> concurrently**, launch three single-signal invocations (`traces`, `logs`,
> `metrics`) in parallel with `SOAK_DURATION="72h"` and separate
> `SOAK_JSON_OUT` paths and queue directories.

```bash
# 1. Build the Collector binary once on the GCE VM
go run go.opentelemetry.io/collector/cmd/builder@v0.166.0 \
  --config=example/otelcol-builder.yaml

# 2. Launch the 72-hour combined multi-signal soak (24h x 3 signals) with
#    persistent file_storage rolling restarts + BigQuery reconciliation
#    inside tmux/screen so SSH disconnects do not interrupt the driver.
#    For live Write API/GCS 429/503 and stream-drop injection, route Collector
#    egress through a fault proxy aligned to the 72h-ga cadence.
export BQ_PROJECT="your-gcp-project-id"
export BQ_LOCATION="US"
export COLLECTOR_CONFIG="/etc/otelcol-bq/soak-persistent-queue.yaml"
export SOAK_TARGET="live"
export SOAK_EPHEMERAL_DATASET="1"
export SOAK_SIGNALS="traces,logs,metrics"
export SOAK_WORKLOAD_PROFILE="genai-mixed"
export SOAK_DURATION="24h"
export SOAK_FAULT_SCHEDULE="72h-ga-live"
export SOAK_RECONCILE_BQ="1"
export SOAK_VERIFY_THRESHOLDS="1"
export SOAK_REQUIRE_EXTENDED_METRICS="1"
export SOAK_JSON_OUT="/var/tmp/soak-72h-gce-report.json"
export REBUILD_COLLECTOR="0"

./scripts/run_collector_soak.sh \
  -rate=5000 \
  -batch-size=500 \
  -workers=4 \
  -stream-pool-size=8 \
  -connection-pool-size=8 \
  -offload-gcs-bucket="your-soak-offload-bucket" \
  -offload-threshold-bytes=4096
```

`scripts/run_collector_soak.sh` automatically invokes
`scripts/check_soak_thresholds.sh` at completion with
`SOAK_REQUIRE_EXTENDED_METRICS=1` and `SOAK_REQUIRE_BQ_RECONCILIATION=1`.

## Option B: Running on GKE (StatefulSet + Persistent `file_storage`)

When certifying in GKE, run the Collector as a `StatefulSet` (or via the
repository Helm chart in [deploy/helm/otelcol-bq](../../deploy/helm/otelcol-bq))
with a `PersistentVolumeClaim` mounted at `/var/lib/otelcol-bq/queue` for
`extensions.file_storage` and `sending_queue.storage: file_storage`:

1. **Collector deployment:** Enable `file_storage` on a PVC-backed volume,
   configure Workload Identity on the Collector Kubernetes ServiceAccount, and
   expose Prometheus metrics on `:8888/metrics`.
2. **Rolling restarts & network faults:**
   - Schedule periodic `kubectl rollout restart statefulset/otelcol-bq` every
     6 hours (matching `collector_restart@6h`) to exercise `sending_queue`
     checkpointing and `file_storage` replay across pod restarts.
   - Inject periodic Write API/GCS 429/503 and TCP stream drops via an egress
     fault proxy or Envoy sidecar aligned to the `72h-ga` cadence, and use
     short-lived Workload Identity tokens (`cred_refresh@50m`).
3. **Load driver & reconciliation:** Run `bq-otel-testbench` as a GKE Job
   targeting the Collector OTLP gRPC Service (or run `scripts/run_collector_soak.sh`
   inside a dedicated driver pod with `COLLECTOR_CONFIG=/etc/otelcol-bq/soak-persistent-queue.yaml`,
   `-fault-schedule=72h-ga-live`, and `-reconcile-bq`),
   capture the Collector Prometheus scrape to `SOAK_PROMETHEUS_METRICS_FILE`,
   and verify the resulting JSON report:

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
fault-injection scheduler, rolling restart replay, and reconciliation gates
offline in seconds:

```bash
# In-process multi-signal fault + offload + reconciliation smoke test
go run ./cmd/bq-otel-testbench \
  -mode=bqfake \
  -signals=traces,logs,metrics \
  -offload-dir=/tmp/bq-soak-offload-smoke \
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

After a passing 72-hour run, record the sanitized summary (no credentials,
tokens, or internal-only hostnames) in
`docs/benchmarks/v1.0.0-soak-certification.md` using the template below:

```markdown
# v1.0.0 72-Hour Multi-Signal Soak Certification Report

- **Date (UTC):** YYYY-MM-DD to YYYY-MM-DD
- **Commit SHA:** `<git-sha>`
- **Environment:** GCE (`c3-standard-8`, `us-central1`) / GKE (`1.31`, Autopilot/Standard)
- **Fault Schedule:** `72h-ga`
- **Signals:** `traces,logs,metrics`
- **Duration:** `72h` steady-state (+ warmup discard)

## Summary Metrics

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
| Faults Injected & Recovered | `100%` | `write_429=N, write_503=N, gcs_429=N, gcs_503=N, stream_drop=N, cred_refresh=N, collector_restart=N` | PASS |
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
