# Deployment Models

The BigQuery OTel Exporter is an OpenTelemetry Collector component. Every
deployment model involves running a Collector process that receives OTLP
telemetry and writes it to BigQuery. This document covers the four models,
their tradeoffs, and authentication options.

## Overview

```mermaid
flowchart TD
    subgraph Producers["Agent Frameworks"]
        ADK["Google ADK"]
        LG["LangGraph"]
        CC["Claude Agent SDK"]
        OA["OpenAI SDK"]
        CA["CrewAI"]
    end

    subgraph Collector["OTel Collector"]
        GRPC["OTLP/gRPC :4317"]
        HTTP["OTLP/HTTP :4318"]
        BQ["bigquery exporter"]
    end

    ADK -->|HTTP only| HTTP
    LG -->|HTTP only| HTTP
    CC -->|gRPC or HTTP| GRPC
    CC -->|gRPC or HTTP| HTTP
    OA -->|gRPC| GRPC
    CA -->|HTTP| HTTP

    GRPC --> BQ
    HTTP --> BQ
    BQ -->|Storage Write API| BQDest["BigQuery
    otel_spans, otel_logs, otel_metrics"]
```

## Model A: Sidecar Collector

Each pod runs a Collector alongside the application. The Collector binds a
loopback address so only the pod's application can reach it.

**Pros:**
- No network hop — telemetry stays in the pod.
- Simple isolation: one Collector per application.
- No shared failure domain.

**Cons:**
- One Collector per pod increases resource overhead.
- No central processing or filtering before BigQuery.

**Best for:** Single-node Kubernetes, development, and applications with
strict data-locality requirements.

**Template:** `deploy/helm/bigquery-otel-collector/` renders a `Deployment`
(default, for example with `replicaCount: 1`) or a `StatefulSet` (when
`persistentQueue.enabled: true`). Running a per-pod sidecar or node-local
`DaemonSet` requires a custom manifest or the upstream
`opentelemetry-collector` chart configured with the
`ghcr.io/googlecloudplatform/bq-otel-collector` image and
`command.name: otelcol-bq`.

## Model B: Collector Gateway / DaemonSet

A pool of Collector pods behind a Kubernetes Service. Applications send
telemetry to the Service, which load-balances across Collector instances.

**Pros:**
- Central PII redaction, sampling, and attribute filtering before BigQuery.
- Fewer Collector instances (shared pool).
- Horizontal scaling under load.

**Cons:**
- Network hop from application to gateway.
- Shared failure domain (a gateway outage affects all producers).

**Best for:** Production multi-node clusters, centralized telemetry pipelines.

**Template:** `deploy/helm/bigquery-otel-collector/` deploys the gateway as a
`Deployment` (default, with `replicaCount: N`) or a `StatefulSet` (when
`persistentQueue.enabled: true`). Running a node-local `DaemonSet` requires a
custom manifest or the upstream `opentelemetry-collector` chart configured
with the `ghcr.io/googlecloudplatform/bq-otel-collector` image and
`command.name: otelcol-bq`.

## Model C: Cloud Run

The Collector runs as a Cloud Run service. Applications send OTLP over HTTP
(the only option for some frameworks) to the Cloud Run endpoint.

**Pros:**
- No Kubernetes to manage.
- Auto-scaling to zero when idle.
- Pay-per-use (no idle cost).

**Cons:**
- Stateless — no persistent queue for crash-replay.
- Cold start latency for the first request.
- gRPC support depends on the Cloud Run revision (HTTP is always available).

**Best for:** Serverless deployments, bursty workloads, teams without
Kubernetes expertise.

**Template:** `deploy/cloudrun/service.yaml`

## Model D: Docker Compose

Single-host deployment using Docker Compose. The collector runs in a
hardened container with read-only filesystem, dropped capabilities, and
no-new-privileges.

**Best for:** Development, testing, and single-host production.

**Template:** [`example/docker-compose.yml`](../example/docker-compose.yml)

### Running with Docker Compose

Choose a dataset name and an ADC file. Compose builds the custom distribution
into a non-root image with [`example/Dockerfile`](../example/Dockerfile). The
example opts into creating the dataset, the active trace, log, and metric
tables, and their deduplication views, so the identity needs the creation
permissions listed under [IAM](../README.md#iam).

```bash
export BQ_PROJECT=my-project
export BQ_DATASET=otel
export BQ_LOCATION=US
export BQ_ADC_PATH="$HOME/.config/gcloud/application_default_credentials.json"
# gcloud writes that file owner-only; run the container as its owner.
export BQ_CONTAINER_USER="$(id -u):$(id -g)"
docker compose -f example/docker-compose.yml up --build
```

The collector listens on OTLP/gRPC `localhost:4317` and OTLP/HTTP
`localhost:4318`. For a pre-provisioned destination, disable the two
`auto_create` flags in the example config and grant only metadata-read plus
append permissions.

### Verifying ingestion (smoke test)

CI builds the image through Compose and starts it without credentials, with the
destination pointed at a closed loopback port. It exercises both OTLP ports
accepting data and every credential error documented in
[Startup errors](../README.md#startup-errors), but nothing reaches BigQuery.
Landing rows is this manual check, which has not been run yet ([#4](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/4)).
With the collector above running, send one span and one log that share a trace
ID:

```bash
TRACE_ID=$(openssl rand -hex 16)
SPAN_ID=$(openssl rand -hex 8)
NOW="$(date +%s)000000000"
curl -fsS -H 'Content-Type: application/json' --data-binary @- \
  http://localhost:4318/v1/traces <<EOF
{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"compose-smoke"}}]},
  "scopeSpans":[{"spans":[{"traceId":"$TRACE_ID","spanId":"$SPAN_ID","name":"compose-smoke","kind":1,
  "startTimeUnixNano":"$NOW","endTimeUnixNano":"$NOW"}]}]}]}
EOF
curl -fsS -H 'Content-Type: application/json' --data-binary @- \
  http://localhost:4318/v1/logs <<EOF
{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"compose-smoke"}}]},
  "scopeLogs":[{"logRecords":[{"timeUnixNano":"$NOW","traceId":"$TRACE_ID","spanId":"$SPAN_ID",
  "severityText":"INFO","body":{"stringValue":"compose-smoke"}}]}]}]}
EOF
```

After the 5 s batch interval, each deduplication view must hold exactly one
logical row for that ID:

```bash
sleep 10
bq query --project_id="$BQ_PROJECT" --nouse_legacy_sql \
  --parameter="trace_id::$TRACE_ID" --parameter="span_id::$SPAN_ID" "
SELECT 'span' AS signal, COUNT(*) AS logical_rows
FROM \`$BQ_PROJECT.$BQ_DATASET.otel_spans_dedup\`
WHERE trace_id = @trace_id AND span_id = @span_id
UNION ALL
SELECT 'log', COUNT(*)
FROM \`$BQ_PROJECT.$BQ_DATASET.otel_logs_dedup\`
WHERE trace_id = @trace_id AND span_id = @span_id"
```

The collector log should show no `append failed` line. Stop it with
`docker compose -f example/docker-compose.yml down`.

## Authentication

All models authenticate to BigQuery using one of:

| Method | Config | Best for |
|:---|:---|:---|
| **Application Default Credentials** | Default (no config) | GCE, GKE, Cloud Run, Cloud Build |
| **Service Account Key File** | `credentials.file` or `GOOGLE_APPLICATION_CREDENTIALS` | On-prem, any cloud, development |
| **Workload Identity Federation** | `credentials.impersonate_service_account` | GKE with IAM Conditions |
| **Service Account Impersonation** | `credentials.impersonate_service_account` | Cross-project, least-privilege |
| **No Authentication (loopback)** | `endpoint.without_authentication: true` | Emulators, local testing |

### Workload Identity Federation (GKE)

1. Create a GCP service account with the least-privilege IAM role from
   `deploy/terraform/`.
2. Create a Kubernetes ServiceAccount and annotate it:
   ```yaml
   serviceAccount:
     create: true
     annotations:
       iam.gke.io/gcp-service-account: "otel-collector@my-project.iam.gserviceaccount.com"
   ```
3. Bind the Kubernetes ServiceAccount to the GCP service account with an
   IAM policy binding.

## Transport Requirements

Both OTLP/gRPC (port 4317) and OTLP/HTTP (port 4318) must be available.
Some agent frameworks only support HTTP:

| Framework | gRPC | HTTP |
|:---|:---|:---|
| Google ADK | — | Only option |
| LangGraph | — | Only option |
| Claude Agent SDK | Supported | Supported |
| OpenAI SDK | Supported | Supported |
| CrewAI | — | Only option |

The example config and Helm chart listen on both ports by default.

## Security Hardening

All deployment templates apply:

- `runAsNonRoot: true` / `readOnlyRootFilesystem: true`
- `cap_drop: [ALL]` / `no-new-privileges: true`
- `tmpfs: [/tmp]` for writable scratch space
- Bind to loopback where applicable (Docker Compose, sidecar)
- Health check on port 13133 for liveness/readiness probes

## Enterprise Features

All deployment templates support the full signal set and enterprise
governance options. The configuration blocks below are opt-in; each defaults
to a safe value when omitted.

### Signal Pipelines

The collector exports **traces**, **logs**, and **metrics** pipelines to
BigQuery. The `metrics` pipeline writes to `otel_metrics` (all five OTLP
metric data-point types in a single relational table) and is wired by default
in the Helm chart, Cloud Run image, and example config. Disable it by
removing the `metrics:` entry from `service.pipelines`.

### Queue Batching and Sizing Profiles (`sending_queue.batch`)

By default, the `bigquery` exporter configures `sending_queue` with
`sizer: requests`, `num_consumers: 8`, `queue_size: 1000`, and leaves
`sending_queue.batch` unset (disabled). When you enable `sending_queue.batch`
on OpenTelemetry Collector `v0.166.0`+, keep three validation and sizing rules in
mind:

1. **Always set `sending_queue.batch.sizer` explicitly alongside `sending_queue.sizer`**:
   `sending_queue.batch.sizer` supports only `items` or `bytes`. If omitted on
   a `batch:` block, Collector `v0.166.0`+ inherits `sending_queue.sizer`, so
   pairing `sending_queue.sizer: requests` with an implicit batch sizer fails
   startup validation (`"requests"` is rejected on `batch.sizer`). Always set
   `sending_queue.batch.sizer: items` (or `bytes`).
2. **Override upstream `min_size: 8192` explicitly when you want `min_size: 0`**:
   `exporterhelper` defaults `sending_queue.batch.min_size` to `8192` when
   omitted and requires `max_size == 0 || max_size >= min_size`. Set
   `min_size: 0` explicitly for immediate dispatch without waiting to coalesce
   small batches (or whenever configuring a smaller `max_size`).
3. **Keep `sending_queue.batch.max_size: 0` whenever `logs.synthesize_insert_id: true`**:
   By default (`logs.synthesize_insert_id: true`), the log transform assigns
   `insert_id` digests using a content hash plus an intra-batch ordinal
   (`0, 1, 2, ...`). Setting a non-zero `sending_queue.batch.max_size` splits an
   OTLP log batch before transform and resets the intra-batch ordinal at every
   split boundary, collapsing identical ID-less log records in `otel_logs_dedup`
   (for example, 6,000 identical logs split at `max_size: 4000` collapse to
   4,000 distinct `insert_id` values). Leave `max_size: 0` so pre-transform
   batching never splits a batch; post-transform `write.max_request_bytes`
   (default 8 MiB, beneath the 10 MB Storage Write API limit) still splits
   oversized `AppendRows` RPCs without resetting ordinals. Set `max_size > 0`
   (with `min_size <= max_size`) only if `logs.synthesize_insert_id: false`
   and every upstream log record already carries a unique explicit ID.

#### Low-Latency Agent Traces Profile

For low-latency agent trace pipelines (`otel_spans`), keep `min_size: 0` and
`flush_timeout: 200ms` so spans dispatch without waiting to accumulate large
batches while bounding queue backlog in request slots:

```yaml
exporters:
  bigquery/traces:
    project: my-project
    dataset: otel
    retry_on_failure:
      enabled: true
      max_elapsed_time: 900s
    sending_queue:
      enabled: true
      sizer: requests
      num_consumers: 8
      queue_size: 1000
      batch:
        flush_timeout: 200ms
        sizer: items
        min_size: 0
        max_size: 0
```

#### High-Volume Access Logs Profile

For high-volume access logs (`otel_logs`) with bursty payloads and identical
ID-less records, pair `sending_queue.sizer: requests` with `queue_size: 10000`,
multi-stream Storage Write API throughput (`write.stream_pool_size: 8`), adaptive
backpressure, and `max_size: 0`:

```yaml
exporters:
  bigquery/logs:
    project: my-project
    dataset: otel
    logs:
      synthesize_insert_id: true
    write:
      stream_pool_size: 8
      backpressure:
        enabled: true
    retry_on_failure:
      enabled: true
      max_elapsed_time: 900s
    sending_queue:
      enabled: true
      sizer: requests
      num_consumers: 8
      queue_size: 10000
      batch:
        flush_timeout: 200ms
        sizer: items
        min_size: 0
        max_size: 0
```

With `min_size: 0`, each dequeued request exports immediately; raise `min_size`
(for example to `1000`) when producers emit many tiny batches that should
coalesce within `flush_timeout: 200ms`, keeping `max_size: 0`. In Kubernetes,
pair this profile with persistent queue storage (`storage: file_storage`) and
HPA scale-in protection as configured in
[values-high-volume-logs.yaml](../deploy/helm/bigquery-otel-collector/values-high-volume-logs.yaml)
and detailed in
[Safe Autoscaling (HPA), Persistent Queue Scale-Down, and Metrics Adapter Rules](../deploy/README.md#safe-autoscaling-hpa-persistent-queue-scale-down-and-metrics-adapter-rules).

### GCS Offload

Large prompts, completions, and multimodal payloads can be offloaded to Google
Cloud Storage and referenced from BigQuery `object_refs` via `ObjectRef`:

```yaml
offload:
  enabled: true
  bucket: my-otel-offload-bucket
  prefix: otel
  min_bytes: 1048576
  max_object_bytes: 67108864
  max_concurrency: 4
  timeout: 30s
  cache_size: 4096
```

`cache_size` bounds a cross-batch LRU cache that deduplicates offload attempts
for the same payload across batches, avoiding redundant GCS uploads. The
exporter does not delete offloaded objects; configure a [GCS lifecycle
policy](https://cloud.google.com/storage/docs/lifecycle) to manage retention.
A `403`/`404` on GCS upload is classified as a permanent error and
routes the record to quarantine instead of triggering retries, whereas an HTTP
`401` (such as a transient OAuth2 or Workload Identity token refresh race) is
classified as retryable up to `retry_on_failure.max_elapsed_time`.

### Quarantine and Replay

Rejected records (validation failures, structural limit breaches, oversized
rows, permanent offload errors) can be routed to a dead-letter table:

```yaml
quarantine:
  enabled: true
  table: otel_quarantine
  metadata_only: false
  partition_expiration_days: 30
```

Use `cmd/bq-quarantine-replay` to replay quarantined records after fixing the
underlying issue:

```bash
go run ./cmd/bq-quarantine-replay \
  --input=quarantine.jsonl \
  --signal=spans,logs \
  --error-code=OVERSIZE_ROW
```

With `redaction.pseudonymize_keys` set, quarantined payloads already hold
pseudonyms, and pseudonymization is not idempotent. Replay them through a
pipeline whose `redaction.pseudonymize_keys` is unset or empty, or the replayed
values match no live row. See
[Replaying Pseudonymized Records](operator-guides/quarantine-replay-and-dlq.md#replaying-pseudonymized-records).

### Redaction

Client-side PII and secret redaction runs at Step 0, before offload,
fingerprinting, and quarantine:

```yaml
redaction:
  enabled: true
  blocked_keys: ["x-custom-secret"]
  disable_default_keys: false
  blocked_value_patterns: ["Bearer [A-Za-z0-9._-]+"]
  mask_replacement: "[REDACTED]"
  redact_log_body: false
```

Default sensitive keys (`authorization`, `token`, `password`, `api_key`,
`secret`, `private_key`, etc.) are redacted unless `disable_default_keys` is
true.

To keep values joinable without writing them, the experimental
`redaction.pseudonymize_keys` replaces the values of the listed keys with
keyed HMAC-SHA256 pseudonyms (`hmac-sha256:<hex>`, or
`hmac-sha256:<hmac_key_id>:<hex>`) under `redaction.hmac_key`, a secret of at
least 16 bytes to inject with `${env:...}`. See
[Pseudonymization](../README.md#pseudonymization).

### CMEK Encryption and Labels

Enterprise customers can configure CMEK encryption and labels for cost
allocation and governance:

```yaml
kms_key_name: projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/bq
labels:
  environment: production
  team: observability
```

The Terraform module (`deploy/terraform/`) provisions CMEK on the dataset and
all tables when `kms_key_name` is set, and grants the BigQuery encryption
service agent `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the KMS key. Labels
are applied to the dataset, all tables, and all views.

### Search Indexes

Trace-lookup search indexes on `(trace_id, span_id)` for `otel_spans` and
`otel_logs`, and all-columns indexes on `otel_metrics`, can be created at
startup:

```yaml
auto_create:
  tables: true
  companion_views: true
  search_indexes: true
```

`search_indexes` requires `auto_create.tables` and `bigquery.jobs.create` (the
Terraform module grants this when `grant_auto_create` is set).

