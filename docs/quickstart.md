# BigQuery OpenTelemetry Exporter (`v0.2.0`) — Quickstart & Evaluation Guide

Exports OTLP **traces, logs, and metrics** directly to BigQuery over the **Storage Write API default stream** using the frozen **`v1.0.0` table contract** (`otel_spans`, `otel_logs`, `otel_metrics`, optional `otel_quarantine`).

> [!NOTE]
> Stock `otelcol-contrib` does **not** include this exporter yet. Run the published `v0.2.0` release image `ghcr.io/googlecloudplatform/bq-otel-collector:0.2.0` or build `otelcol-bq` from source via [`example/otelcol-builder.yaml`](../example/otelcol-builder.yaml) (`make collector-check`). This is an open-source project (`github.com/GoogleCloudPlatform/BQ-OTEL-Exporter`), not an officially supported Google Cloud product.

---

## 1. Provision BigQuery & Least-Privilege IAM (Recommended: Terraform)

The [`deploy/terraform/`](../deploy/terraform/) module creates the `v1.0.0` tables, `_dedup` views, GenAI/MCP companion views, and a least-privilege Collector service account (`bigquery.datasets.get`, `bigquery.tables.get`, `bigquery.tables.updateData`).

```bash
export BQ_PROJECT="my-project"
export BQ_DATASET="otel"
export BQ_LOCATION="US"

terraform -chdir=deploy/terraform init
terraform -chdir=deploy/terraform apply \
  -var="project_id=$BQ_PROJECT" \
  -var="dataset_id=$BQ_DATASET" \
  -var="location=$BQ_LOCATION"
```

- **High-volume log deployments (10–20+ TB/day):** add `-var="logs_partition_type=HOUR"` and `-var='logs_clustering=["service_name","log_name","severity_number"]'` (all `*_clustering` columns must come from each signal's `_dedup` `PARTITION BY` window). Add `-var="enable_search_indexes=true"` (and `-var="enable_background_reservation=true"` above the free 20 TB regional / 100 TB US-EU org cap) for `(trace_id, span_id)` point lookups.
- **Dev / Sandbox shortcut (`auto_create`):** omit Terraform by setting `location`, `auto_create.dataset: true`, and `auto_create.tables: true` in the Collector YAML (requires project-level `bigquery.datasets.create`, dataset-level `bigquery.tables.create` and `bigquery.tables.update`, plus dataset-level `bigquery.tables.createIndex` and project-level `bigquery.jobs.create` if `auto_create.search_indexes: true`, **in addition to** the steady-state IAM permissions `bigquery.datasets.get`, `bigquery.tables.get`, and `bigquery.tables.updateData`). Because `auto_create.companion_views` stays `false` by default, either also set `auto_create.companion_views: true` or pass `-checks=schema,iam,storage-write` to `bq-otel-validate` in Section 3 (and add `-signals=logs` for a logs-only sandbox).
- **Optional GCS payload offload (`offload.enabled: true`):** create the GCS bucket first (it must already exist before running Terraform), pass `-var="offload_bucket=my-offload-bucket"` (grants `roles/storage.objectCreator` + `roles/storage.objectViewer`), and set `offload.bucket` to that bucket name in the Collector YAML (stores BigQuery `ObjectRef` entries in `object_refs`).

---

## 2. Choose Your Collector Track & Deploy

### Track A — General OTLP & AI Agent Frameworks ([`example/otel-collector-config.yml`](../example/otel-collector-config.yml))

Keep **both** OTLP receivers enabled (**gRPC `:4317`** and **HTTP `:4318`**): Google ADK (`adk web` / `api_server`) and LangGraph send OTLP/HTTP (`:4318`) only, while other SDKs/frameworks default to gRPC (`:4317`). Keep `logs` enabled alongside `traces` so model content and cost events land.

- **Kubernetes / GKE (Helm v3.4+, [`deploy/helm/bigquery-otel-collector/`](../deploy/helm/bigquery-otel-collector/)):**
  ```bash
  helm install otel-collector deploy/helm/bigquery-otel-collector \
    --set bigquery.project="$BQ_PROJECT" \
    --set bigquery.dataset="$BQ_DATASET" \
    --set bigquery.location="$BQ_LOCATION"
  ```
  Wire the Terraform-created service account via Workload Identity Federation: annotate the Kubernetes ServiceAccount (`serviceAccount.annotations` in `values.yaml`) **and** grant the Kubernetes ServiceAccount `roles/iam.workloadIdentityUser` on the GCP service account (Terraform does not create this GKE binding; set `GKE_PROJECT` when the cluster lives in a different project from `BQ_PROJECT`; see [`docs/deployment-models.md#workload-identity-federation-gke`](deployment-models.md#workload-identity-federation-gke) and [`deploy/README.md#authentication`](../deploy/README.md#authentication)):
  ```bash
  export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"
  gcloud iam service-accounts add-iam-policy-binding "otel-collector@$BQ_PROJECT.iam.gserviceaccount.com" \
    --role=roles/iam.workloadIdentityUser \
    --member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"
  ```
- **Cloud Run ([`deploy/cloudrun/service.yaml`](../deploy/cloudrun/service.yaml)):** copy `ghcr.io/googlecloudplatform/bq-otel-collector:0.2.0` to Artifact Registry with `gcrane cp`, update `image`, `serviceAccountName`, and `BQ_*` env vars in `deploy/cloudrun/service.yaml`, and deploy via `gcloud run services replace deploy/cloudrun/service.yaml` (listens on HTTP `:4318` by default).
- **Single host (Docker Compose, [`example/docker-compose.yml`](../example/docker-compose.yml)):**
  ```bash
  export BQ_ADC_PATH="$HOME/.config/gcloud/application_default_credentials.json"
  export BQ_CONTAINER_USER="$(id -u):$(id -g)"
  docker compose -f example/docker-compose.yml up --build
  ```
  `docker compose up --build` runs in the foreground; run Section 3's smoke commands in a second shell (or add `-d` to run detached).

### Track B — High-Volume Platform / Training Logs ([`example/otel-collector-high-volume-logs.yaml`](../example/otel-collector-high-volume-logs.yaml))

Start from [`example/otel-collector-high-volume-logs.yaml`](../example/otel-collector-high-volume-logs.yaml) (logs-only pipeline; attaches `resource`, `attributes`, and `transform` trimming processors while preserving `_AllLogs` and `log_name` identity keys such as `service.name`, `log.iostream`, `log.file.name`) and merge the `v0.2.0` settings below. Run the merged logs-only config with `otelcol-bq --config=<merged-file.yaml>` (or mount it at `/etc/otel/config.yml` in `example/docker-compose.yml`). For Kubernetes / GKE, pass `-f deploy/helm/bigquery-otel-collector/values-high-volume-logs.yaml` to `helm install` ([`values-high-volume-logs.yaml`](../deploy/helm/bigquery-otel-collector/values-high-volume-logs.yaml)), which tunes the Helm chart's built-in `[memory_limiter, batch]` pipeline (the extra `resource`/`attributes`/`transform` trimming processors in `example/otel-collector-high-volume-logs.yaml` apply to the standalone binary / Docker Compose merged config). Note that the Helm chart always renders `traces`, `logs`, and `metrics` pipelines — with `bigquery.autoCreateTables: false`, Helm with `values-high-volume-logs.yaml` still expects all three signal tables provisioned (or set `bigquery.autoCreateTables: true`, which requires table auto-creation permissions such as Terraform `-var="grant_auto_create=true"`), so logs-only validation (`-signals=logs`) and logs-only smoke steps apply to the standalone / Docker Compose merged config. Note that `example/otel-collector-high-volume-logs.yaml` enables `auto_create.dataset` and `auto_create.tables`; turn both off as shown below when Terraform owns the tables under the least-privilege service account (otherwise startup fails with `403` attempting to create the `_dedup` view):

```yaml
processors:
  batch:
    timeout: 2s
    send_batch_size: 4096   # Omit send_batch_max_size when logs.synthesize_insert_id is true

exporters:
  bigquery:
    project: ${env:BQ_PROJECT}
    dataset: ${env:BQ_DATASET}
    location: ${env:BQ_LOCATION}
    auto_create:
      dataset: false                # Disable auto_create when Terraform owns tables/views
      tables: false
    logs:
      table: otel_logs
      partition_granularity: HOUR   # Used on collector-created tables; use Terraform var in prod
      clustering: [service_name, log_name, severity_number]
      synthesize_insert_id: true    # Set false (NULL insert_id) to skip hashing if retries need no dedup
    write:
      stream_pool_size: 8           # Range 1..16; keep connection_pool_size >= stream_pool_size
      connection_pool_size: 8
      max_inflight_requests: 16
      max_inflight_bytes: 67108864
      backpressure:
        enabled: true
        min_request_bytes: 524288
        min_inflight_requests: 2
    quarantine:
      enabled: true                 # Routes permanently rejected rows to otel_quarantine (30d TTL default)
    # redaction: { enabled: true, redact_log_body: true }
```

---

## 3. Verify Schema, Ingestion & Load Sizing

**Validate live tables, views, IAM, and Storage Write API reachability:**
Full view validation (and the `bq query` checks below) runs BigQuery query/dry-run jobs, so the caller needs `roles/bigquery.jobUser` (`bigquery.jobs.create`) and read access (for example `roles/bigquery.dataViewer`), which a writer-only sandbox service account may not have.
```bash
go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"
# Standalone / Docker Compose Track B (logs-only) or a logs-only auto_create sandbox: add -signals=logs (Helm always wires traces, logs, and metrics).
# Pass -quarantine=false if otel_quarantine was not provisioned.
# Pass -checks=schema,iam,storage-write if using auto_create without auto_create.companion_views: true.
```

**Send a test span + log (`:4318`) and check `_dedup` views:**
For Helm/GKE, forward the service first (`kubectl port-forward svc/otel-collector 4318:4318`). For Cloud Run (which keeps Cloud Run's default invoker check), either run `gcloud run services proxy bq-otel-collector --region=us-central1 --port=4318` (requires `run.services.get`, e.g., `roles/run.viewer`, in addition to `roles/run.invoker` / `run.routes.invoke`) and use the `http://localhost:4318` default, or — for invoke-only callers who only hold `roles/run.invoker` and already know the service URL — set `OTLP_HTTP_URL` to the deployed service HTTPS URL and send `-H "Authorization: Bearer $(gcloud auth print-identity-token)"` (service-account callers also pass `--audiences="$OTLP_HTTP_URL"` to `gcloud auth print-identity-token`). Both `kubectl port-forward` and `gcloud run services proxy` run in the foreground — run the smoke commands below in a second shell with `BQ_PROJECT` and `BQ_DATASET` exported. Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config.
```bash
OTLP_HTTP_URL="${OTLP_HTTP_URL:-http://localhost:4318}"
AUTH_ARGS=()
# For direct Cloud Run HTTPS calls (instead of gcloud run services proxy), set:
# AUTH_ARGS=(-H "Authorization: Bearer $(gcloud auth print-identity-token)")
SPAN_TRACE_ID=$(openssl rand -hex 16); SPAN_ID=$(openssl rand -hex 8)
LOG_TRACE_ID=$(openssl rand -hex 16); LOG_SPAN_ID=$(openssl rand -hex 8)
NOW="$(date +%s)000000000"
# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):
curl -fsS ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} -H 'Content-Type: application/json' --data-binary @- "$OTLP_HTTP_URL/v1/traces" <<EOF
{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"smoke"}}]},
  "scopeSpans":[{"spans":[{"traceId":"$SPAN_TRACE_ID","spanId":"$SPAN_ID","name":"smoke","kind":1,
  "startTimeUnixNano":"$NOW","endTimeUnixNano":"$NOW"}]}]}]}
EOF
# All tracks:
curl -fsS ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} -H 'Content-Type: application/json' --data-binary @- "$OTLP_HTTP_URL/v1/logs" <<EOF
{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"smoke"}}]},
  "scopeLogs":[{"logRecords":[{"timeUnixNano":"$NOW","traceId":"$LOG_TRACE_ID","spanId":"$LOG_SPAN_ID",
  "severityText":"INFO","body":{"stringValue":"smoke"}}]}]}]}
EOF
sleep 10
# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):
bq query --project_id="$BQ_PROJECT" --nouse_legacy_sql \
  --parameter="trace_id::$SPAN_TRACE_ID" --parameter="span_id::$SPAN_ID" \
  "SELECT COUNT(*) AS spans FROM \`$BQ_PROJECT.$BQ_DATASET.otel_spans_dedup\` WHERE start_time BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND trace_id=@trace_id AND span_id=@span_id"
# All tracks:
bq query --project_id="$BQ_PROJECT" --nouse_legacy_sql \
  --parameter="trace_id::$LOG_TRACE_ID" --parameter="span_id::$LOG_SPAN_ID" \
  "SELECT COUNT(*) AS logs FROM \`$BQ_PROJECT.$BQ_DATASET.otel_logs_dedup\` WHERE timestamp BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND trace_id=@trace_id AND span_id=@span_id"
```

**Pre-rollout sizing & dead-letter recovery:**
```bash
./scripts/run_collector_soak.sh   # Builds ./otelcol-bq-dist/otelcol-bq and runs access-logs soak
go run ./cmd/bq-otel-testbench -mode=live -project="$BQ_PROJECT" -ephemeral-dataset -location="$BQ_LOCATION" -signals=traces,logs,metrics -duration=60s -stream-pool-size=8 -connection-pool-size=8
go run ./cmd/bq-quarantine-replay -bq-project="$BQ_PROJECT" -bq-dataset="$BQ_DATASET" -dry-run   # Replace -dry-run with -otlp-endpoint=http://localhost:4318 to replay
```

---

## 4. Querying, Upgrades & Reference Docs

- **General OTLP & AI Agents:** query `otel_spans_dedup`, `otel_logs_dedup`, `otel_metrics_dedup`, plus `v_gen_ai_*` / `v_mcp_*` views ([`dashboards/`](../dashboards/README.md) includes ready-made Grafana and Looker Studio templates). Note: when `require_partition_filter` is enabled on `otel_spans`, BigQuery rejects queries over `v_gen_ai_logs`, `v_gen_ai_metric_exemplars`, and `v_gen_ai_agent_trajectory`, so Terraform and `auto_create.companion_views` skip creating those three views by default unless `allow_unprunable_views` / `auto_create.allow_unprunable_views` is enabled.
- **High-volume logs three-tier read stance:** **(1)** scan raw `otel_logs` or `otel_logs_as_alllogs` for high-volume search/aggregates without a `ROW_NUMBER()` sort barrier; **(2)** query `otel_logs_dedup` only with tight `timestamp`, `service_name`, `trace_id`, or `log_name` filters; **(3)** materialize recurring hourly rollups via [`deploy/dataform/definitions/marts/m_otel_log_volume_rollup.sqlx`](../deploy/dataform/definitions/marts/m_otel_log_volume_rollup.sqlx) (`vars.enable_log_volume_rollup`, tag `otel_log_marts`).
- **Upgrading from `v0.1.0` (`v0alpha2`):** `v0.2.0` startup refuses legacy `v0alpha2` tables — run [`docs/migration.md#v0alpha2--v100`](migration.md#v0alpha2--v100) before cutover.
- **Full reference & support:** [`README.md`](../README.md) ([Startup errors](../README.md#startup-errors), [IAM](../README.md#iam)), [`deploy/README.md`](../deploy/README.md), [`docs/config-inventory.md`](config-inventory.md), [`docs/operator-guides/`](operator-guides/README.md), [`docs/agent-frameworks.md`](agent-frameworks.md), and [`SUPPORT.md`](../SUPPORT.md). Report bugs on GitHub Issues with `v0.2.0`, sanitized Collector YAML, and logs; follow [`SECURITY.md`](../SECURITY.md) for security findings.
