# Troubleshooting, Advanced Configuration, and Known Limitations

This guide provides symptom-to-remediation playbooks, validated Collector
configuration recipes, and known limitations for production deployments of the
BigQuery OTel Exporter.

Related references:
- [Configuration inventory](config-inventory.md) (all exporter keys, defaults, and stability classes)
- [Migration guide](migration.md) (schema versions and key deprecations)
- [Cost estimation guide](cost-estimation.md) (ingestion, storage, and query cost drivers)
- [Schema validation and backfill runbook](operator-guides/schema-validation-and-backfill.md) (`bq-otel-validate` and `bq-otel-backfill`)
- [Quarantine replay and DLQ runbook](operator-guides/quarantine-replay-and-dlq.md) (`bq-quarantine-replay`)

## Quick Triage

| Symptom | First signal to check | Playbook |
| --- | --- | --- |
| Collector fails at startup with `401`, `403`, `404`, KMS, or connection errors | Startup logs (`failed to start "bigquery" exporter:`) + `bq-otel-validate` | [Startup 403, 404, IAM, CMEK, and VPC-SC errors](#startup-403-404-iam-cmek-and-vpc-sc-errors) |
| Append failures with schema drift, dropped table, or stream resets | `otelcol_exporter_bigquery_stream_retirements`, `otelcol_exporter_bigquery_retries` (`class="schema_mismatch"` or `class="invalid_stream"`) | [Schema mismatch, table not found, stream recreation, and the 900s retry horizon](#schema-mismatch-table-not-found-stream-recreation-and-the-900s-retry-horizon) |
| BigQuery rejects view or ad-hoc queries for missing partition filters | Startup skip warning or `Cannot query over table ... without a filter` | [Partition filter errors on views and queries](#partition-filter-errors-on-views-and-queries) |
| Growing queue depth, persistent PVC fill, OOMs, or throughput drops | `otelcol_exporter_queue_size`, `otelcol_exporter_bigquery_backpressure_level`, `otelcol_exporter_bigquery_inflight_requests` | [Sending queue, persistent PVC saturation, OOMs, and backpressure](#sending-queue-persistent-pvc-saturation-ooms-and-backpressure) |
| Dropped or quarantined oversized rows and GCS offload failures | `otelcol_exporter_bigquery_rejected_rows`, `otelcol_exporter_bigquery_offload_errors`, `otelcol_exporter_bigquery_offloaded_payloads` | [Oversize rows, structural limits, and GCS offload tuning](#oversize-rows-structural-limits-and-gcs-offload-tuning) |
| Permanent failures accumulating in `otel_quarantine` | `otelcol_exporter_bigquery_quarantined_rows`, `otelcol_exporter_bigquery_quarantine_failed_rows` | [DLQ recovery with bq-quarantine-replay and historical backfill](#dlq-recovery-with-bq-quarantine-replay-and-historical-backfill) |

---

## Startup 403, 404, IAM, CMEK, and VPC-SC Errors

Before routing production traffic, or whenever a Collector fails to start, run
`bq-otel-validate` as the exact identity the Collector uses (for example after
`gcloud auth application-default login --impersonate-service-account=SA_EMAIL`):

```bash
bq-otel-validate \
  -project=my-project \
  -dataset=otel \
  -signals=traces,logs,metrics \
  -checks=schema,views,iam,storage-write \
  -quarantine=false \
  -format=text \
  -timeout=5m \
  -probe-timeout=15s
```

Pass `-quarantine=true` (the default) when `quarantine.enabled` is `true`, and
pass `-traces-table`, `-logs-table`, `-metrics-table`, or `-quarantine-table`
when you override `traces.table`, `logs.table`, `metrics.table`, or
`quarantine.table`.

| Symptom | Root cause | Remediation |
| --- | --- | --- |
| `403 PermissionDenied` or `append denied on ...: the writing identity needs bigquery.tables.updateData` | The Collector identity lacks steady-state data-plane permissions, or `auto_create.*` is enabled without control-plane IAM. | For steady-state writes (`auto_create.dataset: false`, `auto_create.tables: false`), grant `bigquery.datasets.get`, `bigquery.tables.get`, and `bigquery.tables.updateData` (for example `roles/bigquery.dataEditor` on the dataset or the Terraform write-only custom role). When enabling `auto_create.dataset`, `auto_create.tables`, `auto_create.companion_views`, `auto_create.companion_tvfs`, or `auto_create.search_indexes`, also grant `bigquery.datasets.create`, `bigquery.tables.create`, `bigquery.tables.update`, `bigquery.tables.createIndex`, and `bigquery.jobs.create`, plus `bigquery.routines.create`, `bigquery.routines.get`, and `bigquery.routines.update` (only needed when `auto_create.companion_tvfs` is enabled). If the error instead carries a quota or rate-limit reason (such as `RATE_LIMIT_EXCEEDED` or `QUOTA_EXCEEDED`), or a `google.rpc.QuotaFailure` together with `google.rpc.RetryInfo`, IAM is not the cause: in both static and dynamic routing mode the exporter retries it as `class="quota_exhausted"`, so follow [Storage Write API throttling](#storage-write-api-throttling-and-adaptive-aimd-backpressure). |
| `404` / `destination dataset my-project.otel does not exist; create it or enable auto_create.dataset` | The destination dataset or signal table does not exist and `auto_create.dataset` / `auto_create.tables` is `false`, or `project` / `dataset` / `traces.table` is misspelled. | Pre-create the dataset and tables with `deploy/terraform/`, or enable `auto_create.dataset` (with `location` set) and `auto_create.tables` in non-production environments. Verify with `bq-otel-validate -project=my-project -dataset=otel -checks=schema,iam`. |
| `401 Unauthenticated`, `could not find default credentials`, or `open ...: permission denied` | No ADC/key reached the container, Workload Identity Federation annotation is missing, or the non-root container user cannot read a `0600` credential file. At runtime this increments `otelcol_exporter_bigquery_retries` with `class="credential"`. | Verify ADC, `GOOGLE_APPLICATION_CREDENTIALS`, `credentials.file`, `credentials.json`, or `credentials.impersonate_service_account` (these three sources are mutually exclusive). On Docker Compose, set the container user to own the mounted credential file; on GKE, verify the Kubernetes `ServiceAccount` Workload Identity annotation and IAM binding. |
| `CMEK_NOT_PROVIDED`, `INVALID_CMEK_PROVIDED`, `CMEK_ENCRYPTION_ERROR`, or `KMS_PERMISSION_DENIED` | The BigQuery encryption service agent lacks `roles/cloudkms.cryptoKeyEncrypterDecrypter` on `kms_key_name` (or per-table `traces.kms_key_name`, `logs.kms_key_name`, `metrics.kms_key_name`, `quarantine.kms_key_name`), or the KMS key ring location does not match `location`. `KMS_PERMISSION_DENIED` and CMEK mismatches fail fast as permanent errors; `KMS_SERVICE_ERROR` retries transiently (`class="unavailable"`). | Confirm the full resource format `projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}` matches the dataset `location`, and grant `roles/cloudkms.cryptoKeyEncrypterDecrypter` to the BigQuery encryption service account (`bq-<PROJECT_NUMBER>@bigquery-encryption.iam.gserviceaccount.com`). |
| Connection timeouts or `PERMISSION_DENIED` referencing VPC Service Controls | A VPC-SC perimeter blocks `bigquerystorage.googleapis.com:443` or `bigquery.googleapis.com`, or cross-project quota billing crosses a perimeter boundary. | Add both `bigquery.googleapis.com` and `bigquerystorage.googleapis.com` to the perimeter ingress/egress rules, set `credentials.quota_project` to a project inside the perimeter when needed, and configure Private Service Connect endpoints via `endpoint.url` and `endpoint.admin_url` (plus `credentials.universe_domain` for Sovereign Cloud). Re-test reachability with `bq-otel-validate -project=my-project -dataset=otel -checks=iam,storage-write -probe-timeout=10s`. |

---

## Schema Mismatch, Table Not Found, Stream Recreation, and the 900s Retry Horizon

The exporter classifies every BigQuery Storage Write API failure into a single
owner (`exporter` for permanent/stream-reset errors vs. `exporterhelper` for
retryable/uncertain errors) so retries are never multiplied across layers.

### `SCHEMA_MISMATCH_EXTRA_FIELDS` and mid-run schema drift

- **Symptom:** `otelcol_exporter_bigquery_stream_retirements` and
  `otelcol_exporter_bigquery_retries` (`class="schema_mismatch"`) climb while
  `"append failed"` warning logs record `error_code="schema_mismatch"` (with
  log field `class="permanent"`) and `SCHEMA_MISMATCH_EXTRA_FIELDS` or an
  `INVALID_ARGUMENT` schema mismatch error.
- **Root cause:** The exporter builds its protobuf row descriptor once at
  startup from its static schema contract and never re-fetches a table schema
  from BigQuery mid-run. When the destination table schema does not match that
  startup descriptor (for example, an unmigrated pre-v1 table, a column dropped
  or renamed out-of-band, or an incompatible table recreation),
  `SCHEMA_MISMATCH_EXTRA_FIELDS` sets `StreamRecreate: true`: the writer
  retires the dead stream generation so the next attempt opens a fresh stream
  with the same startup descriptor, and returns a retryable error to
  `exporterhelper`. There is no single-rebuild drop cap: if the table stays
  schema-incompatible, `exporterhelper` retries with backoff (retiring and
  reopening the stream) until the table is repaired to match the exporter
  schema or the retries run out. When `quarantine.enabled` is `true`, a batch
  still failing once the outage outlives the writer's retry horizon fails
  permanently and its rows go to `otel_quarantine`. The horizon is derived
  from the `retry_on_failure` settings and `timeout` to end inside
  `retry_on_failure.max_elapsed_time` (`845s` with the defaults); with
  `retry_on_failure.enabled` set to `false`, the batch is quarantined on its
  first failure. With quarantine disabled, retries continue until
  `retry_on_failure.max_elapsed_time` (`900s` default) expires and drops the
  batch.
- **Remediation:**
  1. Run `bq-otel-validate -project=my-project -dataset=otel -checks=schema` to
     pinpoint every missing or mismatched column.
  2. Apply the schema upgrade steps in [the migration guide](migration.md)
     (or reconcile with `deploy/terraform/`) so the BigQuery table matches the
     exporter's schema contract.
  3. Roll or restart Collector pods only if the exporter binary version itself
     needs to change to match the target schema contract.

### `TABLE_NOT_FOUND` and stream recreation pauses

- **Symptom:** Ingestion pauses accompanied by
  `otelcol_exporter_bigquery_stream_retirements` and
  `otelcol_exporter_bigquery_retries` (`class="invalid_stream"`) spikes, with
  `"append failed"` warning logs recording `error_code="invalid_stream"` (log
  field `class="permanent"`) for `TABLE_NOT_FOUND`, `STREAM_NOT_FOUND`,
  `STREAM_FINALIZED`, `INVALID_STREAM_STATE`, `FailedPrecondition`, or
  `NotFound`.
- **Root cause:** BigQuery invalidated a default stream handle or a destination
  table (`traces.table`, `logs.table`, `metrics.table`) was dropped or
  recreated. Because these errors set `StreamRecreate: true`, the writer
  retires the unhealthy stream generation and returns a retryable error to
  `exporterhelper` so the next attempt opens a fresh stream with the startup
  protobuf descriptor. While a missing table is not recreated,
  `exporterhelper` keeps retrying (retiring and reopening streams). When
  `quarantine.enabled` is `true`, a batch still failing once the outage
  outlives the writer's retry horizon (`845s` with the defaults, as for schema
  mismatches above) fails permanently and its rows go to `otel_quarantine`;
  with quarantine disabled, the batch is dropped when
  `retry_on_failure.max_elapsed_time` (`900s` default) expires. A bare
  `FailedPrecondition`, without a stream error such as `STREAM_FINALIZED`,
  gets one fresh stream per outage: if that stream fails the same way, the
  writer keeps it instead of opening more. With `quarantine.enabled` set to
  `true`, the batch is quarantined at once; with quarantine disabled and
  `retry_on_failure.enabled` set to `true`, retries continue on that kept
  stream until `retry_on_failure.max_elapsed_time` (`900s` default) expires and
  drops the batch (with `retry_on_failure.enabled` set to `false`, the batch
  fails immediately without retrying).
- **Remediation:**
  1. Confirm the table still exists and Terraform `deletion_protection` is
     enabled in production.
  2. If the table was intentionally recreated, verify its schema matches the
     exporter contract with
     `bq-otel-validate -project=my-project -dataset=otel -checks=schema,storage-write`
     so the next retried stream append succeeds automatically.
  3. If transient stream disconnects happen behind NAT gateways or load
     balancers, configure `write.keepalive.time`, `write.keepalive.timeout`,
     and `write.keepalive.permit_without_stream`.

### The `900s` retry horizon (`~845s` quarantine horizon) and uncertain acknowledgements

- **Symptom:** Batches begin dropping after ~15 minutes of a BigQuery outage
  (or move to `otel_quarantine` after `~845s` with `quarantine.enabled: true`),
  or `otelcol_exporter_bigquery_timeouts_after_dispatch` and
  `otelcol_exporter_bigquery_uncertain_ack_replays` rise while
  `otelcol_exporter_bigquery_append_result_wait` stretches toward `timeout`.
- **Root cause:** The exporter defaults `retry_on_failure.max_elapsed_time` to
  `900s` (15 minutes) so a 10-minute destination outage does not expire queued
  telemetry while keeping the retry horizon finite (preserving the at-most-`N+1`
  duplicate bound). When `quarantine.enabled` is `true`, the writer derives an
  earlier quarantine horizon (`845s` with default `retry_on_failure` and
  `timeout`) so stream-recreation failures quarantine inside the `900s` retry
  window rather than being dropped at expiry. When an `AppendRows` RPC times out after dispatch
  (`DeadlineExceeded`, `class="uncertain_ack"`), the server may already have
  committed the rows; replaying can write duplicates that the `*_dedup` views
  collapse. If a drain outlives the caller context,
  `otelcol_exporter_bigquery_unresolved_results` tracks retained result owners.
- **Remediation:**
  1. Increase `timeout` (default `5s`; `30s` is recommended under sustained
     high-volume load) if `otelcol_exporter_bigquery_append_result_wait`
     frequently approaches `timeout` and triggers false `uncertain_ack` replays.
  2. Increase `retry_on_failure.max_elapsed_time` (must remain finite; `0` is
     rejected at startup) only if your SLA requires surviving outages longer
     than 15 minutes, and size your persistent queue accordingly.
  3. Compare `otelcol_exporter_bigquery_acknowledged_rows` against upstream
     receiver counts and always query `otel_spans_dedup`, `otel_logs_dedup`,
     and `otel_metrics_dedup` for exact counts after an outage.

---

## Partition Filter Errors on Views and Queries

- **Symptom:** Queries fail with
  `Cannot query over table 'my-project.otel.otel_spans' without a filter over column(s) 'start_time'`
  (or `'timestamp'` on `otel_logs` / `otel_metrics`, `'ingest_time'` on
  `otel_quarantine`), or Collector startup logs warn that `v_gen_ai_logs`,
  `v_gen_ai_metric_exemplars`, and `v_gen_ai_agent_trajectory` were skipped.
- **Root cause:** When `traces.require_partition_filter`,
  `logs.require_partition_filter`, `metrics.require_partition_filter`, or
  `quarantine.require_partition_filter` is enabled on the BigQuery table,
  BigQuery rejects any query without a constant partition predicate. The three
  cross-signal/trajectory views join spans on a row-dependent window that
  BigQuery cannot prune, so startup skips them by default unless
  `auto_create.allow_unprunable_views` is `true`.
- **Remediation:**
  1. Include a constant time predicate in every query against base tables or
     `*_dedup` views (`start_time` on spans, `timestamp` on logs and metrics,
     `ingest_time` on quarantine).
  2. For cross-signal logs, metric exemplars, and agent trajectories on
     partition-filter-enforced datasets, query the table-valued functions
     (`tvf_gen_ai_logs`, `tvf_gen_ai_metric_exemplars`,
     `tvf_gen_ai_agent_trajectory`) or materialize the Dataform incremental
     marts documented in [`deploy/dataform/README.md`](../deploy/dataform/README.md).
  3. Validate all companion views with a partition filter dry run:
     ```bash
     bq-otel-validate -project=my-project -dataset=otel -checks=views
     ```

---

## Sending Queue, Persistent PVC Saturation, OOMs, and Backpressure

### Queue saturation and `file_storage` PVC pressure

- **Symptom:** `otelcol_exporter_queue_size` climbs toward
  `otelcol_exporter_queue_capacity`, `otelcol_exporter_enqueue_failed_spans` /
  `otelcol_exporter_enqueue_failed_log_records` /
  `otelcol_exporter_enqueue_failed_metric_points` increment, or pod logs report
  disk full / `bbolt` lock errors on the `file_storage` directory.
- **Root cause:** Ingress rate exceeds Storage Write API drain rate, a
  destination outage outlasted PVC capacity, or multiple replicas tried to mount
  the same `ReadWriteOnce` PVC.
- **Remediation:**
  1. Check `otelcol_exporter_bigquery_retries` and
     `otelcol_exporter_bigquery_backpressure_level` first to distinguish
     BigQuery throttling from insufficient local writer concurrency.
  2. If BigQuery is **not** throttling (`class="quota_exhausted"` is zero and
     `otelcol_exporter_bigquery_backpressure_level` is `0`), raise throughput
     by increasing `write.stream_pool_size` (`1..16`),
     `write.max_inflight_requests`, `write.max_inflight_bytes`, and
     `sending_queue.num_consumers`, and consider `write.compression: gzip` on
     bandwidth-constrained links. In static mode (`routing.from_resource_attribute`
     unset), when `write.enable_multiplexing` is `false` and
     `write.stream_pool_size > 1`, set `write.connection_pool_size` to at least
     `write.stream_pool_size` (dynamic routing ignores
     `write.connection_pool_size` and opens one single-connection client per
     stream slot of each destination).
  3. For multi-replica durable queues on Kubernetes, always use a `StatefulSet`
     with per-pod `volumeClaimTemplates` rather than a shared `ReadWriteOnce`
     `Deployment` PVC. Size each PVC for peak pod ingress bytes over the full
     `retry_on_failure.max_elapsed_time` (`900s`) horizon plus `bbolt`
     compaction overhead.

### Storage Write API throttling and adaptive AIMD backpressure

- **Symptom:** `otelcol_exporter_bigquery_retries` increments with
  `class="quota_exhausted"` (HTTP/gRPC `RESOURCE_EXHAUSTED` for AppendRows
  throughput or concurrent connections, or a `PermissionDenied` that carries
  retryable quota detail), or
  `otelcol_exporter_bigquery_backpressure_level` rises toward `1.0`,
  `otelcol_exporter_bigquery_backpressure_events` increments with
  `trigger="throttle"` or `trigger="latency"`, and
  `otelcol_exporter_bigquery_effective_request_bytes` steps down toward
  `write.backpressure.min_request_bytes`.
- **Root cause:** The project has hit BigQuery Storage Write API throughput or
  concurrent connection quota, or downstream append latency exceeded
  `write.backpressure.latency_threshold`.
- **Remediation:**
  1. **Do not scale out Collector replicas in response to throttling** (see
     [Known limitations and misuse warnings](#known-limitations-and-misuse-warnings)).
  2. Enable `write.backpressure.enabled: true` (see
     [Recipe 3](#recipe-3-adaptive-aimd-backpressure-under-quota-or-latency-congestion))
     so each writer smoothly shrinks effective batch size and in-flight
     concurrency under contention and recovers additively every
     `write.backpressure.recovery_interval` (`trigger="recovery"`).
  3. Reduce `write.stream_pool_size` if concurrent connection quota is
     exhausted (remember each signal table opens `write.stream_pool_size`
     streams plus one stream for `quarantine.table` when quarantine is on).
  4. Request a BigQuery Storage Write API throughput quota increase for the
     destination project (`project` or `credentials.quota_project`).

### OOMKills and `memory_limiter` refusals

- **Symptom:** Collector pods OOMKill under traffic bursts or
  `memory_limiter` refuses incoming OTLP batches.
- **Root cause:** Unbounded in-flight buffers, large uncompressed prompts, or a
  missing `GOMEMLIMIT` / `memory_limiter` guardrail ahead of the `bigquery`
  exporter.
- **Remediation:**
  1. Place `memory_limiter` as the first processor in every pipeline and set
     `GOMEMLIMIT` to ~80% of the container memory limit.
  2. Keep `write.max_inflight_bytes` (default `67108864` / 64 MiB) and
     `sending_queue.queue_size` bounded to fit inside pod memory (or move the
     queue to disk with `file_storage`).
  3. Enable GCS `offload.enabled: true` for large GenAI prompt/completion
     payloads and bound `offload.cache_size` if memory is tight.

---

## Oversize Rows, Structural Limits, and GCS Offload Tuning

BigQuery Storage Write API enforces a `10 MB` (`10,000,000`-byte) `AppendRows`
request limit. The exporter enforces `write.max_request_bytes` (default
`8388608` / 8 MiB), `write.max_row_bytes` (default `1048576` / 1 MiB), and
structural `limits.*` bounds before dispatch.

| Metric / reason | Meaning | Remediation |
| --- | --- | --- |
| `otelcol_exporter_bigquery_rejected_rows` with `reason="row_bytes"` (quarantine `OVERSIZE_ROW`) | A single serialized protobuf row exceeded `write.max_row_bytes` (or the 10 MB API ceiling). | For spans and logs, enable `offload.enabled: true` and lower `offload.min_bytes` (for example `131072` or `262144`) so large string/bytes attributes and log bodies up to `offload.max_object_bytes` (default `67108864` / 64 MiB) move to Cloud Storage and only compact `ObjectRef` entries stay in `object_refs` (span names, status messages, and span event names are never offloaded; metric signal fields are never offloaded into `object_refs`, though quarantine can still upload a whole quarantined metric point as `payload_ref`). For metric rows, or if rows still exceed 1 MiB with small individual values, raise `write.max_row_bytes` (must stay `<= write.max_request_bytes` and `< 10,000,000`) or trim redundant attributes upstream. |
| `otelcol_exporter_bigquery_retries` with `class="oversize_request"` | A multi-row sub-request hit a request-size `ResourceExhausted` error while `write.backpressure.enabled` allowed splitting smaller. | Lower `write.max_request_bytes` (for example `4194304`) to leave wider protobuf framing headroom below BigQuery's 10 MB limit, and keep `write.backpressure.enabled: true`. |
| `otelcol_exporter_bigquery_rejected_rows` with `reason="value_size"`, `attribute_count`, `attribute_key_size`, `event_count`, `link_count`, `nesting_depth`, or `collection_size` | A record exceeded `limits.max_value_bytes` (default `262144`), `limits.max_attribute_count` (`1024`), `limits.max_attribute_key_bytes` (`1024`), `limits.max_event_count` (`1024`), `limits.max_link_count` (`1024`), `limits.max_nesting_depth` (`16`), or `limits.max_collection_size` (`4096`). | Raise the specific `limits.*` threshold if legitimate telemetry needs it. For `reason="value_size"` on spans and logs, you can instead enable `offload.enabled: true` with `offload.min_bytes <= limits.max_value_bytes` so oversized string/bytes attributes and log bodies are offloaded instead of rejected; span names, status messages, and span event names are size-rejected before offload under the default `limits.on_oversize` `"reject"` (or truncated in place at UTF-8 rune boundaries with `is_truncated = true` under `"truncate"`); metric signal fields are never offloaded (quarantine can still upload a whole quarantined metric point as `payload_ref`), and values larger than `offload.max_object_bytes` (default `67108864` / 64 MiB) stay inline and are subject to `limits.on_oversize`. By default, `limits.on_oversize` is `"reject"` (dropping rows with `reason="value_size"`); set `limits.on_oversize` to `"truncate"` to opt into `ContractV1_1` (Terraform `schema_version = "1.1.0"` / v1.1.0 table contract) and UTF-8-safe truncate eligible string/bytes values to `limits.max_value_bytes` (`is_truncated = true`). |
| `otelcol_exporter_bigquery_offload_errors` (`class="http_400"`, `http_403`, `http_404`, `http_4xx`, `invalid_argument`, `md5_mismatch`, `size_mismatch`, `content_type_mismatch`) and `otelcol_exporter_bigquery_rejected_rows` (`reason="offload_permanent"`) | GCS upload failed permanently (refused `3xx` redirects recorded as `invalid_argument`, `400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`, or object integrity mismatches) and routes affected rows to `otel_quarantine` instead of retrying. | Confirm `offload.bucket` is a bare bucket name (no `gs://` or `/`), verify the bucket exists, and grant the Collector identity `roles/storage.objectCreator` **plus** `storage.objects.get` (required to fetch existing object metadata on HTTP `412` `ifGenerationMatch=0` content-addressed dedup/retries; without `storage.objects.get`, GCS returns HTTP `403` and permanently drops/quarantines the row with `reason="offload_permanent"`). If `offload.kms_key_name` is set, confirm the Cloud KMS key resides in the bucket's location (not `global`) and that the bucket project's Cloud Storage service agent (`service-<PROJECT_NUMBER>@gs-project-accounts.iam.gserviceaccount.com`) holds `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key. For `class="http_4xx"` caused by permanent GCS HTTP `412` rejections, inspect organization policy constraints (including CMEK requirements), bucket encryption enforcement settings, and Cloud KMS key status on `offload.bucket`. For `class="invalid_argument"`, verify the GCS endpoint and proxy path are not returning HTTP `3xx` redirects. When the GCS upload request itself receives a transient proxy or captive-portal HTTP `302`, affected rows are written best-effort to `otel_quarantine` immediately when `quarantine.enabled` is set (and dropped otherwise) instead of retrying; an HTTP `302` response to a proxy `CONNECT` on the default HTTPS endpoint classifies as `unknown` (retryable). Investigate `md5_mismatch`, `size_mismatch`, or `content_type_mismatch` for object corruption or conflicting bucket writers. |
| `otelcol_exporter_bigquery_offload_errors` (`class="http_401"`, `http_408`, `http_429`, `http_5xx`, `request_canceled`, `unknown`) without `reason="offload_permanent"` | Transient GCS offload failure (`401` Unauthorized during OAuth2 or Workload Identity token rotation, `408`, `429`, `5xx`, timeouts, or unclassified transport/DNS/dial/TLS/token failures recorded as `class="unknown"`). For span/log field uploads, these errors are **retryable** and are **not** written to `otel_quarantine`; `exporterhelper` retries until credentials or GCS recover or `retry_on_failure.max_elapsed_time` expires. A failed quarantine upload (for example, an oversized metric point via `OffloadQuarantine`) can also increment this counter without triggering an export retry, falling back to an inline (possibly truncated) `raw_payload` in `otel_quarantine`. Complete fallback rows still require replay, but when `raw_payload` is truncated (noted in `error_message` as `raw_payload truncated to ...`), it keeps only a prefix that `bq-quarantine-replay` cannot decode; recover incomplete records from the original telemetry source. | For `class="http_401"`, verify Workload Identity Federation / ADC token refresh and service account credentials (see [Startup 403, 404, IAM, CMEK, and VPC-SC errors](#startup-403-404-iam-cmek-and-vpc-sc-errors)). For `class="http_408"`, `http_429`, `http_5xx`, `request_canceled`, or `unknown`, check network/DNS/TLS connectivity to GCS, raise `offload.timeout` (default `10s`) or tune `offload.max_concurrency`, and monitor `otelcol_exporter_bigquery_offloaded_payloads`, `otelcol_exporter_bigquery_offloaded_bytes`, and `otelcol_exporter_bigquery_offload_dedup_hits` (controlled by `offload.cache_size`). |

---

## DLQ Recovery with `bq-quarantine-replay` and Historical Backfill

When `quarantine.enabled` is `true`, permanently rejected rows are written
best-effort to `quarantine.table` (default `otel_quarantine`) and counted by
`otelcol_exporter_bigquery_quarantined_rows`. If
`otelcol_exporter_bigquery_quarantine_failed_rows` is non-zero, check
`quarantine.timeout` (default `5s`), `quarantine.max_raw_payload_bytes`
(default `8388608`), and IAM on `quarantine.table`.

See the [Quarantine Replay and DLQ Runbook](operator-guides/quarantine-replay-and-dlq.md)
for the complete flag reference and cursor guarantees.

### 1. Inspect and dry-run count quarantined rows

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -bq-table=otel_quarantine \
  -signal=spans \
  -error-code=OVERSIZE_ROW \
  -since=2026-01-01T00:00:00Z \
  -until=2026-01-02T00:00:00Z \
  -dry-run
```

### 2. Replay after fixing the root cause

After fixing the schema, IAM, or `offload.*` / `limits.*` configuration, replay
to an OTLP/HTTP Collector receiver with pacing, GCS payload fetching (when
`raw_payload` was offloaded to `payload_ref`), and a crash-resumable checkpoint:

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -bq-table=otel_quarantine \
  -signal=spans,logs \
  -error-code=OVERSIZE_ROW,ROW_ERROR \
  -fetch-gcs \
  -otlp-endpoint=http://localhost:4318 \
  -rate-limit=200 \
  -checkpoint-file=/tmp/quarantine-replay.ckpt
```

To inspect reconstructed OTLP JSONL offline instead of sending live traffic,
replace `-otlp-endpoint` with `-output=/tmp/replayed.jsonl`. To replay an
exported quarantine JSONL file instead of querying BigQuery, replace
`-bq-project`, `-bq-dataset`, and `-bq-table` with
`-input=/tmp/quarantine.jsonl`; the CLI exits with status `2` when `-input` is
combined with any `-bq-*` flag.

### 3. Backfill historical GCS OTLP archives

To replay historical `.jsonl` or `.jsonl.gz` OTLP archives stored in Cloud
Storage directly through the exporter's redaction and Storage Write API
pipeline (see [Schema Validation and Backfill Runbook](operator-guides/schema-validation-and-backfill.md)):

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-archive-bucket/otlp/ \
  -project=my-project \
  -dataset=otel \
  -signal=auto \
  -stream-pool-size=4 \
  -redact \
  -format=text
```

---

## Advanced Configuration Recipes

Every `exporters.bigquery` block below is validated against the exporter's
`Config` schema and `Validate()` rules in automated conformance tests. The
recipes are exporter-only snippets, not complete Collector configurations: they
omit `receivers` and `service.pipelines` (Recipe 1 also shows the
`file_storage` extension its queue needs), so merge each one into your
configuration and list `bigquery` under `exporters` in every pipeline that
should use it. Recipes that leave `auto_create.tables` off also omit
creation-time table settings such as `*.partition_granularity`,
`*.clustering`, and `*.partition_expiration_days`, which the exporter never
applies to an existing table.

### Recipe 1: High-volume logs with persistent queue, redaction, and safe batching

Use `sending_queue.storage` backed by `file_storage`, pair
`sending_queue.sizer: requests` with `sending_queue.batch.sizer: items`, keep
`sending_queue.batch.max_size: 0` while `logs.synthesize_insert_id: true`, and
enable gRPC `gzip` compression plus log-body redaction:

```yaml
extensions:
  file_storage:
    directory: /var/lib/otelcol/file_storage

exporters:
  bigquery:
    project: my-project
    dataset: otel
    timeout: 30s
    sending_queue:
      enabled: true
      storage: file_storage
      num_consumers: 8
      queue_size: 10000
      sizer: requests
      batch:
        sizer: items
        min_size: 0
        max_size: 0
    retry_on_failure:
      enabled: true
      initial_interval: 5s
      max_interval: 30s
      max_elapsed_time: 900s
    logs:
      table: otel_logs
      synthesize_insert_id: true
    write:
      stream_pool_size: 4
      connection_pool_size: 4
      max_inflight_requests: 16
      max_inflight_bytes: 67108864
      compression: gzip
    redaction:
      enabled: true
      blocked_keys: ["x-internal-session"]
      blocked_value_patterns: ["Bearer [A-Za-z0-9._-]+"]
      mask_replacement: "[REDACTED]"
      redact_log_body: true

service:
  extensions: [file_storage]
```

BigQuery fixes partitioning when `otel_logs` is created, and this recipe leaves
`auto_create.tables` off, so it keeps the default `logs.partition_granularity`
(`DAY`). For hourly partitions, create the table with `HOUR` (Terraform
`logs_partition_type = "HOUR"`, or `logs.partition_granularity: HOUR` with
`auto_create.tables: true`) and set `logs.partition_granularity` to match it;
the exporter never repartitions an existing table and only logs a startup
`WARN` when they differ.

### Recipe 2: Large GenAI and multimodal payloads with GCS offload and quarantine DLQ

Redaction runs first (Step 0), before GCS offload, structural limits,
fingerprinting, and quarantine. Enabling both `redaction.enabled: true` and
`redaction.redact_log_body: true` (plus any custom `redaction.blocked_keys` or
`redaction.blocked_value_patterns` your payloads require) ensures neither GCS
objects nor `otel_quarantine` store unredacted matches from span attributes or
log bodies:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    timeout: 30s
    write:
      max_request_bytes: 8388608
      max_row_bytes: 1048576
    limits:
      max_value_bytes: 262144
    offload:
      enabled: true
      bucket: my-otel-offload
      prefix: bigquery-offload
      min_bytes: 262144
      max_object_bytes: 67108864
      max_concurrency: 8
      cache_size: 4096
      timeout: 15s
    quarantine:
      enabled: true
      table: otel_quarantine
      metadata_only: false
      max_raw_payload_bytes: 8388608
      timeout: 5s
    redaction:
      enabled: true
      mask_replacement: "[REDACTED]"
      redact_log_body: true
```

### Recipe 3: Adaptive AIMD backpressure under quota or latency congestion

Enables multiplicative decrease on Storage Write API throttling or slow
acknowledgements (`write.backpressure.latency_threshold`) with additive
recovery every `write.backpressure.recovery_interval`, plus gRPC keepalives:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    timeout: 30s
    write:
      max_request_bytes: 8388608
      max_inflight_requests: 8
      max_inflight_bytes: 67108864
      keepalive:
        time: 60s
        timeout: 20s
        permit_without_stream: true
      backpressure:
        enabled: true
        min_request_bytes: 1048576
        min_inflight_requests: 2
        decrease_factor: 0.5
        recovery_interval: 10s
        latency_threshold: 2s
```

### Recipe 4: Enterprise governance with impersonation, quota project, and private endpoints

Pre-provision datasets, tables, CMEK (`kms_key_name`), resource `labels`, and
partition filter enforcement (`traces.require_partition_filter`,
`logs.require_partition_filter`, `metrics.require_partition_filter`) via
`deploy/terraform/`. Omit those create-time-only keys from the Collector
configuration when `auto_create.dataset: false` and `auto_create.tables: false`
because the exporter ignores them on existing resources; configure steady-state
impersonation, quota project billing, universe domain, and custom HTTPS
endpoints:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    credentials:
      impersonate_service_account: otel-writer@my-project.iam.gserviceaccount.com
      quota_project: my-quota-project
      universe_domain: googleapis.com
    endpoint:
      url: https://bigquerystorage.googleapis.com:443
      admin_url: https://bigquery.googleapis.com/bigquery/v2/
    auto_create:
      dataset: false
      tables: false
```

### Recipe 5: Local loopback emulator without TLS or authentication

Allowed only when `endpoint.url` resolves to a loopback address (`127.0.0.1`,
`localhost`, or `::1`) and `auto_create.dataset`, `auto_create.tables`, and
`auto_create.search_indexes` remain disabled:

```yaml
exporters:
  bigquery:
    project: local-test-project
    dataset: otel_local
    endpoint:
      url: 127.0.0.1:14433
      insecure: true
      without_authentication: true
    auto_create:
      dataset: false
      tables: false
      search_indexes: false
```

---

## Known Limitations and Misuse Warnings

- **Never scale HPA or KEDA on `otelcol_exporter_bigquery_backpressure_level` or `quota_exhausted`.**
  Adaptive backpressure rises when BigQuery Storage Write API throttles or
  slows down. Scaling out Collector pods in response adds more concurrent
  writers against the same throttled project quota and accelerates cascading
  failure. Scale HPA strictly on pod CPU, admitted receiver rate, or
  `otelcol_exporter_queue_size` with a hard `maxReplicas` cap, and wire
  `otelcol_exporter_bigquery_backpressure_level` and `otelcol_exporter_bigquery_retries`
  (`class="quota_exhausted"`) strictly as alerts. On `StatefulSet` deployments
  with persistent `file_storage` queues, keep automatic HPA scale-down disabled
  (`selectPolicy: Disabled`) and confirm `otelcol_exporter_queue_size == 0` on
  the highest ordinal before manual scale-down so queued batches are never
  stranded on removed PVCs.
- **Keep `sending_queue.batch.max_size: 0` when `logs.synthesize_insert_id: true`.**
  Enabling a positive `sending_queue.batch.max_size` splits an OTLP log batch
  before `insert_id` synthesis, resetting per-batch ordinals across split
  boundaries so identical ID-less records emitted in the same nanosecond
  receive identical synthesized `insert_id` values and collapse in
  `otel_logs_dedup`. Leave `sending_queue.batch.max_size: 0` (the exporter's
  post-transform `write.max_request_bytes` splitter still bounds every
  `AppendRows` RPC), or set `logs.synthesize_insert_id: false` only when every
  log carries a unique upstream `logs.insert_id_attribute`.
- **`endpoint.insecure: true`, `endpoint.without_authentication: true`, and `endpoint.tls` `insecure: true` / `insecure_skip_verify: true` are loopback-only.**
  Startup validation rejects disabling TLS, skipping TLS certificate verification,
  or disabling authentication for any non-loopback `endpoint.url`, rejects plain
  `http://` on non-loopback `endpoint.admin_url` or `endpoint.storage_url`,
  rejects `insecure_skip_verify: true` combined with `ca_file`/`ca_pem`, without
  a loopback `endpoint.admin_url` (unless `endpoint.without_authentication: true`),
  or without a loopback `endpoint.storage_url` when `offload.enabled: true` (as
  well as any non-loopback `endpoint.storage_url`), and rejects combining
  `endpoint.without_authentication: true` with `auto_create.dataset`,
  `auto_create.tables`, or `auto_create.search_indexes`.
  Custom `endpoint.tls` settings apply to Storage Write gRPC, BigQuery REST
  metadata, and HTTPS GCS offload connections (OAuth2 token endpoints retain
  system trust roots). Setting `insecure: true` under `endpoint.tls` disables
  TLS on Storage Write only (matching `endpoint.insecure`; `endpoint.admin_url`
  and `endpoint.storage_url` follow their own `http://`/`https://` schemes). A
  private-only CA (`ca_file`/`ca_pem` without `include_system_ca_certs_pool:
  true`) with no endpoint overrides applies to the default public endpoints,
  whereas setting `include_system_ca_certs_pool: true` adds the custom CA
  alongside system roots on non-overridden planes as well. Explicit
  `endpoint.tls` client certificates take precedence over ambient
  `GOOGLE_API_USE_CLIENT_CERTIFICATE` and `GOOGLE_API_CERTIFICATE_CONFIG`
  discovery: when endpoint overrides are omitted, Google Default Universe
  endpoints stay on standard hostnames under `GOOGLE_API_USE_MTLS_ENDPOINT=auto`
  or `never`; under `GOOGLE_API_USE_MTLS_ENDPOINT=always`, BigQuery Storage
  Write and REST metadata switch to `*.mtls.googleapis.com` while GCS offload
  stays on `https://storage.googleapis.com` unless `endpoint.storage_url` is
  set. Non-default `credentials.universe_domain` deployments stay pinned to
  their partner universe endpoints rather than rewriting to
  `*.mtls.googleapis.com`.
  `reload_interval` lazily reloads client cert/key files on handshake so
  long-lived gRPC connections pick up rotated client certificates on reconnect.
- **Do not mix `auto_create.tables: true` with Terraform-managed production tables.**
  `auto_create.*` is intended for local development and quickstarts. In
  production, manage datasets, tables, views, CMEK, and search indexes in
  `deploy/terraform/` and leave `auto_create.dataset: false` and
  `auto_create.tables: false` so Collector pods run with steady-state least
  privilege and never race on DDL. Create-time options
  (`traces.partition_granularity`, `logs.partition_granularity`,
  `metrics.partition_granularity`, `traces.clustering`, `logs.clustering`,
  `metrics.clustering`, and `*.search_index.*`) never repartition or re-index
  existing tables in place.
- **At-least-once delivery and `_dedup` views.**
  Default-stream `AppendRows` writes are at-least-once; retried appends,
  uncertain acknowledgements, and persistent-queue crash replays can store
  duplicate physical rows. Always query `otel_spans_dedup`, `otel_logs_dedup`,
  `otel_metrics_dedup`, or the companion views / Dataform marts whenever exact
  counts are required.
- **Quarantine is best-effort and `quarantine.metadata_only: true` disables replay.**
  Rejected rows are dropped unless `quarantine.enabled: true`. Quarantine
  writes are never retried and never fail the primary signal batch. Setting
  `quarantine.metadata_only: true` omits `raw_payload`, `raw_attributes`, and
  `payload_ref`, so `bq-quarantine-replay` cannot reconstruct those rows.
- **`retry_on_failure.max_elapsed_time` must be finite.**
  Setting `retry_on_failure.max_elapsed_time: 0s` is rejected at startup because
  an unbounded retry horizon breaks the duplicate bound. Disabling
  `retry_on_failure.enabled` drops batches on the first transient API error.
- **Redaction defaults to off.**
  `redaction.enabled` defaults to `false` (and `redaction.redact_log_body`
  defaults to `false`). Enable both before exporting unscreened prompts,
  headers, or application logs that may contain credentials or PII.
