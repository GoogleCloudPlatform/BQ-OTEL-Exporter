# Contrib donation: alpha promotion and the releases manifest

Status: draft. Nothing on this page has been filed upstream. Contrib files are
cited at the commit pinned in [contrib-pr-staging.md](contrib-pr-staging.md#pinned-references)
(`12e6ffebc669eb1ff62351328dc39b0fd1816791`).

This page stages the last two steps of the donation:

- **Pull request 3** in opentelemetry-collector-contrib, the "Last PR" of
  `docs/new-components.md` (lines 215-224): mark the component `alpha`, add
  `contrib` to its distributions, and add it to the `cmd/otelcontribcol`
  builder config.
- **A pull request to opentelemetry-collector-releases** that adds the
  component to the `otelcol-contrib` distribution manifest
  (`docs/new-components.md` lines 225 and 234-238).

## Before pull request 3 is opened

1. Pull requests 1 and 2 are merged.
2. The component meets the `Alpha` stability requirements that
   `docs/new-components.md` line 224 links. That document was not reviewed
   for this draft.
3. No codeowner placeholder remains: `contribcheck.PendingCodeowners` on the
   staged `metadata.yaml` returns nothing. Today it returns `<sponsor>`.
   `TestPendingCodeowners` pins that list, so the test changes when the
   sponsor is confirmed.
4. The contrib wrapper `go.mod` has been re-pinned to the `v0.4.0`+ library
   release tag matching the synced `telemetry:` block in `metadata.yaml`.

## Pull request 3

Suggested title: `[exporter/bigquery] Promote the BigQuery exporter to alpha`

Description draft:

> Promotes the BigQuery exporter (#&lt;donation-issue&gt;) to `alpha` for
> traces, logs, and metrics, adds `contrib` to its distributions, and adds it
> to the `cmd/otelcontribcol` builder config.

### metadata.yaml

Relative to pull request 2, only the stability level and the distributions
change. `contribcheck.CheckPromotion` checks that nothing else does.

```diff
   stability:
-    development: [traces, logs, metrics]
-  distributions: []
+    alpha: [traces, logs, metrics]
+  distributions: [contrib]
```

<!-- contribcheck:file pr=3 path=exporter/bigqueryexporter/metadata.yaml -->
```yaml
type: bigquery
display_name: BigQuery Exporter

status:
  class: exporter
  stability:
    alpha: [traces, logs, metrics]
  distributions: [contrib]
  codeowners:
    active: [haiyuan-eng-google, <sponsor>, schan1031]

sending_queue:
  support: has_overrides
  rationale: >-
    Consumer concurrency matches the in-flight request window of the BigQuery
    Storage Write API client; more consumers only add export attempts that
    wait on that window. Batching stays off, which is also the wrapped
    library's default while the pkg.exporterhelper.queueBatchEnabled feature
    gate is disabled.
  overrides:
    enabled: true
    num_consumers: 8
    batch:
      enabled: false

tests:
  config:
    project: my-project
    dataset: otel
    timeout: 500ms
    endpoint:
      url: 127.0.0.1:1
      insecure: true
      without_authentication: true
    retry_on_failure:
      enabled: false
  goleak:
    ignore:
      top:
        # The BigQuery Storage Write API client links opencensus, whose stats
        # view worker starts at package init and runs for the process lifetime.
        - "go.opencensus.io/stats/view.(*worker).start"
      any:
        # managedwriter cancels a connection's previous context after a fixed
        # 20 s grace period, including on first open; the goroutine exits on its own.
        - "cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"

telemetry:
  metrics:
    exporter_bigquery_acknowledged_rows:
      enabled: true
      stability: stable
      description: >-
        Rows acknowledged by the BigQuery Storage Write API. Incremented only
        after acknowledgement, never at enqueue time, so it can be compared
        against what the producer sent.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [route_mode, signal]

    exporter_bigquery_append_bytes:
      enabled: true
      stability: stable
      description: >-
        Serialized protobuf wire bytes dispatched to the BigQuery Storage Write API.
      unit: By
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_append_result_wait:
      enabled: true
      stability: stable
      description: Time from append dispatch until its result owner finishes.
      unit: s
      histogram:
        value_type: double
        bucket_boundaries: [0.001, 0.01, 0.1, 1, 5, 30, 70, 120]
      attributes: [signal, stream_role]

    exporter_bigquery_backpressure_events:
      enabled: true
      stability: development
      description: >-
        Count of adaptive AIMD backpressure step-down and recovery transitions,
        by signal, destination table, and trigger.
      unit: "{event}"
      sum:
        value_type: int
        monotonic: true
      attributes: [route_mode, signal, table, trigger]

    exporter_bigquery_backpressure_level:
      enabled: true
      stability: development
      description: >-
        Current adaptive AIMD backpressure level in [0.0, 1.0], where 0 means
        the writer is at its configured ceiling and 1 means effective request
        bytes or in-flight concurrency is at its configured floor.
      unit: "1"
      gauge:
        value_type: double
      attributes: [route_mode, signal, table]

    exporter_bigquery_effective_request_bytes:
      enabled: true
      stability: development
      description: >-
        Current effective per-request byte split threshold controlled by
        adaptive AIMD backpressure.
      unit: By
      gauge:
        value_type: int
      attributes: [route_mode, signal, table]

    exporter_bigquery_inflight_requests:
      enabled: true
      stability: stable
      description: >-
        Dispatched append results that have not reached an exporter-owned
        terminal state.
      unit: "{request}"
      sum:
        value_type: int
        monotonic: false
      attributes: [signal, stream_role]

    exporter_bigquery_offload_dedup_hits:
      enabled: true
      stability: development
      description: >-
        Payload offload requests satisfied from the intra-batch coalescing
        cache or cross-batch generation LRU cache without a GCS upload, by
        signal.
      unit: "{hit}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_offload_errors:
      enabled: true
      stability: stable
      description: >-
        Payload offload attempts to external object storage that failed, by
        signal and error class.
      unit: "{error}"
      sum:
        value_type: int
        monotonic: true
      attributes: [class, signal]

    exporter_bigquery_offloaded_bytes:
      enabled: true
      stability: stable
      description: >-
        Payload bytes offloaded to external object storage.
      unit: By
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_offloaded_payloads:
      enabled: true
      stability: stable
      description: >-
        Multimodal or oversized payloads offloaded to external object storage.
      unit: "{payload}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_quarantine_failed_rows:
      enabled: true
      stability: stable
      description: >-
        Rows targeted for quarantine that could not be written due to
        serialization, size limit, or quarantine stream append failures.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [reason, signal]

    exporter_bigquery_quarantined_rows:
      enabled: true
      stability: stable
      description: >-
        Rows acknowledged by the BigQuery quarantine table stream, by signal and
        reason.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [reason, signal]

    exporter_bigquery_redacted_values:
      enabled: true
      stability: stable
      description: >-
        Attribute keys and string values masked by the redaction step before
        the batch is offloaded, size-checked, fingerprinted, or quarantined,
        by signal and match type. Key names and values are never recorded.
      unit: "{value}"
      sum:
        value_type: int
        monotonic: true
      attributes: [match_type, signal]

    exporter_bigquery_rejected_rows:
      enabled: true
      stability: stable
      description: >-
        Rows permanently rejected and dropped from the signal tables, by signal
        and reason. Counted whether or not quarantine is enabled. With
        quarantine disabled, the default, this counter is the only record that
        the data existed; with quarantine.enabled the rejected record is also
        written to the otel_quarantine table.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [reason, route_mode, signal]

    exporter_bigquery_retries:
      enabled: true
      stability: stable
      description: Retryable append failures, by signal and error class.
      unit: "{failure}"
      sum:
        value_type: int
        monotonic: true
      attributes: [class, route_mode, signal]

    exporter_bigquery_stream_retirements:
      enabled: true
      stability: stable
      description: >-
        Managed stream generations retired after an unsafe append outcome.
      unit: "{retirement}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal, stream_role]

    exporter_bigquery_timeouts_after_dispatch:
      enabled: true
      stability: stable
      description: Append attempts whose context ended after dispatch began.
      unit: "{timeout}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal, stream_role]

    exporter_bigquery_transform_duration:
      enabled: true
      stability: development
      description: >-
        Time spent transforming, redacting, offloading, and encoding rows before
        AppendRows dispatch.
      unit: s
      histogram:
        value_type: double
        bucket_boundaries: [0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 30, 70, 120]
      attributes: [signal]

    exporter_bigquery_uncertain_ack_replays:
      enabled: true
      stability: stable
      description: >-
        Append replays triggered by an uncertain acknowledgement. This is the
        observable side of the duplicate bound: N replays permit at most N+1
        physical copies of a logical record. Crash replays from the persistent
        queue are explicitly out of scope and are not counted here.
      unit: "{replay}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_unresolved_results:
      enabled: true
      stability: stable
      description: >-
        Append results retained by lifecycle drainers after their original
        exporterhelper attempt ended.
      unit: "{result}"
      sum:
        value_type: int
        monotonic: false
      attributes: [signal, stream_role]

attributes:
  class:
    description: >-
      The error class of a retryable append or offload failure. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - quota_exhausted
      - oversize_request
      - unavailable
      - internal
      - permission_denied
      - credential
      - invalid_stream
      - schema_mismatch
      - invalid_argument
      - uncertain_ack
      - connection
      - request_canceled
      - shutdown_timeout
      - http_400
      - http_401
      - http_403
      - http_404
      - http_408
      - http_429
      - http_4xx
      - http_5xx
      - content_type_mismatch
      - md5_mismatch
      - size_mismatch
      - unknown

  match_type:
    description: >-
      Whether a redaction matched an attribute key (counting both blocked_keys
      masks and pseudonymize_keys HMAC-SHA256 pseudonymizations as key) or a
      value (counting both blocked_value_patterns matches inside string values
      and values masked for exceeding limits.max_nesting_depth as value). When
      redaction.parse_json_strings replaces a JSON string, or a string nested
      inside it, with the mask because the scrub output-size or allocation
      budget is exceeded, the replacement counts once: as key if only key
      rules matched inside it, otherwise as value, even when no rule matched.
      Bounded by construction; this enumeration is the whole domain.
    type: string
    enum:
      - key
      - value

  reason:
    description: >-
      Why a row was permanently rejected or quarantined. Bounded by construction;
      this enumeration is the whole domain.
    type: string
    enum:
      - attribute_count
      - attribute_key_size
      - event_count
      - link_count
      - nesting_depth
      - collection_size
      - value_size
      - serialization
      - offload_permanent
      - request_permanent
      - row_bytes
      - row_error
      - invalid_id
      - missing_timestamp
      - timestamp_overflow
      - unmatched_route
      - other

  route_mode:
    description: >-
      Whether the exporter writes to a single static destination table or
      dynamically routes across allowlisted destinations. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - static
      - dynamic

  signal:
    description: >-
      The pipeline signal the exporter instance serves. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - logs
      - metrics
      - spans

  stream_role:
    description: >-
      Whether a Storage Write API writer serves the primary signal destination
      table or the quarantine table. Bounded by construction; this enumeration
      is the whole domain.
    type: string
    enum:
      - primary
      - quarantine

  table:
    description: >-
      The configured destination BigQuery table ID for the signal writer in
      static mode, or the fixed closed sentinel "<routed>" when dynamic
      multi-destination routing is enabled so metric cardinality stays bounded.
    type: string

  trigger:
    description: >-
      What caused an adaptive AIMD backpressure transition. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - latency
      - recovery
      - throttle
```

### README.md

mdatagen regenerates the status section: the stability row, the
distributions row, and the link definitions for `alpha` and `contrib`. The
note that the component is in no distribution becomes a pipeline example for
`otelcol-contrib`, and a paragraph shows how to keep queued telemetry across
restarts with the `file_storage` extension, which the `otelcol-contrib`
manifest includes (`extension/storage/filestorage`, manifest line 44 at the
releases commit pinned below).

<!-- contribcheck:file pr=3 path=exporter/bigqueryexporter/README.md -->
````markdown
<!-- status autogenerated section -->
# BigQuery Exporter
| Status        |           |
| ------------- |-----------|
| Stability     | [alpha]: traces, logs, metrics   |
| Distributions | [contrib] |
| Issues        | [![Open issues](https://img.shields.io/github/issues-search/open-telemetry/opentelemetry-collector-contrib?query=is%3Aissue%20is%3Aopen%20label%3Aexporter%2Fbigquery%20&label=open&color=orange&logo=opentelemetry)](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues?q=is%3Aopen+is%3Aissue+label%3Aexporter%2Fbigquery) [![Closed issues](https://img.shields.io/github/issues-search/open-telemetry/opentelemetry-collector-contrib?query=is%3Aissue%20is%3Aclosed%20label%3Aexporter%2Fbigquery%20&label=closed&color=blue&logo=opentelemetry)](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues?q=is%3Aclosed+is%3Aissue+label%3Aexporter%2Fbigquery) |
| Code coverage | [![codecov](https://codecov.io/github/open-telemetry/opentelemetry-collector-contrib/graph/main/badge.svg?component=exporter_bigquery)](https://app.codecov.io/gh/open-telemetry/opentelemetry-collector-contrib/tree/main/?components%5B0%5D=exporter_bigquery&displayType=list) |
| [Code Owners](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/CONTRIBUTING.md#becoming-a-code-owner)    | [@haiyuan-eng-google](https://www.github.com/haiyuan-eng-google), [@<sponsor>](https://www.github.com/<sponsor>), [@schan1031](https://www.github.com/schan1031) |

[alpha]: https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md#alpha
[contrib]: https://github.com/open-telemetry/opentelemetry-collector-releases/tree/main/distributions/otelcol-contrib
<!-- end autogenerated section -->

The BigQuery exporter writes OTLP traces, logs, and metrics to BigQuery tables
through the [BigQuery Storage Write API](https://cloud.google.com/bigquery/docs/write-api).
Each signal goes to its own table with a documented, versioned schema, so the
data can be queried with SQL without a Cloud Logging sink, a Pub/Sub and
Dataflow pipeline, or batch file loads in between.

This component wraps the
[github.com/GoogleCloudPlatform/BQ-OTEL-Exporter](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter)
library, which holds the implementation, the table schema contract, and their
tests. The configuration is the library's configuration.

The component is part of the `otelcol-contrib` distribution. This
configuration receives OTLP and writes all three signals to BigQuery:

```yaml
receivers:
  otlp:
    protocols:
      grpc:
      http:

exporters:
  bigquery:
    project: my-project
    dataset: otel

service:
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

## Configuration

`project` and `dataset` are required; there is no default destination.

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
```

Each signal has its own table. The names default to `otel_spans`, `otel_logs`,
and `otel_metrics`:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    traces:
      table: otel_spans
    logs:
      table: otel_logs
    metrics:
      table: otel_metrics
```

The exporter also accepts the standard `timeout`, `sending_queue`, and
`retry_on_failure` settings. The sending queue defaults to 8 consumers, the
in-flight request window of the Storage Write API client, with batching off.

To keep queued telemetry across collector restarts, back the sending queue
with a storage extension such as `file_storage`. The relevant parts of the
configuration are:

```yaml
extensions:
  file_storage:
    directory: /var/lib/otelcol/file_storage

exporters:
  bigquery:
    project: my-project
    dataset: otel
    sending_queue:
      enabled: true
      storage: file_storage

service:
  extensions: [file_storage]
```

### Common Google Cloud setups

**Application Default Credentials (ADC) or GKE Workload Identity** (omit `credentials`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
```

**Service account impersonation** (`credentials.impersonate_service_account`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    credentials:
      impersonate_service_account: otel-writer@my-project.iam.gserviceaccount.com
```

**Automatic dataset, table, and view creation** (`location` is required when `auto_create.dataset` is `true`; pre-create tables and leave `auto_create` off in production):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    location: US
    auto_create:
      dataset: true
      tables: true
      companion_views: true
```

**Quarantine table for permanently rejected rows** (`quarantine`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    quarantine:
      enabled: true
      table: otel_quarantine
      partition_expiration_days: 30
```

**Cloud Storage payload offload** (`offload.bucket` is the bare bucket name without `gs://` or path separators):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    offload:
      enabled: true
      bucket: my-otel-payloads
      prefix: bigquery-offload
```

The full option reference covers credentials, dataset and table creation,
write tuning, structural limits, quarantine, payload offload to Cloud Storage,
and redaction. See the
[library README](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.3.0/README.md#configuration),
the [configuration inventory](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.3.0/docs/config-inventory.md)
(stability levels and defaults), the
[migration guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.3.0/docs/migration.md)
(deprecation rules and schema versions), and the
[troubleshooting guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/troubleshooting.md)
(startup errors, schema drift, backpressure, and DLQ recovery).

## Delivery semantics

Delivery is at least once. The exporter appends to the Storage Write API
default stream, so a retried append can store the same record twice. The
library documents the read-time deduplication views for that case.

## Known limitations and misuse

- **At-least-once delivery and `_dedup` views.** Appends go through Storage Write API default streams (`AppendRows`), so retried appends or uncertain acknowledgements can leave duplicate rows in `otel_spans`, `otel_logs`, or `otel_metrics`. Read the companion `_dedup` views (`otel_spans_dedup`, `otel_logs_dedup`, `otel_metrics_dedup`) whenever query correctness requires deduplicated rows, rather than scanning the raw base tables directly.
- **Persistent-queue crash replays.** When `sending_queue.storage` replays unacknowledged batches after a Collector crash or unclean shutdown, duplicates can exceed the in-process uncertain-ack duplicate bound because batches already committed on BigQuery may be re-read before the queue cursor advances.
- **Structural rejections drop rows unless quarantine is enabled.** Rows rejected by `limits.*` bounds or server row validation are dropped and counted via `rejected_rows` unless `quarantine.enabled: true` is set to write permanent failures to `quarantine.table` (best-effort within `quarantine.timeout`).
- **Storage Write API quotas and `write.stream_pool_size`.** `write.stream_pool_size` (`1..16`, default `1`) opens `N` default-stream writers per destination signal table (`otel_spans`, `otel_logs`, `otel_metrics`), plus a separate client and stream for `quarantine.table` when quarantine is enabled. Higher stream pool counts and multi-signal pipelines multiply concurrent `AppendRows` streams and connections against BigQuery Storage Write API project quotas. When `write.enable_multiplexing` is `false` and `write.stream_pool_size > 1`, `write.connection_pool_size` must be at least `write.stream_pool_size`.
- **Row and append request size limits.** Storage Write API enforces a `10 MB` (`10,000,000`-byte) `AppendRows` request limit. Validation requires `write.max_request_bytes` (default `8388608` / `8 MiB`) to remain below `10 MB`, `write.max_row_bytes <= write.max_request_bytes`, and `write.max_inflight_bytes >= write.max_request_bytes`. Individual serialized rows exceeding `write.max_row_bytes` are rejected; enable `offload.enabled: true` for large prompt or log payloads.
- **Control-plane IAM for `auto_create` vs. steady-state least privilege.** Steady-state exporting with `auto_create.*` disabled needs only read metadata (`bigquery.datasets.get`, `bigquery.tables.get`, read scope) and `bigquery.tables.updateData`. Enabling `auto_create.dataset`, `auto_create.tables`, `auto_create.companion_views`, or `auto_create.search_indexes` upgrades the metadata scope to full BigQuery and requires creation/update/index/job IAM (`bigquery.datasets.create`, `bigquery.tables.create`, `bigquery.tables.update`, `bigquery.tables.createIndex`, `bigquery.jobs.create`).
- **Loopback guard on `endpoint.insecure` and `endpoint.without_authentication`.** Validation rejects `endpoint.insecure: true` and `endpoint.without_authentication: true` unless `endpoint.url` is set and resolves to a loopback address, and rejects combining `endpoint.without_authentication: true` with `auto_create.dataset`, `auto_create.tables`, or `auto_create.search_indexes`.
- **Cost drivers.** Primary cost drivers are Storage Write API ingestion bytes, BigQuery table and search-index storage, Cloud Storage operations/storage when `offload.enabled` is on, and unpruned scans missing partition filters (`start_time` on `otel_spans`, `timestamp` on `otel_logs` and `otel_metrics`, `ingest_time` on `otel_quarantine`). See the [cost estimation guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.3.0/docs/cost-estimation.md).
- **Redaction is off by default.** Client-side PII/secret redaction (`redaction.enabled`) defaults to `false`; enable `redaction.enabled: true` before exporting unscreened prompts, secrets, or sensitive attributes.

## Feature gates

This component registers no component-specific feature gates.

Queue batching and persistent-queue behavior are governed by OpenTelemetry Collector core (`pkg.exporterhelper.queueBatchEnabled`) rather than an exporter-owned feature gate: `metadata.NewDefaultSendingQueueConfig()` defaults `sending_queue.num_consumers` to `8` (the Storage Write API default-stream in-flight window) and sets `sending_queue.batch` to `configoptional.Default(...)`, keeping batching disabled by default even when `pkg.exporterhelper.queueBatchEnabled` is enabled unless `sending_queue.batch` is explicitly configured.
````

### cmd/otelcontribcol/builder-config.yaml

`docs/new-components.md` line 219 says to add the component to this file.
Insert it between lines 78 and 79:

```diff
   - gomod: github.com/open-telemetry/opentelemetry-collector-contrib/exporter/azuremonitorexporter v0.167.0
+  - gomod: github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter v0.167.0
   - gomod: github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bmchelixexporter v0.167.0
```

The neighbouring entries carry v0.167.0 at the pinned commit, matching the
`contrib-base` module set in `versions.yaml` at that commit (`v0.167.0`,
line 13; `stable-base` is at `v1.6.0`, line 6). Use the
version that the neighbouring entries carry at filing time. Then run
`make generate` and `make genotelcontribcol` (`docs/new-components.md` lines
220-222), plus `make gendistributions` (which updates
`reports/distributions/contrib.yaml`), and check that
`cmd/otelcontribcol/components.go` imports the component and
`reports/distributions/contrib.yaml` includes `- bigquery`: checkdoc and
checkmetadata read `components.go` (`COMP_REL_PATH`, Makefile:12).

### Testing harness

`docs/new-components.md` (lines 145-153) says that every component in the
distribution must be in the builder config and in the respective testing
harnesses, and that a component which cannot be tested within that framework
must increase the non-testable components number, with a comment in the pull
request.

While `exporter/bigqueryexporter` would otherwise require a live BigQuery
destination, [contrib-testbed-staging.md](contrib-testbed-staging.md) implements
the hermetic `bigQueryDataReceiver` Storage Write API gRPC server in
`testbed/datareceivers/bigquerydatareceiver/` (configured with
`endpoint.insecure: true`, `endpoint.without_authentication: true`, and
`auto_create.dataset: false` / `auto_create.tables: false` so REST metadata
calls are skipped). Therefore, PR 3 takes the **testbed harness route**: wire
`exporter/bigqueryexporter` into `cmd/oteltestbedcol/builder-config.yaml` (via
`make genoteltestbedcol` / `make oteltestbedcol`) and run the standard testbed
scenarios rather than incrementing the non-testable components counter.

> **Live checkout update (`v0.0.2`):** On current `opentelemetry-collector-contrib`
> `main`, `cmd/otelcontribcol/components_test.go` no longer exists —
> `cmd/otelcontribcol/.gitignore` ignores all generated files. Distribution
> membership is now managed by `make gendistributions`, which writes
> `reports/distributions/contrib.yaml`. After adding `distributions: [contrib]`
> to `metadata.yaml`, run:
> ```bash
> make gendistributions   # adds `- bigquery` under exporters: in reports/distributions/contrib.yaml
> make genotelcontribcol  # regenerates cmd/otelcontribcol/components.go from the builder config
> ```
> The PR 3 file list should include `reports/distributions/contrib.yaml` (+1
> line under `exporters:`).

### Changelog entry

```yaml
change_type: enhancement
component: exporter/bigquery
note: Promote the BigQuery exporter to alpha stability for traces, logs, and metrics.
issues: [<donation-issue>]
subtext: |
  The component metadata now lists the contrib distribution. The exporter is part
  of otelcol-contrib once the releases repository adds it to the distribution manifest.
change_logs: [user]
```

The `chloggen validate` result in
[contrib-pr-staging.md](contrib-pr-staging.md#changelog-entry) applies here
too: in an author-reported scratch run (2026-10-25, outside CI), all three
entries passed together once `exporter/bigquery` was in the components list and
the issue number was filled in.

### Gates

Rerun the twenty gates of
[contrib-pr-staging.md](contrib-pr-staging.md#historical-20-gate-pre-release-dry-run-table)
(the Makefile targets in [`#gates`](contrib-pr-staging.md#gates) plus
`generate-chloggen-components`, `gendistributions`, `lint`, and `go test -race`),
including `make generate`, `make gendistributions`, and `make genotelcontribcol`
after the builder config change.

## The opentelemetry-collector-releases pull request

`docs/new-components.md` line 225 allows this pull request once the component
has reached `Alpha` stability. Lines 236-238 say a merged component must be
added to the contrib release `manifest.yaml` to be part of the distributed
binaries and images.

The manifest was read at releases commit
[`8d961f25bcc4626a4e5e86eb0b516154f000684d`](https://github.com/open-telemetry/opentelemetry-collector-releases/blob/8d961f25bcc4626a4e5e86eb0b516154f000684d/distributions/otelcol-contrib/manifest.yaml)
(2026-11-30). There, the distribution version is 0.166.0 (line 5), and the
contrib modules are at v0.166.0. In
`distributions/otelcol-contrib/manifest.yaml`, insert the component between
lines 65 and 66:

```diff
   - gomod: github.com/open-telemetry/opentelemetry-collector-contrib/exporter/azuremonitorexporter v0.166.0
+  - gomod: github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter <first-contrib-release-with-alpha>
   - gomod: github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bmchelixexporter v0.166.0
```

Replace `<first-contrib-release-with-alpha>` with the version that the other
contrib entries carry at filing time. It must be a contrib release that
includes pull request 3. Only the manifest was read; check the releases
repository for other files to change at filing time.

## After the component ships

`docs/new-components.md` (lines 226-228) asks for an entry in the
OpenTelemetry registry once the component is in the executable. That is a
pull request to opentelemetry.io and a human step; see
[outreach-and-governance.md](outreach-and-governance.md).

## How this staging was verified

In a standalone checkout of this repository, `go test ./tools/internal/contribcheck/...`
checks the fenced-file layout and `metadata.yaml` stability transitions in this
document (`TestMdatagen` skips unless `CONTRIBCHECK_MDATAGEN` is set, and the
fenced wrapper templates are not compiled by the root module).

As **author-reported** observations from an external scratch directory on
2026-10-25 (not reproduced by a standalone `go test ./...` run in this
repository), the pull request 3 tree (the pull request 1 and 2 files, then the
two files above) went through the same manual scratch run as the other trees,
described in
[contrib-pr-staging.md](contrib-pr-staging.md#how-this-staging-was-verified):
mdatagen v0.164.0 wrote `component.StabilityLevelAlpha` for traces, logs, and
metrics into `internal/metadata/generated_status.go` and left the staged README
unchanged; `go vet` and `go test -race` passed in that scratch module (reporting
100% statement coverage of the staged component package, including
`TestComponentLifecycle`); and the negative probes listed there ran on that
scratch tree. In that initial 2026-10-25 scratch check no
`opentelemetry-collector-contrib` or `opentelemetry-collector-releases` gate was
run, and `opentelemetry-collector-releases` remains unverified until PR 3 merges
and enters a contrib release.

> **Note (historical pre-`v0.1.0` dry-run record):** Subsequent author-reported
> pre-`v0.1.0` dry-runs in live `opentelemetry-collector-contrib` checkouts
> (`v0.0.2` at `77dcaea05770` and `v0.0.3` at `96567c08`, outside CI; see
> [contrib-pr-staging.md](contrib-pr-staging.md#historical-20-gate-pre-release-dry-run-table))
> exercised the contrib Makefile and lint targets ahead of the repeatable
> `v0.1.0` / `v0.2.0` CI verification tracked in
> [#36](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/36).

## Evidence-Driven Upstream Graduation (`development` -> `alpha` -> `beta` -> `stable`)

Upstream `opentelemetry-collector-contrib` stability progression follows
OpenTelemetry's
[`component-stability.md`](https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md)
and Collector Maintainer consensus rather than conference dates, fixed release
numbers, or automatic calendar windows. Product packaging milestones (such as
proposing standalone `otelcol-google` component intake once
`exporter/bigqueryexporter` reaches `alpha` in `opentelemetry-collector-contrib`,
subject to that distribution's maintainer review, or using a time-boxed custom
collector distribution bridge if needed ahead of product events) are decoupled
from upstream `beta` and `stable` labels.

### Stage 1: `development` -> `alpha` (PRs 1–3)

- **Shipped pre-release baselines (`development`)**: `v0.0.1` (2026-11-03), `v0.0.2` (2026-11-05, `go 1.26.0` alignment), `v0.0.3` (2026-11-05, operator runbooks, cross-OS CI, and `testbed` staging), and `v0.1.0` (2026-11-09, pre-cutover `v0alpha2` library release).
- **Pre-donation external usage (`docs/new-components.md`)**: Prior component usage outside `opentelemetry-collector-contrib` (via custom OCB builds or standalone library deployments) recorded in the [evidence log](#adopter-and-production-exposure-evidence-log-42) before filing the donation issue.
- **Alpha exit criteria**: Tagged `v0.2.0` donation baseline ([#32](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/32)) with clean `govulncheck` ([#33](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/33)), deterministic load testbench ([#34](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/34)), passing live BigQuery integration ([#35](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/35)), contrib gates verified against `v0.2.0` ([#36](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/36)), hermetic `testbed` harness wired ([#37](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/37)), verified self-telemetry documentation ([#38](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/38)), and at least three active OpenTelemetry-member codeowners including a cross-company Collector sponsor ([#23](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/23)).

### Stage 2: `alpha` -> `beta` (Evidence-Gated)

Promotion from `alpha` to `beta` is requested only after real production exposure and documentation readiness are demonstrated:

- **Production exposure ([#42](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/42))**: Documented real-world deployments across `otelcol-contrib`, custom OCB builds, or standalone collector distributions recorded in the evidence log below, plus sustained responsive codeowner triage on issues and pull requests.
- **Configuration & documentation readiness**: Complete configuration surface inventory and deprecation policy ([#41](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/41)), known limitations/misuse, GCP deployment guidance, and Collector feature-gate documentation ([#43](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/43)), and the frozen `v1.0.0` table-schema compatibility policy shipped in `v0.2.0` ([#40](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/40)).
- **Measured performance baseline**: Single-collector measurements in [`docs/benchmarks/v0.1.0-performance-envelope.md`](../benchmarks/v0.1.0-performance-envelope.md) establish `10,404` spans/s, `9,594` logs/s, and `9,185` metric points/s against the live BigQuery Storage Write API (`86.8 MiB` peak RSS, `0` goroutine leaks) and `27,896` spans/s, `28,983` logs/s, and `23,544` metric points/s against `bqfake` (`stream_pool_size=4`); higher multi-stream figures are horizontal scale targets rather than single-instance baselines.

### Stage 3: `beta` -> `stable`

Earned through long-term configuration and semantic backwards compatibility,
sustained multi-company codeowner stewardship, continuous end-to-end regression
coverage, clean vulnerability/supply-chain posture, and Collector Maintainer
consensus under `component-stability.md`.

### Adopter and Production Exposure Evidence Log ([#42](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/42))

Record both **pre-donation external usage** outside
`opentelemetry-collector-contrib` (custom OCB or standalone library deployments
satisfying `docs/new-components.md` before filing the donation issue) and
**`alpha`-phase production exposure** (required under
[#42](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/42) before
requesting `beta` promotion). Submit new reports using
[`.github/ISSUE_TEMPLATE/alpha_exposure_report.yml`](../../.github/ISSUE_TEMPLATE/alpha_exposure_report.yml):

| Date | Deployment Mode | Collector / Library Version | Workload & Signals | BigQuery Region & Partitioning | Link |
| --- | --- | --- | --- | --- | --- |
| `2026-10-25` | Standalone Go library (`cmd/bq-otel-testbench`) & historical pre-`v0.1.0` custom OCB (`oteltestbedcol`, pre-donation) | `v0.1.0` candidate (pre-tag baseline) | 4-profile `cmd/bq-otel-testbench` live BigQuery suite (`10,404` spans/s, `9,594` logs/s, `9,185` metric pts/s; `86.8 MiB` RSS; `0` data loss); `2026-11-08` historical pre-`v0.1.0` `USE_LOCAL_REPLACE=1` custom OCB `oteltestbedcol` loopback mock suite (`~9.9k` items/s, `133–134 MiB` RAM Max) | `US` multi-region (`HOUR` trace / `DAY` log & metric partitioning + clustering) & loopback mock receiver/backend | [`v0.1.0-performance-envelope.md`](../benchmarks/v0.1.0-performance-envelope.md) & [`contrib-testbed-staging.md`](contrib-testbed-staging.md) |
| `2026-11-09` | Standalone Go library & custom OCB collector distribution (`example/otelcol-builder.yaml`, pre-donation) | `v0.1.0` candidate (`main` pre-tag verification) | 12-suite `-tags=integration` live BigQuery + GCS verification (Storage Write API `_default` stream, DLQ/quarantine replay with regional `Location` resolution, Dataform/Looker/Grafana SQL parity, 279-span / 9-trace 16-hop `tvf_gen_ai_agent_trajectory` `~1.2s–1.35s` across `9` stages in commit `3120079` vs `< 15s` / `< 100`-stage SLO bound) & `ci.yml` `collector-example` OCB build/validate check | `US` & `EU` multi-regions (`HOUR` trace / `DAY` log & metric partitioning + clustering + `require_partition_filter`) | [`live-integration.yml`](../../.github/workflows/live-integration.yml) & [`ci.yml`](../../.github/workflows/ci.yml) |
| _Ongoing (`alpha`)_ | _Upstream `otelcol-contrib` or custom OCB adopter deployments (`alpha`)_ | _`v0.2.0`+ / `otelcol-contrib`_ | _Production `traces`, `logs`, and `metrics` workloads (`>= 1` release cycle; issue template + alpha milestone tracking)_ | _Reporter-specified BigQuery region & partitioning_ | [`alpha_exposure_report.yml`](../../.github/ISSUE_TEMPLATE/alpha_exposure_report.yml) & [#23](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/23) |
