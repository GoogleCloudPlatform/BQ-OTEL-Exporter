# Configuration inventory

This page lists every configuration key the BigQuery exporter accepts, with
its Go type, the default that `createDefaultConfig()` assigns, the release
that introduced it, and its stability class. It implements the inventory
expected under the Collector's
[beta-tier component stability rules](https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md#beta)
for a pre-`v1.0.0` component, and
`config_inventory_test.go` keeps it honest:
the key set, types and defaults below are compared with the `Config` struct
and its defaults on every test run, and a key cannot leave `Config` without a
deprecation entry and a section in [`docs/migration.md`](migration.md).

The exporter declares **122 keys**: 105 stable and **17 experimental**. Keys
added after `v0.0.1` record the release that introduced them; the per-key
history before tagging is in `git log -S` over `config.go`.

## Reading the table

- **Key** is the dotted path under the `bigquery` exporter block, so
  `write.stream_pool_size` is

  ```yaml
  exporters:
    bigquery:
      write:
        stream_pool_size: 4
  ```

- **Type** is the Go type of the field. Durations accept Go duration strings
  (`10s`, `2m`); `configopaque.String` is a string that the collector masks
  when it prints the configuration.
- **Default** is the value when the key is absent. `unset` is a nil map or
  slice (no entries); `""` is the empty string, which for most keys means
  "not configured". `see notes` marks a block whose keys and defaults belong
  to an upstream Collector package.
- **Since** is the first tagged release that accepted the key.
- **Stability** is one of:
  - `stable`: the key keeps its meaning and its default within the `v1.x` line;
    keys are never silently broken or removed (changes are additive or
    deprecate-first, with breaking Go struct-field removals deferred to a new
    major version `v2.0.0`). A YAML rename or removal goes through the
    deprecation mechanism described in
    [`docs/migration.md`](migration.md#configuration-keys): the old key keeps
    working with a startup `WARN` for at least one more release and is
    removed no earlier than two releases and six months later.
  - `experimental`: a tuning knob or recently introduced opt-in feature whose
    default, bounds, or output format may change in any release (recorded in
    `CHANGELOG.md`) until it graduates to `stable`; its name still follows the
    deprecation path above (`N+2` releases and six months) if it is renamed or
    removed. Exactly 17 keys remain `experimental` at `v1.0.0`:
    the six `write.backpressure.*` AIMD backpressure keys (retained so their
    defaults and bounds can continue to be tuned against real Storage Write API
    congestion telemetry alongside the `development`-stability AIMD
    self-telemetry instruments in `metadata.yaml` —
    `exporter_bigquery_backpressure_events`,
    `exporter_bigquery_backpressure_level`, and
    `exporter_bigquery_effective_request_bytes`), plus the 11 `v0.5.0` opt-in
    keys that require real-world `v0.5.0`/`v1.0.0` production bake before
    graduating to `stable` (`limits.on_oversize`, `redaction.hmac_key`,
    `redaction.hmac_key_id`, `redaction.pseudonymize_keys`,
    `redaction.parse_json_strings`, `redaction.max_json_parse_bytes`,
    `redaction.max_json_parse_depth`, `routing.from_resource_attribute`,
    `routing.allowed_destinations`, `routing.max_destinations`, and
    `routing.idle_ttl`). All 17 key names remain locked under the `N+2` release
    and six months deprecation protection in
    [`docs/migration.md`](migration.md#configuration-keys); additive keys
    introduced after `v1.0.0` may also start as `experimental`.

## Keys

| Key | Type | Default | Since | Stability | Notes |
| --- | --- | --- | --- | --- | --- |
| `timeout` | `time.Duration` | `5s` | v0.0.1 | stable | Upstream `exporterhelper` timeout for every startup and export attempt; must be positive. |
| `sending_queue` | `configoptional.Optional[queuebatch.Config]` | `see notes` | v0.0.1 | stable | Upstream `exporterhelper` queue; enabled with upstream defaults except `num_consumers`, which this exporter sets to `8` to match `write.max_inflight_requests`. |
| `retry_on_failure` | `configretry.BackOffConfig` | `see notes` | v0.0.1 | stable | Upstream `configretry` backoff; enabled with upstream defaults except `max_elapsed_time`, which this exporter sets to `900s` (15m) so a ten-minute outage does not expire queued data. |
| `project` | `string` | `""` | v0.0.1 | stable | Required. Google Cloud project that owns the destination dataset. |
| `dataset` | `string` | `""` | v0.0.1 | stable | Required. Destination dataset ID (letters, digits, underscores). |
| `location` | `string` | `""` | v0.0.1 | stable | Dataset location; used when `auto_create.dataset` creates the dataset, and as a DDL job location fallback for the static dataset when dataset metadata is unreadable and neither table creation nor table metadata yields a location (never applied to dynamically routed foreign datasets, except when `auto_create.dataset` loses a creation race and dataset metadata remains unreadable). |
| `kms_key_name` | `string` | `""` | v0.0.1 | stable | Default Cloud KMS key (`projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}`) for auto-created datasets and tables. |
| `labels` | `map[string]string` | `unset` | v0.0.1 | stable | Default resource labels for auto-created datasets, tables and views; up to 60 custom table labels after merging per-table labels (BigQuery's 64-label limit minus 4 reserved `otel_schema_*` labels). |
| `user_agent` | `string` | `""` | v0.4.0 | stable | Optional RFC 9110 product/comment suffix (up to 128 printable ASCII bytes, no CR/LF/NUL/control characters or leading/trailing whitespace) appended after `otel-bigqueryexporter[/<version>]` in outbound Storage Write, BigQuery REST, and GCS offload `User-Agent` headers and `AppendRowsRequest.trace_id` values. |
| `traces.table` | `string` | `"otel_spans"` | v0.0.1 | stable | Spans table ID in the dataset. |
| `traces.partition_granularity` | `string` | `"HOUR"` | v0.2.0 | stable | Creation-time partitioning granularity for the auto-created spans table (`HOUR` or `DAY`). Existing tables are never repartitioned in place. |
| `traces.clustering` | `[]string` | `unset` | v0.2.0 | stable | Optional 1–4 clustering columns for the auto-created spans table, bounded to the `otel_spans_dedup` `PARTITION BY` window (`service_name`, `trace_id`, `span_id`, `name`); defaults to `[service_name, trace_id, name]`. |
| `traces.partition_expiration_days` | `int` | `0` | v0.0.1 | stable | Partition expiry for the auto-created spans table; `0` keeps partitions forever. |
| `traces.require_partition_filter` | `bool` | `false` | v0.0.1 | stable | Sets `require_partition_filter` on the auto-created spans table; see `auto_create.allow_unprunable_views`. |
| `traces.kms_key_name` | `string` | `""` | v0.0.1 | stable | Per-table KMS key overriding the top-level `kms_key_name`. |
| `traces.labels` | `map[string]string` | `unset` | v0.0.1 | stable | Per-table labels merged over the top-level `labels`. |
| `traces.max_staleness` | `string` | `""` | v0.0.1 | stable | `max_staleness` option for the auto-created spans table, as a duration between `1s` and `168h`. |
| `traces.search_index.columns` | `[]string` | `unset` | v0.2.0 | stable | Create-only search index column list (or `["ALL COLUMNS"]`) when `auto_create.search_indexes` is enabled; defaults to `[trace_id, span_id]`. |
| `traces.search_index.analyzer` | `string` | `"NO_OP_ANALYZER"` | v0.2.0 | stable | Create-only search index analyzer (`NO_OP_ANALYZER`, `LOG_ANALYZER`, or `PATTERN_ANALYZER`); BigQuery allows one index and one analyzer per base table. |
| `logs.table` | `string` | `"otel_logs"` | v0.0.1 | stable | Logs table ID in the dataset. |
| `logs.partition_granularity` | `string` | `"DAY"` | v0.2.0 | stable | Creation-time partitioning granularity for the auto-created logs table (`DAY` or `HOUR`). Existing tables are never repartitioned in place. |
| `logs.clustering` | `[]string` | `unset` | v0.2.0 | stable | Optional 1–4 clustering columns for the auto-created logs table, bounded to the `otel_logs_dedup` `PARTITION BY` window (`service_name`, `log_name`, `severity_number`, `trace_id`, `span_id`, `insert_id`); defaults to `[service_name, trace_id, severity_number]`. |
| `logs.partition_expiration_days` | `int` | `0` | v0.0.1 | stable | Partition expiry for the auto-created logs table; `0` keeps partitions forever. |
| `logs.require_partition_filter` | `bool` | `false` | v0.0.1 | stable | Sets `require_partition_filter` on the auto-created logs table. |
| `logs.kms_key_name` | `string` | `""` | v0.0.1 | stable | Per-table KMS key overriding the top-level `kms_key_name`. |
| `logs.labels` | `map[string]string` | `unset` | v0.0.1 | stable | Per-table labels merged over the top-level `labels`. |
| `logs.max_staleness` | `string` | `""` | v0.0.1 | stable | `max_staleness` option for the auto-created logs table, as a duration between `1s` and `168h`. |
| `logs.search_index.columns` | `[]string` | `unset` | v0.2.0 | stable | Create-only search index column list (or `["ALL COLUMNS"]`) when `auto_create.search_indexes` is enabled; defaults to `[trace_id, span_id]`. |
| `logs.search_index.analyzer` | `string` | `"NO_OP_ANALYZER"` | v0.2.0 | stable | Create-only search index analyzer (`NO_OP_ANALYZER`, `LOG_ANALYZER`, or `PATTERN_ANALYZER`); BigQuery allows one index and one analyzer per base table. |
| `logs.log_name_attribute` | `string` | `""` | v0.0.1 | stable | Log record attribute that supplies the `log_name` column; falls back to well-known attributes, then the service name, then `default`. |
| `logs.insert_id_attribute` | `string` | `""` | v0.0.1 | stable | Log record attribute that supplies `insert_id`; falls back to well-known attributes, then a synthesized hash when `logs.synthesize_insert_id` is enabled. Values must be unique per record. |
| `logs.synthesize_insert_id` | `bool` | `true` | v0.2.0 | stable | Derives a compact content-hash `insert_id` for log records lacking an upstream `insert_id` attribute; setting `false` emits `NULL` for ID-less logs under the v1 contract and withdraws retry deduplication guarantees for those records. |
| `metrics.table` | `string` | `"otel_metrics"` | v0.0.1 | stable | Metrics table ID in the dataset. |
| `metrics.partition_granularity` | `string` | `"DAY"` | v0.2.0 | stable | Creation-time partitioning granularity for the auto-created metrics table (`DAY` or `HOUR`). Existing tables are never repartitioned in place. |
| `metrics.clustering` | `[]string` | `unset` | v0.2.0 | stable | Optional 1–4 clustering columns for the auto-created metrics table, bounded to the `otel_metrics_dedup` `PARTITION BY` window (`service_name`, `metric_name`, `metric_type`, `point_fingerprint`); defaults to `[service_name, metric_name, metric_type]`. |
| `metrics.partition_expiration_days` | `int` | `0` | v0.0.1 | stable | Partition expiry for the auto-created metrics table; `0` keeps partitions forever. |
| `metrics.require_partition_filter` | `bool` | `false` | v0.0.1 | stable | Sets `require_partition_filter` on the auto-created metrics table. |
| `metrics.kms_key_name` | `string` | `""` | v0.0.1 | stable | Per-table KMS key overriding the top-level `kms_key_name`. |
| `metrics.labels` | `map[string]string` | `unset` | v0.0.1 | stable | Per-table labels merged over the top-level `labels`. |
| `metrics.max_staleness` | `string` | `""` | v0.0.1 | stable | `max_staleness` option for the auto-created metrics table, as a duration between `1s` and `168h`. |
| `metrics.search_index.columns` | `[]string` | `unset` | v0.2.0 | stable | Create-only search index column list (or `["ALL COLUMNS"]`) when `auto_create.search_indexes` is enabled; defaults to `[ALL COLUMNS]`. |
| `metrics.search_index.analyzer` | `string` | `"NO_OP_ANALYZER"` | v0.2.0 | stable | Create-only search index analyzer (`NO_OP_ANALYZER`, `LOG_ANALYZER`, or `PATTERN_ANALYZER`); BigQuery allows one index and one analyzer per base table. |
| `credentials.file` | `string` | `""` | v0.0.1 | stable | Path to a Google credentials JSON file. Accepted `type` values: `service_account`, `authorized_user`, `external_account`, `external_account_authorized_user`, `impersonated_service_account`, or `gdch_service_account`. At most one of `file`, `json` and `impersonate_service_account` may be set; the default is application default credentials. The path must name a regular file of at most 1 MiB. |
| `credentials.json` | `configopaque.String` | `""` | v0.0.1 | stable | Inline credentials JSON (same accepted `type` values as `credentials.file`), masked in configuration dumps. |
| `credentials.impersonate_service_account` | `string` | `""` | v0.0.1 | stable | Target principal for service account impersonation from the ambient credentials. |
| `credentials.impersonate_delegates` | `[]string` | `unset` | v0.0.1 | stable | Delegation chain for impersonation; requires `credentials.impersonate_service_account`. |
| `credentials.quota_project` | `string` | `""` | v0.0.1 | stable | Project billed for API quota when it differs from `project`. |
| `credentials.universe_domain` | `string` | `""` | v0.0.1 | stable | Universe domain override (default `googleapis.com`) for Sovereign Cloud and Trusted Partner Cloud. When unset, any `universe_domain` embedded in `credentials.file` or `credentials.json` is propagated automatically; conflicts with `credentials.universe_domain` or `GOOGLE_CLOUD_UNIVERSE_DOMAIN` fail startup. |
| `credentials.sts_audience` | `string` | `""` | v0.3.0 | stable | Target STS audience sent during token exchange for `gdch_service_account` credentials. Required when using `gdch_service_account` credentials; unused by other credential types, though any non-empty value is still validated. A `gdch_service_account` key needs an ECDSA P-256 `private_key`, an absolute `https://` `token_uri`, and a `ca_cert_path` naming a regular PEM file of at most 1 MiB. A key from application default credentials (any file name, or the gcloud well-known file) or an impersonation source gets the same checks before any token exchange, and its `universe_domain` (`googleapis.com` when omitted) must equal the client universe domain exactly. |
| `endpoint.url` | `string` | `""` | v0.0.1 | stable | Alternate Storage Write API gRPC endpoint (emulator, Private Service Connect, Sovereign Cloud). |
| `endpoint.admin_url` | `string` | `""` | v0.0.1 | stable | Alternate BigQuery REST v2 endpoint for startup metadata checks and DDL. |
| `endpoint.storage_url` | `string` | `""` | v0.3.0 | stable | Alternate Cloud Storage REST API endpoint for oversized payload offloading; accepts either a base host URL (`https://storage.<universe>`), optionally with a path prefix such as a proxy route, or a `/storage/v1` or `/upload/storage/v1` API root (normalized automatically). User info, a query, or a fragment is rejected, and plain `http://` is accepted only for a loopback address. With `endpoint.without_authentication`, offload requests to this endpoint carry no credentials either. |
| `endpoint.insecure` | `bool` | `false` | v0.0.1 | stable | Disables TLS; accepted only for a loopback `endpoint.url`. |
| `endpoint.without_authentication` | `bool` | `false` | v0.0.1 | stable | Sends no credentials; accepted only for a loopback `endpoint.url`. |
| `endpoint.tls` | `configtls.ClientConfig` | `see notes` | v0.4.0 | stable | Upstream `configtls` client TLS settings (custom CA via `ca_file`/`ca_pem`, optional `include_system_ca_certs_pool`, mTLS client certificate/key via `cert_file`/`key_file` or `cert_pem`/`key_pem`, `server_name_override`, `min_version`/`max_version`, `cipher_suites`, `curve_preferences`, `reload_interval` — lazily reloads client cert/key files on handshake so long-lived gRPC connections pick up rotated client certificates on reconnect while the CA pool stays static after startup — and `insecure_skip_verify`) applied to Storage Write gRPC, BigQuery REST metadata, and HTTPS GCS offload connections (OAuth2 token endpoints retain system trust roots). TLS 1.2 is enforced as a minimum floor across all three planes: `min_version` values below `"1.2"` are clamped to TLS 1.2, `"1.3"` is preserved, and `max_version` below `"1.2"` is rejected at startup. Defaults to system trust roots when unset; an explicit `endpoint.tls` client certificate takes precedence over ambient `GOOGLE_API_USE_CLIENT_CERTIFICATE`, whereas omitting a client certificate preserves it. Setting `insecure: true` under `endpoint.tls` disables TLS on Storage Write only (matching `endpoint.insecure`; `endpoint.admin_url` and `endpoint.storage_url` follow their own `http://`/`https://` URL schemes) and is accepted only for loopback endpoints (`endpoint.url`, plus loopback `endpoint.admin_url` and `endpoint.storage_url` when set); `insecure_skip_verify: true` requires a loopback `endpoint.url`, requires a loopback `endpoint.admin_url` or `endpoint.without_authentication`, requires a loopback `endpoint.storage_url` when `offload.enabled` is set (and loopback `endpoint.storage_url` whenever set), and rejects `ca_file`/`ca_pem`. Combining `endpoint.insecure` or `insecure: true` under `endpoint.tls` with explicit TLS settings is rejected. When `server_name_override` is set, or when a private-only CA (`ca_file`/`ca_pem` without `include_system_ca_certs_pool: true`) is combined with any endpoint override, every active plane must also override its endpoint (`endpoint.url`, `endpoint.admin_url` unless `endpoint.without_authentication`, and `endpoint.storage_url` when `offload.enabled` is set); a private-only CA with no endpoint overrides applies to the default public endpoints, and setting `include_system_ca_certs_pool: true` adds the custom CA alongside system roots on non-overridden planes as well. |
| `auto_create.dataset` | `bool` | `false` | v0.0.1 | stable | Creates the dataset at startup if absent. |
| `auto_create.tables` | `bool` | `false` | v0.0.1 | stable | Creates the signal tables and their `_dedup` views at startup if absent. |
| `auto_create.companion_views` | `bool` | `false` | v0.0.1 | stable | Creates and reconciles the companion views (`v_gen_ai_*`, `v_mcp_*`, `otel_spans_as_allspans`, `otel_logs_as_alllogs`); requires `auto_create.tables`. |
| `auto_create.allow_unprunable_views` | `bool` | `false` | v0.0.1 | stable | Also creates the cross-signal views that cannot be partition-pruned when the spans table requires a partition filter; otherwise they are skipped with a warning. |
| `auto_create.search_indexes` | `bool` | `false` | v0.0.1 | stable | Runs `CREATE SEARCH INDEX IF NOT EXISTS` on the signal tables; requires `auto_create.tables` and `bigquery.jobs.create`. |
| `auto_create.companion_tvfs` | `bool` | `false` | v0.3.0 | stable | Creates and reconciles the bounded-window companion TVFs (`tvf_gen_ai_logs`, `tvf_gen_ai_metric_exemplars`, `tvf_gen_ai_agent_trajectory`) via `CREATE OR REPLACE TABLE FUNCTION` when their prerequisite views exist (`otel_logs_dedup` and `otel_spans_dedup` for `tvf_gen_ai_logs`, `v_gen_ai_metrics` and `otel_spans_dedup` for `tvf_gen_ai_metric_exemplars`, and `v_gen_ai_spans` for `tvf_gen_ai_agent_trajectory`, so the trajectory and metric-exemplar TVFs need `auto_create.companion_views` or pre-created `v_gen_ai_spans` / `v_gen_ai_metrics`); skips DDL when an existing routine already matches and retries transient concurrent conflicts; requires `auto_create.tables`, `bigquery.jobs.create`, `bigquery.routines.create`, and `bigquery.routines.update` (plus `bigquery.routines.get` to skip no-op DDL). |
| `write.max_request_bytes` | `int` | `8388608` | v0.0.1 | stable | Serialized-request size at which a batch is split before `AppendRows` (8 MiB); must stay below the API's 10 MB limit. |
| `write.max_row_bytes` | `int` | `1048576` | v0.0.1 | stable | Largest serialized row accepted (1 MiB); larger rows are rejected and, if enabled, quarantined. |
| `write.max_inflight_requests` | `int` | `8` | v0.0.1 | stable | Upper bound on concurrent unacknowledged `AppendRows` requests per stream. |
| `write.max_inflight_bytes` | `int` | `67108864` | v0.0.1 | stable | Upper bound on bytes held by unacknowledged requests (64 MiB). |
| `write.stream_pool_size` | `int` | `1` | v0.0.1 | stable | Number of default-stream writers per table, `1` to `16`; above `1` each writer gets its own connection. |
| `write.enable_multiplexing` | `bool` | `true` | v0.0.1 | stable | Shares gRPC connections across default streams when `write.stream_pool_size` is `1`. Ignored by routed destination clients when `routing.from_resource_attribute` is set (each active destination owns dedicated simplex clients). The quarantine writer has its own single-stream client and follows this setting whatever `write.stream_pool_size` is. |
| `write.connection_pool_size` | `int` | `4` | v0.0.1 | stable | gRPC connection pool size for the static Storage Write client; raised to `write.stream_pool_size` when that is larger. When `routing.from_resource_attribute` is set, this setting is ignored and each active destination opens one single-connection client per stream slot (up to `routing.max_destinations * max(1, write.stream_pool_size)` connections per signal, default `64`). The quarantine writer's own client always uses a pool of `1`. |
| `write.compression` | `string` | `""` | v0.0.1 | stable | gRPC compressor for `AppendRows`: empty (none) or `gzip`. |
| `write.keepalive.time` | `time.Duration` | `0s` | v0.0.1 | stable | Idle time before the client sends a keepalive ping; `0s` leaves the gRPC default. |
| `write.keepalive.timeout` | `time.Duration` | `0s` | v0.0.1 | stable | Time to wait for a keepalive ack; `0s` leaves the gRPC default. |
| `write.keepalive.permit_without_stream` | `bool` | `false` | v0.0.1 | stable | Sends keepalive pings even with no active RPC. |
| `write.backpressure.enabled` | `bool` | `false` | v0.0.1 | experimental | Turns on adaptive (AIMD) request sizing and in-flight concurrency control under Storage Write API congestion. |
| `write.backpressure.min_request_bytes` | `int` | `1048576` | v0.0.1 | experimental | AIMD floor for the effective request size (1 MiB); must be positive and at most `write.max_request_bytes` when enabled. |
| `write.backpressure.min_inflight_requests` | `int` | `1` | v0.0.1 | experimental | AIMD floor for effective in-flight requests; `1` to `write.max_inflight_requests` when enabled. |
| `write.backpressure.decrease_factor` | `float64` | `0.5` | v0.0.1 | experimental | Multiplicative decrease applied on throttle or slow-ack signals; strictly between `0` and `1`. |
| `write.backpressure.recovery_interval` | `time.Duration` | `10s` | v0.0.1 | experimental | Minimum time between additive recovery steps on clean acknowledgements; positive when enabled. |
| `write.backpressure.latency_threshold` | `time.Duration` | `2s` | v0.0.1 | experimental | Acknowledgement latency that counts as a slow ack; `0s` disables latency-based decrease. |
| `limits.max_attribute_count` | `int` | `1024` | v0.0.1 | stable | Maximum attributes per bag (record, `resource`, `instrumentation_scope`, `metric_metadata`, event, link, or `exemplars.filtered_attributes`); exceeding it rejects the record with `ATTRIBUTE_COUNT`. |
| `limits.max_event_count` | `int` | `1024` | v0.0.1 | stable | Maximum span `events` per span or `exemplars` per metric data point; exceeding it rejects the record with `EVENT_COUNT`. |
| `limits.max_link_count` | `int` | `1024` | v0.0.1 | stable | Maximum span `links` per span; exceeding it rejects the span with `LINK_COUNT`. |
| `limits.max_nesting_depth` | `int` | `16` | v0.0.1 | stable | Maximum depth of nested attribute values. |
| `limits.max_collection_size` | `int` | `4096` | v0.0.1 | stable | Maximum entries in a nested map or slice (attributes or structured log body), or in repeated metric histogram (`explicit_bounds`, `bucket_counts`, where a well-formed explicit histogram accepts up to `max_collection_size - 1` bounds), exponential histogram (`exp_positive.bucket_counts`, `exp_negative.bucket_counts`), and summary (`summary_quantiles`) slices. |
| `limits.max_attribute_key_bytes` | `int` | `1024` | v0.0.1 | stable | Longest attribute key accepted, in bytes. |
| `limits.max_value_bytes` | `int` | `262144` | v0.0.1 | stable | Longest string or bytes value (256 KiB) in attributes, log bodies, top-level span `name`, `status.message`, and `events.name`, or metric `metric_name`, `metric_description`, and `metric_unit`; attribute and log body bounds apply after any eligible payload offload, while top-level span and metric strings are always checked inline. |
| `limits.on_oversize` | `string` | `"reject"` | v0.5.0 | experimental | Action when a string or bytes value exceeds `limits.max_value_bytes` after any eligible payload offload: `"reject"` (default, keeps the `v1.0.0` table contract and rejects oversized records with `VALUE_SIZE`) or `"truncate"` (selects the additive `v1.1.0` contract with `is_truncated BOOL`, trims oversized strings at UTF-8 rune boundaries and bytes at `limits.max_value_bytes`, and marks affected rows `is_truncated = true`; structural count/depth limits and required contract fields still reject). |
| `quarantine.enabled` | `bool` | `false` | v0.0.1 | stable | Writes permanently rejected records to the dead-letter table instead of only counting them. |
| `quarantine.table` | `string` | `"otel_quarantine"` | v0.0.1 | stable | Quarantine table ID in the dataset; must be non-empty when enabled. |
| `quarantine.partition_expiration_days` | `int` | `30` | v0.0.1 | stable | Partition expiry for the auto-created quarantine table. |
| `quarantine.require_partition_filter` | `bool` | `false` | v0.0.1 | stable | Sets `require_partition_filter` on the auto-created quarantine table. |
| `quarantine.kms_key_name` | `string` | `""` | v0.0.1 | stable | Per-table KMS key overriding the top-level `kms_key_name`. |
| `quarantine.labels` | `map[string]string` | `unset` | v0.0.1 | stable | Per-table labels merged over the top-level `labels`. |
| `quarantine.max_staleness` | `string` | `""` | v0.0.1 | stable | `max_staleness` option for the auto-created quarantine table, as a duration between `1s` and `168h`. |
| `quarantine.metadata_only` | `bool` | `false` | v0.0.1 | stable | Omits `raw_payload`, `raw_attributes` and `payload_ref` from quarantine rows. |
| `quarantine.max_raw_payload_bytes` | `int` | `8388608` | v0.0.1 | stable | Longest `raw_payload` written to a quarantine row (8 MiB); positive when enabled. |
| `quarantine.timeout` | `time.Duration` | `5s` | v0.0.1 | stable | Bound on each best-effort quarantine append; positive when enabled. |
| `offload.enabled` | `bool` | `false` | v0.0.1 | stable | Offloads oversized span and log values and quarantine payloads to Cloud Storage, recording `ObjectRef`s in BigQuery. |
| `offload.bucket` | `string` | `""` | v0.0.1 | stable | Destination bucket name without `gs://`; required when enabled. |
| `offload.prefix` | `string` | `"otel-offload"` | v0.0.1 | stable | Object key prefix within the bucket; empty selects `"otel-offload"`, `"/"` writes at the bucket root, and leading/trailing slashes are trimmed. Validated when `offload.enabled` is true: allows ordinary interior ASCII spaces and rejects control characters, non-ASCII-space whitespace, URI schemes, `\`, `?`, `#`, `%`, slash-only multi-slash values (`"//"`), empty interior segments (`"a//b"`), whitespace-only segments, and `.`/`..` segments. |
| `offload.authorizer` | `string` | `""` | v0.0.1 | stable | BigQuery connection resource recorded in `ObjectRef.authorizer`; validated when `offload.enabled` is true to reject ASCII control characters. |
| `offload.kms_key_name` | `string` | `""` | v0.4.0 | stable | Cloud KMS key (`projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}`) sent as `kmsKeyName` on newly uploaded GCS payload offload objects; independent of top-level `kms_key_name`. Must reside in the bucket's location (`locations/global` is rejected), and the bucket project's Cloud Storage service agent (`service-<PROJECT_NUMBER>@gs-project-accounts.iam.gserviceaccount.com`) must hold `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key. Applies to new writes only: `HTTP 412` content-addressed dedup reuses a matching object from the same UTC day without checking its existing KMS key (enforce uniform encryption via a bucket default KMS key or org policy). |
| `offload.min_bytes` | `int` | `262144` | v0.0.1 | stable | Smallest value offloaded (256 KiB); positive when enabled. |
| `offload.max_object_bytes` | `int` | `67108864` | v0.0.1 | stable | Largest value eligible for offload (64 MiB). |
| `offload.max_concurrency` | `int` | `8` | v0.0.1 | stable | Concurrent uploads within one offload batch; positive when enabled. |
| `offload.cache_size` | `int` | `4096` | v0.0.1 | stable | Entries in the in-memory cache of content-addressed object generations; `0` disables cross-batch caching. |
| `offload.timeout` | `time.Duration` | `10s` | v0.0.1 | stable | Bound on each object upload attempt; positive when enabled. |
| `redaction.enabled` | `bool` | `false` | v0.0.1 | stable | Scrubs sensitive attribute keys and string values before offload, limits, fingerprinting and quarantine. |
| `redaction.blocked_keys` | `[]string` | `unset` | v0.0.1 | stable | Attribute keys (case-insensitive, `*` globs) whose whole value is masked; merged with the built-in list. |
| `redaction.disable_default_keys` | `bool` | `false` | v0.0.1 | stable | Drops the built-in key list so only `redaction.blocked_keys` applies. |
| `redaction.blocked_value_patterns` | `[]string` | `unset` | v0.0.1 | stable | RE2 patterns; every match inside a string value is masked. |
| `redaction.mask_replacement` | `string` | `"[REDACTED]"` | v0.0.1 | stable | Replacement text for masked keys and matches. |
| `redaction.redact_log_body` | `bool` | `false` | v0.0.1 | stable | Also scans string, map and slice log bodies. |
| `redaction.hmac_key` | `configopaque.String` | `""` | v0.5.0 | experimental | Secret key for `redaction.pseudonymize_keys`, required when that list is set: at least 16 bytes, with no NUL bytes and no leading or trailing whitespace, and masked in configuration dumps. Use a printable key stored without a trailing newline, such as the output of `openssl rand -hex 32`. A new key gives every value a new pseudonym, so groups and joins do not span a key change. |
| `redaction.hmac_key_id` | `string` | `""` | v0.5.0 | experimental | Optional key label (1 to 32 ASCII letters, digits, `_` or `-`) written into every pseudonym as `hmac-sha256:<hmac_key_id>:<hex>`, so a key rotation is visible in the data. |
| `redaction.pseudonymize_keys` | `[]string` | `unset` | v0.5.0 | experimental | Attribute keys (case-insensitive, `*` globs) whose whole value is replaced by `hmac-sha256:` and the lowercase hex HMAC-SHA256 of the value under `redaction.hmac_key`, so equal values still group and join. Must not overlap the built-in or configured blocked keys, `logs.insert_id_attribute`, or `logs.log_name_attribute`; a key that a blocked glob also matches is masked. Counted as `match_type=key`. Not idempotent: replay quarantined records through a pipeline with this list unset or empty, since they already hold pseudonyms. |
| `redaction.parse_json_strings` | `bool` | `false` | v0.5.0 | experimental | Parses string values whose trimmed content starts with `{` or `[` and ends with the matching `}` or `]` as bounded JSON and applies `redaction.blocked_keys`, `redaction.pseudonymize_keys`, and `redaction.blocked_value_patterns` inside the decoded tree (including nested JSON strings within the remaining depth budget); oversized, over-depth, or malformed inputs fall back to `redaction.blocked_value_patterns` regex scrubbing on the raw string. |
| `redaction.max_json_parse_bytes` | `int` | `65536` | v0.5.0 | experimental | Maximum raw byte length of a string decoded by `redaction.parse_json_strings` (default 64 KiB, upper bound 1 MiB); `0` uses the default `65536`. Longer strings fall back to `redaction.blocked_value_patterns`. |
| `redaction.max_json_parse_depth` | `int` | `16` | v0.5.0 | experimental | Maximum JSON container nesting depth decoded by `redaction.parse_json_strings` (default `16`, upper bound `64`); `0` uses the default `16`. Deeper inputs fall back to `redaction.blocked_value_patterns`. |
| `routing.from_resource_attribute` | `string` | `""` | v0.5.0 | experimental | Resource attribute key that selects an allowlisted BigQuery destination per `ResourceSpans`/`ResourceLogs`/`ResourceMetrics` group without mixing tenants in a batch; empty disables dynamic routing (`route_mode="static"`). Incompatible with `auto_create.companion_views` and `auto_create.companion_tvfs`. |
| `routing.allowed_destinations` | `[]bigqueryexporter.RoutingDestination` | `unset` | v0.5.0 | experimental | Explicit allowlist of destination entries (`alias`, `project`, `dataset`, and optional per-signal overrides `traces_table`, `logs_table`, `metrics_table` defaulting to `traces.table`, `logs.table`, `metrics.table`) required when `routing.from_resource_attribute` is set; match key is `alias` if set, else `project.dataset`. Wildcards (`*`), duplicate match keys, case-only destination collisions within a signal or across signals (including against `quarantine.table`), and identical resolved `(project, dataset, table)` across signals are rejected; exact identical `(project, dataset, table)` aliases for the same signal share one pooled destination writer. Unmatched records are permanently rejected with `reason="unmatched_route"` and quarantined when `quarantine.enabled` is true. |
| `routing.max_destinations` | `int` | `64` | v0.5.0 | experimental | Per-signal upper bound on concurrently open destination writers in the dynamic routing LRU pool (`1..1024`, default `64`): each active destination owns one dedicated simplex `managedwriter.Client` per stream slot (closed on eviction or shutdown), capping active streams at `max_destinations * write.stream_pool_size` per enabled signal and per-batch destination dispatch concurrency at `min(16, routing.max_destinations)` (setting `1` also serializes destination metadata probes within a batch). |
| `routing.idle_ttl` | `time.Duration` | `15m0s` | v0.5.0 | experimental | Idle expiration window after which an unused dynamic routing destination writer is evicted and closed once in-flight appends finish (default `15m`). |

## Deprecated keys

Keys that have been renamed or removed. Each row corresponds to one entry in
`deprecatedConfigKeys` (`config_deprecation.go`) and one section in
[`docs/migration.md`](migration.md); the old key is accepted, with a startup
`WARN`, until at least the release in the "Earliest removal" column. At the
`v1.0.0` GA freeze, 0 keys are deprecated or eligible for retirement under the
`N+2` release and six months calendar floor.

| Old key | Replacement | Deprecated in | Earliest removal | Migration anchor |
| --- | --- | --- | --- | --- |
| none | | | | |
