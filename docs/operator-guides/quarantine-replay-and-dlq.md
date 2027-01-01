# Quarantine Replay and DLQ Runbook

The `bq-quarantine-replay` CLI reads quarantined rows from the BigQuery
`otel_quarantine` table (or a JSONL/JSON array file export), filters them by
signal, error code, and time window, reconstructs OTLP traces, logs, and
metrics, and writes replayed OTLP JSON envelopes to a file or sends them to an
OTLP/HTTP or OTLP/gRPC receiver.

## Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-input` | string | `-` | Path to quarantine JSONL or JSON array file (`-` for stdin). Both formats stream incrementally (each JSONL line or JSON array element is capped at `64 MiB`); valid prefix records may be delivered, written to `-output` (replacing preexisting non-checkpointed output once the first batch writes), and recorded in `-checkpoint-file` before a later decode, element-size, or trailing-data error aborts the run. |
| `-output` | string | `-` | Path to write replayed OTLP JSONL, writing one JSON envelope line per exported batch when `-batch-size > 1` (`-` for stdout; created with owner-only `0600` file mode and synced on checkpoint advances; without `-checkpoint-file`, non-empty regular single-link non-symlink files without special mode bits (`setuid`/`setgid`/`sticky`) on Linux and Windows stage the first non-empty write in a sibling `.bq-replay-tmp-*` temp file after verifying owner, group, mode, and ACL/SDDL parity (hard-link detection covers Unix `Nlink > 1` and Windows `NumberOfLinks > 1`), then replace the target inode on commit so a failing first write/sync discards the temp file without altering existing bytes while a later succeeding record can still replace the saved output; platforms without staged ACL verification such as macOS/BSD, empty targets, special mode bits, symlinks, hard links, owner/mode/ACL mismatches, read-only/bind-mounted targets, and uncatchable crashes such as `SIGKILL` fall back to or can truncate in place or leave a `.bq-replay-tmp-*` file). |
| `-signal` | string | `""` | Optional comma-separated signal filter (`spans`, `logs`, `metrics`). |
| `-error-code` | string | `""` | Optional comma-separated error_code filter (e.g. `OVERSIZE_ROW,ROW_ERROR`). |
| `-since` | string | `""` | Optional inclusive lower bound on ingest_time (RFC3339; must not be after `-until`, rejected with exit status `2`). |
| `-until` | string | `""` | Optional inclusive upper bound on ingest_time (RFC3339; must not be before `-since`, rejected with exit status `2`). |
| `-fetch-gcs` | bool | `false` | Fetch offloaded `payload_ref` objects from `gs://` when `raw_payload` is empty. |
| `-gcs-max-object-bytes` | int64 | `67108864` (64 MiB) | Maximum GCS object size in bytes fetched by `-fetch-gcs` (must be positive and less than `math.MaxInt64`; needs `-fetch-gcs`). Matches the exporter's default `offload.max_object_bytes`. Exceeding this limit fails non-permanently: when `-checkpoint-file` is set, replay stops without advancing the checkpoint so rerunning with a higher value recovers the record (without `-checkpoint-file`, the record is counted as failed and replay continues). |
| `-gcs-fetch-timeout` | duration | `1m0s` (60s) | Per-object timeout for GCS downloads performed by `-fetch-gcs` (must be positive; needs `-fetch-gcs`). Exceeding this timeout fails non-permanently: when `-checkpoint-file` is set, replay stops without advancing the checkpoint so rerunning with a higher value recovers the record (without `-checkpoint-file`, the record is counted as failed and replay continues). |
| `-dry-run` | bool | `false` | Validate and count matching records without emitting output. |
| `-bq-project` | string | `""` | Read rows straight from BigQuery instead of `-input`: the project that holds `-bq-dataset` and runs the query job. |
| `-bq-dataset` | string | `""` | BigQuery dataset that holds the quarantine table (with `-bq-project`). |
| `-bq-table` | string | `otel_quarantine` | BigQuery quarantine table (with `-bq-project` and `-bq-dataset`). |
| `-bq-location` | string | `""` | BigQuery dataset and query job location (optional; auto-detected from dataset metadata when empty). |
| `-otlp-endpoint` | string | `""` | Send replayed batches to this OTLP receiver instead of `-output`, e.g. `http://localhost:4318` for `-otlp-protocol=http` or `https://collector.example.com:4317` (or bare `host:port`, defaulting to port `4317` over TLS 1.2+) for `-otlp-protocol=grpc`. Plain `http://` with `-otlp-protocol=grpc` is permitted only on loopback hosts (`localhost`, `127.0.0.0/8`, or `::1`), and gRPC targets must not carry URL paths, queries, or fragments. The URL must not contain `user:password@`; send credentials with `-otlp-header`. |
| `-otlp-protocol` | string | `http` | OTLP transport protocol for `-otlp-endpoint`: `http` (binary protobuf over HTTP) or `grpc` (OTLP/gRPC). Needs `-otlp-endpoint` when set explicitly; an explicit empty `-otlp-protocol=""` is rejected with exit status `2`. |
| `-otlp-header` | string (repeatable) | none | Extra HTTP header (or outgoing gRPC metadata entry with `-otlp-protocol=grpc`) for every `-otlp-endpoint` request, as `Name=Value`; repeat the flag for more headers. `${NAME}` or `${env:NAME}` in the value is replaced with that environment variable, which keeps a credential out of the command line; an unset or empty variable is an error. With `-otlp-protocol=grpc`, header names must use ASCII `[0-9a-zA-Z_.-]` (sent as lowercase metadata; gRPC reserved headers, RFC 9113 HTTP/2 connection-specific headers such as `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, and `upgrade`, `-bin` binary headers, and non-ASCII values are rejected at startup). Because a header can carry a credential, headers need an `https://` (or TLS `host:port`) endpoint or a loopback host (`localhost`, `127.0.0.0/8`, or `::1`): `http://` to any other host is rejected, and over loopback `http://` the tool connects only to loopback addresses and uses no proxy. Header values are never printed. |
| `-otlp-ca-file` | string | `""` | PEM bundle of CA certificates that verifies a TLS `-otlp-endpoint` (`https://` or gRPC `host:port`) instead of the system roots. |
| `-otlp-insecure` | bool | `false` | Skip TLS certificate verification for a TLS `-otlp-endpoint`. Accepted only when the endpoint host is loopback (`localhost`, `127.0.0.0/8`, or `::1`); the tool then connects only to loopback addresses and uses no proxy. Cannot be combined with `-otlp-ca-file`. |
| `-otlp-compression` | string | `""` | Compression of `-otlp-endpoint` requests: `gzip` (HTTP `Content-Encoding: gzip` or gRPC `gzip` compressor), or `none` or empty for no compression. |
| `-batch-size` | int | `1` | Maximum contiguous same-signal records (`1`..`10000`) coalesced into one export batch (one OTLP request for `-otlp-endpoint`, or one JSONL envelope line for `-output`). Checkpoints advance monotonically only after a batch is acknowledged; on payload-level permanent rejections (OTLP/HTTP `400` excluding `http: request body too large`, gRPC `InvalidArgument` or `FailedPrecondition`, or `partial_success` with rejected items) or transport/proxy batch-size overflows (OTLP/HTTP `413`, OTel Collector `otlphttp` HTTP `400` `http: request body too large`, gRPC `ResourceExhausted` message-size overflow, or L7 proxy HTTP `413` `Unknown`), multi-record batches recursively binary-bisect to deliver valid siblings while isolating poison-pill records. |
| `-rate-limit` | float64 | `0` | Maximum records admitted per second (`0` means no limit). Uses a token bucket (`1` initial token, `max(1, rate)` burst capacity) as records enter the replay buffer; coalesced `-batch-size` flushes and recursive bisection or transport retries can therefore emit bursty wire requests without consuming extra tokens. |
| `-checkpoint-file` | string | `""` | File that records the run's progress; a rerun with the same file, source, and filters resumes after the last handled record. Existing checkpoint paths must be regular files of at most `64 MiB`; symlinks, directories, FIFOs, and oversized files are refused. |
| `-format` | string | `text` | Summary format: `text` (a line on stderr) or `json` (one JSON object on stdout with the counters of the text summary and, when a started replay or output finish fails, an `error` field; pre-replay setup errors such as input/output open or client auth failures write to stderr and exit 1 without JSON on stdout; needs `-output` set to a file, `-otlp-endpoint`, or `-dry-run`). |
| `-credentials-file` | string | `""` | Path to a Google credentials JSON file (mutually exclusive with `-impersonate-service-account`). |
| `-impersonate-service-account` | string | `""` | Target service account email to impersonate using ambient Application Default Credentials. |
| `-quota-project` | string | `""` | Google Cloud project ID billed for API quota (`X-Goog-User-Project`). |
| `-universe-domain` | string | `""` | Google Cloud universe domain override (defaults to `GOOGLE_CLOUD_UNIVERSE_DOMAIN`, `-credentials-file` `universe_domain`, or `googleapis.com`; set explicitly or via `GOOGLE_CLOUD_UNIVERSE_DOMAIN` for non-default ambient ADC). |
| `-bigquery-endpoint` | string | `""` | Custom BigQuery API endpoint (`https://host[:port][/path]` or loopback `http://127.0.0.1:port`, used with `-bq-project`/`-bq-dataset`). |
| `-storage-endpoint` | string | `""` | Custom Cloud Storage API endpoint (`https://host[:port][/path]` or loopback `http://127.0.0.1:port`, used with `-fetch-gcs`). |

## Workflows

### Inspecting the DLQ

```bash
# Dry-run count of all quarantined rows in the last 24 hours
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -dry-run \
  -since=$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ)
```

### Replaying to a File

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -signal=spans \
  -error-code=OVERSIZE_ROW \
  -output=/tmp/replay.jsonl \
  -rate-limit=100
```

### Replaying to an OTLP Receiver

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -otlp-endpoint=http://localhost:4318 \
  -rate-limit=200 \
  -checkpoint-file=/tmp/replay.ckpt
```

### Replaying to an Authenticated OTLP Receiver

```bash
# OTLP_TOKEN is read from the environment, so the token is not in the command line
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -otlp-endpoint=https://collector.example.com:4318 \
  -otlp-header='Authorization=Bearer ${env:OTLP_TOKEN}' \
  -otlp-ca-file=/etc/ssl/private-ca.pem \
  -otlp-compression=gzip \
  -format=json \
  -checkpoint-file=/tmp/replay-auth.ckpt
```

### Batched OTLP/gRPC Replay and Poison-Pill Isolation

For high-throughput recovery against an OpenTelemetry Collector OTLP/gRPC
receiver, set `-otlp-protocol=grpc` and raise `-batch-size` to coalesce
contiguous same-signal records into single `Export*ServiceRequest` calls:

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -otlp-endpoint=https://collector.example.com:4317 \
  -otlp-protocol=grpc \
  -batch-size=64 \
  -otlp-header='Authorization=Bearer ${env:OTLP_TOKEN}' \
  -otlp-ca-file=/etc/ssl/private-ca.pem \
  -otlp-compression=gzip \
  -format=json \
  -checkpoint-file=/tmp/replay-grpc.ckpt
```

When `-batch-size` exceeds `1`:

- **Coalescing and boundary flushes:** Up to `-batch-size` (`1`..`10000`)
  contiguous matching records of the same canonical signal (`spans`, `logs`, or
  `metrics`) are merged into a single export request (or a single OTLP JSONL
  envelope line when writing to `-output`), flushing buffered records before
  signal changes, filtered rows, decode errors, and end-of-input.
- **Poison-pill and oversize-batch binary bisection:** Multi-record batches
  recursively binary-bisect in left-to-right order on payload-level permanent
  rejections and transport/proxy message-size overflows so valid sibling records
  are delivered and checkpointed while only genuinely poison-pill single records
  are counted in `failed_export`:

  | Receiver response | Transport retry | Multi-record batch (`len > 1`) | Single record (`len == 1`) & `-checkpoint-file` |
  |---|---|---|---|
  | OTLP/HTTP `400` (excluding `http: request body too large`), OTLP/gRPC `InvalidArgument` or `FailedPrecondition`, or OTLP `partial_success` (`rejected_* > 0`) | None | Binary-bisects to isolate poison-pill record(s) | Permanent failure (`failed_export`); checkpoint advances past the poison record |
  | OTLP/HTTP `413`, or OTel Collector `otlphttp` HTTP `400` reporting `http: request body too large` (`http.MaxBytesReader`) | None | Binary-bisects immediately without backoff (succeeds with `0` failed records once sub-batches fit) | Non-permanent failure (`failed_export`); stops **without** advancing `-checkpoint-file` so raising receiver/proxy size limits or enabling `-otlp-compression=gzip` can recover the record |
  | OTLP/gRPC `ResourceExhausted` transport message-size overflow (without `RetryInfo` or `QuotaFailure` details), or OTLP/gRPC `Unknown` from an L7 proxy HTTP `413` (`unexpected HTTP status code received from server: 413`, without `RetryInfo` or `QuotaFailure` details) | None | Binary-bisects immediately without backoff | Non-permanent failure (`failed_export`); stops **without** advancing `-checkpoint-file` so raising receiver/proxy size limits can recover the record |
  | OTLP/HTTP `429`, `502`, `503`, `504`, or network errors; OTLP/gRPC `Unavailable`, `DeadlineExceeded`, quota/throttling `ResourceExhausted` (including any `ResourceExhausted` carrying `RetryInfo` or `QuotaFailure`), `Internal`, `Aborted`, general `Unknown`, or server-side `Canceled` | Up to `5` attempts (`Retry-After` / `RetryInfo` or `500ms` exponential backoff) | Never bisected (whole batch counts in `failed_export`; stops **without** advancing `-checkpoint-file`) | Non-permanent failure (`failed_export`); stops **without** advancing `-checkpoint-file` |
  | OTLP/HTTP `401`, `403`, and all other non-2xx/non-retried HTTP responses (e.g., `3xx` redirects, `404`, `408`, `422`, `500`, `501`, or malformed `2xx` responses); OTLP/gRPC `Unauthenticated`, `PermissionDenied`, `Unimplemented`, and all other non-retried gRPC codes (e.g., `NotFound`, `AlreadyExists`, `OutOfRange`, `DataLoss`) | None | Never bisected (whole batch counts in `failed_export`; stops **without** advancing `-checkpoint-file`) | Non-permanent failure (`failed_export`); stops **without** advancing `-checkpoint-file` |

- **`partial_success` duplicate delivery trade-off:** Because OTLP
  `partial_success` reports `rejected_*` counts without identifying which record
  indices failed, bisecting a batch of `N` records after `partial_success`
  re-sends already-accepted sibling records across bisect sub-slices — up to
  `ceil(log2 N) + 1` deliveries for a sibling sharing a poison pill's half at
  every depth (for example, up to `7` deliveries at `-batch-size=64`). For
  non-idempotent signals such as logs and delta-temporality metrics, operators
  whose receivers return `partial_success` and require `at-most-once` delivery
  should keep `-batch-size=1`.
- **Rate-limit interaction (`-rate-limit` with `-batch-size`):** `-rate-limit`
  meters record admission into the replay buffer (`1` token per matched record,
  starting with `1` token and holding up to `max(1, rate)` tokens after an idle
  second) rather than wire RPCs. Coalesced batches emit as a single burst once
  `-batch-size` records accumulate (or up to `1` second of buffered tokens flush
  at once), and transport retries or recursive bisection sub-requests re-send
  already-admitted records without consuming additional rate-limit tokens.
- **Checkpoint monotonicity:** Checkpoints bind to the protocol-qualified sink
  target (`otlp:` vs `otlp+grpc:`) and advance only after a batch or bisected
  sub-slice is acknowledged.

### Resuming a Crashed Run

```bash
# Rerun with the same -checkpoint-file to resume from the last handled record
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -otlp-endpoint=http://localhost:4318 \
  -checkpoint-file=/tmp/replay.ckpt
```

### Fetching Offloaded Payloads

When `offload.enabled: true` offloads a quarantined record's payload to Cloud
Storage (`raw_payload` is empty and `payload_ref` points to a `gs://` object),
use `-fetch-gcs` to download and replay the original payload. Note that even
when `redaction.enabled: false`, values nested deeper than
`limits.max_nesting_depth` in inline `raw_payload` and GCS-offloaded
`payload_ref` quarantine copies are masked with `[REDACTED]` to bound
serialization depth; raising `limits.max_nesting_depth` later cannot restore
those masked values:

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -fetch-gcs \
  -checkpoint-file=/tmp/replay-gcs.ckpt \
  -output=/tmp/replay-gcs.jsonl
```

By default, `-fetch-gcs` bounds each GCS download to `67108864` bytes (64 MiB,
matching the exporter's default `offload.max_object_bytes`) and a `1m0s` (60s)
per-object timeout. If your Collector ran with a larger
`offload.max_object_bytes` or downloads over a slower link, pass
`-gcs-max-object-bytes` and `-gcs-fetch-timeout` alongside `-fetch-gcs`. When a
downloaded object exceeds `-gcs-max-object-bytes` or hits `-gcs-fetch-timeout`,
replay treats the error as non-permanent: when `-checkpoint-file` is set, replay
stops without advancing the checkpoint so you can raise `-gcs-max-object-bytes`
or `-gcs-fetch-timeout` and rerun with the same checkpoint file to recover the
record without data loss; without `-checkpoint-file`, the record is counted as
failed and replay continues.

### Replaying Pseudonymized Records

Pseudonymization is not idempotent. With `redaction.pseudonymize_keys` set, a
quarantined record holds what redaction wrote: inline `raw_payload` and
offloaded `payload_ref` copies already carry `hmac-sha256:...` pseudonyms in
place of the matched values. A Collector whose `bigquery` exporter also sets
`redaction.pseudonymize_keys` digests those pseudonyms again. The replayed rows
then hold values that match no live row, so groups and joins on those columns
split without any error.

Replay pseudonymized records through a pipeline whose `bigquery` exporter
leaves `redaction.pseudonymize_keys` unset or empty, such as a separate
Collector or pipeline kept for replay. The replayed pseudonyms then keep the
key and `redaction.hmac_key_id` they were written with. Blocked keys can stay,
because masking a masked value changes nothing, but a
`redaction.blocked_value_patterns` entry that matches a pseudonym, such as a
pattern for long hex strings, masks it during replay. If you load replayed
records with `bq-otel-backfill` instead, leave `redaction.pseudonymize_keys`
unset or empty in its `-config` file too.

### Enterprise Authentication, Custom Endpoints, and Universe Domains

For environments that require service-account impersonation, explicit credentials
files, quota-project billing, Private Service Connect (PSC) endpoints, or
sovereign cloud universe domains, pass the shared enterprise auth flags:

```bash
bq-quarantine-replay \
  -bq-project=my-project \
  -bq-dataset=otel \
  -fetch-gcs \
  -impersonate-service-account=replay-sa@my-project.iam.gserviceaccount.com \
  -quota-project=billing-project \
  -bigquery-endpoint=https://bigquery-psc.p.googleapis.com \
  -storage-endpoint=https://storage-psc.p.googleapis.com \
  -output=/tmp/replay.jsonl
```

For non-default universe domains (for example `-universe-domain=apis-tpclp.goog`),
omit `-bigquery-endpoint` and `-storage-endpoint` to derive the standard universe
service endpoints automatically, or supply custom HTTPS endpoints explicitly.
`-credentials-file` and `-impersonate-service-account` are mutually exclusive;
plain `http://` endpoints are permitted only for loopback hosts (`127.0.0.1`,
`::1`, or `localhost`).

## Error Triage

Every row written to `otel_quarantine` carries one of the closed `error_code`
values below (derived from permanent rejection reasons in
`internal/transform`), paired with a diagnostic `error_message`:

| Error code | Meaning | Suggested action |
|------------|---------|------------------|
| `OVERSIZE_ROW` | Serialized row exceeded `write.max_row_bytes` (default `1048576` bytes / `1 MiB`; bounded by `write.max_request_bytes`, default `8388608` bytes / `8 MiB`, below the Storage Write API's `10 MB` per-request limit). | Set `offload.enabled: true` with `offload.bucket` to offload values `>= offload.min_bytes` (`262144` bytes / `256 KiB` default, up to `offload.max_object_bytes`, `67108864` bytes / `64 MiB` default; raise `offload.max_object_bytes` if individual values exceed `64 MiB`) on spans and logs (`offload.cache_size` only sizes the in-memory SHA-256 deduplication cache), trim large attributes or bodies with Collector processors, or raise `write.max_row_bytes`. |
| `VALUE_SIZE` | An inline string or bytes value (in attributes, log bodies, top-level span `name`, `status.message`, `events.name`, or metric `metric_name`, `metric_description`, `metric_unit`) exceeded `limits.max_value_bytes` (default `262144` bytes / `256 KiB`) after any configured payload offload (including values larger than `offload.max_object_bytes`, which remain inline; top-level span and metric strings are never offloaded). | Set `offload.enabled: true` (with `offload.min_bytes` at or below `limits.max_value_bytes` and `offload.max_object_bytes` large enough for attribute and log body payloads on spans and logs), truncate oversized values upstream, or raise `limits.max_value_bytes`. |
| `ATTRIBUTE_COUNT` | An attribute map on a record, `resource`, `instrumentation_scope`, `metric_metadata`, event, link, or `exemplars.filtered_attributes` bag exceeded `limits.max_attribute_count` (default `1024`). | Drop high-fanout attributes with Collector `attributes` or `transform` processors, or raise `limits.max_attribute_count`. |
| `ATTRIBUTE_KEY_SIZE` | An attribute key or nested map key (including inside structured log bodies) exceeded `limits.max_attribute_key_bytes` (default `1024` UTF-8 bytes). | Fix upstream instrumentation emitting unbounded attribute or log-body map keys, or raise `limits.max_attribute_key_bytes`. |
| `EVENT_COUNT` | Span `events` or metric data-point `exemplars` exceeded `limits.max_event_count` (default `1024`). | Cap per-span events or per-point exemplars in instrumentation, or raise `limits.max_event_count`. |
| `LINK_COUNT` | Span `links` exceeded `limits.max_link_count` (default `1024`). | Bound span links in instrumentation, or raise `limits.max_link_count`. |
| `NESTING_DEPTH` | Nested map or slice depth in attributes or structured log bodies exceeded `limits.max_nesting_depth` (default `16`). | Flatten deeply nested structured attributes or log bodies upstream, or raise `limits.max_nesting_depth` for future traffic (even with `redaction.enabled: false`, over-depth values in inline and offloaded quarantine copies are masked with `[REDACTED]`, so raising the limit later cannot restore them). |
| `COLLECTION_SIZE` | A nested slice or map value (in attributes or structured log bodies) or a repeated metric slice (`explicit_bounds`, `bucket_counts`, `exp_positive.bucket_counts`, `exp_negative.bucket_counts`, or `summary_quantiles`; explicit histograms accept up to `limits.max_collection_size - 1` bounds) exceeded `limits.max_collection_size` (default `4096` entries). | Trim oversized collection attributes or log bodies, reduce histogram bucket or summary quantile counts upstream, or raise `limits.max_collection_size`. |
| `INVALID_TRACE_ID` | Span `trace_id` is empty or all-zero (`REQUIRED` on `otel_spans`). | Fix upstream tracing SDK context propagation so exported spans carry a valid non-zero 16-byte `trace_id`. |
| `INVALID_SPAN_ID` | Span `span_id` is empty or all-zero (`REQUIRED` on `otel_spans`). | Fix upstream tracing instrumentation so exported spans carry a valid non-zero 8-byte `span_id`. |
| `INVALID_ID` | Metric data point has an empty `metric_name` (`REQUIRED` on `otel_metrics`). | Fix upstream metric producer or processor emitting unnamed metrics before replaying. |
| `MISSING_START_TIME` | Span `start_time_unix_nano` is zero (`start_time` is `REQUIRED` on `otel_spans`). | Ensure the producer sets a valid span start timestamp before export. |
| `MISSING_END_TIME` | Span `end_time_unix_nano` is zero (`end_time` is `REQUIRED` on `otel_spans`). | Ensure spans are ended (`End()`) with a non-zero timestamp before export. |
| `MISSING_TIMESTAMP` | Metric data point `time_unix_nano` is zero (`timestamp` is `REQUIRED` on `otel_metrics`). | Populate a valid non-zero observation timestamp on metric points before export. |
| `TIMESTAMP_OVERFLOW` | An unsigned OTLP nanosecond timestamp (`time_unix_nano`, `start_time_unix_nano`, `end_time_unix_nano`, `observed_time_unix_nano`, `events.time_unix_nano`, or `exemplars.time_unix_nano`) exceeds signed `INT64` range (`> 9223372036854775807`, i.e. after `2262-04-11T23:47:16.854775807Z`). | Fix timestamp unit bugs (for example nanoseconds multiplied twice or negative epochs cast to unsigned 64-bit integers) in upstream instrumentation. |
| `SERIALIZATION` | Record failed protobuf row encoding before `AppendRows` or carried an unsigned metric count (`count`, `bucket_counts`, `exp_zero_count`, `exp_positive.bucket_counts`, or `exp_negative.bucket_counts`) exceeding signed `INT64` range (`> 9223372036854775807`). | Inspect `error_message` and `raw_payload` for protobuf encoding errors or overflowing metric counters and fix upstream telemetry before replaying. |
| `ROW_ERROR` | BigQuery Storage Write API rejected an individual row in `AppendRowsResponse.row_errors` (destination schema drift or column constraint mismatch). | Run `bq-otel-validate` against the destination dataset (or enable `auto_create.tables: true` for additive reconciliation), fix schema drift, and replay. |
| `REQUEST_PERMANENT` | BigQuery rejected an `AppendRows` request with a non-retryable status and no per-row errors (for example `PermissionDenied`, KMS/CMEK error, `InvalidArgument`, or static message-size overrun), or in dynamic routing mode (`routing.from_resource_attribute`) lazy per-destination validation/reconciliation failed permanently (for example `403`, `404`, missing dataset/table, or incompatible schema/label contract; the intended destination is recorded in `raw_attributes` when `quarantine.metadata_only` is `false` and fits within the remaining `write.max_row_bytes` row budget after `raw_payload`, or in `error_message` when `quarantine.metadata_only` is `true`). | Inspect `error_message` for the BigQuery status class, run `bq-otel-validate -project=my-project -dataset=otel -checks=iam,storage-write` (or use `-config` to preflight every configured `routing.allowed_destinations` target plus the static quarantine table, or substitute a rejected routed destination's `-project`, `-dataset`, and `-traces-table` / `-logs-table` / `-metrics-table` to probe a single destination) to verify dataset/table access and Storage Write API reachability, separately verify that the BigQuery encryption service agent (not the Collector identity) holds `roles/cloudkms.cryptoKeyEncrypterDecrypter` (`cloudkms.cryptoKeyVersions.useToEncrypt` / `cloudkms.cryptoKeyVersions.useToDecrypt`) on the Cloud KMS key, check `write.max_request_bytes` in the exporter config, and replay after resolving. |
| `OFFLOAD_PERMANENT` | Cloud Storage payload offload failed permanently due to a refused GCS HTTP `3xx` redirect (for example `307`, class `invalid_argument`), a non-retryable GCS HTTP `4xx` response (`400`/`403`/`404`, excluding retryable `401`/`408`/`429`), or an object integrity mismatch (`content_type_mismatch`, `md5_mismatch`, `size_mismatch`). | Verify `offload.bucket` existence, Storage Object Creator/Viewer IAM permissions, that the GCS endpoint and any proxy path are not returning HTTP `3xx` redirects, and object integrity across any proxy path, then replay. |
| `UNMATCHED_ROUTE` | Dynamic routing (`routing.from_resource_attribute`) could not resolve a resource's route attribute against `routing.allowed_destinations` (missing, non-string, or disallowed value); when `quarantine.metadata_only` is `false`, the redacted, length-bounded intended destination is recorded in `raw_attributes` if it fits within the remaining `write.max_row_bytes` row budget after `raw_payload` (when `quarantine.metadata_only` is `true`, `raw_payload`, `payload_ref`, and `raw_attributes` are omitted — inspect upstream Collector routing metadata or logs). | When `quarantine.metadata_only` is `true`, neither `raw_payload` nor `payload_ref` is written to `otel_quarantine`, so those records cannot be replayed from `otel_quarantine` and must be recovered from upstream; when a replayable payload exists (`quarantine.metadata_only: false`), add the intended destination to `routing.allowed_destinations` (or fix missing/non-string routing resource attributes on replay) before replaying from `otel_quarantine`. |

> **Note on quota and transient Write API errors:** Throughput and
> concurrent-connection quota throttling (`ResourceExhausted`, or a
> `PermissionDenied` that carries retryable quota detail), `Unavailable`,
> `Internal`, `Aborted`, `Canceled`, and `DeadlineExceeded` are classified as
> retryable/uncertain and backed off via `retry_on_failure` and `sending_queue`
> rather than written to `otel_quarantine` (there is no `QUOTA_EXCEEDED`
> quarantine `error_code`). Monitor `otelcol_exporter_bigquery_retries`
> (`class="quota_exhausted"`) and `otelcol_exporter_queue_size` for quota pressure,
> enable `write.backpressure.enabled: true` for adaptive AIMD pacing, or request
> a BigQuery Storage Write API quota increase if sustained throttling occurs.
