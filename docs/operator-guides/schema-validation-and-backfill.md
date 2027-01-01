# Schema Validation and Backfill Runbook

This guide covers two CLIs: `bq-otel-validate` for live schema conformance
checks and `bq-otel-backfill` for safe historical data append from Cloud
Storage.

## bq-otel-validate

### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-project` | string | `""` | BigQuery project that holds `-dataset`; the view dry runs run as query jobs in it (required) unless `-config` supplies the exporter's `project`. |
| `-dataset` | string | `""` | BigQuery dataset the exporter writes to (required) unless `-config` supplies the exporter's `dataset`. |
| `-location` | string | `""` | BigQuery dataset and dry-run query job location (auto-detected from dataset metadata when empty). |
| `-config` | string | `""` | Collector configuration YAML file; the `project`, `dataset`, table names, `quarantine.enabled`, `offload`, KMS keys, `auto_create`, credentials, and endpoints of its `bigquery` exporter become the defaults of the matching flags, and a flag set on the command line wins. See [Reading the Collector Configuration](#reading-the-collector-configuration). |
| `-exporter` | string | `""` | Component ID of the exporter that `-config` reads, `bigquery` or `bigquery/<name>`; needed when the file defines more than one `bigquery` exporter. |
| `-signals` | string | `traces,logs,metrics` | Comma-separated signals whose tables and companion views are checked: traces, logs, metrics. |
| `-quarantine` | bool | `true` | Check the quarantine table (`-quarantine=false` when the deployment does not enable quarantine; with `-config`, defaults to the exporter's `quarantine.enabled`). |
| `-traces-table` | string | `otel_spans` | Span table (the exporter's `traces.table`). |
| `-logs-table` | string | `otel_logs` | Log table (the exporter's `logs.table`). |
| `-metrics-table` | string | `otel_metrics` | Metric table (the exporter's `metrics.table`). |
| `-quarantine-table` | string | `otel_quarantine` | Quarantine table (the exporter's `quarantine.table`). |
| `-checks` | string | `schema,views,iam,storage-write` | Comma-separated checks to run: default categories `schema`, `views`, `iam`, `storage-write`, plus opt-in categories `offload`, `cmek`, and `auto-create` (also accepted as `auto_create`). |
| `-offload-bucket` | string | `""` | Bare GCS bucket name (without `gs://`) for the opt-in `offload` IAM probe. Enables `offload` when `-checks` is unset; with `-config`, defaults to `offload.bucket` when `offload.enabled` is `true`. |
| `-kms-key` | string | `""` | Comma-separated Cloud KMS crypto key resource name(s) (`projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}`) for the opt-in `cmek` IAM probe. Enables `cmek` when `-checks` is unset; with `-config`, defaults to configured `kms_key_name` fields. |
| `-auto-create` | bool | `false` | Run the opt-in `auto-create` IAM probe (checks project, table, and dataset auto-create permissions). Enables `auto-create` when `-checks` is unset; with `-config`, defaults to `true` when any `auto_create.*` setting is enabled. |
| `-format` | string | `text` | Report format: text or json. |
| `-timeout` | duration | `5m` | Time limit for the whole run. |
| `-probe-timeout` | duration | (default) | Time limit for the Storage Write API reachability probe. |
| `-credentials-file` | string | `""` | Path to a Google credentials JSON file (mutually exclusive with `-impersonate-service-account`). |
| `-impersonate-service-account` | string | `""` | Target service account email to impersonate using ambient Application Default Credentials. |
| `-quota-project` | string | `""` | Google Cloud project ID billed for API quota (`X-Goog-User-Project`). |
| `-universe-domain` | string | `""` | Google Cloud universe domain override (defaults to `GOOGLE_CLOUD_UNIVERSE_DOMAIN`, `-credentials-file` `universe_domain`, or `googleapis.com`; set explicitly or via `GOOGLE_CLOUD_UNIVERSE_DOMAIN` for non-default ambient ADC). |
| `-bigquery-endpoint` | string | `""` | Custom BigQuery API endpoint (`https://host[:port][/path]` for REST, `https://host[:port]` or `host:port` without a URL path for Storage Write gRPC, or loopback `http://127.0.0.1:port`). Applied to both BigQuery REST (`schema`, `views`, `iam`) and Storage Write (`storage-write`) checks; PSC or regional deployments with separate `bigquery-*` and `bigquerystorage-*` hostnames need either a unified proxy or split `-checks=schema,views,iam` and `-checks=storage-write` invocations. |
| `-storage-endpoint` | string | `""` | Custom Cloud Storage API endpoint (`https://host[:port][/path]` or loopback `http://127.0.0.1:port`) used by the opt-in `offload` IAM probe. |

### Validating After Deploy

```bash
bq-otel-validate \
  -project=my-project \
  -dataset=otel
```

### JSON Report for CI

```bash
bq-otel-validate \
  -project=my-project \
  -dataset=otel \
  -format=json \
  -checks=schema,views
```

### Skipping Quarantine Check

```bash
bq-otel-validate \
  -project=my-project \
  -dataset=otel \
  -quarantine=false
```

### Reading the Collector Configuration

`-config` reads one `bigquery` exporter block of a Collector configuration
file, so the destination and the credentials are not typed a second time. Each
setting below becomes the default of its flag. A flag set on the command line
wins, and the setting it replaces is not read at all.

| Exporter setting | Flag |
|------------------|------|
| `project` | `-project` |
| `dataset` | `-dataset` |
| `traces.table`, `logs.table`, `metrics.table` | `-traces-table`, `-logs-table`, `-metrics-table` |
| `quarantine.enabled` | `-quarantine` (off unless the exporter enables quarantine) |
| `quarantine.table` | `-quarantine-table` (checked only while quarantine is enabled; pass `-quarantine` too if the exporter leaves `quarantine.enabled` off) |
| `offload.enabled`, `offload.bucket` | `-offload-bucket` (read when `offload.enabled` is `true`, or when `-checks` explicitly requests `offload`) |
| `kms_key_name`, `{traces,logs,metrics,quarantine}.kms_key_name` | `-kms-key` (checked signals plus enabled quarantine section) |
| `auto_create.{dataset,tables,companion_views,search_indexes,companion_tvfs}` | `-auto-create` (probes only the create permissions needed by the enabled `auto_create.*` settings) |
| `credentials.file` | `-credentials-file` |
| `credentials.impersonate_service_account` | `-impersonate-service-account` |
| `credentials.quota_project` | `-quota-project` |
| `credentials.universe_domain` | `-universe-domain` |
| `endpoint.admin_url` | `-bigquery-endpoint` for the `schema`, `views`, and `iam` checks (requires an explicit trailing-slash path such as `/bigquery/v2/`) |
| `endpoint.url` and `endpoint.insecure` | `-bigquery-endpoint` for the `storage-write` check (`endpoint.tls` fails closed unless `-bigquery-endpoint` overrides the `endpoint` block) |

When the exporter block sets `project` and `dataset`, `-config` is the only
flag the run needs. The flags still override single settings. This run checks
a staging dataset with the table names, quarantine switch, credentials, and
endpoints of the `bigquery/prod` exporter:

```bash
bq-otel-validate \
  -config=/etc/otelcol/config.yaml \
  -exporter=bigquery/prod \
  -project=my-staging-project \
  -dataset=otel_staging
```

- **One exporter**: `-exporter` names the exporter by its component ID. Without
  it the file must define exactly one `bigquery` exporter; with several, the
  run stops and lists them.
- **Only the exporter block is read**: `-signals`, `-checks`, and `-location`
  do not come from the file. Pass `-signals` when the exporter is not in a
  pipeline of every signal; the dataset location is detected from the dataset.
  When the Collector merges several configuration sources, pass the file that
  holds the exporter block and set what the other sources add with flags.
- **Environment variables**: `${env:NAME}`, `${env:NAME:-default}`, and
  `${NAME}` expand from the environment of the command, so export the
  variables the Collector runs with. A variable that is unset and has no
  default stops the run instead of reading as empty, and other providers such
  as `${file:...}` are not resolved; pass the flag for that setting instead.
- **Credentials**: `-credentials-file` or `-impersonate-service-account`
  replaces the exporter's whole credential source, and an empty
  `-credentials-file=` selects Application Default Credentials. Relative
  `credentials.file` paths resolve against `bq-otel-validate`'s working
  directory. `credentials.json`, `credentials.impersonate_delegates`, and
  `credentials.sts_audience` have no flag, so the run stops unless one of the
  two credential flags is set; `credentials.json` is refused fail-closed
  without expanding `${env:...}` references, even if the referenced variable is
  empty or unset.
- **Endpoints**: the exporter's REST and Storage Write endpoints are used for
  their own checks, so one run covers both. `endpoint.admin_url` must include
  an explicit trailing-slash path (such as `/bigquery/v2/`) so
  `bq-otel-validate` checks the exact URL the exporter calls instead of
  rewriting an empty or `/` path. `-bigquery-endpoint` replaces the whole
  `endpoint` block. Unless it is set, `endpoint.without_authentication` and
  custom `endpoint.tls` settings stop the run fail-closed (without expanding
  `${...}` references under `endpoint.tls`), and so does a gRPC resolver scheme
  in `endpoint.url` (such as `dns:///`) when the `storage-write` check runs.
- **Trusted input**: use `-config` only with a configuration you trust, as you
  would to start a Collector. Its `credentials` and `endpoint` settings choose
  the credentials the command loads and the hosts that receive its access
  token.

A file that cannot be used exits with status `2`, like an invalid flag.
Messages about the file name the setting, such as
`exporters::bigquery/prod::traces::table`, and do not print its values;
`credentials.json` is never read. A value that fails the validation of its
flag, such as an invalid dataset ID, is reported as it is for the flag,
followed by the list of flags that took the exporter's value.

### Opt-In IAM Probes (`offload`, `cmek`, `auto-create`)

Default invocations run only `schema`, `views`, `iam`, and `storage-write`.
Three non-destructive IAM probes are opt-in and run only when selected via
`-checks`, activated by their CLI flags (`-offload-bucket`, `-kms-key`,
`-auto-create`), or implied by `-config` settings (unless an explicit `-checks`
flag excludes them):

- **`offload`**: tests `storage.objects.create` and `storage.objects.get` on
  `-offload-bucket` via Cloud Storage `buckets.testIamPermissions` (`GET`,
  respecting `-storage-endpoint`). Grant `roles/storage.objectCreator` and
  `roles/storage.objectViewer` on the bucket (as `deploy/terraform` does), or a
  custom role with both permissions.
- **`cmek`**: looks up the project's BigQuery encryption service agent via
  BigQuery `projects.getServiceAccount` (`GET`) and inspects each key in
  `-kms-key` via Cloud KMS `cryptoKeys.getIamPolicy` (`GET`,
  `options.requestedPolicyVersion=3`) to check whether
  `serviceAccount:bq-<PROJECT_NUMBER>@bigquery-encryption.iam.gserviceaccount.com`
  holds an unconditional encrypt/decrypt role
  (`roles/cloudkms.cryptoKeyEncrypterDecrypter`, `roles/cloudkms.cryptoOperator`,
  or both `roles/cloudkms.cryptoKeyEncrypter` and
  `roles/cloudkms.cryptoKeyDecrypter`). A missing (`404`) key or `401` fails;
  absent direct key-level bindings (which may still be inherited from the key
  ring, project, or a custom role), conditional-only bindings, or `403` from a
  least-privilege collector identity without `cloudkms.cryptoKeys.getIamPolicy`
  or `bigquery.jobs.create` emit a `WARN` with the exact `gcloud` command to
  verify or grant the binding.
- **`auto-create`** (also accepted as `auto_create`): checks project-scoped
  permissions (`bigquery.datasets.create` when `auto_create.dataset` is enabled
  or `-dataset` does not yet exist, and `bigquery.jobs.create` for search
  indexes or companion TVFs) via Cloud Resource Manager
  `projects.testIamPermissions` (`POST`, `FAIL` if missing); checks table-level
  permissions (`bigquery.tables.update`, `bigquery.tables.createIndex`) via
  BigQuery `tables.testIamPermissions` on an existing signal table (`FAIL` if
  missing); and checks dataset-scoped creation permissions
  (`bigquery.tables.create`, `bigquery.routines.{create,get,update}`) via
  `projects.testIamPermissions`, emitting `WARN` rather than `FAIL` when
  absent at the project level so least-privilege dataset-level bindings (such
  as `deploy/terraform`'s `otel_collector_provisioner`) exit `0`.

```bash
bq-otel-validate \
  -project=my-project \
  -dataset=otel \
  -checks=offload,cmek,auto-create \
  -offload-bucket=my-otel-offload \
  -kms-key=projects/my-project/locations/us/keyRings/otel/cryptoKeys/bq
```

### Custom Partitioning and Clustering (`auto_create.tables: false`)

`bq-otel-validate` accepts custom table layouts that remain compatible with the
exporter's ingestion contract:

- **`WARN` (`exit 0`, conformant)**: Alternative compatible partition granularity
  (`HOUR` vs `DAY`) on the canonical partitioning column (`timestamp` for logs
  and metrics, `start_time` for spans), or custom `CLUSTER BY` columns (or no
  clustering).
- **`FAIL` (`exit 1`, non-conformant)**: Missing `TimePartitioning`, wrong
  partitioning column (such as `_PARTITIONTIME` or `receive_time` instead of
  `timestamp`), or incompatible column schema.

Starting in `v0.2.0`, set `logs.partition_granularity: HOUR` and
`logs.clustering` directly under `auto_create.tables: true` for high-volume log
workloads; if your organization owns table and view DDL separately, pre-create
the table instead and run the exporter with `auto_create.tables: false`:

```sql
CREATE TABLE IF NOT EXISTS `my-project.otel.otel_logs` (
  -- Copy the canonical column definitions from internal/schema LogsDDL
  timestamp TIMESTAMP NOT NULL,
  ...
)
PARTITION BY TIMESTAMP_TRUNC(timestamp, HOUR)
CLUSTER BY log_name, service_name;
```

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    auto_create:
      dataset: false
      tables: false
```

When `auto_create.tables` is `false`:
1. **Operator owns DDL & views**: You are responsible for creating and
   maintaining the destination tables, `*_dedup` views, companion views, and
   search indexes (ensure any custom `CLUSTER BY` columns also appear in your
   `*_dedup` window if queries read through the dedup view).
2. **`transformprocessor` cannot populate extra promoted columns**: The
   exporter's protobuf encoder derives a fixed descriptor from the destination
   table schema and populates only the canonical columns built by
   `internal/transform`. Extra `NULLABLE` columns added to a pre-created table
   always remain `NULL` on ingested rows (while `int64` values inside the
   `attributes` `JSON` column are encoded as decimal strings).

## bq-otel-backfill

### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-source-gcs-prefix` | string | `""` | `gs://bucket/prefix` whose `.jsonl` and `.jsonl.gz` objects are appended; end it with `/` to select one folder (required). |
| `-config` | string | `""` | Path to an OpenTelemetry Collector YAML config file (or `/dev/stdin`, 4 MiB cap) whose `bigquery` exporter block supplies defaults (`project`, `dataset`, signal tables, `credentials.*`, `endpoint.*`, `logs.*`, `redaction.*`, `limits.*`, `write.stream_pool_size`); supports `${env:NAME}`, `${env:NAME:-default}` (default applies when unset), `${NAME}`, and `$$`, and rejects other providers such as `${file:...}`. Explicit CLI flags always override YAML values. It is the only way to set `redaction.pseudonymize_keys`, `redaction.hmac_key`, and `redaction.hmac_key_id`, which have no flags; see [Backfill with Pseudonymization](#backfill-with-pseudonymization). |
| `-exporter` | string | `""` | BigQuery exporter component ID in `-config` (`bigquery` or `bigquery/<name>`); required when `-config` defines more than one `bigquery` exporter, and rejected when `-config` is omitted. |
| `-project` | string | `""` | BigQuery project that holds `-dataset` (required unless supplied by `-config`). |
| `-dataset` | string | `""` | BigQuery dataset the exporter writes to (required unless supplied by `-config`). |
| `-checkpoint-file` | string | `""` | Path to an append-only JSONL (`0600`, 32 MiB cap, single writer at a time) object-completion ledger for resuming interrupted runs. Initial creation and open-time duplicate/tail compaction are atomic (`temp` + `fsync` + `rename`); subsequent completions append one JSONL record via `O_APPEND` + `fsync` (exceeding the 32 MiB cap aborts the run). Scoped to `-source-gcs-prefix`, `-signal`, `-start-time`/`-end-time`, `-project`, `-dataset`, and signal tables (mismatches exit 2; use a separate checkpoint file per scope). Skips objects already completed cleanly and records each object only after zero failures. Under `-dry-run`, an existing checkpoint is read to preview remaining objects and is never created or modified. |
| `-start-time` | string | `""` | Inclusive lower record timestamp bound in RFC3339 / RFC3339Nano format (`ts >= start-time`). Filters spans by `start_time`, logs by `timestamp` (falling back to `observed_timestamp` when `timestamp` is zero), and metrics across all five data-point types by `timestamp`. Records with unset zero timestamps are excluded when any time bound is active. |
| `-end-time` | string | `""` | Exclusive upper record timestamp bound in RFC3339 / RFC3339Nano format (`ts < end-time`); must be strictly after `-start-time` when both are set. Uses the same per-signal timestamp rules as `-start-time` and excludes unset zero timestamps. |
| `-signal` | string | `auto` | Signal to append: traces, logs, metrics, or auto for every signal found. |
| `-batch-size` | int | (default) | Rows per append. |
| `-max-workers` | int | (default) | Objects read and appended at once. |
| `-stream-pool-size` | int | `1` | Default-stream `ManagedStream` slots per destination table (`1..16`); increases parallel `AppendRows` throughput when backfilling large GCS archives. |
| `-traces-table` | string | `otel_spans` | Span table (the exporter's `traces.table`). |
| `-logs-table` | string | `otel_logs` | Log table (the exporter's `logs.table`). |
| `-metrics-table` | string | `otel_metrics` | Metric table (the exporter's `metrics.table`). |
| `-redact` | bool | `false` | Enable client-side redaction (the exporter's `redaction.enabled`); when omitted, enabled implicitly if any other `-redact-*` flag is set. |
| `-redact-keys` | string | `""` | Comma-separated attribute keys masked in addition to the defaults (the exporter's `redaction.blocked_keys`). |
| `-redact-disable-default-keys` | bool | `false` | Disable the built-in blocked key list so only `-redact-keys` apply (the exporter's `redaction.disable_default_keys`). |
| `-redact-mask-replacement` | string | `""` | Replacement text for redacted values (the exporter's `redaction.mask_replacement`; defaults to `[REDACTED]`). |
| `-redact-log-body` | bool | `false` | Apply the value patterns to log bodies (the exporter's `redaction.redact_log_body`). |
| `-redact-value-pattern` | string (repeatable) | `""` | RE2 expression whose matches are masked inside string values (the exporter's `redaction.blocked_value_patterns`); repeat for more. |
| `-log-name-attribute` | string | `""` | The exporter's `logs.log_name_attribute`. |
| `-insert-id-attribute` | string | `""` | The exporter's `logs.insert_id_attribute`. |
| `-max-attempts` | int | (default) | Attempts at one append or one Cloud Storage request before the object fails. |
| `-max-line-bytes` | int | (default) | Longest line read; a longer line is reported and skipped. |
| `-format` | string | `text` | Report format: text or json. |
| `-progress` | bool | `true` | Print a line to stderr as each object finishes. |
| `-dry-run` | bool | `false` | Preview the run without appending: read, redact, transform, and encode every record and report per signal the rows that would be appended (with encoded protobuf row payload bytes, excluding Storage Write API framing/descriptors; not a BigQuery billing estimate) and the records that would be rejected. Creates no Storage Write API client and requires no BigQuery write credentials, while still requiring Cloud Storage read access and not validating BigQuery table existence, schema, IAM permissions, or service-side row errors. |
| `-credentials-file` | string | `""` | Path to a Google credentials JSON file (mutually exclusive with `-impersonate-service-account`). |
| `-impersonate-service-account` | string | `""` | Target service account email to impersonate using ambient Application Default Credentials. |
| `-quota-project` | string | `""` | Google Cloud project ID billed for API quota (`X-Goog-User-Project`). |
| `-universe-domain` | string | `""` | Google Cloud universe domain override (defaults to `GOOGLE_CLOUD_UNIVERSE_DOMAIN`, `-credentials-file` `universe_domain`, or `googleapis.com`; set explicitly or via `GOOGLE_CLOUD_UNIVERSE_DOMAIN` for non-default ambient ADC). |
| `-bigquery-endpoint` | string | `""` | Custom BigQuery Storage Write API endpoint (`https://host[:port]`, `host:port`, or loopback `http://127.0.0.1:port`). |
| `-storage-endpoint` | string | `""` | Custom Cloud Storage API endpoint (`https://host[:port][/path]` or loopback `http://127.0.0.1:port`). |

### Backfilling from Cloud Storage

> **Billing note:** `bq-otel-backfill` replays GCS OTLP JSONL via the BigQuery
> Storage Write API (`AppendRows`), which incurs **BigQuery Storage Write API
> ingestion fees** in addition to GCS read egress/class-B operations.

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -project=my-project \
  -dataset=otel \
  -signal=auto \
  -batch-size=500 \
  -max-workers=8 \
  -stream-pool-size=4
```

### Dry-Run Preview

Pass `-dry-run` to read and encode the archive locally without creating a
Storage Write API client or requiring BigQuery write credentials. It reports per
signal the rows that would be appended, their encoded protobuf row payload bytes
(excluding Storage Write API framing and descriptors; not a BigQuery billing
estimate), and the records that would be rejected. It still requires Cloud
Storage read access (`storage.objects.list` and `storage.objects.get`) and
validates all CLI flags (including write-side flags), and does not validate
BigQuery table existence, schema, IAM permissions, or service-side row errors:

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -project=my-project \
  -dataset=otel \
  -dry-run
```

### Backfill with Redaction

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -project=my-project \
  -dataset=otel \
  -redact \
  -redact-keys=ssn,credit_card,api_key \
  -redact-value-pattern='\b\d{4}\d{4}\d{4}\d{4}\b' \
  -redact-log-body
```

The example pattern `'\b\d{4}\d{4}\d{4}\d{4}\b'` matches contiguous 16-digit
numbers without hyphen/space separators or Luhn validation; add optional
separators (for example `\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b`) if formatted
numbers must also be matched.

### Backfill with Pseudonymization

`bq-otel-backfill` has no flags for `redaction.pseudonymize_keys`,
`redaction.hmac_key`, or `redaction.hmac_key_id`, so a run configured only by
flags never pseudonymizes. To write the same pseudonyms as your Collector, pass
`-config` with a `bigquery` exporter block that sets them, and supply the key
through `${env:...}`, because `${file:...}` and other providers are rejected:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    redaction:
      enabled: true
      pseudonymize_keys: ["enduser.id"]
      hmac_key: ${env:BQ_OTEL_HMAC_KEY}
      hmac_key_id: k2026a
```

```bash
# BQ_OTEL_HMAC_KEY holds the same key as the live Collector
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -config=/etc/otelcol/backfill.yaml
```

Use the same `redaction.hmac_key` and `redaction.hmac_key_id` as the live
Collector, or the backfilled pseudonyms will not join the live rows. The key
must be at least 16 bytes, with no NUL bytes and no leading or trailing
whitespace, and errors never print it. The `-redact-*` flags still override the
matching YAML settings. Do not set `redaction.pseudonymize_keys` when the
source already holds pseudonyms, such as replayed quarantine records:
pseudonymization is not idempotent.

`bq-otel-backfill` likewise has no CLI flags for `redaction.parse_json_strings`,
`redaction.max_json_parse_bytes`, or `redaction.max_json_parse_depth`; set them
in the `-config` YAML `bigquery` exporter `redaction:` block when you want
backfilled JSON strings scrubbed with the same bounds as the live Collector.

### Backfill with Custom Log Name and Insert ID

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -project=my-project \
  -dataset=otel \
  -signal=logs \
  -log-name-attribute=logger.name \
  -insert-id-attribute=event_id
```

### Resumable Backfill with Checkpointing and Time Windows

Pass `-checkpoint-file` to persist completed GCS object names in an append-only
JSONL ledger (line 1 stores the versioned scope header; each subsequent line
appends one `{"object":"..."}` record via `O_APPEND` + `fsync`). A checkpoint
file supports a single writer at a time (do not share one file across concurrent
`bq-otel-backfill` processes). Initial ledger creation and open-time compaction
of duplicate entries or a crash-truncated trailing line are atomic (`0600` temp
file + `fsync` + rename), and ledger size is capped at 32 MiB on both read and
write — exceeding the 32 MiB cap aborts the run (if a prefix has enough objects
to approach 32 MiB of ledger entries, split the backfill across narrower GCS
prefixes with separate checkpoint files). Each checkpoint file is scoped to its
`-source-gcs-prefix`, `-signal`, `-start-time`/`-end-time` window, and
destination dataset/tables (mismatches once any object has completed fail fast
with exit code 2; a clean 0-entry header-only file from an earlier run that
failed before completing any object rebinds automatically to the corrected
scope); use a separate checkpoint file per time window, signal, or destination. Combine with
`-start-time` (inclusive) and `-end-time` (exclusive) to replay a bounded
historical window:

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -project=my-project \
  -dataset=otel \
  -checkpoint-file=/var/lib/bq-otel/backfill-2026-03.jsonl \
  -start-time=2026-03-14T00:00:00Z \
  -end-time=2026-03-15T00:00:00Z
```

When any time bound (`-start-time` or `-end-time`) is set:
- Traces filter spans by `start_time` (dropping empty scopes and resources).
- Logs filter by `timestamp`, falling back to `observed_timestamp` when
  `timestamp` is zero; records where both timestamps are zero are excluded.
- Metrics filter data points across Gauge, Sum, Histogram, ExponentialHistogram,
  and Summary by `timestamp` (dropping empty metrics, scopes, and resources).

### Loading Settings from Collector YAML

Pass `-config` (and `-exporter` when the Collector config defines multiple
`bigquery` exporters) to inherit `project`, `dataset`, signal table names,
`credentials.*`, `endpoint.*` (`endpoint.tls` fails closed unless
`-bigquery-endpoint` overrides the `endpoint` block), `logs.*` (including
`synthesize_insert_id`), `redaction.*`, `limits.*`, and `write.stream_pool_size`
directly from your deployment's Collector config. Any explicit CLI flag overrides
the value from YAML. `${...}` references are expanded only on keys consumed by
`bq-otel-backfill` that are not overridden by CLI flags, so unused Collector
settings (such as `location`, `offload.*`, `quarantine.*`, or `sending_queue.*`)
and CLI-overridden fields do not require environment variables to be set:

```bash
bq-otel-backfill \
  -source-gcs-prefix=gs://my-bucket/historical-otlp/ \
  -config=/etc/otelcol/config.yaml \
  -exporter=bigquery/prod \
  -dry-run
```
