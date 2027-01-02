# Migration guide

This page is the migration path that the exporter's deprecation warnings and
schema version changes point to. It has two halves, because the component has
two compatibility surfaces:

- the **configuration** that operators write in the collector YAML, and
- the **BigQuery table schema** that downstream queries, views and dbt models
  read.

Both follow the Collector's
[beta-tier component stability rules](https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md#beta)
as a pre-`v1.0.0` component. The
policies themselves are summarised in
[`CONTRIBUTING.md`](../CONTRIBUTING.md); this page carries the migration
steps for each concrete change. [`docs/config-inventory.md`](config-inventory.md)
lists every configuration key with its type, default, release and stability.

## Configuration keys

### Policy

A configuration key is renamed or removed only through the deprecation
mechanism in `config_deprecation.go`:

1. **Release N** introduces the replacement key (if any), registers the old
   key in `deprecatedConfigKeys`, and adds a section to this page. The old
   key keeps working: its value is applied to the replacement and the exporter
   logs one `WARN` at startup.
2. **Release N+1** keeps the old key accepted, with the same warning.
3. **Release N+2 at the earliest, and no sooner than six months after
   release N**, the old key may be removed. From then on it is an unknown key
   and the collector refuses to start with it set.

New keys always carry a default that keeps existing deployments unchanged, so
upgrading never requires editing the configuration. Keys classified as
`experimental` in [`docs/config-inventory.md`](config-inventory.md) may have
their *defaults, bounds, or output format* retuned in any release (recorded in
`CHANGELOG.md`); their *names* follow the same `deprecatedConfigKeys`
deprecation path as stable keys (startup `WARN` in release N, continued
acceptance in release N+1, and removal no earlier than release N+2 and six
months after release N).

At the `v1.0.0` GA freeze, 17 keys remain classified as `experimental`: the
six AIMD backpressure keys (`write.backpressure.enabled`,
`write.backpressure.min_request_bytes`,
`write.backpressure.min_inflight_requests`,
`write.backpressure.decrease_factor`, `write.backpressure.recovery_interval`,
and `write.backpressure.latency_threshold`) plus the 11 `v0.5.0` opt-in keys
listed below. For the AIMD keys, defaults or bounds may be retuned in any
release (recorded in `CHANGELOG.md`) as Storage Write API congestion telemetry
matures, while their key names remain protected by `deprecatedConfigKeys` until
at least release N+2 and six months after deprecation.

The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are
`limits.on_oversize`, `redaction.hmac_key`, `redaction.hmac_key_id`,
`redaction.pseudonymize_keys`, `redaction.parse_json_strings`,
`redaction.max_json_parse_bytes`, `redaction.max_json_parse_depth`,
`routing.from_resource_attribute`, `routing.allowed_destinations`,
`routing.max_destinations`, and `routing.idle_ttl`: their defaults, bounds,
or output format may change in any release (recorded in `CHANGELOG.md`) until
they are marked `stable`, and their names follow the same deprecation path.
No other pre-`v1.0.0` or `v1.0.0` keys may be `experimental`; additive keys
introduced after `v1.0.0` may start as `experimental` until graduated to
`stable`.

Zero pre-`v1.0.0` or `v1.0.0` deprecations exist; any future deprecation starts
strictly after `v1.0.0` on a tagged release of this repository (or, once a thin
wrapper ships in `opentelemetry-collector-contrib`, on the corresponding contrib
`v0.X.0` release train). `DeprecatedIn` and `RemovalEarliest` in
`deprecatedConfigKeys` always record this module's post-`v1.0.0` tagged release
so `> v1.0.0` audit checks stay monotonic, while each migration section also
notes the corresponding contrib `v0.X.0` release once the thin wrapper ships.
The N+2 rule counts releases on whichever train the component ships on; the
six-month calendar floor applies regardless.

### What the warning looks like

Each deprecated key that is set produces exactly one warning when the first
exporter built from that configuration block is created, however many
pipelines (traces, logs, metrics) share the block:

```text
WARN  configuration key "write.old_key" is deprecated; its value was applied
      to "write.new_key" (deprecated in v1.1.0, removal no earlier than v1.3.0):
      https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/migration.md#<anchor>
      {"deprecated_key": "write.old_key", "replacement_key": "write.new_key",
       "deprecated_in": "v1.1.0", "removal_earliest": "v1.3.0",
       "migration_guide": "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/migration.md#<anchor>"}
```

A key removed without a replacement logs
`configuration key "..." is deprecated and has no effect; remove it` with the
same fields minus `replacement_key`, and its value is dropped.

Setting **both** the deprecated key and its replacement is a configuration
error, not a warning: the collector fails to start with
`<old> is deprecated and replaced by <new>, but both are set; remove <old>`.
Two values for one setting are ambiguous, and a startup failure is cheaper
than a silent guess.

### Worked example: renaming a key

No key has been renamed or removed yet; the registry is empty. When the first
rename ships, its section will look like this (the key names below are
illustrative, not real):

> #### `write.old_key` → `write.new_key` (deprecated in v1.1.0)
>
> `write.old_key` was renamed to `write.new_key` because …. Replace
>
> ```yaml
> exporters:
>   bigquery:
>     write:
>       old_key: 4
> ```
>
> with
>
> ```yaml
> exporters:
>   bigquery:
>     write:
>       new_key: 4
> ```
>
> The old key keeps working, with a startup warning, until at least v1.3.0
> and no sooner than six months after v1.1.0.

The matching registry entry is one line in `config_deprecation.go`:

```go
{OldPath: "write.old_key", NewPath: "write.new_key", DeprecatedIn: "v1.1.0", RemovalEarliest: "v1.3.0", Anchor: "writeold_key--writenew_key-deprecated-in-v110"},
```

`config_inventory_test.go` fails until the entry, the heading this `Anchor`
names, and the row in the inventory's deprecated-keys table all exist.

### Deprecated configuration keys

None yet. Sections are added here, newest first, as keys are deprecated.

### v1.0.0 GA configuration freeze and deprecation audit

At the `v1.0.0` GA configuration freeze, the exporter declares **122**
configuration keys in [`docs/config-inventory.md`](config-inventory.md):
**105** `stable` keys (never silently broken or removed within `v1.x`: changes
are additive or deprecate-first under the N+2 release and six months calendar
floor, with breaking Go struct-field removals deferred to `v2.0.0`) and **17**
`experimental` keys (the 6 `write.backpressure.*` AIMD keys and the 11 `v0.5.0`
opt-in keys under `limits.on_oversize`, `redaction.*`, and `routing.*`).

The `v1.0.0` GA deprecation audit verified that **0** configuration keys are
registered in `deprecatedConfigKeys` (`config_deprecation.go`) or marked
`Deprecated:` in `config.go`, so **0** keys are eligible for retirement at
`v1.0.0` under the N+2 release and six months calendar floor.

### Upstream 0.x Collector pass-through boundary

While this exporter freezes its own configuration keys and Go API under the
`v1.x` compatibility contract, its public surface passes through upstream
OpenTelemetry Collector configuration and telemetry-filter types across both
`0.x` and `1.x` Collector module lines:

- **Upstream `0.x` Collector pass-throughs (unstable upstream modules):**
  - `Config.TimeoutSettings` (`exporterhelper.TimeoutConfig`, named field with
    `mapstructure:",squash"`, YAML key `timeout`)
  - `Config.QueueSettings`
    (`configoptional.Optional[exporterhelper.QueueBatchConfig]`, named field
    wrapping `0.x` `exporterhelper.QueueBatchConfig` inside `1.x`
    `configoptional.Optional`, YAML key `sending_queue`)
  - `TelemetryViews(level configtelemetry.Level)` (`configtelemetry.Level`,
    `0.x` self-telemetry level filter)
- **Upstream `1.x` Collector pass-throughs (stable upstream modules):**
  - `Config.BackOffConfig` (`configretry.BackOffConfig`, named field, YAML key
    `retry_on_failure`)
  - `EndpointConfig.TLS` (`configtls.ClientConfig`, YAML key `endpoint.tls`)
  - `CredentialsConfig.JSON` (`configopaque.String`, YAML key
    `credentials.json`)
  - `RedactionConfig.HMACKey` (`configopaque.String`, YAML key
    `redaction.hmac_key`)

`./scripts/check_apidiff.sh` enforces root-package exported Go API signature
stability (catching field or type removals, renames, and module relocations;
pre-`v1.0.0` CI runs `--baseline HEAD` until a stable `v1.0.0` tag exists).
Because `apidiff` treats imported named types as opaque, internal field
additions or changes inside upstream `0.x` Collector structs will not fail
`./scripts/check_apidiff.sh` and are instead documented in release notes on
coordinated Collector upgrades. See
[`CONTRIBUTING.md`](../CONTRIBUTING.md#go-module-api-and-0x-collector-embeds)
and
[Upstream Collector pass-through boundary](../CONTRIBUTING.md#upstream-collector-pass-through-boundary)
for the full symbol audit and boundary rules. For how this pass-through
boundary interacts with staging the thin wrapper in
`opentelemetry-collector-contrib`, see
[Design of the wrapper](upstream/contrib-pr-staging.md#design-of-the-wrapper)
and [Risks](upstream/contrib-pr-staging.md#risks) in
`docs/upstream/contrib-pr-staging.md`.

## BigQuery table schema

### Policy

The table layout written by the exporter is a versioned contract. Its version
is `internal/schema.Version` (currently `v1.0.0`), stamped on every
BigQuery table via the four `otel_schema_*` table metadata labels
(`otel_schema_major`, `otel_schema_minor`, `otel_schema_patch`,
`otel_schema_variant`) rather than repeated as a per-row `schema_version`
column, so existing and newly provisioned tables can be identified and validated
against the running binary.

- **Within a `1.x` major schema line** only backward-compatible changes are
  allowed in minor releases: adding a new `NULLABLE` or `REPEATED` column,
  relaxing an existing `REQUIRED` column to `NULLABLE`, or adding a new
  companion view, TVF, or search index. Existing columns keep their name and
  type, and never tighten from `NULLABLE` to `REQUIRED`. Readers that select
  columns by name keep working; `SELECT *` consumers see any newly added
  columns.
- **A rename, retype, removal, or mode tightening (`NULLABLE` → `REQUIRED`)**
  of a column needs a new major schema version (`v2.0.0`), a section on this
  page with the migration steps, and tooling to move existing data where that
  is feasible (`cmd/bq-otel-backfill` is the starting point). The exporter
  never alters an existing table in place.
- **SemVer guarantee (`v1.0.0` freeze):** Within `1.x` minor releases, only
  additive `NULLABLE` or `REPEATED` columns, relaxing an existing `REQUIRED`
  column to `NULLABLE`, and new views, TVFs, or search indexes are permitted;
  any breaking column removal, rename, retype, or mode tightening (`NULLABLE` →
  `REQUIRED`) requires `v2.0.0`. See
  [`docs/schema-rationale.md`](schema-rationale.md).

Schema versions are independent of the library's Go module version and of the
contrib release version: a contrib release bumps `v0.X.0` for every component
whether or not this exporter's schema changed (unlike `DeprecatedIn` in
`deprecatedConfigKeys`, which always records this module's post-`v1.0.0` tagged
release while migration entries note the matching contrib `v0.X.0` release).
The mapping is recorded here: each schema version lists the first release of
this repository (and, once donated, the first contrib release) that writes it.

### Schema version history

| Schema version | First release | Change type | Migration |
| --- | --- | --- | --- |
| `v0alpha2` | v0.0.1 | initial tagged contract | legacy pre-v1 layout with `*_schema` sidecars, per-row `schema_version`, `record_fingerprint`, and 7-field `payload_refs` |
| `v0alpha3` | unreleased (`v1.0.0-candidate`) | breaking alpha cutover (`otel_schema_*` labels `0.3.0/default`) | See [`v0alpha3` → `v1.0.0`](#v0alpha3--v100) below. |
| `v1.0.0` | v0.2.0 | frozen v1 schema contract (`otel_schema_*` labels `1.0.0/default`) | Zero-rewrite label promotion from `v0alpha3`; full cutover from `v0alpha2` via [`v0alpha2` → `v1.0.0`](#v0alpha2--v100). |
| `v1.1.0` | v0.5.0 (opt-in) | additive minor bump (`otel_schema_*` labels `1.1.0/default`, `is_truncated BOOL`) | Zero-rewrite additive upgrade via [`v1.0.0` → `v1.1.0`](#v100--v110); `v1.0.0` remains the active default until `limits.on_oversize: truncate` is enabled. |

### Upgrading across a schema version change

When a release moves `internal/schema.Version`:

1. Read the section for the new version on this page. It names the columns
   that changed and whether `cmd/bq-otel-backfill` can carry existing rows
   across.
2. Stop the pipelines writing the old tables, or point the new collector at
   fresh table names (`traces.table`, `logs.table`, `metrics.table`,
   `quarantine.table`) so old and new tables coexist during the cut-over.
3. Let the exporter create the new tables (`auto_create.tables: true`) or
   create them beforehand from the table definitions in
   [`internal/schema/schema.go`](../internal/schema/schema.go) (`cmd/bq-otel-backfill`
   requires the destination tables to exist).
4. Run the backfill if the section says the data can be migrated, and repoint
   views and dashboards at the new tables.

Tables written by earlier `v0alpha2` (and `v0alpha1`) builds are rejected at
startup with an actionable migration error pointing here and are not written to
or rewritten in place by a newer exporter; they stay queryable under their old
table layout until you migrate or drop them.

#### `v1.0.0` → `v1.1.0`

`v1.1.0` (`1.1.0/default`) is an additive, backward-compatible `v1.x` minor
schema update (`0` row rewrites) enabled when `limits.on_oversize: truncate` is
configured. `v1.0.0` remains the active default contract (`DefaultContract`)
when `limits.on_oversize` is `"reject"` (the default).

**Prerequisite (`0.3.x` label promotion)**

If any destination table still carries pre-freeze `0.3.x` (`v0alpha3`) labels,
promote its labels to `1.0.0` first (see [`v0alpha3` → `v1.0.0`](#v0alpha3--v100)).
Writers targeting `v1.1.0` and later strictly refuse unpromoted `0.3.x` table
labels at startup.

**1. Append `is_truncated BOOL` to the three signal tables**

Add the nullable `is_truncated` column at the tail of `otel_spans`,
`otel_logs`, and `otel_metrics` (`otel_quarantine` is unchanged in `v1.1.0` and
does not carry `is_truncated`):

```sql
ALTER TABLE `my-project.otel_v1.otel_spans` ADD COLUMN IF NOT EXISTS is_truncated BOOL;
ALTER TABLE `my-project.otel_v1.otel_logs` ADD COLUMN IF NOT EXISTS is_truncated BOOL;
ALTER TABLE `my-project.otel_v1.otel_metrics` ADD COLUMN IF NOT EXISTS is_truncated BOOL;
```

Appending a `NULLABLE` column in BigQuery via `ALTER TABLE` above rewrites `0`
existing rows, is idempotent across re-runs, and preserves all column-level
security policy tags and existing column casing. When `limits.on_oversize: truncate`
is configured alongside `auto_create.tables: true`, exporter startup performs
this additive column append, promotes `otel_schema_minor` (`0` → `1`) in the
same metadata update while preserving custom labels and policy tags, and
refreshes the `*_dedup` views to `v1.1.0` SQL automatically; when table
auto-creation is disabled, startup fails fast with a pointer to this section
until `is_truncated` is added. Default `limits.on_oversize: reject` (`ContractV1`)
writers never alter `v1.0.0` tables.

**2. Promote `otel_schema_minor` table labels (`0` → `1`)**

Advance `otel_schema_minor` to `1` and set `otel_schema_patch` to `0` across all
four provisioned tables that already carry `v1.0.0` `otel_schema_*` labels while
preserving existing custom table labels (matching `PromoteSchemaLabelsUpdate`;
never downgrade a table whose `otel_schema_minor` is already `>= 1`):

```bash
bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_spans'
bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_logs'
bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_metrics'
bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_quarantine'
```

**Unlabeled `v1.0.0` tables:** If a table has no `otel_schema_*` labels yet,
set all four `otel_schema_*` labels instead of only `otel_schema_minor` and
`otel_schema_patch` — setting only minor and patch leaves incomplete
`otel_schema_*` labels that fail validation and exporter startup. The same
four-label commands also repair tables left with only `otel_schema_minor` and
`otel_schema_patch`:

```bash
bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_spans'
bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_logs'
bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_metrics'
bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_quarantine'
```

**Terraform-managed deployments (`schema_version = "1.1.0"`):** If Terraform
manages the tables (`deploy/terraform/`), set `-var="schema_version=1.1.0"`
(default `"1.0.0"`, zero diff until opted in) to perform steps 1, 2, and 3 in
place without schema or label drift and with zero column-level security
policy-tag loss (`otel_spans`, `otel_logs`, and `otel_metrics` append nullable
`is_truncated BOOL`; `otel_quarantine` stays at 11 columns; all four base
tables advance `otel_schema_minor` to `"1"`; and `otel_spans_dedup`,
`otel_logs_dedup`, and `otel_metrics_dedup` update in place after the base
tables gain `is_truncated`):

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="schema_version=1.1.0"
```

**3. Refresh `*_dedup` views after `is_truncated` exists**

After `is_truncated` has been added to `otel_spans`, `otel_logs`, and
`otel_metrics`, update `otel_spans_dedup`, `otel_logs_dedup`, and
`otel_metrics_dedup` (using `SpansDedupViewDDLV1_1`, `LogsDedupViewDDLV1_1`,
and `MetricsDedupViewDDLV1_1` in `internal/schema/dedup_v1_1.go`) so
`COALESCE(is_truncated, FALSE) ASC` leads each view's `ORDER BY` clause. Do not
apply the `v1.1.0` deduplication view SQL to a `v1.0.0` table before adding
`is_truncated`.

**Rolling `1.0` ↔ `1.1` coexistence**

`v1.0.0` and `v1.1.0` writers coexist bidirectionally during rolling upgrades:
`v1.0.0` writers leave `is_truncated` `NULL` on upgraded `v1.1.0` tables (which
`COALESCE(is_truncated, FALSE) ASC` ranks alongside untruncated `FALSE` rows
ahead of truncated `TRUE` duplicates), and `v1.1.0` writers admit `1.0.0`-labeled
tables with a non-fatal startup notice once `is_truncated` is present.

Note on `auto_create.tables: true`: each collector reconciles `*_dedup` views
to its own active schema contract on startup (`ensureView`), so in a mixed
fleet running both `v1.0.0` (`limits.on_oversize: reject`) and `v1.1.0`
(`limits.on_oversize: truncate`) writers, restarting a collector with
`auto_create.tables: true` rewrites `*_dedup` views to that writer's contract.
Keep `auto_create.tables: false` during mixed-fleet view cutover or recreate
the `v1.1.0` deduplication views once all writers use `v1.1.0` (reverting a
view to `v1.0.0` SQL has zero data-loss impact, though it temporarily drops
the `COALESCE(is_truncated, FALSE) ASC` tie-breaker until `v1.1.0` views are
restored).

#### `v0alpha3` → `v1.0.0`

`v0alpha3` (`0.3.0/default`) and `v1.0.0` (`1.0.0/default`) share an identical
physical column, companion-view, and TVF layout across all four tables (`0` row
rewrites). Collector startup and `bq-otel-validate` admit `0.3.x` ↔ `1.0.x`
bidirectionally during rolling upgrades (`v1.0.x` logs a startup warning with
the `bq update` promotion command when attached to a `0.3.x` table). Promoting
table labels to `1.0.0` is required before upgrading past `1.0.x`, as `1.1+`
writers refuse unpromoted `0.3.x` labels.

To promote an existing `v0alpha3` table in place while preserving any custom
table labels, update only the four `otel_schema_*` labels on each provisioned
table (or run `terraform apply` with the updated `deploy/terraform/` module):

```bash
bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:0 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_logs'
```

<a id="v0alpha2--v0alpha3"></a>

#### `v0alpha2` → `v1.0.0`

`v1.0.0` (staged via `v0alpha3`) is a breaking schema cutover across all four
tables (`otel_spans`, `otel_logs`, `otel_metrics`, `otel_quarantine`).

**Breaking column and metadata changes**

- **Table metadata labels replace `schema_version`**: Removed the per-row
  `schema_version` column from all four tables and replaced it with the four
  BigQuery table metadata labels (`otel_schema_major=1`, `otel_schema_minor=0`,
  `otel_schema_patch=0`, `otel_schema_variant=default`). Because BigQuery caps
  table resources at 64 labels and 4 slots are reserved for `otel_schema_*`,
  the customer label cap (`labels`, `traces.labels`, `logs.labels`,
  `metrics.labels`, `quarantine.labels`) drops from `64` to `60` keys.
- **Removed `*_schema` JSON type-sidecar columns**: Dropped
  `attributes_schema`, `resource.attributes_schema`,
  `instrumentation_scope.attributes_schema`, `events.attributes_schema`,
  `links.attributes_schema`, `metric_metadata_schema`, and
  `exemplars.filtered_attributes_schema`.
- **Removed `otel_logs.record_fingerprint`**: Dropped `record_fingerprint` from
  `otel_logs`.
- **Replaced `payload_refs` with native BigQuery `ObjectRef` `object_refs`**:
  Replaced the 7-field `payload_refs` array on `otel_spans` and `otel_logs`
  with the 4-field `object_refs` array
  (`STRUCT<uri STRING, version STRING, authorizer STRING, details JSON>`), with
  `details` holding `"gcs_metadata"` only.
- **Relaxed `otel_logs.insert_id`**: Changed `otel_logs.insert_id` from
  `REQUIRED` to `NULLABLE`, paired with `logs.synthesize_insert_id` (default
  `true`).

**Startup behavior on existing `v0alpha2` tables**

The `v1.0.0` exporter refuses to start against existing `v0alpha2` tables
(including legacy tables whose `schema_version` column was manually relaxed to
`NULLABLE`) with an actionable error linking to this guide, and never alters
existing tables in place.

**Cutover and backfill steps**

1. **Align collector and Terraform revisions**: From `v0.2.0` onward,
   `deploy/terraform/`, Helm (`Chart.yaml` / `values.yaml`), and
   `deploy/cloudrun/service.yaml` all target `v1.0.0`. Historical `0.1.0`
   release images write `v0alpha2` and fail closed at startup against
   `v1.0.0` tables when `auto_create.tables` is `false`; upgrade to `0.2.0` (or
   build and push a collector image from the matching revision, see
   [`deploy/README.md`](../deploy/README.md#quick-start)).
2. **Provision fresh `v1.0.0` tables**: Create the `v1.0.0` tables in a new
   dataset or under new table names (`traces.table`, `logs.table`,
   `metrics.table`, `quarantine.table`) using `auto_create.tables: true` or the
   matching revision of `deploy/terraform/`. Apply that revision from a
   separate Terraform state or workspace—run against the state that manages the
   `v0alpha2` tables, it plans to replace all four tables because their columns
   changed (do not turn off `deletion_protection` to get past that plan;
   replacement deletes the `v0alpha2` tables and their data). When deploying a
   second workspace side by side in the **same GCP project** as the legacy
   workspace, override the dataset and project-scoped IAM identifiers so the
   new workspace neither collides with nor shares the legacy workspace's custom
   roles, service account, taxonomies, or reservations:

   - `dataset_id` (for example `otel_v1`)
   - `service_account_id` (for example `otel-collector-v1`)
   - `writer_role_id` (for example `otelCollectorWriterV1`)
   - `provisioner_role_id` (for example `otelCollectorProvisionerV1`) and
     `jobs_role_id` (for example `otelCollectorJobsV1`) if `grant_auto_create = true`
   - `policy_taxonomy_display_name` if `enable_column_level_security = true`
   - keep `enable_background_reservation = false` if the legacy workspace
     already owns the project's single `BACKGROUND` reservation assignment, and
     keep `enable_continuous_queries = false` if the legacy workspace already
     owns the project's single `CONTINUOUS` reservation assignment (BigQuery
     permits only one reservation assignment per project and location for each
     job type: `BACKGROUND` and `CONTINUOUS`)
   - keep `enable_github_wif = false` while the legacy workspace owns the
     project's shared CI Workload Identity Pool and CI service account, or
     override both `ci_workload_identity_pool_id` (for example
     `bq-otel-exporter-ci-v1`) and `ci_service_account_id` (for example
     `bq-otel-exporter-ci-v1`) when setting `enable_github_wif = true` (GCP
     retains deleted Workload Identity Pool IDs for 30 days, so retiring a
     colliding pool blocks reuse)

   ```bash
   terraform -chdir=deploy/terraform apply \
     -var="project_id=my-project" \
     -var="dataset_id=otel_v1" \
     -var="service_account_id=otel-collector-v1" \
     -var="writer_role_id=otelCollectorWriterV1"
   ```

   **CMEK (`kms_key_name`) cutover isolation**: Do **not** assume the overrides
   above alone make retiring the legacy workspace safe when CMEK encryption is
   enabled. `deploy/terraform/main.tf` grants the project's single BigQuery
   encryption service agent (`bq-<project-number>@bigquery-encryption.iam.gserviceaccount.com`)
   `roles/cloudkms.cryptoKeyEncrypterDecrypter` via
   `google_kms_crypto_key_iam_member.bq_encryptor[0]`, keyed solely by
   `(crypto_key_id, role, member)`. If both workspaces share the same
   `kms_key_name`, destroying the legacy workspace can revoke Cloud KMS access
   needed by the `v1` dataset. Choose one of two safe patterns:

   1. **Separate KMS key (recommended)**: Pass a distinct `kms_key_name` (in
      the `v1` dataset's location) to the new `v1` workspace so each workspace
      owns an independent `google_kms_crypto_key_iam_member.bq_encryptor[0]`
      grant and retiring the legacy workspace cannot touch the `v1` key's IAM.
   2. **Shared KMS key (single-owner handoff)**: If both workspaces intentionally
      share one `kms_key_name`, treat
      `google_kms_crypto_key_iam_member.bq_encryptor[0]` as single-owner: before
      running `terraform destroy` on the legacy workspace, remove it from the
      legacy Terraform state (`terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`)
      and confirm (or import) the grant in the `v1` workspace — or manage that
      Cloud KMS IAM binding outside both workspaces — so retiring legacy state
      cannot revoke the BigQuery service agent's decrypt/encrypt permission.

3. **Backfill or bridge historical data**: `cmd/bq-otel-backfill` re-ingests
   archived OTLP/JSONL export files into pre-created `v1.0.0` tables; it does
   not rewrite existing `v0alpha2` BigQuery tables in place. Historical
   `v0alpha2` tables stay queryable read-only under their old layout during
   retention overlap, or you can bridge retention windows with a `UNION ALL`
   projection view or an `INSERT INTO ... SELECT ...` SQL projection into the
   new `v1.0.0` tables (see the [SQL migration runbook](#sql-migration-runbook)
   below).
4. **Update downstream queries and views**: Repoint dashboards and companion
   views (`_dedup`, `otel_spans_as_allspans`, `otel_logs_as_alllogs`,
   `v_gen_ai_*`, `v_mcp_*`) at the `v1.0.0` tables, which query `object_refs`
   and omit the dropped `*_schema`, `schema_version`, and `record_fingerprint`
   columns.

#### SQL migration runbook

These steps carry the rows of the `v0alpha2` tables into fresh `v1.0.0`
tables (step 3 above) and keep the old tables for a rollback.

##### 1. Side-by-side dataset and IAM isolation (prevent view and IAM clobbering)

Deploy `v1` (`v1.0.0`) into a **separate BigQuery dataset** (for example
`otel_v1` alongside `otel_v0alpha2`, or distinct table names with Terraform
views isolated per dataset). Never point a `v1` collector with
`auto_create.companion_views: true` or a `v1` Terraform workspace at the live
`v0alpha2` dataset while legacy `v0alpha2` pipelines are active: reconciling
companion views (`otel_spans_as_allspans`, `otel_logs_as_alllogs`, `v_gen_ai_*`)
in place would break queries expecting the `v0alpha2` table contract before
backfill completes. When provisioning side by side with Terraform in the same
GCP project, isolate project-scoped resources as well (`dataset_id`,
`service_account_id`, `writer_role_id`, plus `provisioner_role_id` and
`jobs_role_id` when `grant_auto_create = true`, `policy_taxonomy_display_name`
when `enable_column_level_security = true`, and keeping
`enable_background_reservation = false` / `enable_continuous_queries = false`
when the legacy workspace already owns the project's single `BACKGROUND` or
`CONTINUOUS` reservation assignment in that location, and keeping
`enable_github_wif = false` or overriding both `ci_workload_identity_pool_id`
and `ci_service_account_id` when `enable_github_wif = true` since GCP retains
deleted Workload Identity Pool IDs for 30 days) so `terraform destroy` on
the legacy workspace after the soak window cannot delete IAM roles or service
accounts used by `v1`. When CMEK (`kms_key_name`) is enabled, those identifier
overrides alone are **not** enough if both workspaces reference the same KMS
key: pass a distinct `kms_key_name` for `v1` (recommended), or treat
`google_kms_crypto_key_iam_member.bq_encryptor[0]` as single-owner and run
`terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'` on the
legacy workspace (confirming or importing ownership in `v1`, or managing the
grant externally) before destroying the legacy state.

##### 2. Protect historical `v0alpha2` tables during the rollback window

Keep `v0alpha2` tables protected for a **14–30 day retention and soak window**
by setting `lifecycle { prevent_destroy = true }` in Terraform on the legacy
`otel_spans`, `otel_logs`, `otel_metrics`, and `otel_quarantine` resources
before applying any new dataset module.

##### 3. Table-to-table SQL migration (`v0alpha2` → `v1`)

Provision the empty `v1` (`v1.0.0`) destination tables first (via collector
startup with `auto_create.tables: true`, Terraform, or `internal/schema` DDLs),
then backfill historical partitions using the parity-tested projections from
[`internal/schema/migration.go`](../internal/schema/migration.go). Every array
rebuild (`events`, `links`, `object_refs`, `exemplars`) numbers the source
elements `WITH OFFSET AS pos` and ends in `ORDER BY pos`, because BigQuery does
not otherwise guarantee that an array rebuilt from `UNNEST` keeps the
element order (exemplar position, event and link order):

```sql
-- Spans: drops *_schema and schema_version; projects payload_refs[].object_ref -> object_refs
INSERT INTO `my-project.otel_v1.otel_spans` (
  start_time, start_time_unix_nano, end_time, end_time_unix_nano,
  receive_time, receive_time_unix_nano, duration_nano,
  trace_id, span_id, parent_span_id, trace_state, flags,
  name, kind, kind_name, status, attributes, dropped_attributes_count,
  service_name, resource, resource_schema_url, instrumentation_scope, scope_schema_url,
  events, dropped_events_count, links, dropped_links_count, object_refs
)
SELECT
  start_time, start_time_unix_nano, end_time, end_time_unix_nano,
  receive_time, receive_time_unix_nano, duration_nano,
  trace_id, span_id, parent_span_id, trace_state, flags,
  name, kind, kind_name, status, attributes, dropped_attributes_count,
  service_name,
  IF(resource IS NULL, NULL, STRUCT(resource.attributes AS attributes, resource.dropped_attributes_count AS dropped_attributes_count)) AS resource,
  resource_schema_url,
  IF(instrumentation_scope IS NULL, NULL, STRUCT(instrumentation_scope.name AS name, instrumentation_scope.version AS version, instrumentation_scope.attributes AS attributes, instrumentation_scope.dropped_attributes_count AS dropped_attributes_count)) AS instrumentation_scope,
  scope_schema_url,
  ARRAY(SELECT AS STRUCT e.time, e.time_unix_nano, e.name, e.attributes, e.dropped_attributes_count FROM UNNEST(events) AS e WITH OFFSET AS pos ORDER BY pos) AS events,
  dropped_events_count,
  ARRAY(SELECT AS STRUCT l.trace_id, l.span_id, l.trace_state, l.flags, l.attributes, l.dropped_attributes_count FROM UNNEST(links) AS l WITH OFFSET AS pos ORDER BY pos) AS links,
  dropped_links_count,
  ARRAY(SELECT AS STRUCT p.object_ref.uri AS uri, p.object_ref.version AS version, p.object_ref.authorizer AS authorizer, p.object_ref.details AS details FROM UNNEST(payload_refs) AS p WITH OFFSET AS pos WHERE p.object_ref.uri IS NOT NULL AND p.object_ref.uri != '' ORDER BY pos) AS object_refs
FROM `my-project.otel_v0alpha2.otel_spans`;

-- Logs: drops *_schema, record_fingerprint, and schema_version; preserves insert_id; projects payload_refs -> object_refs
INSERT INTO `my-project.otel_v1.otel_logs` (
  timestamp, timestamp_source, time_unix_nano, observed_timestamp, observed_time_unix_nano,
  receive_time, receive_time_unix_nano, trace_id, span_id, flags,
  event_name, severity_number, severity_text, body, attributes, dropped_attributes_count,
  service_name, resource, resource_schema_url, instrumentation_scope, scope_schema_url,
  object_refs, log_name, insert_id
)
SELECT
  timestamp, timestamp_source, time_unix_nano, observed_timestamp, observed_time_unix_nano,
  receive_time, receive_time_unix_nano, trace_id, span_id, flags,
  event_name, severity_number, severity_text, body, attributes, dropped_attributes_count,
  service_name,
  IF(resource IS NULL, NULL, STRUCT(resource.attributes AS attributes, resource.dropped_attributes_count AS dropped_attributes_count)) AS resource,
  resource_schema_url,
  IF(instrumentation_scope IS NULL, NULL, STRUCT(instrumentation_scope.name AS name, instrumentation_scope.version AS version, instrumentation_scope.attributes AS attributes, instrumentation_scope.dropped_attributes_count AS dropped_attributes_count)) AS instrumentation_scope,
  scope_schema_url,
  ARRAY(SELECT AS STRUCT p.object_ref.uri AS uri, p.object_ref.version AS version, p.object_ref.authorizer AS authorizer, p.object_ref.details AS details FROM UNNEST(payload_refs) AS p WITH OFFSET AS pos WHERE p.object_ref.uri IS NOT NULL AND p.object_ref.uri != '' ORDER BY pos) AS object_refs,
  log_name,
  COALESCE(NULLIF(insert_id, ''), record_fingerprint) AS insert_id
FROM `my-project.otel_v0alpha2.otel_logs` AS otel_logs;

-- Metrics: drops *_schema and schema_version; preserves point_fingerprint and exemplars
INSERT INTO `my-project.otel_v1.otel_metrics` (
  timestamp, time_unix_nano, start_time, start_time_unix_nano, receive_time, receive_time_unix_nano,
  service_name, metric_name, metric_description, metric_unit, metric_type,
  aggregation_temporality, is_monotonic, flags, attributes, metric_metadata,
  value_type, value_double, value_int64, count, sum, min, max,
  explicit_bounds, bucket_counts, exp_scale, exp_zero_count, exp_zero_threshold,
  exp_positive, exp_negative, summary_quantiles, exemplars,
  resource, resource_schema_url, instrumentation_scope, scope_schema_url, point_fingerprint
)
SELECT
  timestamp, time_unix_nano, start_time, start_time_unix_nano, receive_time, receive_time_unix_nano,
  service_name, metric_name, metric_description, metric_unit, metric_type,
  aggregation_temporality, is_monotonic, flags, attributes, metric_metadata,
  value_type, value_double, value_int64, count, sum, min, max,
  explicit_bounds, bucket_counts, exp_scale, exp_zero_count, exp_zero_threshold,
  exp_positive, exp_negative, summary_quantiles,
  ARRAY(SELECT AS STRUCT ex.time, ex.time_unix_nano, ex.value_double, ex.value_int64, ex.span_id, ex.trace_id, ex.filtered_attributes FROM UNNEST(exemplars) AS ex WITH OFFSET AS pos ORDER BY pos) AS exemplars,
  IF(resource IS NULL, NULL, STRUCT(resource.attributes AS attributes, resource.dropped_attributes_count AS dropped_attributes_count)) AS resource,
  resource_schema_url,
  IF(instrumentation_scope IS NULL, NULL, STRUCT(instrumentation_scope.name AS name, instrumentation_scope.version AS version, instrumentation_scope.attributes AS attributes, instrumentation_scope.dropped_attributes_count AS dropped_attributes_count)) AS instrumentation_scope,
  scope_schema_url,
  point_fingerprint
FROM `my-project.otel_v0alpha2.otel_metrics` AS otel_metrics;

-- Quarantine: drops schema_version and guards the REQUIRED payload_ref.uri field
INSERT INTO `my-project.otel_v1.otel_quarantine` (
  ingest_time, signal, error_code, error_message, service_name, trace_id, span_id,
  raw_payload, raw_attributes, payload_ref, exporter_instance
)
SELECT
  ingest_time, signal, error_code, error_message, service_name, trace_id, span_id,
  raw_payload, raw_attributes,
  IF(payload_ref IS NOT NULL AND NULLIF(payload_ref.uri, '') IS NOT NULL, STRUCT(payload_ref.uri AS uri, payload_ref.version AS version, payload_ref.authorizer AS authorizer, payload_ref.details AS details), NULL) AS payload_ref,
  exporter_instance
FROM `my-project.otel_v0alpha2.otel_quarantine` AS otel_quarantine;
```

**Copy in windows.** `otel_spans` is partitioned by hour by default, and one
BigQuery job can modify at most 4,000 partitions, so a statement that copies
more than about 166 days of spans fails, as does one into an
`HOUR`-partitioned `otel_logs` or `otel_metrics`. Add a half-open window on the
partition column to each statement, for example
`WHERE start_time >= TIMESTAMP '2026-01-01' AND start_time < TIMESTAMP '2026-03-01'`
(`timestamp` for logs and metrics, `ingest_time` for quarantine), and run
consecutive windows.

**Lift the destination's partition expiration before copying old windows.**
BigQuery marks every partition older than a table's partition expiration as
expired as soon as a copy or insert writes to it, while actual deletion runs
asynchronously in the background: the statement succeeds, and a completeness or
row-count check run right after the copy can still see the rows and look
complete even though BigQuery will delete those expired partitions later. The
`v1` `otel_quarantine` table is created with `partition_expiration_days = 30`,
and you may have set a shorter expiration on other `v1` tables than on their
`v0alpha2` sources. Before you copy a window older than a destination's
expiration, raise or clear that expiration; setting it back later expires those
partitions again:

```sql
ALTER TABLE `my-project.otel_v1.otel_quarantine`
SET OPTIONS (partition_expiration_days = NULL);
```

**Bound the logs, metrics, and quarantine copies by how the collectors
moved.** Copy a `v0alpha2` row only if `v1` does not have the same record:
`v1` derives ID-less log `insert_id` values and metric `point_fingerprint`
values with different hashes, so `otel_logs_dedup` and `otel_metrics_dedup`
cannot collapse a record written to both datasets, and `otel_quarantine` has
no dedup view at all. Every row only `v0alpha2` has must be copied, or it is
lost when the `v0alpha2` dataset is dropped. Spans need no bound:
`otel_spans_dedup` collapses copies on `start_time`, `start_time_unix_nano`,
`service_name`, `trace_id`, `span_id`, and `name`, which both versions write
alike, so copy every span window in full.

Wait until the last `v0alpha2` writer has stopped (including queue drain and
in-flight retries), then, **before the first copy**, record when each service's
records started reaching `v1`, in a table that outlives the copy (in a dataset
of your own, here `otel_migration`; for quarantine, use `ingest_time` in place
of both `timestamp` and `receive_time`). Build this cutoff table once before any
historical window is copied and **do not rebuild it afterward**: once the first
historical window lands in `otel_v1`, `MIN(receive_time)` over `otel_v1` drops
to the backfilled window's oldest `receive_time`, so rebuilding the cutoff
table afterward would cause `receive_time >= c.cutoff` to skip remaining
historical windows. The `WHERE` clause keeps every row; it is there for a `v1`
table that requires a partition filter:

```sql
CREATE TABLE `my-project.otel_migration.v1_cutoffs_logs` AS
SELECT service_name, MIN(receive_time) AS cutoff
FROM `my-project.otel_v1.otel_logs`
WHERE timestamp >= TIMESTAMP '1970-01-01'
GROUP BY service_name;
```

Then append this filter to each window of the logs statement, which names its
source table `otel_logs`. It keeps a row unless the row's service was already
writing to `v1` when the row was received. Match `service_name` with equality
plus `IS NULL` rather than `IS NOT DISTINCT FROM` so BigQuery can plan
equality/hash joins while still keeping `NULL` and `''` apart. Do the same for
metrics and quarantine with cutoff tables of their own (`otel_metrics.receive_time`,
`otel_quarantine.ingest_time`):

```sql
  AND NOT EXISTS (
    SELECT 1
    FROM `my-project.otel_migration.v1_cutoffs_logs` AS c
    WHERE (c.service_name = otel_logs.service_name OR (c.service_name IS NULL AND otel_logs.service_name IS NULL))
      AND otel_logs.receive_time >= c.cutoff
  )
```

- This assumes that from a service's first `v1` row on, `v1` received every
  record of that service: the collectors handling it switched at the same
  moment, or from then on they wrote each record to both datasets. During a
  rolling update or canary, old `v0alpha2` replicas keep running and draining
  their queues and in-flight retries after new `v1` replicas start. Because
  `receive_time` is set at transform time, rows an old replica drains after a
  new replica starts land past the new replica's start time: for example, if
  collector A switches at 12:00, some traffic is mirrored by 17:00, new
  collector B starts on `v1` at 18:00, and B's old `v0alpha2` replica drains a
  legacy-only row at 18:02 before exiting at 18:05, a cutoff at `18:00` skips
  the 18:02 row.
- Only keep a cutoff for a service if continuous mirrored coverage holds from
  that cutoff onward (every record of that service written to `v0alpha2` at or
  after the cutoff was also written to `v1`) **and** set the cutoff strictly
  after all legacy-only writes for that service have finished — including queue
  drain and in-flight retries — so no legacy-only row has
  `receive_time >= cutoff` (in the example above, `18:05:00 UTC` after all old
  replicas exit, provided continuous mirroring covered every replica past
  drain). Records written to both datasets before that cutoff appear twice in
  `v1`, while every legacy-only row is copied as long as the kept cutoff is
  strictly later than every legacy-only write:

  ```sql
  UPDATE `my-project.otel_migration.v1_cutoffs_logs`
  SET cutoff = TIMESTAMP '2026-03-02 18:05:00 UTC'
  WHERE service_name = 'checkout';
  ```

- Whenever continuous mirrored coverage cannot be shown, or during a standard
  non-mirrored rolling update, **delete that service's row from the cutoff
  table** so its full `v0alpha2` history is copied, accepting duplicates from
  any overlap window:

  ```sql
  DELETE FROM `my-project.otel_migration.v1_cutoffs_logs`
  WHERE service_name = 'checkout';
  ```

- The cutoff row of records without a service has a `NULL` `service_name`,
  which no `service_name = ...` comparison matches: update or delete it with
  `WHERE service_name IS NULL` instead. A `''` service name is a row of its
  own, which `service_name = ''` matches.

- If no record was ever written to both datasets, nothing can be counted
  twice: delete every row of the cutoff table, so the filter copies—and the
  completeness checks below verify—every `v0alpha2` row.
- Do not bound every service by the first `v1` row of the whole table. That is
  right only when all collectors switched at the same moment. In a staggered
  or canary cutover, collectors still on `v0alpha2` keep writing rows that
  never reach `v1`: if collector A switched at 12:00 and B wrote `v0alpha2`
  until 18:00, B's rows from 12:00 to 18:00 would match no window.
- An empty `v1` table, such as an `otel_quarantine` table that has not received
  a rejection yet, gives an empty cutoff table, and the filter copies every
  row. Comparing with `(SELECT MIN(receive_time) FROM ...)` directly does not
  work there: `MIN` over no rows is `NULL`, `receive_time < NULL` is never
  true, and the copy succeeds with zero rows.

**Check every window before dropping `v0alpha2`.** Run the record-identity
checks below for `otel_logs`, `otel_metrics`, and `otel_spans`, and the count
check for `otel_quarantine`, over the whole copied range with explicit
partition bounds inside every `FROM`, `NOT EXISTS`, and `UNION ALL` branch (for
tables with `require_partition_filter = true`). Drop `otel_v0alpha2` only when
every check returns zero rows.

For `otel_logs` and `otel_metrics`, these `NOT EXISTS` checks match each
below-cutoff `v0alpha2` row against `otel_v1` by its copied record identity, so
they verify that **every `v0alpha2` row selected for copying** landed in
`otel_v1` — even after a cutoff was moved forward or the cutoff table was
emptied (where a pure count check could be masked by native `v1` rows from
another collector in the same window). However, **no check keyed on the cutoff
table can prove a too-early cutoff right**, because a row excluded by a wrong
cutoff sits outside the below-cutoff set; keep each cutoff strictly later than
every legacy-only write (or delete that service's cutoff row).

```sql
-- Logs: list below-cutoff v0alpha2 records missing from otel_v1
SELECT DATE(l.timestamp) AS day, l.service_name, COUNT(*) AS missing_logs
FROM `my-project.otel_v0alpha2.otel_logs` AS l
WHERE l.timestamp >= TIMESTAMP '2026-01-01' AND l.timestamp < TIMESTAMP '2026-03-01'
  AND NOT EXISTS (
    SELECT 1
    FROM `my-project.otel_migration.v1_cutoffs_logs` AS c
    WHERE (c.service_name = l.service_name OR (c.service_name IS NULL AND l.service_name IS NULL))
      AND l.receive_time >= c.cutoff
  )
  AND NOT EXISTS (
    SELECT 1
    FROM `my-project.otel_v1.otel_logs` AS n
    WHERE n.timestamp >= TIMESTAMP '2026-01-01' AND n.timestamp < TIMESTAMP '2026-03-01'
      AND n.timestamp = l.timestamp
      AND n.time_unix_nano = l.time_unix_nano
      AND n.receive_time = l.receive_time
      AND n.receive_time_unix_nano = l.receive_time_unix_nano
      AND (n.service_name = l.service_name OR (n.service_name IS NULL AND l.service_name IS NULL))
      AND n.log_name = l.log_name
      AND (
        n.insert_id = COALESCE(NULLIF(l.insert_id, ''), l.record_fingerprint)
        OR (
          n.insert_id IS NULL
          AND COALESCE(NULLIF(l.insert_id, ''), l.record_fingerprint) IS NULL
        )
      )
  )
GROUP BY day, l.service_name
ORDER BY day, l.service_name;

-- Metrics: list below-cutoff v0alpha2 data points missing from otel_v1
SELECT DATE(m.timestamp) AS day, m.service_name, COUNT(*) AS missing_metrics
FROM `my-project.otel_v0alpha2.otel_metrics` AS m
WHERE m.timestamp >= TIMESTAMP '2026-01-01' AND m.timestamp < TIMESTAMP '2026-03-01'
  AND NOT EXISTS (
    SELECT 1
    FROM `my-project.otel_migration.v1_cutoffs_metrics` AS c
    WHERE (c.service_name = m.service_name OR (c.service_name IS NULL AND m.service_name IS NULL))
      AND m.receive_time >= c.cutoff
  )
  AND NOT EXISTS (
    SELECT 1
    FROM `my-project.otel_v1.otel_metrics` AS n
    WHERE n.timestamp >= TIMESTAMP '2026-01-01' AND n.timestamp < TIMESTAMP '2026-03-01'
      AND n.timestamp = m.timestamp
      AND n.time_unix_nano = m.time_unix_nano
      AND n.receive_time = m.receive_time
      AND n.receive_time_unix_nano = m.receive_time_unix_nano
      AND (n.service_name = m.service_name OR (n.service_name IS NULL AND m.service_name IS NULL))
      AND n.metric_name = m.metric_name
      AND n.point_fingerprint = m.point_fingerprint
  )
GROUP BY day, m.service_name
ORDER BY day, m.service_name;
```

`otel_quarantine` has no unique row ID or fingerprint column, so it uses a
per-day, per-service count check instead. This is a **lower-bound check only**:
it catches a copy that landed fewer `v1` rows than `v0alpha2` had below the
cutoff (or skipped more `v0alpha2` rows than `v1` received after the cutoff),
but it cannot detect missing copied rows if native `v1` quarantine rows for the
same service and day mask the shortfall.

```sql
-- Quarantine: lower-bound per-day, per-service count check
WITH rows_by_source AS (
  SELECT 'v0alpha2' AS source, service_name, ingest_time
  FROM `my-project.otel_v0alpha2.otel_quarantine`
  WHERE ingest_time >= TIMESTAMP '2026-01-01' AND ingest_time < TIMESTAMP '2026-03-01'
  UNION ALL
  SELECT 'v1' AS source, service_name, ingest_time
  FROM `my-project.otel_v1.otel_quarantine`
  WHERE ingest_time >= TIMESTAMP '2026-01-01' AND ingest_time < TIMESTAMP '2026-03-01'
)
SELECT
  DATE(r.ingest_time) AS day,
  r.service_name,
  COUNTIF(r.source = 'v0alpha2' AND (c.cutoff IS NULL OR r.ingest_time < c.cutoff)) AS v0alpha2_to_copy,
  COUNTIF(r.source = 'v1' AND (c.cutoff IS NULL OR r.ingest_time < c.cutoff)) AS v1_before_cutoff,
  COUNTIF(r.source = 'v0alpha2' AND r.ingest_time >= c.cutoff) AS v0alpha2_skipped,
  COUNTIF(r.source = 'v1' AND r.ingest_time >= c.cutoff) AS v1_after_cutoff
FROM rows_by_source AS r
LEFT JOIN `my-project.otel_migration.v1_cutoffs_quarantine` AS c
  ON (c.service_name = r.service_name OR (c.service_name IS NULL AND r.service_name IS NULL))
GROUP BY day, r.service_name
HAVING v1_before_cutoff < v0alpha2_to_copy OR v0alpha2_skipped > v1_after_cutoff
ORDER BY day, r.service_name;
```

For spans, list the `v0alpha2` spans that `v1` lacks, matched on the identity
that `otel_spans_dedup` uses:

```sql
SELECT DATE(s.start_time) AS day, COUNT(*) AS missing_spans
FROM `my-project.otel_v0alpha2.otel_spans` AS s
WHERE s.start_time >= TIMESTAMP '2026-01-01' AND s.start_time < TIMESTAMP '2026-03-01'
  AND NOT EXISTS (
    SELECT 1
    FROM `my-project.otel_v1.otel_spans` AS n
    WHERE n.start_time >= TIMESTAMP '2026-01-01' AND n.start_time < TIMESTAMP '2026-03-01'
      AND n.start_time = s.start_time
      AND n.start_time_unix_nano = s.start_time_unix_nano
      AND (n.service_name = s.service_name OR (n.service_name IS NULL AND s.service_name IS NULL))
      AND n.trace_id = s.trace_id
      AND n.span_id = s.span_id
      AND n.name = s.name
  )
GROUP BY day
ORDER BY day;
```

##### 4. Rollback runbook (14–30 day retention window)

1. Point collector deployments back to `dataset: otel_v0alpha2` and roll back the
   exporter binary/image to the `v0alpha2` release.
2. Repoint Dataform `vars.source_dataset` and dashboard queries to
   `otel_v0alpha2`.
3. Any telemetry written solely to `otel_v1` during the canary window can be
   replayed into `otel_v0alpha2` from GCS OTLP JSONL archives using the `v0alpha2`
   build of `bq-otel-backfill` (or queried directly in `otel_v1` during the soak
   period). Remove `prevent_destroy` and drop `otel_v0alpha2` only after the
   14–30 day retention window closes with zero rollback triggers and the window
   checks in step 3 of the SQL migration runbook return no rows for any table.

## Helm chart upgrades

### `serviceAccount.create: false` with empty `serviceAccount.name`

When `serviceAccount.create` is `false` and `serviceAccount.name` is empty or
omitted, the chart now sets `spec.template.spec.serviceAccountName` to
`"default"` (standard Helm convention) instead of `"<release>-sa"`.

If your cluster pre-provisions a Kubernetes ServiceAccount named `<release>-sa`
(for example with a GKE Workload Identity Federation annotation) while passing
`serviceAccount.create: false` and leaving `serviceAccount.name` empty, set
`serviceAccount.name: "<release>-sa"` explicitly before upgrading so pods keep
using that ServiceAccount instead of falling back to `"default"`.

### Live upgrade guards for PersistentVolumeClaim and ServiceAccount deletions

Earlier chart revisions evaluated `persistence.enabled` and
`serviceAccount.create` with raw Go template truthiness, so string values such
as `--set-string persistence.enabled=false` or YAML `serviceAccount.create: "false"`
evaluated as truthy and created release-owned `PersistentVolumeClaim/<release>-queue`
or `ServiceAccount/<name>` resources. The chart now parses boolean flags
strictly, so `"false"` evaluates as `false` and omits those manifests.

To prevent accidental data loss or broken pod identity during live `helm upgrade`,
`templates/pvc.yaml` and `templates/serviceaccount.yaml` inspect the cluster via
Helm `lookup` whenever `.Release.IsUpgrade` is `true` and a release-owned PVC or
ServiceAccount (`app.kubernetes.io/managed-by: Helm`, matching
`meta.helm.sh/release-name` and `meta.helm.sh/release-namespace`, and without a
non-empty `app.kubernetes.io/name` label for another chart) would be omitted or
replaced (including renaming `serviceAccount.name` away from `<release>-sa`
while `serviceAccount.create: true`) without an exact
`helm.sh/resource-policy: keep` annotation (case-sensitive, no surrounding
whitespace). Same-release objects belonging to umbrella parent charts, sibling
subcharts, or post-renderers that carry a different non-empty
`app.kubernetes.io/name` label are ignored. An **unlabelled**, parent-owned
ServiceAccount or PVC in the same release (as well as any
`app.kubernetes.io/name: bigquery-otel-collector` object) is still refused by
the guard, so label parent-owned resources with the parent chart's
`app.kubernetes.io/name` or annotate them with `helm.sh/resource-policy=keep`.

> **Lookup scope, RBAC, rollback, and offline rendering notes:**
> - **Targeted `get` lookups only:** `templates/serviceaccount.yaml` looks up
>   only the incoming `serviceAccount.name` (when non-empty) and `<release>-sa`
>   so live upgrades do not require namespace-wide `list` RBAC. Because it does
>   not list all ServiceAccounts in the namespace, a previously release-owned
>   custom ServiceAccount can still be deleted if its name is removed from values
>   (set back to `""`) or changed to a different name in the same upgrade
>   (whether `serviceAccount.create` is `false` or `true`). Always run
>   `helm get values <release> -n <namespace> --all` before upgrading.
> - **Restoring a kept resource (`helm upgrade` vs. `helm rollback`):** After
>   keeping a PVC or ServiceAccount through a cutover with
>   `helm.sh/resource-policy=keep`, restoring it via another `helm upgrade` with
>   the restored values works cleanly, whereas `helm rollback` may not cleanly
>   reconcile a kept resource across revisions.
> - **Kubernetes RBAC requirements:** During live `helm upgrade` and
>   `helm upgrade --dry-run=server`, when a guard evaluates `lookup`, the caller
>   needs RBAC `get` permission in the release namespace (core `""` API group) on
>   `persistentvolumeclaims` when omitting `<release>-queue`, and on
>   `serviceaccounts` when `serviceAccount.create: false` **or** when
>   `serviceAccount.create: true` with a custom `serviceAccount.name` different
>   from `<release>-sa`. Helm treats `404 NotFound` as an empty map, whereas an
>   RBAC `403 Forbidden` or other API error fails the template render closed
>   rather than silently bypassing the guard.
> - **Offline rendering:** Helm's `lookup` function only queries the cluster
>   during live `helm upgrade` and `helm upgrade --dry-run=server`. Offline
>   `helm template` and client-side `helm upgrade --dry-run` (or
>   `--dry-run=client`) receive an empty map from `lookup`, so these guards do
>   not run in offline GitOps rendering pipelines. Inspect live values and
>   cluster resources before syncing rendered manifests.

When a guard blocks an upgrade, **never retry `helm upgrade` with a bare single
`--set` flag**: Helm resets every omitted value back to chart defaults unless
you pass your complete values file (`-f <values.yaml>` with the normalized
boolean) or `--reuse-values` alongside `--set`. For example, retrying a legacy
release that had `serviceAccount.create: "false"` and
`serviceAccount.name: gke-identity` with only `--set serviceAccount.create=true`
drops `serviceAccount.name`, switches pods to `<release>-sa`, and deletes
`gke-identity`.

- **Keep a release-owned PVC (`<release>-queue`)**:
  - Reapply your complete values file (`-f <values.yaml>` with boolean
    `persistence.enabled: true`) or run
    `helm upgrade <release> <chart> -n <namespace> --reuse-values --set persistence.enabled=true`
    to keep Helm managing the PVC, **or** annotate the PVC so Helm leaves it
    intact before retrying with your complete target values file (or
    `--reuse-values` plus your target cutover overrides):
    ```bash
    kubectl annotate pvc <release>-queue -n <namespace> helm.sh/resource-policy=keep
    ```
  - Annotating `helm.sh/resource-policy=keep` while leaving `persistence.enabled`
    `false` keeps `<release>-queue` intact on disk *unmounted* and disables
    `file_storage`, which strands any buffered bbolt batches. To keep pods
    actively mounting an unmanaged `<release>-queue`, also set
    `persistence.enabled: true` and `persistence.existingClaim: "<release>-queue"`.
  - When cutting over to `persistentQueue.enabled=true` (StatefulSet), annotate
    `helm.sh/resource-policy=keep` first and drain `<release>-queue` before the
    switch because the StatefulSet mounts new
    `file-storage-<release>-<ordinal>` PVCs rather than `<release>-queue`.
- **Intentionally remove a release-owned PVC (`<release>-queue`)**:
  - Kubernetes adds the `kubernetes.io/pvc-protection` finalizer to mounted
    PVCs, so `kubectl delete pvc` on a PVC still mounted by a running collector
    pod leaves it stuck in `Terminating` (and Helm's `lookup` still sees the
    PVC until deletion completes).
  - Never run step (1)'s retry with bare `--reuse-values` alone when the saved
    release has `persistence.enabled: true`: because the rejected upgrade never
    saved your changes, bare `--reuse-values` restores `persistence.enabled: true`
    and keeps `<release>-queue` mounted.
  - Drain any buffered queue records first, then choose one of two clean paths:
    1. **Zero-downtime cutover:** annotate `helm.sh/resource-policy=keep`, run
       `helm upgrade` with your complete target values file
       (`-f <target-values.yaml>`) or
       `--reuse-values --set persistence.enabled=false` so the upgraded
       workload unmounts `<release>-queue`, verify running pods have rolled out
       without mounting `<release>-queue`, and only then delete the unmounted
       PVC:
       ```bash
       kubectl annotate pvc <release>-queue -n <namespace> helm.sh/resource-policy=keep
       helm upgrade <release> <chart> -n <namespace> --reuse-values --set persistence.enabled=false
       # Or use -f <target-values.yaml> containing persistence.enabled: false
       # Verify running pods have rolled out without mounting <release>-queue
       kubectl delete pvc <release>-queue -n <namespace>
       ```
    2. **Scale-down cutover:** scale down or stop the collector workload, wait
       for `<release>-queue` to unmount, run
       `kubectl delete pvc <release>-queue -n <namespace>` and wait for it to
       disappear, and then retry `helm upgrade` with your complete target
       values file (`-f <target-values.yaml>`) or
       `--reuse-values --set persistence.enabled=false`.
- **Keep a release-owned ServiceAccount (`<release>-sa` or custom `serviceAccount.name`)**:
  - Reapply your complete values file (`-f <values.yaml>` with boolean
    `serviceAccount.create: true` and the existing `serviceAccount.name`) or run
    `helm upgrade <release> <chart> -n <namespace> --reuse-values --set serviceAccount.create=true`
    to keep Helm managing the existing ServiceAccount, **or** annotate it so
    Helm leaves it in place before retrying with your complete target values
    file (or `--reuse-values` plus your target cutover overrides):
    ```bash
    kubectl annotate serviceaccount <sa-name> -n <namespace> helm.sh/resource-policy=keep
    ```
  - If you preserve `<release>-sa` with `serviceAccount.create: false` and
    `serviceAccount.name` was previously empty, also pass
    `serviceAccount.name: "<release>-sa"` in your complete target values file
    (or `--reuse-values --set serviceAccount.create=false --set serviceAccount.name=<release>-sa`)
    so pods keep Workload Identity and RBAC continuity instead of falling back
    to `"default"`.
  - If the upgrade is switching `serviceAccount.name` to a different custom
    ServiceAccount while `<release>-sa` is still release-owned (whether
    `serviceAccount.create` is `false` or `true`), setting
    `serviceAccount.create=true` alone while keeping the different custom
    `serviceAccount.name` still deletes `<release>-sa` (even with
    `--reuse-values`), and the live guard blocks that rename as well. To keep
    `<release>-sa`, either restore `serviceAccount.name=""` (or
    `serviceAccount.name=<release>-sa`) alongside `serviceAccount.create=true`
    and your complete values file (or
    `--reuse-values --set serviceAccount.create=true --set serviceAccount.name=`),
    **or** annotate `<release>-sa` with `helm.sh/resource-policy=keep` so Helm
    leaves `<release>-sa` intact while switching pods to the custom
    ServiceAccount.
- **Intentionally remove a release-owned ServiceAccount or switch pods to `"default"`**:
  - Do **not** run `kubectl delete serviceaccount` before `helm upgrade` rolls
    out: deleting an active ServiceAccount while pods still reference it
    disrupts Workload Identity token refresh and breaks pod admission/startup.
  - Never run step (3) with bare `--reuse-values` alone: because the rejected
    upgrade never saved your changes, bare `--reuse-values` restores the saved
    `serviceAccount.create: true` and old `serviceAccount.name`, causing step
    (4) to delete the ServiceAccount that pods are still using.
  - Follow this zero-downtime cutover order instead:
    1. Confirm or provision the replacement ServiceAccount (if removing a custom
       ServiceAccount, update `serviceAccount.name` to the replacement
       ServiceAccount or `""` for `"default"`).
    2. Annotate the old ServiceAccount so Helm does not delete it mid-rollout:
       ```bash
       kubectl annotate serviceaccount <old-sa> -n <namespace> helm.sh/resource-policy=keep
       ```
    3. Run `helm upgrade` with your complete target values file
       (`-f <target-values.yaml>`) **or** `--reuse-values` together with every
       cutover override, and wait for the collector workload rollout to finish:
       - Switch to Kubernetes `"default"` ServiceAccount *(clearing only a
         managed custom account's `serviceAccount.name` while
         `serviceAccount.create=true` selects `<release>-sa`, not `"default"`)*:
         ```bash
         helm upgrade <release> <chart> -n <namespace> --reuse-values \
           --set serviceAccount.create=false --set serviceAccount.name=
         ```
       - Switch to an existing replacement ServiceAccount:
         ```bash
         helm upgrade <release> <chart> -n <namespace> --reuse-values \
           --set serviceAccount.create=false --set serviceAccount.name=<replacement-sa>
         ```
       - Rename while keeping `serviceAccount.create=true`:
         ```bash
         helm upgrade <release> <chart> -n <namespace> --reuse-values \
           --set serviceAccount.create=true --set serviceAccount.name=<new-sa>
         ```
    4. Verify that **both** the Deployment (or StatefulSet) **and** its running
       pods now reference the new `serviceAccountName`, and only then delete
       the old ServiceAccount:
       ```bash
       kubectl delete serviceaccount <old-sa> -n <namespace>
       ```

### Audit string-encoded booleans before Helm upgrades

Before running `helm upgrade` (especially with `--reuse-values`), inspect live
release values to verify no boolean flags were stored as quoted strings
(`"false"` or `"true"`):

```bash
helm get values <release> -n <namespace> --all
```

Normalize any string-encoded boolean values to real YAML booleans before
upgrading. In addition to `persistence.enabled` and `serviceAccount.create`,
the remaining 18 keys migrated from raw Go template truthiness to strict
`boolFlag` parsing (where string `"false"` previously evaluated as truthy),
plus `bigquery.autoCreateDataset` (migrated to `boolFlag` for strict parsing
and to prevent `<no value>` rendering rather than raw truthiness), are:

- **`persistentQueue.enabled`** *(workload kind cutover)*: string `"false"`
  previously rendered a `StatefulSet`, headless `Service`, and per-pod
  `volumeClaimTemplates`; it now renders a `Deployment`, which deletes the
  `StatefulSet` and headless `Service` on upgrade. Set boolean
  `persistentQueue.enabled: true` to stay on the `StatefulSet`, or drain
  per-pod queues before cutting over to boolean `false`.
- **Autoscaling flags**: `autoscaling.enabled`,
  `autoscaling.admittedRateMetric.enabled`, `autoscaling.queueDepthMetric.enabled`,
  and `autoscaling.queueAgeMetric.enabled`.
- **ConfigMap exporter and queue toggles**: `bigquery.autoCreateDataset`
  *(strict parsing / `<no value>` guard)*,
  `bigquery.autoCreateCompanionViews`, `bigquery.autoCreateAllowUnprunableViews`,
  `bigquery.autoCreateSearchIndexes`,
  `bigquery.{traces,logs,metrics}.requirePartitionFilter`, `quarantine.enabled`,
  `quarantine.metadataOnly`, `quarantine.requirePartitionFilter`,
  `redaction.enabled`, `redaction.disableDefaultKeys`,
  `redaction.redactLogBody`, and `sendingQueue.batch.enabled`.

The remaining `boolFlag`-validated chart keys (including
`bigquery.autoCreateTables`, `offload.enabled`, `write.backpressure.enabled`,
`networkPolicy.enabled`, `podDisruptionBudget.enabled`,
`pipelines.<signal>.enabled`, `telemetry.metrics.enabled`, and
`healthCheck.enabled`) already parsed string `"false"` as false and also
reject non-boolean values strictly (`bigquery.logs.synthesizeInsertID` and
`securityContext.*` do not use `boolFlag`), so normalize any string-encoded
booleans across the entire values file.
