# Dataform marts for the dashboards

Incremental BigQuery tables that sit on top of the exporter's companion views
(`v_gen_ai_model_costs`, `v_gen_ai_sessions`, `v_mcp_tool_usage`,
`v_gen_ai_tool_usage`, `v_gen_ai_agent_trajectory`, and opt-in
`v_gen_ai_metric_exemplars`). A view recomputes its result from the raw spans
every time a dashboard loads. A mart computes it once per run into a table that
is partitioned by day and clustered by `service_name` and its main dimension,
so a dashboard query reads a small, pruned table instead.

The marts are optional. The dashboards in [`../../dashboards`](../../dashboards)
read the views by default and switch to a mart by changing one table name (see
[Pointing the dashboards at the marts](#pointing-the-dashboards-at-the-marts)).
On an exporter dataset that requires a partition filter, the trajectory mart is
the only way to get the trajectory (see
[Datasets that require a partition filter](#datasets-that-require-a-partition-filter)).

## What is in the package

All trace actions except the declarations carry the tag `otel_marts`.
The log rollup actions `stg_logs_run_window` and `m_otel_log_volume_rollup`
carry the tag `otel_log_marts` instead, have a run window of their own and are
disabled unless `vars.enable_log_volume_rollup` is `"true"` (see
[Log rollup](#log-rollup)), so a traces-only deployment
(`dataform run --tags otel_marts`) never reads `otel_logs` and never waits on
the log rollup.
The metric exemplars actions `stg_metric_exemplars_run_window` and
`m_gen_ai_metric_exemplars` carry the tag `otel_metric_marts`, have a run window
of their own and are disabled unless `vars.enable_metric_exemplars_rollup` is
`"true"` (see [Metric exemplars](#metric-exemplars)), so `otel_marts` never
reads `v_gen_ai_metric_exemplars` on traces-only or `require_partition_filter`
datasets.
The opt-in OpenInference normalization view `stg_openinference_gen_ai_spans`
carries the tag `otel_openinference` and is disabled unless
`vars.enable_openinference_normalization` is `"true"` (see
[OpenInference normalization](#openinference-normalization)), so default runs
never create or query it and raw `otel_spans` rows are never mutated.
The opt-in BigQuery Property Graph actions `v_graph_agent_nodes`,
`v_graph_invocation_edges`, and `otel_agent_trajectory_graph` carry the tag
`otel_graph` and are disabled unless `vars.enable_property_graph` is `"true"`
(see [Agent Trajectory Property Graph (GQL)](#agent-trajectory-property-graph-gql)),
so default runs never create the graph views or execute `CREATE OR REPLACE PROPERTY GRAPH`.

| Action | Type | Reads | Partition by | Cluster by |
|:---|:---|:---|:---|:---|
| `otel_logs`, `otel_spans_dedup`, `v_gen_ai_spans`, `v_gen_ai_model_costs`, `v_gen_ai_sessions`, `v_mcp_tool_usage`, `v_gen_ai_tool_usage`, `v_gen_ai_metric_exemplars` | declaration | the exporter tables and views (not written) | | |
| `stg_run_window` | incremental | | | |
| `stg_logs_run_window` | incremental | | | |
| `stg_metric_exemplars_run_window` | incremental | | | |
| `stg_spans_dedup` | incremental | `stg_run_window`, `v_gen_ai_spans` | `DATE(start_time)` | `service_name`, `trace_id` |
| `stg_openinference_gen_ai_spans` | view | `otel_spans_dedup` | | |
| `dim_gen_ai_model_pricing` | table | | | |
| `m_gen_ai_model_costs_hourly` | incremental | `stg_run_window`, `v_gen_ai_model_costs`, `dim_gen_ai_model_pricing` | `DATE(usage_hour)` | `service_name`, `model` |
| `m_mcp_tool_usage_hourly` | incremental | `stg_run_window`, `v_mcp_tool_usage` | `DATE(usage_hour)` | `service_name`, `mcp_method_name` |
| `m_gen_ai_tool_usage_hourly` | incremental | `stg_run_window`, `v_gen_ai_tool_usage` | `DATE(usage_hour)` | `service_name`, `gen_ai_tool_name` |
| `m_gen_ai_sessions_daily` | incremental | `stg_run_window`, `v_gen_ai_sessions` | `session_start_date` | `service_name`, `agent_name` |
| `m_gen_ai_agent_trajectory` | incremental | `stg_run_window`, `stg_spans_dedup` | `DATE(start_time)` | `service_name`, `trace_id` |
| `m_otel_log_volume_rollup` | incremental | `stg_logs_run_window`, `otel_logs` | `DATE(usage_hour)` | `service_name`, `log_name`, `severity` |
| `m_gen_ai_metric_exemplars` | incremental | `stg_metric_exemplars_run_window`, `v_gen_ai_metric_exemplars` | `DATE(metric_timestamp)` | `service_name`, `metric_name` |
| `v_graph_agent_nodes` | view | `m_gen_ai_agent_trajectory` | | |
| `v_graph_invocation_edges` | view | `m_gen_ai_agent_trajectory` | | |
| `otel_agent_trajectory_graph` | operations | `v_graph_agent_nodes`, `v_graph_invocation_edges` | | |
| `assert_no_orphan_tokens` | assertion | `stg_run_window`, `stg_spans_dedup`, `m_gen_ai_agent_trajectory` | | |
| `assert_no_unhandled_cycles` | assertion | `stg_run_window`, `stg_spans_dedup`, `m_gen_ai_agent_trajectory` | | |

Every mart has the columns of its view, in the view's order, so a dashboard
query can read either. `m_gen_ai_model_costs_hourly` appends four FinOps USD
cost columns (`estimated_input_cost_usd`, `estimated_cached_input_cost_usd`,
`estimated_output_cost_usd`, `estimated_total_cost_usd`) joined from
`dim_gen_ai_model_pricing` (see [Model pricing and USD FinOps](#model-pricing-and-usd-finops)).
The only view columns left out are `status_message` of the trajectory and
`span_status_message` of the metric exemplars mart (`m_gen_ai_metric_exemplars`
leaves out `span_status_message`; see
[Access and column-level security](#access-and-column-level-security)).
The definitions are in `definitions/`: `sources/` (the declarations),
`staging/`, `dimensions/`, `marts/`, `graph/` and `assertions/`.

`stg_spans_dedup` holds one canonical row per GenAI span (the typed columns
only, never the attribute, event or link bags). The trajectory mart reads it
instead of re-reading the raw spans through the view chain on every run.

## Set up

1. Create the exporter tables and companion views first (`deploy/terraform`, or
   the collector's `auto_create` option). The trace marts read the five trace
   views above; the opt-in metric exemplars mart reads
   `v_gen_ai_metric_exemplars`; the log rollup reads the `otel_logs` table.
2. Install the Dataform CLI (`npm install -g @dataform/cli`) or use a managed
   Dataform repository.
3. Replace the placeholders in [`workflow_settings.yaml`](workflow_settings.yaml):

   | Setting | Meaning |
   |:---|:---|
   | `defaultProject` | Project the marts are written to |
   | `defaultLocation` | Location of the marts datasets. It must equal the location of the exporter dataset: a query cannot read across locations |
   | `defaultDataset`, `defaultAssertionDataset` | Datasets for the marts and the assertion views. Dataform creates them when they do not exist |
   | `vars.source_project`, `vars.source_dataset` | `project_id` and `dataset_id` of the exporter. Only read |
   | `vars.run_timestamp` | Optional ISO-8601 UTC timestamp override (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS+00:00`, with optional fractional seconds) for `stg_run_window`, `stg_metric_exemplars_run_window` and `stg_logs_run_window` (empty or omitted uses the run-start `CURRENT_TIMESTAMP()`; any non-empty value that does not match strict ISO-8601 UTC fails the `CAST`) |
   | `vars.otel_logs_table` | Name of the raw logs table in the exporter dataset (the exporter's `logs.table`, default `otel_logs` when unset or empty). Only the log rollup reads it |
   | `vars.otel_spans_dedup_view` | Name of the deduplicated spans view in the exporter dataset (`<traces.table>_dedup`, matching the exporter's `traces.table` or Terraform `spans_table`, default `otel_spans_dedup` when unset or empty). Only opt-in `stg_openinference_gen_ai_spans` reads it |
   | `vars.enable_log_volume_rollup` | `"true"` enables the log rollup actions (tag `otel_log_marts`); `"false"` (or omitting the variable) disables them, so a deployment without a logs table never runs them |
   | `vars.enable_metric_exemplars_rollup` | `"true"` enables the metric exemplars actions (tag `otel_metric_marts`); `"false"` (or omitting the variable) disables them, so traces-only deployments and `require_partition_filter` datasets without `v_gen_ai_metric_exemplars` never run them |
   | `vars.enable_openinference_normalization` | `"true"` enables the opt-in OpenInference attribute normalization view `stg_openinference_gen_ai_spans` (tag `otel_openinference`); `"false"` (or omitting the variable) disables it so default deployments never create it |
   | `vars.enable_property_graph` | `"true"` enables the opt-in BigQuery Property Graph views and DDL operation (`v_graph_agent_nodes`, `v_graph_invocation_edges`, and `otel_agent_trajectory_graph`, tag `otel_graph`); `"false"` (or omitting the variable) disables them so default deployments never create them |

   Always set `defaultProject` and `defaultLocation` in
   [`workflow_settings.yaml`](workflow_settings.yaml) before running (`--vars`
   only overrides entries under `vars:`, so leaving `defaultProject` at
   `YOUR_PROJECT_ID` would still target `YOUR_PROJECT_ID` for the destination
   tables and assertion views). Once `defaultProject` and `defaultLocation` are
   set, you can either edit `vars.source_project` and `vars.source_dataset` in
   the file or pass them on the command line:
   `dataform run --vars=source_project=my-project,source_dataset=otel`.

   ```yaml
   defaultProject: my-project
   defaultLocation: US
   defaultDataset: otel_marts
   defaultAssertionDataset: otel_marts_assertions

   vars:
     source_project: my-project
     source_dataset: otel
     run_timestamp: ""
     otel_logs_table: otel_logs
     otel_spans_dedup_view: otel_spans_dedup
     enable_log_volume_rollup: "false"
     enable_metric_exemplars_rollup: "false"
     enable_openinference_normalization: "false"
     enable_property_graph: "false"
   ```
4. Create `.df-credentials.json` with `dataform init-creds bigquery` and keep it
   out of version control (`.gitignore` in this directory lists it).
5. Grant the identity that runs Dataform (the CLI user, or the service account of
   the managed workflow) `roles/bigquery.jobUser` on the project,
   `roles/bigquery.dataViewer` on the exporter dataset and
   `roles/bigquery.dataEditor` on the marts and assertion datasets. Creating
   the datasets also needs `bigquery.datasets.create` (for example
   `roles/bigquery.user`); create them first to avoid that.
6. Check that everything compiles: `dataform compile`.

## Run

```bash
# First run, then every hour. The first run builds every table from all history.
dataform run --tags otel_marts

# Rebuild everything from the views (see "Full refresh and retention").
dataform run --tags otel_marts --full-refresh

# Optional log rollup, on its own schedule (see "Log rollup").
dataform run --tags otel_log_marts --vars=enable_log_volume_rollup=true

# Optional metric exemplars mart, on its own schedule (see "Metric exemplars").
dataform run --tags otel_metric_marts --vars=enable_metric_exemplars_rollup=true

# Optional OpenInference normalization view (see "OpenInference normalization").
dataform run --tags otel_openinference --vars=enable_openinference_normalization=true

# Optional BigQuery Property Graph views and GQL DDL (see "Agent Trajectory Property Graph (GQL)").
dataform run --tags otel_graph --vars=enable_property_graph=true
```

For an hourly schedule, run the same command from cron, Cloud Scheduler or a
managed Dataform workflow configuration that selects the tag `otel_marts`:
`0 * * * * cd /path/to/deploy/dataform && dataform run --tags otel_marts`.
The tag runs the staging table first, then the marts, then the assertions.
Run it as one workflow: do not start a second run while one is in progress, and
do not run the staging table and the marts as separate workflows.

With a managed Dataform repository, use this directory as the repository root,
set the compilation variables `source_project` and `source_dataset` in the
release configuration and select the tag `otel_marts` in the workflow
configuration.

## Refresh model and freshness

Every incremental run recomputes a rolling window and replaces the rows of that
window in one transaction (`DELETE` then `INSERT`). Let `T` be the start time of
a run. Then

```
window_start = TIMESTAMP_TRUNC(TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 3 HOUR), HOUR)
```

so `T - 4h < window_start <= T - 3h`: the lookback `L` is 3 to 4 hours.
`stg_run_window` captures `T` and `window_start` once at the start of the
invocation (or from `vars.run_timestamp` when set; on a full refresh, it seeds
`window_start = 1970-01-01 00:00:00+00`) with `is_committed = FALSE`,
and every incremental action and assertion reads `stg_run_window.window_start`
so the whole DAG shares a single cutoff even if execution crosses an hour
boundary. `m_gen_ai_agent_trajectory` depends on `stg_spans_dedup` and the four
trace aggregate marts, acting as the commit barrier of the trace DAG: its
`post_operations` commit the trajectory table, run
`ASSERT NOT EXISTS` checks equivalent to `assert_no_unhandled_cycles` and
`assert_no_orphan_tokens` over `start_time >= context_start`, and only then set
`stg_run_window.is_committed = TRUE`. The log rollup and metric exemplars mart
are not part of this barrier: each has its own window (`stg_logs_run_window`
and `stg_metric_exemplars_run_window`), which only its own `post_operations`
commit (see [Log rollup](#log-rollup) and [Metric exemplars](#metric-exemplars)). If any staging action, mart, or assertion
check fails (including on a full refresh), `stg_run_window.is_committed` remains
`FALSE`; on the next incremental run, `stg_run_window` retains the uncommitted
`prev_window_start` (including the `1970-01-01 00:00:00+00` epoch cutoff after a
failed full refresh) via `LEAST(candidate_window_start, prev_window_start)` so
every staging table, mart, and assertion automatically re-covers the failed
window across retries. In addition, `m_gen_ai_agent_trajectory` includes any trace in the 24-hour
`context_start` window that has a staged span in `stg_spans_dedup` not yet
present in the trajectory mart (or an emitted mart row dominated by an earlier
staged span in the 7-day lookback, so incremental runs and backdated
`--vars=run_timestamp` backfills self-heal), and both assertions validate staged and emitted
spans across the full 24-hour `context_start` window. A first run or a full
refresh uses the Unix epoch as `window_start` and rebuilds everything.

| Mart | What one run recomputes | Row is exact when |
|:---|:---|:---|
| `stg_spans_dedup` | spans with `start_time >= window_start` (plus dominated duplicate cleanup in `[window_start - 24h, window_start)`) | the span reached the exporter table before the run |
| `m_gen_ai_model_costs_hourly`, `m_mcp_tool_usage_hourly`, `m_gen_ai_tool_usage_hourly` | hours with `usage_hour >= window_start` | all spans of the hour reached the exporter table before the run |
| `m_gen_ai_sessions_daily` | UTC dates with `session_start_date >= DATE(window_start)` | all spans of the date reached the exporter table before the run |
| `m_gen_ai_agent_trajectory` | every trace with a span at or after `window_start`, over the spans at or after `window_start - 24h` | the trace has no span before `window_start - 24h` (see below) |
| `m_otel_log_volume_rollup` | non-GenAI hourly log rollups with `timestamp >= window_start` of `stg_logs_run_window` (`usage_hour >= window_start`) | all logs of the hour reached raw `otel_logs` before the run |
| `m_gen_ai_metric_exemplars` | GenAI metric exemplars with `metric_timestamp >= window_start` of `stg_metric_exemplars_run_window` | all metric points and linked spans of the window reached the exporter tables before the run |

### When to run

**Run delay after the window end.** A row is final only after the ingestion
watermark has passed the end of its window: the point after which no span that
starts in the window can still reach the table. A span reaches the table later
than its start by its own duration, the export delay of the collector (batching
and retries) and the `max_staleness` of the table, if you set one. Rows of the
latest hours are therefore provisional, and each later run inside the lookback
replaces them with the then-current result. Do not read the latest 3 to 4 hours
as final.

Hour `H` is rewritten by every run with `T < H + 4h`, that is, until 3 hours
after the hour ends. With runs every `g` hours, a span is reflected in its hour
whenever it is ingested less than `3h - g` after the end of its hour: 2 hours
for hourly runs. A span ingested later is not reflected until the next full
refresh. Choose `g` and the lookback so that the ingestion delay of your deployment
plus `g` stays below 3 hours. To widen the lookback, change `INTERVAL 3 HOUR`
in `stg_run_window` (which `stg_spans_dedup`, the five marts and the two
assertions read), in `stg_metric_exemplars_run_window` (which
`m_gen_ai_metric_exemplars` reads) and in `stg_logs_run_window` (which `m_otel_log_volume_rollup` reads);
a conformance test fails when they differ.

Run at least every 3 hours: the hours between the window of one run and the
window of the next run are not recomputed, so a gap longer than the lookback
leaves them with rows computed before the gap. Running on an hourly schedule
prevents future lookback gaps; to repair an already-expired gap longer than the
lookback window, run a targeted backfill (`--vars=run_timestamp=...` or a
temporarily widened lookback) or `dataform run --tags otel_marts --full-refresh`
(`--tags otel_log_marts` for the log rollup).

### Log rollup

`m_otel_log_volume_rollup` counts the non-GenAI log records of each hour,
service, log and severity straight from the raw logs table, with a bounded
`DELETE` + `INSERT` of its window rather than a full-table `MERGE`. It is
optional and separate from the trace marts:

- **Opt-in.** Its two actions are disabled unless
  `vars.enable_log_volume_rollup` is `"true"`
  (`--vars=enable_log_volume_rollup=true`, or set it in
  `workflow_settings.yaml`). With the default, an untagged `dataform run` on
  a traces-only deployment does not read a logs table that does not exist.
- **Own tag.** They carry `otel_log_marts`, not `otel_marts`, so
  `dataform run --tags otel_marts` runs and commits the trace marts alone, and
  the rollup can run on its own schedule with
  `dataform run --tags otel_log_marts`.
- **Own run window.** `stg_logs_run_window` runs the same statements as
  `stg_run_window` (the same lookback and `vars.run_timestamp` override), but
  only the `post_operations` of `m_otel_log_volume_rollup` set its
  `is_committed = TRUE`, after the rollup's `DELETE` + `INSERT` has committed.
  A logs-only run therefore starts its next run at the bounded lookback cutoff
  instead of rescanning from `1970-01-01`, and a failed rollup leaves the
  window uncommitted so the next run replays it.
- **Scan size.** The rollup filters raw `otel_logs` on
  `timestamp >= window_start` and BigQuery prunes whole partitions, so on the
  default `DAY`-partitioned table each run of the 3 to 4 hour window reads, and
  bills, every day partition that the window touches: today's so far, plus
  yesterday's in the first hours after midnight UTC. Hourly partitions
  (`logs.partition_granularity: HOUR`, Terraform `logs_partition_type`) cut
  that to the window. The first build and every `--full-refresh` start from
  `1970-01-01` and read every partition the table still holds; only the
  table's partition expiration (`logs.partition_expiration_days`, Terraform
  `logs_partition_expiration_days`) bounds them.
- **Configurable table.** The declaration `otel_logs` takes its name from
  `vars.otel_logs_table` (default `otel_logs`); set it to the exporter's
  `logs.table` when that is renamed.
- **Canonical severity.** `severity` and `severity_number` are the Cloud
  Logging `LogSeverity` pair that `otel_logs_as_alllogs` reports (the same
  expression, resolved once per record), and `error_count` counts the records
  whose resolved severity is `ERROR`, `CRITICAL`, `ALERT` or `EMERGENCY`.
- **Recomputing older hours after filter updates.** Existing deployments whose
  rollup table still includes older hours counted before the
  `gen_ai.evaluation.name` exclusion can recompute those hours while raw
  `otel_logs` still retains them via targeted
  `dataform run --tags otel_log_marts --vars=enable_log_volume_rollup=true,run_timestamp=<ISO-8601 UTC>`
  backfills (setting `run_timestamp` to the target start hour plus the 3-hour
  lookback, consistent with [When to run](#when-to-run)) or a one-time
  `--full-refresh` with `--tags otel_log_marts` and
  `--vars=enable_log_volume_rollup=true` (see
  [Full refresh and retention](#full-refresh-and-retention): `--full-refresh`
  deletes all hours from `1970-01-01` and only re-inserts hours still present
  in raw `otel_logs`, even with `protected: true`).

### Metric exemplars

`m_gen_ai_metric_exemplars` materializes `v_gen_ai_metric_exemplars` into a
table partitioned by `DATE(metric_timestamp)` and clustered by `service_name`
and `metric_name`, using a bounded `DELETE` + `INSERT` of its window in one
transaction:

- **Opt-in.** `stg_metric_exemplars_run_window` and `m_gen_ai_metric_exemplars`
  carry the tag `otel_metric_marts` and are disabled unless
  `vars.enable_metric_exemplars_rollup` is `"true"`
  (`dataform run --tags otel_metric_marts --vars=enable_metric_exemplars_rollup=true`).
  Traces-only deployments and datasets where `otel_spans` enforces
  `require_partition_filter` therefore never fail `otel_marts`.
- **Own run window.** `stg_metric_exemplars_run_window` runs the same statements
  as `stg_run_window` and is committed only by `m_gen_ai_metric_exemplars`'s
  `post_operations` after its `DELETE` + `INSERT` commits.
- **Scan size.** `m_gen_ai_metric_exemplars` filters `v_gen_ai_metric_exemplars`
  on `metric_timestamp >= window_start` (pruning `otel_metrics` partitions to
  the window), while the view joins `otel_spans_dedup` on `(trace_id, span_id)`
  and a per-row `[-24h, +1h]` window without a constant `otel_spans.start_time`
  filter and therefore reads all retained `otel_spans` partitions on each run
  (bounded by `spans_partition_expiration_days`; for ad-hoc bounded span scans,
  call `tvf_gen_ai_metric_exemplars`).
- **CLS-safe projection.** `m_gen_ai_metric_exemplars` leaves out
  `span_status_message` so policy-tagged span status text is never copied into
  an untagged Dataform table under `enable_column_level_security`.

### OpenInference normalization

`stg_openinference_gen_ai_spans` is an opt-in read-time BigQuery view over
`otel_spans_dedup` for workloads that emit OpenInference attributes (such as
Arize Phoenix, LlamaIndex, or LangChain instrumentors) alongside official
OpenTelemetry GenAI spans. It never mutates raw `otel_spans` or `otel_logs`
rows:

- **Opt-in and isolated.** `stg_openinference_gen_ai_spans` carries the tag
  `otel_openinference` and is disabled unless
  `vars.enable_openinference_normalization` is `"true"`
  (`dataform run --tags otel_openinference --vars=enable_openinference_normalization=true`).
  It reads `otel_spans_dedup` directly without joining or modifying any run
  window (`stg_run_window`, `stg_logs_run_window`, or
  `stg_metric_exemplars_run_window`), and preserves direct `start_time`
  partition-filter pushdown.
- **OTel `gen_ai.*` precedence.** Normalized GenAI columns apply `COALESCE`
  with official OpenTelemetry `gen_ai.*` keys ahead of OpenInference fallbacks,
  while `adk_session_id` (`gcp.vertex.agent.session_id` -> `gen_ai.conversation.id`
  -> `session.id`) and `adk_user_id` (`user.id` -> `gen_ai.user.id`) deliberately
  mirror `v_gen_ai_spans` precedence, matching
  `schema.OpenInferenceGenAISpansViewQuery`:
  - `gen_ai_operation_name`: `gen_ai.operation.name` over `openinference.span.kind` (`LLM` -> `chat`, `TOOL` -> `execute_tool`, `AGENT` -> `invoke_agent`, `EMBEDDING` -> `embeddings`; any other non-empty `openinference.span.kind` value passes through as-is, trimmed and lowercased)
  - `gen_ai_request_model` / `gen_ai_response_model`: `gen_ai.request.model` / `gen_ai.response.model` over `llm.model_name`
  - `gen_ai_usage_input_tokens` / `gen_ai_usage_output_tokens` / `gen_ai_usage_total_tokens`: `gen_ai.usage.input_tokens` / `gen_ai.usage.output_tokens` over `llm.token_count.prompt` / `llm.token_count.completion` / `llm.token_count.total`
  - `llm_invocation_parameters`: `llm.invocation_parameters` (string or JSON object)
  - `gen_ai_tool_name`: `gen_ai.tool.name` over `tool.name`
  - `gen_ai_conversation_id` / `adk_session_id` / `adk_user_id`: `gen_ai_conversation_id` orders `gen_ai.conversation.id` -> `gcp.vertex.agent.session_id` -> `session.id`; `adk_session_id` (`gcp.vertex.agent.session_id` -> `gen_ai.conversation.id` -> `session.id`) and `adk_user_id` (`user.id` -> `gen_ai.user.id`) mirror `v_gen_ai_spans`
  - `input_value` / `output_value`: `gen_ai.input.messages` / `gen_ai.output.messages` over `input.value` / `output.value`
- **Configurable dedup view.** The declaration `otel_spans_dedup` takes its
  name from `vars.otel_spans_dedup_view` (default `otel_spans_dedup`); set it
  to `<traces.table>_dedup` when the exporter's `traces.table` (or Terraform
  `spans_table`) is renamed.
- **CLS-safe projection and payload governance.** `stg_openinference_gen_ai_spans`
  omits `status.message` (`status_message`) and raw attribute/event/link bags
  so it stays safe when `enable_column_level_security` is enabled. Because
  `input_value`, `output_value`, and `llm_invocation_parameters` project prompt
  and completion payloads from untagged JSON `attributes`, treat them as
  sensitive payloads: `stg_openinference_gen_ai_spans` is an invoker-rights
  view, so readers still require BigQuery read access on the underlying
  `otel_spans_dedup` view/table (or publish an authorized view in a separate
  dataset for least-privilege access).

### Agent Trajectory Property Graph (GQL)

`v_graph_agent_nodes`, `v_graph_invocation_edges`, and
`otel_agent_trajectory_graph` (`definitions/graph/`) expose an opt-in BigQuery
Property Graph over `m_gen_ai_agent_trajectory` for multi-hop GQL
(`GRAPH_TABLE(...)`) trajectory queries across agent delegations and tool calls:

- **Opt-in and isolated.** All three actions carry the tag `otel_graph` and are
  disabled unless `vars.enable_property_graph` is `"true"`
  (`dataform run --tags otel_graph --vars=enable_property_graph=true`, after
  `otel_marts` has materialized `m_gen_ai_agent_trajectory`). Default
  `dataform run --tags otel_marts` runs never create or touch them.
- **Trace-scoped node and edge model.** `v_graph_agent_nodes` projects
  trace-scoped `TrajectoryNode` rows grouped by `(trace_id, service_name,
  node_name)` and keyed by injective JSON-array `node_id`
  (`CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, node_name]))` and
  `CONCAT('tool:', TO_JSON_STRING([trace_id, service_name, node_name]))`), with
  leaf-safe token sums (`is_token_leaf`). Scoping vertices by `trace_id`
  prevents multi-hop traversals from cross-wiring unrelated traces that share
  the same `(service_name, node_name)`. Note the per-trace vertex granularity:
  if the same agent name is invoked multiple times within one trace (for
  example in an intra-trace retry loop), those spans share one `(trace_id,
  service_name, node_name)` vertex while each invocation remains a distinct
  `InvocationEdge` keyed by `span_id`. `v_graph_invocation_edges` deduplicates
  spans per `(trace_id, service_name, span_id)` and projects directed
  `InvocationEdge` rows keyed by injective `edge_id` for both agent-to-tool
  invocations (`edge_type = 'agent_tool'`) and same- or cross-service
  agent-to-agent delegations (`edge_type = 'agent_delegation'`). Both views
  resolve each span's owning agent via trajectory attribution first
  (`agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]`, then
  `nearest_agent_name`, then `gen_ai_agent_name`) so child `execute_tool` or
  `chat` spans whose `gen_ai_agent_name` fell back to `service_name` still
  attach to their owning agent. Errors are
  flagged when `status_code = 2 OR error_type IS NOT NULL` (with blank
  `error_type` normalized to `NULL` via `NULLIF(TRIM(error_type), '')`).
  `otel_agent_trajectory_graph` (`type: "operations"`, `hasOutput: true`) runs
  `CREATE OR REPLACE PROPERTY GRAPH` with explicit `PROPERTIES (...)` lists
  (aligned with `deploy/terraform/property_graph.tf`).
- **Path-mode safety and traversal working-set bounds.** Quantified multi-hop
  queries use `MATCH TRAIL` so intra-trace loops never traverse the same
  invocation edge twice, and filter on `first_seen_time` or `start_time` (for
  example the last 7 days) to narrow the `GRAPH_TABLE` traversal working set
  and result rows. Because `v_graph_agent_nodes` and `v_graph_invocation_edges`
  aggregate (`GROUP BY`) and deduplicate (`QUALIFY`) over
  `m_gen_ai_agent_trajectory`, outer `GRAPH_TABLE` time predicates do not push
  down to prune `DATE(start_time)` partitions on `m_gen_ai_agent_trajectory`,
  so bytes scanned grow with mart retention; operators who need
  partition-pruned graph scans should bound `m_gen_ai_agent_trajectory`
  partition expiration or add an identical raw `start_time` predicate inside
  `normalized_spans` in both `v_graph_agent_nodes.sqlx` and
  `v_graph_invocation_edges.sqlx` so edges never reference filtered-out nodes.
- **CLS-safe projection.** Both views read only `m_gen_ai_agent_trajectory` and
  omit `status_message` and raw attribute/event/link bags.

Sample multi-hop GQL queries (replace project and dataset; kept in exact parity
with `property_graph_sample_queries` in `deploy/terraform/property_graph.tf`):

1. Multi-hop agent delegation paths (`LET` + `RETURN` computes horizontal
   `SUM(e.duration_ms)` over the quantified edge group variable `e`; note that
   `total_path_duration_ms` sums cumulative nested hop span durations rather
   than wall-clock latency):

```sql
SELECT
  ancestor_agent,
  leaf_agent,
  service_name,
  COUNT(*) AS path_count,
  AVG(hop_count) AS avg_hops,
  SUM(total_duration_ms) AS total_path_duration_ms
FROM GRAPH_TABLE(
  `my-project.otel_marts.otel_agent_trajectory_graph`
  MATCH TRAIL (src:TrajectoryNode)-[e:InvocationEdge WHERE e.edge_type = 'agent_delegation']->{1,5}(dst:TrajectoryNode)
  WHERE src.node_type = 'agent'
    AND dst.node_type = 'agent'
    AND src.first_seen_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
  LET total_duration_ms = SUM(e.duration_ms)
  LET hop_count = ARRAY_LENGTH(e)
  RETURN
    src.trace_id AS trace_id,
    src.node_name AS ancestor_agent,
    dst.node_name AS leaf_agent,
    src.service_name AS service_name,
    hop_count,
    total_duration_ms
)
GROUP BY ancestor_agent, leaf_agent, service_name
ORDER BY path_count DESC
LIMIT 20;
```

2. Delegation chains from an ancestor agent to failing tool invocations:

```sql
SELECT
  ancestor_agent,
  target_tool,
  service_name,
  COUNT(*) AS failing_paths,
  COUNT(DISTINCT failing_edge_id) AS distinct_failing_calls,
  AVG(delegation_hops + 1) AS avg_hops
FROM GRAPH_TABLE(
  `my-project.otel_marts.otel_agent_trajectory_graph`
  MATCH TRAIL (src:TrajectoryNode)-[d:InvocationEdge WHERE d.edge_type = 'agent_delegation']->{0,4}(caller:TrajectoryNode)-[call:InvocationEdge WHERE call.edge_type = 'agent_tool' AND (call.status_code = 2 OR call.error_type IS NOT NULL)]->(dst:TrajectoryNode)
  WHERE src.node_type = 'agent'
    AND caller.node_type = 'agent'
    AND dst.node_type = 'tool'
    AND call.start_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
  COLUMNS (
    src.trace_id AS trace_id,
    src.node_name AS ancestor_agent,
    dst.node_name AS target_tool,
    src.service_name AS service_name,
    call.edge_id AS failing_edge_id,
    ARRAY_LENGTH(d) AS delegation_hops
  )
)
GROUP BY ancestor_agent, target_tool, service_name
ORDER BY failing_paths DESC
LIMIT 20;
```

3. Top agent-to-tool invocation fanout (note that `execute_tool` attribution is
   same-service because `agent_path` and `nearest_agent_name` are computed per
   `(trace_id, service_name)`; cross-service `execute_tool` spans whose parent
   agent span lives in a different service fall back to `service_name` as the
   owning agent node):

```sql
SELECT
  agent_name,
  tool_name,
  service_name,
  COUNT(*) AS call_count,
  COUNTIF(status_code = 2 OR error_type IS NOT NULL) AS error_count,
  AVG(duration_ms) AS avg_duration_ms
FROM GRAPH_TABLE(
  `my-project.otel_marts.otel_agent_trajectory_graph`
  MATCH (src:TrajectoryNode)-[call:InvocationEdge WHERE call.edge_type = 'agent_tool']->(dst:TrajectoryNode)
  WHERE src.node_type = 'agent'
    AND dst.node_type = 'tool'
    AND call.start_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
  COLUMNS (
    src.trace_id AS trace_id,
    src.node_name AS agent_name,
    dst.node_name AS tool_name,
    src.service_name AS service_name,
    call.status_code AS status_code,
    call.error_type AS error_type,
    call.duration_ms AS duration_ms
  )
)
GROUP BY agent_name, tool_name, service_name
ORDER BY call_count DESC
LIMIT 20;
```

### Lookback completeness bound

A recomputed row is complete only when everything it depends on lies inside the
range the run reads. For the hourly marts this is the hour itself and for the
session mart the UTC date. The trajectory is different, because the view
connects a span to a parent up to 24 hours before it and to children up to 24
hours after it, and numbers `step_index` over the whole trace. A trace is exact
when the first event of the trace is at or after `window_start - 24h`, that is,
when every one of its spans starts in the range the run reads. Spans older than
that are never rewritten or included in topology reconstruction (incremental
runs only inspect a bounded 8-day lookback in `stg_spans_dedup` before
`window_start`, covering the 24-hour context shift plus the 7-day lookback
before `window_start - 24h` in `m_gen_ai_agent_trajectory` and the assertions,
to suppress cross-window duplicate redeliveries, purge pre-existing dominated
staged rows in `[window_start - 24h, window_start)`, self-heal prior-dominated
duplicate mart rows on incremental runs and `--vars=run_timestamp` backfills,
and flag any remaining duplicate mart rows; `--full-refresh` skips the lookback
scan with an empty typed `prior_dominated_spans` table; pre-upgrade duplicates
already older than `window_start - 24h` can be cleared while raw history is
retained via a targeted `--vars=run_timestamp=...` backfill covering the later
copy when the copies are at most 8 days apart, or by `--full-refresh` on
unprotected tables), so these are
corrected only by a full refresh:

- a parent that arrives after its trace has left the window,
- a child that starts more than 24 hours after its parent,
- the `step_index`, `depth` and `agent_path` of a trace whose first span is
  older than `window_start - 24h`.

Spans that reach the table after their trace has left the window are likewise
not picked up until a full refresh.

### What the refresh does not promise

The refresh is an idempotent recomputation of a window. It is not
exactly-once processing: the exporter delivers spans at least once, the views
deduplicate them, and the marts recompute from the views. Nothing tracks which
spans a previous run has seen. The sessions mart is the view's result for a
UTC date and adds no pre-aggregation of its own, so a session that spans
midnight has one row per date, as in the view.

## Model pricing and USD FinOps

`dim_gen_ai_model_pricing` (`definitions/dimensions/dim_gen_ai_model_pricing.sqlx`,
`type: "table"`, tag `otel_marts`) is an operator-overridable lookup table of
USD rates per 1,000,000 tokens. It ships illustrative placeholder rows
(`example-large-model`, `example-small-model`, `example-exclusive-input-model`)
so the package never bakes in vendor list prices. Edit the `UNION ALL` rows in
`dim_gen_ai_model_pricing.sqlx` with your deployment's model names and
negotiated rates, or replace the action with a `declaration` pointing at an
externally managed billing table.

| Column | Type | Meaning |
|:---|:---|:---|
| `model` | `STRING` | Model identifier matched case-insensitively after `TRIM` against `v_gen_ai_model_costs.model` (provider-agnostic: rows with the same `model` across providers share the same rate unless you extend the join key) |
| `effective_from` | `DATE` | UTC date from which the rate row applies; `m_gen_ai_model_costs_hourly` joins the latest row with `effective_from <= DATE(usage_hour)` so price revisions preserve historical spend |
| `input_usd_per_1m_tokens` | `NUMERIC` | USD per 1,000,000 uncached input tokens (`>= 0`) |
| `cached_input_usd_per_1m_tokens` | `NUMERIC` | USD per 1,000,000 cache-read input tokens (`>= 0`) |
| `output_usd_per_1m_tokens` | `NUMERIC` | USD per 1,000,000 output tokens (`>= 0`; includes `total_reasoning_tokens` under OpenTelemetry GenAI semantic conventions) |
| `input_tokens_include_cached` | `BOOL` | `TRUE` when `gen_ai.usage.input_tokens` includes `gen_ai.usage.cache_read.input_tokens` (standard OpenTelemetry convention); `FALSE` when an SDK reports uncached input tokens separately from cache-read tokens |

`m_gen_ai_model_costs_hourly` `LEFT JOIN`s `dim_gen_ai_model_pricing` and
appends four `NUMERIC` columns after the view columns:

- `estimated_input_cost_usd`: uncached input tokens multiplied by
  `input_usd_per_1m_tokens / 1000000`. When `input_tokens_include_cached` is
  `TRUE` (or `NULL`), uncached input tokens are
  `GREATEST(COALESCE(total_input_tokens, 0) - GREATEST(COALESCE(total_cache_read_input_tokens, 0), 0), 0)`
  so cache-read tokens are never double-billed and malformed or `NULL` token
  counts cannot yield negative spend or poison a priced row; when `FALSE`,
  uncached input tokens are `GREATEST(COALESCE(total_input_tokens, 0), 0)`.
- `estimated_cached_input_cost_usd`:
  `GREATEST(COALESCE(total_cache_read_input_tokens, 0), 0)` multiplied by
  `cached_input_usd_per_1m_tokens / 1000000`.
- `estimated_output_cost_usd`: `GREATEST(COALESCE(total_output_tokens, 0), 0)`
  multiplied by `output_usd_per_1m_tokens / 1000000`.
- `estimated_total_cost_usd`: total estimated USD across uncached input, cached
  input and output tokens (applies no separate cache-write rate for
  `total_cache_creation_input_tokens`; see below).

**Missing models, invalid revisions and fanout safety.**
`m_gen_ai_model_costs_hourly` resolves the latest
`effective_from <= DATE(usage_hour)` revision for each model first, then checks
that all three rates on that winning revision are non-`NULL` and non-negative.
When a model has no matching revision (or its earliest `effective_from` is after
`DATE(usage_hour)`), or when the latest matching revision has a negative or
`NULL` rate (including when an invalid duplicate shares the same
`effective_from` date as a valid row), the hourly row is preserved and all four
`estimated_*_cost_usd` columns are `NULL` rather than coerced to `0` or falling
back to an earlier valid revision. Both the pricing lookup
(`(LOWER(TRIM(model)), effective_from)`) and the as-of join deduplicate with
`QUALIFY ROW_NUMBER() ... = 1`, so duplicate pricing rows never multiply hourly
cost rows. The mart applies no separate cache-write rate: any
`total_cache_creation_input_tokens` counted in `total_input_tokens` are billed
at the normal `input_usd_per_1m_tokens` rate because only
`total_cache_read_input_tokens` are subtracted, and
`total_cache_creation_input_tokens` is kept in the mart for inspection;
operators with cache-write surcharges can extend the pricing table and cost
query in their repository.

**Editing historical pricing rows.** Incremental runs only recompute hours
from `window_start` onward (`usage_hour >= window_start`, using the 3-hour
lookback on normal scheduled runs). Editing historical pricing rows in
`dim_gen_ai_model_pricing` therefore updates only those recent hours on a normal
run. To reprice older hours still inside raw span retention without running a
destructive `--full-refresh`, run the full `otel_marts` DAG with
`vars.run_timestamp` set to the target start hour plus the 3-hour lookback (for
example, `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`
sets `window_start = 2026-01-14 12:00:00+00` via `stg_run_window`). Because
`stg_run_window` sets only `window_start` with no `window_end` upper bound,
every mart recomputes `[window_start, now)` from raw spans; run the full
`otel_marts` tag rather than `m_gen_ai_model_costs_hourly` alone so
`m_gen_ai_agent_trajectory` commits `stg_run_window.is_committed = TRUE` and
does not leave the backdated `window_start` uncommitted for the next scheduled
run. Confirm `stg_run_window` has no older uncommitted `is_committed = FALSE`
row, and keep both `window_start` and the entire first UTC date
`DATE(window_start)` (deleted by `m_gen_ai_sessions_daily`) inside raw
retention; hours older than raw retention cannot be repriced from raw spans,
and `--full-refresh` drops all expired mart history.

**Upgrading an existing deployment.** Because an incremental run deletes and
re-inserts the active window without altering the existing table schema,
existing unprotected deployments upgrading `m_gen_ai_model_costs_hourly` should
run `dataform run --tags otel_marts --full-refresh` once so BigQuery adds the
four `estimated_*_cost_usd` columns before incremental runs resume, unless you
need to preserve expired mart history. If `m_gen_ai_model_costs_hourly` sets
`protected: true`, Dataform keeps it on the incremental path on `--full-refresh`
and leaves its existing schema unchanged, so the four cost columns are never
added by a full refresh; protected cost tables must add the four nullable
`NUMERIC` columns in place with `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`
regardless of raw retention. Note that `--full-refresh` rebuilds from the raw
spans table, and protecting the cost mart alone with `protected: true` does not
preserve expired history on a tagged full refresh: Dataform runs a
`protected: true` mart on its incremental path, while
`dataform run --tags otel_marts --full-refresh` still rebuilds the unprotected
shared `stg_run_window` with `window_start = 1970-01-01 00:00:00+00`, so
`m_gen_ai_model_costs_hourly` deletes every hour since that cutoff and only
re-inserts hours still present in the raw source (see
[Full refresh and retention](#full-refresh-and-retention)). Schema upgrades
that must preserve expired history (or upgrade a `protected: true` cost table)
should therefore add the four nullable `NUMERIC` columns in place with
`ALTER TABLE ... ADD COLUMN IF NOT EXISTS` and then run a normal incremental
run (historical rows keep `NULL` costs). Apply the raw retention check to every
post-migration run (including the first ordinary incremental run after the
schema upgrade as well as any targeted `--vars=run_timestamp=...` or
widened-lookback re-run): first confirm `stg_run_window` has no uncommitted
`is_committed = FALSE` row from a prior failed run or failed full refresh
(which widens `window_start` via `prev_window_start`, potentially back to
`1970-01-01`), and keep both the resulting `window_start` (after subtracting
the lookback) and, because `otel_marts` also runs `m_gen_ai_sessions_daily`,
the entire first UTC date `DATE(window_start)` fully inside raw retention.
Because `m_gen_ai_sessions_daily` deletes and recomputes whole UTC dates from
`00:00 UTC`, during the first 3 hours of a UTC day (`00:00..02:59 UTC`) an
ordinary incremental run (such as `02:05 UTC`, which sets `window_start` to
`23:00 UTC` of the previous UTC day `D-1`) wipes `D-1` sessions whose spans
sat in expired `00:00..01:59 UTC` raw hourly partitions under 1-day (`24h`)
retention; keeping `DATE(window_start)` intact through `02:59 UTC` (plus DAG
execution time) requires more than 26 hours of raw span retention (leave the
default `spans_partition_expiration_days = 0` for no expiration, or set
`spans_partition_expiration_days >= 2` if expiration is enabled). With the
default `spans_partition_type = "HOUR"`, leaving
`spans_partition_expiration_days = 0` triggers Terraform's
`hourly_partition_limit` warning (BigQuery's 10,000-partition / ~416-day
ceiling), so long-lived hourly tables should set
`spans_partition_expiration_days` between `2` and `416` (or choose `DAY` at
table creation for up to 10,000 daily partitions (~27 years)).
Reaching past the earliest surviving raw hour deletes mart hours between
`window_start` and that first surviving hour, and reaching a partly expired
oldest day wipes sessions from that UTC date's expired earlier hours.

## Parity with the views

For a closed range that is older than the lookback and the ingestion delay, a
mart equals its view row for row, with three documented exceptions:

- `m_gen_ai_sessions_daily.agent_name` and `.user_id` are `ANY_VALUE` picks of
  the view. They are arbitrary when a session reports more than one value, and
  the view itself can return a different value on two runs.
- `m_gen_ai_agent_trajectory` has no `status_message`, and
  `m_gen_ai_metric_exemplars` leaves out `span_status_message`.
- `m_gen_ai_model_costs_hourly` appends `estimated_input_cost_usd`,
  `estimated_cached_input_cost_usd`, `estimated_output_cost_usd` and
  `estimated_total_cost_usd` from `dim_gen_ai_model_pricing`.

Compare a mart with its view over a closed range like this (replace the
project, datasets and the range):

```sql
SELECT COUNT(*) AS rows_only_in_mart
FROM (
  SELECT TO_JSON_STRING(
    (SELECT AS STRUCT m.* EXCEPT (
      estimated_input_cost_usd,
      estimated_cached_input_cost_usd,
      estimated_output_cost_usd,
      estimated_total_cost_usd
    ))
  ) AS row_json
  FROM `my-project.otel_marts.m_gen_ai_model_costs_hourly` AS m
  WHERE usage_hour >= TIMESTAMP '2026-01-01 00:00:00+00'
    AND usage_hour < TIMESTAMP '2026-01-02 00:00:00+00'
  EXCEPT DISTINCT
  SELECT TO_JSON_STRING(v)
  FROM `my-project.otel.v_gen_ai_model_costs` AS v
  WHERE usage_hour >= TIMESTAMP '2026-01-01 00:00:00+00'
    AND usage_hour < TIMESTAMP '2026-01-02 00:00:00+00'
);
```

Swap the two `SELECT`s to count the rows only in the view. Both counts are 0
when the mart is current for the range.

## Assertions

Both assertions are views in `defaultAssertionDataset`. They return the rows
that break an invariant, and a run fails when either returns a row. They read
the staging table and the trajectory mart over the rolling 24-hour context
window anchored at `stg_run_window.window_start` (plus a bounded 7-day lookback
in `stg_spans_dedup` before `window_start - 24h` for cross-window duplicate
dominance), so they check the run that just finished.

| Assertion | A row is returned when |
|:---|:---|
| `assert_no_orphan_tokens` | a span of the trajectory mart breaks a token invariant. The `violation` column names the rule: `projected_token_differs_from_raw` (a token count is neither `NULL` nor the staged count), `rollup_token_changed` (a span that is not a token leaf has an uncovered count or lost/changed a count, or a partial leaf nulled an uncovered count), `token_leaf_without_tokens` (a token leaf with no count left), `token_double_counted_with_child` (a token leaf whose counts are all covered by emitted descendants up to 32 hops, or a partial leaf that keeps a count an emitted descendant already covers) or `span_missing_from_trajectory` (a staged span that reports tokens is not in the mart) |
| `assert_no_unhandled_cycles` | a staged span appears in the trajectory mart zero times (`span_missing_from_trajectory`: it is in a parent cycle or deeper than 16 levels, which the trajectory does not emit) or more than once (`span_in_trajectory_more_than_once`, including an emitted mart row in the context window that is dominated by an earlier staged row in the bounded 7-day lookback or a multi-row duplicate absent from the current staged context window) |

They check the invariants that make a sum of `gen_ai_usage_*_tokens` over the
rows with `is_token_leaf` count each token once, and that no span is silently
dropped from the trajectory.

Query an assertion view to see the offending rows:

```sql
SELECT * FROM `my-project.otel_marts_assertions.assert_no_orphan_tokens`;
```

`m_gen_ai_agent_trajectory` uses script variables (`DECLARE window_start`,
`DECLARE context_start`) for static partition pruning, whereas Dataform compiles
standalone `type: "assertion"` actions to BigQuery views/queries (which cannot
declare script variables with `DECLARE`), so both standalone assertions derive
their bounds from a scalar subquery over `stg_run_window` (evaluated dynamically
rather than statically pruned at plan time). On long-retention datasets, verify
bytes scanned by the standalone assertion views via BigQuery dry-run or
`INFORMATION_SCHEMA.JOBS`.

## Datasets that require a partition filter

When the exporter tables set `require_partition_filter` (Terraform), the module
leaves out `v_gen_ai_logs`, `v_gen_ai_metric_exemplars` and
`v_gen_ai_agent_trajectory` unless `allow_unprunable_views` is set, because a
query over them cannot skip partitions. This package keeps working there:

- `stg_spans_dedup` and the five aggregate marts put a time predicate on the
  view or raw table that BigQuery can use to skip partitions, in the same `SELECT`
  as the deduplication window and before it (or directly on raw `otel_logs`
  for `m_otel_log_volume_rollup`).
- `m_gen_ai_agent_trajectory` reads `stg_spans_dedup`, an ordinary table of this
  package, not the raw spans. It is therefore the only source of the trajectory
  on such a dataset.
- `m_gen_ai_metric_exemplars` (`otel_metric_marts`, disabled unless
  `vars.enable_metric_exemplars_rollup` is `"true"`) queries
  `v_gen_ai_metric_exemplars`, which joins `otel_spans` on a per-row time
  window that BigQuery cannot statically prune. Even when
  `allow_unprunable_views = true` (`auto_create.allow_unprunable_views: true`)
  creates `v_gen_ai_metric_exemplars`, BigQuery rejects every query over it
  while `otel_spans` enforces `require_partition_filter = true`. Enable
  `vars.enable_metric_exemplars_rollup` only when `v_gen_ai_metric_exemplars`
  exists and `otel_spans` does not require a partition filter
  (`require_partition_filter = false`); when `otel_spans` enforces
  `require_partition_filter = true`, keep `vars.enable_metric_exemplars_rollup`
  at `"false"` and query `tvf_gen_ai_metric_exemplars` instead.

The marts datasets themselves are ordinary tables without a partition-filter
requirement.

## Access and column-level security

The marts are ordinary tables in another dataset. Grant read access to them as
you would on the exporter dataset: they hold the same typed GenAI columns,
including `adk_user_id` and `user_id`.

With `enable_column_level_security`, the span column behind `status_message`
(and `span_status_message` in `v_gen_ai_metric_exemplars`) sits behind a policy
tag, and a table that Dataform creates carries no policy tag. The package
therefore never stages or materializes `status_message`, and
`m_gen_ai_metric_exemplars` leaves out `span_status_message`: the staging table,
the trajectory mart and the metric exemplars mart leave those columns out, so
running `otel_marts` or `otel_metric_marts` does not copy that text out of the
protection and does not need a reader role on the span status policy tag. A
dashboard query that selects either column must read the view.

When the opt-in log rollup (`m_otel_log_volume_rollup`, tag `otel_log_marts`,
`vars.enable_log_volume_rollup="true"`) is enabled on a dataset with
`enable_column_level_security`, its query reads the policy-tagged
`otel_logs.severity_text` column as the fallback when `severity_number` is `0`,
`NULL`, or outside `1..24`, while writing only the canonical `severity` and
`severity_number` counts to the mart table (never raw `severity_text`). Grant
the Dataform execution identity Fine-Grained Reader on the policy tag when
running `otel_log_marts` (with Masked Reader alone, `severity_text` is masked
before the fallback `CASE` runs, so log rows without `severity_number` in
`1..24` group as `DEFAULT`; with neither role, BigQuery denies access to
`otel_logs.severity_text`).

## Pointing the dashboards at the marts

Replace the view in the `FROM` clause of a dashboard query by the mart in the
marts dataset. The view columns keep the same names and order except
`status_message` (left out of `m_gen_ai_agent_trajectory`) and
`span_status_message` (left out of `m_gen_ai_metric_exemplars`), and `m_gen_ai_model_costs_hourly` appends the four
`estimated_*_cost_usd` columns (`estimated_input_cost_usd`,
`estimated_cached_input_cost_usd`, `estimated_output_cost_usd`,
`estimated_total_cost_usd`):

| View | Mart |
|:---|:---|
| `v_gen_ai_model_costs` | `m_gen_ai_model_costs_hourly` |
| `v_gen_ai_sessions` | `m_gen_ai_sessions_daily` |
| `v_mcp_tool_usage` | `m_mcp_tool_usage_hourly` |
| `v_gen_ai_tool_usage` | `m_gen_ai_tool_usage_hourly` |
| `v_gen_ai_agent_trajectory` | `m_gen_ai_agent_trajectory` |
| `v_gen_ai_metric_exemplars` | `m_gen_ai_metric_exemplars` |

`m_gen_ai_metric_exemplars` is built only when `otel_metric_marts` is enabled
with `vars.enable_metric_exemplars_rollup` set to `"true"`.

## Full refresh and retention

`--full-refresh` replaces each incremental table from the views, which read
the raw spans. It scans all the history the raw tables still hold and rebuilds
only that: if the spans table expires partitions (`spans_partition_expiration_days`),
a full refresh drops the mart rows older than that. Adding `protected: true`
to a mart's `config` block prevents Dataform from dropping and recreating that
table on `--full-refresh` and forces it onto its incremental path, but
protecting a mart alone does not preserve expired history during
`dataform run --tags otel_marts --full-refresh`: the shared `stg_run_window`
action is unprotected, so a tagged full refresh rebuilds `stg_run_window` with
`window_start = 1970-01-01 00:00:00+00`, causing `stg_spans_dedup` and the
four trace aggregate marts (`m_gen_ai_model_costs_hourly`,
`m_mcp_tool_usage_hourly`, `m_gen_ai_tool_usage_hourly`,
`m_gen_ai_sessions_daily`) to delete every row
(spans, hours, or UTC dates) since that cutoff and only re-insert rows still
present in the raw source (and if the run fails before committing,
`stg_run_window` retains the 1970 cutoff across retries until a run succeeds).
For `m_gen_ai_agent_trajectory`, its incremental `DELETE` is scoped to
`touched_traces` still present in `stg_spans_dedup`, so fully expired traces
absent from `stg_spans_dedup` are not deleted, while traces still in
`stg_spans_dedup` are rewritten (dropping expired spans of straddling traces).
Before running `--full-refresh` on a `protected: true`
`m_gen_ai_agent_trajectory` table, check `m_gen_ai_agent_trajectory` for old
duplicate `(trace_id, service_name, span_id)` rows
(`GROUP BY trace_id, service_name, span_id HAVING COUNT(*) > 1`) and clean up
any expired duplicates first, since expired duplicates there still require
manual cleanup and otherwise abort the full refresh with `stg_run_window` left
uncommitted at `1970-01-01 00:00:00+00`. If an expired trace absent from
`stg_spans_dedup` already has multi-row duplicate spans inside a
`protected: true` `m_gen_ai_agent_trajectory` table,
`assert_no_unhandled_cycles` (and `m_gen_ai_agent_trajectory` `post_operations`)
fails closed on `--full-refresh` because `--full-refresh` does not drop a
`protected: true` table and expired traces absent from `stg_spans_dedup` are
not auto-rebuilt. To clear those expired duplicates manually before retrying
`dataform run --tags otel_marts`, query `assert_no_unhandled_cycles` (or
`GROUP BY trace_id, service_name, span_id HAVING COUNT(*) > 1` on
`m_gen_ai_agent_trajectory`) to locate the affected `trace_id` values and
`DATE(start_time)` partitions, then run a partition-scoped deduplication
(`CREATE TEMP TABLE` with `QUALIFY ROW_NUMBER() OVER (PARTITION BY trace_id, service_name, span_id ORDER BY start_time ASC, end_time DESC, span_name ASC, duration_nano DESC) = 1`, followed by a transactional `DELETE` + `INSERT` scoped to the affected `DATE(start_time)` partitions and `trace_id` values).
For the opt-in log rollup (disabled by default), running
`dataform run --tags otel_log_marts --vars=enable_log_volume_rollup=true --full-refresh`
likewise rebuilds the unprotected `stg_logs_run_window` with
`window_start = 1970-01-01 00:00:00+00`, so `m_otel_log_volume_rollup` deletes
every hour (`usage_hour >= window_start`) since that cutoff and only re-inserts
hours still present in raw `otel_logs`, even if `protected: true` is set.
For the opt-in metric exemplars mart (disabled by default), running
`dataform run --tags otel_metric_marts --vars=enable_metric_exemplars_rollup=true --full-refresh`
likewise rebuilds the unprotected `stg_metric_exemplars_run_window` with
`window_start = 1970-01-01 00:00:00+00`, so `m_gen_ai_metric_exemplars` deletes
every row (`metric_timestamp >= window_start`) since that cutoff and only
re-inserts exemplars still present in `otel_metrics` (joined to surviving
`otel_spans`), even if `protected: true` is set.
For schema upgrades that must keep long-term expired history (or any
`protected: true` table, which keeps its existing schema on `--full-refresh`),
add nullable columns in place with `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`
followed by a normal incremental run. Apply the raw retention check to every
post-migration run (both that first ordinary incremental run and any targeted
`--vars=run_timestamp=...` or widened-lookback re-run; see
[When to run](#when-to-run)): verify `stg_run_window` (or `stg_logs_run_window`
for the opt-in log rollup, or `stg_metric_exemplars_run_window` for the opt-in
metric exemplars mart) has no uncommitted `is_committed = FALSE` row from an
earlier failed run or failed full refresh, and keep both the resulting
`window_start` (after subtracting the lookback) and, for `otel_marts`, the
entire first UTC date `DATE(window_start)` deleted by `m_gen_ai_sessions_daily`
fully inside raw retention so neither hourly marts nor partly expired oldest
session days lose history. During `00:00..02:59 UTC`, `window_start` falls on
the previous UTC day `D-1`, so an ordinary incremental run at `02:05 UTC` reads
raw spans from `23:00 UTC` on `D-1` while `m_gen_ai_sessions_daily` deletes and
recomputes all of `D-1` from `00:00 UTC`; with
`spans_partition_expiration_days = 1` (`24h`), sessions whose only spans sat in
expired `00:00..01:59 UTC` partitions are dropped (keeping `DATE(window_start)`
intact through `02:59 UTC`, plus DAG execution time, requires more than 26 hours
of raw retention: leave the default `spans_partition_expiration_days = 0` for no
expiration, or set `spans_partition_expiration_days >= 2` if expiration is
enabled; on hourly `otel_spans`, keep expiration `<= 416` days or choose `DAY`
at table creation for up to 10,000 daily partitions (~27 years) to satisfy
Terraform's `hourly_partition_limit` check).

**Upgrading `m_gen_ai_agent_trajectory` for cache-token columns.** Because an
incremental run executes `DELETE` + `INSERT` without altering existing table
schemas, existing deployments upgrading to include
`gen_ai_usage_cache_read_input_tokens` and
`gen_ai_usage_cache_creation_input_tokens` must either run
`dataform run --tags otel_marts --full-refresh` once (for unprotected
deployments that do not need to preserve expired history), or add the two
nullable `INT64` columns in place to both `stg_spans_dedup` and
`m_gen_ai_agent_trajectory` before the next scheduled incremental run
(preserving expired history and required for `protected: true` tables):

```sql
ALTER TABLE `<project>.<dataset>.stg_spans_dedup`
  ADD COLUMN IF NOT EXISTS gen_ai_usage_cache_read_input_tokens INT64,
  ADD COLUMN IF NOT EXISTS gen_ai_usage_cache_creation_input_tokens INT64;

ALTER TABLE `<project>.<dataset>.m_gen_ai_agent_trajectory`
  ADD COLUMN IF NOT EXISTS gen_ai_usage_cache_read_input_tokens INT64,
  ADD COLUMN IF NOT EXISTS gen_ai_usage_cache_creation_input_tokens INT64;
```

Before that first post-upgrade incremental run, apply the same raw-retention
check above: confirm `stg_run_window` has no uncommitted `is_committed = FALSE`
row and keep `window_start` and `DATE(window_start)` inside raw span retention
(historical rows keep `NULL` cache-token counts until recomputed).

Other structural changes follow BigQuery table rules rather than
`--full-refresh` (incremental runs execute `DELETE` + `INSERT` within the
existing table definition without changing schema, clustering, or
partitioning):

- **Clustering changes** can be applied in place via
  `bq update --clustering_fields=col1,col2 project:dataset.table` or the
  BigQuery `tables.update` / `tables.patch` API (matching how Terraform updates
  raw-table clustering in `deploy/README.md`), preserving expired mart history,
  and updating the mart's SQLX `bigquery.clusterBy` config to match (existing
  rows can be reclustered with `UPDATE ... SET col = col WHERE true` if desired).
  A tagged `--full-refresh` is unnecessary and drops expired mart history.
- **Partitioning changes** (changing the partitioning column, granularity, or
  kind) cannot be applied in place or through `CREATE OR REPLACE TABLE`:
  `--full-refresh` fails on an existing unprotected table with a different
  partitioning spec, while on an existing `protected: true` incremental table
  Dataform runs incremental DML without re-creating the table or checking the
  changed partitioning spec (so the old partitioning remains). Changing
  partitioning on either unprotected or protected tables therefore requires
  creating a new table (or dropping and recreating the table, which drops
  history no longer in the raw tables).

## Troubleshooting

| Symptom | Cause and fix |
|:---|:---|
| `Not found: Dataset ... was not found in location ...` | `defaultLocation` differs from the location of the exporter dataset |
| `Access Denied: ... bigquery.tables.getData` | The Dataform identity lacks `roles/bigquery.dataViewer` on the exporter dataset |
| `Transaction is aborted due to concurrent update` | Two runs overlapped. One of them is rolled back; rerun it after the other finishes |
| An assertion fails | Query the assertion view for the offending rows; a full refresh clears rows left behind by a completeness bound on unprotected tables, while expired multi-row duplicates in a `protected: true` `m_gen_ai_agent_trajectory` table require manual partition-scoped deduplication (see [Full refresh and retention](#full-refresh-and-retention)) |
| A mart lags its view | The row is inside the ingestion delay, or its span arrived after its window left the lookback; see [Refresh model and freshness](#refresh-model-and-freshness) |

## Dataform core versions

`workflow_settings.yaml` pins `dataformCoreVersion: 3.1.2`, and the SQLX
definitions, dependency graph, and view-to-mart column parity are validated
offline by the repository's Go conformance tests (`dataform_conformance_test.go`).
Dataform core 3 rejects a project that has both
`workflow_settings.yaml` and `dataform.json`, so this directory has no
`dataform.json`. A project that must stay on Dataform core 2.x needs a
`dataform.json` with the same settings in place of `workflow_settings.yaml`
(`defaultDatabase`, `defaultLocation`, `defaultSchema`, `assertionSchema` and
`vars`); that path is not covered here.
