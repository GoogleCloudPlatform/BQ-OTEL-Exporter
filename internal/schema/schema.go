// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package schema holds the versioned BigQuery table contract and the canonical
// deduplication SQL that goes with it. docs/schema-rationale.md explains the
// reasoning behind both.
//
// The DDL here is the operator-facing representation of the typed TableSchema
// contract in tableschema.go. It must track that contract column for column:
// downstream queries and dbt models pin against it, so divergence between the
// two representations is a bug.
package schema // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"

// Version is the frozen BigQuery table schema contract version identifier.
//
// Physical destination tables carry the v1.0.0 column layout stamped with
// otel_schema_* table labels (1.0.0 / default).
const Version = "v1.0.0"

const ddlLabelsClause = `labels = [
    ('otel_schema_major', '1'),
    ('otel_schema_minor', '0'),
    ('otel_schema_patch', '0'),
    ('otel_schema_variant', 'default')
  ]`

// SpansDDL creates the v1.0.0 span table.
//
// Every timestamp is stored twice on purpose: a microsecond-precision
// TIMESTAMP for querying and partitioning, and the exact OTLP nanoseconds as
// INT64, because BigQuery TIMESTAMP cannot hold nanoseconds. A span whose
// nanoseconds do not fit INT64 is rejected before a row is built.
//
// Partitioning is hourly on start_time, and clustering on (service_name,
// trace_id, name) keeps per-service scans and trace lookups pruned.
const SpansDDL = `
CREATE TABLE IF NOT EXISTS ` + "`%[1]s.%[2]s.%[3]s`" + ` (
  -- Time family
  start_time                         TIMESTAMP NOT NULL,
  start_time_unix_nano               INT64     NOT NULL,
  end_time                           TIMESTAMP NOT NULL,
  end_time_unix_nano                 INT64     NOT NULL,
  receive_time                       TIMESTAMP NOT NULL,
  receive_time_unix_nano             INT64     NOT NULL,
  duration_nano                      INT64     NOT NULL,
  -- Identity family
  trace_id                           STRING    NOT NULL,
  span_id                            STRING    NOT NULL,
  parent_span_id                     STRING,
  trace_state                        STRING,
  flags                              INT64,
  -- Span payload family
  name                               STRING    NOT NULL,
  kind                               INT64     NOT NULL,
  kind_name                          STRING,
  status STRUCT<
    code                             INT64,
    code_name                        STRING,
    message                          STRING
  >,
  attributes                         JSON,
  dropped_attributes_count           INT64,
  -- Resource & Instrumentation Scope family
  service_name                       STRING,
  resource STRUCT<
    attributes                       JSON,
    dropped_attributes_count         INT64
  >,
  resource_schema_url                STRING,
  instrumentation_scope STRUCT<
    name                             STRING,
    version                          STRING,
    attributes                       JSON,
    dropped_attributes_count         INT64
  >,
  scope_schema_url                   STRING,
  -- Signal detail: Inline Events & Links
  events ARRAY<STRUCT<
    time                             TIMESTAMP,
    time_unix_nano                   INT64,
    name                             STRING,
    attributes                       JSON,
    dropped_attributes_count         INT64
  >>,
  dropped_events_count               INT64,
  links ARRAY<STRUCT<
    trace_id                         STRING,
    span_id                          STRING,
    trace_state                      STRING,
    flags                            INT64,
    attributes                       JSON,
    dropped_attributes_count         INT64
  >>,
  dropped_links_count                INT64,
  -- Multimodal & Oversized Payload Offloading via BigQuery ObjectRef
  object_refs ARRAY<STRUCT<
    uri                              STRING    NOT NULL,
    version                          STRING,
    authorizer                       STRING,
    details                          JSON
  >>
)
PARTITION BY TIMESTAMP_TRUNC(start_time, HOUR)
CLUSTER BY service_name, trace_id, name
OPTIONS (
  ` + ddlLabelsClause + `
);
`

// LogsDDL creates the v1.0.0 log table.
//
// As with spans, every timestamp is stored twice: a microsecond-precision
// TIMESTAMP and the exact OTLP nanoseconds as INT64. A record whose
// nanoseconds do not fit INT64 is rejected before a row is built. timestamp
// is never NULL: it falls back from the event time to the observed time to
// the exporter receive time, and timestamp_source records which one won.
//
// Partitioning is daily on timestamp, and clustering on (service_name,
// trace_id, severity_number) keeps per-service scans, trace correlation and
// severity filters pruned.
const LogsDDL = `
CREATE TABLE IF NOT EXISTS ` + "`%[1]s.%[2]s.%[3]s`" + ` (
  -- Time family
  timestamp                          TIMESTAMP NOT NULL,
  timestamp_source                   STRING    NOT NULL,
  time_unix_nano                     INT64     NOT NULL,
  observed_timestamp                 TIMESTAMP,
  observed_time_unix_nano            INT64     NOT NULL,
  receive_time                       TIMESTAMP NOT NULL,
  receive_time_unix_nano             INT64     NOT NULL,
  -- Identity & Correlation family
  trace_id                           STRING,
  span_id                            STRING,
  flags                              INT64,
  -- Log payload family
  event_name                         STRING,
  severity_number                    INT64,
  severity_text                      STRING,
  body                               JSON,
  attributes                         JSON,
  dropped_attributes_count           INT64,
  -- Resource & Instrumentation Scope family
  service_name                       STRING,
  resource STRUCT<
    attributes                       JSON,
    dropped_attributes_count         INT64
  >,
  resource_schema_url                STRING,
  instrumentation_scope STRUCT<
    name                             STRING,
    version                          STRING,
    attributes                       JSON,
    dropped_attributes_count         INT64
  >,
  scope_schema_url                   STRING,
  -- Multimodal & Oversized Payload Offloading via BigQuery ObjectRef
  object_refs ARRAY<STRUCT<
    uri                              STRING    NOT NULL,
    version                          STRING,
    authorizer                       STRING,
    details                          JSON
  >>,
  -- Dedup Identity family
  log_name                           STRING    NOT NULL,
  insert_id                          STRING
)
PARTITION BY DATE(timestamp)
CLUSTER BY service_name, trace_id, severity_number
OPTIONS (
  ` + ddlLabelsClause + `
);
`

// MetricsDDL creates the v1.0.0 metric data-point table.
//
// Partitioning is daily on timestamp, and clustering on (service_name,
// metric_name, metric_type) keeps per-service and per-instrument queries
// pruned across all five OTLP metric types (Gauge, Sum, Histogram,
// ExponentialHistogram, Summary).
const MetricsDDL = `
CREATE TABLE IF NOT EXISTS ` + "`%[1]s.%[2]s.%[3]s`" + ` (
  -- Time family
  timestamp                          TIMESTAMP NOT NULL,
  time_unix_nano                     INT64     NOT NULL,
  start_time                         TIMESTAMP,
  start_time_unix_nano               INT64,
  receive_time                       TIMESTAMP NOT NULL,
  receive_time_unix_nano             INT64     NOT NULL,
  -- Metric identity & metadata
  service_name                       STRING,
  metric_name                        STRING    NOT NULL,
  metric_description                 STRING,
  metric_unit                        STRING,
  metric_type                        STRING    NOT NULL,
  aggregation_temporality            STRING,
  is_monotonic                       BOOL,
  flags                              INT64,
  attributes                         JSON,
  metric_metadata                    JSON,
  -- Scalar values (GAUGE / SUM)
  value_type                         STRING,
  value_double                       FLOAT64,
  value_int64                        INT64,
  -- Distribution values (HISTOGRAM / EXPONENTIAL_HISTOGRAM / SUMMARY)
  count                              INT64,
  sum                                FLOAT64,
  min                                FLOAT64,
  max                                FLOAT64,
  explicit_bounds                    ARRAY<FLOAT64>,
  bucket_counts                      ARRAY<INT64>,
  exp_scale                          INT64,
  exp_zero_count                     INT64,
  exp_zero_threshold                 FLOAT64,
  exp_positive STRUCT<
    offset                           INT64,
    bucket_counts                    ARRAY<INT64>
  >,
  exp_negative STRUCT<
    offset                           INT64,
    bucket_counts                    ARRAY<INT64>
  >,
  summary_quantiles ARRAY<STRUCT<
    quantile                         FLOAT64,
    value                            FLOAT64
  >>,
  -- Exemplars (trace/span correlation)
  exemplars ARRAY<STRUCT<
    time                             TIMESTAMP,
    time_unix_nano                   INT64,
    value_double                     FLOAT64,
    value_int64                      INT64,
    span_id                          STRING,
    trace_id                         STRING,
    filtered_attributes              JSON
  >>,
  -- Resource & Instrumentation Scope family
  resource STRUCT<
    attributes                       JSON,
    dropped_attributes_count         INT64
  >,
  resource_schema_url                STRING,
  instrumentation_scope STRUCT<
    name                             STRING,
    version                          STRING,
    attributes                       JSON,
    dropped_attributes_count         INT64
  >,
  scope_schema_url                   STRING,
  -- Dedup identity
  point_fingerprint                  STRING    NOT NULL
)
PARTITION BY DATE(timestamp)
CLUSTER BY service_name, metric_name, metric_type
OPTIONS (
  ` + ddlLabelsClause + `
);
`

// QuarantineDDL creates the opt-in quarantine (dead-letter) table, which the
// exporter writes only when quarantine.enabled is set. A span, log, or metric
// record that cannot be written to its signal table, because of an invalid ID,
// a missing or overflowing timestamp, a value over a configured limit, a row
// over the row size limit, or a row BigQuery itself rejects, lands here
// instead of being dropped, with the reason in error_code and error_message
// and the record serialized as OTLP JSON in raw_payload.
//
// Partitioning is daily on ingest_time and partitions expire after 30 days by
// default, because the table is a triage queue rather than an archive;
// clustering on (signal, error_code, service_name) keeps "what is failing, and
// where" queries pruned. There is no dedup view: a record whose whole batch is
// retried can be quarantined more than once.
const QuarantineDDL = `
CREATE TABLE IF NOT EXISTS ` + "`%[1]s.%[2]s.%[3]s`" + ` (
  ingest_time                        TIMESTAMP NOT NULL,
  signal                             STRING    NOT NULL, -- 'spans' | 'logs' | 'metrics'
  error_code                         STRING    NOT NULL, -- e.g. 'INVALID_SPAN_ID', 'MISSING_END_TIME', 'OVERSIZE_ROW'
  error_message                      STRING    NOT NULL,
  service_name                       STRING,
  trace_id                           STRING,
  span_id                            STRING,
  raw_payload                        STRING,             -- serialized OTLP JSON/proto up to 8 MiB
  raw_attributes                     JSON,
  payload_ref STRUCT<
    uri                              STRING    NOT NULL,
    version                          STRING,
    authorizer                       STRING,
    details                          JSON
  >,                                                     -- populated when raw_payload > 8 MiB is offloaded to GCS
  exporter_instance                  STRING
)
PARTITION BY DATE(ingest_time)
CLUSTER BY signal, error_code, service_name
OPTIONS (
  partition_expiration_days = 30,
  ` + ddlLabelsClause + `
);
`

// SpansDedupViewDDL is the canonical span deduplication view.
//
// Identity is (start_time_unix_nano, service_name, trace_id, span_id).
// Including start_time_unix_nano preserves nanosecond resolution so distinct
// spans that share (trace_id, span_id) within the same microsecond-truncated
// start_time stay distinct while exact retries collapse; start_time stays in
// PARTITION BY for BigQuery partition pruning, and service_name and name (the
// leading and trailing clustering columns) stay too since both are fixed for a
// span and never split retries of one. BigQuery pushes a filter below a window
// function only when the filter refers to PARTITION BY columns, so the window
// partitions on every column the base table is partitioned, clustered or
// search-indexed on. A filter on any of them then reaches the table scan, and
// a query over the view still prunes partitions and clusters. Ordering is on
// the raw nanos rather than end_time, because microsecond precision alone can
// tie across retries; receive_time_unix_nano breaks any remaining tie.
//
// The v1.0.0 view omits is_truncated so tables without the column remain valid.
// Under opt-in ContractV1_1 (limits.on_oversize: truncate),
// SpansDedupViewDDLV1_1 / SpansDedupViewQueryV1_1 (and DedupViewQueryForContract)
// prepend COALESCE(is_truncated, FALSE) ASC to the ORDER BY so a truncated copy
// can never outrank an untruncated copy it duplicates.
const SpansDedupViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS
` + SpansDedupViewQuery + `;
`

// SpansDedupViewQuery is shared by operator-run DDL and metadata-API view
// creation so their deduplication behavior cannot drift.
const SpansDedupViewQuery = `
SELECT *
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY
    start_time,
    start_time_unix_nano,
    service_name,
    trace_id,
    span_id,
    name
  ORDER BY
    end_time_unix_nano DESC,
    receive_time_unix_nano DESC
) = 1
`

// LogsDedupViewDDL is the canonical log deduplication view.
//
// Identity is (timestamp, time_unix_nano, service_name, log_name, insert_id),
// aligned with the Cloud Logging (log_name, insert_id) identity. insert_id is
// the upstream record ID when instrumentation supplies one and the record
// fingerprint otherwise. The window also partitions on trace_id, span_id and
// severity_number. They are part of what the record fingerprint covers, so
// retries of one record agree on them, and records that share an insert_id but
// differ in any of them are not retries of each other. With the partitioning
// column and service_name they cover every column the base table is
// partitioned, clustered or search-indexed on. BigQuery pushes a filter below
// a window function only when the filter refers to PARTITION BY columns, so a
// filter on any of them reaches the table scan and a query over the view still
// prunes partitions and clusters; time_unix_nano keeps apart records that
// share a microsecond timestamp. The most recently received copy wins.
//
// Scope of the promise, deliberately narrow: this removes retry duplicates.
// The fingerprint separates identical records only within one export batch,
// through its intra-batch ordinal, so identical records delivered in separate
// batches collapse to one row. A record with neither an event nor an observed
// time is stamped with the exporter receive time, which differs on every
// retry, so retries of such a record are not collapsed.
const LogsDedupViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS
` + LogsDedupViewQuery + `;
`

// LogsDedupViewQuery is shared by operator-run DDL and metadata-API view
// creation so their deduplication behavior cannot drift.
const LogsDedupViewQuery = `
SELECT *
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
QUALIFY insert_id IS NULL OR ROW_NUMBER() OVER (
  PARTITION BY
    timestamp,
    time_unix_nano,
    service_name,
    trace_id,
    span_id,
    severity_number,
    log_name,
    insert_id
  ORDER BY
    receive_time_unix_nano DESC,
    receive_time DESC
) = 1
`

// MetricsDedupViewDDL is the canonical metric deduplication view.
//
// Identity is (timestamp, time_unix_nano, service_name, metric_name,
// point_fingerprint). The window also partitions on metric_type, the last
// clustering column of the base table: the fingerprint covers it, so retries
// of one point agree on it. BigQuery pushes a filter below a window function
// only when the filter refers to PARTITION BY columns, so partitioning on the
// partitioning column and every clustering column lets filters on them prune
// partitions and clusters before the window function runs.
// receive_time_unix_nano selects the most recently received copy.
//
// The search index covers all columns, which adds nothing to the window: the
// exemplar trace_id and span_id it serves sit inside a repeated field, so
// they cannot be PARTITION BY keys.
const MetricsDedupViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS
` + MetricsDedupViewQuery + `;
`

// MetricsDedupViewQuery is shared by operator-run DDL and metadata-API view
// creation so their deduplication behavior cannot drift.
const MetricsDedupViewQuery = `
SELECT *
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY
    timestamp,
    time_unix_nano,
    service_name,
    metric_name,
    metric_type,
    point_fingerprint
  ORDER BY
    receive_time_unix_nano DESC
) = 1
`

// SpansSearchIndexDDL creates the trace lookup search index on the span
// table. NO_OP_ANALYZER indexes every trace_id and span_id value whole,
// without tokenizing it, which suits exact-match lookups of one trace or one
// span.
//
// The exporter runs this statement during startup only when
// auto_create.search_indexes is enabled (which requires bigquery.jobs.create);
// otherwise operators run it themselves or manage it with their
// infrastructure-as-code tooling. The index name is derived from the table
// name, so the default otel_spans table gets otel_spans_trace_lookup_idx.
const SpansSearchIndexDDL = `
CREATE SEARCH INDEX IF NOT EXISTS ` + "`%[3]s_trace_lookup_idx`" + `
ON ` + "`%[1]s.%[2]s.%[3]s`" + ` (trace_id, span_id) OPTIONS (analyzer = 'NO_OP_ANALYZER');
`

// LogsSearchIndexDDL creates the trace lookup search index on the log table,
// so looking up the records correlated with one trace or one span can use the
// index. As with SpansSearchIndexDDL, the exporter runs it only when
// auto_create.search_indexes is enabled, and the default otel_logs table gets
// otel_logs_trace_lookup_idx.
const LogsSearchIndexDDL = `
CREATE SEARCH INDEX IF NOT EXISTS ` + "`%[3]s_trace_lookup_idx`" + `
ON ` + "`%[1]s.%[2]s.%[3]s`" + ` (trace_id, span_id) OPTIONS (analyzer = 'NO_OP_ANALYZER');
`

// MetricsSearchIndexDDL creates a search index across all columns on the
// metrics table to accelerate point lookups by exemplar trace_id, span_id, and
// JSON attributes across partitions when auto_create.search_indexes is enabled.
const MetricsSearchIndexDDL = `
CREATE SEARCH INDEX IF NOT EXISTS ` + "`%[3]s_trace_lookup_idx`" + `
ON ` + "`%[1]s.%[2]s.%[3]s`" + ` (ALL COLUMNS) OPTIONS (analyzer = 'NO_OP_ANALYZER');
`

// Companion view names. The companion views are optional conveniences created
// only when auto_create.companion_views is enabled. Most read the dedup views,
// while otel_logs_as_alllogs reads raw otel_logs so search-index and cluster
// predicates push down without a ROW_NUMBER() barrier. Their names are fixed
// rather than derived from the table names, so one dataset holds one set of
// them.
const (
	SpansAsAllSpansViewName      = "otel_spans_as_allspans"
	LogsAsAllLogsViewName        = "otel_logs_as_alllogs"
	GenAISpansViewName           = "v_gen_ai_spans"
	GenAILogsViewName            = "v_gen_ai_logs"
	GenAIMetricsViewName         = "v_gen_ai_metrics"
	GenAIMetricExemplarsViewName = "v_gen_ai_metric_exemplars"
	GenAIModelCostsViewName      = "v_gen_ai_model_costs"
	GenAISessionsViewName        = "v_gen_ai_sessions"
	GenAIToolUsageViewName       = "v_gen_ai_tool_usage"
	GenAIAgentTrajectoryViewName = "v_gen_ai_agent_trajectory"
	MCPSpansViewName             = "v_mcp_spans"
	MCPToolUsageViewName         = "v_mcp_tool_usage"
	ServiceSpansViewName         = "v_service_spans"
	HTTPRequestsViewName         = "v_http_requests"
	ErrorSummaryViewName         = "v_error_summary"
)

// SpansAsAllSpansViewDDL creates otel_spans_as_allspans, which presents the
// deduplicated spans in the 24-column layout of the Cloud Trace _AllSpans
// view (without attributes_schema). Every column passes through unchanged
// except status, which is narrowed to its code and message.
const SpansAsAllSpansViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + SpansAsAllSpansViewName + "`" + ` AS
` + SpansAsAllSpansViewQuery + `;
`

// SpansAsAllSpansViewQuery is shared by operator-run DDL and metadata-API
// view creation. It takes (project, dataset, spans table) and reads the span
// dedup view, never the raw table.
const SpansAsAllSpansViewQuery = `
SELECT
  trace_id,
  span_id,
  trace_state,
  parent_span_id,
  name,
  kind,
  start_time,
  start_time_unix_nano,
  end_time,
  end_time_unix_nano,
  receive_time,
  receive_time_unix_nano,
  duration_nano,
  attributes,
  dropped_attributes_count,
  events,
  dropped_events_count,
  links,
  dropped_links_count,
  STRUCT(status.code AS code, status.message AS message) AS status,
  resource,
  resource_schema_url,
  instrumentation_scope,
  scope_schema_url
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
`

// LogsAsAllLogsViewDDL creates otel_logs_as_alllogs, which presents raw log
// records in the Cloud Logging Analytics _AllLogs / LogEntry column shape.
// Unlike otel_spans_as_allspans (which reads otel_spans_dedup), it reads the
// raw otel_logs table directly so search-index and cluster predicates push down
// to base-table storage without a ROW_NUMBER() barrier.
const LogsAsAllLogsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + LogsAsAllLogsViewName + "`" + ` AS
` + LogsAsAllLogsViewQuery + `;
`

// LogSeverityNumberSQL resolves an OTLP log record onto ONE Cloud Logging
// LogSeverity number (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry#LogSeverity):
// DEFAULT 0, DEBUG 100, INFO 200, NOTICE 300, WARNING 400, ERROR 500,
// CRITICAL 600, ALERT 700, EMERGENCY 800. It reads the unqualified otel_logs
// columns severity_number and severity_text and never yields NULL.
//
// An OTLP severity_number in 1..24 maps directly onto Google Cloud's official
// OTLP-to-Cloud-Logging LogSeverity mapping (opentelemetry-operations-go):
// 1..8 (TRACE..DEBUG4) is DEBUG (100), 9..10 (INFO, INFO2) is INFO (200),
// 11..12 (INFO3, INFO4) is NOTICE (300), 13..16 (WARN..WARN4) is WARNING (400),
// 17..20 (ERROR..ERROR4) is ERROR (500), 21..22 (FATAL, FATAL2) is CRITICAL
// (600), 23 (FATAL3) is ALERT (700), and 24 (FATAL4) is EMERGENCY (800).
// When severity_number is 0 (UNSPECIFIED), NULL or outside 1..24, the
// normalized severity_text (upper-cased, trimmed) decides (the OTLP short names
// TRACE..FATAL4 and the Cloud Logging / syslog names), and anything else is
// DEFAULT (0).
//
// otel_logs_as_alllogs and the Dataform log rollup mart share this expression,
// so the severity, severity_number and error counts they report always agree.
const LogSeverityNumberSQL = `CASE
    WHEN severity_number BETWEEN 1 AND 8 THEN 100
    WHEN severity_number BETWEEN 9 AND 10 THEN 200
    WHEN severity_number BETWEEN 11 AND 12 THEN 300
    WHEN severity_number BETWEEN 13 AND 16 THEN 400
    WHEN severity_number BETWEEN 17 AND 20 THEN 500
    WHEN severity_number BETWEEN 21 AND 22 THEN 600
    WHEN severity_number = 23 THEN 700
    WHEN severity_number = 24 THEN 800
    ELSE
      CASE
        WHEN UPPER(TRIM(severity_text)) IN ('TRACE', 'TRACE2', 'TRACE3', 'TRACE4', 'DEBUG', 'DEBUG2', 'DEBUG3', 'DEBUG4') THEN 100
        WHEN UPPER(TRIM(severity_text)) IN ('INFO', 'INFO2') THEN 200
        WHEN UPPER(TRIM(severity_text)) IN ('INFO3', 'INFO4', 'NOTICE') THEN 300
        WHEN UPPER(TRIM(severity_text)) IN ('WARN', 'WARN2', 'WARN3', 'WARN4', 'WARNING') THEN 400
        WHEN UPPER(TRIM(severity_text)) IN ('ERROR', 'ERROR2', 'ERROR3', 'ERROR4', 'ERR') THEN 500
        WHEN UPPER(TRIM(severity_text)) IN ('FATAL', 'FATAL2', 'CRITICAL', 'CRIT') THEN 600
        WHEN UPPER(TRIM(severity_text)) IN ('FATAL3', 'ALERT') THEN 700
        WHEN UPPER(TRIM(severity_text)) IN ('FATAL4', 'EMERGENCY', 'EMERG') THEN 800
        ELSE 0
      END
  END`

// LogSeverityNamesSQL is the array of Cloud Logging LogSeverity names indexed
// by number / 100; LogSeverityNamesSQL[OFFSET(DIV(n, 100))] names the canonical
// number n that LogSeverityNumberSQL yields, so a name and its number can never
// fall in different bands.
const LogSeverityNamesSQL = `['DEFAULT', 'DEBUG', 'INFO', 'NOTICE', 'WARNING', 'ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY']`

// LogsAsAllLogsViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, logs table) and reads raw otel_logs.
//
// log_id is the URL-decoded last segment of log_name (Cloud Logging stores
// log IDs URL-encoded in log_name, e.g. cloudaudit.googleapis.com%2Fdata_access):
// every run of %XX escapes that decodes to valid UTF-8 is decoded once (so
// %252F becomes %2F, not /), and a malformed or non-UTF-8 escape is kept
// verbatim. severity and severity_number are the canonical Cloud Logging
// LogSeverity pair (LogSeverityNumberSQL); the raw OTLP values stay available
// as otel_severity_number and otel_severity_text.
const LogsAsAllLogsViewQuery = `
-- otel_logs_as_alllogs reads raw %[3]s directly (unlike otel_spans_as_allspans,
-- which reads otel_spans_dedup) so BigQuery search-index and cluster predicates
-- reach base-table storage without a ROW_NUMBER() barrier.
-- Compatibility caveat: JSON-synthesized STRUCT fields (http_request.*,
-- resource.type, resource.labels) provide Cloud Logging _AllLogs SQL migration
-- compatibility rather than physical column pruning or performance parity, and
-- producer-omitted fields remain NULL.
SELECT
  timestamp,
  receive_time AS receive_timestamp,
  log_name,
  (
    SELECT
      IF(
        raw_log_id IS NULL OR STRPOS(raw_log_id, '%%') = 0,
        raw_log_id,
        (
          SELECT STRING_AGG(
            IF(
              STARTS_WITH(part, '%%') AND LENGTH(part) > 1,
              COALESCE(SAFE_CAST(SAFE.FROM_HEX(REPLACE(part, '%%', '')) AS STRING), part),
              part
            ),
            '' ORDER BY pos
          )
          FROM UNNEST(REGEXP_EXTRACT_ALL(raw_log_id, r'(?:%%[0-9A-Fa-f]{2})+|[^%%]+|%%')) AS part WITH OFFSET AS pos
        )
      )
    FROM UNNEST([COALESCE(NULLIF(REGEXP_EXTRACT(log_name, '/logs/([^/]+)$'), ''), log_name)]) AS raw_log_id
  ) AS log_id,
  insert_id,
  ` + LogSeverityNamesSQL + `[OFFSET(DIV(
  ` + LogSeverityNumberSQL + `,
    100
  ))] AS severity,
  ` + LogSeverityNumberSQL + ` AS severity_number,
  severity_number AS otel_severity_number,
  severity_text AS otel_severity_text,
  JSON_VALUE(body, '$') AS text_payload,
  IF(
    body IS NOT NULL AND JSON_VALUE(body, '$') IS NULL AND TO_JSON_STRING(body) != 'null',
    body,
    CAST(NULL AS JSON)
  ) AS json_payload,
  attributes AS labels,
  attributes,
  STRUCT(
    COALESCE(
      JSON_VALUE(resource.attributes, '$."gcp.resource_type"'),
      JSON_VALUE(resource.attributes, '$."cloud.platform"'),
      JSON_VALUE(resource.attributes, '$."service.name"'),
      service_name
    ) AS type,
    resource.attributes AS labels
  ) AS resource,
  IF(
    COALESCE(
      JSON_VALUE(attributes, '$."http.request.method"'),
      JSON_VALUE(attributes, '$."http.method"'),
      JSON_VALUE(attributes, '$."url.full"'),
      JSON_VALUE(attributes, '$."http.url"'),
      JSON_VALUE(attributes, '$."url.path"'),
      JSON_VALUE(attributes, '$."http.target"'),
      JSON_VALUE(attributes, '$."user_agent.original"'),
      JSON_VALUE(attributes, '$."http.user_agent"'),
      JSON_VALUE(attributes, '$."client.address"'),
      JSON_VALUE(attributes, '$."http.client_ip"'),
      JSON_VALUE(attributes, '$."net.peer.ip"'),
      JSON_VALUE(attributes, '$."server.address"'),
      JSON_VALUE(attributes, '$."net.host.ip"'),
      JSON_VALUE(attributes, '$."http.request.header.referer"'),
      JSON_VALUE(attributes, '$."http.referer"'),
      JSON_VALUE(attributes, '$."network.protocol.version"'),
      JSON_VALUE(attributes, '$."http.flavor"')
    ) IS NOT NULL
    OR LAX_INT64(attributes['http.response.status_code']) IS NOT NULL
    OR LAX_INT64(attributes['http.status_code']) IS NOT NULL
    OR LAX_INT64(attributes['http.request.size']) IS NOT NULL
    OR LAX_INT64(attributes['http.request.body.size']) IS NOT NULL
    OR LAX_INT64(attributes['http.request_content_length']) IS NOT NULL
    OR LAX_INT64(attributes['http.response.size']) IS NOT NULL
    OR LAX_INT64(attributes['http.response.body.size']) IS NOT NULL
    OR LAX_INT64(attributes['http.response_content_length']) IS NOT NULL,
    STRUCT(
      COALESCE(JSON_VALUE(attributes, '$."http.request.method"'), JSON_VALUE(attributes, '$."http.method"')) AS request_method,
      COALESCE(JSON_VALUE(attributes, '$."url.full"'), JSON_VALUE(attributes, '$."http.url"'), JSON_VALUE(attributes, '$."url.path"'), JSON_VALUE(attributes, '$."http.target"')) AS request_url,
      COALESCE(LAX_INT64(attributes['http.request.size']), LAX_INT64(attributes['http.request.body.size']), LAX_INT64(attributes['http.request_content_length'])) AS request_size,
      COALESCE(LAX_INT64(attributes['http.response.status_code']), LAX_INT64(attributes['http.status_code'])) AS status,
      COALESCE(LAX_INT64(attributes['http.response.size']), LAX_INT64(attributes['http.response.body.size']), LAX_INT64(attributes['http.response_content_length'])) AS response_size,
      COALESCE(JSON_VALUE(attributes, '$."user_agent.original"'), JSON_VALUE(attributes, '$."http.user_agent"')) AS user_agent,
      COALESCE(JSON_VALUE(attributes, '$."client.address"'), JSON_VALUE(attributes, '$."http.client_ip"'), JSON_VALUE(attributes, '$."net.peer.ip"')) AS remote_ip,
      COALESCE(JSON_VALUE(attributes, '$."server.address"'), JSON_VALUE(attributes, '$."net.host.ip"')) AS server_ip,
      CAST(NULL AS STRUCT<seconds INT64, nanos INT64>) AS latency,
      COALESCE(JSON_VALUE(attributes, '$."http.request.header.referer"'), JSON_VALUE(attributes, '$."http.referer"')) AS referer,
      CAST(NULL AS BOOL) AS cache_lookup,
      CAST(NULL AS BOOL) AS cache_hit,
      CAST(NULL AS BOOL) AS cache_validated_with_origin_server,
      CAST(NULL AS INT64) AS cache_fill_bytes,
      COALESCE(JSON_VALUE(attributes, '$."network.protocol.version"'), JSON_VALUE(attributes, '$."http.flavor"')) AS protocol
    ),
    NULL
  ) AS http_request,
  trace_id AS trace,
  span_id,
  ((flags & 1) = 1) AS trace_sampled,
  service_name
FROM ` + "`%[1]s.%[2]s.%[3]s`" + `
`

// GenAISpansViewDDL creates v_gen_ai_spans: the spans that carry
// gen_ai.operation.name, gen_ai.system, gen_ai.provider.name,
// gcp.vertex.agent.invocation_id, gen_ai.main_agent.name or
// gen_ai.main_agent.id, with the OpenTelemetry GenAI semantic
// convention attributes (including v1.37.0+ and v1.40.0 provider, cache/reasoning
// token, output, tool, agent, and data source fields) and the Agent
// Development Kit gcp.vertex.agent.* attributes promoted out of the plain
// JSON attributes into typed top-level columns. Where the same fact can arrive
// under more than one key, such as gen_ai.system and its successor
// gen_ai.provider.name, or the reasoning token count under
// gen_ai.usage.reasoning.output_tokens and its earlier name
// gen_ai.usage.reasoning_tokens, the keys are coalesced in a fixed order, the
// current key first. The error.type attribute is promoted as error_type,
// followed by the main-agent (semantic-conventions-genai@f3c6d0c9),
// agent-version and response-id (v1.40.0), and time-to-first-chunk (v1.41.0)
// attributes (coalescing span attributes first and resource.attributes second
// for the agent-entity fields), appended at the end so the position of every
// earlier column is unchanged. The raw attribute, resource, scope, event and
// link columns and object_refs are kept for anything not promoted.
const GenAISpansViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAISpansViewName + "`" + ` AS
` + GenAISpansViewQuery + `;
`

// GenAISpansViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, spans table) and reads the span dedup
// view, never the raw table.
const GenAISpansViewQuery = `
SELECT
  start_time,
  end_time,
  duration_nano,
  ROUND(duration_nano / 1e6, 3) AS duration_ms,
  trace_id,
  span_id,
  parent_span_id,
  service_name,
  name AS span_name,
  kind AS span_kind,
  status.code AS status_code,
  status.message AS status_message,
  -- Promoted OTel GenAI semantic convention fields (Plain JSON)
  JSON_VALUE(attributes, '$."gen_ai.operation.name"') AS gen_ai_operation_name,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.system"'),
    JSON_VALUE(attributes, '$."gen_ai.provider.name"')
  ) AS gen_ai_system,
  JSON_VALUE(attributes, '$."gen_ai.request.model"') AS gen_ai_request_model,
  JSON_VALUE(attributes, '$."gen_ai.response.model"') AS gen_ai_response_model,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(attributes, '$."gcp.vertex.agent.name"'),
    service_name
  ) AS gen_ai_agent_name,
  JSON_VALUE(attributes, '$."gen_ai.agent.id"') AS gen_ai_agent_id,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.conversation.id"'),
    JSON_VALUE(attributes, '$."gcp.vertex.agent.session_id"')
  ) AS gen_ai_conversation_id,
  LAX_INT64(attributes['gen_ai.usage.input_tokens']) AS gen_ai_usage_input_tokens,
  LAX_INT64(attributes['gen_ai.usage.output_tokens']) AS gen_ai_usage_output_tokens,
  LAX_FLOAT64(attributes['gen_ai.request.temperature']) AS gen_ai_request_temperature,
  JSON_VALUE(attributes, '$."gen_ai.response.finish_reasons"[0]') AS gen_ai_response_finish_reason,
  JSON_VALUE(attributes, '$."gen_ai.tool.name"') AS gen_ai_tool_name,
  JSON_VALUE(attributes, '$."gen_ai.tool.call.id"') AS gen_ai_tool_call_id,
  -- ADK / Vertex Agent Analytics attributes
  JSON_VALUE(attributes, '$."gcp.vertex.agent.event_id"') AS adk_event_id,
  COALESCE(
    JSON_VALUE(attributes, '$."gcp.vertex.agent.session_id"'),
    JSON_VALUE(attributes, '$."gen_ai.conversation.id"')
  ) AS adk_session_id,
  JSON_VALUE(attributes, '$."gcp.vertex.agent.invocation_id"') AS adk_invocation_id,
  COALESCE(
    JSON_VALUE(attributes, '$."user.id"'),
    JSON_VALUE(attributes, '$."gen_ai.user.id"')
  ) AS adk_user_id,
  -- Multimodal ObjectRef array and raw bags
  object_refs,
  attributes,
  resource,
  instrumentation_scope,
  events,
  links,
  -- Promoted OTel GenAI v1.37.0+, v1.40.0, v1.41.0, and semantic-conventions-genai@f3c6d0c9 fields
  JSON_VALUE(attributes, '$."gen_ai.provider.name"') AS gen_ai_provider_name,
  COALESCE(
    LAX_INT64(attributes['gen_ai.usage.cache_read.input_tokens']),
    LAX_INT64(attributes['gen_ai.usage.cache_read_input_tokens'])
  ) AS gen_ai_usage_cache_read_input_tokens,
  COALESCE(
    LAX_INT64(attributes['gen_ai.usage.cache_creation.input_tokens']),
    LAX_INT64(attributes['gen_ai.usage.cache_creation_input_tokens'])
  ) AS gen_ai_usage_cache_creation_input_tokens,
  COALESCE(
    LAX_INT64(attributes['gen_ai.usage.reasoning.output_tokens']),
    LAX_INT64(attributes['gen_ai.usage.reasoning_tokens'])
  ) AS gen_ai_usage_reasoning_tokens,
  LAX_FLOAT64(attributes['gen_ai.request.top_p']) AS gen_ai_request_top_p,
  LAX_INT64(attributes['gen_ai.request.top_k']) AS gen_ai_request_top_k,
  LAX_INT64(attributes['gen_ai.request.max_tokens']) AS gen_ai_request_max_tokens,
  JSON_VALUE(attributes, '$."gen_ai.output.type"') AS gen_ai_output_type,
  JSON_VALUE(attributes, '$."gen_ai.tool.type"') AS gen_ai_tool_type,
  JSON_VALUE(attributes, '$."gen_ai.tool.description"') AS gen_ai_tool_description,
  JSON_VALUE(attributes, '$."gen_ai.agent.description"') AS gen_ai_agent_description,
  JSON_VALUE(attributes, '$."gen_ai.agent.parent.id"') AS gen_ai_agent_parent_id,
  JSON_VALUE(attributes, '$."gen_ai.data_source.id"') AS gen_ai_data_source_id,
  JSON_VALUE(attributes, '$."gen_ai.evaluation.name"') AS gen_ai_evaluation_name,
  COALESCE(
    LAX_FLOAT64(attributes['gen_ai.evaluation.score.value']),
    LAX_FLOAT64(attributes['gen_ai.evaluation.score'])
  ) AS gen_ai_evaluation_score,
  JSON_VALUE(attributes, '$."error.type"') AS error_type,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.main_agent.id"'),
    JSON_VALUE(resource.attributes, '$."gen_ai.main_agent.id"')
  ) AS gen_ai_main_agent_id,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.main_agent.name"'),
    JSON_VALUE(resource.attributes, '$."gen_ai.main_agent.name"')
  ) AS gen_ai_main_agent_name,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.main_agent.description"'),
    JSON_VALUE(resource.attributes, '$."gen_ai.main_agent.description"')
  ) AS gen_ai_main_agent_description,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.agent.version"'),
    JSON_VALUE(resource.attributes, '$."gen_ai.agent.version"')
  ) AS gen_ai_agent_version,
  JSON_VALUE(attributes, '$."gen_ai.response.id"') AS gen_ai_response_id,
  LAX_FLOAT64(attributes['gen_ai.response.time_to_first_chunk']) AS gen_ai_response_time_to_first_chunk
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
WHERE JSON_VALUE(attributes, '$."gen_ai.operation.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.system"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.provider.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gcp.vertex.agent.invocation_id"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.main_agent.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.main_agent.id"') IS NOT NULL
`

// GenAILogsViewDDL creates v_gen_ai_logs: the log records whose event name
// starts with "gen_ai.", or that carry gen_ai.system, gen_ai.provider.name,
// gcp.vertex.agent.invocation_id, or gen_ai.evaluation.name, with the GenAI
// and agent fields promoted from the record's own attributes and, where the
// record lacks one, from the attributes of the span it belongs to. The event
// name falls back from the event_name column to the event.name attribute. The
// agent name, session ID and user ID are coalesced over the same attribute keys,
// in the same order, as the columns of v_gen_ai_spans with those names, the
// record's attributes first and the span's second. Unlike the span view, the
// agent name does not fall back to service_name.
const GenAILogsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAILogsViewName + "`" + ` AS
` + GenAILogsViewQuery + `;
`

// GenAILogsViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, logs table, spans table) and left-joins
// the log dedup view to the span dedup view, so the span dedup view must exist
// before this view can be created.
//
// The join matches on trace_id and span_id, and on service_name with IS NOT
// DISTINCT FROM so that a record and a span that both lack a service name
// still match, which a plain equality or a USING clause would not do. The join
// also carries a range predicate on the span table's partitioning column: only
// a span that started from 24 hours before to 1 hour after the record's
// timestamp enriches the record. The range compares start_time with each
// record's own timestamp, which is not known when the query starts, and
// BigQuery does not use such a predicate to skip span partitions: in dry runs,
// a filter on timestamp left the estimated bytes of the span side as large as
// with no filter at all, and a query over this view is rejected when the span
// table requires a partition filter. The predicate says which spans enrich a
// record; it does not bound what the query scans. A query that has to bound the
// span scan should join the log dedup view to a start_time-bounded span dedup
// subquery directly. A span outside that window (a span that began more than a
// day before one of its log records, or more than an hour after it) does not
// enrich the record, whose own attributes are still projected. When multiple
// span deduplication rows match a log record in that window (for example
// Zipkin/B3 shared span_id or renamed/re-emitted spans), each surviving log
// record is numbered in the logs CTE (without insert_id in PARTITION BY so both
// insert_id IS NULL records and distinct non-null insert_id records at the same
// timestamp keep distinct ordinals) and the outer QUALIFY selects the latest
// span (by end_time, start_time, start_time_unix_nano, receive_time, then
// name) without duplicating log rows or inflating token/evaluation aggregates. Keeping timestamp,
// service_name, trace_id, span_id, and severity_number in both PARTITION BY
// clauses preserves BigQuery partition and cluster pushdown (otel_logs clusters
// by service_name, trace_id, severity_number). The LIKE pattern's percent sign
// is doubled because every template here goes through fmt.Sprintf.
const GenAILogsViewQuery = `
WITH logs AS (
  SELECT
    l.*,
    ROW_NUMBER() OVER (
      PARTITION BY l.timestamp, l.time_unix_nano, l.service_name, l.trace_id, l.span_id, l.severity_number
      ORDER BY l.receive_time_unix_nano ASC, l.receive_time ASC, l.log_name ASC, l.insert_id ASC
    ) AS log_ordinal
  FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` AS l
  WHERE COALESCE(NULLIF(l.event_name, ''), JSON_VALUE(l.attributes, '$."event.name"')) LIKE 'gen_ai.%%'
     OR JSON_VALUE(l.attributes, '$."gen_ai.system"') IS NOT NULL
     OR JSON_VALUE(l.attributes, '$."gen_ai.provider.name"') IS NOT NULL
     OR JSON_VALUE(l.attributes, '$."gcp.vertex.agent.invocation_id"') IS NOT NULL
     OR JSON_VALUE(l.attributes, '$."gen_ai.evaluation.name"') IS NOT NULL
)
SELECT
  l.timestamp,
  l.receive_time,
  l.trace_id,
  l.span_id,
  l.service_name,
  COALESCE(NULLIF(l.event_name, ''), JSON_VALUE(l.attributes, '$."event.name"')) AS event_name,
  l.severity_number,
  l.severity_text,
  COALESCE(JSON_VALUE(l.attributes, '$."gen_ai.operation.name"'), JSON_VALUE(s.attributes, '$."gen_ai.operation.name"')) AS gen_ai_operation_name,
  COALESCE(
    JSON_VALUE(l.attributes, '$."gen_ai.system"'),
    JSON_VALUE(l.attributes, '$."gen_ai.provider.name"'),
    JSON_VALUE(s.attributes, '$."gen_ai.system"'),
    JSON_VALUE(s.attributes, '$."gen_ai.provider.name"')
  ) AS gen_ai_system,
  COALESCE(
    JSON_VALUE(l.attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(l.attributes, '$."gcp.vertex.agent.name"'),
    JSON_VALUE(s.attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(s.attributes, '$."gcp.vertex.agent.name"')
  ) AS gen_ai_agent_name,
  COALESCE(
    JSON_VALUE(l.attributes, '$."gcp.vertex.agent.session_id"'),
    JSON_VALUE(l.attributes, '$."gen_ai.conversation.id"'),
    JSON_VALUE(s.attributes, '$."gcp.vertex.agent.session_id"'),
    JSON_VALUE(s.attributes, '$."gen_ai.conversation.id"')
  ) AS adk_session_id,
  COALESCE(JSON_VALUE(l.attributes, '$."gcp.vertex.agent.invocation_id"'), JSON_VALUE(s.attributes, '$."gcp.vertex.agent.invocation_id"')) AS adk_invocation_id,
  COALESCE(JSON_VALUE(l.attributes, '$."gcp.vertex.agent.event_id"'), JSON_VALUE(s.attributes, '$."gcp.vertex.agent.event_id"')) AS adk_event_id,
  COALESCE(
    JSON_VALUE(l.attributes, '$."user.id"'),
    JSON_VALUE(l.attributes, '$."gen_ai.user.id"'),
    JSON_VALUE(s.attributes, '$."user.id"'),
    JSON_VALUE(s.attributes, '$."gen_ai.user.id"')
  ) AS adk_user_id,
  l.body,
  l.object_refs,
  l.attributes,
  l.resource,
  l.instrumentation_scope,
  JSON_VALUE(l.attributes, '$."error.type"') AS error_type,
  COALESCE(
    LAX_INT64(l.attributes['gen_ai.usage.cache_read.input_tokens']),
    LAX_INT64(l.attributes['gen_ai.usage.cache_read_input_tokens'])
  ) AS gen_ai_usage_cache_read_input_tokens,
  COALESCE(
    LAX_INT64(l.attributes['gen_ai.usage.cache_creation.input_tokens']),
    LAX_INT64(l.attributes['gen_ai.usage.cache_creation_input_tokens'])
  ) AS gen_ai_usage_cache_creation_input_tokens,
  COALESCE(
    JSON_VALUE(l.attributes, '$."gen_ai.input.messages"'),
    NULLIF(TO_JSON_STRING(l.attributes['gen_ai.input.messages']), 'null')
  ) AS gen_ai_input_messages,
  COALESCE(
    JSON_VALUE(l.attributes, '$."gen_ai.output.messages"'),
    NULLIF(TO_JSON_STRING(l.attributes['gen_ai.output.messages']), 'null')
  ) AS gen_ai_output_messages,
  COALESCE(
    JSON_VALUE(l.attributes, '$."gen_ai.system_instructions"'),
    NULLIF(TO_JSON_STRING(l.attributes['gen_ai.system_instructions']), 'null')
  ) AS gen_ai_system_instructions,
  COALESCE(JSON_VALUE(l.attributes, '$."gen_ai.tool.call.id"'), JSON_VALUE(s.attributes, '$."gen_ai.tool.call.id"')) AS gen_ai_tool_call_id,
  COALESCE(JSON_VALUE(l.attributes, '$."gen_ai.tool.name"'), JSON_VALUE(s.attributes, '$."gen_ai.tool.name"')) AS gen_ai_tool_name,
  JSON_VALUE(l.attributes, '$."gen_ai.evaluation.name"') AS gen_ai_evaluation_name,
  COALESCE(
    LAX_FLOAT64(l.attributes['gen_ai.evaluation.score.value']),
    LAX_FLOAT64(l.attributes['gen_ai.evaluation.score'])
  ) AS gen_ai_evaluation_score
FROM logs AS l
LEFT JOIN ` + "`%[1]s.%[2]s.%[4]s_dedup`" + ` AS s
  ON l.trace_id = s.trace_id
  AND l.span_id = s.span_id
  AND l.service_name IS NOT DISTINCT FROM s.service_name
  AND s.start_time BETWEEN TIMESTAMP_SUB(l.timestamp, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(l.timestamp, INTERVAL 1 HOUR)
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY l.timestamp, l.time_unix_nano, l.service_name, l.trace_id, l.span_id, l.severity_number, log_ordinal
  ORDER BY s.end_time DESC, s.start_time DESC, s.start_time_unix_nano DESC, s.receive_time DESC, s.name ASC
) = 1
`

// GenAIMetricsViewDDL creates v_gen_ai_metrics: the metric points whose name
// starts with "gen_ai.", such as gen_ai.client.token.usage,
// gen_ai.client.operation.duration, and gen_ai.client.inference.usage.*, with
// the OpenTelemetry GenAI semantic convention attributes promoted out of the
// plain JSON attributes into typed columns. The system is coalesced from
// gen_ai.system and its successor gen_ai.provider.name, the current key second
// as in v_gen_ai_spans, and the token type (input or output) of a token usage
// point is promoted as gen_ai_token_type. Every point-value column of the
// metrics table passes through unchanged, so a histogram keeps its count, sum,
// bounds and bucket counts, an exponential histogram its buckets, and each
// point its exemplars, whose trace_id and span_id link a point to a trace. The
// raw attribute, resource and scope columns are kept for anything not promoted,
// followed by gen_ai_token_modality, gen_ai_agent_name, and
// gen_ai_inference_usage_dimension (semantic-conventions-genai@f3c6d0c9)
// appended at the end, and then by time_unix_nano and point_fingerprint, which
// with timestamp, service_name, metric_name and metric_type make up the
// identity of a point in the metric deduplication view (see
// MetricsDedupViewDDL), so two points that share a microsecond timestamp stay
// distinguishable.
const GenAIMetricsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAIMetricsViewName + "`" + ` AS
` + GenAIMetricsViewQuery + `;
`

// GenAIMetricsViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, metrics table) and reads the metric
// dedup view, never the raw table. The LIKE pattern's percent sign is doubled
// because every template here goes through fmt.Sprintf.
const GenAIMetricsViewQuery = `
SELECT
  timestamp,
  start_time,
  receive_time,
  service_name,
  metric_name,
  metric_description,
  metric_unit,
  metric_type,
  aggregation_temporality,
  is_monotonic,
  -- Promoted OTel GenAI semantic convention fields (Plain JSON)
  JSON_VALUE(attributes, '$."gen_ai.operation.name"') AS gen_ai_operation_name,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.system"'),
    JSON_VALUE(attributes, '$."gen_ai.provider.name"')
  ) AS gen_ai_system,
  JSON_VALUE(attributes, '$."gen_ai.provider.name"') AS gen_ai_provider_name,
  JSON_VALUE(attributes, '$."gen_ai.request.model"') AS gen_ai_request_model,
  JSON_VALUE(attributes, '$."gen_ai.response.model"') AS gen_ai_response_model,
  JSON_VALUE(attributes, '$."gen_ai.token.type"') AS gen_ai_token_type,
  JSON_VALUE(attributes, '$."error.type"') AS error_type,
  -- Point values
  value_type,
  value_double,
  value_int64,
  count,
  sum,
  min,
  max,
  explicit_bounds,
  bucket_counts,
  exp_scale,
  exp_zero_count,
  exp_zero_threshold,
  exp_positive,
  exp_negative,
  summary_quantiles,
  exemplars,
  -- Raw bags
  attributes,
  resource,
  instrumentation_scope,
  JSON_VALUE(attributes, '$."gen_ai.token.modality"') AS gen_ai_token_modality,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(attributes, '$."gen_ai.main_agent.name"'),
    JSON_VALUE(resource.attributes, '$."gen_ai.main_agent.name"')
  ) AS gen_ai_agent_name,
  CASE
    WHEN metric_name = 'gen_ai.client.inference.usage.input_tokens' THEN 'input'
    WHEN metric_name = 'gen_ai.client.inference.usage.output_tokens' THEN 'output'
    WHEN metric_name = 'gen_ai.client.inference.usage.cache_read.input_tokens' THEN 'cache_read_input'
    WHEN metric_name = 'gen_ai.client.inference.usage.cache_write.input_tokens' THEN 'cache_write_input'
    WHEN metric_name = 'gen_ai.client.inference.usage.reasoning.output_tokens' THEN 'reasoning_output'
    ELSE JSON_VALUE(attributes, '$."gen_ai.token.type"')
  END AS gen_ai_inference_usage_dimension,
  time_unix_nano,
  point_fingerprint
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
WHERE metric_name LIKE 'gen_ai.%%'
`

// GenAIMetricExemplarsViewDDL creates v_gen_ai_metric_exemplars: one row per
// exemplar on a GenAI metric point that carries a non-empty trace_id and
// span_id, left-joined to the span deduplication view within a 25-hour window
// around the metric point timestamp. When multiple span deduplication rows
// match an exemplar in that window, the latest span (by end_time, start_time,
// receive_time, then name) is selected. An exemplar whose span is absent or
// outside the window stays in the view with NULL span_* columns.
//
// That selection ranks the rows of one exemplar slot: one point of the metric
// deduplication view, identified by the same columns as there (timestamp,
// time_unix_nano, service_name, metric_name, metric_type, point_fingerprint),
// and the exemplar's offset in its exemplars array. Distinct points that share
// a microsecond timestamp, and repeated exemplars of one point, therefore each
// keep their row. m.timestamp stays among the PARTITION BY columns because
// BigQuery pushes a filter below a window function only when the filter refers
// to PARTITION BY columns (see MetricsDedupViewDDL); this keeps that path open
// for a filter on metric_timestamp.
const GenAIMetricExemplarsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAIMetricExemplarsViewName + "`" + ` AS
` + GenAIMetricExemplarsViewQuery + `;
`

// GenAIMetricExemplarsViewQuery is shared by operator-run DDL and metadata-API
// view creation. It takes (project, dataset, spans table), reads
// v_gen_ai_metrics, unnests exemplars, and left-joins the span dedup view.
const GenAIMetricExemplarsViewQuery = `
SELECT
  m.timestamp AS metric_timestamp,
  m.service_name,
  m.metric_name,
  m.metric_unit,
  m.metric_type,
  m.gen_ai_operation_name,
  m.gen_ai_system,
  m.gen_ai_request_model,
  m.gen_ai_response_model,
  m.gen_ai_agent_name,
  m.gen_ai_token_type,
  m.gen_ai_token_modality,
  m.error_type AS metric_error_type,
  ex.time AS exemplar_timestamp,
  ex.value_double AS exemplar_value_double,
  ex.value_int64 AS exemplar_value_int64,
  ex.trace_id AS trace_id,
  ex.span_id AS span_id,
  ex.filtered_attributes AS exemplar_filtered_attributes,
  s.start_time AS span_start_time,
  s.end_time AS span_end_time,
  s.duration_nano AS span_duration_nano,
  ROUND(s.duration_nano / 1e6, 3) AS span_duration_ms,
  s.name AS span_name,
  s.status.code AS span_status_code,
  s.status.message AS span_status_message,
  COALESCE(
    JSON_VALUE(s.attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(s.attributes, '$."gcp.vertex.agent.name"'),
    JSON_VALUE(s.resource.attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(s.attributes, '$."gen_ai.main_agent.name"'),
    JSON_VALUE(s.resource.attributes, '$."gen_ai.main_agent.name"')
  ) AS span_gen_ai_agent_name,
  JSON_VALUE(s.attributes, '$."gen_ai.tool.name"') AS span_gen_ai_tool_name,
  COALESCE(
    JSON_VALUE(s.attributes, '$."gcp.vertex.agent.session_id"'),
    JSON_VALUE(s.attributes, '$."gen_ai.conversation.id"')
  ) AS adk_session_id,
  JSON_VALUE(s.attributes, '$."error.type"') AS span_error_type
FROM ` + "`%[1]s.%[2]s." + GenAIMetricsViewName + "`" + ` m,
UNNEST(m.exemplars) AS ex WITH OFFSET AS exemplar_ordinal
LEFT JOIN ` + "`%[1]s.%[2]s.%[3]s_dedup`" + ` s
  ON s.trace_id = ex.trace_id
  AND s.span_id = ex.span_id
  AND s.service_name IS NOT DISTINCT FROM m.service_name
  AND s.start_time BETWEEN TIMESTAMP_SUB(m.timestamp, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(m.timestamp, INTERVAL 1 HOUR)
WHERE ex.trace_id IS NOT NULL
  AND ex.span_id IS NOT NULL
  AND ex.trace_id != ''
  AND ex.span_id != ''
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY m.timestamp, m.time_unix_nano, m.service_name, m.metric_name, m.metric_type, m.point_fingerprint, exemplar_ordinal
  ORDER BY s.end_time DESC, s.start_time DESC, s.receive_time DESC, s.name ASC
) = 1
`

// GenAIModelCostsViewDDL creates v_gen_ai_model_costs: hourly token and
// latency rollup per service, agent, provider, and model over v_gen_ai_spans.
// Each LLM call is counted once: a span whose direct children report token
// usage is assumed to report their sum and is left out, and so is an agent or
// tool span that reports no tokens of its own. A span is matched with its
// children only within one trace, service, and usage hour; see
// genAITokenParentsAgg. See genAILLMCallPredicate for the exact rule.
const GenAIModelCostsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAIModelCostsViewName + "`" + ` AS
` + GenAIModelCostsViewQuery + `;
`

// genAITokenParentsAgg is the window aggregate the two rollup views share to
// find the spans that report the sum of their children's tokens. Over one
// window partition it collects the parent_span_id of every span that has a
// parent and reports input or output tokens, so a span is such a parent when
// its span_id is in the array. A parent is taken to report the sum of its
// children's tokens, so the rollups leave its own tokens out instead of
// counting the same tokens twice. It reads the span as s. It takes the place of
// a second read of v_gen_ai_spans: the window runs over the rows the view
// already scans, so a filter on a column of its PARTITION BY list narrows that
// one scan.
//
// Spans see each other only inside a partition, which makes the PARTITION BY
// list the matching rule. A parent and its child are matched only when both
// fall in the same partition: the same trace_id, service_name, and usage hour
// for v_gen_ai_model_costs, and the same trace_id, service_name, UTC date, and
// session for v_gen_ai_sessions. A pair split across an hour or a date
// boundary, or across two service names, is not matched, and the parent's
// tokens are counted along with its child's. Only direct children are visible:
// a span is listed when one of its own children carries tokens, not when a
// deeper descendant does.
//
// BigQuery's analytic ARRAY_AGG accepts neither IGNORE NULLS nor DISTINCT, so
// the array also holds a NULL for every span that is not a token-reporting
// child. genAITokenLeaf compares by equality, which a NULL never satisfies.
// The array has one element for each span of its partition, so a partition
// with an unusually large number of spans costs more than a typical trace.
const genAITokenParentsAgg = `ARRAY_AGG(
      IF(
        s.parent_span_id IS NOT NULL
        AND (s.gen_ai_usage_input_tokens IS NOT NULL OR s.gen_ai_usage_output_tokens IS NOT NULL),
        s.parent_span_id,
        NULL
      )
    )`

// genAITokenLeaf is true for a span that no token-reporting span of its window
// partition names as its parent: s.span_id is not among the elements of the
// s.token_parent_span_ids array that genAITokenParentsAgg computed.
const genAITokenLeaf = `NOT EXISTS (
    SELECT 1 FROM UNNEST(s.token_parent_span_ids) AS token_parent_span_id
    WHERE token_parent_span_id = s.span_id
  )`

// genAILLMCallPredicate is the condition that selects the spans a rollup view
// counts as one LLM call each. It reads the span as s, needs the
// token_parent_span_ids column that genAITokenParentsAgg computes, and holds
// for a span that:
//   - has no direct child reporting tokens (genAITokenLeaf), so a parent that
//     reports the sum of its children is skipped;
//   - is an inference span: it has an inference operation name or a request
//     model; and
//   - is not an agent or tool span, unless it reports tokens itself, so an
//     invocation span that names a request model and is the only span of its
//     framework to carry tokens still contributes them. An invocation span
//     that reports tokens but names no request model is not an inference span,
//     so it is not counted as a call.
const genAILLMCallPredicate = genAITokenLeaf + `
  AND (
    s.gen_ai_operation_name IN ('chat', 'generate_content', 'text_completion', 'embeddings')
    OR s.gen_ai_request_model IS NOT NULL
  )
  AND (
    COALESCE(s.gen_ai_operation_name, '') NOT IN ('invoke_agent', 'create_agent', 'execute_tool')
    OR s.gen_ai_usage_input_tokens IS NOT NULL
    OR s.gen_ai_usage_output_tokens IS NOT NULL
  )`

// GenAIModelCostsViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset) and reads v_gen_ai_spans once, in
// cost_spans, which also computes usage_hour as a column of its own. The window
// in cost_windows partitions by that column, trace_id, and service_name, so a
// filter on usage_hour reaches the span scan and a query over a few hours reads
// a few hourly partitions. In BigQuery dry runs, writing the same expression
// inline in PARTITION BY showed no such narrowing.
const GenAIModelCostsViewQuery = `
WITH cost_spans AS (
  SELECT
    TIMESTAMP_TRUNC(s.start_time, HOUR) AS usage_hour,
    s.service_name,
    s.trace_id,
    s.span_id,
    s.parent_span_id,
    s.gen_ai_agent_name,
    s.gen_ai_provider_name,
    s.gen_ai_system,
    s.gen_ai_request_model,
    s.gen_ai_response_model,
    s.gen_ai_operation_name,
    s.status_code,
    s.duration_ms,
    s.gen_ai_usage_input_tokens,
    s.gen_ai_usage_output_tokens,
    s.gen_ai_usage_cache_read_input_tokens,
    s.gen_ai_usage_cache_creation_input_tokens,
    s.gen_ai_usage_reasoning_tokens,
    s.error_type
  FROM ` + "`%[1]s.%[2]s." + GenAISpansViewName + "`" + ` AS s
),
cost_windows AS (
  SELECT
    s.*,
    ` + genAITokenParentsAgg + ` OVER (
      PARTITION BY s.usage_hour, s.service_name, s.trace_id
    ) AS token_parent_span_ids
  FROM cost_spans AS s
),
cost_agg AS (
  SELECT
    s.usage_hour,
    s.service_name,
    s.gen_ai_agent_name,
    COALESCE(s.gen_ai_provider_name, s.gen_ai_system) AS provider,
    COALESCE(s.gen_ai_response_model, s.gen_ai_request_model) AS model,
    COUNT(*) AS call_count,
    COUNTIF(s.status_code = 2) AS error_count,
    SUM(COALESCE(s.gen_ai_usage_input_tokens, 0)) AS total_input_tokens,
    SUM(COALESCE(s.gen_ai_usage_output_tokens, 0)) AS total_output_tokens,
    SUM(COALESCE(s.gen_ai_usage_cache_read_input_tokens, 0)) AS total_cache_read_input_tokens,
    SUM(COALESCE(s.gen_ai_usage_cache_creation_input_tokens, 0)) AS total_cache_creation_input_tokens,
    SUM(COALESCE(s.gen_ai_usage_reasoning_tokens, 0)) AS total_reasoning_tokens,
    APPROX_QUANTILES(s.duration_ms, 100)[OFFSET(50)] AS p50_duration_ms,
    APPROX_QUANTILES(s.duration_ms, 100)[OFFSET(95)] AS p95_duration_ms,
    APPROX_QUANTILES(s.duration_ms, 100)[OFFSET(99)] AS p99_duration_ms,
    COUNTIF(s.error_type IS NOT NULL) AS typed_error_count,
    APPROX_TOP_COUNT(s.error_type, 6) AS raw_top_error_types
  FROM cost_windows AS s
  WHERE ` + genAILLMCallPredicate + `
  GROUP BY 1, 2, 3, 4, 5
)
SELECT
  * EXCEPT (raw_top_error_types),
  ARRAY(
    SELECT AS STRUCT x.value, x.count
    FROM UNNEST(raw_top_error_types) AS x
    WHERE x.value IS NOT NULL
    ORDER BY x.count DESC, x.value ASC
    LIMIT 5
  ) AS top_error_types
FROM cost_agg
`

// GenAISessionsViewDDL creates v_gen_ai_sessions: per-session / conversation
// summary over v_gen_ai_spans. A row is one session within one UTC date of its
// spans' start times, grouped by service_name, session_start_date and
// session_id, so a session that runs across midnight UTC has one row for each
// date, and a filter on service_name or session_start_date applies to grouping
// keys. The token totals sum only the spans whose direct children report no
// tokens, so a parent span that reports the sum of its children is not counted
// with them. Only spans that carry a session id take part, and a span is
// matched with its children only within one session, trace, service, and UTC
// date (see genAITokenParentsAgg): a child without a session id is not seen, so
// its session-bearing parent keeps its own tokens. The totals cover every span
// without a token-reporting child, not only LLM calls, so a span that reports
// tokens but is not an LLM call, such as an invoke_agent span that names no
// request model, adds to them and is not counted by v_gen_ai_model_costs.
// llm_call_count counts the LLM calls by the same rule as
// v_gen_ai_model_costs, and agent_invocation_count counts the invoke_agent
// spans separately. session_start_date, total_cache_creation_input_tokens,
// llm_call_count, agent_invocation_count, typed_error_count and
// top_error_types are appended at the end, so the position of every earlier
// column is unchanged.
const GenAISessionsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAISessionsViewName + "`" + ` AS
` + GenAISessionsViewQuery + `;
`

// GenAISessionsViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset) and reads v_gen_ai_spans once, in
// session_spans, which keeps only the spans that have a session id before the
// window runs and computes service_name, session_start_date, and session_id as
// columns of their own, so a filter on session_start_date reaches the span scan
// (see GenAIModelCostsViewQuery). session_windows runs the genAITokenParentsAgg
// window over each session of a trace. session_calls marks each span once, as
// is_token_leaf (no direct child reports tokens) and as is_llm_call
// (genAILLMCallPredicate), and the outer query only aggregates.
const GenAISessionsViewQuery = `
WITH session_spans AS (
  SELECT
    s.service_name,
    DATE(s.start_time) AS session_start_date,
    COALESCE(s.adk_session_id, s.gen_ai_conversation_id) AS session_id,
    s.adk_user_id,
    s.gen_ai_agent_name,
    s.start_time,
    s.end_time,
    s.trace_id,
    s.span_id,
    s.parent_span_id,
    s.adk_invocation_id,
    s.gen_ai_operation_name,
    s.gen_ai_tool_name,
    s.gen_ai_request_model,
    s.status_code,
    s.gen_ai_usage_input_tokens,
    s.gen_ai_usage_output_tokens,
    s.gen_ai_usage_cache_read_input_tokens,
    s.gen_ai_usage_cache_creation_input_tokens,
    s.gen_ai_usage_reasoning_tokens,
    s.error_type
  FROM ` + "`%[1]s.%[2]s." + GenAISpansViewName + "`" + ` AS s
  WHERE COALESCE(s.adk_session_id, s.gen_ai_conversation_id) IS NOT NULL
),
session_windows AS (
  SELECT
    s.*,
    ` + genAITokenParentsAgg + ` OVER (
      PARTITION BY s.service_name, s.session_start_date, s.session_id, s.trace_id
    ) AS token_parent_span_ids
  FROM session_spans AS s
),
session_calls AS (
  SELECT
    s.*,
    ` + genAITokenLeaf + ` AS is_token_leaf,
    COALESCE(` + genAILLMCallPredicate + `, FALSE) AS is_llm_call
  FROM session_windows AS s
),
session_agg AS (
  SELECT
    session_id,
    ANY_VALUE(adk_user_id) AS user_id,
    service_name,
    ANY_VALUE(gen_ai_agent_name) AS agent_name,
    MIN(start_time) AS session_start_time,
    MAX(end_time) AS session_end_time,
    TIMESTAMP_DIFF(MAX(end_time), MIN(start_time), MILLISECOND) AS session_duration_ms,
    COUNT(DISTINCT trace_id) AS turn_count,
    COUNT(DISTINCT adk_invocation_id) AS invocation_count,
    COUNTIF(gen_ai_operation_name = 'execute_tool' OR gen_ai_tool_name IS NOT NULL) AS tool_call_count,
    COUNTIF(status_code = 2) AS error_count,
    SUM(IF(is_token_leaf, COALESCE(gen_ai_usage_input_tokens, 0), 0)) AS total_input_tokens,
    SUM(IF(is_token_leaf, COALESCE(gen_ai_usage_output_tokens, 0), 0)) AS total_output_tokens,
    SUM(IF(is_token_leaf, COALESCE(gen_ai_usage_cache_read_input_tokens, 0), 0)) AS total_cache_read_input_tokens,
    SUM(IF(is_token_leaf, COALESCE(gen_ai_usage_reasoning_tokens, 0), 0)) AS total_reasoning_tokens,
    session_start_date,
    SUM(IF(is_token_leaf, COALESCE(gen_ai_usage_cache_creation_input_tokens, 0), 0)) AS total_cache_creation_input_tokens,
    COUNTIF(is_llm_call) AS llm_call_count,
    COUNTIF(gen_ai_operation_name = 'invoke_agent') AS agent_invocation_count,
    COUNTIF(error_type IS NOT NULL) AS typed_error_count,
    APPROX_TOP_COUNT(error_type, 6) AS raw_top_error_types
  FROM session_calls
  GROUP BY service_name, session_start_date, session_id
)
SELECT
  * EXCEPT (raw_top_error_types),
  ARRAY(
    SELECT AS STRUCT x.value, x.count
    FROM UNNEST(raw_top_error_types) AS x
    WHERE x.value IS NOT NULL
    ORDER BY x.count DESC, x.value ASC
    LIMIT 5
  ) AS top_error_types
FROM session_agg
`

// GenAIToolUsageViewDDL creates v_gen_ai_tool_usage: hourly tool invocation
// volume, error rate, and latency percentiles over v_gen_ai_spans.
const GenAIToolUsageViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAIToolUsageViewName + "`" + ` AS
` + GenAIToolUsageViewQuery + `;
`

// GenAIToolUsageViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset) and reads v_gen_ai_spans.
const GenAIToolUsageViewQuery = `
WITH tool_agg AS (
  SELECT
    TIMESTAMP_TRUNC(start_time, HOUR) AS usage_hour,
    service_name,
    gen_ai_agent_name,
    gen_ai_tool_name,
    gen_ai_tool_type,
    COUNT(*) AS call_count,
    COUNTIF(status_code = 2) AS error_count,
    SAFE_DIVIDE(COUNTIF(status_code = 2), COUNT(*)) AS error_rate,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(50)] AS p50_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(95)] AS p95_duration_ms,
    COUNTIF(error_type IS NOT NULL) AS typed_error_count,
    APPROX_TOP_COUNT(error_type, 6) AS raw_top_error_types
  FROM ` + "`%[1]s.%[2]s." + GenAISpansViewName + "`" + `
  WHERE gen_ai_tool_name IS NOT NULL OR gen_ai_operation_name = 'execute_tool'
  GROUP BY 1, 2, 3, 4, 5
)
SELECT
  * EXCEPT (raw_top_error_types),
  ARRAY(
    SELECT AS STRUCT x.value, x.count
    FROM UNNEST(raw_top_error_types) AS x
    WHERE x.value IS NOT NULL
    ORDER BY x.count DESC, x.value ASC
    LIMIT 5
  ) AS top_error_types
FROM tool_agg
`

// GenAIAgentTrajectoryViewDDL creates v_gen_ai_agent_trajectory: a companion
// span-DAG view over v_gen_ai_spans that walks parent_span_id links up to
// depth 16, records the nearest agent span and deduplicated agent_path, flags
// orphan roots whose parent_span_id is absent, and computes step_index,
// is_leaf, and is_token_leaf per trace and service.
const GenAIAgentTrajectoryViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + GenAIAgentTrajectoryViewName + "`" + ` AS
` + GenAIAgentTrajectoryViewQuery + `;
`

// GenAIAgentTrajectoryViewQuery is shared by operator-run DDL and metadata-API
// view creation. It takes (project, dataset) and reads v_gen_ai_spans.
//
// Because otel_spans_dedup includes start_time and name in its deduplication
// key, v_gen_ai_spans can hold more than one row for the same (trace_id,
// service_name, span_id). The spans CTE canonicalizes to one row per
// (trace_id, service_name, span_id), ordered by (start_time ASC, end_time DESC,
// span_name ASC, duration_nano DESC), so each span has at most one parent row
// and never fans out child subtrees.
//
// To avoid BigQuery CTE-inlining blowups, topo_raw aggregates compact
// graph-only metadata per (trace_id, service_name) into topo_nodes so spans is
// scanned once for graph resolution and joined once for full payload columns.
// Anchor rows are true roots (parent_span_id IS NULL or empty) and orphan
// roots whose parent_span_id does not appear in spans for the same trace_id
// and null-safe service_name within 24 hours before to 1 hour after the
// child's start_time. topo_edges and topo_walks resolve up to 16 in-window
// parent hops; nodes in cycles without an out-of-window break reach depth = 17
// and are excluded by the ti.depth <= 16 check in resolved_topology.
//
// The agent columns read declared_agent_name, the agent name a span's own
// attributes declare (gen_ai.agent.name, then gcp.vertex.agent.name), because
// gen_ai_agent_name falls back to service_name and so names every span. An
// invoke_agent or create_agent span always starts a new nearest agent, and a
// span that only declares an agent name starts one when no span above it has
// one. Such a span is its own nearest_agent_span_id, and its
// nearest_agent_name is its declared name, or gen_ai_agent_name for an agent
// span that declares none; every other span inherits both columns from its
// parent. agent_path deduplicates consecutive agent_path_name values along
// root_to_self (computed with explicit UNNEST filters so empty paths stay empty),
// so a chat or tool span without an agent attribute adds nothing to it.
//
// is_token_leaf marks spans that have at least one uncovered non-null token
// family (input, output, reasoning, cache_read, or cache_creation; an explicit
// 0 counts) after aggregating
// per-family coverage across all emitted trajectory descendants up to 32
// parent hops (topo_emitted -> topo_ancestors -> topo_cov, including across
// tokenless intermediate spans and across parent/child links that straddle the
// [-24h, +1h] window, such as an out-of-window child emitted as an orphan root
// or a child of a depth = 16 span). When a span is only partially
// covered (for example, a parent reports input, output, and reasoning while its
// child reports only input and output), is_token_leaf remains TRUE for the
// uncovered family and the covered families on that row are projected as NULL
// so summing gen_ai_usage_*_tokens WHERE is_token_leaf = TRUE neither
// double-counts covered families nor drops uncovered ones; fully covered
// rollup rows (is_token_leaf = FALSE) retain their raw token counts. When
// spans form a parent cycle broken by the [-24h, +1h] window, topo_cov detects
// mutual reachability across emitted_ancs and breaks cycle ties on
// (start_time, span_id) without discarding acyclic earlier children of orphan
// trees.
// A depth = 16 span is never suppressed by unemitted depth > 16 children so it
// retains the leaf token totals for its truncated subtree when ancestors report
// subtree rollups (tokens reported only on unemitted depth > 16 spans are
// outside this view). Its scope is the trajectory within (trace_id,
// service_name), so totals over is_token_leaf can differ from
// v_gen_ai_model_costs (hourly inference-only direct-child check) and
// v_gen_ai_sessions (UTC-date session-scoped direct-child check).
const GenAIAgentTrajectoryViewQuery = `
WITH
  spans AS (
    SELECT
      start_time,
      end_time,
      duration_nano,
      duration_ms,
      trace_id,
      span_id,
      parent_span_id,
      service_name,
      span_name,
      span_kind,
      status_code,
      status_message,
      gen_ai_operation_name,
      gen_ai_system,
      gen_ai_provider_name,
      gen_ai_request_model,
      gen_ai_response_model,
      gen_ai_agent_id,
      gen_ai_agent_name,
      gen_ai_agent_version,
      gen_ai_main_agent_id,
      gen_ai_main_agent_name,
      gen_ai_tool_name,
      gen_ai_tool_call_id,
      gen_ai_usage_input_tokens,
      gen_ai_usage_output_tokens,
      gen_ai_usage_reasoning_tokens,
      adk_session_id,
      adk_invocation_id,
      adk_user_id,
      error_type,
      COALESCE(
        JSON_VALUE(attributes, '$."gen_ai.agent.name"'),
        JSON_VALUE(attributes, '$."gcp.vertex.agent.name"')
      ) AS declared_agent_name,
      COALESCE(
        JSON_VALUE(attributes, '$."gen_ai.agent.name"'),
        JSON_VALUE(attributes, '$."gcp.vertex.agent.name"'),
        IF(gen_ai_operation_name IN ('invoke_agent', 'create_agent'), gen_ai_agent_name, NULL)
      ) AS agent_path_name,
      gen_ai_usage_cache_read_input_tokens,
      gen_ai_usage_cache_creation_input_tokens
    FROM ` + "`%[1]s.%[2]s." + GenAISpansViewName + "`" + `
    QUALIFY ROW_NUMBER() OVER (
      PARTITION BY trace_id, service_name, span_id
      ORDER BY start_time ASC, end_time DESC, span_name ASC, duration_nano DESC
    ) = 1
  ),
  topo_raw AS (
    SELECT
      trace_id,
      service_name,
      ARRAY_AGG(
        STRUCT(
          start_time,
          span_id,
          parent_span_id,
          (parent_span_id IS NOT NULL AND parent_span_id != '') AS has_parent_id,
          (gen_ai_operation_name IN ('invoke_agent', 'create_agent')) AS is_agent_op,
          (declared_agent_name IS NOT NULL) AS has_declared_agent,
          COALESCE(declared_agent_name, gen_ai_agent_name) AS resolved_agent_name,
          agent_path_name,
          (gen_ai_usage_input_tokens IS NOT NULL) AS has_in,
          (gen_ai_usage_output_tokens IS NOT NULL) AS has_out,
          (gen_ai_usage_reasoning_tokens IS NOT NULL) AS has_reas,
          (gen_ai_usage_cache_read_input_tokens IS NOT NULL) AS has_cache_read,
          (gen_ai_usage_cache_creation_input_tokens IS NOT NULL) AS has_cache_creation
        )
        ORDER BY start_time ASC, span_id ASC
      ) AS topo_nodes
    FROM spans
    GROUP BY trace_id, service_name
  ),
  topo_edges AS (
    SELECT
      g.trace_id,
      g.service_name,
      g.topo_nodes,
      ARRAY(
        SELECT AS STRUCT
          p_idx AS raw_parent_idx,
          IF(
            p_idx IS NOT NULL
              AND p.start_time BETWEEN TIMESTAMP_SUB(n.start_time, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(n.start_time, INTERVAL 1 HOUR),
            p_idx,
            CAST(NULL AS INT64)
          ) AS tree_parent_idx
        FROM UNNEST(g.topo_nodes) AS n
          WITH OFFSET AS n_idx
        LEFT JOIN UNNEST(g.topo_nodes) AS p
          WITH OFFSET AS p_idx
          ON n.has_parent_id
          AND p.span_id = n.parent_span_id
        ORDER BY n_idx ASC
      ) AS edges
    FROM topo_raw AS g
  ),
  topo_walks AS (
    SELECT
      g.trace_id,
      g.service_name,
      g.topo_nodes,
      g.edges,
      ARRAY(
        SELECT AS STRUCT
          ARRAY(
            SELECT anc_idx
            FROM UNNEST([
              n_idx,
              e0.tree_parent_idx,
              e1.tree_parent_idx,
              e2.tree_parent_idx,
              e3.tree_parent_idx,
              e4.tree_parent_idx,
              e5.tree_parent_idx,
              e6.tree_parent_idx,
              e7.tree_parent_idx,
              e8.tree_parent_idx,
              e9.tree_parent_idx,
              e10.tree_parent_idx,
              e11.tree_parent_idx,
              e12.tree_parent_idx,
              e13.tree_parent_idx,
              e14.tree_parent_idx,
              e15.tree_parent_idx
            ]) AS anc_idx
              WITH OFFSET AS hop_ord
            WHERE anc_idx IS NOT NULL
            ORDER BY hop_ord DESC
          ) AS root_to_self,
          IF(
            e16.tree_parent_idx IS NULL,
            (
              SELECT COUNT(anc_idx)
              FROM UNNEST([
                e0.tree_parent_idx,
                e1.tree_parent_idx,
                e2.tree_parent_idx,
                e3.tree_parent_idx,
                e4.tree_parent_idx,
                e5.tree_parent_idx,
                e6.tree_parent_idx,
                e7.tree_parent_idx,
                e8.tree_parent_idx,
                e9.tree_parent_idx,
                e10.tree_parent_idx,
                e11.tree_parent_idx,
                e12.tree_parent_idx,
                e13.tree_parent_idx,
                e14.tree_parent_idx,
                e15.tree_parent_idx
              ]) AS anc_idx
            ),
            17
          ) AS depth
        FROM UNNEST(g.edges) AS e0
          WITH OFFSET AS n_idx
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e0.tree_parent_idx)]]) AS e1 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e1.tree_parent_idx)]]) AS e2 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e2.tree_parent_idx)]]) AS e3 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e3.tree_parent_idx)]]) AS e4 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e4.tree_parent_idx)]]) AS e5 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e5.tree_parent_idx)]]) AS e6 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e6.tree_parent_idx)]]) AS e7 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e7.tree_parent_idx)]]) AS e8 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e8.tree_parent_idx)]]) AS e9 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e9.tree_parent_idx)]]) AS e10 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e10.tree_parent_idx)]]) AS e11 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e11.tree_parent_idx)]]) AS e12 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e12.tree_parent_idx)]]) AS e13 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e13.tree_parent_idx)]]) AS e14 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e14.tree_parent_idx)]]) AS e15 ON TRUE
        LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e15.tree_parent_idx)]]) AS e16 ON TRUE
        ORDER BY n_idx ASC
      ) AS tree_info
    FROM topo_edges AS g
  ),
  topo_emitted AS (
    SELECT
      g.trace_id,
      g.service_name,
      g.topo_nodes,
      g.edges,
      g.tree_info,
      ARRAY(
        SELECT
          IF(
            ti.depth <= 16
              AND e.raw_parent_idx IS NOT NULL
              AND e.raw_parent_idx != n_idx
              AND g.tree_info[SAFE_OFFSET(e.raw_parent_idx)].depth <= 16,
            e.raw_parent_idx,
            CAST(NULL AS INT64)
          )
        FROM UNNEST(g.edges) AS e
          WITH OFFSET AS n_idx
        INNER JOIN UNNEST([g.tree_info[OFFSET(n_idx)]]) AS ti ON TRUE
        ORDER BY n_idx ASC
      ) AS emitted_parent_idxs
    FROM topo_walks AS g
  ),
  topo_ancestors AS (
    SELECT
      g.trace_id,
      g.service_name,
      g.topo_nodes,
      g.edges,
      g.tree_info,
      ARRAY(
        SELECT AS STRUCT
          ARRAY(
            SELECT DISTINCT anc_idx
            FROM UNNEST([
              p1, p2, p3, p4, p5, p6, p7, p8,
              p9, p10, p11, p12, p13, p14, p15, p16,
              p17, p18, p19, p20, p21, p22, p23, p24,
              p25, p26, p27, p28, p29, p30, p31, p32
            ]) AS anc_idx
            WHERE anc_idx IS NOT NULL
              AND anc_idx != n_idx
          ) AS anc_idxs
        FROM UNNEST(g.emitted_parent_idxs) AS p1
          WITH OFFSET AS n_idx
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p1)]]) AS p2 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p2)]]) AS p3 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p3)]]) AS p4 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p4)]]) AS p5 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p5)]]) AS p6 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p6)]]) AS p7 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p7)]]) AS p8 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p8)]]) AS p9 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p9)]]) AS p10 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p10)]]) AS p11 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p11)]]) AS p12 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p12)]]) AS p13 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p13)]]) AS p14 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p14)]]) AS p15 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p15)]]) AS p16 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p16)]]) AS p17 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p17)]]) AS p18 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p18)]]) AS p19 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p19)]]) AS p20 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p20)]]) AS p21 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p21)]]) AS p22 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p22)]]) AS p23 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p23)]]) AS p24 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p24)]]) AS p25 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p25)]]) AS p26 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p26)]]) AS p27 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p27)]]) AS p28 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p28)]]) AS p29 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p29)]]) AS p30 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p30)]]) AS p31 ON TRUE
        LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p31)]]) AS p32 ON TRUE
        ORDER BY n_idx ASC
      ) AS emitted_ancs
    FROM topo_emitted AS g
  ),
  topo_cov AS (
    SELECT
      g.trace_id,
      g.service_name,
      g.topo_nodes,
      g.edges,
      g.tree_info,
      ARRAY(
        SELECT AS STRUCT
          anc_idx,
          LOGICAL_OR(d_node.has_in) AS has_input,
          LOGICAL_OR(d_node.has_out) AS has_output,
          LOGICAL_OR(d_node.has_reas) AS has_reasoning,
          LOGICAL_OR(d_node.has_cache_read) AS has_cache_read,
          LOGICAL_OR(d_node.has_cache_creation) AS has_cache_creation
        FROM UNNEST(g.emitted_ancs) AS d_anc
          WITH OFFSET AS d_idx
        INNER JOIN UNNEST([g.topo_nodes[OFFSET(d_idx)]]) AS d_node ON TRUE
        INNER JOIN UNNEST(d_anc.anc_idxs) AS anc_idx
        INNER JOIN UNNEST([g.topo_nodes[OFFSET(anc_idx)]]) AS a_node ON TRUE
        WHERE (d_node.has_in OR d_node.has_out OR d_node.has_reas OR d_node.has_cache_read OR d_node.has_cache_creation)
          AND (
            d_idx NOT IN UNNEST(g.emitted_ancs[OFFSET(anc_idx)].anc_idxs)
            OR d_node.start_time > a_node.start_time
            OR (d_node.start_time = a_node.start_time AND d_node.span_id > a_node.span_id)
          )
        GROUP BY anc_idx
      ) AS cov_rows
    FROM topo_ancestors AS g
  ),
  resolved_topology AS (
    SELECT
      g.trace_id,
      g.service_name,
      n.span_id,
      ti.depth,
      g.topo_nodes[OFFSET(ti.root_to_self[OFFSET(0)])].span_id AS root_span_id,
      COALESCE(
        (
          SELECT g.topo_nodes[OFFSET(p_idx)].span_id
          FROM UNNEST(ti.root_to_self) AS p_idx
            WITH OFFSET AS pos
          WHERE g.topo_nodes[OFFSET(p_idx)].is_agent_op
          ORDER BY pos DESC
          LIMIT 1
        ),
        (
          SELECT g.topo_nodes[OFFSET(p_idx)].span_id
          FROM UNNEST(ti.root_to_self) AS p_idx
            WITH OFFSET AS pos
          WHERE g.topo_nodes[OFFSET(p_idx)].has_declared_agent
          ORDER BY pos ASC
          LIMIT 1
        )
      ) AS nearest_agent_span_id,
      IF(
        EXISTS (
          SELECT 1
          FROM UNNEST(ti.root_to_self) AS p_idx
          WHERE g.topo_nodes[OFFSET(p_idx)].is_agent_op
        ),
        (
          SELECT g.topo_nodes[OFFSET(p_idx)].resolved_agent_name
          FROM UNNEST(ti.root_to_self) AS p_idx
            WITH OFFSET AS pos
          WHERE g.topo_nodes[OFFSET(p_idx)].is_agent_op
          ORDER BY pos DESC
          LIMIT 1
        ),
        (
          SELECT g.topo_nodes[OFFSET(p_idx)].resolved_agent_name
          FROM UNNEST(ti.root_to_self) AS p_idx
            WITH OFFSET AS pos
          WHERE g.topo_nodes[OFFSET(p_idx)].has_declared_agent
          ORDER BY pos ASC
          LIMIT 1
        )
      ) AS nearest_agent_name,
      ARRAY(
        SELECT g.topo_nodes[OFFSET(p_idx)].agent_path_name
        FROM UNNEST(ti.root_to_self) AS p_idx
          WITH OFFSET AS pos
        WHERE g.topo_nodes[OFFSET(p_idx)].agent_path_name IS NOT NULL
          AND (
            pos = 0
            OR g.topo_nodes[OFFSET(p_idx)].agent_path_name IS DISTINCT FROM (
              SELECT g.topo_nodes[OFFSET(prev_idx)].agent_path_name
              FROM UNNEST(ti.root_to_self) AS prev_idx
                WITH OFFSET AS prev_pos
              WHERE prev_pos < pos
                AND g.topo_nodes[OFFSET(prev_idx)].agent_path_name IS NOT NULL
              ORDER BY prev_pos DESC
              LIMIT 1
            )
          )
        ORDER BY pos ASC
      ) AS agent_path,
      g.topo_nodes[OFFSET(ti.root_to_self[OFFSET(0)])].has_parent_id AS is_orphan,
      IF(
        EXISTS (
          SELECT 1
          FROM UNNEST(g.edges) AS ce
          WHERE ce.raw_parent_idx = n_idx
        ),
        n.span_id,
        CAST(NULL AS STRING)
      ) AS leaf_parent_span_id,
      COALESCE(cov.has_input, FALSE) AS cov_has_input,
      COALESCE(cov.has_output, FALSE) AS cov_has_output,
      COALESCE(cov.has_reasoning, FALSE) AS cov_has_reasoning,
      COALESCE(cov.has_cache_read, FALSE) AS cov_has_cache_read,
      COALESCE(cov.has_cache_creation, FALSE) AS cov_has_cache_creation
    FROM topo_cov AS g
    INNER JOIN UNNEST(g.topo_nodes) AS n
      WITH OFFSET AS n_idx
    INNER JOIN UNNEST([g.tree_info[OFFSET(n_idx)]]) AS ti ON TRUE
    LEFT JOIN UNNEST(g.cov_rows) AS cov
      ON cov.anc_idx = n_idx
    WHERE ti.depth <= 16
  ),
  trajectory AS (
    SELECT
      s.start_time,
      s.end_time,
      s.duration_nano,
      s.duration_ms,
      s.trace_id,
      s.span_id,
      s.parent_span_id,
      s.service_name,
      s.span_name,
      s.span_kind,
      s.status_code,
      s.status_message,
      s.gen_ai_operation_name,
      s.gen_ai_system,
      s.gen_ai_provider_name,
      s.gen_ai_request_model,
      s.gen_ai_response_model,
      s.gen_ai_agent_id,
      s.gen_ai_agent_name,
      s.gen_ai_agent_version,
      s.gen_ai_main_agent_id,
      s.gen_ai_main_agent_name,
      s.gen_ai_tool_name,
      s.gen_ai_tool_call_id,
      s.gen_ai_usage_input_tokens,
      s.gen_ai_usage_output_tokens,
      s.gen_ai_usage_reasoning_tokens,
      s.adk_session_id,
      s.adk_invocation_id,
      s.adk_user_id,
      s.error_type,
      s.gen_ai_usage_cache_read_input_tokens,
      s.gen_ai_usage_cache_creation_input_tokens,
      r.depth,
      r.root_span_id,
      r.nearest_agent_span_id,
      r.nearest_agent_name,
      r.agent_path,
      r.is_orphan,
      r.leaf_parent_span_id,
      r.cov_has_input,
      r.cov_has_output,
      r.cov_has_reasoning,
      r.cov_has_cache_read,
      r.cov_has_cache_creation
    FROM resolved_topology AS r
    INNER JOIN spans AS s
      ON s.trace_id = r.trace_id
      AND s.span_id = r.span_id
      AND s.service_name IS NOT DISTINCT FROM r.service_name
  )
SELECT
  t.start_time,
  t.end_time,
  t.duration_nano,
  t.duration_ms,
  t.trace_id,
  t.span_id,
  t.parent_span_id,
  t.service_name,
  t.span_name,
  t.span_kind,
  t.status_code,
  t.status_message,
  t.gen_ai_operation_name,
  t.gen_ai_system,
  t.gen_ai_provider_name,
  t.gen_ai_request_model,
  t.gen_ai_response_model,
  t.gen_ai_agent_id,
  t.gen_ai_agent_name,
  t.gen_ai_agent_version,
  t.gen_ai_main_agent_id,
  t.gen_ai_main_agent_name,
  t.gen_ai_tool_name,
  t.gen_ai_tool_call_id,
  IF(
    COALESCE(token_leaf_check.has_input, FALSE)
    AND (
      (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE))
      OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE))
      OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE))
      OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE))
    ),
    CAST(NULL AS INT64),
    t.gen_ai_usage_input_tokens
  ) AS gen_ai_usage_input_tokens,
  IF(
    COALESCE(token_leaf_check.has_output, FALSE)
    AND (
      (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE))
      OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE))
      OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE))
      OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE))
    ),
    CAST(NULL AS INT64),
    t.gen_ai_usage_output_tokens
  ) AS gen_ai_usage_output_tokens,
  IF(
    COALESCE(token_leaf_check.has_reasoning, FALSE)
    AND (
      (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE))
      OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE))
      OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE))
      OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE))
    ),
    CAST(NULL AS INT64),
    t.gen_ai_usage_reasoning_tokens
  ) AS gen_ai_usage_reasoning_tokens,
  t.adk_session_id,
  t.adk_invocation_id,
  t.adk_user_id,
  t.error_type,
  t.depth,
  t.root_span_id,
  t.nearest_agent_span_id,
  t.nearest_agent_name,
  t.agent_path,
  t.is_orphan,
  ROW_NUMBER() OVER (
    PARTITION BY t.trace_id, t.service_name
    ORDER BY t.start_time ASC, t.span_id ASC
  ) AS step_index,
  (leaf_check.span_id IS NULL) AS is_leaf,
  (
    (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE))
    OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE))
    OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE))
    OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE))
    OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE))
  ) AS is_token_leaf,
  IF(
    COALESCE(token_leaf_check.has_cache_read, FALSE)
    AND (
      (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE))
      OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE))
      OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE))
      OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE))
    ),
    CAST(NULL AS INT64),
    t.gen_ai_usage_cache_read_input_tokens
  ) AS gen_ai_usage_cache_read_input_tokens,
  IF(
    COALESCE(token_leaf_check.has_cache_creation, FALSE)
    AND (
      (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE))
      OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE))
      OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE))
      OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE))
    ),
    CAST(NULL AS INT64),
    t.gen_ai_usage_cache_creation_input_tokens
  ) AS gen_ai_usage_cache_creation_input_tokens
FROM trajectory AS t
LEFT JOIN UNNEST([STRUCT(t.leaf_parent_span_id AS span_id)]) AS leaf_check
  ON leaf_check.span_id IS NOT NULL
LEFT JOIN UNNEST([
  STRUCT(
    t.cov_has_input AS has_input,
    t.cov_has_output AS has_output,
    t.cov_has_reasoning AS has_reasoning,
    t.cov_has_cache_read AS has_cache_read,
    t.cov_has_cache_creation AS has_cache_creation
  )
]) AS token_leaf_check
  ON TRUE
`

// MCPSpansViewDDL creates v_mcp_spans: the spans that carry mcp.method.name,
// mcp.session.id, or mcp.resource.uri, reading from the span deduplication
// view so non-GenAI Model Context Protocol operations (such as initialize,
// tools/list, and resources/read) are visible without changing the
// v_gen_ai_spans predicate. Spans that also satisfy the v_gen_ai_spans
// predicate set also_in_gen_ai_view = TRUE so dashboards can deduplicate
// dual-tagged tools/call spans.
const MCPSpansViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + MCPSpansViewName + "`" + ` AS
` + MCPSpansViewQuery + `;
`

// MCPSpansViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, spans table) and reads the span dedup
// view, never the raw table.
const MCPSpansViewQuery = `
SELECT
  start_time,
  end_time,
  duration_nano,
  ROUND(duration_nano / 1e6, 3) AS duration_ms,
  trace_id,
  span_id,
  parent_span_id,
  service_name,
  name AS span_name,
  kind AS span_kind,
  status.code AS status_code,
  status.message AS status_message,
  -- Promoted OTel MCP & JSON-RPC semantic convention attributes (v1.40.0)
  JSON_VALUE(attributes, '$."mcp.method.name"') AS mcp_method_name,
  JSON_VALUE(attributes, '$."mcp.protocol.version"') AS mcp_protocol_version,
  JSON_VALUE(attributes, '$."mcp.session.id"') AS mcp_session_id,
  JSON_VALUE(attributes, '$."mcp.resource.uri"') AS mcp_resource_uri,
  JSON_VALUE(attributes, '$."jsonrpc.request.id"') AS jsonrpc_request_id,
  JSON_VALUE(attributes, '$."rpc.response.status_code"') AS rpc_response_status_code,
  -- Promoted GenAI correlation attributes for dual-tagged MCP spans
  JSON_VALUE(attributes, '$."gen_ai.operation.name"') AS gen_ai_operation_name,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.system"'),
    JSON_VALUE(attributes, '$."gen_ai.provider.name"')
  ) AS gen_ai_system,
  JSON_VALUE(attributes, '$."gen_ai.tool.name"') AS gen_ai_tool_name,
  JSON_VALUE(attributes, '$."gen_ai.tool.call.id"') AS gen_ai_tool_call_id,
  JSON_VALUE(attributes, '$."gen_ai.prompt.name"') AS gen_ai_prompt_name,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(attributes, '$."gcp.vertex.agent.name"'),
    JSON_VALUE(attributes, '$."gen_ai.main_agent.name"')
  ) AS gen_ai_agent_name,
  JSON_VALUE(attributes, '$."error.type"') AS error_type,
  -- Server endpoint correlation
  JSON_VALUE(attributes, '$."server.address"') AS server_address,
  LAX_INT64(attributes['server.port']) AS server_port,
  JSON_VALUE(attributes, '$."network.transport"') AS network_transport,
  -- MCP classification and v_gen_ai_spans overlap flag
  COALESCE(JSON_VALUE(attributes, '$."mcp.method.name"') = 'tools/call', FALSE) AS is_tool_call,
  (
    JSON_VALUE(attributes, '$."gen_ai.operation.name"') IS NOT NULL
    OR JSON_VALUE(attributes, '$."gen_ai.system"') IS NOT NULL
    OR JSON_VALUE(attributes, '$."gen_ai.provider.name"') IS NOT NULL
    OR JSON_VALUE(attributes, '$."gcp.vertex.agent.invocation_id"') IS NOT NULL
    OR JSON_VALUE(attributes, '$."gen_ai.main_agent.name"') IS NOT NULL
    OR JSON_VALUE(attributes, '$."gen_ai.main_agent.id"') IS NOT NULL
  ) AS also_in_gen_ai_view,
  -- Multimodal ObjectRef array and raw bags
  object_refs,
  attributes,
  resource,
  instrumentation_scope
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
WHERE JSON_VALUE(attributes, '$."mcp.method.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."mcp.session.id"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."mcp.resource.uri"') IS NOT NULL
`

// MCPToolUsageViewDDL creates v_mcp_tool_usage: hourly MCP method, tool,
// resource, and prompt invocation volume, error rate, typed error breakdown,
// and latency percentiles over v_mcp_spans.
const MCPToolUsageViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + MCPToolUsageViewName + "`" + ` AS
` + MCPToolUsageViewQuery + `;
`

// MCPToolUsageViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset) and reads v_mcp_spans.
const MCPToolUsageViewQuery = `
WITH mcp_tool_agg AS (
  SELECT
    TIMESTAMP_TRUNC(start_time, HOUR) AS usage_hour,
    service_name,
    mcp_method_name,
    mcp_protocol_version,
    gen_ai_tool_name,
    COALESCE(gen_ai_tool_name, mcp_resource_uri, gen_ai_prompt_name) AS mcp_target_name,
    span_kind,
    server_address,
    COUNT(*) AS call_count,
    COUNTIF(also_in_gen_ai_view) AS gen_ai_tagged_call_count,
    COUNTIF(status_code = 2 OR error_type IS NOT NULL) AS error_count,
    COUNTIF(error_type IS NOT NULL) AS typed_error_count,
    APPROX_TOP_COUNT(error_type, 6) AS raw_top_error_types,
    SAFE_DIVIDE(COUNTIF(status_code = 2 OR error_type IS NOT NULL), COUNT(*)) AS error_rate,
    ROUND(AVG(duration_ms), 3) AS avg_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(50)] AS p50_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(95)] AS p95_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(99)] AS p99_duration_ms
  FROM ` + "`%[1]s.%[2]s." + MCPSpansViewName + "`" + `
  GROUP BY usage_hour, service_name, mcp_method_name, mcp_protocol_version, gen_ai_tool_name, mcp_target_name, span_kind, server_address
)
SELECT
  usage_hour,
  service_name,
  mcp_method_name,
  mcp_protocol_version,
  gen_ai_tool_name,
  mcp_target_name,
  span_kind,
  server_address,
  call_count,
  gen_ai_tagged_call_count,
  error_count,
  typed_error_count,
  ARRAY(
    SELECT AS STRUCT x.value, x.count
    FROM UNNEST(raw_top_error_types) AS x
    WHERE x.value IS NOT NULL
    ORDER BY x.count DESC, x.value ASC
    LIMIT 5
  ) AS top_error_types,
  error_rate,
  avg_duration_ms,
  p50_duration_ms,
  p95_duration_ms,
  p99_duration_ms
FROM mcp_tool_agg
`

// ServiceSpansViewDDL creates v_service_spans: a general-purpose service RED
// span view over the span deduplication view promoting OTel v1.45.0 HTTP, URL,
// server, RPC (with pre-v1.39 fallbacks), and error attributes while keeping
// start_time direct pass-through for partition pruning.
const ServiceSpansViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + ServiceSpansViewName + "`" + ` AS
` + ServiceSpansViewQuery + `;
`

// ServiceSpansViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, spans table) and reads the span dedup
// view, never the raw table.
const ServiceSpansViewQuery = `
SELECT
  start_time,
  end_time,
  duration_nano,
  ROUND(duration_nano / 1e6, 3) AS duration_ms,
  trace_id,
  span_id,
  parent_span_id,
  service_name,
  name AS span_name,
  kind AS span_kind,
  kind_name AS span_kind_name,
  status.code AS status_code,
  status.message AS status_message,
  -- Promoted OTel HTTP, URL, and server semantic convention attributes (v1.45.0)
  JSON_VALUE(attributes, '$."http.request.method"') AS http_request_method,
  LAX_INT64(attributes['http.response.status_code']) AS http_response_status_code,
  JSON_VALUE(attributes, '$."http.route"') AS http_route,
  JSON_VALUE(attributes, '$."url.path"') AS url_path,
  JSON_VALUE(attributes, '$."url.scheme"') AS url_scheme,
  JSON_VALUE(attributes, '$."url.full"') AS url_full,
  JSON_VALUE(attributes, '$."server.address"') AS server_address,
  LAX_INT64(attributes['server.port']) AS server_port,
  -- Promoted OTel RPC semantic convention attributes (v1.45.0 with pre-v1.39 fallbacks)
  COALESCE(
    JSON_VALUE(attributes, '$."rpc.system.name"'),
    JSON_VALUE(attributes, '$."rpc.system"')
  ) AS rpc_system,
  JSON_VALUE(attributes, '$."rpc.service"') AS rpc_service,
  JSON_VALUE(attributes, '$."rpc.method"') AS rpc_method,
  COALESCE(
    JSON_VALUE(attributes, '$."rpc.status_code"'),
    JSON_VALUE(attributes, '$."rpc.response.status_code"'),
    JSON_VALUE(attributes, '$."rpc.grpc.status_code"')
  ) AS rpc_status_code,
  -- Error classification (explicit OTel StatusCodeOk = 1 suppresses inferred errors)
  JSON_VALUE(attributes, '$."error.type"') AS error_type,
  (
    COALESCE(status.code = 2, FALSE)
    OR (
      COALESCE(status.code, 0) <> 1
      AND (
        JSON_VALUE(attributes, '$."error.type"') IS NOT NULL
        OR COALESCE(LAX_INT64(attributes['http.response.status_code']) BETWEEN 500 AND 599, FALSE)
      )
    )
  ) AS is_error,
  -- Raw attribute, resource, and scope bags
  attributes,
  resource,
  instrumentation_scope
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
`

// HTTPRequestsViewDDL creates v_http_requests: HTTP spans filtered from the
// span deduplication view with promoted OTel v1.45.0 HTTP, URL, server, and
// error attributes plus an HTTP status class bucket, preserving start_time
// direct pass-through for partition pruning.
const HTTPRequestsViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + HTTPRequestsViewName + "`" + ` AS
` + HTTPRequestsViewQuery + `;
`

// HTTPRequestsViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, spans table) and reads the span dedup
// view, never the raw table.
const HTTPRequestsViewQuery = `
SELECT
  start_time,
  end_time,
  duration_nano,
  ROUND(duration_nano / 1e6, 3) AS duration_ms,
  trace_id,
  span_id,
  parent_span_id,
  service_name,
  name AS span_name,
  kind AS span_kind,
  kind_name AS span_kind_name,
  status.code AS status_code,
  status.message AS status_message,
  -- Promoted OTel HTTP, URL, and server semantic convention attributes (v1.45.0)
  JSON_VALUE(attributes, '$."http.request.method"') AS http_request_method,
  LAX_INT64(attributes['http.response.status_code']) AS http_response_status_code,
  CASE
    WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 100 AND 199 THEN '1xx'
    WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 200 AND 299 THEN '2xx'
    WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 300 AND 399 THEN '3xx'
    WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 400 AND 499 THEN '4xx'
    WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 500 AND 599 THEN '5xx'
    ELSE NULL
  END AS http_status_class,
  JSON_VALUE(attributes, '$."http.route"') AS http_route,
  JSON_VALUE(attributes, '$."url.path"') AS url_path,
  JSON_VALUE(attributes, '$."url.scheme"') AS url_scheme,
  JSON_VALUE(attributes, '$."url.full"') AS url_full,
  JSON_VALUE(attributes, '$."server.address"') AS server_address,
  LAX_INT64(attributes['server.port']) AS server_port,
  -- Error classification (explicit OTel StatusCodeOk = 1 suppresses inferred errors)
  JSON_VALUE(attributes, '$."error.type"') AS error_type,
  (
    COALESCE(status.code = 2, FALSE)
    OR (
      COALESCE(status.code, 0) <> 1
      AND (
        JSON_VALUE(attributes, '$."error.type"') IS NOT NULL
        OR COALESCE(LAX_INT64(attributes['http.response.status_code']) BETWEEN 500 AND 599, FALSE)
      )
    )
  ) AS is_error,
  -- Raw attribute, resource, and scope bags
  attributes,
  resource,
  instrumentation_scope
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
WHERE JSON_VALUE(attributes, '$."http.request.method"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."http.route"') IS NOT NULL
   OR LAX_INT64(attributes['http.response.status_code']) IS NOT NULL
`

// ErrorSummaryViewDDL creates v_error_summary: hourly service/HTTP/RPC RED
// error rollup over the span deduplication view, returning every hourly
// operation bucket with at least one error alongside total span volume, error
// counts, error rate, top error types, and latency percentiles. Filtering on
// usage_hour preserves BigQuery partition pruning on start_time.
const ErrorSummaryViewDDL = `
CREATE OR REPLACE VIEW ` + "`%[1]s.%[2]s." + ErrorSummaryViewName + "`" + ` AS
` + ErrorSummaryViewQuery + `;
`

// ErrorSummaryViewQuery is shared by operator-run DDL and metadata-API view
// creation. It takes (project, dataset, spans table) and reads the span dedup
// view, never the raw table.
const ErrorSummaryViewQuery = `
WITH span_red AS (
  SELECT
    start_time,
    service_name,
    name AS span_name,
    kind AS span_kind,
    JSON_VALUE(attributes, '$."http.request.method"') AS http_request_method,
    JSON_VALUE(attributes, '$."http.route"') AS http_route,
    COALESCE(
      JSON_VALUE(attributes, '$."rpc.system.name"'),
      JSON_VALUE(attributes, '$."rpc.system"')
    ) AS rpc_system,
    JSON_VALUE(attributes, '$."rpc.method"') AS rpc_method,
    JSON_VALUE(attributes, '$."error.type"') AS error_type,
    LAX_INT64(attributes['http.response.status_code']) AS http_response_status_code,
    ROUND(duration_nano / 1e6, 3) AS duration_ms,
    (
      COALESCE(status.code = 2, FALSE)
      OR (
        COALESCE(status.code, 0) <> 1
        AND (
          JSON_VALUE(attributes, '$."error.type"') IS NOT NULL
          OR COALESCE(LAX_INT64(attributes['http.response.status_code']) BETWEEN 500 AND 599, FALSE)
        )
      )
    ) AS is_error
  FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
),
error_agg AS (
  SELECT
    TIMESTAMP_TRUNC(start_time, HOUR) AS usage_hour,
    service_name,
    span_name,
    span_kind,
    http_request_method,
    http_route,
    rpc_system,
    rpc_method,
    COUNT(*) AS span_count,
    COUNTIF(is_error) AS error_count,
    COUNTIF(is_error AND error_type IS NOT NULL) AS typed_error_count,
    COUNTIF(is_error AND COALESCE(http_response_status_code BETWEEN 500 AND 599, FALSE)) AS http_5xx_count,
    APPROX_TOP_COUNT(IF(is_error, error_type, NULL), 6) AS raw_top_error_types,
    SAFE_DIVIDE(COUNTIF(is_error), COUNT(*)) AS error_rate,
    ROUND(AVG(duration_ms), 3) AS avg_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(50)] AS p50_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(95)] AS p95_duration_ms,
    APPROX_QUANTILES(duration_ms, 100)[OFFSET(99)] AS p99_duration_ms
  FROM span_red
  GROUP BY usage_hour, service_name, span_name, span_kind, http_request_method, http_route, rpc_system, rpc_method
  HAVING COUNTIF(is_error) > 0
)
SELECT
  usage_hour,
  service_name,
  span_name,
  span_kind,
  http_request_method,
  http_route,
  rpc_system,
  rpc_method,
  span_count,
  error_count,
  typed_error_count,
  http_5xx_count,
  ARRAY(
    SELECT AS STRUCT x.value, x.count
    FROM UNNEST(raw_top_error_types) AS x
    WHERE x.value IS NOT NULL
    ORDER BY x.count DESC, x.value ASC
    LIMIT 5
  ) AS top_error_types,
  error_rate,
  avg_duration_ms,
  p50_duration_ms,
  p95_duration_ms,
  p99_duration_ms
FROM error_agg
`

// FingerprintPrefix is the version tag on point_fingerprint values, which are
// formatted as "fp1:" + lowercase_hex(SHA-256(canonical_record)).
//
// The canonical form covers every non-derived OTLP field of the record, its
// resource and its scope, encodes values as plain JSON together with type tags
// inside the hash preimage, and ends with the record's intra_batch_ordinal: the
// 0-based count of identical canonical records before it in the same export
// batch. Receive time is ingestion-local and derived, so it is excluded:
// including it would give every retry a distinct fingerprint and defeat the
// whole mechanism.
const FingerprintPrefix = "fp1:"
