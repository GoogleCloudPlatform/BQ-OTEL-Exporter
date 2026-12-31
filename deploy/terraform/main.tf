# Terraform module provisioning the BigQuery destination tables, companion
# views, and least-privilege IAM role for the OTel Collector (v1.0.0).
#
# This module provisions ONLY the storage layer. The collector itself is
# deployed via the Helm chart (deploy/helm/), Cloud Run (deploy/cloudrun/),
# or Docker Compose (example/docker-compose.yml).

provider "google" {
  project = var.project_id
  region  = var.location
}

locals {
  otel_schema_labels = {
    otel_schema_major   = "1"
    otel_schema_minor   = "0"
    otel_schema_patch   = "0"
    otel_schema_variant = "default"
  }
  effective_otel_schema_labels = (
    var.schema_version == "1.1.0"
    ? merge(local.otel_schema_labels, { otel_schema_minor = "1" })
    : local.otel_schema_labels
  )
  v1_1_is_truncated_field = (
    var.schema_version == "1.1.0"
    ? [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]
    : []
  )
  resource_fields = [
    { name = "attributes", type = "JSON", mode = "NULLABLE" },
    { name = "dropped_attributes_count", type = "INT64", mode = "NULLABLE" },
  ]
  instrumentation_scope_fields = [
    { name = "name", type = "STRING", mode = "NULLABLE" },
    { name = "version", type = "STRING", mode = "NULLABLE" },
    { name = "attributes", type = "JSON", mode = "NULLABLE" },
    { name = "dropped_attributes_count", type = "INT64", mode = "NULLABLE" },
  ]
  object_ref_fields = [
    { name = "uri", type = "STRING", mode = "REQUIRED" },
    { name = "version", type = "STRING", mode = "NULLABLE" },
    { name = "authorizer", type = "STRING", mode = "NULLABLE" },
    { name = "details", type = "JSON", mode = "NULLABLE" },
  ]

  # The provider passes max_staleness to the API unchanged, and the API takes
  # only a SQL interval string, so a Go duration is converted to the interval
  # the exporter writes for it: everything in the hours, minutes and seconds,
  # so 15m is 0-0 0 0:15:0 and 48h is 0-0 0 48:0:0. timeadd parses the
  # duration with the exporter's grammar, and formatdate reads the elapsed
  # days, hours, minutes and seconds back from the epoch it was added to,
  # which holds because variables.tf keeps a duration to whole seconds from 1s
  # to 168h. An interval is passed through as given, and an empty value leaves
  # the option unset.
  max_staleness_epoch = "2000-01-01T00:00:00Z"
  max_staleness_end   = try(timeadd(local.max_staleness_epoch, var.max_staleness), local.max_staleness_epoch)
  max_staleness = (
    var.max_staleness == "" ? null :
    startswith(var.max_staleness, "0-0 ") ? var.max_staleness :
    format("0-0 0 %d:%s:%s",
      (tonumber(formatdate("D", local.max_staleness_end)) - 1) * 24 + tonumber(formatdate("h", local.max_staleness_end)),
      formatdate("m", local.max_staleness_end),
      formatdate("s", local.max_staleness_end),
    )
  )
}

# --- Dataset ---

resource "google_bigquery_dataset" "otel" {
  dataset_id            = var.dataset_id
  location              = var.location
  storage_billing_model = var.storage_billing_model
  max_time_travel_hours = var.max_time_travel_hours == null ? null : tostring(var.max_time_travel_hours)

  dynamic "default_encryption_configuration" {
    for_each = var.kms_key_name == "" ? [] : [1]
    content {
      kms_key_name = var.kms_key_name
    }
  }

  labels = var.labels

  # With CMEK, BigQuery must be allowed to use the key before it creates an
  # encrypted dataset or table, so a first apply grants it first. Without
  # CMEK the grant has no instances and this orders nothing.
  depends_on = [google_kms_crypto_key_iam_member.bq_encryptor]
}

# --- Signal Tables (v1.0.0 contract matching internal/schema/schema.go) ---
#
# Each table takes its partition expiration from its own
# *_partition_expiration_days variable, where 0 leaves partitions without
# expiration. require_partition_filter is set on the table itself, because the
# time_partitioning argument of that name is deprecated.

# otel_spans: 28-column v1.0.0 (29-column v1.1.0 with nullable is_truncated) span
# table, HOUR- or DAY-partitioned on start_time, clustered by
# var.spans_clustering (default: service_name, trace_id, name).
resource "google_bigquery_table" "otel_spans" {
  dataset_id          = google_bigquery_dataset.otel.dataset_id
  table_id            = var.spans_table
  deletion_protection = var.table_deletion_protection

  time_partitioning {
    type          = var.spans_partition_type
    field         = "start_time"
    expiration_ms = var.spans_partition_expiration_days > 0 ? var.spans_partition_expiration_days * 86400000 : null
  }

  require_partition_filter = var.require_partition_filter

  clustering = var.spans_clustering

  max_staleness = local.max_staleness

  dynamic "encryption_configuration" {
    for_each = var.kms_key_name == "" ? [] : [1]
    content {
      kms_key_name = var.kms_key_name
    }
  }

  labels = merge(var.labels, local.effective_otel_schema_labels)

  schema = jsonencode(concat([
    { name = "start_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "start_time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "end_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "end_time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "receive_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "receive_time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "duration_nano", type = "INT64", mode = "REQUIRED" },
    { name = "trace_id", type = "STRING", mode = "REQUIRED" },
    { name = "span_id", type = "STRING", mode = "REQUIRED" },
    { name = "parent_span_id", type = "STRING", mode = "NULLABLE" },
    { name = "trace_state", type = "STRING", mode = "NULLABLE" },
    { name = "flags", type = "INT64", mode = "NULLABLE" },
    { name = "name", type = "STRING", mode = "REQUIRED" },
    { name = "kind", type = "INT64", mode = "REQUIRED" },
    { name = "kind_name", type = "STRING", mode = "NULLABLE" },
    {
      name = "status"
      type = "RECORD"
      mode = "NULLABLE"
      fields = [
        { name = "code", type = "INT64", mode = "NULLABLE" },
        { name = "code_name", type = "STRING", mode = "NULLABLE" },
        merge({ name = "message", type = "STRING", mode = "NULLABLE" }, local.sensitive_column),
      ]
    },
    { name = "attributes", type = "JSON", mode = "NULLABLE" },
    { name = "dropped_attributes_count", type = "INT64", mode = "NULLABLE" },
    { name = "service_name", type = "STRING", mode = "NULLABLE" },
    { name = "resource", type = "RECORD", mode = "NULLABLE", fields = local.resource_fields },
    { name = "resource_schema_url", type = "STRING", mode = "NULLABLE" },
    { name = "instrumentation_scope", type = "RECORD", mode = "NULLABLE", fields = local.instrumentation_scope_fields },
    { name = "scope_schema_url", type = "STRING", mode = "NULLABLE" },
    {
      name = "events"
      type = "RECORD"
      mode = "REPEATED"
      fields = [
        { name = "time", type = "TIMESTAMP", mode = "NULLABLE" },
        { name = "time_unix_nano", type = "INT64", mode = "NULLABLE" },
        { name = "name", type = "STRING", mode = "NULLABLE" },
        { name = "attributes", type = "JSON", mode = "NULLABLE" },
        { name = "dropped_attributes_count", type = "INT64", mode = "NULLABLE" },
      ]
    },
    { name = "dropped_events_count", type = "INT64", mode = "NULLABLE" },
    {
      name = "links"
      type = "RECORD"
      mode = "REPEATED"
      fields = [
        { name = "trace_id", type = "STRING", mode = "NULLABLE" },
        { name = "span_id", type = "STRING", mode = "NULLABLE" },
        { name = "trace_state", type = "STRING", mode = "NULLABLE" },
        { name = "flags", type = "INT64", mode = "NULLABLE" },
        { name = "attributes", type = "JSON", mode = "NULLABLE" },
        { name = "dropped_attributes_count", type = "INT64", mode = "NULLABLE" },
      ]
    },
    { name = "dropped_links_count", type = "INT64", mode = "NULLABLE" },
    { name = "object_refs", type = "RECORD", mode = "REPEATED", fields = local.object_ref_fields },
  ], local.v1_1_is_truncated_field))

  depends_on = [google_kms_crypto_key_iam_member.bq_encryptor]
}

# otel_logs: 24-column v1.0.0 (25-column v1.1.0 with nullable is_truncated) log
# table, DAY- or HOUR-partitioned on timestamp, clustered by var.logs_clustering
# (default: service_name, trace_id, severity_number).
resource "google_bigquery_table" "otel_logs" {
  dataset_id          = google_bigquery_dataset.otel.dataset_id
  table_id            = var.logs_table
  deletion_protection = var.table_deletion_protection

  time_partitioning {
    type          = var.logs_partition_type
    field         = "timestamp"
    expiration_ms = var.logs_partition_expiration_days > 0 ? var.logs_partition_expiration_days * 86400000 : null
  }

  require_partition_filter = var.require_partition_filter

  clustering = var.logs_clustering

  max_staleness = local.max_staleness

  dynamic "encryption_configuration" {
    for_each = var.kms_key_name == "" ? [] : [1]
    content {
      kms_key_name = var.kms_key_name
    }
  }

  labels = merge(var.labels, local.effective_otel_schema_labels)

  schema = jsonencode(concat([
    { name = "timestamp", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "timestamp_source", type = "STRING", mode = "REQUIRED" },
    { name = "time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "observed_timestamp", type = "TIMESTAMP", mode = "NULLABLE" },
    { name = "observed_time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "receive_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "receive_time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "trace_id", type = "STRING", mode = "NULLABLE" },
    { name = "span_id", type = "STRING", mode = "NULLABLE" },
    { name = "flags", type = "INT64", mode = "NULLABLE" },
    { name = "event_name", type = "STRING", mode = "NULLABLE" },
    { name = "severity_number", type = "INT64", mode = "NULLABLE" },
    merge({ name = "severity_text", type = "STRING", mode = "NULLABLE" }, local.sensitive_column),
    { name = "body", type = "JSON", mode = "NULLABLE" },
    { name = "attributes", type = "JSON", mode = "NULLABLE" },
    { name = "dropped_attributes_count", type = "INT64", mode = "NULLABLE" },
    { name = "service_name", type = "STRING", mode = "NULLABLE" },
    { name = "resource", type = "RECORD", mode = "NULLABLE", fields = local.resource_fields },
    { name = "resource_schema_url", type = "STRING", mode = "NULLABLE" },
    { name = "instrumentation_scope", type = "RECORD", mode = "NULLABLE", fields = local.instrumentation_scope_fields },
    { name = "scope_schema_url", type = "STRING", mode = "NULLABLE" },
    { name = "object_refs", type = "RECORD", mode = "REPEATED", fields = local.object_ref_fields },
    { name = "log_name", type = "STRING", mode = "REQUIRED" },
    { name = "insert_id", type = "STRING", mode = "NULLABLE" },
  ], local.v1_1_is_truncated_field))

  depends_on = [google_kms_crypto_key_iam_member.bq_encryptor]
}

# otel_metrics: 37-column v1.0.0 (38-column v1.1.0 with nullable is_truncated)
# metric data-point table, daily-partitioned on timestamp, clustered by
# (service_name, metric_name, metric_type).
resource "google_bigquery_table" "otel_metrics" {
  dataset_id          = google_bigquery_dataset.otel.dataset_id
  table_id            = var.metrics_table
  deletion_protection = var.table_deletion_protection

  time_partitioning {
    type          = "DAY"
    field         = "timestamp"
    expiration_ms = var.metrics_partition_expiration_days > 0 ? var.metrics_partition_expiration_days * 86400000 : null
  }

  require_partition_filter = var.require_partition_filter

  clustering = ["service_name", "metric_name", "metric_type"]

  max_staleness = local.max_staleness

  dynamic "encryption_configuration" {
    for_each = var.kms_key_name == "" ? [] : [1]
    content {
      kms_key_name = var.kms_key_name
    }
  }

  labels = merge(var.labels, local.effective_otel_schema_labels)

  schema = jsonencode(concat([
    { name = "timestamp", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "start_time", type = "TIMESTAMP", mode = "NULLABLE" },
    { name = "start_time_unix_nano", type = "INT64", mode = "NULLABLE" },
    { name = "receive_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "receive_time_unix_nano", type = "INT64", mode = "REQUIRED" },
    { name = "service_name", type = "STRING", mode = "NULLABLE" },
    { name = "metric_name", type = "STRING", mode = "REQUIRED" },
    { name = "metric_description", type = "STRING", mode = "NULLABLE" },
    { name = "metric_unit", type = "STRING", mode = "NULLABLE" },
    { name = "metric_type", type = "STRING", mode = "REQUIRED" },
    { name = "aggregation_temporality", type = "STRING", mode = "NULLABLE" },
    { name = "is_monotonic", type = "BOOL", mode = "NULLABLE" },
    { name = "flags", type = "INT64", mode = "NULLABLE" },
    { name = "attributes", type = "JSON", mode = "NULLABLE" },
    { name = "metric_metadata", type = "JSON", mode = "NULLABLE" },
    { name = "value_type", type = "STRING", mode = "NULLABLE" },
    { name = "value_double", type = "FLOAT64", mode = "NULLABLE" },
    { name = "value_int64", type = "INT64", mode = "NULLABLE" },
    { name = "count", type = "INT64", mode = "NULLABLE" },
    { name = "sum", type = "FLOAT64", mode = "NULLABLE" },
    { name = "min", type = "FLOAT64", mode = "NULLABLE" },
    { name = "max", type = "FLOAT64", mode = "NULLABLE" },
    { name = "explicit_bounds", type = "FLOAT64", mode = "REPEATED" },
    { name = "bucket_counts", type = "INT64", mode = "REPEATED" },
    { name = "exp_scale", type = "INT64", mode = "NULLABLE" },
    { name = "exp_zero_count", type = "INT64", mode = "NULLABLE" },
    { name = "exp_zero_threshold", type = "FLOAT64", mode = "NULLABLE" },
    {
      name = "exp_positive"
      type = "RECORD"
      mode = "NULLABLE"
      fields = [
        { name = "offset", type = "INT64", mode = "NULLABLE" },
        { name = "bucket_counts", type = "INT64", mode = "REPEATED" },
      ]
    },
    {
      name = "exp_negative"
      type = "RECORD"
      mode = "NULLABLE"
      fields = [
        { name = "offset", type = "INT64", mode = "NULLABLE" },
        { name = "bucket_counts", type = "INT64", mode = "REPEATED" },
      ]
    },
    {
      name = "summary_quantiles"
      type = "RECORD"
      mode = "REPEATED"
      fields = [
        { name = "quantile", type = "FLOAT64", mode = "NULLABLE" },
        { name = "value", type = "FLOAT64", mode = "NULLABLE" },
      ]
    },
    {
      name = "exemplars"
      type = "RECORD"
      mode = "REPEATED"
      fields = [
        { name = "time", type = "TIMESTAMP", mode = "NULLABLE" },
        { name = "time_unix_nano", type = "INT64", mode = "NULLABLE" },
        { name = "value_double", type = "FLOAT64", mode = "NULLABLE" },
        { name = "value_int64", type = "INT64", mode = "NULLABLE" },
        { name = "span_id", type = "STRING", mode = "NULLABLE" },
        { name = "trace_id", type = "STRING", mode = "NULLABLE" },
        { name = "filtered_attributes", type = "JSON", mode = "NULLABLE" },
      ]
    },
    { name = "resource", type = "RECORD", mode = "NULLABLE", fields = local.resource_fields },
    { name = "resource_schema_url", type = "STRING", mode = "NULLABLE" },
    { name = "instrumentation_scope", type = "RECORD", mode = "NULLABLE", fields = local.instrumentation_scope_fields },
    { name = "scope_schema_url", type = "STRING", mode = "NULLABLE" },
    { name = "point_fingerprint", type = "STRING", mode = "REQUIRED" },
  ], local.v1_1_is_truncated_field))

  depends_on = [google_kms_crypto_key_iam_member.bq_encryptor]
}

# otel_quarantine: 11-column v1.0.0 quarantine (dead-letter) table,
# daily-partitioned on ingest_time with a 30-day partition expiration by
# default, clustered by (signal, error_code, service_name).
resource "google_bigquery_table" "otel_quarantine" {
  dataset_id          = google_bigquery_dataset.otel.dataset_id
  table_id            = var.quarantine_table
  deletion_protection = var.table_deletion_protection

  time_partitioning {
    type          = "DAY"
    field         = "ingest_time"
    expiration_ms = var.quarantine_partition_expiration_days > 0 ? var.quarantine_partition_expiration_days * 86400000 : null
  }

  require_partition_filter = var.require_partition_filter

  clustering = ["signal", "error_code", "service_name"]

  max_staleness = local.max_staleness

  dynamic "encryption_configuration" {
    for_each = var.kms_key_name == "" ? [] : [1]
    content {
      kms_key_name = var.kms_key_name
    }
  }

  labels = merge(var.labels, local.effective_otel_schema_labels)

  schema = jsonencode([
    { name = "ingest_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "signal", type = "STRING", mode = "REQUIRED" },
    { name = "error_code", type = "STRING", mode = "REQUIRED" },
    merge({ name = "error_message", type = "STRING", mode = "REQUIRED" }, local.sensitive_column),
    { name = "service_name", type = "STRING", mode = "NULLABLE" },
    { name = "trace_id", type = "STRING", mode = "NULLABLE" },
    { name = "span_id", type = "STRING", mode = "NULLABLE" },
    merge({ name = "raw_payload", type = "STRING", mode = "NULLABLE" }, local.sensitive_column),
    { name = "raw_attributes", type = "JSON", mode = "NULLABLE" },
    { name = "payload_ref", type = "RECORD", mode = "NULLABLE", fields = local.object_ref_fields },
    { name = "exporter_instance", type = "STRING", mode = "NULLABLE" },
  ])

  depends_on = [google_kms_crypto_key_iam_member.bq_encryptor]
}

# BigQuery caps a table at 10,000 partitions (~416 days at HOUR granularity).
# Warn when an hourly-partitioned table has no partition expiration (0) or an
# expiration above 416 days so operators either cap retention or switch to DAY.
check "hourly_partition_limit" {
  assert {
    condition = (
      (var.spans_partition_type != "HOUR" || (var.spans_partition_expiration_days > 0 && var.spans_partition_expiration_days <= 416)) &&
      (var.logs_partition_type != "HOUR" || (var.logs_partition_expiration_days > 0 && var.logs_partition_expiration_days <= 416))
    )
    error_message = "Hourly-partitioned tables (spans_partition_type = \"HOUR\" or logs_partition_type = \"HOUR\") hit BigQuery's 10,000-partition ceiling after ~416 days unless their *_partition_expiration_days is between 1 and 416. Set spans_partition_expiration_days / logs_partition_expiration_days <= 416 or switch to DAY partitioning."
  }
}

# --- Deduplication & Companion Views (matching internal/schema/schema.go) ---

resource "google_bigquery_table" "otel_spans_dedup" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "${var.spans_table}_dedup"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
      SELECT *
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans.table_id}`
      QUALIFY ROW_NUMBER() OVER (
        PARTITION BY
          start_time,
          start_time_unix_nano,
          service_name,
          trace_id,
          span_id,
          name
        ORDER BY
          ${var.schema_version == "1.1.0" ? "COALESCE(is_truncated, FALSE) ASC,\n    " : ""}end_time_unix_nano DESC,
          receive_time_unix_nano DESC
      ) = 1
    EOT
  }
}

resource "google_bigquery_table" "otel_logs_dedup" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "${var.logs_table}_dedup"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
      SELECT *
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs.table_id}`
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
          ${var.schema_version == "1.1.0" ? "COALESCE(is_truncated, FALSE) ASC,\n    " : ""}receive_time_unix_nano DESC,
          receive_time DESC
      ) = 1
    EOT
  }
}

resource "google_bigquery_table" "otel_metrics_dedup" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "${var.metrics_table}_dedup"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
      SELECT *
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_metrics.table_id}`
      QUALIFY ROW_NUMBER() OVER (
        PARTITION BY
          timestamp,
          time_unix_nano,
          service_name,
          metric_name,
          metric_type,
          point_fingerprint
        ORDER BY
          ${var.schema_version == "1.1.0" ? "COALESCE(is_truncated, FALSE) ASC,\n    " : ""}receive_time_unix_nano DESC
      ) = 1
    EOT
  }
}

resource "google_bigquery_table" "otel_spans_as_allspans" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "otel_spans_as_allspans"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
    EOT
  }
}

resource "google_bigquery_table" "otel_logs_as_alllogs" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "otel_logs_as_alllogs"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
      -- otel_logs_as_alllogs reads raw ${google_bigquery_table.otel_logs.table_id} directly (unlike otel_spans_as_allspans,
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
              raw_log_id IS NULL OR STRPOS(raw_log_id, '%') = 0,
              raw_log_id,
              (
                SELECT STRING_AGG(
                  IF(
                    STARTS_WITH(part, '%') AND LENGTH(part) > 1,
                    COALESCE(SAFE_CAST(SAFE.FROM_HEX(REPLACE(part, '%', '')) AS STRING), part),
                    part
                  ),
                  '' ORDER BY pos
                )
                FROM UNNEST(REGEXP_EXTRACT_ALL(raw_log_id, r'(?:%[0-9A-Fa-f]{2})+|[^%]+|%')) AS part WITH OFFSET AS pos
              )
            )
          FROM UNNEST([COALESCE(NULLIF(REGEXP_EXTRACT(log_name, '/logs/([^/]+)$'), ''), log_name)]) AS raw_log_id
        ) AS log_id,
        insert_id,
        ['DEFAULT', 'DEBUG', 'INFO', 'NOTICE', 'WARNING', 'ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY'][OFFSET(DIV(
        CASE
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
        END,
          100
        ))] AS severity,
        CASE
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
        END AS severity_number,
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs.table_id}`
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_spans" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_spans"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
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
        object_refs,
        attributes,
        resource,
        instrumentation_scope,
        events,
        links,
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
      WHERE JSON_VALUE(attributes, '$."gen_ai.operation.name"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."gen_ai.system"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."gen_ai.provider.name"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."gcp.vertex.agent.invocation_id"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."gen_ai.main_agent.name"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."gen_ai.main_agent.id"') IS NOT NULL
    EOT
  }
}

# Earlier releases created v_gen_ai_logs without count; keep that view as
# instance 0 rather than replacing it.
moved {
  from = google_bigquery_table.v_gen_ai_logs
  to   = google_bigquery_table.v_gen_ai_logs[0]
}

resource "google_bigquery_table" "v_gen_ai_logs" {
  # BigQuery rejects every query over this view while otel_spans requires a
  # partition filter, so it is left out then unless allow_unprunable_views.
  count = (!var.require_partition_filter || var.allow_unprunable_views) ? 1 : 0

  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_logs"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<-EOT
      WITH logs AS (
        SELECT
          l.*,
          ROW_NUMBER() OVER (
            PARTITION BY l.timestamp, l.time_unix_nano, l.service_name, l.trace_id, l.span_id, l.severity_number
            ORDER BY l.receive_time_unix_nano ASC, l.receive_time ASC, l.log_name ASC, l.insert_id ASC
          ) AS log_ordinal
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs_dedup.table_id}` AS l
        WHERE COALESCE(NULLIF(l.event_name, ''), JSON_VALUE(l.attributes, '$."event.name"')) LIKE 'gen_ai.%'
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
      LEFT JOIN `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}` AS s
        ON l.trace_id = s.trace_id
        AND l.span_id = s.span_id
        AND l.service_name IS NOT DISTINCT FROM s.service_name
        AND s.start_time BETWEEN TIMESTAMP_SUB(l.timestamp, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(l.timestamp, INTERVAL 1 HOUR)
      QUALIFY ROW_NUMBER() OVER (
        PARTITION BY l.timestamp, l.time_unix_nano, l.service_name, l.trace_id, l.span_id, l.severity_number, log_ordinal
        ORDER BY s.end_time DESC, s.start_time DESC, s.start_time_unix_nano DESC, s.receive_time DESC, s.name ASC
      ) = 1
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_model_costs" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_model_costs"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}` AS s
      ),
      cost_windows AS (
        SELECT
          s.*,
          ARRAY_AGG(
            IF(
              s.parent_span_id IS NOT NULL
              AND (s.gen_ai_usage_input_tokens IS NOT NULL OR s.gen_ai_usage_output_tokens IS NOT NULL),
              s.parent_span_id,
              NULL
            )
          ) OVER (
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
        WHERE NOT EXISTS (
            SELECT 1 FROM UNNEST(s.token_parent_span_ids) AS token_parent_span_id
            WHERE token_parent_span_id = s.span_id
          )
          AND (
            s.gen_ai_operation_name IN ('chat', 'generate_content', 'text_completion', 'embeddings')
            OR s.gen_ai_request_model IS NOT NULL
          )
          AND (
            COALESCE(s.gen_ai_operation_name, '') NOT IN ('invoke_agent', 'create_agent', 'execute_tool')
            OR s.gen_ai_usage_input_tokens IS NOT NULL
            OR s.gen_ai_usage_output_tokens IS NOT NULL
          )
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
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_sessions" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_sessions"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}` AS s
        WHERE COALESCE(s.adk_session_id, s.gen_ai_conversation_id) IS NOT NULL
      ),
      session_windows AS (
        SELECT
          s.*,
          ARRAY_AGG(
            IF(
              s.parent_span_id IS NOT NULL
              AND (s.gen_ai_usage_input_tokens IS NOT NULL OR s.gen_ai_usage_output_tokens IS NOT NULL),
              s.parent_span_id,
              NULL
            )
          ) OVER (
            PARTITION BY s.service_name, s.session_start_date, s.session_id, s.trace_id
          ) AS token_parent_span_ids
        FROM session_spans AS s
      ),
      session_calls AS (
        SELECT
          s.*,
          NOT EXISTS (
            SELECT 1 FROM UNNEST(s.token_parent_span_ids) AS token_parent_span_id
            WHERE token_parent_span_id = s.span_id
          ) AS is_token_leaf,
          COALESCE(
            NOT EXISTS (
              SELECT 1 FROM UNNEST(s.token_parent_span_ids) AS token_parent_span_id
              WHERE token_parent_span_id = s.span_id
            )
            AND (
              s.gen_ai_operation_name IN ('chat', 'generate_content', 'text_completion', 'embeddings')
              OR s.gen_ai_request_model IS NOT NULL
            )
            AND (
              COALESCE(s.gen_ai_operation_name, '') NOT IN ('invoke_agent', 'create_agent', 'execute_tool')
              OR s.gen_ai_usage_input_tokens IS NOT NULL
              OR s.gen_ai_usage_output_tokens IS NOT NULL
            ), FALSE
          ) AS is_llm_call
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
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_metrics" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_metrics"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_metrics_dedup.table_id}`
      WHERE metric_name LIKE 'gen_ai.%'
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_metric_exemplars" {
  # Like v_gen_ai_logs, left out while otel_spans requires a partition filter
  # unless allow_unprunable_views.
  count = (!var.require_partition_filter || var.allow_unprunable_views) ? 1 : 0

  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_metric_exemplars"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_metrics.table_id}` m,
      UNNEST(m.exemplars) AS ex WITH OFFSET AS exemplar_ordinal
      LEFT JOIN `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}` s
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
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_tool_usage" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_tool_usage"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}`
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
    EOT
  }
}

resource "google_bigquery_table" "v_gen_ai_agent_trajectory" {
  # Like v_gen_ai_logs, left out while otel_spans requires a partition filter
  # unless allow_unprunable_views: it joins each span to its parent and child
  # spans on a window that depends on each row.
  count = (!var.require_partition_filter || var.allow_unprunable_views) ? 1 : 0

  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_gen_ai_agent_trajectory"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
          FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}`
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
    EOT
  }
}

resource "google_bigquery_table" "v_mcp_spans" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_mcp_spans"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
      WHERE JSON_VALUE(attributes, '$."mcp.method.name"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."mcp.session.id"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."mcp.resource.uri"') IS NOT NULL
    EOT
  }
}

resource "google_bigquery_table" "v_mcp_tool_usage" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_mcp_tool_usage"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_mcp_spans.table_id}`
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
    EOT
  }
}

resource "google_bigquery_table" "v_service_spans" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_service_spans"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
    EOT
  }
}

resource "google_bigquery_table" "v_http_requests" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_http_requests"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
      WHERE JSON_VALUE(attributes, '$."http.request.method"') IS NOT NULL
         OR JSON_VALUE(attributes, '$."http.route"') IS NOT NULL
         OR LAX_INT64(attributes['http.response.status_code']) IS NOT NULL
    EOT
  }
}

resource "google_bigquery_table" "v_error_summary" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = "v_error_summary"

  deletion_protection = false
  labels              = var.labels

  view {
    use_legacy_sql = false
    query          = <<EOT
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
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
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
    EOT
  }
}

# --- Bounded-Window Table-Valued Functions (partition-prunable under require_partition_filter = true) ---
#
# When require_partition_filter = true is set on otel_spans, otel_logs, or
# otel_metrics, BigQuery's static partition-filter validator cannot push an
# outer WHERE predicate through the per-row [-24h, +1h] span join window of
# v_gen_ai_logs and v_gen_ai_metric_exemplars or the recursive CTE of
# v_gen_ai_agent_trajectory. The two Table-Valued Functions tvf_gen_ai_logs
# and tvf_gen_ai_metric_exemplars accept two arguments (start_ts TIMESTAMP,
# end_ts TIMESTAMP) and push static partition predicates directly into the
# underlying deduplication / GenAI views. The trajectory TVF
# tvf_gen_ai_agent_trajectory accepts four arguments (start_ts TIMESTAMP,
# end_ts TIMESTAMP, context_start_ts TIMESTAMP, context_end_ts TIMESTAMP)
# where the first pair bounds the emitted segment and the second pair bounds
# the recursive ancestor context. All three succeed with full partition
# pruning even when require_partition_filter = true.

resource "google_bigquery_routine" "tvf_gen_ai_logs" {
  project      = var.project_id
  dataset_id   = google_bigquery_dataset.otel.dataset_id
  routine_id   = "tvf_gen_ai_logs"
  routine_type = "TABLE_VALUED_FUNCTION"
  language     = "SQL"
  description  = "Bounded-window partition-prunable counterpart of v_gen_ai_logs accepting (start_ts, end_ts)."

  arguments {
    name      = "start_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  arguments {
    name      = "end_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  definition_body = <<-EOT
    WITH logs AS (
      SELECT
        l.*,
        ROW_NUMBER() OVER (
          PARTITION BY l.timestamp, l.time_unix_nano, l.service_name, l.trace_id, l.span_id, l.severity_number
          ORDER BY l.receive_time_unix_nano ASC, l.receive_time ASC, l.log_name ASC, l.insert_id ASC
        ) AS log_ordinal
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs_dedup.table_id}` AS l
      WHERE l.timestamp >= start_ts
        AND l.timestamp < end_ts
        AND (
          COALESCE(NULLIF(l.event_name, ''), JSON_VALUE(l.attributes, '$."event.name"')) LIKE 'gen_ai.%'
          OR JSON_VALUE(l.attributes, '$."gen_ai.system"') IS NOT NULL
          OR JSON_VALUE(l.attributes, '$."gen_ai.provider.name"') IS NOT NULL
          OR JSON_VALUE(l.attributes, '$."gcp.vertex.agent.invocation_id"') IS NOT NULL
          OR JSON_VALUE(l.attributes, '$."gen_ai.evaluation.name"') IS NOT NULL
        )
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
    LEFT JOIN (
      SELECT *
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
      WHERE start_time >= TIMESTAMP_SUB(start_ts, INTERVAL 24 HOUR)
        AND start_time <= TIMESTAMP_ADD(end_ts, INTERVAL 1 HOUR)
    ) AS s
      ON l.trace_id = s.trace_id
      AND l.span_id = s.span_id
      AND l.service_name IS NOT DISTINCT FROM s.service_name
      AND s.start_time BETWEEN TIMESTAMP_SUB(l.timestamp, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(l.timestamp, INTERVAL 1 HOUR)
    QUALIFY ROW_NUMBER() OVER (
      PARTITION BY l.timestamp, l.time_unix_nano, l.service_name, l.trace_id, l.span_id, l.severity_number, log_ordinal
      ORDER BY s.end_time DESC, s.start_time DESC, s.start_time_unix_nano DESC, s.receive_time DESC, s.name ASC
    ) = 1
  EOT
}

resource "google_bigquery_routine" "tvf_gen_ai_metric_exemplars" {
  project      = var.project_id
  dataset_id   = google_bigquery_dataset.otel.dataset_id
  routine_id   = "tvf_gen_ai_metric_exemplars"
  routine_type = "TABLE_VALUED_FUNCTION"
  language     = "SQL"
  description  = "Bounded-window partition-prunable counterpart of v_gen_ai_metric_exemplars accepting (start_ts, end_ts)."

  arguments {
    name      = "start_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  arguments {
    name      = "end_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  definition_body = <<-EOT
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
    FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_metrics.table_id}` AS m
    INNER JOIN UNNEST(m.exemplars) AS ex
      WITH OFFSET AS exemplar_ordinal
    LEFT JOIN (
      SELECT *
      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`
      WHERE start_time >= TIMESTAMP_SUB(start_ts, INTERVAL 24 HOUR)
        AND start_time <= TIMESTAMP_ADD(end_ts, INTERVAL 1 HOUR)
    ) AS s
      ON s.trace_id = ex.trace_id
      AND s.span_id = ex.span_id
      AND s.service_name IS NOT DISTINCT FROM m.service_name
      AND s.start_time BETWEEN TIMESTAMP_SUB(m.timestamp, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(m.timestamp, INTERVAL 1 HOUR)
    WHERE m.timestamp >= start_ts
      AND m.timestamp < end_ts
      AND ex.trace_id IS NOT NULL
      AND ex.span_id IS NOT NULL
      AND ex.trace_id != ''
      AND ex.span_id != ''
    QUALIFY ROW_NUMBER() OVER (
      PARTITION BY m.timestamp, m.time_unix_nano, m.service_name, m.metric_name, m.metric_type, m.point_fingerprint, exemplar_ordinal
      ORDER BY s.end_time DESC, s.start_time DESC, s.receive_time DESC, s.name ASC
    ) = 1
  EOT
}

resource "google_bigquery_routine" "tvf_gen_ai_agent_trajectory" {
  project      = var.project_id
  dataset_id   = google_bigquery_dataset.otel.dataset_id
  routine_id   = "tvf_gen_ai_agent_trajectory"
  routine_type = "TABLE_VALUED_FUNCTION"
  language     = "SQL"
  description  = "Caller-bounded context-horizon partition-prunable counterpart of v_gen_ai_agent_trajectory accepting (start_ts, end_ts, context_start_ts, context_end_ts)."

  arguments {
    name      = "start_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  arguments {
    name      = "end_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  arguments {
    name      = "context_start_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  arguments {
    name      = "context_end_ts"
    data_type = jsonencode({ typeKind = "TIMESTAMP" })
  }

  definition_body = <<-EOT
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
        FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}`
        WHERE start_time >= context_start_ts
          AND start_time < context_end_ts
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
          ROW_NUMBER() OVER (
            PARTITION BY g.trace_id, g.service_name
            ORDER BY n.start_time ASC, n.span_id ASC
          ) AS step_index,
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
          r.step_index,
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
      t.step_index,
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
    WHERE t.start_time >= start_ts
      AND t.start_time < end_ts
  EOT
}

# --- IAM: least privilege ---
#
# This module provisions the dataset and every table and view, so by default
# the collector's service account gets only the data path, and only on this
# dataset: read the dataset and table metadata it validates at startup, and
# append rows. Nothing is granted at project scope.
#
# Custom IAM role IDs default to otelCollectorWriter (and, when
# grant_auto_create is true, otelCollectorProvisioner and otelCollectorJobs)
# and are configurable via writer_role_id, provisioner_role_id, and
# jobs_role_id so side-by-side workspaces in the same GCP project never
# collide on project-scoped IAM resources.

resource "google_project_iam_custom_role" "otel_collector_writer" {
  role_id     = var.writer_role_id
  title       = "OTel BigQuery Collector Writer"
  description = "Startup metadata reads and Storage Write appends for the BigQuery OTel exporter"
  permissions = [
    # Read dataset/table metadata for startup validation.
    "bigquery.datasets.get",
    "bigquery.tables.get",
    # Append rows via the Storage Write API.
    "bigquery.tables.updateData",
  ]
}

resource "google_service_account" "otel_collector" {
  account_id   = var.service_account_id
  display_name = "OTel BigQuery Collector"
}

resource "google_bigquery_dataset_iam_member" "otel_collector_writer" {
  dataset_id = google_bigquery_dataset.otel.dataset_id
  role       = google_project_iam_custom_role.otel_collector_writer.id
  member     = "serviceAccount:${google_service_account.otel_collector.email}"
}

# Optional (var.grant_auto_create): what the exporter's auto_create options
# need on top of the data path, for a collector that creates or reconciles
# tables, views, search indexes, or companion TVFs itself. The table and
# routine permissions stay on this dataset; only running CREATE SEARCH INDEX
# and CREATE OR REPLACE TABLE FUNCTION query jobs needs a project-level grant.
# auto_create.dataset is never needed, because this module creates the dataset.

resource "google_project_iam_custom_role" "otel_collector_provisioner" {
  count       = var.grant_auto_create ? 1 : 0
  role_id     = var.provisioner_role_id
  title       = "OTel BigQuery Collector Provisioner"
  description = "Table, view, search index, and companion TVF creation for the BigQuery OTel exporter's auto_create"
  permissions = [
    # Create missing tables and views; reconcile additive columns.
    "bigquery.tables.create",
    "bigquery.tables.update",
    # CREATE SEARCH INDEX on the signal tables.
    "bigquery.tables.createIndex",
    # Create, inspect, and reconcile companion TVFs (auto_create.companion_tvfs).
    "bigquery.routines.create",
    "bigquery.routines.get",
    "bigquery.routines.update",
  ]

  lifecycle {
    precondition {
      condition     = var.provisioner_role_id != var.writer_role_id
      error_message = "provisioner_role_id must differ from writer_role_id when grant_auto_create is true."
    }
  }
}

resource "google_bigquery_dataset_iam_member" "otel_collector_provisioner" {
  count      = var.grant_auto_create ? 1 : 0
  dataset_id = google_bigquery_dataset.otel.dataset_id
  role       = google_project_iam_custom_role.otel_collector_provisioner[0].id
  member     = "serviceAccount:${google_service_account.otel_collector.email}"
}

resource "google_project_iam_custom_role" "otel_collector_jobs" {
  count       = var.grant_auto_create ? 1 : 0
  role_id     = var.jobs_role_id
  title       = "OTel BigQuery Collector Jobs"
  description = "Runs the BigQuery OTel exporter's CREATE SEARCH INDEX and companion TVF query jobs"
  permissions = [
    "bigquery.jobs.create",
  ]

  lifecycle {
    precondition {
      condition     = var.jobs_role_id != var.writer_role_id && var.jobs_role_id != var.provisioner_role_id
      error_message = "jobs_role_id must differ from writer_role_id and provisioner_role_id when grant_auto_create is true."
    }
  }
}

resource "google_project_iam_member" "otel_collector_jobs" {
  count   = var.grant_auto_create ? 1 : 0
  project = var.project_id
  role    = google_project_iam_custom_role.otel_collector_jobs[0].id
  member  = "serviceAccount:${google_service_account.otel_collector.email}"
}

# --- Optional GCS offload bucket IAM ---
#
# When offload is enabled, the collector uploads large payloads to a GCS bucket
# and writes BigQuery ObjectRef references. The collector service account needs
# objectCreator (to upload) and objectViewer (to verify uploads) on the bucket.

resource "google_storage_bucket_iam_member" "otel_collector_offload_creator" {
  count  = var.offload_bucket == "" ? 0 : 1
  bucket = local.offload_bucket_name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.otel_collector.email}"
}

resource "google_storage_bucket_iam_member" "otel_collector_offload_viewer" {
  count  = var.offload_bucket == "" ? 0 : 1
  bucket = local.offload_bucket_name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.otel_collector.email}"
}

# --- Optional CMEK: grant the BigQuery service agent encrypt/decrypt on the KMS key ---
#
# When CMEK is enabled, the BigQuery service agent
# (serviceAccount:bq-<project-number>@bigquery-encryption.iam.gserviceaccount.com)
# needs roles/cloudkms.cryptoKeyEncrypterDecrypter on the KMS key. This module
# grants it automatically when kms_key_name is set.

data "google_bigquery_default_service_account" "bq_cmek" {
  project = var.project_id
}

resource "google_kms_crypto_key_iam_member" "bq_encryptor" {
  count         = var.kms_key_name == "" ? 0 : 1
  crypto_key_id = var.kms_key_name
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_bigquery_default_service_account.bq_cmek.email}"
}

# --- Optional Continuous Queries alerting infrastructure ---
#
# When enable_continuous_queries is set, this module provisions the alert sink
# table (otel_alerts), the Pub/Sub alert topic, a Pub/Sub BigQuery subscription
# streaming topic alerts into otel_alerts, a dedicated service account for
# Continuous Query jobs, least-privilege IAM bindings (including the Pub/Sub
# service agent's table permissions), and an Enterprise or Enterprise Plus
# reservation assignment with job_type = "CONTINUOUS".
# otel_alerts inherits the dataset's default encryption when CMEK is enabled.

locals {
  cq_dataset_norm = trim(replace(lower(var.dataset_id), "/[^a-z0-9]+/", "-"), "-")
  cq_dataset_slug = local.cq_dataset_norm != "" ? local.cq_dataset_norm : "ds"
  cq_dataset_hash = substr(sha256(var.dataset_id), 0, 8)
  # Always starts with "otel-cq-" ([a-z]), contains only [a-z0-9-], ends with [a-z0-9],
  # is at most 8 + 47 + 1 + 8 = 64 chars, and never collides across case/underscore/truncation variants.
  continuous_query_reservation_name = (
    can(regex("^[a-z](?:[a-z0-9_]*[a-z0-9])?$", var.dataset_id)) && !can(regex("_[0-9a-f]{8}$", var.dataset_id)) && length("otel-cq-${replace(var.dataset_id, "_", "-")}") <= 55
    ? "otel-cq-${replace(var.dataset_id, "_", "-")}"
    : "otel-cq-${trim(substr(local.cq_dataset_slug, 0, min(length(local.cq_dataset_slug), 47)), "-")}-${local.cq_dataset_hash}"
  )
  # Always starts with "otel-alerts-" (letter, not "goog"), contains only [a-z0-9_-],
  # is between 13 and 255 chars, and never collides across case/underscore/truncation variants.
  otel_alerts_topic_name = (
    can(regex("^[a-z](?:[a-z0-9_]*[a-z0-9])?$", var.dataset_id)) && !can(regex("_[0-9a-f]{8}$", var.dataset_id)) && length("otel-alerts-${var.dataset_id}") <= 240
    ? "otel-alerts-${var.dataset_id}"
    : "otel-alerts-${trim(substr(local.cq_dataset_slug, 0, min(length(local.cq_dataset_slug), 234)), "-")}-${local.cq_dataset_hash}"
  )
  # Always starts with "otel-alerts-bq-" (letter, not "goog"), contains only [a-z0-9_-],
  # is between 16 and 255 chars, and never collides across case/underscore/truncation variants.
  otel_alerts_subscription_name = (
    can(regex("^[a-z](?:[a-z0-9_]*[a-z0-9])?$", var.dataset_id)) && !can(regex("_[0-9a-f]{8}$", var.dataset_id)) && length("otel-alerts-bq-${var.dataset_id}") <= 240
    ? "otel-alerts-bq-${var.dataset_id}"
    : "otel-alerts-bq-${trim(substr(local.cq_dataset_slug, 0, min(length(local.cq_dataset_slug), 231)), "-")}-${local.cq_dataset_hash}"
  )
  # Always starts with "otel-alerts-dlq-" (letter, not "goog"), contains only [a-z0-9_-],
  # is between 17 and 255 chars, and never collides across case/underscore/truncation variants.
  otel_alerts_dlq_topic_name = (
    can(regex("^[a-z](?:[a-z0-9_]*[a-z0-9])?$", var.dataset_id)) && !can(regex("_[0-9a-f]{8}$", var.dataset_id)) && length("otel-alerts-dlq-${var.dataset_id}") <= 240
    ? "otel-alerts-dlq-${var.dataset_id}"
    : "otel-alerts-dlq-${trim(substr(local.cq_dataset_slug, 0, min(length(local.cq_dataset_slug), 230)), "-")}-${local.cq_dataset_hash}"
  )
  # Always starts with "otel-alerts-dlq-sub-" (letter, not "goog"), contains only [a-z0-9_-],
  # is between 21 and 255 chars, and never collides across case/underscore/truncation variants.
  otel_alerts_dlq_subscription_name = (
    can(regex("^[a-z](?:[a-z0-9_]*[a-z0-9])?$", var.dataset_id)) && !can(regex("_[0-9a-f]{8}$", var.dataset_id)) && length("otel-alerts-dlq-sub-${var.dataset_id}") <= 240
    ? "otel-alerts-dlq-sub-${var.dataset_id}"
    : "otel-alerts-dlq-sub-${trim(substr(local.cq_dataset_slug, 0, min(length(local.cq_dataset_slug), 226)), "-")}-${local.cq_dataset_hash}"
  )
}

resource "google_bigquery_table" "otel_alerts" {
  count = var.enable_continuous_queries ? 1 : 0

  dataset_id               = google_bigquery_dataset.otel.dataset_id
  table_id                 = "otel_alerts"
  deletion_protection      = var.alerts_deletion_protection
  require_partition_filter = var.require_partition_filter

  time_partitioning {
    type          = "DAY"
    field         = "event_time"
    expiration_ms = var.alerts_partition_expiration_days > 0 ? var.alerts_partition_expiration_days * 86400000 : null
  }

  clustering = ["alert_kind", "service_name"]

  dynamic "encryption_configuration" {
    for_each = var.kms_key_name == "" ? [] : [1]
    content {
      kms_key_name = var.kms_key_name
    }
  }

  labels = var.labels

  schema = jsonencode([
    { name = "alert_id", type = "STRING", mode = "REQUIRED" },
    { name = "alert_kind", type = "STRING", mode = "REQUIRED" },
    { name = "event_time", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "service_name", type = "STRING", mode = "NULLABLE" },
    { name = "trace_id", type = "STRING", mode = "REQUIRED" },
    { name = "span_id", type = "STRING", mode = "REQUIRED" },
    { name = "payload", type = "JSON", mode = "NULLABLE" },
  ])

  depends_on = [google_kms_crypto_key_iam_member.bq_encryptor]
}

resource "google_pubsub_topic" "otel_alerts" {
  count = var.enable_continuous_queries ? 1 : 0

  project = var.project_id
  name    = local.otel_alerts_topic_name
  labels  = var.labels

  lifecycle {
    precondition {
      condition     = can(regex("^[A-Za-z][A-Za-z0-9_~+.%-]{2,254}$", local.otel_alerts_topic_name)) && !can(regex("^(?i)goog", local.otel_alerts_topic_name)) && length(local.otel_alerts_topic_name) <= 255
      error_message = "Derived Pub/Sub topic name ${local.otel_alerts_topic_name} must start with a letter, not begin with goog, and be 3 to 255 characters."
    }
  }
}

resource "google_pubsub_topic" "otel_alerts_dlq" {
  count = var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? 1 : 0

  project                    = var.project_id
  name                       = local.otel_alerts_dlq_topic_name
  message_retention_duration = "604800s"
  labels                     = var.labels

  lifecycle {
    precondition {
      condition     = can(regex("^[A-Za-z][A-Za-z0-9_~+.%-]{2,254}$", local.otel_alerts_dlq_topic_name)) && !can(regex("^(?i)goog", local.otel_alerts_dlq_topic_name)) && length(local.otel_alerts_dlq_topic_name) <= 255
      error_message = "Derived Pub/Sub dead-letter topic name ${local.otel_alerts_dlq_topic_name} must start with a letter, not begin with goog, and be 3 to 255 characters."
    }
  }
}

# Default pull subscription on the dead-letter topic so Pub/Sub retains
# dead-lettered messages for 7 days instead of silently dropping them when no
# external consumer is attached yet.
resource "google_pubsub_subscription" "otel_alerts_dlq" {
  count = var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? 1 : 0

  project                    = var.project_id
  name                       = local.otel_alerts_dlq_subscription_name
  topic                      = google_pubsub_topic.otel_alerts_dlq[0].id
  message_retention_duration = "604800s"
  labels                     = var.labels

  expiration_policy {
    ttl = ""
  }

  lifecycle {
    precondition {
      condition     = can(regex("^[A-Za-z][A-Za-z0-9_~+.%-]{2,254}$", local.otel_alerts_dlq_subscription_name)) && !can(regex("^(?i)goog", local.otel_alerts_dlq_subscription_name)) && length(local.otel_alerts_dlq_subscription_name) <= 255
      error_message = "Derived Pub/Sub dead-letter subscription name ${local.otel_alerts_dlq_subscription_name} must start with a letter, not begin with goog, and be 3 to 255 characters."
    }
  }
}

# Resolve the project number only when Continuous Queries are enabled so the
# Google-managed Pub/Sub service agent (service-<number>@gcp-sa-pubsub...) can
# be granted least-privilege write and metadata-read roles on otel_alerts
# before creating the BigQuery subscription.
data "google_project" "continuous_queries" {
  count = var.enable_continuous_queries ? 1 : 0

  project_id = var.project_id
}

resource "google_bigquery_table_iam_member" "pubsub_alerts_writer" {
  count = var.enable_continuous_queries ? 1 : 0

  project    = var.project_id
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = google_bigquery_table.otel_alerts[0].table_id
  role       = "roles/bigquery.dataEditor"
  member     = "serviceAccount:service-${data.google_project.continuous_queries[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_bigquery_table_iam_member" "pubsub_alerts_metadata_viewer" {
  count = var.enable_continuous_queries ? 1 : 0

  project    = var.project_id
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = google_bigquery_table.otel_alerts[0].table_id
  role       = "roles/bigquery.metadataViewer"
  member     = "serviceAccount:service-${data.google_project.continuous_queries[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_pubsub_topic_iam_member" "pubsub_alerts_dlq_publisher" {
  count = var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? 1 : 0

  project = var.project_id
  topic   = google_pubsub_topic.otel_alerts_dlq[0].name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:service-${data.google_project.continuous_queries[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_pubsub_subscription" "otel_alerts_bq" {
  count = var.enable_continuous_queries ? 1 : 0

  project = var.project_id
  name    = local.otel_alerts_subscription_name
  topic   = google_pubsub_topic.otel_alerts[0].id
  labels  = var.labels

  # Keep the alert subscription alive across quiet alert-free periods; Pub/Sub
  # otherwise expires and deletes inactive subscriptions after 31 days.
  expiration_policy {
    ttl = ""
  }

  # Pace schema-conversion or transient delivery failures with exponential
  # backoff instead of tight-loop nack redelivery.
  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }

  dynamic "dead_letter_policy" {
    for_each = var.enable_alerts_dead_letter_topic ? [1] : []
    content {
      dead_letter_topic     = google_pubsub_topic.otel_alerts_dlq[0].id
      max_delivery_attempts = var.alerts_dead_letter_max_delivery_attempts
    }
  }

  bigquery_config {
    table               = "${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_alerts[0].table_id}"
    use_table_schema    = true
    drop_unknown_fields = false
  }

  lifecycle {
    precondition {
      condition     = can(regex("^[A-Za-z][A-Za-z0-9_~+.%-]{2,254}$", local.otel_alerts_subscription_name)) && !can(regex("^(?i)goog", local.otel_alerts_subscription_name)) && length(local.otel_alerts_subscription_name) <= 255
      error_message = "Derived Pub/Sub subscription name ${local.otel_alerts_subscription_name} must start with a letter, not begin with goog, and be 3 to 255 characters."
    }
  }

  depends_on = [
    google_bigquery_table_iam_member.pubsub_alerts_writer,
    google_bigquery_table_iam_member.pubsub_alerts_metadata_viewer,
    google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher,
  ]
}

resource "google_pubsub_subscription_iam_member" "pubsub_alerts_dlq_subscriber" {
  count = var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? 1 : 0

  project      = var.project_id
  subscription = google_pubsub_subscription.otel_alerts_bq[0].name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:service-${data.google_project.continuous_queries[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_service_account" "continuous_queries" {
  count = var.enable_continuous_queries ? 1 : 0

  account_id   = "${var.service_account_id}-cq"
  display_name = "OTel BigQuery Continuous Queries"

  lifecycle {
    precondition {
      condition     = length(var.service_account_id) <= 27
      error_message = "service_account_id must be at most 27 characters when enable_continuous_queries is true so the derived ${var.service_account_id}-cq account ID stays within Google Cloud's 30-character limit."
    }
  }
}

resource "google_bigquery_dataset_iam_member" "continuous_queries_viewer" {
  count = var.enable_continuous_queries ? 1 : 0

  project    = var.project_id
  dataset_id = google_bigquery_dataset.otel.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = "serviceAccount:${google_service_account.continuous_queries[0].email}"
}

resource "google_bigquery_table_iam_member" "continuous_queries_alerts_writer" {
  count = var.enable_continuous_queries ? 1 : 0

  project    = var.project_id
  dataset_id = google_bigquery_dataset.otel.dataset_id
  table_id   = google_bigquery_table.otel_alerts[0].table_id
  role       = "roles/bigquery.dataEditor"
  member     = "serviceAccount:${google_service_account.continuous_queries[0].email}"
}

resource "google_pubsub_topic_iam_member" "continuous_queries_publisher" {
  count = var.enable_continuous_queries ? 1 : 0

  project = var.project_id
  topic   = google_pubsub_topic.otel_alerts[0].name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:${google_service_account.continuous_queries[0].email}"
}

resource "google_pubsub_topic_iam_member" "continuous_queries_pubsub_viewer" {
  count = var.enable_continuous_queries ? 1 : 0

  project = var.project_id
  topic   = google_pubsub_topic.otel_alerts[0].name
  role    = "roles/pubsub.viewer"
  member  = "serviceAccount:${google_service_account.continuous_queries[0].email}"
}

resource "google_project_iam_member" "continuous_queries_jobs" {
  count   = var.enable_continuous_queries ? 1 : 0
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.continuous_queries[0].email}"
}

resource "google_bigquery_reservation" "continuous_queries" {
  count = var.enable_continuous_queries ? 1 : 0

  name              = local.continuous_query_reservation_name
  location          = var.location
  slot_capacity     = var.continuous_query_slot_capacity
  edition           = var.continuous_query_edition
  ignore_idle_slots = false

  dynamic "autoscale" {
    for_each = var.continuous_query_autoscale_max_slots > 0 ? [1] : []
    content {
      max_slots = var.continuous_query_autoscale_max_slots
    }
  }

  lifecycle {
    precondition {
      condition     = !var.enable_column_level_security
      error_message = "BigQuery Continuous Queries do not support tables with column-level security policy tags (enable_column_level_security must be false when enable_continuous_queries is true)."
    }
    precondition {
      condition     = can(regex("^[a-z][a-z0-9-]{0,62}[a-z0-9]$", local.continuous_query_reservation_name)) && length(local.continuous_query_reservation_name) <= 64
      error_message = "Derived BigQuery reservation name ${local.continuous_query_reservation_name} must match ^[a-z][a-z0-9-]{0,62}[a-z0-9]$ and be at most 64 characters."
    }
    precondition {
      condition     = var.continuous_query_slot_capacity > 0 || var.continuous_query_autoscale_max_slots > 0
      error_message = "At least one of continuous_query_slot_capacity or continuous_query_autoscale_max_slots must be greater than 0 when enable_continuous_queries is true."
    }
    precondition {
      condition     = var.continuous_query_slot_capacity + var.continuous_query_autoscale_max_slots <= 500
      error_message = "continuous_query_slot_capacity + continuous_query_autoscale_max_slots must be at most 500 (BigQuery CONTINUOUS assignment cap)."
    }
  }
}

resource "google_bigquery_reservation_assignment" "continuous_queries" {
  count = var.enable_continuous_queries ? 1 : 0

  assignee    = "projects/${var.project_id}"
  job_type    = "CONTINUOUS"
  reservation = google_bigquery_reservation.continuous_queries[0].id
  location    = var.location
}

# --- Optional Search Indexes (create-only) and BACKGROUND Reservation ---

locals {
  effective_search_indexes = {
    spans   = var.enable_search_indexes && var.enable_spans_search_index
    logs    = var.enable_search_indexes && var.enable_logs_search_index
    metrics = var.enable_search_indexes && var.enable_metrics_search_index
  }
  spans_search_index_is_default = (
    join(",", var.spans_search_index_columns) == "trace_id,span_id" &&
    var.spans_search_index_analyzer == "NO_OP_ANALYZER"
  )
  spans_search_index_name = (
    local.spans_search_index_is_default
    ? "${google_bigquery_table.otel_spans.table_id}_trace_lookup_idx"
    : "${google_bigquery_table.otel_spans.table_id}_search_idx"
  )
  spans_search_index_columns_sql = (
    tolist(var.spans_search_index_columns) == tolist(["ALL COLUMNS"])
    ? "ALL COLUMNS"
    : join(", ", var.spans_search_index_columns)
  )
  logs_search_index_is_default = (
    join(",", var.logs_search_index_columns) == "trace_id,span_id" &&
    var.logs_search_index_analyzer == "NO_OP_ANALYZER"
  )
  logs_search_index_name = (
    local.logs_search_index_is_default
    ? "${google_bigquery_table.otel_logs.table_id}_trace_lookup_idx"
    : "${google_bigquery_table.otel_logs.table_id}_search_idx"
  )
  logs_search_index_columns_sql = (
    tolist(var.logs_search_index_columns) == tolist(["ALL COLUMNS"])
    ? "ALL COLUMNS"
    : join(", ", var.logs_search_index_columns)
  )
  metrics_search_index_is_default = (
    join(",", var.metrics_search_index_columns) == "ALL COLUMNS" &&
    var.metrics_search_index_analyzer == "NO_OP_ANALYZER"
  )
  metrics_search_index_name = (
    local.metrics_search_index_is_default
    ? "${google_bigquery_table.otel_metrics.table_id}_trace_lookup_idx"
    : "${google_bigquery_table.otel_metrics.table_id}_search_idx"
  )
  metrics_search_index_columns_sql = (
    tolist(var.metrics_search_index_columns) == tolist(["ALL COLUMNS"])
    ? "ALL COLUMNS"
    : join(", ", var.metrics_search_index_columns)
  )
  spans_search_index_ddl = format(
    "CREATE SEARCH INDEX IF NOT EXISTS `%s`\nON `%s.%s.%s` (%s) OPTIONS (analyzer = '%s');",
    local.spans_search_index_name,
    var.project_id,
    google_bigquery_dataset.otel.dataset_id,
    google_bigquery_table.otel_spans.table_id,
    local.spans_search_index_columns_sql,
    var.spans_search_index_analyzer,
  )
  logs_search_index_ddl = format(
    "CREATE SEARCH INDEX IF NOT EXISTS `%s`\nON `%s.%s.%s` (%s) OPTIONS (analyzer = '%s');",
    local.logs_search_index_name,
    var.project_id,
    google_bigquery_dataset.otel.dataset_id,
    google_bigquery_table.otel_logs.table_id,
    local.logs_search_index_columns_sql,
    var.logs_search_index_analyzer,
  )
  metrics_search_index_ddl = format(
    "CREATE SEARCH INDEX IF NOT EXISTS `%s`\nON `%s.%s.%s` (%s) OPTIONS (analyzer = '%s');",
    local.metrics_search_index_name,
    var.project_id,
    google_bigquery_dataset.otel.dataset_id,
    google_bigquery_table.otel_metrics.table_id,
    local.metrics_search_index_columns_sql,
    var.metrics_search_index_analyzer,
  )
  # The script each search index job runs. BigQuery gives a table a single
  # search index, and CREATE SEARCH INDEX IF NOT EXISTS fails when the table
  # already has one under another name, so the script runs the DDL only when
  # INFORMATION_SCHEMA.SEARCH_INDEXES lists no index on the table. If the DDL
  # still fails, the handler swallows the error only when the table has an
  # index by then (another creator, such as a collector with
  # auto_create.search_indexes, won the race); any other error is raised and
  # fails the job.
  search_index_scripts = {
    for signal, target in {
      spans   = { table_id = google_bigquery_table.otel_spans.table_id, ddl = local.spans_search_index_ddl }
      logs    = { table_id = google_bigquery_table.otel_logs.table_id, ddl = local.logs_search_index_ddl }
      metrics = { table_id = google_bigquery_table.otel_metrics.table_id, ddl = local.metrics_search_index_ddl }
    } :
    signal => <<-EOT
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.INFORMATION_SCHEMA.SEARCH_INDEXES`
          WHERE table_name = '${target.table_id}'
        ) THEN
          ${replace(target.ddl, "\n", "\n    ")}
        END IF;
      EXCEPTION WHEN ERROR THEN
        IF NOT EXISTS (
          SELECT 1 FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.INFORMATION_SCHEMA.SEARCH_INDEXES`
          WHERE table_name = '${target.table_id}'
        ) THEN
          RAISE;
        END IF;
      END;
    EOT
  }
  background_reservation_name = (
    can(regex("^[a-z](?:[a-z0-9_]*[a-z0-9])?$", var.dataset_id)) && !can(regex("_[0-9a-f]{8}$", var.dataset_id)) && length("otel-bg-${replace(var.dataset_id, "_", "-")}") <= 55
    ? "otel-bg-${replace(var.dataset_id, "_", "-")}"
    : "otel-bg-${trim(substr(local.cq_dataset_slug, 0, min(length(local.cq_dataset_slug), 47)), "-")}-${local.cq_dataset_hash}"
  )
}

# The creation time of the table each search index job indexes. BigQuery sets
# it when it creates a table and never changes it, so a new value means a new
# table: one created under a new name, replaced, or created again after it was
# deleted outside Terraform, whether Terraform creates it again itself or
# finds it already created again. In-place updates, such as new clustering
# columns or labels, keep it. Each job is replaced when its table's entry here
# changes. Referring to the table itself would miss a deleted table: Terraform
# plans a table that is missing from its state as a create, which
# replace_triggered_by ignores.
resource "terraform_data" "search_index_table" {
  for_each = merge(
    local.effective_search_indexes.spans ? { spans = google_bigquery_table.otel_spans.creation_time } : {},
    local.effective_search_indexes.logs ? { logs = google_bigquery_table.otel_logs.creation_time } : {},
    local.effective_search_indexes.metrics ? { metrics = google_bigquery_table.otel_metrics.creation_time } : {},
  )

  input = each.value
}

# Create-only one-shot BigQuery DDL jobs (hashicorp/google and Terraform's
# built-in terraform_data only; no extra providers). Each job runs its table's
# script from local.search_index_scripts.
#
# - job_id ends in a uuid() taken when the job is created. BigQuery keeps every
#   job ID in its job history, so each new job, including a retry, needs a
#   fresh one. ignore_changes keeps the uuid, and the script, from planning a
#   replacement on every run: later changes to logs_search_index_columns or
#   logs_search_index_analyzer never touch an existing index, and the
#   search_index_definitions check warns about them instead.
# - replace_triggered_by reruns the job whenever its table is a new one, which
#   starts without a search index: see terraform_data.search_index_table.
# - create_disposition and write_disposition are empty because BigQuery
#   rejects either one on a script; the provider would otherwise send its
#   defaults.
# - The provider returns once BigQuery has accepted the job, so the job may
#   still be running when it is recorded. terraform_data.search_index_job_wait
#   then waits for it to finish, and fails the apply unless it finished without
#   an error. The postcondition fails the apply when the job has already ended
#   with an error, and every later plan once a refresh shows it ended with
#   one, until the job is replaced with terraform apply -replace.
resource "google_bigquery_job" "otel_spans_search_index" {
  count = local.effective_search_indexes.spans ? 1 : 0

  job_id   = "otel_search_idx_spans_${substr(sha256("${google_bigquery_dataset.otel.dataset_id}:${google_bigquery_table.otel_spans.table_id}"), 0, 8)}_${replace(uuid(), "-", "")}"
  location = var.location

  query {
    query              = local.search_index_scripts.spans
    use_legacy_sql     = false
    create_disposition = ""
    write_disposition  = ""
  }

  lifecycle {
    ignore_changes       = [query, job_id]
    replace_triggered_by = [terraform_data.search_index_table["spans"]]

    postcondition {
      condition     = try(self.status[0].state, "") != "DONE" || length(try(self.status[0].error_result, [])) == 0
      error_message = "BigQuery search index job ${self.job_id} failed (${try(coalesce(self.status[0].error_result[0].reason, "unknown"), "unknown")}): ${try(coalesce(self.status[0].error_result[0].message, "no message"), "no message")}. Fix the cause, then run terraform apply -replace='google_bigquery_job.otel_spans_search_index[0]' to retry it under a new job ID."
    }
  }

  depends_on = [google_bigquery_table.otel_spans]
}

resource "google_bigquery_job" "otel_logs_search_index" {
  count = local.effective_search_indexes.logs ? 1 : 0

  job_id   = "otel_search_idx_logs_${substr(sha256("${google_bigquery_dataset.otel.dataset_id}:${google_bigquery_table.otel_logs.table_id}"), 0, 8)}_${replace(uuid(), "-", "")}"
  location = var.location

  query {
    query              = local.search_index_scripts.logs
    use_legacy_sql     = false
    create_disposition = ""
    write_disposition  = ""
  }

  lifecycle {
    ignore_changes       = [query, job_id]
    replace_triggered_by = [terraform_data.search_index_table["logs"]]

    postcondition {
      condition     = try(self.status[0].state, "") != "DONE" || length(try(self.status[0].error_result, [])) == 0
      error_message = "BigQuery search index job ${self.job_id} failed (${try(coalesce(self.status[0].error_result[0].reason, "unknown"), "unknown")}): ${try(coalesce(self.status[0].error_result[0].message, "no message"), "no message")}. Fix the cause, then run terraform apply -replace='google_bigquery_job.otel_logs_search_index[0]' to retry it under a new job ID."
    }
  }

  depends_on = [google_bigquery_table.otel_logs]
}

resource "google_bigquery_job" "otel_metrics_search_index" {
  count = local.effective_search_indexes.metrics ? 1 : 0

  job_id   = "otel_search_idx_metrics_${substr(sha256("${google_bigquery_dataset.otel.dataset_id}:${google_bigquery_table.otel_metrics.table_id}"), 0, 8)}_${replace(uuid(), "-", "")}"
  location = var.location

  query {
    query              = local.search_index_scripts.metrics
    use_legacy_sql     = false
    create_disposition = ""
    write_disposition  = ""
  }

  lifecycle {
    ignore_changes       = [query, job_id]
    replace_triggered_by = [terraform_data.search_index_table["metrics"]]

    postcondition {
      condition     = try(self.status[0].state, "") != "DONE" || length(try(self.status[0].error_result, [])) == 0
      error_message = "BigQuery search index job ${self.job_id} failed (${try(coalesce(self.status[0].error_result[0].reason, "unknown"), "unknown")}): ${try(coalesce(self.status[0].error_result[0].message, "no message"), "no message")}. Fix the cause, then run terraform apply -replace='google_bigquery_job.otel_metrics_search_index[0]' to retry it under a new job ID."
    }
  }

  depends_on = [google_bigquery_table.otel_metrics]
}

locals {
  # The search index jobs, which exist only for enabled signals when
  # enable_search_indexes is true, and the CREATE SEARCH INDEX statement
  # configured for each signal.
  search_index_jobs = merge(
    local.effective_search_indexes.spans ? { spans = google_bigquery_job.otel_spans_search_index[0] } : {},
    local.effective_search_indexes.logs ? { logs = google_bigquery_job.otel_logs_search_index[0] } : {},
    local.effective_search_indexes.metrics ? { metrics = google_bigquery_job.otel_metrics_search_index[0] } : {},
  )
  search_index_ddl = {
    spans   = local.spans_search_index_ddl
    logs    = local.logs_search_index_ddl
    metrics = local.metrics_search_index_ddl
  }
  # The jobs whose script does not hold the statement configured now. A job
  # keeps the script it ran, so these ran before *_search_index_columns or
  # *_search_index_analyzer changed. Whitespace is collapsed because the
  # script indents the statement.
  search_index_jobs_with_old_definition = [
    for signal, job in local.search_index_jobs :
    "google_bigquery_job.otel_${signal}_search_index[0]"
    if !strcontains(replace(job.query[0].query, "/\\s+/", " "), replace(local.search_index_ddl[signal], "/\\s+/", " "))
  ]
}

# The access token the provider itself uses, for the wait below. depends_on
# makes Terraform read it after the jobs, during the apply, whenever a job is
# created, so a plan that was saved to a file and applied later still gets a
# current token. Like every data source result, the sensitive access token is
# recorded in Terraform state, saved plan files, and `terraform show -json`
# output; it expires within the hour, and setting
# search_index_job_wait_timeout_seconds = 0 skips reading it.
data "google_client_config" "search_index_job_wait" {
  count = anytrue(values(local.effective_search_indexes)) && var.search_index_job_wait_timeout_seconds > 0 ? 1 : 0

  depends_on = [
    google_bigquery_job.otel_spans_search_index,
    google_bigquery_job.otel_logs_search_index,
    google_bigquery_job.otel_metrics_search_index,
  ]
}

# Waits for each search index job to finish, for at most
# search_index_job_wait_timeout_seconds, and fails the apply when the job ends
# with an error or is not DONE in time. The provider cannot wait for a job, so
# a script polls BigQuery's jobs.get: scripts/wait_for_bigquery_job.py
# documents its input, and needs python3 on the machine that runs Terraform. A
# job that was already DONE when Terraform last read it takes no request.
#
# triggers_replace repeats the wait for every new job. A failed wait taints
# this resource, not the job, so Terraform never submits another job on its
# own: after a timeout the next apply waits for the same job again, and after
# a failed job the job's postcondition asks for terraform apply -replace.
resource "terraform_data" "search_index_job_wait" {
  for_each = var.search_index_job_wait_timeout_seconds > 0 ? local.search_index_jobs : {}

  triggers_replace = each.value.job_id

  provisioner "local-exec" {
    interpreter = ["python3"]
    command     = "${path.module}/scripts/wait_for_bigquery_job.py"
    environment = {
      BQ_JOB_PROJECT              = each.value.project
      BQ_JOB_LOCATION             = each.value.location
      BQ_JOB_ID                   = each.value.job_id
      BQ_JOB_STATUS               = jsonencode({ state = try(each.value.status[0].state, null), errorResult = try(each.value.status[0].error_result[0], null) })
      BQ_JOB_WAIT_TIMEOUT_SECONDS = var.search_index_job_wait_timeout_seconds
      BQ_JOB_TERRAFORM_ADDRESS    = "google_bigquery_job.otel_${each.key}_search_index[0]"
      BQ_ACCESS_TOKEN             = data.google_client_config.search_index_job_wait[0].access_token
    }
  }
}

# With search_index_job_wait_timeout_seconds = 0 nothing waits for the jobs, so
# a job this apply created may still be running when the apply ends. This
# warns without failing the apply; the next plan reads the finished job, and
# its postcondition fails if the job ended with an error.
check "search_index_jobs_finished" {
  assert {
    condition = var.search_index_job_wait_timeout_seconds > 0 || alltrue([
      for job in values(local.search_index_jobs) : try(job.status[0].state, "") == "DONE"
    ])
    error_message = "BigQuery is still running search index jobs ${join(", ", [for job in values(local.search_index_jobs) : job.job_id if try(job.status[0].state, "") != "DONE"])}, and search_index_job_wait_timeout_seconds is 0, so nothing waited to confirm that the indexes were created. Run terraform plan once the jobs finish: it fails if a job ended with an error."
  }
}

# Search index jobs are create-only: when *_search_index_columns or
# *_search_index_analyzer changes after a job has run, the job keeps its
# script and BigQuery keeps the index. This warns on every plan and apply
# while a job's script and the configuration disagree, and plans no change to
# the job or the index.
check "search_index_definitions" {
  assert {
    condition     = length(local.search_index_jobs_with_old_definition) == 0
    error_message = "These search index jobs ran with a different index definition than the one configured now: ${join(", ", local.search_index_jobs_with_old_definition)}. Search index jobs are create-only, so each table keeps the index it has. To rebuild an index, drop it with DROP SEARCH INDEX, then run terraform apply -replace on its job; to keep it, set that signal's *_search_index_columns and *_search_index_analyzer (spans_search_index_columns/spans_search_index_analyzer, logs_search_index_columns/logs_search_index_analyzer, or metrics_search_index_columns/metrics_search_index_analyzer) back to the values the job ran with."
  }
}

resource "google_bigquery_reservation" "background_indexing" {
  count = var.enable_background_reservation ? 1 : 0

  name              = local.background_reservation_name
  location          = var.location
  slot_capacity     = var.background_reservation_slots
  edition           = var.background_reservation_edition
  ignore_idle_slots = false

  dynamic "autoscale" {
    for_each = var.background_reservation_autoscale_max_slots > 0 ? [1] : []
    content {
      max_slots = var.background_reservation_autoscale_max_slots
    }
  }

  lifecycle {
    precondition {
      condition     = can(regex("^[a-z][a-z0-9-]{0,62}[a-z0-9]$", local.background_reservation_name)) && length(local.background_reservation_name) <= 64
      error_message = "Derived BigQuery reservation name ${local.background_reservation_name} must match ^[a-z][a-z0-9-]{0,62}[a-z0-9]$ and be at most 64 characters."
    }
    precondition {
      condition     = var.background_reservation_slots > 0 || var.background_reservation_autoscale_max_slots > 0
      error_message = "At least one of background_reservation_slots or background_reservation_autoscale_max_slots must be greater than 0 when enable_background_reservation is true."
    }
  }
}

resource "google_bigquery_reservation_assignment" "background_indexing" {
  count = var.enable_background_reservation ? 1 : 0

  assignee    = "projects/${var.project_id}"
  job_type    = "BACKGROUND"
  reservation = google_bigquery_reservation.background_indexing[0].id
  location    = var.location
}
