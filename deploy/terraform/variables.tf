variable "project_id" {
  description = "Google Cloud project ID that owns the BigQuery dataset"
  type        = string
}

variable "dataset_id" {
  description = "BigQuery dataset ID for OTel telemetry"
  type        = string
  default     = "otel"
}

variable "location" {
  description = "BigQuery dataset location (e.g. US, us-central1, eu)"
  type        = string
  default     = "US"

  validation {
    condition     = can(regex("^[A-Za-z]{2,20}(-[A-Za-z0-9]+)*$", var.location))
    error_message = "Location must be a valid BigQuery location (letters and hyphens, e.g. US, us-central1, eu)."
  }
}

variable "spans_table" {
  description = "Table name for OTel spans"
  type        = string
  default     = "otel_spans"
}

variable "logs_table" {
  description = "Table name for OTel logs"
  type        = string
  default     = "otel_logs"
}

variable "metrics_table" {
  description = "Table name for OTel metrics"
  type        = string
  default     = "otel_metrics"
}

variable "quarantine_table" {
  description = "Table name for the dead-letter quarantine table"
  type        = string
  default     = "otel_quarantine"
}

variable "schema_version" {
  description = "BigQuery table schema contract version provisioned by this module (\"1.0.0\" default, or \"1.1.0\" opt-in additive minor bump appending nullable is_truncated BOOL to otel_spans, otel_logs, and otel_metrics, updating otel_spans_dedup, otel_logs_dedup, and otel_metrics_dedup to prefer untruncated rows via COALESCE(is_truncated, FALSE) ASC, and setting otel_schema_minor = \"1\" on all four base tables while leaving otel_quarantine at 11 columns). Lowering schema_version from \"1.1.0\" to \"1.0.0\" is unsupported and destructive: removing is_truncated from a managed table may cause the provider to issue an in-place ALTER TABLE DROP COLUMN (not blocked by table_deletion_protection, though BigQuery rejects column drops on tables with row-level access policies) or force table deletion/replacement (blocked when table_deletion_protection = true; see docs/migration.md)."
  type        = string
  default     = "1.0.0"
  nullable    = false

  validation {
    condition     = contains(["1.0.0", "1.1.0"], var.schema_version)
    error_message = "schema_version must be \"1.0.0\" or \"1.1.0\"."
  }
}

variable "service_account_id" {
  description = "Service account ID for the collector (6 to 30 characters; at most 27 when enable_continuous_queries is true so -cq fits within 30). Deployments sharing a GCP project side by side must each pass a distinct ID (for example \"otel-collector-v1\")."
  type        = string
  default     = "otel-collector"

  validation {
    condition     = length(var.service_account_id) >= 6 && length(var.service_account_id) <= 30 && can(regex("^[a-z][-a-z0-9]{4,28}[a-z0-9]$", var.service_account_id))
    error_message = "service_account_id must be 6 to 30 lowercase letters, digits, or hyphens, starting with a letter and ending with a letter or digit."
  }
}

variable "writer_role_id" {
  description = "Project-level custom IAM role ID granted to the collector on the dataset (default \"otelCollectorWriter\"). Deployments sharing a GCP project side by side must each pass a distinct ID (for example \"otelCollectorWriterV1\")."
  type        = string
  default     = "otelCollectorWriter"

  validation {
    condition     = can(regex("^[a-zA-Z0-9_.]{3,64}$", var.writer_role_id))
    error_message = "writer_role_id must be 3 to 64 letters, digits, underscores, or periods."
  }
}

variable "provisioner_role_id" {
  description = "Project-level custom IAM role ID granted on the dataset when grant_auto_create is true (default \"otelCollectorProvisioner\"). Side-by-side deployments in the same GCP project with grant_auto_create = true must each pass a distinct ID (for example \"otelCollectorProvisionerV1\")."
  type        = string
  default     = "otelCollectorProvisioner"

  validation {
    condition     = can(regex("^[a-zA-Z0-9_.]{3,64}$", var.provisioner_role_id))
    error_message = "provisioner_role_id must be 3 to 64 letters, digits, underscores, or periods."
  }
}

variable "jobs_role_id" {
  description = "Project-level custom IAM role ID granted at project scope for CREATE SEARCH INDEX query jobs when grant_auto_create is true (default \"otelCollectorJobs\"). Side-by-side deployments in the same GCP project with grant_auto_create = true must each pass a distinct ID (for example \"otelCollectorJobsV1\")."
  type        = string
  default     = "otelCollectorJobs"

  validation {
    condition     = can(regex("^[a-zA-Z0-9_.]{3,64}$", var.jobs_role_id))
    error_message = "jobs_role_id must be 3 to 64 letters, digits, underscores, or periods."
  }
}

variable "grant_auto_create" {
  description = "Also grant what the exporter's auto_create options need: creating and reconciling tables and views on this dataset, and creating search indexes. Off by default because this module provisions every table and view itself."
  type        = bool
  default     = false
}

# --- Enterprise governance ---

variable "storage_billing_model" {
  description = "Optional BigQuery dataset storage billing model: LOGICAL or PHYSICAL (opt-in compressed physical bytes; BigQuery bills time-travel and fail-safe bytes separately under PHYSICAL and enforces a 14-day cooldown between model changes). Defaults to null (unset), leaving existing out-of-band dataset settings untouched on upgrade and using BigQuery's default (LOGICAL) on new datasets."
  type        = string
  default     = null
  nullable    = true

  validation {
    condition     = var.storage_billing_model == null ? true : contains(["LOGICAL", "PHYSICAL"], var.storage_billing_model)
    error_message = "storage_billing_model must be null, LOGICAL, or PHYSICAL."
  }
}

variable "max_time_travel_hours" {
  description = "Optional BigQuery dataset time-travel retention window in whole 24-hour increments (48, 72, 96, 120, 144, or 168 hours; 2 to 7 days). Defaults to null (unset), leaving existing out-of-band dataset settings untouched on upgrade and using BigQuery's 168-hour (7-day) default on new datasets. Lowering this reduces time-travel storage under PHYSICAL billing."
  type        = number
  default     = null
  nullable    = true

  validation {
    condition     = var.max_time_travel_hours == null ? true : contains([48, 72, 96, 120, 144, 168], var.max_time_travel_hours)
    error_message = "max_time_travel_hours must be null or a multiple of 24 hours between 48 and 168 (48, 72, 96, 120, 144, or 168)."
  }
}

variable "kms_key_name" {
  description = "Cloud KMS key resource name for CMEK encryption of the BigQuery dataset and tables. Leave empty to use Google-managed encryption. When set, also grants the BigQuery service agent decrypt permission on the key."
  type        = string
  default     = ""

  validation {
    condition = var.kms_key_name == "" ? true : can(regex(
      "^projects/[^/\\s]+/locations/[^/\\s]+/keyRings/[^/\\s]+/cryptoKeys/[^/\\s]+$",
      var.kms_key_name
    ))
    error_message = "kms_key_name must be a full Cloud KMS key resource name (projects/<project>/locations/<location>/keyRings/<keyRing>/cryptoKeys/<key>)."
  }
}

variable "labels" {
  description = "Labels applied to the BigQuery dataset, all provisioned tables and views, and (when create_offload_bucket is true) the managed GCS offload bucket for cost allocation and governance."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for k in keys(var.labels) : !startswith(lower(k), "otel_schema_")])
    error_message = "labels keys must not start with the reserved prefix \"otel_schema_\" (case-insensitive)."
  }

  validation {
    condition     = length(var.labels) <= 60
    error_message = "labels may contain at most 60 entries so BigQuery's 64-label table limit accommodates the 4 reserved otel_schema_* labels."
  }
}

variable "offload_bucket" {
  description = "GCS bucket name for optional large-payload offloading. When set, grants the collector service account objectCreator and objectViewer on the bucket. By default (create_offload_bucket = false) the bucket must already exist; set create_offload_bucket = true to have this module provision and harden the bucket."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition = var.offload_bucket == "" ? true : (
      can(regex("^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$", var.offload_bucket)) &&
      !strcontains(var.offload_bucket, "..")
    )
    error_message = "offload_bucket must be empty or a valid bare GCS bucket name (3 to 222 lowercase letters, digits, dots, hyphens, or underscores, starting and ending with a letter or digit, without gs://, slashes, or consecutive dots)."
  }
}

variable "create_offload_bucket" {
  description = "Provision and harden the GCS bucket named by offload_bucket instead of referencing an existing bucket. Enforces uniform_bucket_level_access = true, public_access_prevention = \"enforced\", optional CMEK encryption with GCS service-agent KMS IAM, and partition-aligned lifecycle deletion. Requires offload_bucket to be non-empty when true."
  type        = bool
  default     = false
  nullable    = false
}

variable "offload_bucket_location" {
  description = "Optional Google Cloud Storage location for the managed offload bucket when create_offload_bucket is true (multi-region such as US or EU, dual-region such as NAM4, EUR4, or ASIA1, or region such as us-central1). Leave empty (default) to inherit var.location so the bucket is co-located with the BigQuery dataset."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.offload_bucket_location == "" ? true : can(regex("^[A-Za-z]{2,20}[0-9]*(-[A-Za-z0-9]+)*$", var.offload_bucket_location))
    error_message = "offload_bucket_location must be empty or a valid Google Cloud Storage location (e.g. US, EU, NAM4, EUR4, ASIA1, us-central1)."
  }
}

variable "offload_bucket_kms_key_name" {
  description = "Optional Cloud KMS key resource name for CMEK encryption of the managed offload bucket when create_offload_bucket is true. Leave empty (default) to inherit var.kms_key_name (or Google-managed encryption when var.kms_key_name is also empty). Cloud Storage CMEK does not support locations/global; the key must be in the bucket's location."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition = var.offload_bucket_kms_key_name == "" ? true : can(regex(
      "^projects/[^/\\s]+/locations/[^/\\s]+/keyRings/[^/\\s]+/cryptoKeys/[^/\\s]+$",
      var.offload_bucket_kms_key_name
    ))
    error_message = "offload_bucket_kms_key_name must be empty or a full Cloud KMS key resource name (projects/<project>/locations/<location>/keyRings/<keyRing>/cryptoKeys/<key>)."
  }

  validation {
    condition = var.offload_bucket_kms_key_name == "" ? true : !can(regex(
      "(?i)^projects/[^/\\s]+/locations/global/keyRings/",
      var.offload_bucket_kms_key_name
    ))
    error_message = "offload_bucket_kms_key_name cannot use locations/global (Cloud Storage CMEK requires a key in the bucket's location)."
  }
}

variable "offload_bucket_retention_days" {
  description = "Object lifecycle Delete age in whole days for the managed offload bucket when create_offload_bucket is true. Set to 0 (default) to derive retention safely from the offload-referencing tables (spans, logs, quarantine; metrics never offload): if any of those three tables has expiration 0 (never expire), no lifecycle Delete rule is created; when all three have positive expirations, the Delete rule uses max(spans, logs, quarantine) + 1 to cover BigQuery's upper-UTC-boundary partition expiration and same-day content-addressed object reuse (future-dated/clock-skewed timestamps or cross-midnight quarantine retries can still exceed a fixed +1 day margin). Setting a positive value overrides derived retention and, if shorter than any offload-referencing table's expiration (or on a non-expiring table), deletes objects while BigQuery rows still reference them (dangling ObjectRefs). soft_delete_policy is left unset (using Cloud Storage's default 7-day soft-delete retention), so deleted objects remain retained and billed during that window unless configured out of band."
  type        = number
  default     = 0
  nullable    = false

  validation {
    condition     = var.offload_bucket_retention_days >= 0 && floor(var.offload_bucket_retention_days) == var.offload_bucket_retention_days
    error_message = "offload_bucket_retention_days must be a whole number of days, 0 or more."
  }
}

variable "offload_bucket_force_destroy" {
  description = "Allow terraform destroy to delete the managed offload bucket even when it still contains objects. Defaults to false to protect offloaded telemetry payloads from accidental deletion; set to true only in ephemeral or test environments."
  type        = bool
  default     = false
  nullable    = false
}

variable "offload_object_reader_members" {
  description = "Optional non-public IAM principals (for example group:otel-analysts@example.com or serviceAccount:bq-connection@...) granted roles/storage.objectViewer on the offload bucket (for BigQuery ObjectRef / object-table readers). Public principals (allUsers, allAuthenticatedUsers, principalSet://goog/public:all) are rejected. Requires offload_bucket to be non-empty when set."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition = alltrue([
      for m in var.offload_object_reader_members :
      can(regex("^(?:(?:user|group|serviceAccount|domain):[^\\s]+|principal(?:Set)?://[^\\s]+)$", m)) &&
      !can(regex("(?i)^principalSet://goog/public:", m))
    ])
    error_message = "Each offload_object_reader_members entry must be a valid non-public IAM principal (user:..., group:..., serviceAccount:..., domain:..., principal://..., or principalSet://...) with no whitespace; public principals (allUsers, allAuthenticatedUsers, principalSet://goog/public:all) are not allowed."
  }

  validation {
    condition     = length(distinct(var.offload_object_reader_members)) == length(var.offload_object_reader_members)
    error_message = "offload_object_reader_members must not contain duplicate principals."
  }
}

variable "max_staleness" {
  description = "BigQuery max_staleness option of the signal and quarantine tables, never views: the maximum staleness of the data a query over a table may return. Within it, BigQuery can answer a query from the changes it has already applied instead of applying pending changes, such as change data capture upserts and deletes, at query time. It does not exclude partitions from queries. Either a Go duration, as the exporter's max_staleness options take it, in whole seconds from 1s to 168h (e.g. 15m, 1h30m, 30s), or a BigQuery SQL interval string (e.g. 0-0 0 0:15:0), which is passed through as given. Leave empty to disable."
  type        = string
  default     = ""

  validation {
    condition     = var.max_staleness == "" ? true : can(regex("^(0-0 [0-9]+ [0-9]+:[0-9]+:[0-9]+|([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$", var.max_staleness))
    error_message = "max_staleness must be a Go duration string (e.g. 15m, 1h30m, 30s), a BigQuery SQL interval string (e.g. 0-0 0 0:15:0), or empty."
  }

  # main.tf converts a duration through timeadd, which parses it as the
  # exporter does but drops fractional seconds from its result. A duration is
  # therefore a whole number of seconds exactly when adding just under one more
  # second leaves that result unchanged. The bounds are the exporter's.
  validation {
    condition = !can(regex("^([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$", var.max_staleness)) ? true : try(
      timecmp(timeadd("2000-01-01T00:00:00Z", var.max_staleness), "2000-01-01T00:00:01Z") >= 0 &&
      timecmp(timeadd("2000-01-01T00:00:00Z", var.max_staleness), "2000-01-08T00:00:00Z") <= 0 &&
      timeadd("2000-01-01T00:00:00Z", var.max_staleness) == timeadd("2000-01-01T00:00:00Z", "${var.max_staleness}999999999ns"),
      false
    )
    error_message = "A max_staleness duration must be a whole number of seconds from 1s to 168h, the range the exporter accepts."
  }
}

# --- Partition retention and partition filters ---
#
# These govern the tables this module creates. The collector's per-table
# options of the same names apply only to tables the collector creates itself.

variable "spans_partition_expiration_days" {
  description = "Partition expiration in days for otel_spans; 0 means no expiration."
  type        = number
  default     = 0

  validation {
    condition     = var.spans_partition_expiration_days >= 0 && floor(var.spans_partition_expiration_days) == var.spans_partition_expiration_days
    error_message = "spans_partition_expiration_days must be a whole number of days, 0 or more."
  }
}

variable "logs_partition_expiration_days" {
  description = "Partition expiration in days for otel_logs; 0 means no expiration."
  type        = number
  default     = 0

  validation {
    condition     = var.logs_partition_expiration_days >= 0 && floor(var.logs_partition_expiration_days) == var.logs_partition_expiration_days
    error_message = "logs_partition_expiration_days must be a whole number of days, 0 or more."
  }
}

variable "metrics_partition_expiration_days" {
  description = "Partition expiration in days for otel_metrics; 0 means no expiration."
  type        = number
  default     = 0

  validation {
    condition     = var.metrics_partition_expiration_days >= 0 && floor(var.metrics_partition_expiration_days) == var.metrics_partition_expiration_days
    error_message = "metrics_partition_expiration_days must be a whole number of days, 0 or more."
  }
}

variable "quarantine_partition_expiration_days" {
  description = "Partition expiration in days for otel_quarantine; default 30 days, 0 means no expiration."
  type        = number
  default     = 30

  validation {
    condition     = var.quarantine_partition_expiration_days >= 0 && floor(var.quarantine_partition_expiration_days) == var.quarantine_partition_expiration_days
    error_message = "quarantine_partition_expiration_days must be a whole number of days, 0 or more."
  }
}

variable "require_partition_filter" {
  description = "Require a partition filter on queries against the partitioned signal and quarantine tables. A query over a view must then filter on a column BigQuery can use to skip partitions, and a query over v_gen_ai_logs, v_gen_ai_metric_exemplars, or v_gen_ai_agent_trajectory is rejected even then, so those three views are created only with allow_unprunable_views (see deploy/README.md)."
  type        = bool
  default     = false
}

variable "allow_unprunable_views" {
  description = "Create v_gen_ai_logs, v_gen_ai_metric_exemplars, and v_gen_ai_agent_trajectory even when require_partition_filter is true. They join otel_spans on a time window that depends on each row, which BigQuery cannot use to skip partitions, so it rejects every query over them while otel_spans requires a partition filter, and the module leaves them out then unless this is set. Matches the collector's auto_create.allow_unprunable_views and the Helm chart's bigquery.autoCreateAllowUnprunableViews."
  type        = bool
  default     = false
}

# --- Table layout, search indexes, and BACKGROUND indexing reservation ---

variable "spans_partition_type" {
  description = "Creation-time time partitioning granularity for otel_spans (HOUR or DAY). Existing BigQuery tables cannot be repartitioned in place (in-place terraform apply fails in BigQuery); changing an existing table requires migrating data to a new table or a two-step replace when table_deletion_protection = true (apply table_deletion_protection = false on its own first, unprotecting all four base tables, then terraform -chdir=deploy/terraform apply -replace=google_bigquery_table.otel_spans, which drops existing data, then restore table_deletion_protection = true)."
  type        = string
  default     = "HOUR"

  validation {
    condition     = contains(["HOUR", "DAY"], var.spans_partition_type)
    error_message = "spans_partition_type must be HOUR or DAY."
  }
}

variable "logs_partition_type" {
  description = "Creation-time time partitioning granularity for otel_logs (DAY or HOUR). Existing BigQuery tables cannot be repartitioned in place (in-place terraform apply fails in BigQuery); changing an existing table requires migrating data to a new table or a two-step replace when table_deletion_protection = true (apply table_deletion_protection = false on its own first, unprotecting all four base tables, then terraform -chdir=deploy/terraform apply -replace=google_bigquery_table.otel_logs, which drops existing data, then restore table_deletion_protection = true)."
  type        = string
  default     = "DAY"

  validation {
    condition     = contains(["DAY", "HOUR"], var.logs_partition_type)
    error_message = "logs_partition_type must be DAY or HOUR."
  }
}

variable "table_deletion_protection" {
  description = "Deletion protection on the base OTel tables (otel_spans, otel_logs, otel_metrics, otel_quarantine). Defaults to true to match the Google provider default; set to false in ephemeral or test environments so terraform destroy can remove tables."
  type        = bool
  default     = true
}

variable "spans_clustering" {
  description = "1 to 4 clustering columns for otel_spans, strictly bounded to the otel_spans_dedup PARTITION BY window (service_name, trace_id, span_id, name)."
  type        = list(string)
  default     = ["service_name", "trace_id", "name"]

  validation {
    condition = (
      length(var.spans_clustering) >= 1 &&
      length(var.spans_clustering) <= 4 &&
      length(distinct(var.spans_clustering)) == length(var.spans_clustering) &&
      alltrue([for c in var.spans_clustering : contains(["service_name", "trace_id", "span_id", "name"], c)])
    )
    error_message = "spans_clustering must list 1 to 4 unique columns from the otel_spans_dedup PARTITION BY window (service_name, trace_id, span_id, name)."
  }
}

variable "logs_clustering" {
  description = "1 to 4 clustering columns for otel_logs, strictly bounded to the otel_logs_dedup PARTITION BY window (service_name, log_name, severity_number, trace_id, span_id, insert_id); JSON columns such as attributes and body are rejected by BigQuery."
  type        = list(string)
  default     = ["service_name", "trace_id", "severity_number"]

  validation {
    condition = (
      length(var.logs_clustering) >= 1 &&
      length(var.logs_clustering) <= 4 &&
      length(distinct(var.logs_clustering)) == length(var.logs_clustering) &&
      alltrue([for c in var.logs_clustering : contains(["service_name", "log_name", "severity_number", "trace_id", "span_id", "insert_id"], c)])
    )
    error_message = "logs_clustering must list 1 to 4 unique columns from the otel_logs_dedup PARTITION BY window (service_name, log_name, severity_number, trace_id, span_id, insert_id)."
  }
}

variable "enable_search_indexes" {
  description = "Master switch to run create-only CREATE SEARCH INDEX IF NOT EXISTS DDL jobs on signal tables enabled via enable_spans_search_index (default true), enable_logs_search_index (default true), and enable_metrics_search_index (default false). BigQuery limits each base table to 1 search index and 1 analyzer; edits after initial creation never drop or rebuild an existing index."
  type        = bool
  default     = false
}

variable "enable_spans_search_index" {
  description = "When enable_search_indexes is true, create the search index on otel_spans."
  type        = bool
  default     = true
}

variable "enable_logs_search_index" {
  description = "When enable_search_indexes is true, create the search index on otel_logs."
  type        = bool
  default     = true
}

variable "enable_metrics_search_index" {
  description = "When enable_search_indexes is true, create the search index on otel_metrics. Defaults to false because metric queries typically prune via clustering on (service_name, metric_name, metric_type) rather than full-text search. Upgrade note: existing enable_search_indexes = true deployments should set enable_metrics_search_index = true to keep state and search_index_* outputs unchanged, or run DROP SEARCH INDEX in BigQuery manually if they want index storage and refresh billing on otel_metrics to stop."
  type        = bool
  default     = false
}

variable "spans_search_index_columns" {
  description = "Columns indexed on otel_spans when enable_search_indexes and enable_spans_search_index are true, or [\"ALL COLUMNS\"] to index all supported STRING and JSON columns."
  type        = list(string)
  default     = ["trace_id", "span_id"]

  validation {
    condition = (
      length(var.spans_search_index_columns) >= 1 &&
      length(distinct(var.spans_search_index_columns)) == length(var.spans_search_index_columns) &&
      (
        tolist(var.spans_search_index_columns) == tolist(["ALL COLUMNS"]) ||
        alltrue([for c in var.spans_search_index_columns : contains(["trace_id", "span_id", "parent_span_id", "trace_state", "name", "kind_name", "status", "attributes", "service_name", "resource", "resource_schema_url", "instrumentation_scope", "scope_schema_url", "events", "links", "object_refs"], c)])
      )
    )
    error_message = "spans_search_index_columns must be [\"ALL COLUMNS\"] or 1+ unique indexable otel_spans STRING, JSON, or STRUCT columns."
  }
}

variable "spans_search_index_analyzer" {
  description = "Analyzer for the otel_spans search index when enable_search_indexes and enable_spans_search_index are true: NO_OP_ANALYZER, LOG_ANALYZER, or PATTERN_ANALYZER."
  type        = string
  default     = "NO_OP_ANALYZER"

  validation {
    condition     = contains(["NO_OP_ANALYZER", "LOG_ANALYZER", "PATTERN_ANALYZER"], var.spans_search_index_analyzer)
    error_message = "spans_search_index_analyzer must be NO_OP_ANALYZER, LOG_ANALYZER, or PATTERN_ANALYZER."
  }
}

variable "logs_search_index_columns" {
  description = "Columns indexed on otel_logs when enable_search_indexes and enable_logs_search_index are true, or [\"ALL COLUMNS\"] to index all supported STRING and JSON columns."
  type        = list(string)
  default     = ["trace_id", "span_id"]

  validation {
    condition = (
      length(var.logs_search_index_columns) >= 1 &&
      length(distinct(var.logs_search_index_columns)) == length(var.logs_search_index_columns) &&
      (
        tolist(var.logs_search_index_columns) == tolist(["ALL COLUMNS"]) ||
        alltrue([for c in var.logs_search_index_columns : contains(["timestamp_source", "trace_id", "span_id", "event_name", "severity_text", "body", "attributes", "service_name", "resource", "resource_schema_url", "instrumentation_scope", "scope_schema_url", "object_refs", "log_name", "insert_id"], c)])
      )
    )
    error_message = "logs_search_index_columns must be [\"ALL COLUMNS\"] or 1+ unique indexable otel_logs STRING, JSON, or STRUCT columns."
  }
}

variable "logs_search_index_analyzer" {
  description = "Analyzer for the otel_logs search index when enable_search_indexes and enable_logs_search_index are true: NO_OP_ANALYZER, LOG_ANALYZER, or PATTERN_ANALYZER."
  type        = string
  default     = "NO_OP_ANALYZER"

  validation {
    condition     = contains(["NO_OP_ANALYZER", "LOG_ANALYZER", "PATTERN_ANALYZER"], var.logs_search_index_analyzer)
    error_message = "logs_search_index_analyzer must be NO_OP_ANALYZER, LOG_ANALYZER, or PATTERN_ANALYZER."
  }
}

variable "metrics_search_index_columns" {
  description = "Columns indexed on otel_metrics when enable_search_indexes and enable_metrics_search_index are true, or [\"ALL COLUMNS\"] to index all supported STRING and JSON columns."
  type        = list(string)
  default     = ["ALL COLUMNS"]

  validation {
    condition = (
      length(var.metrics_search_index_columns) >= 1 &&
      length(distinct(var.metrics_search_index_columns)) == length(var.metrics_search_index_columns) &&
      (
        tolist(var.metrics_search_index_columns) == tolist(["ALL COLUMNS"]) ||
        alltrue([for c in var.metrics_search_index_columns : contains(["service_name", "metric_name", "metric_description", "metric_unit", "metric_type", "aggregation_temporality", "attributes", "metric_metadata", "value_type", "exemplars", "resource", "resource_schema_url", "instrumentation_scope", "scope_schema_url", "point_fingerprint"], c)])
      )
    )
    error_message = "metrics_search_index_columns must be [\"ALL COLUMNS\"] or 1+ unique indexable otel_metrics STRING, JSON, or STRUCT columns."
  }
}

variable "metrics_search_index_analyzer" {
  description = "Analyzer for the otel_metrics search index when enable_search_indexes and enable_metrics_search_index are true: NO_OP_ANALYZER, LOG_ANALYZER, or PATTERN_ANALYZER."
  type        = string
  default     = "NO_OP_ANALYZER"

  validation {
    condition     = contains(["NO_OP_ANALYZER", "LOG_ANALYZER", "PATTERN_ANALYZER"], var.metrics_search_index_analyzer)
    error_message = "metrics_search_index_analyzer must be NO_OP_ANALYZER, LOG_ANALYZER, or PATTERN_ANALYZER."
  }
}

variable "search_index_job_wait_timeout_seconds" {
  description = "Seconds terraform apply waits for each search index job to finish when enable_search_indexes is true, failing if the job ends with an error or is still unfinished by then (1 to 3600), or 0 to not wait. The wait runs scripts/wait_for_bigquery_job.py with python3 on the machine that runs Terraform."
  type        = number
  default     = 300

  validation {
    condition     = var.search_index_job_wait_timeout_seconds >= 0 && var.search_index_job_wait_timeout_seconds <= 3600 && floor(var.search_index_job_wait_timeout_seconds) == var.search_index_job_wait_timeout_seconds
    error_message = "search_index_job_wait_timeout_seconds must be a whole number of seconds from 0 to 3600."
  }
}

variable "enable_background_reservation" {
  description = "Provision an Enterprise or Enterprise Plus BigQuery reservation and BACKGROUND assignment so search index maintenance runs on dedicated slots (Day-1 prerequisite when base-table logical bytes exceed the free 20 TB regional / 100 TB US-EU org cap). BigQuery allows only one BACKGROUND assignment per project and location, so side-by-side workspaces sharing a project should keep this false when an existing workspace already owns it."
  type        = bool
  default     = false
}

variable "background_reservation_slots" {
  description = "Baseline slot capacity for the BACKGROUND reservation when enable_background_reservation is true (0 or a whole multiple of 50; 0 is allowed only when background_reservation_autoscale_max_slots > 0)."
  type        = number
  default     = 50

  validation {
    condition     = var.background_reservation_slots >= 0 && var.background_reservation_slots % 50 == 0 && floor(var.background_reservation_slots) == var.background_reservation_slots
    error_message = "background_reservation_slots must be 0 or a whole multiple of 50."
  }
}

variable "background_reservation_autoscale_max_slots" {
  description = "Maximum autoscaling slots added on top of background_reservation_slots for the BACKGROUND reservation when enable_background_reservation is true (0 disables autoscaling, or a whole multiple of 50)."
  type        = number
  default     = 0

  validation {
    condition     = var.background_reservation_autoscale_max_slots >= 0 && var.background_reservation_autoscale_max_slots % 50 == 0 && floor(var.background_reservation_autoscale_max_slots) == var.background_reservation_autoscale_max_slots
    error_message = "background_reservation_autoscale_max_slots must be 0 or a whole multiple of 50."
  }
}

variable "background_reservation_edition" {
  description = "BigQuery edition for the BACKGROUND reservation when enable_background_reservation is true: ENTERPRISE or ENTERPRISE_PLUS."
  type        = string
  default     = "ENTERPRISE"

  validation {
    condition     = contains(["ENTERPRISE", "ENTERPRISE_PLUS"], var.background_reservation_edition)
    error_message = "background_reservation_edition must be ENTERPRISE or ENTERPRISE_PLUS."
  }
}

# --- Column-level security and data masking ---
#
# Off by default. governance.tf creates these resources only when
# enable_column_level_security is set.

variable "enable_column_level_security" {
  description = "Create a policy tag taxonomy, a policy tag, and a data masking policy on the tag; attach the tag to the sensitive STRING columns (otel_spans.status.message, otel_logs.severity_text, otel_quarantine.raw_payload and otel_quarantine.error_message); and create the redacted views. Needs the Data Catalog and BigQuery Data Policy APIs enabled in the project."
  type        = bool
  default     = false
}

variable "policy_taxonomy_display_name" {
  description = "Display name of the policy tag taxonomy. A display name must be unique among the taxonomies of a project and location, so give each deployment that shares them its own."
  type        = string
  default     = "otel_telemetry_sensitivity"
}

variable "masking_rule" {
  description = "Predefined masking rule of the data masking policy, which decides what a Masked Reader sees in place of a tagged value: SHA256 a SHA-256 hash of the value, ALWAYS_NULL a NULL, and DEFAULT_MASKING_VALUE the default masking value of the column type, an empty string for STRING."
  type        = string
  default     = "SHA256"

  validation {
    condition     = contains(["SHA256", "ALWAYS_NULL", "DEFAULT_MASKING_VALUE"], var.masking_rule)
    error_message = "masking_rule must be SHA256, ALWAYS_NULL, or DEFAULT_MASKING_VALUE."
  }
}

variable "fine_grained_reader_members" {
  description = "Principals (for example group:otel-admins@example.com) granted the Fine-Grained Reader role on the policy tag, who read the tagged columns unmasked. The binding is authoritative for that role on the tag. Used only when enable_column_level_security is set."
  type        = list(string)
  default     = []
}

variable "masked_reader_members" {
  description = "Principals granted the Masked Reader role on the data masking policy, who read the tagged columns masked by masking_rule. The binding is authoritative for that role on the policy. Used only when enable_column_level_security is set."
  type        = list(string)
  default     = []
}

# --- Row-level security (multi-tenant isolation) ---
#
# Off by default (empty map). governance.tf creates one
# google_bigquery_row_access_policy per entry, producing zero resources and
# zero Terraform plan diff when left empty.

variable "row_access_policies" {
  description = "Opt-in map of BigQuery row-level access policies for multi-tenant isolation on the managed base tables (otel_spans, otel_logs, otel_metrics, otel_quarantine). Leave empty (the default) to create no policies. Cannot target otel_spans or otel_logs while enable_continuous_queries is true."
  type = map(object({
    table            = string
    policy_id        = string
    filter_predicate = string
    grantees         = list(string)
  }))
  default  = {}
  nullable = false

  validation {
    condition = alltrue([
      for p in values(var.row_access_policies) :
      contains(["otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"], p.table)
    ])
    error_message = "Each row_access_policies entry table must be one of: otel_spans, otel_logs, otel_metrics, otel_quarantine."
  }

  validation {
    condition = alltrue([
      for p in values(var.row_access_policies) :
      can(regex("^[A-Za-z][A-Za-z0-9_]{0,255}$", p.policy_id))
    ])
    error_message = "Each row_access_policies entry policy_id must start with a letter, contain only letters, digits, and underscores, and be 1 to 256 characters long."
  }

  validation {
    condition = length(distinct([
      for p in values(var.row_access_policies) : "${p.table}/${p.policy_id}"
    ])) == length(var.row_access_policies)
    error_message = "row_access_policies entries must not declare duplicate (table, policy_id) pairs."
  }

  validation {
    condition = alltrue([
      for p in values(var.row_access_policies) :
      length(trimspace(p.filter_predicate)) > 0
    ])
    error_message = "Each row_access_policies entry filter_predicate must be non-empty."
  }

  validation {
    condition = alltrue([
      for p in values(var.row_access_policies) :
      length(p.grantees) > 0 && alltrue([
        for g in p.grantees :
        length(trimspace(g)) > 0 && can(regex("^(?:(?:user|group|serviceAccount|domain):[^\\s]+|principal(?:Set)?://[^\\s]+|allAuthenticatedUsers|allUsers)$", g))
      ])
    ])
    error_message = "Each row_access_policies entry must specify at least one valid BigQuery grantee (user:..., group:..., serviceAccount:..., domain:..., principal://..., principalSet://..., allAuthenticatedUsers, or allUsers) with no whitespace."
  }
}

# --- Real-time alerting (Continuous Queries) ---
#
# Off by default. When enable_continuous_queries is set, main.tf provisions the
# otel_alerts sink table, Pub/Sub alert topic, Pub/Sub BigQuery subscription
# into otel_alerts, dedicated service account, least-privilege IAM bindings,
# and Enterprise CONTINUOUS reservation.
# The shipped SQL templates are stateless per-span filters; see
# deploy/continuous-queries/README.md for INSERT INTO and TUMBLE window variants.

variable "enable_continuous_queries" {
  description = "Provision the opt-in Continuous Queries alerting infrastructure: the otel_alerts table, Pub/Sub alert topic, Pub/Sub BigQuery subscription into otel_alerts, service account, IAM bindings, and Enterprise CONTINUOUS slot reservation. Needs the BigQuery Reservation, Cloud Pub/Sub, IAM, and Cloud Resource Manager APIs enabled, and cannot be combined with enable_column_level_security or row_access_policies targeting otel_spans or otel_logs."
  type        = bool
  default     = false
}

variable "continuous_query_slot_capacity" {
  description = "Baseline slot capacity of the BigQuery reservation created for CONTINUOUS jobs when enable_continuous_queries is set (whole multiple of 50 from 0 to 500; 0 is allowed when continuous_query_autoscale_max_slots > 0, and baseline + autoscale max_slots cannot exceed BigQuery's 500-slot CONTINUOUS cap)."
  type        = number
  default     = 100

  validation {
    condition     = var.continuous_query_slot_capacity >= 0 && var.continuous_query_slot_capacity <= 500 && var.continuous_query_slot_capacity % 50 == 0 && floor(var.continuous_query_slot_capacity) == var.continuous_query_slot_capacity
    error_message = "continuous_query_slot_capacity must be a whole multiple of 50 between 0 and 500."
  }
}

variable "continuous_query_autoscale_max_slots" {
  description = "Maximum autoscaling slots added on top of continuous_query_slot_capacity for the CONTINUOUS reservation when enable_continuous_queries is set (0 disables autoscaling, or a whole multiple of 50 up to 500; continuous_query_slot_capacity + continuous_query_autoscale_max_slots cannot exceed 500). Note that an idle running Continuous Query consumes ~1 active slot continuously, which triggers BigQuery Enterprise autoscaling's 50-slot minimum billing increment (50-slot floor while the job is running)."
  type        = number
  default     = 0

  validation {
    condition     = var.continuous_query_autoscale_max_slots >= 0 && var.continuous_query_autoscale_max_slots <= 500 && var.continuous_query_autoscale_max_slots % 50 == 0 && floor(var.continuous_query_autoscale_max_slots) == var.continuous_query_autoscale_max_slots
    error_message = "continuous_query_autoscale_max_slots must be a whole multiple of 50 between 0 and 500."
  }
}

variable "continuous_query_edition" {
  description = "BigQuery edition for the CONTINUOUS reservation when enable_continuous_queries is set: ENTERPRISE or ENTERPRISE_PLUS."
  type        = string
  default     = "ENTERPRISE"

  validation {
    condition     = contains(["ENTERPRISE", "ENTERPRISE_PLUS"], var.continuous_query_edition)
    error_message = "continuous_query_edition must be ENTERPRISE or ENTERPRISE_PLUS."
  }
}

variable "continuous_query_max_turn_input_tokens" {
  description = "Stateless per-span input token threshold rendered into deploy/continuous-queries/token_budget_burn.sql."
  type        = number
  default     = 100000

  validation {
    condition     = var.continuous_query_max_turn_input_tokens > 0 && floor(var.continuous_query_max_turn_input_tokens) == var.continuous_query_max_turn_input_tokens
    error_message = "continuous_query_max_turn_input_tokens must be a positive whole number."
  }
}

variable "continuous_query_max_turn_output_tokens" {
  description = "Stateless per-span output token threshold rendered into deploy/continuous-queries/token_budget_burn.sql."
  type        = number
  default     = 32000

  validation {
    condition     = var.continuous_query_max_turn_output_tokens > 0 && floor(var.continuous_query_max_turn_output_tokens) == var.continuous_query_max_turn_output_tokens
    error_message = "continuous_query_max_turn_output_tokens must be a positive whole number."
  }
}

variable "continuous_query_max_turn_duration_ms" {
  description = "Stateless per-span duration threshold in milliseconds rendered into deploy/continuous-queries/agent_latency_p95.sql."
  type        = number
  default     = 30000

  validation {
    condition     = var.continuous_query_max_turn_duration_ms > 0 && floor(var.continuous_query_max_turn_duration_ms) == var.continuous_query_max_turn_duration_ms
    error_message = "continuous_query_max_turn_duration_ms must be a positive whole number."
  }
}

variable "alerts_deletion_protection" {
  description = "Deletion protection on the otel_alerts table when enable_continuous_queries is set."
  type        = bool
  default     = false
}

variable "alerts_partition_expiration_days" {
  description = "Partition expiration in days for otel_alerts when enable_continuous_queries is set; 0 means no expiration."
  type        = number
  default     = 0

  validation {
    condition     = var.alerts_partition_expiration_days >= 0 && floor(var.alerts_partition_expiration_days) == var.alerts_partition_expiration_days
    error_message = "alerts_partition_expiration_days must be a whole number of days, 0 or more."
  }
}

variable "enable_alerts_dead_letter_topic" {
  description = "When enable_continuous_queries is true, also create a Pub/Sub dead-letter topic and attach dead_letter_policy to the otel_alerts BigQuery subscription so messages that fail schema conversion or delivery are routed to the dead-letter topic instead of being redelivered until retention expires."
  type        = bool
  default     = false
}

variable "alerts_dead_letter_max_delivery_attempts" {
  description = "Maximum delivery attempts before otel_alerts_bq forwards an undeliverable alert message to the dead-letter topic when enable_alerts_dead_letter_topic is true (5 to 100; always validated on plan even when enable_alerts_dead_letter_topic is false)."
  type        = number
  default     = 5

  validation {
    condition     = var.alerts_dead_letter_max_delivery_attempts >= 5 && var.alerts_dead_letter_max_delivery_attempts <= 100 && floor(var.alerts_dead_letter_max_delivery_attempts) == var.alerts_dead_letter_max_delivery_attempts
    error_message = "alerts_dead_letter_max_delivery_attempts must be a whole number from 5 to 100."
  }
}

# --- Looker Studio dashboard template ---
#
# Off by default. When looker_studio_template_report_id is set, outputs.tf
# renders looker_studio_create_url: a Looker Studio Linking API URL that copies
# the published template report and rewrites the project and dataset names in
# its six custom-query data sources to this module's project and dataset. The
# template's queries were built against a sandbox project and dataset, because
# Looker Studio validates a custom query when it is saved; the two
# looker_studio_template_* name variables record those sandbox names so the
# rewrite can find them. See dashboards/looker_studio/README.md.

variable "looker_studio_template_report_id" {
  description = "ID of the published Looker Studio template report that the looker_studio_create_url output copies: the value after /reporting/ in the template report's URL. Leave empty (the default) to skip the output. See dashboards/looker_studio/README.md for how to publish the template."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]*$", var.looker_studio_template_report_id))
    error_message = "looker_studio_template_report_id must be empty or contain only letters, digits, underscores, and hyphens: the ID from the template report's URL, not the whole URL."
  }
}

variable "looker_studio_template_project_id" {
  description = "Project ID that the published Looker Studio template report's custom queries name: the sandbox project the template was built against. The looker_studio_create_url output replaces it with project_id. Required when looker_studio_template_report_id is set. See dashboards/looker_studio/README.md."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[A-Za-z0-9_.:-]*$", var.looker_studio_template_project_id))
    error_message = "looker_studio_template_project_id may contain only letters, digits, underscores, periods, colons, and hyphens."
  }
}

variable "looker_studio_template_dataset_id" {
  description = "Dataset ID that the published Looker Studio template report's custom queries name: the sandbox dataset the template was built against. The looker_studio_create_url output replaces it with the module's dataset. Required when looker_studio_template_report_id is set. See dashboards/looker_studio/README.md."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[A-Za-z0-9_]*$", var.looker_studio_template_dataset_id))
    error_message = "looker_studio_template_dataset_id may contain only letters, digits, and underscores."
  }
}

# --- Cloud Monitoring alerts and dashboard ---
#
# Off by default. monitoring.tf creates Cloud Monitoring PromQL alert policies
# only when enable_cloud_monitoring_alerts is true, and a Cloud Monitoring
# dashboard only when enable_cloud_monitoring_dashboard is true. Both evaluate
# Managed Service for Prometheus (GMP)-scraped Collector self-telemetry.

variable "enable_cloud_monitoring_alerts" {
  description = "Provision five opt-in Cloud Monitoring PromQL alert policies for BigQuery exporter health (sending queue saturation, unquarantined row rejections, quarantine write failures, stream retirement churn, and quota_exhausted retries) on Managed Service for Prometheus (GMP)-scraped Collector metrics. Needs the Cloud Monitoring API (monitoring.googleapis.com) enabled."
  type        = bool
  default     = false
  nullable    = false
}

variable "enable_cloud_monitoring_dashboard" {
  description = "Provision an opt-in Cloud Monitoring dashboard visualizing Managed Service for Prometheus (GMP)-scraped BigQuery exporter delivery, quarantine, sending queue, append latency, retry, and stream lifecycle metrics. Needs the Cloud Monitoring API (monitoring.googleapis.com) enabled."
  type        = bool
  default     = false
  nullable    = false
}

variable "monitoring_notification_channels" {
  description = "Cloud Monitoring notification channel resource names (projects/<project>/notificationChannels/<channel_id>) attached to the opt-in alert policies when enable_cloud_monitoring_alerts is true."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition = alltrue([
      for ch in var.monitoring_notification_channels :
      can(regex("^projects/[^/\\s]+/notificationChannels/[^/\\s]+$", ch))
    ])
    error_message = "Each monitoring_notification_channels entry must match projects/<project>/notificationChannels/<channel_id> with no whitespace."
  }

  validation {
    condition     = length(distinct(var.monitoring_notification_channels)) == length(var.monitoring_notification_channels)
    error_message = "monitoring_notification_channels must not contain duplicate channel IDs."
  }
}

# --- BigQuery Property Graph DDL (GQL) ---
#
# Off by default. property_graph.tf renders the CREATE OR REPLACE PROPERTY GRAPH
# DDL and sample multi-hop GRAPH_TABLE(...) GQL queries targeting the Dataform
# marts dataset (v_graph_agent_nodes and v_graph_invocation_edges) with zero
# Terraform resources created or modified when enable_property_graph_ddl is false.

variable "enable_property_graph_ddl" {
  description = "Render opt-in BigQuery Property Graph DDL (otel_agent_trajectory_graph) and sample multi-hop GRAPH_TABLE(...) GQL query templates via outputs. Creates zero Terraform resources; default false produces null outputs and zero plan diff."
  type        = bool
  default     = false
  nullable    = false
}

variable "property_graph_marts_dataset_id" {
  description = "BigQuery dataset ID hosting the Dataform marts and opt-in property graph views (v_graph_agent_nodes, v_graph_invocation_edges) referenced by the rendered property_graph_ddl and property_graph_sample_queries outputs."
  type        = string
  default     = "otel_marts"
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z0-9_]+$", var.property_graph_marts_dataset_id))
    error_message = "property_graph_marts_dataset_id must be a non-empty BigQuery dataset ID containing only letters, digits, and underscores."
  }
}
