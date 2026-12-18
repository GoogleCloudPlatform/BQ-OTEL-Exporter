# Plans and applies dataset billing/time-travel, Enterprise reservation
# autoscaling, and table layout, partition-limit check, deletion protection,
# and per-signal search-index toggles with a mocked google provider, so it
# needs no credentials and makes no API calls.

mock_provider "google" {
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }

  mock_resource "google_service_account" {
    defaults = {
      email = "otel-collector-cq@test-project.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_bigquery_job" {
    defaults = {
      status = [{ state = "DONE", error_result = [], errors = [] }]
    }
  }
}

variables {
  project_id                      = "test-project"
  spans_partition_expiration_days = 90
}

# --- Dataset storage billing model & time-travel retention ---

run "dataset_billing_and_time_travel_defaults" {
  command = plan

  assert {
    condition = (
      var.storage_billing_model == null &&
      var.max_time_travel_hours == null &&
      google_bigquery_dataset.otel.dataset_id == "otel"
    )
    error_message = "storage_billing_model and max_time_travel_hours must default to null so upgrades preserve out-of-band dataset settings."
  }
}

run "dataset_billing_logical_and_168h_explicit" {
  command = plan

  variables {
    storage_billing_model = "LOGICAL"
    max_time_travel_hours = 168
  }

  assert {
    condition = (
      google_bigquery_dataset.otel.storage_billing_model == "LOGICAL" &&
      google_bigquery_dataset.otel.max_time_travel_hours == "168"
    )
    error_message = "otel dataset must wire explicit LOGICAL storage_billing_model and 168h max_time_travel_hours."
  }
}

run "dataset_billing_physical_and_48h_opt_in" {
  command = plan

  variables {
    storage_billing_model = "PHYSICAL"
    max_time_travel_hours = 48
  }

  assert {
    condition = (
      google_bigquery_dataset.otel.storage_billing_model == "PHYSICAL" &&
      google_bigquery_dataset.otel.max_time_travel_hours == "48"
    )
    error_message = "otel dataset must wire opt-in PHYSICAL storage_billing_model and 48h max_time_travel_hours."
  }
}

run "dataset_time_travel_96h_multiple_of_24_accepted" {
  command = plan

  variables {
    max_time_travel_hours = 96
  }

  assert {
    condition     = google_bigquery_dataset.otel.max_time_travel_hours == "96"
    error_message = "otel dataset must accept multiples of 24 hours such as 96."
  }
}

run "dataset_billing_invalid_rejected" {
  command = plan

  variables {
    storage_billing_model = "INVALID"
  }

  expect_failures = [var.storage_billing_model]
}

run "dataset_time_travel_below_min_rejected" {
  command = plan

  variables {
    max_time_travel_hours = 47
  }

  expect_failures = [var.max_time_travel_hours]
}

run "dataset_time_travel_above_max_rejected" {
  command = plan

  variables {
    max_time_travel_hours = 169
  }

  expect_failures = [var.max_time_travel_hours]
}

run "dataset_time_travel_non_multiple_of_24_60_rejected" {
  command = plan

  variables {
    max_time_travel_hours = 60
  }

  expect_failures = [var.max_time_travel_hours]
}

run "dataset_time_travel_non_multiple_of_24_100_rejected" {
  command = plan

  variables {
    max_time_travel_hours = 100
  }

  expect_failures = [var.max_time_travel_hours]
}

run "dataset_time_travel_fractional_rejected" {
  command = plan

  variables {
    max_time_travel_hours = 48.5
  }

  expect_failures = [var.max_time_travel_hours]
}

# --- Enterprise reservation autoscale ---

run "reservations_default_fixed_baseline_no_autoscale" {
  command = plan

  variables {
    enable_continuous_queries     = true
    enable_background_reservation = true
  }

  assert {
    condition = (
      google_bigquery_reservation.continuous_queries[0].slot_capacity == 100 &&
      length(google_bigquery_reservation.continuous_queries[0].autoscale) == 0 &&
      google_bigquery_reservation.background_indexing[0].slot_capacity == 50 &&
      length(google_bigquery_reservation.background_indexing[0].autoscale) == 0
    )
    error_message = "Reservations must default to fixed baselines (100 CQ / 50 BACKGROUND) with no autoscale block."
  }
}

run "reservations_zero_baseline_with_autoscale" {
  command = plan

  variables {
    enable_continuous_queries                  = true
    continuous_query_slot_capacity             = 0
    continuous_query_autoscale_max_slots       = 100
    enable_background_reservation              = true
    background_reservation_slots               = 0
    background_reservation_autoscale_max_slots = 100
  }

  assert {
    condition = (
      google_bigquery_reservation.continuous_queries[0].slot_capacity == 0 &&
      length(google_bigquery_reservation.continuous_queries[0].autoscale) == 1 &&
      google_bigquery_reservation.continuous_queries[0].autoscale[0].max_slots == 100 &&
      google_bigquery_reservation.background_indexing[0].slot_capacity == 0 &&
      length(google_bigquery_reservation.background_indexing[0].autoscale) == 1 &&
      google_bigquery_reservation.background_indexing[0].autoscale[0].max_slots == 100
    )
    error_message = "Reservations must support 0-baseline autoscaling when paired with positive autoscale_max_slots."
  }
}

run "cq_zero_baseline_and_zero_autoscale_rejected" {
  command = plan

  variables {
    enable_continuous_queries            = true
    continuous_query_slot_capacity       = 0
    continuous_query_autoscale_max_slots = 0
  }

  expect_failures = [google_bigquery_reservation.continuous_queries]
}

run "bg_zero_baseline_and_zero_autoscale_rejected" {
  command = plan

  variables {
    enable_background_reservation              = true
    background_reservation_slots               = 0
    background_reservation_autoscale_max_slots = 0
  }

  expect_failures = [google_bigquery_reservation.background_indexing]
}

run "cq_baseline_plus_autoscale_at_500_boundary_passes" {
  command = plan

  variables {
    enable_continuous_queries            = true
    continuous_query_slot_capacity       = 250
    continuous_query_autoscale_max_slots = 250
  }

  assert {
    condition = (
      google_bigquery_reservation.continuous_queries[0].slot_capacity == 250 &&
      length(google_bigquery_reservation.continuous_queries[0].autoscale) == 1 &&
      google_bigquery_reservation.continuous_queries[0].autoscale[0].max_slots == 250
    )
    error_message = "CONTINUOUS reservation must accept slot_capacity + autoscale_max_slots == 500."
  }
}

run "cq_baseline_plus_autoscale_above_500_rejected" {
  command = plan

  variables {
    enable_continuous_queries            = true
    continuous_query_slot_capacity       = 300
    continuous_query_autoscale_max_slots = 250
  }

  expect_failures = [google_bigquery_reservation.continuous_queries]
}

run "cq_autoscale_non_multiple_of_50_rejected" {
  command = plan

  variables {
    continuous_query_autoscale_max_slots = 75
  }

  expect_failures = [var.continuous_query_autoscale_max_slots]
}

run "bg_slots_non_multiple_of_50_rejected" {
  command = plan

  variables {
    background_reservation_slots = 25
  }

  expect_failures = [var.background_reservation_slots]
}

run "bg_slots_negative_rejected" {
  command = plan

  variables {
    background_reservation_slots = -50
  }

  expect_failures = [var.background_reservation_slots]
}

run "bg_autoscale_non_multiple_of_50_rejected" {
  command = plan

  variables {
    background_reservation_autoscale_max_slots = 75
  }

  expect_failures = [var.background_reservation_autoscale_max_slots]
}

# --- Partition granularity, hourly partition limit check, and deletion protection ---

run "spans_hourly_416_days_boundary_passes" {
  command = plan

  variables {
    spans_partition_type            = "HOUR"
    spans_partition_expiration_days = 416
  }

  assert {
    condition     = google_bigquery_table.otel_spans.time_partitioning[0].type == "HOUR"
    error_message = "otel_spans must support HOUR partitioning with 416-day expiration without triggering hourly_partition_limit."
  }
}

run "spans_day_unbounded_passes" {
  command = plan

  variables {
    spans_partition_type            = "DAY"
    spans_partition_expiration_days = 0
  }

  assert {
    condition     = google_bigquery_table.otel_spans.time_partitioning[0].type == "DAY"
    error_message = "otel_spans must support DAY partitioning with unbounded retention without triggering hourly_partition_limit."
  }
}

run "spans_partition_type_invalid_rejected" {
  command = plan

  variables {
    spans_partition_type = "MONTH"
  }

  expect_failures = [var.spans_partition_type]
}

run "spans_hourly_unbounded_warns" {
  command = plan

  variables {
    spans_partition_type            = "HOUR"
    spans_partition_expiration_days = 0
  }

  expect_failures = [check.hourly_partition_limit]
}

run "spans_hourly_417_days_warns" {
  command = plan

  variables {
    spans_partition_type            = "HOUR"
    spans_partition_expiration_days = 417
  }

  expect_failures = [check.hourly_partition_limit]
}

run "logs_hourly_unbounded_warns" {
  command = plan

  variables {
    logs_partition_type            = "HOUR"
    logs_partition_expiration_days = 0
  }

  expect_failures = [check.hourly_partition_limit]
}

run "logs_hourly_417_days_warns" {
  command = plan

  variables {
    logs_partition_type            = "HOUR"
    logs_partition_expiration_days = 417
  }

  expect_failures = [check.hourly_partition_limit]
}

run "logs_hourly_416_days_passes" {
  command = plan

  variables {
    logs_partition_type            = "HOUR"
    logs_partition_expiration_days = 416
  }

  assert {
    condition     = google_bigquery_table.otel_logs.time_partitioning[0].type == "HOUR"
    error_message = "otel_logs must support HOUR partitioning with 416-day expiration without triggering hourly_partition_limit."
  }
}

run "table_deletion_protection_default_true" {
  command = plan

  assert {
    condition = (
      google_bigquery_table.otel_spans.deletion_protection == true &&
      google_bigquery_table.otel_logs.deletion_protection == true &&
      google_bigquery_table.otel_metrics.deletion_protection == true &&
      google_bigquery_table.otel_quarantine.deletion_protection == true
    )
    error_message = "Base OTel tables must default deletion_protection to true."
  }
}

run "table_deletion_protection_false_override" {
  command = plan

  variables {
    table_deletion_protection = false
  }

  assert {
    condition = (
      google_bigquery_table.otel_spans.deletion_protection == false &&
      google_bigquery_table.otel_logs.deletion_protection == false &&
      google_bigquery_table.otel_metrics.deletion_protection == false &&
      google_bigquery_table.otel_quarantine.deletion_protection == false
    )
    error_message = "Setting table_deletion_protection = false must disable deletion_protection on all 4 base tables."
  }
}

# --- Per-signal search-index toggles and allowlists ---

run "search_indexes_default_metrics_off_plan" {
  command = plan

  variables {
    enable_search_indexes = true
  }

  assert {
    condition = (
      length(google_bigquery_job.otel_spans_search_index) == 1 &&
      length(google_bigquery_job.otel_logs_search_index) == 1 &&
      length(google_bigquery_job.otel_metrics_search_index) == 0 &&
      length(terraform_data.search_index_table) == 2 &&
      length(terraform_data.search_index_job_wait) == 2 &&
      length(data.google_client_config.search_index_job_wait) == 1 &&
      contains(keys(output.search_index_ddl), "spans") &&
      contains(keys(output.search_index_ddl), "logs") &&
      !contains(keys(output.search_index_ddl), "metrics")
    )
    error_message = "With enable_search_indexes = true and default per-signal toggles, only spans and logs search index jobs may be planned."
  }
}

run "search_indexes_all_per_signal_toggles_off_plan" {
  command = plan

  variables {
    enable_search_indexes       = true
    enable_spans_search_index   = false
    enable_logs_search_index    = false
    enable_metrics_search_index = false
  }

  assert {
    condition = (
      length(google_bigquery_job.otel_spans_search_index) == 0 &&
      length(google_bigquery_job.otel_logs_search_index) == 0 &&
      length(google_bigquery_job.otel_metrics_search_index) == 0 &&
      length(terraform_data.search_index_table) == 0 &&
      length(terraform_data.search_index_job_wait) == 0 &&
      length(data.google_client_config.search_index_job_wait) == 0 &&
      output.search_index_job_ids == null &&
      output.search_index_ddl == null
    )
    error_message = "When all per-signal search index toggles are false, no jobs, waits, tokens, or outputs may be created."
  }
}

run "spans_and_metrics_custom_search_index_ddl" {
  command = plan

  variables {
    enable_search_indexes         = true
    enable_metrics_search_index   = true
    spans_search_index_columns    = ["trace_id", "span_id", "attributes"]
    spans_search_index_analyzer   = "LOG_ANALYZER"
    metrics_search_index_columns  = ["service_name", "metric_name"]
    metrics_search_index_analyzer = "PATTERN_ANALYZER"
  }

  assert {
    condition = (
      strcontains(output.search_index_ddl.spans, "CREATE SEARCH INDEX IF NOT EXISTS `otel_spans_search_idx`\nON `test-project.otel.otel_spans` (trace_id, span_id, attributes) OPTIONS (analyzer = 'LOG_ANALYZER');") &&
      strcontains(output.search_index_ddl.metrics, "CREATE SEARCH INDEX IF NOT EXISTS `otel_metrics_search_idx`\nON `test-project.otel.otel_metrics` (service_name, metric_name) OPTIONS (analyzer = 'PATTERN_ANALYZER');")
    )
    error_message = "Custom spans and metrics search index columns and analyzers must render into search_index_ddl."
  }
}

run "spans_and_logs_all_columns_search_index_ddl" {
  command = plan

  variables {
    enable_search_indexes      = true
    spans_search_index_columns = ["ALL COLUMNS"]
    logs_search_index_columns  = ["ALL COLUMNS"]
  }

  assert {
    condition = (
      strcontains(output.search_index_ddl.spans, "CREATE SEARCH INDEX IF NOT EXISTS `otel_spans_search_idx`\nON `test-project.otel.otel_spans` (ALL COLUMNS) OPTIONS (analyzer = 'NO_OP_ANALYZER');") &&
      strcontains(output.search_index_ddl.logs, "CREATE SEARCH INDEX IF NOT EXISTS `otel_logs_search_idx`\nON `test-project.otel.otel_logs` (ALL COLUMNS) OPTIONS (analyzer = 'NO_OP_ANALYZER');")
    )
    error_message = "ALL COLUMNS must be accepted and rendered without quotes for spans and logs search indexes."
  }
}

run "spans_search_index_empty_list_rejected" {
  command = plan

  variables {
    spans_search_index_columns = []
  }

  expect_failures = [var.spans_search_index_columns]
}

run "logs_search_index_empty_list_rejected" {
  command = plan

  variables {
    logs_search_index_columns = []
  }

  expect_failures = [var.logs_search_index_columns]
}

run "metrics_search_index_empty_list_rejected" {
  command = plan

  variables {
    metrics_search_index_columns = []
  }

  expect_failures = [var.metrics_search_index_columns]
}

run "spans_search_index_invalid_column_rejected" {
  command = plan

  variables {
    spans_search_index_columns = ["start_time"]
  }

  expect_failures = [var.spans_search_index_columns]
}

run "metrics_search_index_invalid_column_rejected" {
  command = plan

  variables {
    metrics_search_index_columns = ["value_double"]
  }

  expect_failures = [var.metrics_search_index_columns]
}

run "spans_search_index_invalid_analyzer_rejected" {
  command = plan

  variables {
    spans_search_index_analyzer = "INVALID"
  }

  expect_failures = [var.spans_search_index_analyzer]
}

run "metrics_search_index_invalid_analyzer_rejected" {
  command = plan

  variables {
    metrics_search_index_analyzer = "INVALID"
  }

  expect_failures = [var.metrics_search_index_analyzer]
}

run "search_indexes_default_metrics_off_apply" {
  variables {
    enable_search_indexes = true
  }

  assert {
    condition = (
      length(keys(output.search_index_job_ids)) == 2 &&
      startswith(output.search_index_job_ids.spans, "otel_search_idx_spans_") &&
      startswith(output.search_index_job_ids.logs, "otel_search_idx_logs_") &&
      !contains(keys(output.search_index_job_ids), "metrics")
    )
    error_message = "Applying with default per-signal search index toggles must emit spans and logs job IDs without metrics."
  }
}

# Verifies the opt-in configuration that existing enable_search_indexes = true
# users set on upgrade to keep the metrics search index job and outputs intact.
run "search_indexes_upgrade_preserve_metrics_apply" {
  variables {
    enable_search_indexes       = true
    enable_metrics_search_index = true
  }

  assert {
    condition = (
      length(google_bigquery_job.otel_metrics_search_index) == 1 &&
      contains(keys(output.search_index_ddl), "metrics") &&
      strcontains(output.search_index_ddl.metrics, "CREATE SEARCH INDEX IF NOT EXISTS `otel_metrics_trace_lookup_idx`\nON `test-project.otel.otel_metrics` (ALL COLUMNS) OPTIONS (analyzer = 'NO_OP_ANALYZER');") &&
      length(keys(output.search_index_job_ids)) == 3 &&
      startswith(output.search_index_job_ids.metrics, "otel_search_idx_metrics_")
    )
    error_message = "Upgrading enable_search_indexes = true with enable_metrics_search_index = true must preserve the metrics search index job, DDL, and job ID output."
  }
}
