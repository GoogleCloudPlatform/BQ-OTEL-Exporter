output "dataset_id" {
  description = "The BigQuery dataset ID"
  value       = google_bigquery_dataset.otel.dataset_id
}

output "spans_table_id" {
  description = "Fully-qualified spans table ID"
  value       = google_bigquery_table.otel_spans.id
}

output "logs_table_id" {
  description = "Fully-qualified logs table ID"
  value       = google_bigquery_table.otel_logs.id
}

output "metrics_table_id" {
  description = "Fully-qualified metrics table ID"
  value       = google_bigquery_table.otel_metrics.id
}

output "quarantine_table_id" {
  description = "Fully-qualified quarantine table ID"
  value       = google_bigquery_table.otel_quarantine.id
}

output "v_gen_ai_metrics_table_id" {
  description = "Fully-qualified v_gen_ai_metrics view ID"
  value       = google_bigquery_table.v_gen_ai_metrics.id
}

output "v_gen_ai_metric_exemplars_table_id" {
  description = "Fully-qualified v_gen_ai_metric_exemplars view ID, or null when require_partition_filter is set without allow_unprunable_views"
  value       = one(google_bigquery_table.v_gen_ai_metric_exemplars[*].id)
}

output "v_gen_ai_agent_trajectory_table_id" {
  description = "Fully-qualified v_gen_ai_agent_trajectory view ID, or null when require_partition_filter is set without allow_unprunable_views"
  value       = one(google_bigquery_table.v_gen_ai_agent_trajectory[*].id)
}

output "v_mcp_spans_table_id" {
  description = "Fully-qualified v_mcp_spans view ID"
  value       = google_bigquery_table.v_mcp_spans.id
}

output "v_mcp_tool_usage_table_id" {
  description = "Fully-qualified v_mcp_tool_usage view ID"
  value       = google_bigquery_table.v_mcp_tool_usage.id
}

output "v_service_spans_table_id" {
  description = "Fully-qualified v_service_spans view ID"
  value       = google_bigquery_table.v_service_spans.id
}

output "v_http_requests_table_id" {
  description = "Fully-qualified v_http_requests view ID"
  value       = google_bigquery_table.v_http_requests.id
}

output "v_error_summary_table_id" {
  description = "Fully-qualified v_error_summary view ID"
  value       = google_bigquery_table.v_error_summary.id
}

output "service_account_email" {
  description = "Service account email for the collector"
  value       = google_service_account.otel_collector.email
}

output "iam_role_id" {
  description = "Custom IAM role granted to the collector on the dataset: metadata reads and row appends"
  value       = google_project_iam_custom_role.otel_collector_writer.id
}

output "provisioner_role_id" {
  description = "Custom IAM role granting auto_create table, view, and search index permissions on the dataset, or null unless grant_auto_create is set"
  value       = var.grant_auto_create ? google_project_iam_custom_role.otel_collector_provisioner[0].id : null
}

output "offload_bucket_iam" {
  description = "Whether GCS offload bucket IAM was granted (objectCreator + objectViewer)"
  value       = var.offload_bucket != ""
}

output "offload_bucket_name" {
  description = "GCS offload bucket name (managed when create_offload_bucket is true, or existing offload_bucket when set), or null when offload_bucket is empty"
  value       = var.offload_bucket != "" ? local.offload_bucket_name : null
}

output "offload_bucket_url" {
  description = "GCS URL (gs://<bucket>) of the Terraform-managed offload bucket, or null unless create_offload_bucket is true"
  value       = var.create_offload_bucket ? google_storage_bucket.offload[0].url : null
}

output "kms_key_name" {
  description = "Cloud KMS key used for CMEK encryption, or empty string when CMEK is not configured"
  value       = var.kms_key_name
}

output "policy_tag_id" {
  description = "Resource name of the policy tag attached to the sensitive STRING columns, or null unless enable_column_level_security is set"
  value       = var.enable_column_level_security ? google_data_catalog_policy_tag.sensitive_payload[0].id : null
}

output "data_policy_id" {
  description = "Resource name of the data masking policy on the policy tag, or null unless enable_column_level_security is set"
  value       = var.enable_column_level_security ? google_bigquery_datapolicy_data_policy.sensitive_payload_mask[0].name : null
}

output "row_access_policy_ids" {
  description = "Map of row_access_policies keys to their BigQuery row access policy resource IDs, or null when row_access_policies is empty"
  value = length(var.row_access_policies) > 0 ? {
    for k, policy in google_bigquery_row_access_policy.tenant :
    k => policy.id
  } : null
}

output "otel_alerts_table_id" {
  description = "Fully-qualified otel_alerts table ID, or null unless enable_continuous_queries is set"
  value       = var.enable_continuous_queries ? google_bigquery_table.otel_alerts[0].id : null
}

output "otel_alerts_pubsub_topic_id" {
  description = "Fully-qualified Pub/Sub alert topic ID, or null unless enable_continuous_queries is set"
  value       = var.enable_continuous_queries ? google_pubsub_topic.otel_alerts[0].id : null
}

output "otel_alerts_pubsub_subscription_id" {
  description = "Fully-qualified Pub/Sub BigQuery subscription ID streaming alerts into otel_alerts, or null unless enable_continuous_queries is set"
  value       = var.enable_continuous_queries ? google_pubsub_subscription.otel_alerts_bq[0].id : null
}

output "otel_alerts_dead_letter_pubsub_topic_id" {
  description = "Fully-qualified Pub/Sub dead-letter topic ID for otel_alerts_bq schema or delivery failures, or null unless enable_continuous_queries and enable_alerts_dead_letter_topic are set"
  value       = var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? google_pubsub_topic.otel_alerts_dlq[0].id : null
}

output "otel_alerts_dead_letter_pubsub_subscription_id" {
  description = "Fully-qualified Pub/Sub pull subscription ID retaining dead-lettered alert messages, or null unless enable_continuous_queries and enable_alerts_dead_letter_topic are set"
  value       = var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? google_pubsub_subscription.otel_alerts_dlq[0].id : null
}

output "continuous_queries_service_account_email" {
  description = "Service account email for BigQuery Continuous Queries, or null unless enable_continuous_queries is set"
  value       = var.enable_continuous_queries ? google_service_account.continuous_queries[0].email : null
}

output "continuous_queries_rendered_sql" {
  description = "Rendered BigQuery Continuous Query SQL templates keyed by template name, or null unless enable_continuous_queries is set"
  value = var.enable_continuous_queries ? {
    for name in ["tool_error_rate_alert", "token_budget_burn", "agent_latency_p95"] :
    name => templatefile("${path.module}/../continuous-queries/${name}.sql", {
      project_id             = var.project_id
      dataset_id             = google_bigquery_dataset.otel.dataset_id
      spans_table            = google_bigquery_table.otel_spans.table_id
      pubsub_topic           = google_pubsub_topic.otel_alerts[0].name
      max_turn_input_tokens  = var.continuous_query_max_turn_input_tokens
      max_turn_output_tokens = var.continuous_query_max_turn_output_tokens
      max_turn_duration_ms   = var.continuous_query_max_turn_duration_ms
    })
  } : null
}

output "continuous_queries_bq_cli_commands" {
  description = "Ready-to-run bq query CLI commands (piping SQL on stdin) for each Continuous Query template, or null unless enable_continuous_queries is set"
  value = var.enable_continuous_queries ? {
    for name in ["tool_error_rate_alert", "token_budget_burn", "agent_latency_p95"] :
    name => format(
      "terraform -chdir=deploy/terraform output -json continuous_queries_rendered_sql | jq -r '.%s' | bq query --project_id=%s --location=%s --use_legacy_sql=false --continuous=true --connection_property=service_account=%s",
      name,
      var.project_id,
      var.location,
      google_service_account.continuous_queries[0].email,
    )
  } : null
}

# --- Looker Studio 1-click report creation ---
#
# The template report (dashboards/looker_studio/README.md) has six BigQuery
# custom-query data sources with the Linking API aliases ds0 to ds5. Each one
# runs a query from dashboards/looker_studio/queries/. Looker Studio validates a
# custom query when it is saved, so the template cannot hold the YOUR_PROJECT_ID
# and YOUR_DATASET_ID placeholders that the files in the repository use: its
# queries name a sandbox project and dataset instead, which
# looker_studio_template_project_id and looker_studio_template_dataset_id record.
#
# The URL rewrites those sandbox names with sqlReplace for every data source
# whose tables and views this deployment can serve. Two are left out: ds3 and
# ds5 read the trajectory and exemplar views, which the module creates under
# require_partition_filter only with allow_unprunable_views and which BigQuery
# then rejects every query over, so they are bound only while the filter is off;
# and ds4 reads otel_alerts, which exists only with enable_continuous_queries.
# A data source that is left out keeps the template's query, which names the
# sandbox and fails with an access or "not found" error instead of showing
# another project's data. Each replacement pattern is anchored to
# "<project>.<dataset>." or "project=<project>" so that a short sandbox name
# cannot match part of another identifier.

locals {
  looker_studio_data_source_tables = {
    ds0 = [google_bigquery_table.v_gen_ai_model_costs.table_id]
    ds1 = [google_bigquery_table.v_gen_ai_sessions.table_id]
    ds2 = [google_bigquery_table.v_mcp_tool_usage.table_id, google_bigquery_table.v_gen_ai_tool_usage.table_id]
    ds3 = [var.require_partition_filter ? null : one(google_bigquery_table.v_gen_ai_agent_trajectory[*].table_id)]
    ds4 = [one(google_bigquery_table.otel_alerts[*].table_id)]
    ds5 = [var.require_partition_filter ? null : one(google_bigquery_table.v_gen_ai_metric_exemplars[*].table_id)]
  }

  looker_studio_bound_data_sources = [
    for alias, table_ids in local.looker_studio_data_source_tables : alias
    if alltrue([for table_id in table_ids : table_id != null])
  ]

  # sqlReplace takes comma-separated pattern,replacement pairs, so each piece is
  # URL-encoded on its own and the commas between them stay literal.
  looker_studio_sql_replace = join(",", [
    for piece in [
      "${var.looker_studio_template_project_id}.${var.looker_studio_template_dataset_id}.",
      "${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.",
      "project=${var.looker_studio_template_project_id}",
      "project=${var.project_id}",
    ] : urlencode(piece)
  ])

  looker_studio_data_source_params = [
    for alias in local.looker_studio_bound_data_sources : join("&", [
      "ds.${alias}.sqlReplace=${local.looker_studio_sql_replace}",
      "ds.${alias}.billingProjectId=${urlencode(var.project_id)}",
      "ds.${alias}.keepDatasourceName=true",
      "ds.${alias}.refreshFields=false",
    ])
  ]
}

output "looker_studio_create_url" {
  description = "Looker Studio Linking API URL that copies the template report named by looker_studio_template_report_id and points its data sources at this project and dataset, or null when that variable is empty. Open it while signed in as the user who will own the copy. Data sources this deployment cannot serve (the trajectory and exemplar pages under require_partition_filter, the alerts page without enable_continuous_queries) are left bound to the template; see dashboards/looker_studio/README.md."
  value = var.looker_studio_template_report_id != "" ? format(
    "https://lookerstudio.google.com/reporting/create?c.reportId=%s&r.reportName=%s&%s",
    urlencode(var.looker_studio_template_report_id),
    urlencode("GenAI observability ${google_bigquery_dataset.otel.dataset_id}"),
    join("&", local.looker_studio_data_source_params),
  ) : null

  precondition {
    condition = (
      var.looker_studio_template_report_id == "" ||
      (var.looker_studio_template_project_id != "" && var.looker_studio_template_dataset_id != "")
    )
    error_message = "Set looker_studio_template_project_id and looker_studio_template_dataset_id to the sandbox project and dataset that the template report's custom queries name whenever looker_studio_template_report_id is set; without them the URL cannot find the names to replace. See dashboards/looker_studio/README.md."
  }
}

output "search_index_ddl" {
  description = "Create-only BigQuery search index DDL statements for the enabled signal tables, which the search index jobs run only on a table without a search index, or null when no search index is enabled"
  value = anytrue(values(local.effective_search_indexes)) ? {
    for signal, enabled in local.effective_search_indexes :
    signal => local.search_index_ddl[signal]
    if enabled
  } : null
}

output "search_index_job_ids" {
  description = "IDs of the BigQuery jobs that ran the search index scripts for the enabled signal tables, to look them up in BigQuery job history, or null when no search index is enabled"
  value = anytrue(values(local.effective_search_indexes)) ? {
    for signal, job in local.search_index_jobs :
    signal => job.job_id
  } : null
}

output "background_reservation_id" {
  description = "BigQuery BACKGROUND reservation resource ID for search index maintenance, or null unless enable_background_reservation is true"
  value       = var.enable_background_reservation ? google_bigquery_reservation.background_indexing[0].id : null
}

output "cloud_monitoring_alert_policy_ids" {
  description = "Map of Cloud Monitoring alert policy keys to their resource IDs, or null unless enable_cloud_monitoring_alerts is true"
  value = var.enable_cloud_monitoring_alerts ? {
    for k, policy in google_monitoring_alert_policy.exporter :
    k => policy.id
  } : null
}

output "cloud_monitoring_dashboard_id" {
  description = "Cloud Monitoring dashboard resource ID for BigQuery exporter self-telemetry, or null unless enable_cloud_monitoring_dashboard is true"
  value       = var.enable_cloud_monitoring_dashboard ? google_monitoring_dashboard.exporter[0].id : null
}

output "property_graph_ddl" {
  description = "Rendered BigQuery CREATE OR REPLACE PROPERTY GRAPH DDL for otel_agent_trajectory_graph, or null unless enable_property_graph_ddl is true"
  value       = var.enable_property_graph_ddl ? local.property_graph_ddl : null
}

output "property_graph_sample_queries" {
  description = "Sample multi-hop BigQuery GQL GRAPH_TABLE(...) queries against otel_agent_trajectory_graph keyed by scenario, or null unless enable_property_graph_ddl is true"
  value       = var.enable_property_graph_ddl ? local.property_graph_sample_queries : null
}
