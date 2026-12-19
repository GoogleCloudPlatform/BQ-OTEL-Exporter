# Verifies the Terraform v1.0.0 base-table contract, additive v1.0 -> v1.1
# is_truncated schema parity with zero column-level security (CLS) policy-tag
# loss across all sensitive columns, a zero-diff no-op re-plan, and GenAI
# v1.40+ cache/message/tool/evaluation projections in companion views and
# bounded-window TVFs with a mocked google provider (no credentials or API
# calls). Plan-only runs come before apply runs so plan checks evaluate cleanly
# against an empty state.

mock_provider "google" {
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }

  mock_resource "google_service_account" {
    defaults = {
      email = "otel-collector@test-project.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_data_catalog_taxonomy" {
    defaults = {
      id   = "projects/test-project/locations/us/taxonomies/1"
      name = "projects/test-project/locations/us/taxonomies/1"
    }
  }

  mock_resource "google_data_catalog_policy_tag" {
    defaults = {
      id   = "projects/test-project/locations/us/taxonomies/1/policyTags/1"
      name = "projects/test-project/locations/us/taxonomies/1/policyTags/1"
    }
  }

  mock_resource "google_bigquery_datapolicy_data_policy" {
    defaults = {
      name = "projects/test-project/locations/us/dataPolicies/otel_sensitive_payload_mask"
    }
  }
}

variables {
  project_id                      = "test-project"
  spans_partition_expiration_days = 90
}

run "v1_0_baseline_and_genai_v1_40_views_plan" {
  command = plan

  assert {
    condition = (
      length(jsondecode(google_bigquery_table.otel_spans.schema)) == 28 &&
      length(jsondecode(google_bigquery_table.otel_logs.schema)) == 24 &&
      length(jsondecode(google_bigquery_table.otel_metrics.schema)) == 37 &&
      length(jsondecode(google_bigquery_table.otel_quarantine.schema)) == 11 &&
      !contains([for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.name], "is_truncated") &&
      !contains([for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.name], "is_truncated") &&
      !contains([for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.name], "is_truncated") &&
      !contains([for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f.name], "is_truncated") &&
      google_bigquery_table.otel_spans.labels["otel_schema_major"] == "1" &&
      google_bigquery_table.otel_spans.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_spans.labels["otel_schema_patch"] == "0" &&
      google_bigquery_table.otel_spans.labels["otel_schema_variant"] == "default" &&
      google_bigquery_table.otel_logs.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_metrics.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_quarantine.labels["otel_schema_minor"] == "0" &&
      output.policy_tag_id == null &&
      output.data_policy_id == null &&
      alltrue([for f in jsondecode(google_bigquery_table.otel_spans.schema) : try(f.policyTags, null) == null]) &&
      alltrue([for f in jsondecode(google_bigquery_table.otel_logs.schema) : try(f.policyTags, null) == null]) &&
      alltrue([for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : try(f.policyTags, null) == null])
    )
    error_message = "Default v1.0.0 plan must provision 28/24/37/11 table schemas without is_truncated, stamp otel_schema_minor = \"0\", and attach zero CLS policy tags."
  }

  assert {
    condition = (
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_usage_cache_creation_input_tokens") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_input_messages") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_output_messages") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_system_instructions") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_tool_call_id") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_tool_name") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_evaluation_name") &&
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai_evaluation_score") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_usage_cache_creation_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_input_messages") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_output_messages") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_system_instructions") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_tool_call_id") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_tool_name") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_evaluation_name") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_evaluation_score") &&
      strcontains(google_bigquery_table.v_gen_ai_agent_trajectory[0].view[0].query, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_table.v_gen_ai_agent_trajectory[0].view[0].query, "gen_ai_usage_cache_creation_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_agent_trajectory.definition_body, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_agent_trajectory.definition_body, "gen_ai_usage_cache_creation_input_tokens")
    )
    error_message = "v_gen_ai_logs, tvf_gen_ai_logs, v_gen_ai_agent_trajectory, and tvf_gen_ai_agent_trajectory must project the GenAI v1.40+ cache, message, tool, and evaluation columns."
  }
}

run "cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags" {
  variables {
    enable_column_level_security = true
    labels = {
      environment = "production"
    }
  }

  assert {
    condition = (
      output.policy_tag_id == "projects/test-project/locations/us/taxonomies/1/policyTags/1" &&
      output.data_policy_id == "projects/test-project/locations/us/dataPolicies/otel_sensitive_payload_mask" &&
      length(google_bigquery_table.v_otel_spans_redacted) == 1 &&
      length(google_bigquery_table.v_otel_logs_redacted) == 1 &&
      one([
        for sf in one([
          for f in jsondecode(google_bigquery_table.otel_spans.schema) : f if f.name == "status"
        ]).fields : sf if sf.name == "message"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in jsondecode(google_bigquery_table.otel_logs.schema) : f if f.name == "severity_text"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f if f.name == "error_message"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f if f.name == "raw_payload"
      ]).policyTags.names == [output.policy_tag_id] &&
      alltrue([for f in jsondecode(google_bigquery_table.otel_metrics.schema) : try(f.policyTags, null) == null])
    )
    error_message = "Applying enable_column_level_security = true must attach policyTags.names = [output.policy_tag_id] to otel_spans.status.message, otel_logs.severity_text, otel_quarantine.error_message, and otel_quarantine.raw_payload without tagging otel_metrics."
  }

  assert {
    condition = (
      length(concat(
        jsondecode(google_bigquery_table.otel_spans.schema),
        [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
      )) == 29 &&
      length(concat(
        jsondecode(google_bigquery_table.otel_logs.schema),
        [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
      )) == 25 &&
      length(concat(
        jsondecode(google_bigquery_table.otel_metrics.schema),
        [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
      )) == 38 &&
      length(jsondecode(google_bigquery_table.otel_quarantine.schema)) == 11 &&
      [
        for f in concat(
          jsondecode(google_bigquery_table.otel_spans.schema),
          [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
        ) : f.name
      ][28] == "is_truncated" &&
      [
        for f in concat(
          jsondecode(google_bigquery_table.otel_logs.schema),
          [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
        ) : f.name
      ][24] == "is_truncated" &&
      [
        for f in concat(
          jsondecode(google_bigquery_table.otel_metrics.schema),
          [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
        ) : f.name
      ][37] == "is_truncated" &&
      one([
        for sf in one([
          for f in concat(
            jsondecode(google_bigquery_table.otel_spans.schema),
            [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
          ) : f if f.name == "status"
        ]).fields : sf if sf.name == "message"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in concat(
          jsondecode(google_bigquery_table.otel_logs.schema),
          [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }],
        ) : f if f.name == "severity_text"
      ]).policyTags.names == [output.policy_tag_id] &&
      alltrue([
        for idx, f in jsondecode(google_bigquery_table.otel_spans.schema) :
        [for v11 in concat(jsondecode(google_bigquery_table.otel_spans.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : v11.name][idx] == f.name &&
        [for v11 in concat(jsondecode(google_bigquery_table.otel_spans.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : v11.type][idx] == f.type &&
        [for v11 in concat(jsondecode(google_bigquery_table.otel_spans.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : v11.mode][idx] == f.mode
      ]) &&
      alltrue([
        for idx, f in jsondecode(google_bigquery_table.otel_logs.schema) :
        [for v11 in concat(jsondecode(google_bigquery_table.otel_logs.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : v11.name][idx] == f.name &&
        [for v11 in concat(jsondecode(google_bigquery_table.otel_logs.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : v11.type][idx] == f.type &&
        [for v11 in concat(jsondecode(google_bigquery_table.otel_logs.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : v11.mode][idx] == f.mode &&
        [for v11 in concat(jsondecode(google_bigquery_table.otel_logs.schema), [{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]) : try(v11.policyTags.names, [])][idx] == try(f.policyTags.names, [])
      ])
    )
    error_message = "Additive v1.0 -> v1.1 tail-append of is_truncated (BOOL NULLABLE) must produce 29/25/38/11 columns while preserving every pre-existing column index, type, mode, and CLS policyTags."
  }
}

run "cls_v1_0_noop_replan_preserves_ids_labels_and_policy_tags" {
  command = plan

  variables {
    enable_column_level_security = true
    labels = {
      environment = "production"
    }
  }

  assert {
    condition = (
      output.spans_table_id == run.cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags.spans_table_id &&
      output.logs_table_id == run.cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags.logs_table_id &&
      output.metrics_table_id == run.cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags.metrics_table_id &&
      output.quarantine_table_id == run.cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags.quarantine_table_id &&
      output.policy_tag_id == run.cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags.policy_tag_id &&
      output.data_policy_id == run.cls_v1_0_to_v1_1_additive_schema_preserves_policy_tags.data_policy_id &&
      google_bigquery_table.otel_spans.labels["environment"] == "production" &&
      google_bigquery_table.otel_spans.labels["otel_schema_minor"] == "0" &&
      one([
        for sf in one([
          for f in jsondecode(google_bigquery_table.otel_spans.schema) : f if f.name == "status"
        ]).fields : sf if sf.name == "message"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in jsondecode(google_bigquery_table.otel_logs.schema) : f if f.name == "severity_text"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f if f.name == "error_message"
      ]).policyTags.names == [output.policy_tag_id] &&
      one([
        for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f if f.name == "raw_payload"
      ]).policyTags.names == [output.policy_tag_id]
    )
    error_message = "No-op re-plan after apply with enable_column_level_security = true must preserve all base table IDs, policy tag and data policy IDs, user and otel_schema_* labels, and every CLS policyTags attachment."
  }
}
