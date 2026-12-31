# Verifies Terraform configuration, state transitions, and plan/apply evaluation
# for one-way additive schema_version = "1.0.0" -> "1.1.0" upgrades with a
# mocked google provider only (no credentials or GCP API calls; downgrading
# 1.1.0 -> 1.0.0 is unsupported and destructive, see docs/migration.md). Covers:
#   1. Default v1.0.0 plan (28/24/37/11 columns, otel_schema_minor = "0", zero
#      CLS policyTags including nested status.message, and GenAI v1.40+ log and
#      trajectory companion view/TVF projections).
#   2. Variable validation rejecting unsupported schema_version values.
#   3. Stateful v1.0.0 apply with enable_column_level_security = true attaching
#      CLS policyTags to all four sensitive STRING columns.
#   4. In-place v1.0.0 -> v1.1.0 additive apply appending is_truncated (BOOL
#      NULLABLE) to otel_spans, otel_logs, and otel_metrics (otel_quarantine
#      unchanged at 11 columns), advancing otel_schema_minor to "1", and
#      preserving all base table IDs, user labels, and CLS policyTags.
#   5. Idempotent v1.1.0 re-plan retaining all IDs, schemas, labels, and tags.
# Plan-only runs come before stateful apply runs so plan assertions evaluate
# cleanly against an empty state.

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
      !contains(keys(one([
        for sf in one([
          for f in jsondecode(google_bigquery_table.otel_spans.schema) : f if f.name == "status"
        ]).fields : sf if sf.name == "message"
      ])), "policyTags") &&
      !contains(keys(one([
        for f in jsondecode(google_bigquery_table.otel_logs.schema) : f if f.name == "severity_text"
      ])), "policyTags") &&
      !contains(keys(one([
        for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f if f.name == "error_message"
      ])), "policyTags") &&
      !contains(keys(one([
        for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f if f.name == "raw_payload"
      ])), "policyTags") &&
      !strcontains(google_bigquery_table.otel_spans_dedup.view[0].query, "is_truncated") &&
      !strcontains(google_bigquery_table.otel_logs_dedup.view[0].query, "is_truncated") &&
      !strcontains(google_bigquery_table.otel_metrics_dedup.view[0].query, "is_truncated")
    )
    error_message = "Default v1.0.0 plan must provision 28/24/37/11 table schemas without is_truncated, keep *_dedup views free of is_truncated, stamp otel_schema_minor = \"0\", and attach zero CLS policy tags including nested otel_spans.status.message."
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
      strcontains(google_bigquery_table.v_gen_ai_logs[0].view[0].query, "gen_ai.evaluation.name") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_usage_cache_creation_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_input_messages") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_output_messages") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_system_instructions") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_tool_call_id") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_tool_name") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_evaluation_name") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai_evaluation_score") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_logs.definition_body, "gen_ai.evaluation.name") &&
      strcontains(google_bigquery_table.v_gen_ai_agent_trajectory[0].view[0].query, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_table.v_gen_ai_agent_trajectory[0].view[0].query, "gen_ai_usage_cache_creation_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_agent_trajectory.definition_body, "gen_ai_usage_cache_read_input_tokens") &&
      strcontains(google_bigquery_routine.tvf_gen_ai_agent_trajectory.definition_body, "gen_ai_usage_cache_creation_input_tokens")
    )
    error_message = "v_gen_ai_logs, tvf_gen_ai_logs, v_gen_ai_agent_trajectory, and tvf_gen_ai_agent_trajectory must project the GenAI v1.40+ cache, message, tool, and evaluation columns and filter on gen_ai.evaluation.name."
  }
}

run "invalid_schema_version_rejected" {
  command = plan

  variables {
    schema_version = "2.0.0"
  }

  expect_failures = [var.schema_version]
}

run "cls_v1_0_baseline_apply" {
  variables {
    schema_version               = "1.0.0"
    enable_column_level_security = true
    labels = {
      environment = "production"
    }
  }

  assert {
    condition = (
      length(jsondecode(google_bigquery_table.otel_spans.schema)) == 28 &&
      length(jsondecode(google_bigquery_table.otel_logs.schema)) == 24 &&
      length(jsondecode(google_bigquery_table.otel_metrics.schema)) == 37 &&
      length(jsondecode(google_bigquery_table.otel_quarantine.schema)) == 11 &&
      [for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.name][27] == "object_refs" &&
      [for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.name][23] == "insert_id" &&
      [for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.name][36] == "point_fingerprint" &&
      google_bigquery_table.otel_spans.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_logs.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_metrics.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_quarantine.labels["otel_schema_minor"] == "0" &&
      google_bigquery_table.otel_spans.labels["environment"] == "production" &&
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
      alltrue([for f in jsondecode(google_bigquery_table.otel_metrics.schema) : !contains(keys(f), "policyTags")]) &&
      !strcontains(google_bigquery_table.otel_spans_dedup.view[0].query, "is_truncated") &&
      !strcontains(google_bigquery_table.otel_logs_dedup.view[0].query, "is_truncated") &&
      !strcontains(google_bigquery_table.otel_metrics_dedup.view[0].query, "is_truncated") &&
      !strcontains(google_bigquery_table.v_otel_spans_redacted[0].view[0].query, "is_truncated") &&
      !strcontains(google_bigquery_table.v_otel_logs_redacted[0].view[0].query, "is_truncated")
    )
    error_message = "Applying schema_version = \"1.0.0\" with enable_column_level_security = true must provision 28/24/37/11 schemas with otel_schema_minor = \"0\", keep *_dedup and redacted views free of is_truncated, and attach policyTags.names = [output.policy_tag_id] to all four sensitive STRING columns without tagging otel_metrics."
  }
}

run "cls_v1_0_to_v1_1_additive_upgrade_apply" {
  variables {
    schema_version               = "1.1.0"
    enable_column_level_security = true
    labels = {
      environment = "production"
    }
  }

  assert {
    condition = (
      output.spans_table_id == run.cls_v1_0_baseline_apply.spans_table_id &&
      output.logs_table_id == run.cls_v1_0_baseline_apply.logs_table_id &&
      output.metrics_table_id == run.cls_v1_0_baseline_apply.metrics_table_id &&
      output.quarantine_table_id == run.cls_v1_0_baseline_apply.quarantine_table_id &&
      output.policy_tag_id == run.cls_v1_0_baseline_apply.policy_tag_id &&
      output.data_policy_id == run.cls_v1_0_baseline_apply.data_policy_id &&
      length(jsondecode(google_bigquery_table.otel_spans.schema)) == 29 &&
      length(jsondecode(google_bigquery_table.otel_logs.schema)) == 25 &&
      length(jsondecode(google_bigquery_table.otel_metrics.schema)) == 38 &&
      length(jsondecode(google_bigquery_table.otel_quarantine.schema)) == 11 &&
      [for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.name][27] == "object_refs" &&
      [for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.name][28] == "is_truncated" &&
      [for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.type][28] == "BOOL" &&
      [for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.mode][28] == "NULLABLE" &&
      [for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.name][23] == "insert_id" &&
      [for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.name][24] == "is_truncated" &&
      [for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.type][24] == "BOOL" &&
      [for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.mode][24] == "NULLABLE" &&
      [for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.name][36] == "point_fingerprint" &&
      [for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.name][37] == "is_truncated" &&
      [for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.type][37] == "BOOL" &&
      [for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.mode][37] == "NULLABLE" &&
      !contains([for f in jsondecode(google_bigquery_table.otel_quarantine.schema) : f.name], "is_truncated") &&
      google_bigquery_table.otel_spans.labels["otel_schema_major"] == "1" &&
      google_bigquery_table.otel_spans.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_spans.labels["otel_schema_patch"] == "0" &&
      google_bigquery_table.otel_spans.labels["otel_schema_variant"] == "default" &&
      google_bigquery_table.otel_spans.labels["environment"] == "production" &&
      google_bigquery_table.otel_logs.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_logs.labels["environment"] == "production" &&
      google_bigquery_table.otel_metrics.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_metrics.labels["environment"] == "production" &&
      google_bigquery_table.otel_quarantine.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_quarantine.labels["environment"] == "production" &&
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
      strcontains(google_bigquery_table.otel_spans_dedup.view[0].query, "COALESCE(is_truncated, FALSE) ASC,") &&
      strcontains(google_bigquery_table.otel_logs_dedup.view[0].query, "COALESCE(is_truncated, FALSE) ASC,") &&
      strcontains(google_bigquery_table.otel_metrics_dedup.view[0].query, "COALESCE(is_truncated, FALSE) ASC,") &&
      length(google_bigquery_table.v_otel_spans_redacted) == 1 &&
      length(google_bigquery_table.v_otel_logs_redacted) == 1 &&
      strcontains(google_bigquery_table.v_otel_spans_redacted[0].view[0].query, "dropped_links_count,\n  is_truncated\n") &&
      strcontains(google_bigquery_table.v_otel_logs_redacted[0].view[0].query, "insert_id,\n  is_truncated\n")
    )
    error_message = "Upgrading schema_version from \"1.0.0\" to \"1.1.0\" must update tables in place (retaining all table and policy IDs), append is_truncated (BOOL NULLABLE) at tail indices 28/24/37 while leaving otel_quarantine at 11 columns, prepend COALESCE(is_truncated, FALSE) ASC to all three *_dedup views, project is_truncated in v_otel_spans_redacted and v_otel_logs_redacted, set otel_schema_minor = \"1\" alongside user labels, and preserve every CLS policyTags attachment."
  }
}

run "cls_v1_1_noop_replan" {
  command = plan

  variables {
    schema_version               = "1.1.0"
    enable_column_level_security = true
    labels = {
      environment = "production"
    }
  }

  assert {
    condition = (
      output.spans_table_id == run.cls_v1_0_to_v1_1_additive_upgrade_apply.spans_table_id &&
      output.logs_table_id == run.cls_v1_0_to_v1_1_additive_upgrade_apply.logs_table_id &&
      output.metrics_table_id == run.cls_v1_0_to_v1_1_additive_upgrade_apply.metrics_table_id &&
      output.quarantine_table_id == run.cls_v1_0_to_v1_1_additive_upgrade_apply.quarantine_table_id &&
      output.policy_tag_id == run.cls_v1_0_to_v1_1_additive_upgrade_apply.policy_tag_id &&
      output.data_policy_id == run.cls_v1_0_to_v1_1_additive_upgrade_apply.data_policy_id &&
      length(jsondecode(google_bigquery_table.otel_spans.schema)) == 29 &&
      length(jsondecode(google_bigquery_table.otel_logs.schema)) == 25 &&
      length(jsondecode(google_bigquery_table.otel_metrics.schema)) == 38 &&
      length(jsondecode(google_bigquery_table.otel_quarantine.schema)) == 11 &&
      [for f in jsondecode(google_bigquery_table.otel_spans.schema) : f.name][28] == "is_truncated" &&
      [for f in jsondecode(google_bigquery_table.otel_logs.schema) : f.name][24] == "is_truncated" &&
      [for f in jsondecode(google_bigquery_table.otel_metrics.schema) : f.name][37] == "is_truncated" &&
      google_bigquery_table.otel_spans.labels["environment"] == "production" &&
      google_bigquery_table.otel_spans.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_logs.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_metrics.labels["otel_schema_minor"] == "1" &&
      google_bigquery_table.otel_quarantine.labels["otel_schema_minor"] == "1" &&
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
      strcontains(google_bigquery_table.otel_spans_dedup.view[0].query, "COALESCE(is_truncated, FALSE) ASC,") &&
      strcontains(google_bigquery_table.otel_logs_dedup.view[0].query, "COALESCE(is_truncated, FALSE) ASC,") &&
      strcontains(google_bigquery_table.otel_metrics_dedup.view[0].query, "COALESCE(is_truncated, FALSE) ASC,") &&
      length(google_bigquery_table.v_otel_spans_redacted) == 1 &&
      length(google_bigquery_table.v_otel_logs_redacted) == 1 &&
      strcontains(google_bigquery_table.v_otel_spans_redacted[0].view[0].query, "dropped_links_count,\n  is_truncated\n") &&
      strcontains(google_bigquery_table.v_otel_logs_redacted[0].view[0].query, "insert_id,\n  is_truncated\n")
    )
    error_message = "Idempotent v1.1.0 re-plan with enable_column_level_security = true must preserve all base table IDs, policy tag and data policy IDs, 29/25/38/11 schemas with is_truncated, v1.1.0 *_dedup view ORDER BY clauses, v1.1.0 redacted view is_truncated projections, user and otel_schema_* labels, and every CLS policyTags attachment."
  }
}
