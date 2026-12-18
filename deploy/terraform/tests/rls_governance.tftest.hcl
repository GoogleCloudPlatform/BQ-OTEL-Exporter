# Plans and applies opt-in BigQuery Row-Level Security (row_access_policies)
# with a mocked google provider, so it needs no credentials and makes no API
# calls. Covers default zero-policy behavior, variable validation failures,
# Continuous Queries mutual exclusion, RLS + CLS coexistence, valid
# multi-tenant policies across all four base tables (including custom
# table-name overrides and all supported IAM grantee formats), and base-table
# recreation triggering policy replacement. Plan-only runs come before apply
# runs so plan checks evaluate cleanly against an empty state.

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
}

variables {
  project_id                      = "test-project"
  spans_partition_expiration_days = 90
}

run "default_creates_no_row_access_policies" {
  command = plan

  assert {
    condition = (
      length(terraform_data.row_access_policy_table) == 0 &&
      length(google_bigquery_row_access_policy.tenant) == 0 &&
      output.row_access_policy_ids == null
    )
    error_message = "With default row_access_policies = {}, no row access policy or table-tracker resources may be planned and row_access_policy_ids must be null."
  }
}

run "same_policy_id_on_different_tables_allowed" {
  command = plan

  variables {
    row_access_policies = {
      spans_tenant_a = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
      logs_tenant_a = {
        table            = "otel_logs"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  assert {
    condition     = length(google_bigquery_row_access_policy.tenant) == 2
    error_message = "BigQuery scopes policy_id per table, so reusing policy_id across distinct base tables must be allowed."
  }
}

run "invalid_table_rejected" {
  command = plan

  variables {
    row_access_policies = {
      bad_table = {
        table            = "otel_alerts"
        policy_id        = "tenant_a"
        filter_predicate = "TRUE"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "invalid_policy_id_leading_digit_rejected" {
  command = plan

  variables {
    row_access_policies = {
      bad_id = {
        table            = "otel_spans"
        policy_id        = "1_tenant_a"
        filter_predicate = "TRUE"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "invalid_policy_id_leading_underscore_rejected" {
  command = plan

  variables {
    row_access_policies = {
      bad_id = {
        table            = "otel_spans"
        policy_id        = "_tenant_a"
        filter_predicate = "TRUE"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "invalid_policy_id_hyphen_rejected" {
  command = plan

  variables {
    row_access_policies = {
      bad_id = {
        table            = "otel_spans"
        policy_id        = "tenant-a"
        filter_predicate = "TRUE"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "empty_policy_id_rejected" {
  command = plan

  variables {
    row_access_policies = {
      empty_id = {
        table            = "otel_spans"
        policy_id        = ""
        filter_predicate = "TRUE"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "duplicate_table_and_policy_id_rejected" {
  command = plan

  variables {
    row_access_policies = {
      first = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
      second = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-b'"
        grantees         = ["group:tenant-b@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "empty_filter_predicate_rejected" {
  command = plan

  variables {
    row_access_policies = {
      empty_pred = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = ""
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "whitespace_filter_predicate_rejected" {
  command = plan

  variables {
    row_access_policies = {
      blank_pred = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "   \t\n  "
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "empty_grantees_rejected" {
  command = plan

  variables {
    row_access_policies = {
      no_grantees = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = []
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "malformed_grantee_missing_prefix_rejected" {
  command = plan

  variables {
    row_access_policies = {
      bare_email = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["alice@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "malformed_grantee_iam_member_prefix_rejected" {
  command = plan

  variables {
    row_access_policies = {
      invalid_prefix = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["iamMember:user:bob@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "malformed_grantee_empty_value_rejected" {
  command = plan

  variables {
    row_access_policies = {
      empty_member = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["user:"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "malformed_grantee_whitespace_rejected" {
  command = plan

  variables {
    row_access_policies = {
      padded_member = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = [" user:alice@example.com"]
      }
    }
  }

  expect_failures = [var.row_access_policies]
}

run "cq_conflict_on_spans_rejected" {
  command = plan

  variables {
    enable_continuous_queries = true
    row_access_policies = {
      spans_tenant_a = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [google_bigquery_row_access_policy.tenant]
}

run "cq_conflict_on_logs_rejected" {
  command = plan

  variables {
    enable_continuous_queries = true
    row_access_policies = {
      logs_tenant_a = {
        table            = "otel_logs"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  expect_failures = [google_bigquery_row_access_policy.tenant]
}

run "cq_with_rls_on_metrics_and_quarantine_allowed" {
  command = plan

  variables {
    enable_continuous_queries = true
    row_access_policies = {
      metrics_tenant_a = {
        table            = "otel_metrics"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
      quarantine_admins = {
        table            = "otel_quarantine"
        policy_id        = "admins"
        filter_predicate = "TRUE"
        grantees         = ["group:otel-admins@example.com"]
      }
    }
  }

  assert {
    condition     = length(google_bigquery_row_access_policy.tenant) == 2
    error_message = "Continuous Queries must allow RLS policies on non-CQ tables (otel_metrics and otel_quarantine)."
  }
}

run "rls_and_cls_coexistence_allowed" {
  command = plan

  variables {
    enable_column_level_security = true
    row_access_policies = {
      spans_tenant_a = {
        table            = "otel_spans"
        policy_id        = "tenant_a"
        filter_predicate = "service_name = 'tenant-a'"
        grantees         = ["group:tenant-a@example.com"]
      }
    }
  }

  assert {
    condition = (
      length(google_data_catalog_taxonomy.otel_sensitivity) == 1 &&
      length(google_bigquery_row_access_policy.tenant) == 1
    )
    error_message = "Row-level security and column-level security must be allowed together."
  }
}

run "valid_multi_tenant_policies_across_all_base_tables" {
  variables {
    spans_table = "custom_otel_spans"
    row_access_policies = {
      spans_tenant_a = {
        table            = "otel_spans"
        policy_id        = "tenant_a_spans"
        filter_predicate = "service_name = 'tenant-a-agent'"
        grantees = [
          "group:tenant-a@example.com",
          "user:alice@example.com",
        ]
      }
      logs_tenant_a = {
        table            = "otel_logs"
        policy_id        = "tenant_a_logs"
        filter_predicate = "service_name = 'tenant-a-agent'"
        grantees = [
          "serviceAccount:reader@test-project.iam.gserviceaccount.com",
          "domain:example.com",
        ]
      }
      metrics_federated = {
        table            = "otel_metrics"
        policy_id        = "federated_metrics_1"
        filter_predicate = "service_name IN ('tenant-a-agent', 'tenant-b-agent')"
        grantees = [
          "user:bob@example.com",
          "principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/bob",
          "principalSet://iam.googleapis.com/locations/global/workforcePools/pool/group/team-a",
        ]
      }
      quarantine_admins = {
        table            = "otel_quarantine"
        policy_id        = "admins_all_rows"
        filter_predicate = "TRUE"
        grantees = [
          "allAuthenticatedUsers",
          "allUsers",
        ]
      }
    }
  }

  assert {
    condition = (
      length(terraform_data.row_access_policy_table) == 4 &&
      length(google_bigquery_row_access_policy.tenant) == 4 &&
      google_bigquery_row_access_policy.tenant["spans_tenant_a"].project == "test-project" &&
      google_bigquery_row_access_policy.tenant["spans_tenant_a"].dataset_id == "otel" &&
      google_bigquery_row_access_policy.tenant["spans_tenant_a"].table_id == "custom_otel_spans" &&
      google_bigquery_row_access_policy.tenant["spans_tenant_a"].policy_id == "tenant_a_spans" &&
      google_bigquery_row_access_policy.tenant["spans_tenant_a"].filter_predicate == "service_name = 'tenant-a-agent'" &&
      google_bigquery_row_access_policy.tenant["logs_tenant_a"].table_id == "otel_logs" &&
      google_bigquery_row_access_policy.tenant["metrics_federated"].table_id == "otel_metrics" &&
      google_bigquery_row_access_policy.tenant["quarantine_admins"].table_id == "otel_quarantine" &&
      length(output.row_access_policy_ids) == 4 &&
      output.row_access_policy_ids["spans_tenant_a"] == google_bigquery_row_access_policy.tenant["spans_tenant_a"].id &&
      output.row_access_policy_ids["logs_tenant_a"] == google_bigquery_row_access_policy.tenant["logs_tenant_a"].id &&
      output.row_access_policy_ids["metrics_federated"] == google_bigquery_row_access_policy.tenant["metrics_federated"].id &&
      output.row_access_policy_ids["quarantine_admins"] == google_bigquery_row_access_policy.tenant["quarantine_admins"].id
    )
    error_message = "Valid row_access_policies must provision one policy per entry bound to each configured base table_id and expose all IDs via row_access_policy_ids."
  }
}

run "recreate_spans_table_replaces_spans_rls_policy" {
  variables {
    spans_table = "custom_otel_spans"
    row_access_policies = {
      spans_tenant_a = {
        table            = "otel_spans"
        policy_id        = "tenant_a_spans"
        filter_predicate = "service_name = 'tenant-a-agent'"
        grantees = [
          "group:tenant-a@example.com",
          "user:alice@example.com",
        ]
      }
      logs_tenant_a = {
        table            = "otel_logs"
        policy_id        = "tenant_a_logs"
        filter_predicate = "service_name = 'tenant-a-agent'"
        grantees = [
          "serviceAccount:reader@test-project.iam.gserviceaccount.com",
          "domain:example.com",
        ]
      }
      metrics_federated = {
        table            = "otel_metrics"
        policy_id        = "federated_metrics_1"
        filter_predicate = "service_name IN ('tenant-a-agent', 'tenant-b-agent')"
        grantees = [
          "user:bob@example.com",
          "principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/bob",
          "principalSet://iam.googleapis.com/locations/global/workforcePools/pool/group/team-a",
        ]
      }
      quarantine_admins = {
        table            = "otel_quarantine"
        policy_id        = "admins_all_rows"
        filter_predicate = "TRUE"
        grantees = [
          "allAuthenticatedUsers",
          "allUsers",
        ]
      }
    }
  }

  plan_options {
    replace = [google_bigquery_table.otel_spans]
  }

  assert {
    condition = (
      terraform_data.row_access_policy_table["spans_tenant_a"].input == google_bigquery_table.otel_spans.creation_time &&
      output.row_access_policy_ids["spans_tenant_a"] != run.valid_multi_tenant_policies_across_all_base_tables.row_access_policy_ids["spans_tenant_a"] &&
      output.row_access_policy_ids["logs_tenant_a"] == run.valid_multi_tenant_policies_across_all_base_tables.row_access_policy_ids["logs_tenant_a"] &&
      output.row_access_policy_ids["metrics_federated"] == run.valid_multi_tenant_policies_across_all_base_tables.row_access_policy_ids["metrics_federated"] &&
      output.row_access_policy_ids["quarantine_admins"] == run.valid_multi_tenant_policies_across_all_base_tables.row_access_policy_ids["quarantine_admins"]
    )
    error_message = "Replacing otel_spans must re-apply only the spans row access policy via terraform_data.row_access_policy_table."
  }
}
