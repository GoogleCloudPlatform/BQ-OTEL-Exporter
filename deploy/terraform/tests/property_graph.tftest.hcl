# Verifies opt-in BigQuery Property Graph DDL and sample multi-hop GQL outputs
# with a mocked google provider (no credentials or API calls):
#   1. Default-off (enable_property_graph_ddl = false) produces null outputs.
#   2. Opt-in (enable_property_graph_ddl = true) renders CREATE OR REPLACE
#      PROPERTY GRAPH otel_agent_trajectory_graph DDL targeting the configured
#      marts dataset and sample multi-hop GRAPH_TABLE(...) GQL queries.
#   3. Invalid property_graph_marts_dataset_id values are rejected on plan.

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
}

variables {
  project_id                      = "test-project"
  spans_partition_expiration_days = 90
}

run "property_graph_default_off" {
  command = plan

  assert {
    condition     = output.property_graph_ddl == null && output.property_graph_sample_queries == null
    error_message = "Default enable_property_graph_ddl = false must emit null property_graph_ddl and property_graph_sample_queries outputs."
  }
}

run "property_graph_opt_in_default_marts_dataset" {
  command = plan

  variables {
    enable_property_graph_ddl = true
  }

  assert {
    condition = (
      output.property_graph_ddl != null &&
      strcontains(output.property_graph_ddl, "CREATE OR REPLACE PROPERTY GRAPH `test-project.otel_marts.otel_agent_trajectory_graph`") &&
      strcontains(output.property_graph_ddl, "`test-project.otel_marts.v_graph_agent_nodes` AS TrajectoryNode") &&
      strcontains(output.property_graph_ddl, "node_type,\n        trace_id,\n        service_name,") &&
      strcontains(output.property_graph_ddl, "`test-project.otel_marts.v_graph_invocation_edges` AS InvocationEdge") &&
      strcontains(output.property_graph_ddl, "SOURCE KEY (source_node_id) REFERENCES TrajectoryNode (node_id)") &&
      strcontains(output.property_graph_ddl, "DESTINATION KEY (destination_node_id) REFERENCES TrajectoryNode (node_id)") &&
      !strcontains(output.property_graph_ddl, "PROPERTIES ALL COLUMNS") &&
      !strcontains(output.property_graph_ddl, "status_message")
    )
    error_message = "enable_property_graph_ddl = true must render explicit CLS-safe CREATE OR REPLACE PROPERTY GRAPH DDL for test-project.otel_marts.otel_agent_trajectory_graph."
  }

  assert {
    condition = (
      output.property_graph_sample_queries != null &&
      contains(keys(output.property_graph_sample_queries), "multi_hop_agent_delegation_paths") &&
      contains(keys(output.property_graph_sample_queries), "agent_to_failing_tool_paths") &&
      contains(keys(output.property_graph_sample_queries), "top_agent_tool_fanout") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "GRAPH_TABLE(") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "test-project.otel_marts.otel_agent_trajectory_graph") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "MATCH TRAIL ") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "LET total_duration_ms = SUM(e.duration_ms)") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "RETURN") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "ancestor_agent") &&
      strcontains(output.property_graph_sample_queries["multi_hop_agent_delegation_paths"], "->{1,5}") &&
      strcontains(output.property_graph_sample_queries["agent_to_failing_tool_paths"], "MATCH TRAIL ") &&
      strcontains(output.property_graph_sample_queries["agent_to_failing_tool_paths"], "distinct_failing_calls") &&
      strcontains(output.property_graph_sample_queries["agent_to_failing_tool_paths"], "->{0,4}")
    )
    error_message = "enable_property_graph_ddl = true must render sample multi-hop GRAPH_TABLE(...) GQL queries targeting test-project.otel_marts.otel_agent_trajectory_graph."
  }
}

run "property_graph_opt_in_custom_marts_dataset" {
  command = plan

  variables {
    enable_property_graph_ddl       = true
    property_graph_marts_dataset_id = "custom_marts_ds"
  }

  assert {
    condition = (
      strcontains(output.property_graph_ddl, "CREATE OR REPLACE PROPERTY GRAPH `test-project.custom_marts_ds.otel_agent_trajectory_graph`") &&
      strcontains(output.property_graph_ddl, "`test-project.custom_marts_ds.v_graph_agent_nodes` AS TrajectoryNode") &&
      strcontains(output.property_graph_ddl, "`test-project.custom_marts_ds.v_graph_invocation_edges` AS InvocationEdge") &&
      strcontains(output.property_graph_sample_queries["top_agent_tool_fanout"], "`test-project.custom_marts_ds.otel_agent_trajectory_graph`")
    )
    error_message = "property_graph_marts_dataset_id must override the target dataset in both property_graph_ddl and property_graph_sample_queries."
  }
}

run "property_graph_invalid_marts_dataset_rejected" {
  command = plan

  variables {
    enable_property_graph_ddl       = true
    property_graph_marts_dataset_id = "bad-dataset-name"
  }

  expect_failures = [var.property_graph_marts_dataset_id]
}
