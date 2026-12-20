# Opt-in BigQuery Property Graph DDL and sample multi-hop GQL queries for
# otel_agent_trajectory_graph. This file declares only locals (zero resources or
# data sources) so leaving enable_property_graph_ddl = false produces zero plan
# diff on existing deployments. Keep NODE TABLES, EDGE TABLES, labels, keys, and
# explicit CLS-safe PROPERTIES lists aligned with
# deploy/dataform/definitions/graph/otel_agent_trajectory_graph.sqlx.

locals {
  property_graph_fqn       = "${var.project_id}.${var.property_graph_marts_dataset_id}.otel_agent_trajectory_graph"
  property_graph_nodes_fqn = "${var.project_id}.${var.property_graph_marts_dataset_id}.v_graph_agent_nodes"
  property_graph_edges_fqn = "${var.project_id}.${var.property_graph_marts_dataset_id}.v_graph_invocation_edges"

  property_graph_ddl = <<-SQL
    CREATE OR REPLACE PROPERTY GRAPH `${local.property_graph_fqn}`
      NODE TABLES (
        `${local.property_graph_nodes_fqn}` AS TrajectoryNode
          KEY (node_id)
          LABEL TrajectoryNode
          PROPERTIES (
            node_id,
            node_type,
            trace_id,
            service_name,
            node_name,
            agent_id,
            agent_version,
            span_count,
            error_count,
            avg_duration_ms,
            total_input_tokens,
            total_output_tokens,
            total_reasoning_tokens,
            first_seen_time,
            last_seen_time
          )
      )
      EDGE TABLES (
        `${local.property_graph_edges_fqn}` AS InvocationEdge
          KEY (edge_id)
          SOURCE KEY (source_node_id) REFERENCES TrajectoryNode (node_id)
          DESTINATION KEY (destination_node_id) REFERENCES TrajectoryNode (node_id)
          LABEL InvocationEdge
          PROPERTIES (
            edge_id,
            edge_type,
            trace_id,
            span_id,
            parent_span_id,
            service_name,
            source_node_id,
            source_node_name,
            destination_node_id,
            destination_node_name,
            start_time,
            duration_ms,
            status_code,
            error_type,
            gen_ai_operation_name,
            gen_ai_request_model,
            gen_ai_usage_input_tokens,
            gen_ai_usage_output_tokens,
            gen_ai_usage_reasoning_tokens,
            adk_session_id,
            adk_invocation_id,
            depth,
            step_index,
            is_token_leaf
          )
      );
  SQL

  property_graph_sample_queries = {
    multi_hop_agent_delegation_paths = <<-SQL
      SELECT
        ancestor_agent,
        leaf_agent,
        service_name,
        COUNT(*) AS path_count,
        AVG(hop_count) AS avg_hops,
        SUM(total_duration_ms) AS total_path_duration_ms
      FROM GRAPH_TABLE(
        `${local.property_graph_fqn}`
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
    SQL

    agent_to_failing_tool_paths = <<-SQL
      SELECT
        ancestor_agent,
        target_tool,
        service_name,
        COUNT(*) AS failing_paths,
        COUNT(DISTINCT failing_edge_id) AS distinct_failing_calls,
        AVG(delegation_hops + 1) AS avg_hops
      FROM GRAPH_TABLE(
        `${local.property_graph_fqn}`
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
    SQL

    top_agent_tool_fanout = <<-SQL
      SELECT
        agent_name,
        tool_name,
        service_name,
        COUNT(*) AS call_count,
        COUNTIF(status_code = 2 OR error_type IS NOT NULL) AS error_count,
        AVG(duration_ms) AS avg_duration_ms
      FROM GRAPH_TABLE(
        `${local.property_graph_fqn}`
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
    SQL
  }
}
