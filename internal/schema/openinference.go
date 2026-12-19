// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import "fmt"

// OpenInferenceGenAISpansViewName is the opt-in companion view name for
// read-time OpenInference attribute normalization over otel_spans_dedup.
//
// This view is intentionally excluded from SpanCompanionViewOrder and
// CompanionViewsMetadataForContract so deployments never auto-create it and raw
// otel_spans / otel_logs rows are never mutated on ingest.
const OpenInferenceGenAISpansViewName = "v_openinference_gen_ai_spans"

// OpenInferenceGenAISpansViewQueryTemplate is the standalone SELECT body for
// v_openinference_gen_ai_spans. It takes (project, dataset, spans table) via
// OpenInferenceGenAISpansViewQuery and reads the span deduplication view
// (<spans_table>_dedup), preserving direct start_time partition-filter pushdown
// and omitting policy-tagged status.message and raw attribute bags.
//
// Official OpenTelemetry GenAI semantic convention keys always take precedence
// over OpenInference fallbacks via COALESCE.
const OpenInferenceGenAISpansViewQueryTemplate = `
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
  -- Normalized GenAI fields (OTel gen_ai.* primary, OpenInference fallback)
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.operation.name"'),
    CASE UPPER(TRIM(JSON_VALUE(attributes, '$."openinference.span.kind"')))
      WHEN 'LLM' THEN 'chat'
      WHEN 'TOOL' THEN 'execute_tool'
      WHEN 'AGENT' THEN 'invoke_agent'
      WHEN 'EMBEDDING' THEN 'embeddings'
      ELSE NULLIF(LOWER(TRIM(JSON_VALUE(attributes, '$."openinference.span.kind"'))), '')
    END
  ) AS gen_ai_operation_name,
  JSON_VALUE(attributes, '$."openinference.span.kind"') AS openinference_span_kind,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.system"'),
    JSON_VALUE(attributes, '$."gen_ai.provider.name"')
  ) AS gen_ai_system,
  JSON_VALUE(attributes, '$."gen_ai.provider.name"') AS gen_ai_provider_name,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.request.model"'),
    JSON_VALUE(attributes, '$."llm.model_name"')
  ) AS gen_ai_request_model,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.response.model"'),
    JSON_VALUE(attributes, '$."llm.model_name"')
  ) AS gen_ai_response_model,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.agent.name"'),
    JSON_VALUE(attributes, '$."gcp.vertex.agent.name"'),
    service_name
  ) AS gen_ai_agent_name,
  JSON_VALUE(attributes, '$."gen_ai.agent.id"') AS gen_ai_agent_id,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.conversation.id"'),
    JSON_VALUE(attributes, '$."gcp.vertex.agent.session_id"'),
    JSON_VALUE(attributes, '$."session.id"')
  ) AS gen_ai_conversation_id,
  COALESCE(
    JSON_VALUE(attributes, '$."gcp.vertex.agent.session_id"'),
    JSON_VALUE(attributes, '$."gen_ai.conversation.id"'),
    JSON_VALUE(attributes, '$."session.id"')
  ) AS adk_session_id,
  COALESCE(
    JSON_VALUE(attributes, '$."user.id"'),
    JSON_VALUE(attributes, '$."gen_ai.user.id"')
  ) AS adk_user_id,
  COALESCE(
    LAX_INT64(attributes['gen_ai.usage.input_tokens']),
    LAX_INT64(attributes['llm.token_count.prompt'])
  ) AS gen_ai_usage_input_tokens,
  COALESCE(
    LAX_INT64(attributes['gen_ai.usage.output_tokens']),
    LAX_INT64(attributes['llm.token_count.completion'])
  ) AS gen_ai_usage_output_tokens,
  COALESCE(
    IF(
      LAX_INT64(attributes['gen_ai.usage.input_tokens']) IS NOT NULL
        OR LAX_INT64(attributes['gen_ai.usage.output_tokens']) IS NOT NULL,
      COALESCE(
        LAX_INT64(attributes['gen_ai.usage.input_tokens']),
        LAX_INT64(attributes['llm.token_count.prompt']),
        0
      ) + COALESCE(
        LAX_INT64(attributes['gen_ai.usage.output_tokens']),
        LAX_INT64(attributes['llm.token_count.completion']),
        0
      ),
      NULL
    ),
    LAX_INT64(attributes['llm.token_count.total']),
    IF(
      LAX_INT64(attributes['llm.token_count.prompt']) IS NOT NULL
        OR LAX_INT64(attributes['llm.token_count.completion']) IS NOT NULL,
      COALESCE(LAX_INT64(attributes['llm.token_count.prompt']), 0)
        + COALESCE(LAX_INT64(attributes['llm.token_count.completion']), 0),
      NULL
    )
  ) AS gen_ai_usage_total_tokens,
  LAX_FLOAT64(attributes['gen_ai.request.temperature']) AS gen_ai_request_temperature,
  COALESCE(
    JSON_VALUE(attributes, '$."llm.invocation_parameters"'),
    NULLIF(TO_JSON_STRING(attributes['llm.invocation_parameters']), 'null')
  ) AS llm_invocation_parameters,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.tool.name"'),
    JSON_VALUE(attributes, '$."tool.name"')
  ) AS gen_ai_tool_name,
  JSON_VALUE(attributes, '$."gen_ai.tool.call.id"') AS gen_ai_tool_call_id,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.input.messages"'),
    NULLIF(TO_JSON_STRING(attributes['gen_ai.input.messages']), 'null'),
    JSON_VALUE(attributes, '$."input.value"'),
    NULLIF(TO_JSON_STRING(attributes['input.value']), 'null')
  ) AS input_value,
  COALESCE(
    JSON_VALUE(attributes, '$."gen_ai.output.messages"'),
    NULLIF(TO_JSON_STRING(attributes['gen_ai.output.messages']), 'null'),
    JSON_VALUE(attributes, '$."output.value"'),
    NULLIF(TO_JSON_STRING(attributes['output.value']), 'null')
  ) AS output_value,
  JSON_VALUE(attributes, '$."error.type"') AS error_type
FROM ` + "`%[1]s.%[2]s.%[3]s_dedup`" + `
WHERE JSON_VALUE(attributes, '$."gen_ai.operation.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.system"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.provider.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gcp.vertex.agent.invocation_id"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.main_agent.name"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."gen_ai.main_agent.id"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."openinference.span.kind"') IS NOT NULL
   OR JSON_VALUE(attributes, '$."llm.model_name"') IS NOT NULL
   OR LAX_INT64(attributes['llm.token_count.prompt']) IS NOT NULL
   OR LAX_INT64(attributes['llm.token_count.completion']) IS NOT NULL
   OR LAX_INT64(attributes['llm.token_count.total']) IS NOT NULL
   OR COALESCE(
        JSON_VALUE(attributes, '$."llm.invocation_parameters"'),
        NULLIF(TO_JSON_STRING(attributes['llm.invocation_parameters']), 'null')
      ) IS NOT NULL
   OR JSON_VALUE(attributes, '$."tool.name"') IS NOT NULL
   OR COALESCE(
        JSON_VALUE(attributes, '$."input.value"'),
        NULLIF(TO_JSON_STRING(attributes['input.value']), 'null')
      ) IS NOT NULL
   OR COALESCE(
        JSON_VALUE(attributes, '$."output.value"'),
        NULLIF(TO_JSON_STRING(attributes['output.value']), 'null')
      ) IS NOT NULL
`

func validateOpenInferenceDDLTargets(project, dataset, spansTable string) error {
	if !ddlProjectPattern.MatchString(project) {
		return fmt.Errorf("invalid BigQuery project identifier %q", project)
	}
	if !ddlIdentPattern.MatchString(dataset) {
		return fmt.Errorf("invalid BigQuery dataset identifier %q", dataset)
	}
	if !ddlIdentPattern.MatchString(spansTable) {
		return fmt.Errorf("invalid BigQuery spans table identifier %q", spansTable)
	}
	return nil
}

// OpenInferenceGenAISpansViewQuery returns the opt-in SELECT query for
// v_openinference_gen_ai_spans after validating project, dataset, and spansTable
// identifiers against BigQuery DDL naming constraints.
func OpenInferenceGenAISpansViewQuery(project, dataset, spansTable string) (string, error) {
	if err := validateOpenInferenceDDLTargets(project, dataset, spansTable); err != nil {
		return "", err
	}
	return fmt.Sprintf(OpenInferenceGenAISpansViewQueryTemplate, project, dataset, spansTable), nil
}

// OpenInferenceGenAISpansViewDDL returns the opt-in CREATE OR REPLACE VIEW DDL
// statement for v_openinference_gen_ai_spans after validating project, dataset,
// and spansTable identifiers against BigQuery DDL naming constraints.
func OpenInferenceGenAISpansViewDDL(project, dataset, spansTable string) (string, error) {
	query, err := OpenInferenceGenAISpansViewQuery(project, dataset, spansTable)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"\nCREATE OR REPLACE VIEW `%s.%s.%s` AS\n%s;\n",
		project, dataset, OpenInferenceGenAISpansViewName, query,
	), nil
}
