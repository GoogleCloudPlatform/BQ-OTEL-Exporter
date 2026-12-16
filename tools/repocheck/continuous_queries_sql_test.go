// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

var cqAlertTargetColumns = []string{
	"alert_id",
	"alert_kind",
	"event_time",
	"service_name",
	"trace_id",
	"span_id",
	"payload",
}

// TestExtractContinuousQuerySQLVariants verifies offline (without live BigQuery
// credentials or build tags) that every shipped Continuous Queries template
// yields an exact 7-column INSERT INTO query and that non-TO_JSON_STRING
// payloads, legacy flat-field templates, reordered columns, and extra named or
// unnamed outer STRUCT fields fail closed.
func TestExtractContinuousQuerySQLVariants(t *testing.T) {
	replacer := strings.NewReplacer(
		"${project_id}", "test-project",
		"${dataset_id}", "otel",
		"${spans_table}", "otel_spans",
		"${pubsub_topic}", "otel-alerts-test",
		"${max_turn_input_tokens}", "32000",
		"${max_turn_output_tokens}", "8192",
		"${max_turn_duration_ms}", "30000",
	)
	assertInsertSQL := func(t *testing.T, name, insertSQL string) {
		t.Helper()
		wantPrefix := "INSERT INTO `test-project.otel.otel_alerts` (\n  alert_id, alert_kind, event_time, service_name, trace_id, span_id, payload\n)\n"
		if !strings.HasPrefix(insertSQL, wantPrefix) {
			t.Fatalf("%s insertSQL missing expected INSERT INTO prefix:\n%s", name, insertSQL)
		}
		selectSQL := strings.TrimPrefix(insertSQL, wantPrefix)
		q, err := dashParseSQL(selectSQL)
		if err != nil {
			t.Fatalf("%s generated INSERT SELECT failed to parse: %v\nSQL:\n%s", name, err, selectSQL)
		}
		if len(q.branches) != 1 {
			t.Fatalf("%s generated INSERT SELECT has %d branches, want 1", name, len(q.branches))
		}
		items := q.branches[0].items
		if len(items) != len(cqAlertTargetColumns) {
			t.Fatalf("%s generated INSERT SELECT has %d columns, want %d:\n%s", name, len(items), len(cqAlertTargetColumns), insertSQL)
		}
		var gotCols []string
		for _, it := range items {
			gotCols = append(gotCols, it.name)
		}
		if !slices.Equal(gotCols, cqAlertTargetColumns) {
			t.Fatalf("%s generated INSERT SELECT columns = %v, want %v", name, gotCols, cqAlertTargetColumns)
		}
		payloadBody := items[len(items)-1].body
		structOpen, _ := dashStructOpenParen(payloadBody, 2)
		if len(payloadBody) < 5 || payloadBody[0].up != "TO_JSON" || !payloadBody[1].is("(") || dashClosing(payloadBody, 1) != len(payloadBody)-1 ||
			structOpen < 3 || dashClosing(payloadBody, structOpen) != len(payloadBody)-2 {
			t.Fatalf("%s generated payload expression is not TO_JSON(STRUCT(...)):\n%s", name, insertSQL)
		}
	}
	for _, name := range []string{
		"tool_error_rate_alert.sql",
		"token_budget_burn.sql",
		"agent_latency_p95.sql",
	} {
		t.Run(name, func(t *testing.T) {
			rendered := replacer.Replace(testsupport.ReadRepoText(t, filepath.Join("deploy", "continuous-queries", name)))
			innerSelect, insertSQL, err := parseContinuousQuerySQLVariants(name, rendered, "test-project", "otel")
			if err != nil {
				t.Fatalf("parseContinuousQuerySQLVariants(%q) error = %v", name, err)
			}
			if !strings.Contains(innerSelect, "TO_JSON_STRING(") {
				t.Errorf("%s innerSelect missing TO_JSON_STRING(", name)
			}
			assertInsertSQL(t, name, insertSQL)
		})
	}

	baseSQL := replacer.Replace(testsupport.ReadRepoText(t, filepath.Join("deploy", "continuous-queries", "tool_error_rate_alert.sql")))

	t.Run("rejects_to_json_payload", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,",
			"        TO_JSON(\n          STRUCT(\n            name AS span_name,", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("mutant.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "want TO_JSON_STRING(STRUCT(...)) AS payload") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want TO_JSON_STRING(STRUCT(...)) AS payload error", err)
		}
	})

	t.Run("rejects_non_struct_to_json_string_payload", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,\n            COALESCE(\n              JSON_VALUE(attributes, '$.\"gen_ai.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gcp.vertex.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gen_ai.main_agent.name\"')\n            ) AS agent_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n            JSON_VALUE(attributes, '$.\"error.type\"') AS error_type,\n            status.code AS status_code\n          )\n        ) AS payload",
			"        TO_JSON_STRING(name) AS payload", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("non_struct.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "want TO_JSON_STRING(STRUCT(...)) AS payload") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want TO_JSON_STRING(STRUCT(...)) AS payload error", err)
		}
	})

	t.Run("rejects_legacy_flat_fields", func(t *testing.T) {
		flat := "EXPORT DATA OPTIONS (format = 'CLOUD_PUBSUB', uri = 'u') AS (\n" +
			"  SELECT\n" +
			"    TO_JSON_STRING(\n" +
			"      STRUCT(\n" +
			"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n" +
			"        'TOOL_ERROR' AS alert_kind,\n" +
			"        start_time AS event_time,\n" +
			"        service_name,\n" +
			"        trace_id,\n" +
			"        span_id,\n" +
			"        name AS span_name\n" +
			"      )\n" +
			"    ) AS message\n" +
			"  FROM APPENDS(TABLE `test-project.otel.otel_spans`, CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE)\n" +
			");"
		_, _, err := parseContinuousQuerySQLVariants("flat.sql", flat, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "do not match otel_alerts columns") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want column mismatch error", err)
		}
	})

	t.Run("rejects_extra_named_field_after_payload", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        ) AS payload\n      )\n    ) AS message",
			"        ) AS payload,\n        CURRENT_TIMESTAMP() AS emitted_at\n      )\n    ) AS message", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("extra_named.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "do not match otel_alerts columns") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want column mismatch error", err)
		}
	})

	t.Run("rejects_extra_unnamed_field_after_payload", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        ) AS payload\n      )\n    ) AS message",
			"        ) AS payload,\n        CURRENT_TIMESTAMP()\n      )\n    ) AS message", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("extra_unnamed.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "unnamed field") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want unnamed field error", err)
		}
	})

	t.Run("rejects_extra_field_before_payload", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        span_id,\n        TO_JSON_STRING(",
			"        span_id,\n        name AS extra_col,\n        TO_JSON_STRING(", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("extra_before.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "do not match otel_alerts columns") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want column mismatch error", err)
		}
	})

	t.Run("rejects_reordered_core_columns", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        trace_id,\n        span_id,",
			"        span_id,\n        trace_id,", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("reordered.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "do not match otel_alerts columns") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want column mismatch error", err)
		}
	})

	t.Run("rejects_unnamed_computed_dotted_expression", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        service_name,\n",
			"        'prod:' || s.service_name,\n", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("unnamed_computed.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "unnamed field") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want unnamed field error", err)
		}
	})

	t.Run("accepts_aliased_computed_dotted_expression", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        service_name,\n",
			"        'prod:' || s.service_name AS service_name,\n", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		if _, _, err := parseContinuousQuerySQLVariants("aliased_computed.sql", mutated, "test-project", "otel"); err != nil {
			t.Fatalf("parseContinuousQuerySQLVariants() unexpected err = %v", err)
		}
	})

	t.Run("rejects_trailing_comma_in_outer_struct", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        ) AS payload\n      )\n    ) AS message",
			"        ) AS payload,\n      )\n    ) AS message", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("trailing_comma.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "empty field") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want empty field error", err)
		}
	})

	t.Run("rejects_unnamed_inner_payload_field", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n",
			"            'prod:' || s.tool_name,\n", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("unnamed_inner.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "payload STRUCT contains unnamed field") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want payload unnamed field error", err)
		}
	})

	t.Run("rejects_duplicate_inner_payload_field", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n",
			"            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS Tool_Name,\n", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("dup_inner.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "payload STRUCT contains duplicate field") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want payload duplicate field error", err)
		}
	})

	t.Run("rejects_empty_inner_payload_struct", func(t *testing.T) {
		startIdx := strings.Index(baseSQL, "TO_JSON_STRING(\n          STRUCT(")
		endIdx := strings.Index(baseSQL, ") AS payload")
		if startIdx < 0 || endIdx < 0 || endIdx <= startIdx {
			t.Fatal("could not locate inner payload STRUCT in tool_error_rate_alert.sql")
		}
		mutated := baseSQL[:startIdx] + "TO_JSON_STRING(STRUCT()) AS payload" + baseSQL[endIdx+len(") AS payload"):]
		_, _, err := parseContinuousQuerySQLVariants("empty_inner.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "payload STRUCT must not be empty") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want empty payload STRUCT error", err)
		}
	})

	t.Run("rejects_omitted_comma_between_aliased_inner_payload_fields", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,",
			"            name AS span_name\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("missing_inner_comma.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "payload STRUCT field 0 parse error") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want payload STRUCT parse error", err)
		}
	})

	t.Run("rejects_omitted_comma_before_literal_aliased_outer_field", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n        'TOOL_ERROR' AS alert_kind,",
			"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id\n        'TOOL_ERROR' AS alert_kind,", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, _, err := parseContinuousQuerySQLVariants("missing_outer_literal_comma.sql", mutated, "test-project", "otel")
		if err == nil || !strings.Contains(err.Error(), "outer STRUCT field 0 parse error") {
			t.Fatalf("parseContinuousQuerySQLVariants() err = %v, want outer STRUCT parse error", err)
		}
	})

	t.Run("accepts_trailing_line_comment_before_leading_comma", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n        'TOOL_ERROR' AS alert_kind,\n        start_time AS event_time,\n        service_name,",
			"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id -- key\n        , 'TOOL_ERROR' AS alert_kind,\n        start_time AS event_time,\n        `service_name` -- emitting service\n        ,", 1)
		mutated = strings.Replace(mutated,
			"        ) AS payload\n      )\n    ) AS message",
			"        ) AS payload -- json details\n      )\n    ) AS message", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, insertSQL, err := parseContinuousQuerySQLVariants("leading_comma_comment.sql", mutated, "test-project", "otel")
		if err != nil {
			t.Fatalf("parseContinuousQuerySQLVariants() unexpected err = %v", err)
		}
		wantPrefix := "INSERT INTO `test-project.otel.otel_alerts` (\n  alert_id, alert_kind, event_time, service_name, trace_id, span_id, payload\n)\n"
		if !strings.HasPrefix(insertSQL, wantPrefix) {
			t.Fatalf("parseContinuousQuerySQLVariants() insertSQL missing prefix:\ngot:\n%s\nwant prefix:\n%s", insertSQL, wantPrefix)
		}
		q, err := dashParseSQL(strings.TrimPrefix(insertSQL, wantPrefix))
		if err != nil {
			t.Fatalf("generated INSERT SELECT failed to parse: %v\nSQL:\n%s", err, insertSQL)
		}
		if len(q.branches) != 1 {
			t.Fatalf("generated INSERT SELECT has %d branches, want 1:\n%s", len(q.branches), insertSQL)
		}
		if len(q.branches[0].items) != len(cqAlertTargetColumns) {
			t.Fatalf("generated INSERT SELECT parsed %d items, want %d:\n%s", len(q.branches[0].items), len(cqAlertTargetColumns), insertSQL)
		}
	})

	t.Run("accepts_typed_struct_with_inner_commas_in_payload", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"            status.code AS status_code\n",
			"            status.code AS status_code,\n            STRUCT<id STRING, title STRING>(trace_id, span_id) AS ref\n", 1)
		mutated = strings.Replace(mutated,
			"        service_name,\n",
			"        STRUCT<id STRING, title STRING>(service_name, name).id AS service_name,\n", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, insertSQL, err := parseContinuousQuerySQLVariants("typed_struct.sql", mutated, "test-project", "otel")
		if err != nil {
			t.Fatalf("parseContinuousQuerySQLVariants(%q) = %v, want nil", "typed_struct.sql", err)
		}
		assertInsertSQL(t, "typed_struct.sql", insertSQL)
	})

	t.Run("accepts_typed_outer_struct_with_nested_gt_gt", func(t *testing.T) {
		mutated := strings.Replace(baseSQL,
			"      STRUCT(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n        'TOOL_ERROR' AS alert_kind,\n        start_time AS event_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,\n            COALESCE(\n              JSON_VALUE(attributes, '$.\"gen_ai.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gcp.vertex.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gen_ai.main_agent.name\"')\n            ) AS agent_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n            JSON_VALUE(attributes, '$.\"error.type\"') AS error_type,\n            status.code AS status_code\n          )\n        ) AS payload\n      )",
			"      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING>(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n        'TOOL_ERROR',\n        start_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(STRUCT<span_name STRING, meta STRUCT<id STRING, title STRING>>(name, STRUCT('a', 'b')))\n      )", 1)
		if mutated == baseSQL {
			t.Fatal("mutation did not change tool_error_rate_alert.sql")
		}
		_, insertSQL, err := parseContinuousQuerySQLVariants("typed_outer_struct.sql", mutated, "test-project", "otel")
		if err != nil {
			t.Fatalf("parseContinuousQuerySQLVariants(%q) = %v, want nil", "typed_outer_struct.sql", err)
		}
		assertInsertSQL(t, "typed_outer_struct.sql", insertSQL)
		if !strings.Contains(insertSQL, "TO_JSON(STRUCT<span_name STRING, meta STRUCT<id STRING, title STRING>>(name, STRUCT('a', 'b'))) AS payload") {
			t.Fatalf("parseContinuousQuerySQLVariants(%q) insertSQL = %q, want TO_JSON(STRUCT<...>) AS payload", "typed_outer_struct.sql", insertSQL)
		}
	})

	t.Run("rejects_typed_outer_struct_arity_and_bracket_errors", func(t *testing.T) {
		origOuter := "      STRUCT(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n        'TOOL_ERROR' AS alert_kind,\n        start_time AS event_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,\n            COALESCE(\n              JSON_VALUE(attributes, '$.\"gen_ai.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gcp.vertex.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gen_ai.main_agent.name\"')\n            ) AS agent_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n            JSON_VALUE(attributes, '$.\"error.type\"') AS error_type,\n            status.code AS status_code\n          )\n        ) AS payload\n      )"
		cases := []struct {
			name    string
			repl    string
			wantSub string
		}{
			{
				name: "extra_eighth_declaration",
				repl: "      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING, extra STRING>(\n" +
					"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n" +
					"        'TOOL_ERROR',\n" +
					"        start_time,\n" +
					"        service_name,\n" +
					"        trace_id,\n" +
					"        span_id,\n" +
					"        TO_JSON_STRING(STRUCT<span_name STRING>(name))\n" +
					"      )",
				wantSub: "7 argument(s), want 8",
			},
			{
				name: "outer_extra_closing_bracket",
				repl: "      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING>>(\n" +
					"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n" +
					"        'TOOL_ERROR',\n" +
					"        start_time,\n" +
					"        service_name,\n" +
					"        trace_id,\n" +
					"        span_id,\n" +
					"        TO_JSON_STRING(STRUCT<span_name STRING>(name))\n" +
					"      )",
				wantSub: "TO_JSON_STRING(STRUCT(...)) AS message",
			},
			{
				name: "outer_trailing_type_token",
				repl: "      STRUCT<alert_id STRING INT64, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING>(\n" +
					"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n" +
					"        'TOOL_ERROR',\n" +
					"        start_time,\n" +
					"        service_name,\n" +
					"        trace_id,\n" +
					"        span_id,\n" +
					"        TO_JSON_STRING(STRUCT<span_name STRING>(name))\n" +
					"      )",
				wantSub: "unexpected trailing token",
			},
			{
				name: "inner_extra_closing_bracket",
				repl: "      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING>(\n" +
					"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n" +
					"        'TOOL_ERROR',\n" +
					"        start_time,\n" +
					"        service_name,\n" +
					"        trace_id,\n" +
					"        span_id,\n" +
					"        TO_JSON_STRING(STRUCT<span_name STRING>>(name))\n" +
					"      )",
				wantSub: "outer STRUCT field 6 parse error",
			},
			{
				name: "inner_trailing_type_token",
				repl: "      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING>(\n" +
					"        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n" +
					"        'TOOL_ERROR',\n" +
					"        start_time,\n" +
					"        service_name,\n" +
					"        trace_id,\n" +
					"        span_id,\n" +
					"        TO_JSON_STRING(STRUCT<span_name STRING INT64>(name))\n" +
					"      )",
				wantSub: "unexpected trailing token",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := strings.Replace(baseSQL, origOuter, tc.repl, 1)
				if mutated == baseSQL {
					t.Fatal("mutation did not change tool_error_rate_alert.sql")
				}
				_, _, err := parseContinuousQuerySQLVariants(tc.name+".sql", mutated, "test-project", "otel")
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("parseContinuousQuerySQLVariants(%q) err = %v, want substring %q", tc.name, err, tc.wantSub)
				}
			})
		}
	})
}

// dashTokEnd returns the byte offset immediately after tok in the source string
// from which tok was tokenized.
func dashTokEnd(tok dashTok) int {
	switch tok.kind {
	case dashIdent:
		return tok.pos + len(tok.text) + 2
	case dashParam:
		return tok.pos + len(tok.text) + 1
	default:
		return tok.pos + len(tok.text)
	}
}

// parseContinuousQuerySQLVariants parses a rendered Continuous Queries EXPORT
// DATA statement and derives (1) the inner SELECT ... FROM APPENDS(...) query
// and (2) the 7-column INSERT INTO `<project>.<dataset>.otel_alerts` table-sink
// variant. It parses the outer STRUCT(...) at its own nesting depth so extra
// named or unnamed fields, reordered columns, or non-TO_JSON_STRING(STRUCT(...))
// payload expressions fail closed.
func parseContinuousQuerySQLVariants(name, rendered, project, dataset string) (innerSelect, insertSQL string, err error) {
	toks, err := dashTokenize(rendered)
	if err != nil {
		return "", "", fmt.Errorf("%s failed to tokenize EXPORT DATA statement: %w", name, err)
	}
	asOpen := -1
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].depth == 0 && toks[i].up == "AS" && toks[i+1].is("(") {
			asOpen = i + 1
			break
		}
	}
	if asOpen < 0 {
		return "", "", fmt.Errorf("%s missing 'AS (' in EXPORT DATA block", name)
	}
	asClose := dashClosing(toks, asOpen)
	if asClose < 0 {
		return "", "", fmt.Errorf("%s missing closing ')' in EXPORT DATA block", name)
	}
	trailing := toks[asClose+1:]
	if len(trailing) > 1 || (len(trailing) == 1 && !trailing[0].is(";")) {
		return "", "", fmt.Errorf("%s has unexpected trailing tokens after EXPORT DATA block", name)
	}
	innerSelect = strings.TrimSpace(rendered[toks[asOpen].pos+1 : toks[asClose].pos])

	innerToks, err := dashTokenize(innerSelect)
	if err != nil {
		return "", "", fmt.Errorf("%s failed to tokenize inner SELECT: %w", name, err)
	}
	if len(innerToks) == 0 || innerToks[0].up != "SELECT" {
		return "", "", fmt.Errorf("%s inner query does not start with SELECT", name)
	}
	fromIdx := -1
	for i := 1; i < len(innerToks); i++ {
		if innerToks[i].depth == 0 && innerToks[i].up == "FROM" {
			fromIdx = i
			break
		}
	}
	if fromIdx < 0 {
		return "", "", fmt.Errorf("%s inner SELECT missing top-level FROM clause", name)
	}
	selectToks := innerToks[1:fromIdx]
	if len(selectToks) == 0 {
		return "", "", fmt.Errorf("%s inner SELECT has empty projection list", name)
	}
	for _, t := range selectToks {
		if t.depth == 0 && t.is(",") {
			return "", "", fmt.Errorf("%s inner SELECT must project only TO_JSON_STRING(STRUCT(...)) AS message", name)
		}
	}
	msgItem, err := dashParseItemShallow(selectToks, 0)
	if err != nil || msgItem.name != "message" || !dashIsToJSONStringStruct(msgItem.body) {
		return "", "", fmt.Errorf("%s inner SELECT must be TO_JSON_STRING(STRUCT(...)) AS message", name)
	}

	structOpen, isTypedOuter := dashStructOpenParen(msgItem.body, 2)
	if structOpen < 0 {
		return "", "", fmt.Errorf("%s outer STRUCT is malformed", name)
	}
	structClose := dashClosing(msgItem.body, structOpen)
	if structClose < 0 {
		return "", "", fmt.Errorf("%s missing closing ')' for outer STRUCT", name)
	}
	var outerSpecNames []string
	if isTypedOuter {
		var specErr error
		outerSpecNames, specErr = dashTypedStructSpecNames(msgItem.body, 2, structOpen)
		if specErr != nil {
			return "", "", fmt.Errorf("%s %s", name, specErr.Error())
		}
	}
	outerSlice := msgItem.body[structOpen+1 : structClose]
	outerDepth := msgItem.body[structOpen].depth + 1

	type structField struct {
		item   dashItem
		raw    string
		endPos int
	}
	var fields []structField
	var fieldNames []string
	inTypeSpec := dashTypeSpecMask(outerSlice)
	start := 0
	for k := 0; k <= len(outerSlice); k++ {
		if k < len(outerSlice) && (outerSlice[k].depth != outerDepth || !outerSlice[k].is(",") || inTypeSpec[k]) {
			continue
		}
		if k == start {
			return "", "", fmt.Errorf("%s outer STRUCT contains empty field", name)
		}
		fToks := outerSlice[start:k]
		parseFn := dashParseItem
		isNamedPayload := len(fToks) >= 3 && fToks[len(fToks)-2].up == "AS" &&
			fToks[len(fToks)-1].text == "payload" &&
			dashIsToJSONStringStruct(fToks[:len(fToks)-2])
		isTypedPayload := isTypedOuter && len(fields) < len(outerSpecNames) &&
			outerSpecNames[len(fields)] == "payload" &&
			dashIsToJSONStringStruct(fToks)
		if isNamedPayload || isTypedPayload {
			parseFn = dashParseItemShallow
		}
		it, parseErr := parseFn(fToks, outerDepth)
		if parseErr != nil {
			return "", "", fmt.Errorf("%s outer STRUCT field %d parse error: %w", name, len(fields), parseErr)
		}
		if isTypedOuter && !it.star && len(it.body) != len(fToks) {
			return "", "", fmt.Errorf("%s outer STRUCT field %d in typed STRUCT must not use AS alias", name, len(fields))
		}
		if it.star {
			return "", "", fmt.Errorf("%s outer STRUCT must not use wildcard *", name)
		}
		fieldName := it.name
		if isTypedOuter {
			fieldName = ""
			if len(fields) < len(outerSpecNames) {
				fieldName = outerSpecNames[len(fields)]
			}
		}
		if fieldName == "" {
			return "", "", fmt.Errorf("%s outer STRUCT contains unnamed field at position %d", name, len(fields))
		}
		endPos := dashTokEnd(fToks[len(fToks)-1])
		fields = append(fields, structField{
			item:   it,
			raw:    strings.TrimSpace(innerSelect[fToks[0].pos:endPos]),
			endPos: endPos,
		})
		fieldNames = append(fieldNames, fieldName)
		start = k + 1
	}

	if isTypedOuter && len(fields) != len(outerSpecNames) {
		return "", "", fmt.Errorf("%s outer STRUCT has %d argument(s), want %d for type specification", name, len(fields), len(outerSpecNames))
	}
	if !slices.Equal(fieldNames, cqAlertTargetColumns) {
		return "", "", fmt.Errorf("%s outer STRUCT fields %v do not match otel_alerts columns %v", name, fieldNames, cqAlertTargetColumns)
	}
	payloadField := fields[len(fields)-1]
	if !dashIsToJSONStringStruct(payloadField.item.body) {
		return "", "", fmt.Errorf("%s payload field = %q, want TO_JSON_STRING(STRUCT(...)) AS payload", name, payloadField.raw)
	}
	if _, pProbs := dashValidateInnerPayloadStructFields(payloadField.item.body); len(pProbs) > 0 {
		return "", "", fmt.Errorf("%s %s", name, pProbs[0])
	}

	selectExprs := make([]string, len(fields))
	for i := 0; i < len(fields)-1; i++ {
		expr := fields[i].raw
		if isTypedOuter && fields[i].item.name != cqAlertTargetColumns[i] {
			expr += " AS " + cqAlertTargetColumns[i]
		}
		selectExprs[i] = expr
	}
	// Replace only the outer payload TO_JSON_STRING( wrapper with TO_JSON( for
	// the BigQuery JSON column in otel_alerts.
	payloadOpenPos := payloadField.item.body[1].pos
	payloadExpr := strings.TrimSpace("TO_JSON(" + innerSelect[payloadOpenPos+1:payloadField.endPos])
	if isTypedOuter {
		payloadExpr += " AS " + cqAlertTargetColumns[len(fields)-1]
	}
	selectExprs[len(fields)-1] = payloadExpr

	fromTail := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(innerSelect[innerToks[fromIdx].pos:]), ";"))
	insertSQL = fmt.Sprintf(
		"INSERT INTO `%s.%s.otel_alerts` (\n  %s\n)\nSELECT\n  %s\n%s;",
		project, dataset,
		strings.Join(cqAlertTargetColumns, ", "),
		strings.Join(selectExprs, ",\n  "),
		fromTail,
	)
	return innerSelect, insertSQL, nil
}
