// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// openInferenceRow mirrors the normalized projection produced by
// OpenInferenceGenAISpansViewQuery for offline fixture verification of OTel
// gen_ai.* precedence over OpenInference fallbacks.
type openInferenceRow struct {
	OperationName         string
	OpenInferenceSpanKind string
	System                string
	ProviderName          string
	RequestModel          string
	ResponseModel         string
	AgentName             string
	ConversationID        string
	ADKSessionID          string
	ADKUserID             string
	InputTokens           *int64
	OutputTokens          *int64
	TotalTokens           *int64
	InvocationParameters  string
	ToolName              string
	InputValue            string
	OutputValue           string
}

func jsonScalarString(attrs map[string]any, key string) string {
	v, ok := attrs[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func jsonValueOrStringified(attrs map[string]any, key string) string {
	v, ok := attrs[key]
	if !ok || v == nil {
		return ""
	}
	if s := jsonScalarString(attrs, key); s != "" {
		return s
	}
	if _, isStr := v.(string); isStr {
		return ""
	}
	raw, err := json.Marshal(v)
	if err != nil || string(raw) == "null" {
		return ""
	}
	return string(raw)
}

func laxInt64Attr(attrs map[string]any, key string) *int64 {
	v, ok := attrs[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case int64:
		n := x
		return &n
	case int:
		n := int64(x)
		return &n
	case float64:
		if float64(int64(x)) == x {
			n := int64(x)
			return &n
		}
		return nil
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
			return &n
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil && float64(int64(f)) == f {
			n := int64(f)
			return &n
		}
		return nil
	default:
		return nil
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func firstNonNilInt64(vals ...*int64) *int64 {
	for _, v := range vals {
		if v != nil {
			n := *v
			return &n
		}
	}
	return nil
}

func mapOpenInferenceSpanKind(kind string) string {
	trimmed := strings.TrimSpace(kind)
	if trimmed == "" {
		return ""
	}
	switch strings.ToUpper(trimmed) {
	case "LLM":
		return "chat"
	case "TOOL":
		return "execute_tool"
	case "AGENT":
		return "invoke_agent"
	case "EMBEDDING":
		return "embeddings"
	default:
		return strings.ToLower(trimmed)
	}
}

// projectOpenInferenceSpan evaluates the exact COALESCE semantics of
// OpenInferenceGenAISpansViewQuery against an in-memory span attribute map.
func projectOpenInferenceSpan(serviceName string, attrs map[string]any) (openInferenceRow, bool) {
	matches := jsonScalarString(attrs, "gen_ai.operation.name") != "" ||
		jsonScalarString(attrs, "gen_ai.system") != "" ||
		jsonScalarString(attrs, "gen_ai.provider.name") != "" ||
		jsonScalarString(attrs, "gcp.vertex.agent.invocation_id") != "" ||
		jsonScalarString(attrs, "gen_ai.main_agent.name") != "" ||
		jsonScalarString(attrs, "gen_ai.main_agent.id") != "" ||
		jsonScalarString(attrs, "openinference.span.kind") != "" ||
		jsonScalarString(attrs, "llm.model_name") != "" ||
		laxInt64Attr(attrs, "llm.token_count.prompt") != nil ||
		laxInt64Attr(attrs, "llm.token_count.completion") != nil ||
		laxInt64Attr(attrs, "llm.token_count.total") != nil ||
		jsonValueOrStringified(attrs, "llm.invocation_parameters") != "" ||
		jsonScalarString(attrs, "tool.name") != "" ||
		jsonValueOrStringified(attrs, "input.value") != "" ||
		jsonValueOrStringified(attrs, "output.value") != ""
	if !matches {
		return openInferenceRow{}, false
	}

	genAIIn := laxInt64Attr(attrs, "gen_ai.usage.input_tokens")
	genAIOut := laxInt64Attr(attrs, "gen_ai.usage.output_tokens")
	oiPrompt := laxInt64Attr(attrs, "llm.token_count.prompt")
	oiComp := laxInt64Attr(attrs, "llm.token_count.completion")
	oiTotal := laxInt64Attr(attrs, "llm.token_count.total")

	var total *int64
	switch {
	case genAIIn != nil || genAIOut != nil:
		var sum int64
		if v := firstNonNilInt64(genAIIn, oiPrompt); v != nil {
			sum += *v
		}
		if v := firstNonNilInt64(genAIOut, oiComp); v != nil {
			sum += *v
		}
		total = &sum
	case oiTotal != nil:
		n := *oiTotal
		total = &n
	case oiPrompt != nil || oiComp != nil:
		var sum int64
		if oiPrompt != nil {
			sum += *oiPrompt
		}
		if oiComp != nil {
			sum += *oiComp
		}
		total = &sum
	}

	oiKind := jsonScalarString(attrs, "openinference.span.kind")
	return openInferenceRow{
		OperationName:         firstNonEmpty(jsonScalarString(attrs, "gen_ai.operation.name"), mapOpenInferenceSpanKind(oiKind)),
		OpenInferenceSpanKind: oiKind,
		System:                firstNonEmpty(jsonScalarString(attrs, "gen_ai.system"), jsonScalarString(attrs, "gen_ai.provider.name")),
		ProviderName:          jsonScalarString(attrs, "gen_ai.provider.name"),
		RequestModel:          firstNonEmpty(jsonScalarString(attrs, "gen_ai.request.model"), jsonScalarString(attrs, "llm.model_name")),
		ResponseModel:         firstNonEmpty(jsonScalarString(attrs, "gen_ai.response.model"), jsonScalarString(attrs, "llm.model_name")),
		AgentName:             firstNonEmpty(jsonScalarString(attrs, "gen_ai.agent.name"), jsonScalarString(attrs, "gcp.vertex.agent.name"), serviceName),
		ConversationID:        firstNonEmpty(jsonScalarString(attrs, "gen_ai.conversation.id"), jsonScalarString(attrs, "gcp.vertex.agent.session_id"), jsonScalarString(attrs, "session.id")),
		ADKSessionID:          firstNonEmpty(jsonScalarString(attrs, "gcp.vertex.agent.session_id"), jsonScalarString(attrs, "gen_ai.conversation.id"), jsonScalarString(attrs, "session.id")),
		ADKUserID:             firstNonEmpty(jsonScalarString(attrs, "user.id"), jsonScalarString(attrs, "gen_ai.user.id")),
		InputTokens:           firstNonNilInt64(genAIIn, oiPrompt),
		OutputTokens:          firstNonNilInt64(genAIOut, oiComp),
		TotalTokens:           total,
		InvocationParameters:  jsonValueOrStringified(attrs, "llm.invocation_parameters"),
		ToolName:              firstNonEmpty(jsonScalarString(attrs, "gen_ai.tool.name"), jsonScalarString(attrs, "tool.name")),
		InputValue:            firstNonEmpty(jsonValueOrStringified(attrs, "gen_ai.input.messages"), jsonValueOrStringified(attrs, "input.value")),
		OutputValue:           firstNonEmpty(jsonValueOrStringified(attrs, "gen_ai.output.messages"), jsonValueOrStringified(attrs, "output.value")),
	}, true
}

func TestOpenInferenceViewQueryAndDDL(t *testing.T) {
	if OpenInferenceGenAISpansViewName != "v_openinference_gen_ai_spans" {
		t.Fatalf("OpenInferenceGenAISpansViewName = %q, want v_openinference_gen_ai_spans", OpenInferenceGenAISpansViewName)
	}

	query, err := OpenInferenceGenAISpansViewQuery("my-proj", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("OpenInferenceGenAISpansViewQuery returned error: %v", err)
	}
	ddl, err := OpenInferenceGenAISpansViewDDL("my-proj", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("OpenInferenceGenAISpansViewDDL returned error: %v", err)
	}

	wantDDLHeader := "CREATE OR REPLACE VIEW `my-proj.otel_ds.v_openinference_gen_ai_spans` AS"
	if !strings.Contains(ddl, wantDDLHeader) {
		t.Errorf("DDL missing header %q:\n%s", wantDDLHeader, ddl)
	}
	if !strings.Contains(ddl, strings.TrimSpace(query)) {
		t.Errorf("DDL does not embed OpenInferenceGenAISpansViewQuery body")
	}

	// Partition-filter pushdown: reads otel_spans_dedup and passes start_time through directly.
	if !strings.Contains(query, "FROM `my-proj.otel_ds.otel_spans_dedup`") {
		t.Errorf("query must read from otel_spans_dedup:\n%s", query)
	}
	if !strings.Contains(query, "\n  start_time,\n") {
		t.Errorf("query must pass start_time through directly for partition-filter pushdown:\n%s", query)
	}
	if strings.Contains(strings.ToUpper(query), "GROUP BY") || strings.Contains(strings.ToUpper(query), "JOIN") {
		t.Errorf("opt-in normalization view must stay single-table and partition-prunable (no JOIN/GROUP BY):\n%s", query)
	}

	// CLS safety: never project or touch policy-tagged status.message / status_message or raw bags.
	for _, forbidden := range []string{
		"status.message",
		"status_message",
		"span_status_message",
		"\n  object_refs,",
		"\n  attributes,",
		"\n  resource,",
		"\n  instrumentation_scope,",
		"\n  events,",
		"\n  links,",
	} {
		if strings.Contains(query, forbidden) {
			t.Errorf("query must not reference or project CLS/raw column %q", forbidden)
		}
	}

	// Precedence checks: official OTel gen_ai.* key must appear before OpenInference fallback inside each column's COALESCE.
	precedencePairs := []struct {
		alias    string
		primary  string
		fallback string
	}{
		{"AS gen_ai_operation_name,", `'$."gen_ai.operation.name"'`, `'$."openinference.span.kind"'`},
		{"AS gen_ai_request_model,", `'$."gen_ai.request.model"'`, `'$."llm.model_name"'`},
		{"AS gen_ai_response_model,", `'$."gen_ai.response.model"'`, `'$."llm.model_name"'`},
		{"AS gen_ai_usage_input_tokens,", `attributes['gen_ai.usage.input_tokens']`, `attributes['llm.token_count.prompt']`},
		{"AS gen_ai_usage_output_tokens,", `attributes['gen_ai.usage.output_tokens']`, `attributes['llm.token_count.completion']`},
		{"AS gen_ai_tool_name,", `'$."gen_ai.tool.name"'`, `'$."tool.name"'`},
		{"AS gen_ai_conversation_id,", `'$."gen_ai.conversation.id"'`, `'$."session.id"'`},
		{"AS input_value,", `'$."gen_ai.input.messages"'`, `'$."input.value"'`},
		{"AS output_value,", `'$."gen_ai.output.messages"'`, `'$."output.value"'`},
	}
	for _, pair := range precedencePairs {
		endIdx := strings.Index(query, pair.alias)
		if endIdx < 0 {
			t.Errorf("column alias %q not found in query", pair.alias)
			continue
		}
		exprStart := strings.LastIndex(query[:endIdx], "\n  COALESCE(")
		if exprStart < 0 {
			t.Errorf("%q: COALESCE expression start not found before alias", pair.alias)
			continue
		}
		expr := query[exprStart:endIdx]
		pIdx := strings.Index(expr, pair.primary)
		fIdx := strings.Index(expr, pair.fallback)
		if pIdx < 0 {
			t.Errorf("%q: primary key %s not found in expression:\n%s", pair.alias, pair.primary, expr)
			continue
		}
		if fIdx < 0 {
			t.Errorf("%q: fallback key %s not found in expression:\n%s", pair.alias, pair.fallback, expr)
			continue
		}
		if pIdx >= fIdx {
			t.Errorf("%q: primary key %s (idx %d) must precede OpenInference fallback %s (idx %d)", pair.alias, pair.primary, pIdx, pair.fallback, fIdx)
		}
	}

	// Required OpenInference attributes must all appear in the normalization query.
	requiredKeys := []string{
		"llm.model_name",
		"llm.token_count.prompt",
		"llm.token_count.completion",
		"llm.token_count.total",
		"llm.invocation_parameters",
		"tool.name",
		"input.value",
		"output.value",
		"openinference.span.kind",
		"session.id",
		"user.id",
	}
	for _, key := range requiredKeys {
		if !strings.Contains(query, key) {
			t.Errorf("query missing required OpenInference attribute %q", key)
		}
	}
}

func TestOpenInferenceViewIdentifierValidation(t *testing.T) {
	validProjects := []string{"my-project", "example.com:my-proj_1", "p1"}
	for _, proj := range validProjects {
		q, err := OpenInferenceGenAISpansViewQuery(proj, "otel_ds", "otel_spans")
		if err != nil {
			t.Errorf("project %q unexpectedly rejected: %v", proj, err)
			continue
		}
		if !strings.Contains(q, "`"+proj+".otel_ds.otel_spans_dedup`") {
			t.Errorf("query did not quote project %q cleanly", proj)
		}
	}

	badCases := []struct {
		name               string
		project, ds, table string
	}{
		{"empty_project", "", "otel_ds", "otel_spans"},
		{"project_backtick_injection", "proj`; DROP TABLE x; --", "otel_ds", "otel_spans"},
		{"project_leading_dash", "-badproj", "otel_ds", "otel_spans"},
		{"empty_dataset", "my-proj", "", "otel_spans"},
		{"dataset_hyphen", "my-proj", "otel-ds", "otel_spans"},
		{"dataset_backtick", "my-proj", "otel`ds", "otel_spans"},
		{"empty_table", "my-proj", "otel_ds", ""},
		{"table_dot_injection", "my-proj", "otel_ds", "a.b"},
		{"table_space", "my-proj", "otel_ds", "otel spans"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := OpenInferenceGenAISpansViewQuery(tc.project, tc.ds, tc.table); err == nil {
				t.Errorf("OpenInferenceGenAISpansViewQuery(%q, %q, %q) succeeded, want error", tc.project, tc.ds, tc.table)
			}
			if _, err := OpenInferenceGenAISpansViewDDL(tc.project, tc.ds, tc.table); err == nil {
				t.Errorf("OpenInferenceGenAISpansViewDDL(%q, %q, %q) succeeded, want error", tc.project, tc.ds, tc.table)
			}
		})
	}
}

func TestOpenInferenceViewIsStrictlyOptIn(t *testing.T) {
	if slices.Contains(SpanCompanionViewOrder, OpenInferenceGenAISpansViewName) {
		t.Fatalf("SpanCompanionViewOrder must not auto-include opt-in view %q", OpenInferenceGenAISpansViewName)
	}
	views := CompanionViewsMetadataForContract(
		DefaultContract,
		"my-proj",
		"otel_ds",
		"otel_spans",
		"otel_logs",
		true,
	)
	if _, exists := views[OpenInferenceGenAISpansViewName]; exists {
		t.Fatalf("CompanionViewsMetadataForContract must not auto-create opt-in view %q", OpenInferenceGenAISpansViewName)
	}
	logViews := CompanionViewsMetadataForContract(
		DefaultContract,
		"my-proj",
		"otel_ds",
		"otel_spans",
		"otel_logs",
		false,
	)
	if _, exists := logViews[OpenInferenceGenAISpansViewName]; exists {
		t.Fatalf("CompanionViewsMetadataForContract (logs) must not auto-create opt-in view %q", OpenInferenceGenAISpansViewName)
	}
}

func TestOpenInferenceNormalizationFixtures(t *testing.T) {
	ptr := func(v int64) *int64 { return &v }
	eqInt64Ptr := func(a, b *int64) bool {
		if a == nil || b == nil {
			return a == b
		}
		return *a == *b
	}

	t.Run("otel_genai_precedence_over_openinference", func(t *testing.T) {
		attrs := map[string]any{
			"gen_ai.operation.name":      "chat",
			"openinference.span.kind":    "TOOL",
			"gen_ai.provider.name":       "gcp.vertex_ai",
			"gen_ai.request.model":       "gemini-2.5-pro",
			"gen_ai.response.model":      "gemini-2.5-pro-001",
			"llm.model_name":             "fallback-model",
			"gen_ai.usage.input_tokens":  int64(120),
			"gen_ai.usage.output_tokens": int64(30),
			"llm.token_count.prompt":     int64(999),
			"llm.token_count.completion": int64(888),
			"llm.token_count.total":      int64(1887),
			"gen_ai.tool.name":           "otel_tool",
			"tool.name":                  "oi_tool",
			"gen_ai.conversation.id":     "conv-otel",
			"session.id":                 "sess-oi",
			"user.id":                    "user-1",
			"gen_ai.user.id":             "user-2",
			"gen_ai.input.messages":      `[{"role":"user","content":"hi"}]`,
			"input.value":                "oi input",
			"gen_ai.output.messages":     `[{"role":"assistant","content":"hello"}]`,
			"output.value":               "oi output",
			"llm.invocation_parameters":  map[string]any{"temperature": 0.2},
		}
		row, ok := projectOpenInferenceSpan("svc", attrs)
		if !ok {
			t.Fatal("expected span to match filter")
		}
		if row.OperationName != "chat" {
			t.Errorf("OperationName = %q, want chat", row.OperationName)
		}
		if row.RequestModel != "gemini-2.5-pro" || row.ResponseModel != "gemini-2.5-pro-001" {
			t.Errorf("models = (%q, %q), want (gemini-2.5-pro, gemini-2.5-pro-001)", row.RequestModel, row.ResponseModel)
		}
		if !eqInt64Ptr(row.InputTokens, ptr(120)) || !eqInt64Ptr(row.OutputTokens, ptr(30)) || !eqInt64Ptr(row.TotalTokens, ptr(150)) {
			t.Errorf("tokens = (%v, %v, %v), want (120, 30, 150)", row.InputTokens, row.OutputTokens, row.TotalTokens)
		}
		if row.ToolName != "otel_tool" {
			t.Errorf("ToolName = %q, want otel_tool", row.ToolName)
		}
		if row.ConversationID != "conv-otel" || row.ADKSessionID != "conv-otel" {
			t.Errorf("sessions = (%q, %q), want conv-otel", row.ConversationID, row.ADKSessionID)
		}
		if row.ADKUserID != "user-1" {
			t.Errorf("ADKUserID = %q, want user-1", row.ADKUserID)
		}
		if row.InputValue != `[{"role":"user","content":"hi"}]` || row.OutputValue != `[{"role":"assistant","content":"hello"}]` {
			t.Errorf("input/output = (%q, %q)", row.InputValue, row.OutputValue)
		}
		if row.InvocationParameters != `{"temperature":0.2}` {
			t.Errorf("InvocationParameters = %q, want JSON object string", row.InvocationParameters)
		}
	})

	t.Run("pure_openinference_fallback", func(t *testing.T) {
		attrs := map[string]any{
			"openinference.span.kind":    "LLM",
			"llm.model_name":             "gpt-4o-mini",
			"llm.token_count.prompt":     "250",
			"llm.token_count.completion": "75",
			"llm.token_count.total":      int64(330),
			"llm.invocation_parameters":  `{"temperature":0.1,"max_tokens":512}`,
			"tool.name":                  "search_docs",
			"session.id":                 "oi-session-42",
			"user.id":                    "oi-user-7",
			"input.value":                "summarize quarterly report",
			"output.value":               map[string]any{"summary": "growth +12%"},
		}
		row, ok := projectOpenInferenceSpan("oi-svc", attrs)
		if !ok {
			t.Fatal("expected pure OpenInference span to match filter")
		}
		if row.OperationName != "chat" || row.OpenInferenceSpanKind != "LLM" {
			t.Errorf("kind/op = (%q, %q), want (LLM, chat)", row.OpenInferenceSpanKind, row.OperationName)
		}
		if row.RequestModel != "gpt-4o-mini" || row.ResponseModel != "gpt-4o-mini" {
			t.Errorf("models = (%q, %q), want gpt-4o-mini", row.RequestModel, row.ResponseModel)
		}
		if !eqInt64Ptr(row.InputTokens, ptr(250)) || !eqInt64Ptr(row.OutputTokens, ptr(75)) || !eqInt64Ptr(row.TotalTokens, ptr(330)) {
			t.Errorf("tokens = (%v, %v, %v), want (250, 75, 330)", row.InputTokens, row.OutputTokens, row.TotalTokens)
		}
		if row.ToolName != "search_docs" {
			t.Errorf("ToolName = %q, want search_docs", row.ToolName)
		}
		if row.ConversationID != "oi-session-42" || row.ADKSessionID != "oi-session-42" || row.ADKUserID != "oi-user-7" {
			t.Errorf("session/user = (%q, %q, %q)", row.ConversationID, row.ADKSessionID, row.ADKUserID)
		}
		if row.InputValue != "summarize quarterly report" || row.OutputValue != `{"summary":"growth +12%"}` {
			t.Errorf("input/output = (%q, %q)", row.InputValue, row.OutputValue)
		}
		if row.InvocationParameters != `{"temperature":0.1,"max_tokens":512}` {
			t.Errorf("InvocationParameters = %q", row.InvocationParameters)
		}
	})

	t.Run("mixed_trace_produces_unified_projections", func(t *testing.T) {
		trace := []map[string]any{
			{
				"gen_ai.operation.name":      "invoke_agent",
				"gen_ai.agent.name":          "planner",
				"gen_ai.conversation.id":     "sess-shared",
				"gen_ai.usage.input_tokens":  int64(100),
				"gen_ai.usage.output_tokens": int64(20),
			},
			{
				"openinference.span.kind":    "TOOL",
				"tool.name":                  "bq_query",
				"session.id":                 "sess-shared",
				"user.id":                    "alice",
				"llm.token_count.prompt":     int64(40),
				"llm.token_count.completion": int64(10),
			},
			{
				"http.request.method": "GET",
			},
		}
		var rows []openInferenceRow
		for _, span := range trace {
			if row, ok := projectOpenInferenceSpan("mixed-svc", span); ok {
				rows = append(rows, row)
			}
		}
		if len(rows) != 2 {
			t.Fatalf("matched %d spans, want 2 (non-GenAI HTTP span excluded)", len(rows))
		}
		if rows[0].ConversationID != rows[1].ConversationID || rows[0].ConversationID != "sess-shared" {
			t.Errorf("unified session mismatch: %q vs %q", rows[0].ConversationID, rows[1].ConversationID)
		}
		if rows[1].OperationName != "execute_tool" || rows[1].ToolName != "bq_query" {
			t.Errorf("OpenInference tool span = (%q, %q), want (execute_tool, bq_query)", rows[1].OperationName, rows[1].ToolName)
		}
		if !eqInt64Ptr(rows[1].TotalTokens, ptr(50)) {
			t.Errorf("computed prompt+completion total = %v, want 50", rows[1].TotalTokens)
		}
	})
}
