// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"math"
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// serviceSpanChains are the columns v_service_spans promotes from attributes.
var serviceSpanChains = []attrChain{
	{alias: "http_request_method", keys: []string{"http.request.method"}},
	{alias: "http_response_status_code", keys: []string{"http.response.status_code"}, asInt: true},
	{alias: "http_route", keys: []string{"http.route"}},
	{alias: "url_path", keys: []string{"url.path"}},
	{alias: "url_scheme", keys: []string{"url.scheme"}},
	{alias: "url_full", keys: []string{"url.full"}},
	{alias: "server_address", keys: []string{"server.address"}},
	{alias: "server_port", keys: []string{"server.port"}, asInt: true},
	{alias: "rpc_system", keys: []string{"rpc.system.name", "rpc.system"}},
	{alias: "rpc_service", keys: []string{"rpc.service"}},
	{alias: "rpc_method", keys: []string{"rpc.method"}},
	{alias: "rpc_status_code", keys: []string{"rpc.status_code", "rpc.response.status_code", "rpc.grpc.status_code"}},
	{alias: "error_type", keys: []string{"error.type"}},
}

// httpRequestChains are the columns v_http_requests promotes from attributes.
var httpRequestChains = []attrChain{
	{alias: "http_request_method", keys: []string{"http.request.method"}},
	{alias: "http_response_status_code", keys: []string{"http.response.status_code"}, asInt: true},
	{alias: "http_route", keys: []string{"http.route"}},
	{alias: "url_path", keys: []string{"url.path"}},
	{alias: "url_scheme", keys: []string{"url.scheme"}},
	{alias: "url_full", keys: []string{"url.full"}},
	{alias: "server_address", keys: []string{"server.address"}},
	{alias: "server_port", keys: []string{"server.port"}, asInt: true},
	{alias: "error_type", keys: []string{"error.type"}},
}

// redIsError models the OTel-compliant RED error predicate:
// status.code = 2 (Error) is always an error; an explicit status.code = 1 (Ok)
// suppresses inferred error signals (error.type and HTTP 500..599).
func redIsError(statusCode int64, hasStatusCode bool, hasErrorType bool, httpStatus int64, hasHTTPStatus bool) bool {
	if hasStatusCode && statusCode == 2 {
		return true
	}
	if hasStatusCode && statusCode == 1 {
		return false
	}
	return hasErrorType || (hasHTTPStatus && httpStatus >= 500 && httpStatus <= 599)
}

func httpStatusClass(code int64, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	switch {
	case code >= 100 && code <= 199:
		return "1xx", true
	case code >= 200 && code <= 299:
		return "2xx", true
	case code >= 300 && code <= 399:
		return "3xx", true
	case code >= 400 && code <= 499:
		return "4xx", true
	case code >= 500 && code <= 599:
		return "5xx", true
	default:
		return "", false
	}
}

func quantileOffset(sorted []float64, offset int) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Round(float64(offset) * float64(len(sorted)-1) / 100.0))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func projectREDCommonSpan(s map[string]any) (map[string]any, int64, bool) {
	row := make(map[string]any)
	for _, col := range []string{
		"start_time", "end_time", "duration_nano", "trace_id", "span_id",
		"parent_span_id", "service_name", "attributes", "resource", "instrumentation_scope",
	} {
		if v, ok := s[col]; ok && v != nil {
			row[col] = v
		}
	}
	if name, ok := s["name"]; ok && name != nil {
		row["span_name"] = name
	}
	if kind, ok := s["kind"]; ok && kind != nil {
		row["span_kind"] = kind
	}
	if kindName, ok := s["kind_name"]; ok && kindName != nil {
		row["span_kind_name"] = kindName
	}
	var statusCode int64
	var hasStatusCode bool
	if st, ok := s["status"].(map[string]any); ok {
		if code, ok := colInt(st, "code"); ok {
			row["status_code"] = code
			statusCode = code
			hasStatusCode = true
		}
		if msg, ok := st["message"]; ok && msg != nil {
			row["status_message"] = msg
		}
	}
	if ns, ok := colInt(s, "duration_nano"); ok {
		row["duration_ms"] = math.Round(float64(ns)/1e6*1000) / 1000
	}
	return row, statusCode, hasStatusCode
}

// serviceSpansView evaluates v_service_spans over the rows of the span table.
func serviceSpansView(t testing.TB, rawSpans []map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, s := range spansDedup.apply(rawSpans) {
		a := parseAttrs(t, s)
		row, statusCode, hasStatusCode := projectREDCommonSpan(s)
		for _, c := range serviceSpanChains {
			if v := c.eval(s, a); v != nil {
				row[c.alias] = v
			}
		}
		_, hasET := colString(row, "error_type")
		httpStatus, hasHTTPStatus := colInt(row, "http_response_status_code")
		row["is_error"] = redIsError(statusCode, hasStatusCode, hasET, httpStatus, hasHTTPStatus)
		out = append(out, row)
	}
	return out
}

// httpRequestsView evaluates v_http_requests over the rows of the span table.
func httpRequestsView(t testing.TB, rawSpans []map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, s := range spansDedup.apply(rawSpans) {
		a := parseAttrs(t, s)
		_, hasMethod := a.jsonValue("http.request.method")
		_, hasRoute := a.jsonValue("http.route")
		_, hasStatus := a.laxInt64("http.response.status_code")
		if !hasMethod && !hasRoute && !hasStatus {
			continue
		}
		row, statusCode, hasStatusCode := projectREDCommonSpan(s)
		for _, c := range httpRequestChains {
			if v := c.eval(s, a); v != nil {
				row[c.alias] = v
			}
		}
		httpStatus, hasHTTPStatus := colInt(row, "http_response_status_code")
		if cls, ok := httpStatusClass(httpStatus, hasHTTPStatus); ok {
			row["http_status_class"] = cls
		}
		_, hasET := colString(row, "error_type")
		row["is_error"] = redIsError(statusCode, hasStatusCode, hasET, httpStatus, hasHTTPStatus)
		out = append(out, row)
	}
	return out
}

// errorSummaryView evaluates v_error_summary over the rows of the span table,
// including deterministic sorted-rank quantile approximations for small test buckets.
func errorSummaryView(t testing.TB, rawSpans []map[string]any) []map[string]any {
	t.Helper()
	spans := serviceSpansView(t, rawSpans)
	groups := make(map[string]map[string]any)
	errCounts := make(map[string]map[string]int64)
	durationSums := make(map[string]float64)
	durations := make(map[string][]float64)
	var order []string

	for _, s := range spans {
		start, _ := colInt(s, "start_time")
		hour := start - start%time.Hour.Microseconds()

		key := groupKey(
			hour,
			s["service_name"],
			s["span_name"],
			s["span_kind"],
			s["http_request_method"],
			s["http_route"],
			s["rpc_system"],
			s["rpc_method"],
		)
		g, ok := groups[key]
		if !ok {
			g = map[string]any{
				"usage_hour":        hour,
				"span_count":        int64(0),
				"error_count":       int64(0),
				"typed_error_count": int64(0),
				"http_5xx_count":    int64(0),
			}
			for _, col := range []string{
				"service_name", "span_name", "span_kind",
				"http_request_method", "http_route", "rpc_system", "rpc_method",
			} {
				if v, ok := s[col]; ok && v != nil {
					g[col] = v
				}
			}
			groups[key] = g
			errCounts[key] = make(map[string]int64)
			order = append(order, key)
		}

		g["span_count"] = g["span_count"].(int64) + 1
		isErr, _ := s["is_error"].(bool)
		if isErr {
			g["error_count"] = g["error_count"].(int64) + 1
			if et, hasET := colString(s, "error_type"); hasET {
				g["typed_error_count"] = g["typed_error_count"].(int64) + 1
				errCounts[key][et]++
			}
			if code, ok := colInt(s, "http_response_status_code"); ok && code >= 500 && code <= 599 {
				g["http_5xx_count"] = g["http_5xx_count"].(int64) + 1
			}
		}
		if d, ok := s["duration_ms"].(float64); ok {
			durationSums[key] += d
			durations[key] = append(durations[key], d)
		}
	}

	var out []map[string]any
	for _, k := range order {
		g := groups[k]
		errs := g["error_count"].(int64)
		if errs == 0 {
			continue
		}
		calls := g["span_count"].(int64)
		g["top_error_types"] = topErrorTypes(errCounts[k], 5)
		g["error_rate"] = float64(errs) / float64(calls)
		g["avg_duration_ms"] = math.Round(durationSums[k]/float64(calls)*1000) / 1000
		ds := slices.Clone(durations[k])
		slices.Sort(ds)
		g["p50_duration_ms"] = quantileOffset(ds, 50)
		g["p95_duration_ms"] = quantileOffset(ds, 95)
		g["p99_duration_ms"] = quantileOffset(ds, 99)
		out = append(out, g)
	}
	return out
}

func TestREDCompanionViews(t *testing.T) {
	rig := newConformanceRig(t)

	baseTime := time.Date(2026, 7, 15, 14, 10, 0, 0, time.UTC)
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout-api")
	ss := rs.ScopeSpans().AppendEmpty()

	addSpan := func(
		idByte byte, name string, kind ptrace.SpanKind, offset time.Duration, dur time.Duration,
		statusCode ptrace.StatusCode, statusMsg string,
		attrs map[string]any,
	) {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, idByte})
		sp.SetSpanID(pcommon.SpanID{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, idByte})
		sp.SetName(name)
		sp.SetKind(kind)
		start := baseTime.Add(offset)
		sp.SetStartTimestamp(pcommon.NewTimestampFromTime(start))
		sp.SetEndTimestamp(pcommon.NewTimestampFromTime(start.Add(dur)))
		sp.Status().SetCode(statusCode)
		if statusMsg != "" {
			sp.Status().SetMessage(statusMsg)
		}
		for k, v := range attrs {
			switch val := v.(type) {
			case string:
				sp.Attributes().PutStr(k, val)
			case int64:
				sp.Attributes().PutInt(k, val)
			}
		}
	}

	// 1. Healthy HTTP 200 GET /v1/orders (shares route bucket with #2 and #7)
	addSpan(1, "GET /v1/orders", ptrace.SpanKindServer, 0, 40*time.Millisecond, ptrace.StatusCodeOk, "", map[string]any{
		"http.request.method":       "GET",
		"http.response.status_code": int64(200),
		"http.route":                "/v1/orders",
		"url.path":                  "/v1/orders",
		"url.scheme":                "https",
		"url.full":                  "https://api.example.com/v1/orders",
		"server.address":            "api.example.com",
		"server.port":               int64(443),
	})

	// 2. Failing HTTP 503 GET /v1/orders (same route bucket)
	addSpan(2, "GET /v1/orders", ptrace.SpanKindServer, 5*time.Minute, 160*time.Millisecond, ptrace.StatusCodeError, "upstream unavailable", map[string]any{
		"http.request.method":       "GET",
		"http.response.status_code": int64(503),
		"http.route":                "/v1/orders",
		"url.path":                  "/v1/orders",
		"url.scheme":                "https",
		"server.address":            "api.example.com",
		"server.port":               int64(443),
		"error.type":                "503",
	})

	// 3. HTTP 404 server span (Unset status, no error.type -> is_error = false, omitted from v_error_summary)
	addSpan(3, "GET /v1/items/{id}", ptrace.SpanKindServer, 6*time.Minute, 12*time.Millisecond, ptrace.StatusCodeUnset, "", map[string]any{
		"http.request.method":       "GET",
		"http.response.status_code": int64(404),
		"http.route":                "/v1/items/{id}",
		"url.path":                  "/v1/items/missing",
	})

	// 4. Canonical v1.45.0 RPC error span (rpc.system.name + rpc.status_code)
	addSpan(4, "orders.OrderService/Charge", ptrace.SpanKindClient, 10*time.Minute, 250*time.Millisecond, ptrace.StatusCodeError, "deadline exceeded", map[string]any{
		"rpc.system.name": "grpc",
		"rpc.method":      "orders.OrderService/Charge",
		"rpc.status_code": "DEADLINE_EXCEEDED",
		"error.type":      "DEADLINE_EXCEEDED",
		"server.address":  "payments.internal",
		"server.port":     int64(9090),
	})

	// 5. Realistic pre-v1.39 legacy gRPC span (rpc.system + rpc.service + integer rpc.grpc.status_code)
	addSpan(5, "inventory.InventoryService/Reserve", ptrace.SpanKindClient, 12*time.Minute, 30*time.Millisecond, ptrace.StatusCodeOk, "", map[string]any{
		"rpc.system":           "grpc",
		"rpc.service":          "inventory.InventoryService",
		"rpc.method":           "Reserve",
		"rpc.grpc.status_code": int64(0),
		"server.address":       "inventory.internal",
		"server.port":          int64(9091),
	})

	// 6. Internal healthy span with no HTTP/RPC attributes (verifies non-NULL is_error = false)
	addSpan(6, "reconcile-cache", ptrace.SpanKindInternal, 15*time.Minute, 10*time.Millisecond, ptrace.StatusCodeUnset, "", map[string]any{})

	// 7. Explicit StatusCodeOk suppression inside GET /v1/orders bucket: carries
	// HTTP 503 and error.type, but status.code = 1 (Ok) must suppress is_error,
	// typed_error_count, http_5xx_count, and top_error_types while still counting
	// toward span_count and duration quantiles ([40, 100, 160] -> avg=100, p50=100, p95=160, p99=160).
	addSpan(7, "GET /v1/orders", ptrace.SpanKindServer, 16*time.Minute, 100*time.Millisecond, ptrace.StatusCodeOk, "", map[string]any{
		"http.request.method":       "GET",
		"http.response.status_code": int64(503),
		"http.route":                "/v1/orders",
		"url.path":                  "/v1/orders",
		"error.type":                "SUPPRESSED_503",
	})

	// 8. Standalone StatusCodeOk suppression span: sole span in its bucket must
	// not appear in v_error_summary despite carrying HTTP 503 and error.type.
	addSpan(8, "POST /v1/recovered", ptrace.SpanKindServer, 17*time.Minute, 20*time.Millisecond, ptrace.StatusCodeOk, "", map[string]any{
		"http.request.method":       "POST",
		"http.response.status_code": int64(503),
		"http.route":                "/v1/recovered",
		"error.type":                "RECOVERED",
	})

	// 9. Single-operand is_error trigger: StatusCodeError only (HTTP 200, no error.type)
	addSpan(9, "POST /v1/status-only", ptrace.SpanKindServer, 18*time.Minute, 55*time.Millisecond, ptrace.StatusCodeError, "app error", map[string]any{
		"http.request.method":       "POST",
		"http.response.status_code": int64(200),
		"http.route":                "/v1/status-only",
	})

	// 10. Single-operand is_error trigger: error.type only (StatusCodeUnset, HTTP 200)
	addSpan(10, "POST /v1/typed-only", ptrace.SpanKindServer, 19*time.Minute, 65*time.Millisecond, ptrace.StatusCodeUnset, "", map[string]any{
		"http.request.method":       "POST",
		"http.response.status_code": int64(200),
		"http.route":                "/v1/typed-only",
		"error.type":                "ValidationTimeout",
	})

	// 11. Single-operand is_error trigger: HTTP 5xx only, string-typed "503" exercising LAX_INT64
	addSpan(11, "POST /v1/http5xx-only", ptrace.SpanKindServer, 20*time.Minute, 75*time.Millisecond, ptrace.StatusCodeUnset, "", map[string]any{
		"http.request.method":       "POST",
		"http.response.status_code": "503",
		"http.route":                "/v1/http5xx-only",
	})

	// 12. Out-of-range HTTP status 600 (Unset, no error.type): must NOT classify as 5xx or is_error
	addSpan(12, "GET /v1/bogus-status", ptrace.SpanKindServer, 21*time.Minute, 15*time.Millisecond, ptrace.StatusCodeUnset, "", map[string]any{
		"http.request.method":       "GET",
		"http.response.status_code": int64(600),
		"http.route":                "/v1/bogus-status",
	})

	// 13. Realistic v1.39-v1.44 RPC span (rpc.system.name + rpc.response.status_code)
	addSpan(13, "billing.BillingService/Quote", ptrace.SpanKindClient, 22*time.Minute, 25*time.Millisecond, ptrace.StatusCodeOk, "", map[string]any{
		"rpc.system.name":          "grpc",
		"rpc.method":               "billing.BillingService/Quote",
		"rpc.response.status_code": "OK",
		"server.address":           "billing.internal",
		"server.port":              int64(9092),
	})

	// Push twice to verify deduplication over otel_spans_dedup.
	rig.pushTraces(t, td)
	rig.pushTraces(t, td)

	raw := rig.srv.Rows(confSpans)
	if len(raw) != 26 {
		t.Fatalf("span table rows = %d, want 26 (two pushes of 13 spans)", len(raw))
	}

	serviceSpans := serviceSpansView(t, raw)
	if len(serviceSpans) != 13 {
		t.Fatalf("v_service_spans rows = %d, want 13", len(serviceSpans))
	}

	requireCols(t, "v_service_spans canonical v1.45.0 RPC", onlyRow(t, "canonical RPC", serviceSpans, "span_id", "1020304050607004"), map[string]any{
		"service_name":    "checkout-api",
		"span_name":       "orders.OrderService/Charge",
		"span_kind":       int64(3),
		"span_kind_name":  "SPAN_KIND_CLIENT",
		"rpc_system":      "grpc",
		"rpc_service":     nil,
		"rpc_method":      "orders.OrderService/Charge",
		"rpc_status_code": "DEADLINE_EXCEEDED",
		"error_type":      "DEADLINE_EXCEEDED",
		"is_error":        true,
		"server_address":  "payments.internal",
		"server_port":     int64(9090),
	})

	requireCols(t, "v_service_spans pre-v1.39 legacy gRPC fallback", onlyRow(t, "legacy gRPC", serviceSpans, "span_id", "1020304050607005"), map[string]any{
		"rpc_system":      "grpc",
		"rpc_service":     "inventory.InventoryService",
		"rpc_method":      "Reserve",
		"rpc_status_code": "0",
		"is_error":        false,
	})

	requireCols(t, "v_service_spans v1.39-v1.44 RPC response status fallback", onlyRow(t, "v1.39 RPC", serviceSpans, "span_id", "102030405060700d"), map[string]any{
		"rpc_system":      "grpc",
		"rpc_service":     nil,
		"rpc_method":      "billing.BillingService/Quote",
		"rpc_status_code": "OK",
		"is_error":        false,
	})

	requireCols(t, "v_service_spans internal span", onlyRow(t, "internal span", serviceSpans, "span_id", "1020304050607006"), map[string]any{
		"span_name": "reconcile-cache",
		"is_error":  false,
	})

	httpReqs := httpRequestsView(t, raw)
	if len(httpReqs) != 9 {
		t.Fatalf("v_http_requests rows = %d, want 9 (only HTTP spans)", len(httpReqs))
	}
	requireCols(t, "v_http_requests 200", onlyRow(t, "http 200", httpReqs, "span_id", "1020304050607001"), map[string]any{
		"http_request_method":       "GET",
		"http_response_status_code": int64(200),
		"http_status_class":         "2xx",
		"http_route":                "/v1/orders",
		"url_path":                  "/v1/orders",
		"url_scheme":                "https",
		"url_full":                  "https://api.example.com/v1/orders",
		"server_address":            "api.example.com",
		"server_port":               int64(443),
		"is_error":                  false,
	})
	requireCols(t, "v_http_requests 503", onlyRow(t, "http 503", httpReqs, "span_id", "1020304050607002"), map[string]any{
		"http_response_status_code": int64(503),
		"http_status_class":         "5xx",
		"error_type":                "503",
		"is_error":                  true,
	})
	requireCols(t, "v_http_requests 404", onlyRow(t, "http 404", httpReqs, "span_id", "1020304050607003"), map[string]any{
		"http_response_status_code": int64(404),
		"http_status_class":         "4xx",
		"is_error":                  false,
	})
	requireCols(t, "v_http_requests StatusCodeOk suppresses 503+error.type", onlyRow(t, "http ok-suppressed", httpReqs, "span_id", "1020304050607007"), map[string]any{
		"http_response_status_code": int64(503),
		"http_status_class":         "5xx",
		"error_type":                "SUPPRESSED_503",
		"is_error":                  false,
	})
	requireCols(t, "v_http_requests StatusCodeError only", onlyRow(t, "http status-only", httpReqs, "span_id", "1020304050607009"), map[string]any{
		"http_response_status_code": int64(200),
		"http_status_class":         "2xx",
		"error_type":                nil,
		"is_error":                  true,
	})
	requireCols(t, "v_http_requests error.type only", onlyRow(t, "http typed-only", httpReqs, "span_id", "102030405060700a"), map[string]any{
		"http_response_status_code": int64(200),
		"http_status_class":         "2xx",
		"error_type":                "ValidationTimeout",
		"is_error":                  true,
	})
	requireCols(t, "v_http_requests string 503 LAX_INT64 only", onlyRow(t, "http 5xx-only", httpReqs, "span_id", "102030405060700b"), map[string]any{
		"http_response_status_code": int64(503),
		"http_status_class":         "5xx",
		"error_type":                nil,
		"is_error":                  true,
	})
	requireCols(t, "v_http_requests out-of-range 600", onlyRow(t, "http 600", httpReqs, "span_id", "102030405060700c"), map[string]any{
		"http_response_status_code": int64(600),
		"http_status_class":         nil,
		"is_error":                  false,
	})

	errSummary := errorSummaryView(t, raw)
	// Expected error buckets: GET /v1/orders, RPC Charge, POST /v1/status-only,
	// POST /v1/typed-only, POST /v1/http5xx-only.
	// POST /v1/recovered (StatusCodeOk), GET /v1/items/{id} (404), and
	// GET /v1/bogus-status (600) must all be omitted.
	if len(errSummary) != 5 {
		t.Fatalf("v_error_summary rows = %d, want 5 (only error buckets); got %v", len(errSummary), errSummary)
	}
	wantHour := time.Date(2026, 7, 15, 14, 0, 0, 0, time.UTC).UnixMicro()
	requireCols(t, "v_error_summary GET /v1/orders", onlyRow(t, "GET /v1/orders", errSummary, "span_name", "GET /v1/orders"), map[string]any{
		"usage_hour":          wantHour,
		"service_name":        "checkout-api",
		"span_kind":           int64(2),
		"http_request_method": "GET",
		"http_route":          "/v1/orders",
		"rpc_system":          nil,
		"rpc_method":          nil,
		"span_count":          int64(3),
		"error_count":         int64(1),
		"typed_error_count":   int64(1),
		"http_5xx_count":      int64(1),
		"error_rate":          float64(1) / float64(3),
		"avg_duration_ms":     float64(100),
		"p50_duration_ms":     float64(100),
		"p95_duration_ms":     float64(160),
		"p99_duration_ms":     float64(160),
		"top_error_types":     []map[string]any{{"value": "503", "count": int64(1)}},
	})
	requireCols(t, "v_error_summary RPC Charge", onlyRow(t, "RPC Charge", errSummary, "span_name", "orders.OrderService/Charge"), map[string]any{
		"usage_hour":        wantHour,
		"service_name":      "checkout-api",
		"span_kind":         int64(3),
		"rpc_system":        "grpc",
		"rpc_method":        "orders.OrderService/Charge",
		"span_count":        int64(1),
		"error_count":       int64(1),
		"typed_error_count": int64(1),
		"http_5xx_count":    int64(0),
		"error_rate":        float64(1),
		"avg_duration_ms":   float64(250),
		"p50_duration_ms":   float64(250),
		"p95_duration_ms":   float64(250),
		"p99_duration_ms":   float64(250),
		"top_error_types":   []map[string]any{{"value": "DEADLINE_EXCEEDED", "count": int64(1)}},
	})
	requireCols(t, "v_error_summary status-only", onlyRow(t, "status-only", errSummary, "span_name", "POST /v1/status-only"), map[string]any{
		"span_count":        int64(1),
		"error_count":       int64(1),
		"typed_error_count": int64(0),
		"http_5xx_count":    int64(0),
		"p50_duration_ms":   float64(55),
		"p95_duration_ms":   float64(55),
		"p99_duration_ms":   float64(55),
		"top_error_types":   []map[string]any{},
	})
	requireCols(t, "v_error_summary typed-only", onlyRow(t, "typed-only", errSummary, "span_name", "POST /v1/typed-only"), map[string]any{
		"span_count":        int64(1),
		"error_count":       int64(1),
		"typed_error_count": int64(1),
		"http_5xx_count":    int64(0),
		"top_error_types":   []map[string]any{{"value": "ValidationTimeout", "count": int64(1)}},
	})
	requireCols(t, "v_error_summary http5xx-only", onlyRow(t, "http5xx-only", errSummary, "span_name", "POST /v1/http5xx-only"), map[string]any{
		"span_count":        int64(1),
		"error_count":       int64(1),
		"typed_error_count": int64(0),
		"http_5xx_count":    int64(1),
		"top_error_types":   []map[string]any{},
	})
}

func TestREDViewModelsMatchViewSQL(t *testing.T) {
	isErrorFrag := "( COALESCE(status.code = 2, FALSE)" +
		" OR ( COALESCE(status.code, 0) <> 1" +
		" AND ( JSON_VALUE(attributes, '$.\"error.type\"') IS NOT NULL" +
		" OR COALESCE(LAX_INT64(attributes['http.response.status_code']) BETWEEN 500 AND 599, FALSE) ) ) ) AS is_error"

	spanViews := schema.CompanionViewsMetadata(confProject, confDataset, confSpans, confLogs, true)
	lookupSpanView := func(name string) string {
		t.Helper()
		md, ok := spanViews[name]
		if !ok || md == nil || md.ViewQuery == "" {
			t.Fatalf("CompanionViewsMetadata missing view query for %s", name)
		}
		return md.ViewQuery
	}

	serviceSQL := lookupSpanView(schema.ServiceSpansViewName)
	serviceFragments := []string{
		"ROUND(duration_nano / 1e6, 3) AS duration_ms",
		"name AS span_name",
		"kind AS span_kind",
		"kind_name AS span_kind_name",
		"status.code AS status_code",
		"status.message AS status_message",
		isErrorFrag,
		"FROM `" + confProject + "." + confDataset + "." + confSpans + "_dedup`",
	}
	for _, c := range serviceSpanChains {
		serviceFragments = append(serviceFragments, c.sql(""))
	}
	requireSQL(t, "v_service_spans", serviceSQL, serviceFragments...)

	httpSQL := lookupSpanView(schema.HTTPRequestsViewName)
	httpFragments := []string{
		"ROUND(duration_nano / 1e6, 3) AS duration_ms",
		"name AS span_name",
		"kind AS span_kind",
		"kind_name AS span_kind_name",
		"status.code AS status_code",
		"status.message AS status_message",
		"WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 100 AND 199 THEN '1xx'",
		"WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 200 AND 299 THEN '2xx'",
		"WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 300 AND 399 THEN '3xx'",
		"WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 400 AND 499 THEN '4xx'",
		"WHEN LAX_INT64(attributes['http.response.status_code']) BETWEEN 500 AND 599 THEN '5xx'",
		"ELSE NULL END AS http_status_class",
		isErrorFrag,
		"FROM `" + confProject + "." + confDataset + "." + confSpans + "_dedup`",
		"WHERE JSON_VALUE(attributes, '$.\"http.request.method\"') IS NOT NULL" +
			" OR JSON_VALUE(attributes, '$.\"http.route\"') IS NOT NULL" +
			" OR LAX_INT64(attributes['http.response.status_code']) IS NOT NULL",
	}
	for _, c := range httpRequestChains {
		httpFragments = append(httpFragments, c.sql(""))
	}
	requireSQL(t, "v_http_requests", httpSQL, httpFragments...)

	errorSQL := lookupSpanView(schema.ErrorSummaryViewName)
	requireSQL(t, "v_error_summary", errorSQL,
		"WITH span_red AS (",
		"FROM `"+confProject+"."+confDataset+"."+confSpans+"_dedup`",
		"name AS span_name",
		"kind AS span_kind",
		"JSON_VALUE(attributes, '$.\"http.request.method\"') AS http_request_method",
		"JSON_VALUE(attributes, '$.\"http.route\"') AS http_route",
		"COALESCE( JSON_VALUE(attributes, '$.\"rpc.system.name\"'), JSON_VALUE(attributes, '$.\"rpc.system\"') ) AS rpc_system",
		"JSON_VALUE(attributes, '$.\"rpc.method\"') AS rpc_method",
		"JSON_VALUE(attributes, '$.\"error.type\"') AS error_type",
		"LAX_INT64(attributes['http.response.status_code']) AS http_response_status_code",
		"ROUND(duration_nano / 1e6, 3) AS duration_ms",
		isErrorFrag,
		"error_agg AS (",
		"TIMESTAMP_TRUNC(start_time, HOUR) AS usage_hour",
		"COUNT(*) AS span_count",
		"COUNTIF(is_error) AS error_count",
		"COUNTIF(is_error AND error_type IS NOT NULL) AS typed_error_count",
		"COUNTIF(is_error AND COALESCE(http_response_status_code BETWEEN 500 AND 599, FALSE)) AS http_5xx_count",
		"APPROX_TOP_COUNT(IF(is_error, error_type, NULL), 6) AS raw_top_error_types",
		"SAFE_DIVIDE(COUNTIF(is_error), COUNT(*)) AS error_rate",
		"ROUND(AVG(duration_ms), 3) AS avg_duration_ms",
		"APPROX_QUANTILES(duration_ms, 100)[OFFSET(50)] AS p50_duration_ms",
		"APPROX_QUANTILES(duration_ms, 100)[OFFSET(95)] AS p95_duration_ms",
		"APPROX_QUANTILES(duration_ms, 100)[OFFSET(99)] AS p99_duration_ms",
		"GROUP BY usage_hour, service_name, span_name, span_kind, http_request_method, http_route, rpc_system, rpc_method",
		"HAVING COUNTIF(is_error) > 0",
		"ARRAY( SELECT AS STRUCT x.value, x.count FROM UNNEST(raw_top_error_types) AS x WHERE x.value IS NOT NULL ORDER BY x.count DESC, x.value ASC LIMIT 5 ) AS top_error_types",
		"FROM error_agg",
	)
}
