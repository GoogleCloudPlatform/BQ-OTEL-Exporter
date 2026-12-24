// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
)

// The secret below is long enough to cross the fake offloader's threshold on
// its own and distinctive enough that a substring search finds any leak.
const (
	leakedSecret  = "sk-live-0123456789abcdef0123456789abcdef0123456789abcdef"
	offloadCutoff = 64
	redactedMark  = "[REDACTED]"
)

// contentOffloader mimics the real offloader's contract closely enough to
// prove ordering: any string value longer than offloadCutoff is "uploaded"
// (recorded by the SHA-256 of its bytes, exactly as the GCS object key is
// derived) and replaced inline by a reference.
type contentOffloader struct {
	uploads map[string][]byte // sha256 hex -> uploaded bytes
}

func newContentOffloader() *contentOffloader {
	return &contentOffloader{uploads: map[string][]byte{}}
}

func (c *contentOffloader) offloadMap(m pcommon.Map, path string) []PayloadRef {
	var refs []PayloadRef
	for k, v := range m.All() {
		if v.Type() != pcommon.ValueTypeStr || len(v.Str()) <= offloadCutoff {
			continue
		}
		data := []byte(v.Str())
		sum := sha256.Sum256(data)
		key := hex.EncodeToString(sum[:])
		c.uploads[key] = append([]byte(nil), data...)
		v.SetStr("[offloaded]")
		refs = append(refs, PayloadRef{
			AttributePath: path + "." + k,
			ObjectRef:     ObjectRef{URI: "gs://bucket/" + key},
		})
	}
	return refs
}

func (c *contentOffloader) OffloadSpan(_ context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	var refs []PayloadRef
	refs = append(refs, c.offloadMap(res.Attributes(), "resource.attributes")...)
	refs = append(refs, c.offloadMap(scope.Attributes(), "instrumentation_scope.attributes")...)
	refs = append(refs, c.offloadMap(span.Attributes(), "attributes")...)
	return refs, nil
}

func (c *contentOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	var refs []PayloadRef
	refs = append(refs, c.offloadMap(res.Attributes(), "resource.attributes")...)
	refs = append(refs, c.offloadMap(scope.Attributes(), "instrumentation_scope.attributes")...)
	refs = append(refs, c.offloadMap(lr.Attributes(), "attributes")...)
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) > offloadCutoff {
		data := []byte(lr.Body().Str())
		sum := sha256.Sum256(data)
		key := hex.EncodeToString(sum[:])
		c.uploads[key] = append([]byte(nil), data...)
		lr.Body().SetStr("[offloaded]")
		refs = append(refs, PayloadRef{AttributePath: "body", ObjectRef: ObjectRef{URI: "gs://bucket/" + key}})
	}
	return refs, nil
}

func testRedactor(t *testing.T, logBody bool, maxNestingDepth int) *redact.Redactor {
	t.Helper()
	r, err := redact.New(redact.Config{
		BlockedKeys:          redact.DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
		MaskReplacement:      redactedMark,
		RedactLogBody:        logBody,
		MaxNestingDepth:      maxNestingDepth,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// flattenRow renders every string and JSON column of a row (recursively
// through nested rows) so a substring search finds a leak anywhere.
func flattenRow(row Row) string {
	var b strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case Row:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				b.WriteString(k)
				b.WriteByte('=')
				walk(x[k])
				b.WriteByte(';')
			}
		case []Row:
			for _, r := range x {
				walk(r)
			}
		case []byte:
			b.Write(x)
		default:
			fmt.Fprintf(&b, "%v", x)
		}
	}
	walk(row)
	return b.String()
}

func marshalTracesJSON(t *testing.T, td ptrace.Traces) string {
	t.Helper()
	b, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func marshalLogsJSON(t *testing.T, ld plog.Logs) string {
	t.Helper()
	b, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func marshalMetricsJSON(t *testing.T, md pmetric.Metrics) string {
	t.Helper()
	b, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(md)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRedactionRunsBeforeOffloadAndFingerprint is the ordering gate for the
// redaction step. Each sub-test fails if redaction were moved after the
// stage it names.
func TestRedactionRunsBeforeOffloadAndFingerprint(t *testing.T) {
	t.Run("spans: offload sees redacted bytes and the object key hashes them", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		span := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		span.SetName("call_llm")
		// Oversized value whose middle carries a secret: value-pattern
		// redaction shrinks it but it stays above the offload cutoff, so the
		// offloader must receive the redacted form.
		prompt := strings.Repeat("prompt ", 20) + leakedSecret + strings.Repeat(" tail", 20)
		span.Attributes().PutStr("gen_ai.prompt", prompt)
		// Oversized value under a blocked key: key redaction collapses it to
		// the mask, which is below the cutoff, so it is never uploaded at all.
		span.Attributes().PutStr("authorization", "Bearer "+strings.Repeat("x", 200))
		before := marshalTracesJSON(t, td)

		off := newContentOffloader()
		opts := testOpts()
		opts.PayloadOffloader = off
		opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)

		rows, rejects := SpanRows(td, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("rows=%d rejects=%+v, want 1 row", len(rows), rejects)
		}
		if after := marshalTracesJSON(t, td); after != before {
			t.Fatal("caller's ptrace.Traces was mutated by SpanRows")
		}

		wantUploaded := strings.ReplaceAll(prompt, leakedSecret, redactedMark)
		wantSum := sha256.Sum256([]byte(wantUploaded))
		wantKey := hex.EncodeToString(wantSum[:])
		if len(off.uploads) != 1 {
			t.Fatalf("uploads = %d, want exactly the redacted prompt (authorization must shrink below the cutoff)", len(off.uploads))
		}
		got, ok := off.uploads[wantKey]
		if !ok {
			t.Fatalf("object key was not the SHA-256 of the redacted bytes; have keys %v", keysOf(off.uploads))
		}
		if strings.Contains(string(got), leakedSecret) || !strings.Contains(string(got), redactedMark) {
			t.Fatalf("uploaded bytes leak the secret: %q", got)
		}
		refs, _ := rows[0]["object_refs"].([]Row)
		var gotURI any
		if len(refs) == 1 {
			gotURI = refs[0]["uri"]
		}
		if gotURI != "gs://bucket/"+wantKey {
			t.Fatalf("object_refs = %#v, want one ref keyed by the redacted digest", rows[0]["object_refs"])
		}
		flat := flattenRow(rows[0])
		if strings.Contains(flat, leakedSecret) || strings.Contains(flat, "Bearer") {
			t.Fatalf("row leaks cleartext: %s", flat)
		}
	})

	t.Run("spans: key redaction shrinks an oversized value below max_value_bytes", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		span := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		span.Attributes().PutStr("api_key", strings.Repeat("k", 300))

		opts := testOpts()
		opts.Limits.MaxValueBytes = 128

		if _, rejects := SpanRows(td, opts); len(rejects) != 1 || rejects[0].Reason != ReasonValueSize {
			t.Fatalf("without redaction the span must be rejected for value_size, got %+v", rejects)
		}
		opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)
		rows, rejects := SpanRows(td, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("with redaction before limits the span must pass: rows=%d rejects=%+v", len(rows), rejects)
		}
		if got := asString(rows[0]["attributes"]); !strings.Contains(got, redactedMark) || strings.Contains(got, "kkk") {
			t.Fatalf("attributes = %s", got)
		}
	})

	t.Run("logs: insert_id derives from the redacted record", func(t *testing.T) {
		build := func() plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "checkout")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Attributes().PutStr("session_token", "tok-123")
			lr.Attributes().PutStr("note", "value "+leakedSecret)
			lr.Body().SetStr("body with " + leakedSecret + " inside")
			return ld
		}
		ld := build()
		before := marshalLogsJSON(t, ld)

		opts := testOpts()
		plain, _ := LogRows(build(), opts)

		opts.Redactor = testRedactor(t, true, opts.Limits.MaxNestingDepth)
		rows, rejects := LogRows(ld, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("rows=%d rejects=%+v", len(rows), rejects)
		}
		if marshalLogsJSON(t, ld) != before {
			t.Fatal("caller's plog.Logs was mutated by LogRows")
		}

		// Expected identity: what LogRows computes for a batch that was
		// already redacted before it arrived. If redaction ran after the
		// fingerprint, the row would instead carry plain's insert_id.
		expectedInput := build()
		opts.Redactor.RedactLogs(expectedInput)
		expected, _ := LogRows(expectedInput, testOpts())

		if rows[0]["insert_id"] != expected[0]["insert_id"] {
			t.Fatalf("insert_id = %v, want %v (digest of the redacted record)",
				rows[0]["insert_id"], expected[0]["insert_id"])
		}
		if rows[0]["insert_id"] == plain[0]["insert_id"] {
			t.Fatal("insert_id equals the cleartext digest: redaction ran after hashing")
		}
		flat := flattenRow(rows[0])
		if strings.Contains(flat, leakedSecret) || strings.Contains(flat, "tok-123") {
			t.Fatalf("row leaks cleartext: %s", flat)
		}
		if body := asString(rows[0]["body"]); !strings.Contains(body, redactedMark) {
			t.Fatalf("body = %s, want the mask (redact_log_body)", body)
		}
	})

	t.Run("logs: offload receives the redacted body", func(t *testing.T) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "checkout")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		body := strings.Repeat("log ", 30) + leakedSecret
		lr.Body().SetStr(body)

		off := newContentOffloader()
		opts := testOpts()
		opts.PayloadOffloader = off
		opts.Redactor = testRedactor(t, true, opts.Limits.MaxNestingDepth)
		rows, rejects := LogRows(ld, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("rows=%d rejects=%+v", len(rows), rejects)
		}
		wantSum := sha256.Sum256([]byte(strings.ReplaceAll(body, leakedSecret, redactedMark)))
		if _, ok := off.uploads[hex.EncodeToString(wantSum[:])]; !ok || len(off.uploads) != 1 {
			t.Fatalf("uploaded body was not the redacted one; keys %v", keysOf(off.uploads))
		}
	})

	t.Run("metrics: point_fingerprint derives from the redacted point", func(t *testing.T) {
		build := func() pmetric.Metrics {
			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("service.name", "checkout")
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("gen_ai.client.token.usage")
			m.Metadata().PutStr("client_secret", "cs")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetIntValue(7)
			dp.Attributes().PutStr("access_token", "at")
			dp.Attributes().PutStr("note", leakedSecret)
			dp.Exemplars().AppendEmpty().FilteredAttributes().PutStr("password", "pw")
			return md
		}
		md := build()
		before := marshalMetricsJSON(t, md)
		plain, _ := MetricRows(build(), testOpts())

		opts := testOpts()
		opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)
		rows, rejects := MetricRows(md, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("rows=%d rejects=%+v", len(rows), rejects)
		}
		if marshalMetricsJSON(t, md) != before {
			t.Fatal("caller's pmetric.Metrics was mutated by MetricRows")
		}
		expectedInput := build()
		opts.Redactor.RedactMetrics(expectedInput)
		expected, _ := MetricRows(expectedInput, testOpts())
		if rows[0]["point_fingerprint"] != expected[0]["point_fingerprint"] {
			t.Fatalf("point_fingerprint = %v, want %v", rows[0]["point_fingerprint"], expected[0]["point_fingerprint"])
		}
		if rows[0]["point_fingerprint"] == plain[0]["point_fingerprint"] {
			t.Fatal("point_fingerprint equals the cleartext fingerprint: redaction ran after hashing")
		}
		flat := flattenRow(rows[0])
		for _, leak := range []string{leakedSecret, `"at"`, `"cs"`, `"pw"`} {
			if strings.Contains(flat, leak) {
				t.Fatalf("row leaks %q: %s", leak, flat)
			}
		}
	})

	t.Run("quarantine: raw_payload and raw_attributes are redacted for all three signals", func(t *testing.T) {
		opts := quarantineOpts()
		opts.Redactor = testRedactor(t, true, opts.Limits.MaxNestingDepth)

		// Spans: an invalid trace ID forces rejection.
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		rs.Resource().Attributes().PutStr("cloud.account.password", "acct-pw")
		sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sp.SetTraceID(pcommon.NewTraceIDEmpty())
		sp.Attributes().PutStr("authorization", "Bearer abc")
		sp.Attributes().PutStr("note", leakedSecret)
		sp.Events().AppendEmpty().Attributes().PutStr("x-api-key", "ev")
		tdBefore := marshalTracesJSON(t, td)
		_, spanRejects := SpanRows(td, opts)
		spanQ := SpanQuarantineRows(td, entriesFor(spanRejects), opts)
		if len(spanQ) != 1 {
			t.Fatalf("span quarantine rows = %d", len(spanQ))
		}
		if marshalTracesJSON(t, td) != tdBefore {
			t.Fatal("SpanQuarantineRows mutated the caller's batch")
		}
		assertQuarantineRedacted(t, "spans", spanQ[0], []string{leakedSecret, "Bearer abc", "acct-pw", `"ev"`})

		// Logs: a record with no timestamps still produces a row, so force a
		// rejection through a structural limit instead.
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "checkout")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Attributes().PutStr("refresh_token", "rt")
		lr.Body().SetStr("body " + leakedSecret)
		for i := 0; i < opts.Limits.MaxAttributeCount+1; i++ {
			lr.Attributes().PutStr("k"+strconv.Itoa(i), "v")
		}
		_, logRejects := LogRows(ld, opts)
		if len(logRejects) != 1 {
			t.Fatalf("expected one log rejection, got %+v", logRejects)
		}
		logQ := LogQuarantineRows(ld, entriesFor(logRejects), opts)
		if len(logQ) != 1 {
			t.Fatalf("log quarantine rows = %d", len(logQ))
		}
		assertQuarantineRedacted(t, "logs", logQ[0], []string{leakedSecret, `"rt"`})

		// Metrics: a NaN-free but attribute-overflowing point.
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "checkout")
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("g")
		m.Metadata().PutStr("id_token", "idt")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(1)
		dp.Attributes().PutStr("private_key", "pk")
		dp.Attributes().PutStr("note", leakedSecret)
		for i := 0; i < opts.Limits.MaxAttributeCount+1; i++ {
			dp.Attributes().PutStr("k"+strconv.Itoa(i), "v")
		}
		_, metricRejects := MetricRows(md, opts)
		if len(metricRejects) != 1 {
			t.Fatalf("expected one metric rejection, got %+v", metricRejects)
		}
		metricQ := MetricQuarantineRows(md, entriesFor(metricRejects), opts)
		if len(metricQ) != 1 {
			t.Fatalf("metric quarantine rows = %d", len(metricQ))
		}
		assertQuarantineRedacted(t, "metrics", metricQ[0], []string{leakedSecret, `"pk"`, `"idt"`})
	})

	t.Run("quarantine: the offloaded payload is the redacted one", func(t *testing.T) {
		opts := quarantineOpts()
		opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)
		var uploaded []byte
		opts.QuarantinePayloadOffloader = func(_ context.Context, _ string, payload []byte) ObjectRef {
			uploaded = append([]byte(nil), payload...)
			return ObjectRef{URI: "gs://bucket/q.json"}
		}
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sp.SetTraceID(pcommon.NewTraceIDEmpty())
		sp.Attributes().PutStr("password", "hunter2")
		_, rejects := SpanRows(td, opts)
		rows := SpanQuarantineRows(td, entriesFor(rejects), opts)
		if len(rows) != 1 || uploaded == nil {
			t.Fatalf("rows=%d uploaded=%v", len(rows), uploaded != nil)
		}
		if strings.Contains(string(uploaded), "hunter2") || !strings.Contains(string(uploaded), redactedMark) {
			t.Fatalf("quarantine offload received cleartext: %s", uploaded)
		}
	})
}

func assertQuarantineRedacted(t *testing.T, signal string, row Row, leaks []string) {
	t.Helper()
	if row["signal"] != signal {
		t.Fatalf("signal = %v, want %s", row["signal"], signal)
	}
	payload, _ := row["raw_payload"].(string)
	if payload == "" {
		t.Fatalf("%s: raw_payload is empty", signal)
	}
	attrs, _ := row["raw_attributes"].(string)
	for _, leak := range leaks {
		if strings.Contains(payload, leak) {
			t.Errorf("%s raw_payload leaks %q: %s", signal, leak, payload)
		}
		if strings.Contains(attrs, leak) {
			t.Errorf("%s raw_attributes leaks %q: %s", signal, leak, attrs)
		}
	}
	if !strings.Contains(payload, redactedMark) {
		t.Errorf("%s raw_payload carries no mask: %s", signal, payload)
	}
}

// asString renders a row column that may be a string or JSON bytes.
func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return fmt.Sprintf("%v", x)
	}
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestRedactionNilRedactorIsZeroCost pins that an unset Redactor leaves the
// pipeline byte-for-byte identical, so enabling the option is the only way
// row content can change.
func TestRedactionNilRedactorIsZeroCost(t *testing.T) {
	td, _ := newTraces()
	with, _ := SpanRows(td, testOpts())
	opts := testOpts()
	opts.Redactor = nil
	without, _ := SpanRows(td, opts)
	if flattenRow(with[0]) != flattenRow(without[0]) {
		t.Fatal("nil Redactor changed row content")
	}
}

func buildDeepValueForTest(dst pcommon.Value, depth int, shape, leaf string) {
	cur := dst
	for level := 1; level < depth; level++ {
		if shape == "slice" || (shape == "mixed" && level%2 == 0) {
			cur = cur.SetEmptySlice().AppendEmpty()
		} else {
			cur = cur.SetEmptyMap().PutEmpty("k")
		}
	}
	cur.SetStr(leaf)
}

// otlpAnyValueJSONDepth returns the nesting depth of an OTLP/JSON AnyValue
// object using the same convention as Limits.MaxNestingDepth (scalar = 1,
// kvlistValue/arrayValue = 1 + max child depth).
func otlpAnyValueJSONDepth(v any) int {
	obj, ok := v.(map[string]any)
	if !ok {
		return 0
	}
	if kv, ok := obj["kvlistValue"].(map[string]any); ok {
		best := 1
		if vals, ok := kv["values"].([]any); ok {
			for _, item := range vals {
				if entry, ok := item.(map[string]any); ok {
					if d := 1 + otlpAnyValueJSONDepth(entry["value"]); d > best {
						best = d
					}
				}
			}
		}
		return best
	}
	if arr, ok := obj["arrayValue"].(map[string]any); ok {
		best := 1
		if vals, ok := arr["values"].([]any); ok {
			for _, child := range vals {
				if d := 1 + otlpAnyValueJSONDepth(child); d > best {
					best = d
				}
			}
		}
		return best
	}
	return 1
}

// otlpPayloadMaxAnyValueDepth parses an OTLP/JSON quarantine raw_payload and
// returns the maximum nesting depth of any attribute value or log body inside.
func otlpPayloadMaxAnyValueDepth(t *testing.T, rawPayload string) int {
	t.Helper()
	var root any
	if err := json.Unmarshal([]byte(rawPayload), &root); err != nil {
		t.Fatalf("unmarshal quarantine raw_payload JSON: %v", err)
	}
	maxDepth := 0
	var walk func(any)
	walk = func(node any) {
		switch x := node.(type) {
		case map[string]any:
			for _, bagKey := range []string{"attributes", "filteredAttributes", "metadata"} {
				if attrs, ok := x[bagKey].([]any); ok {
					for _, item := range attrs {
						if kv, ok := item.(map[string]any); ok {
							if d := otlpAnyValueJSONDepth(kv["value"]); d > maxDepth {
								maxDepth = d
							}
						}
					}
				}
			}
			if body, ok := x["body"]; ok {
				if d := otlpAnyValueJSONDepth(body); d > maxDepth {
					maxDepth = d
				}
			}
			for k, child := range x {
				if k == "attributes" || k == "filteredAttributes" || k == "metadata" || k == "body" {
					continue
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(root)
	return maxDepth
}

// TestRedactionMaxNestingDepthParityAndRejection verifies that redact's default
// nesting ceiling matches DefaultLimits().MaxNestingDepth and that adversarial
// depth=2000 payloads carrying an unpatterned leaf across spans, logs
// (attributes, body with redact_log_body enabled, and body with redact_log_body
// disabled), and metrics are scrubbed fail-closed without stack overflow,
// rejected with ReasonNestingDepth, and quarantined with neither the deep leaf
// nor more than Max+1 nesting levels in raw_payload.
func TestRedactionMaxNestingDepthParityAndRejection(t *testing.T) {
	if redact.DefaultMaxNestingDepth != DefaultLimits().MaxNestingDepth {
		t.Fatalf("redact.DefaultMaxNestingDepth = %d, want DefaultLimits().MaxNestingDepth (%d)",
			redact.DefaultMaxNestingDepth, DefaultLimits().MaxNestingDepth)
	}

	const (
		deepDepth           = 2000
		unpatternedDeepLeaf = "unpatterned-deep-leaf-sentinel-9911"
	)
	shapes := []string{"map", "slice", "mixed"}

	assertQuarantineDepthAndNoLeak := func(t *testing.T, qRow Row, wantMaxDepth int) {
		t.Helper()
		if got := qRow["error_code"]; got != "NESTING_DEPTH" {
			t.Fatalf("quarantine error_code = %v, want NESTING_DEPTH", got)
		}
		rawPayload, ok := qRow["raw_payload"].(string)
		if !ok || rawPayload == "" {
			t.Fatalf("quarantine row missing raw_payload: %#v", qRow)
		}
		flat := flattenRow(qRow)
		if strings.Contains(flat, unpatternedDeepLeaf) {
			t.Fatalf("quarantine row leaked unpatterned over-depth leaf: %s", flat)
		}
		if !strings.Contains(flat, redactedMark) {
			t.Fatalf("quarantine row missing redaction mask: %s", flat)
		}
		if gotDepth := otlpPayloadMaxAnyValueDepth(t, rawPayload); gotDepth != wantMaxDepth+1 {
			t.Fatalf("quarantine raw_payload max AnyValue depth = %d, want %d (Max+1)", gotDepth, wantMaxDepth+1)
		}
	}

	for _, shape := range shapes {
		t.Run("spans/"+shape, func(t *testing.T) {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", "checkout")
			sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			buildDeepValueForTest(sp.Attributes().PutEmpty("deep"), deepDepth, shape, unpatternedDeepLeaf)

			opts := testOpts()
			opts.Redactor = testRedactor(t, true, opts.Limits.MaxNestingDepth)
			rows, rejects := SpanRows(td, opts)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
				t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want 1 ReasonNestingDepth rejection", len(rows), rejects)
			}

			qRows := SpanQuarantineRows(td, []QuarantineEntry{{Rejection: rejects[0]}}, opts)
			if len(qRows) != 1 {
				t.Fatalf("SpanQuarantineRows = %d, want 1", len(qRows))
			}
			assertQuarantineDepthAndNoLeak(t, qRows[0], opts.Limits.MaxNestingDepth)
		})

		t.Run("logs_attrs/"+shape, func(t *testing.T) {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "checkout")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr("plain body")
			buildDeepValueForTest(lr.Attributes().PutEmpty("deep"), deepDepth, shape, unpatternedDeepLeaf)

			opts := testOpts()
			opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)
			rows, rejects := LogRows(ld, opts)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
				t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 1 ReasonNestingDepth rejection", len(rows), rejects)
			}

			qRows := LogQuarantineRows(ld, []QuarantineEntry{{Rejection: rejects[0]}}, opts)
			if len(qRows) != 1 {
				t.Fatalf("LogQuarantineRows = %d, want 1", len(qRows))
			}
			assertQuarantineDepthAndNoLeak(t, qRows[0], opts.Limits.MaxNestingDepth)
		})

		t.Run("logs_body/"+shape, func(t *testing.T) {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "checkout")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			buildDeepValueForTest(lr.Body(), deepDepth, shape, unpatternedDeepLeaf)

			opts := testOpts()
			opts.Redactor = testRedactor(t, true, opts.Limits.MaxNestingDepth)
			rows, rejects := LogRows(ld, opts)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
				t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 1 ReasonNestingDepth rejection", len(rows), rejects)
			}

			qRows := LogQuarantineRows(ld, []QuarantineEntry{{Rejection: rejects[0]}}, opts)
			if len(qRows) != 1 {
				t.Fatalf("LogQuarantineRows = %d, want 1", len(qRows))
			}
			assertQuarantineDepthAndNoLeak(t, qRows[0], opts.Limits.MaxNestingDepth)
		})

		t.Run("logs_body_redact_disabled/"+shape, func(t *testing.T) {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "checkout")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			buildDeepValueForTest(lr.Body(), deepDepth, shape, unpatternedDeepLeaf)

			opts := testOpts()
			opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)
			rows, rejects := LogRows(ld, opts)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
				t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 1 ReasonNestingDepth rejection", len(rows), rejects)
			}

			qRows := LogQuarantineRows(ld, []QuarantineEntry{{Rejection: rejects[0]}}, opts)
			if len(qRows) != 1 {
				t.Fatalf("LogQuarantineRows = %d, want 1", len(qRows))
			}
			assertQuarantineDepthAndNoLeak(t, qRows[0], opts.Limits.MaxNestingDepth)
		})

		t.Run("metrics/"+shape, func(t *testing.T) {
			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("service.name", "checkout")
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("deep_metric")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetIntValue(1)
			buildDeepValueForTest(dp.Attributes().PutEmpty("deep"), deepDepth, shape, unpatternedDeepLeaf)

			opts := testOpts()
			opts.Redactor = testRedactor(t, true, opts.Limits.MaxNestingDepth)
			rows, rejects := MetricRows(md, opts)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
				t.Fatalf("MetricRows = (rows=%d, rejects=%+v), want 1 ReasonNestingDepth rejection", len(rows), rejects)
			}

			qRows := MetricQuarantineRows(md, []QuarantineEntry{{Rejection: rejects[0]}}, opts)
			if len(qRows) != 1 {
				t.Fatalf("MetricQuarantineRows = %d, want 1", len(qRows))
			}
			assertQuarantineDepthAndNoLeak(t, qRows[0], opts.Limits.MaxNestingDepth)
		})
	}

	t.Run("custom_limits_depth_threaded_through_testRedactor", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		buildDeepValueForTest(sp.Attributes().PutEmpty("deep"), 10, "mixed", unpatternedDeepLeaf)

		opts := testOpts()
		opts.Limits.MaxNestingDepth = 5
		opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)
		if got := opts.Redactor.MaxNestingDepth(); got != 5 {
			t.Fatalf("testRedactor MaxNestingDepth() = %d, want 5", got)
		}
		rows, rejects := SpanRows(td, opts)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
			t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want 1 ReasonNestingDepth rejection", len(rows), rejects)
		}
		qRows := SpanQuarantineRows(td, []QuarantineEntry{{Rejection: rejects[0]}}, opts)
		if len(qRows) != 1 {
			t.Fatalf("SpanQuarantineRows = %d, want 1", len(qRows))
		}
		assertQuarantineDepthAndNoLeak(t, qRows[0], opts.Limits.MaxNestingDepth)
	})
}

// TestQuarantineBoundedCopyDepth5000UnderSmallStack verifies that end-to-end
// row building and quarantine builders across spans, logs (with redact_log_body
// disabled), and metrics stay bounded on depth-5000 inputs under a 512 KiB
// goroutine stack limit, both with a configured Redactor and with the
// nil / zero-value Redactor quarantine fallback.
func TestQuarantineBoundedCopyDepth5000UnderSmallStack(t *testing.T) {
	const (
		deepDepth           = 5000
		unpatternedDeepLeaf = "unpatterned-quarantine-5000-sentinel"
		stackLimit          = 512 * 1024
	)

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
	buildDeepValueForTest(sp.Attributes().PutEmpty("deep"), deepDepth, "mixed", unpatternedDeepLeaf)

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	buildDeepValueForTest(lr.Body(), deepDepth, "mixed", unpatternedDeepLeaf)

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m.SetName("deep_metric")
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp.SetIntValue(1)
	buildDeepValueForTest(dp.Attributes().PutEmpty("deep"), deepDepth, "mixed", unpatternedDeepLeaf)

	type quarantineSmallStackResult struct {
		sRej []Rejection
		sq   []Row
		lRej []Rejection
		lq   []Row
		mRej []Rejection
		mq   []Row
	}

	modes := []struct {
		name     string
		redactor func(t *testing.T, maxDepth int) *redact.Redactor
	}{
		{
			name: "configured_redactor",
			redactor: func(t *testing.T, maxDepth int) *redact.Redactor {
				return testRedactor(t, false, maxDepth)
			},
		},
		{
			name: "nil_redactor",
			redactor: func(*testing.T, int) *redact.Redactor {
				return nil
			},
		},
		{
			name: "zero_value_redactor",
			redactor: func(*testing.T, int) *redact.Redactor {
				return &redact.Redactor{}
			},
		},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			opts := testOpts()
			opts.Redactor = mode.redactor(t, opts.Limits.MaxNestingDepth)
			wantDepth := opts.Limits.MaxNestingDepth + 1

			prev := debug.SetMaxStack(stackLimit)
			defer debug.SetMaxStack(prev)

			resCh := make(chan quarantineSmallStackResult, 1)
			go func() {
				var out quarantineSmallStackResult
				_, out.sRej = SpanRows(td, opts)
				if len(out.sRej) == 1 {
					out.sq = SpanQuarantineRows(td, []QuarantineEntry{{Rejection: out.sRej[0]}}, opts)
				}
				_, out.lRej = LogRows(ld, opts)
				if len(out.lRej) == 1 {
					out.lq = LogQuarantineRows(ld, []QuarantineEntry{{Rejection: out.lRej[0]}}, opts)
				}
				_, out.mRej = MetricRows(md, opts)
				if len(out.mRej) == 1 {
					out.mq = MetricQuarantineRows(md, []QuarantineEntry{{Rejection: out.mRej[0]}}, opts)
				}
				resCh <- out
			}()
			res := awaitTransformValue(t, resCh, "small-stack quarantine redaction result")
			debug.SetMaxStack(prev)

			checkSignal := func(name string, rej []Rejection, qRows []Row) {
				t.Helper()
				if len(rej) != 1 || rej[0].Reason != ReasonNestingDepth {
					t.Errorf("%s rejects = %+v, want 1 ReasonNestingDepth", name, rej)
					return
				}
				if len(qRows) != 1 {
					t.Errorf("%s quarantine rows = %d, want 1", name, len(qRows))
					return
				}
				if strings.Contains(flattenRow(qRows[0]), unpatternedDeepLeaf) {
					t.Errorf("%s quarantine row leaked deep leaf", name)
				}
				rawPayload, ok := qRows[0]["raw_payload"].(string)
				if !ok || rawPayload == "" {
					t.Errorf("%s quarantine row missing raw_payload string: %#v", name, qRows[0]["raw_payload"])
					return
				}
				if got := otlpPayloadMaxAnyValueDepth(t, rawPayload); got != wantDepth {
					t.Errorf("%s quarantine raw_payload depth = %d, want %d", name, got, wantDepth)
				}
			}

			checkSignal("spans", res.sRej, res.sq)
			checkSignal("logs", res.lRej, res.lq)
			checkSignal("metrics", res.mRej, res.mq)
		})
	}
}

type recordingSpanOffloader struct {
	seenName      string
	seenStatusMsg string
	seenEventName string
}

func (r *recordingSpanOffloader) OffloadSpan(_ context.Context, span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	r.seenName = span.Name()
	r.seenStatusMsg = span.Status().Message()
	if span.Events().Len() > 0 {
		r.seenEventName = span.Events().At(0).Name()
	}
	return nil, nil
}

func (r *recordingSpanOffloader) OffloadLog(_ context.Context, _ plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	return nil, nil
}

func TestRedactionScrubsSpanFieldsBeforeOffloadRowAndQuarantine(t *testing.T) {
	t.Run("SpanRows and PayloadOffloader receive scrubbed span name, status message, and event name", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sp.SetName("POST /auth/" + leakedSecret)
		sp.Status().SetCode(ptrace.StatusCodeError)
		sp.Status().SetMessage("rejected key " + leakedSecret)
		sp.Events().AppendEmpty().SetName("token_refresh_" + leakedSecret)
		before := marshalTracesJSON(t, td)

		rec := &recordingSpanOffloader{}
		opts := testOpts()
		opts.PayloadOffloader = rec
		opts.Redactor = testRedactor(t, false, opts.Limits.MaxNestingDepth)

		rows, rejects := SpanRows(td, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("rows=%d rejects=%+v, want 1 row", len(rows), rejects)
		}
		if after := marshalTracesJSON(t, td); after != before {
			t.Fatal("caller's ptrace.Traces was mutated by SpanRows")
		}
		for label, seen := range map[string]string{
			"offloader span.Name":           rec.seenName,
			"offloader span.Status.Message": rec.seenStatusMsg,
			"offloader event.Name":          rec.seenEventName,
			"flattened row":                 flattenRow(rows[0]),
		} {
			if strings.Contains(seen, leakedSecret) {
				t.Errorf("%s leaks cleartext: %s", label, seen)
			}
			if !strings.Contains(seen, redactedMark) {
				t.Errorf("%s missing %s: %s", label, redactedMark, seen)
			}
		}
	})

	t.Run("SpanQuarantineRows scrubs span name, status message, and event name in raw_payload and offload", func(t *testing.T) {
		buildQuarantineSpan := func() ptrace.Traces {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", "checkout")
			sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			sp.SetTraceID(pcommon.NewTraceIDEmpty()) // force quarantine rejection
			sp.SetName("span_" + leakedSecret)
			sp.Status().SetCode(ptrace.StatusCodeError)
			sp.Status().SetMessage("status_" + leakedSecret)
			sp.Events().AppendEmpty().SetName("event_" + leakedSecret)
			return td
		}

		// Inline quarantine path: raw_payload holds the redacted OTLP JSON.
		inlineOpts := quarantineOpts()
		inlineOpts.QuarantinePayloadOffloader = nil
		inlineOpts.Redactor = testRedactor(t, false, inlineOpts.Limits.MaxNestingDepth)
		td := buildQuarantineSpan()
		before := marshalTracesJSON(t, td)
		_, rejects := SpanRows(td, inlineOpts)
		qRows := SpanQuarantineRows(td, entriesFor(rejects), inlineOpts)
		if len(qRows) != 1 {
			t.Fatalf("inline qRows=%d, want 1", len(qRows))
		}
		if after := marshalTracesJSON(t, td); after != before {
			t.Fatal("SpanQuarantineRows mutated caller's batch")
		}
		assertQuarantineRedacted(t, "spans", qRows[0], []string{leakedSecret})

		// Offloaded quarantine path: GCS payload offloader receives the redacted OTLP JSON.
		offOpts := quarantineOpts()
		offOpts.Redactor = testRedactor(t, false, offOpts.Limits.MaxNestingDepth)
		var uploaded []byte
		offOpts.QuarantinePayloadOffloader = func(_ context.Context, _ string, payload []byte) ObjectRef {
			uploaded = append([]byte(nil), payload...)
			return ObjectRef{URI: "gs://bucket/q.json"}
		}
		tdOff := buildQuarantineSpan()
		_, offRejects := SpanRows(tdOff, offOpts)
		offRows := SpanQuarantineRows(tdOff, entriesFor(offRejects), offOpts)
		if len(offRows) != 1 || uploaded == nil {
			t.Fatalf("offRows=%d uploaded=%v", len(offRows), uploaded != nil)
		}
		if strings.Contains(string(uploaded), leakedSecret) || !strings.Contains(string(uploaded), redactedMark) {
			t.Fatalf("quarantine offloaded payload leaked secret: %s", uploaded)
		}
	})
}

func TestDeepSharedAttributesRejectedBeforeEncodingWithRedactionDisabled(t *testing.T) {
	const (
		deepDepth  = 5000
		stackLimit = 512 * 1024
	)

	opts := testOpts()
	// Redactor intentionally nil (redaction disabled).
	opts.Redactor = nil

	buildDeepSpan := func(target string) ptrace.Traces {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc")
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName("scope")
		sp := validSpan(ss.Spans().AppendEmpty())
		sp.SetName("op")
		switch target {
		case "resource.attributes":
			buildDeepValueForTest(rs.Resource().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		case "instrumentation_scope.attributes":
			buildDeepValueForTest(ss.Scope().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		}
		return td
	}

	buildDeepLog := func(target string) plog.Logs {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName("scope")
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("ok")
		switch target {
		case "resource.attributes":
			buildDeepValueForTest(rl.Resource().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		case "instrumentation_scope.attributes":
			buildDeepValueForTest(sl.Scope().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		}
		return ld
	}

	buildDeepMetric := func(target string) pmetric.Metrics {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc")
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName("scope")
		m := sm.Metrics().AppendEmpty()
		m.SetName("deep_metric")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(1)
		switch target {
		case "resource.attributes":
			buildDeepValueForTest(rm.Resource().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		case "instrumentation_scope.attributes":
			buildDeepValueForTest(sm.Scope().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		case "metric_metadata":
			buildDeepValueForTest(m.Metadata().PutEmpty("deep"), deepDepth, "mixed", "leaf")
		}
		return md
	}

	type runOut struct {
		rows    []Row
		rejects []Rejection
	}
	type allOut struct {
		spanRes    runOut
		spanScope  runOut
		logRes     runOut
		logScope   runOut
		metricRes  runOut
		metricScp  runOut
		metricMeta runOut
		emptyRes   runOut
	}

	tdRes := buildDeepSpan("resource.attributes")
	tdScope := buildDeepSpan("instrumentation_scope.attributes")
	ldRes := buildDeepLog("resource.attributes")
	ldScope := buildDeepLog("instrumentation_scope.attributes")
	mdRes := buildDeepMetric("resource.attributes")
	mdScope := buildDeepMetric("instrumentation_scope.attributes")
	mdMeta := buildDeepMetric("metric_metadata")

	tdEmpty := ptrace.NewTraces()
	buildDeepValueForTest(tdEmpty.ResourceSpans().AppendEmpty().Resource().Attributes().PutEmpty("deep"), deepDepth, "mixed", "leaf")

	prev := debug.SetMaxStack(stackLimit)
	defer debug.SetMaxStack(prev)

	resCh := make(chan allOut, 1)
	go func() {
		var out allOut
		out.spanRes.rows, out.spanRes.rejects = SpanRows(tdRes, opts)
		out.spanScope.rows, out.spanScope.rejects = SpanRows(tdScope, opts)
		out.logRes.rows, out.logRes.rejects = LogRows(ldRes, opts)
		out.logScope.rows, out.logScope.rejects = LogRows(ldScope, opts)
		out.metricRes.rows, out.metricRes.rejects = MetricRows(mdRes, opts)
		out.metricScp.rows, out.metricScp.rejects = MetricRows(mdScope, opts)
		out.metricMeta.rows, out.metricMeta.rejects = MetricRows(mdMeta, opts)
		out.emptyRes.rows, out.emptyRes.rejects = SpanRows(tdEmpty, opts)
		resCh <- out
	}()
	out := awaitTransformValue(t, resCh, "small-stack unredacted deep attributes result")
	debug.SetMaxStack(prev)

	for _, tc := range []struct {
		name      string
		got       runOut
		wantField string
	}{
		{"SpanRows/resource", out.spanRes, "resource.attributes"},
		{"SpanRows/scope", out.spanScope, "instrumentation_scope.attributes"},
		{"LogRows/resource", out.logRes, "resource.attributes"},
		{"LogRows/scope", out.logScope, "instrumentation_scope.attributes"},
		{"MetricRows/resource", out.metricRes, "resource.attributes"},
		{"MetricRows/scope", out.metricScp, "instrumentation_scope.attributes"},
		{"MetricRows/metadata", out.metricMeta, "metric_metadata"},
	} {
		if len(tc.got.rows) != 0 || len(tc.got.rejects) != 1 {
			t.Errorf("%s: got rows=%d rejects=%+v, want 0 rows and 1 rejection", tc.name, len(tc.got.rows), tc.got.rejects)
			continue
		}
		if tc.got.rejects[0].Reason != ReasonNestingDepth || tc.got.rejects[0].FieldPath != tc.wantField {
			t.Errorf("%s: rejection = %+v, want Reason=%q FieldPath=%q", tc.name, tc.got.rejects[0], ReasonNestingDepth, tc.wantField)
		}
	}
	if len(out.emptyRes.rows) != 0 || len(out.emptyRes.rejects) != 0 {
		t.Errorf("empty ResourceSpans with deep resource = (rows=%d, rejects=%+v), want empty", len(out.emptyRes.rows), out.emptyRes.rejects)
	}
}

func TestSharedAttributesExactMaxDepthBoundaryEmittedIntact(t *testing.T) {
	const (
		maxDepth = 5
		leaf     = "exact-max-depth-boundary-leaf"
	)

	opts := testOpts()
	opts.Limits.MaxNestingDepth = maxDepth
	opts.Redactor = nil

	t.Run("SpanRows_at_maxDepth_emits_bags_and_at_maxDepth_plus_1_rejects", func(t *testing.T) {
		for _, target := range []string{"resource.attributes", "instrumentation_scope.attributes"} {
			t.Run(target, func(t *testing.T) {
				build := func(depth int) ptrace.Traces {
					td := ptrace.NewTraces()
					rs := td.ResourceSpans().AppendEmpty()
					rs.Resource().Attributes().PutStr("service.name", "svc")
					ss := rs.ScopeSpans().AppendEmpty()
					ss.Scope().SetName("scope")
					validSpan(ss.Spans().AppendEmpty()).SetName("op")
					if target == "resource.attributes" {
						buildDeepValueForTest(rs.Resource().Attributes().PutEmpty("nested"), depth, "mixed", leaf)
					} else {
						buildDeepValueForTest(ss.Scope().Attributes().PutEmpty("nested"), depth, "mixed", leaf)
					}
					return td
				}

				rows, rejects := SpanRows(build(maxDepth), opts)
				if len(rejects) != 0 || len(rows) != 1 {
					t.Fatalf("depth=%d SpanRows = (rows=%d, rejects=%+v), want 1 row", maxDepth, len(rows), rejects)
				}
				bagKey := "resource"
				if target == "instrumentation_scope.attributes" {
					bagKey = "instrumentation_scope"
				}
				bag := rows[0][bagKey].(Row)
				attrsJSON, _ := bag["attributes"].(string)
				if !strings.Contains(attrsJSON, leaf) {
					t.Fatalf("depth=%d %s lost attributes: %q", maxDepth, target, attrsJSON)
				}

				overRows, overRejects := SpanRows(build(maxDepth+1), opts)
				if len(overRows) != 0 || len(overRejects) != 1 || overRejects[0].Reason != ReasonNestingDepth || overRejects[0].FieldPath != target {
					t.Fatalf("depth=%d SpanRows = (rows=%d, rejects=%+v), want ReasonNestingDepth on %s", maxDepth+1, len(overRows), overRejects, target)
				}
			})
		}
	})

	t.Run("LogRows_at_maxDepth_emits_bags_and_at_maxDepth_plus_1_rejects", func(t *testing.T) {
		for _, target := range []string{"resource.attributes", "instrumentation_scope.attributes"} {
			t.Run(target, func(t *testing.T) {
				build := func(depth int) plog.Logs {
					ld := plog.NewLogs()
					rl := ld.ResourceLogs().AppendEmpty()
					rl.Resource().Attributes().PutStr("service.name", "svc")
					sl := rl.ScopeLogs().AppendEmpty()
					sl.Scope().SetName("scope")
					lr := sl.LogRecords().AppendEmpty()
					lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					lr.Body().SetStr("ok")
					if target == "resource.attributes" {
						buildDeepValueForTest(rl.Resource().Attributes().PutEmpty("nested"), depth, "mixed", leaf)
					} else {
						buildDeepValueForTest(sl.Scope().Attributes().PutEmpty("nested"), depth, "mixed", leaf)
					}
					return ld
				}

				rows, rejects := LogRows(build(maxDepth), opts)
				if len(rejects) != 0 || len(rows) != 1 {
					t.Fatalf("depth=%d LogRows = (rows=%d, rejects=%+v), want 1 row", maxDepth, len(rows), rejects)
				}
				bagKey := "resource"
				if target == "instrumentation_scope.attributes" {
					bagKey = "instrumentation_scope"
				}
				bag := rows[0][bagKey].(Row)
				attrsJSON, _ := bag["attributes"].(string)
				if !strings.Contains(attrsJSON, leaf) {
					t.Fatalf("depth=%d %s lost attributes: %q", maxDepth, target, attrsJSON)
				}

				overRows, overRejects := LogRows(build(maxDepth+1), opts)
				if len(overRows) != 0 || len(overRejects) != 1 || overRejects[0].Reason != ReasonNestingDepth || overRejects[0].FieldPath != target {
					t.Fatalf("depth=%d LogRows = (rows=%d, rejects=%+v), want ReasonNestingDepth on %s", maxDepth+1, len(overRows), overRejects, target)
				}
			})
		}
	})

	t.Run("MetricRows_at_maxDepth_emits_bags_and_fingerprint_and_at_maxDepth_plus_1_rejects", func(t *testing.T) {
		for _, target := range []string{"resource.attributes", "instrumentation_scope.attributes", "metric_metadata"} {
			t.Run(target, func(t *testing.T) {
				build := func(depth int) pmetric.Metrics {
					md := pmetric.NewMetrics()
					rm := md.ResourceMetrics().AppendEmpty()
					rm.Resource().Attributes().PutStr("service.name", "svc")
					sm := rm.ScopeMetrics().AppendEmpty()
					sm.Scope().SetName("scope")
					m := sm.Metrics().AppendEmpty()
					m.SetName("boundary_metric")
					dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
					dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					dp.SetIntValue(1)
					switch target {
					case "resource.attributes":
						buildDeepValueForTest(rm.Resource().Attributes().PutEmpty("nested"), depth, "mixed", leaf)
					case "instrumentation_scope.attributes":
						buildDeepValueForTest(sm.Scope().Attributes().PutEmpty("nested"), depth, "mixed", leaf)
					case "metric_metadata":
						buildDeepValueForTest(m.Metadata().PutEmpty("nested"), depth, "mixed", leaf)
					}
					return md
				}

				mdExact := build(maxDepth)
				rows, rejects := MetricRows(mdExact, opts)
				if len(rejects) != 0 || len(rows) != 1 {
					t.Fatalf("depth=%d MetricRows = (rows=%d, rejects=%+v), want 1 row", maxDepth, len(rows), rejects)
				}
				switch target {
				case "resource.attributes":
					attrsJSON, _ := rows[0]["resource"].(Row)["attributes"].(string)
					if !strings.Contains(attrsJSON, leaf) {
						t.Fatalf("depth=%d resource.attributes lost: %q", maxDepth, attrsJSON)
					}
				case "instrumentation_scope.attributes":
					attrsJSON, _ := rows[0]["instrumentation_scope"].(Row)["attributes"].(string)
					if !strings.Contains(attrsJSON, leaf) {
						t.Fatalf("depth=%d instrumentation_scope.attributes lost: %q", maxDepth, attrsJSON)
					}
				case "metric_metadata":
					metaJSON, _ := rows[0]["metric_metadata"].(string)
					if !strings.Contains(metaJSON, leaf) {
						t.Fatalf("depth=%d metric_metadata lost: %q", maxDepth, metaJSON)
					}
				}
				wantFPs := ResolveMetricPointFingerprints(mdExact, opts)
				if len(wantFPs) != 1 || rows[0]["point_fingerprint"] != wantFPs[0] {
					t.Fatalf("depth=%d point_fingerprint = %v, want %v", maxDepth, rows[0]["point_fingerprint"], wantFPs)
				}

				overRows, overRejects := MetricRows(build(maxDepth+1), opts)
				if len(overRows) != 0 || len(overRejects) != 1 || overRejects[0].Reason != ReasonNestingDepth || overRejects[0].FieldPath != target {
					t.Fatalf("depth=%d MetricRows = (rows=%d, rejects=%+v), want ReasonNestingDepth on %s", maxDepth+1, len(overRows), overRejects, target)
				}
			})
		}
	})
}

func TestParseJSONStringsRunsBeforeOffloadFingerprintAndQuarantine(t *testing.T) {
	rd, err := redact.New(redact.Config{
		BlockedKeys:          redact.DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		HMACKey:              "0123456789abcdef0123456789abcdef",
		HMACKeyID:            "k1",
		PseudonymizeKeys:     []string{"user.id"},
		RedactLogBody:        true,
		ParseJSONStrings:     true,
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	t.Run("spans: JSON string attribute scrubbed before GCS offload", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "agent")
		span := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		padding := strings.Repeat("x", 180)
		span.Attributes().PutStr("gen_ai.input.messages", `{"password":"span-secret","user.id":"alice","big":9007199254740993,"text":"`+padding+` Bearer tok-span"}`)

		off := newContentOffloader()
		opts := testOpts()
		opts.PayloadOffloader = off
		opts.Redactor = rd
		rows, rejects := SpanRows(td, opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("SpanRows = (rows=%d, rejects=%+v)", len(rows), rejects)
		}
		if len(off.uploads) != 1 {
			t.Fatalf("uploads = %d, want 1", len(off.uploads))
		}
		for _, uploaded := range off.uploads {
			s := string(uploaded)
			for _, secret := range []string{"span-secret", "alice", "tok-span"} {
				if strings.Contains(s, secret) {
					t.Fatalf("uploaded JSON leaked %q: %s", secret, s)
				}
			}
			if !strings.Contains(s, "9007199254740993") || !strings.Contains(s, `"password":"[REDACTED]"`) || !strings.Contains(s, "hmac-sha256:k1:") {
				t.Fatalf("uploaded JSON missing expected scrubbed fields: %s", s)
			}
		}
	})

	t.Run("logs: JSON string body scrubbed before insert_id fingerprint", func(t *testing.T) {
		build := func() plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "agent")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr(`{"password":"log-secret","user.id":"bob","note":"Bearer tok-log"}`)
			return ld
		}
		plain, _ := LogRows(build(), testOpts())
		opts := testOpts()
		opts.Redactor = rd
		rows, rejects := LogRows(build(), opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v)", len(rows), rejects)
		}
		if rows[0]["insert_id"] == plain[0]["insert_id"] {
			t.Fatal("insert_id matched cleartext digest instead of scrubbed JSON body")
		}
		body := asString(rows[0]["body"])
		for _, secret := range []string{"log-secret", "bob", "tok-log"} {
			if strings.Contains(body, secret) {
				t.Fatalf("log body leaked %q: %s", secret, body)
			}
		}
		if !strings.Contains(body, "hmac-sha256:k1:") {
			t.Fatalf("log body missing pseudonym: %s", body)
		}
	})

	t.Run("metrics: JSON string attribute scrubbed before point_fingerprint", func(t *testing.T) {
		build := func() pmetric.Metrics {
			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("service.name", "agent")
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("agent.calls")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetIntValue(1)
			dp.Attributes().PutStr("payload", `{"password":"metric-secret","user.id":"carol"}`)
			return md
		}
		plain, _ := MetricRows(build(), testOpts())
		opts := testOpts()
		opts.Redactor = rd
		rows, rejects := MetricRows(build(), opts)
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("MetricRows = (rows=%d, rejects=%+v)", len(rows), rejects)
		}
		if rows[0]["point_fingerprint"] == plain[0]["point_fingerprint"] {
			t.Fatal("point_fingerprint matched cleartext digest instead of scrubbed JSON attribute")
		}
		flat := flattenRow(rows[0])
		if strings.Contains(flat, "metric-secret") || strings.Contains(flat, "carol") {
			t.Fatalf("metric row leaked secret: %s", flat)
		}
	})

	t.Run("spans: JSON string attribute scrubbed before SpanQuarantineRows inline and offload", func(t *testing.T) {
		buildQuarantineSpan := func() ptrace.Traces {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", "agent")
			sp := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			sp.SetTraceID(pcommon.NewTraceIDEmpty()) // force quarantine rejection
			sp.Attributes().PutStr("payload", `{"password":"span-q-secret","user.id":"alice-q","note":"Bearer tok-q-span"}`)
			return td
		}

		inlineOpts := quarantineOpts()
		inlineOpts.QuarantinePayloadOffloader = nil
		inlineOpts.Redactor = rd
		td := buildQuarantineSpan()
		before := marshalTracesJSON(t, td)
		_, rejects := SpanRows(td, inlineOpts)
		qRows := SpanQuarantineRows(td, entriesFor(rejects), inlineOpts)
		if len(qRows) != 1 {
			t.Fatalf("inline span qRows=%d, want 1", len(qRows))
		}
		if after := marshalTracesJSON(t, td); after != before {
			t.Fatal("SpanQuarantineRows mutated caller's batch")
		}
		assertQuarantineRedacted(t, "spans", qRows[0], []string{"span-q-secret", "alice-q", "tok-q-span"})
		if !strings.Contains(asString(qRows[0]["raw_payload"]), "hmac-sha256:k1:") {
			t.Fatalf("span quarantine raw_payload missing pseudonym: %s", asString(qRows[0]["raw_payload"]))
		}

		offOpts := quarantineOpts()
		offOpts.Redactor = rd
		var uploaded []byte
		offOpts.QuarantinePayloadOffloader = func(_ context.Context, _ string, payload []byte) ObjectRef {
			uploaded = append([]byte(nil), payload...)
			return ObjectRef{URI: "gs://bucket/span-q.json"}
		}
		tdOff := buildQuarantineSpan()
		_, offRejects := SpanRows(tdOff, offOpts)
		offRows := SpanQuarantineRows(tdOff, entriesFor(offRejects), offOpts)
		if len(offRows) != 1 || uploaded == nil {
			t.Fatalf("offRows=%d uploaded=%v", len(offRows), uploaded != nil)
		}
		for _, secret := range []string{"span-q-secret", "alice-q", "tok-q-span"} {
			if strings.Contains(string(uploaded), secret) {
				t.Fatalf("offloaded span quarantine payload leaked %q: %s", secret, uploaded)
			}
		}
		if !strings.Contains(string(uploaded), "hmac-sha256:k1:") {
			t.Fatalf("offloaded span quarantine payload missing pseudonym: %s", uploaded)
		}
	})

	t.Run("logs: JSON string body and attribute scrubbed before LogQuarantineRows inline and offload", func(t *testing.T) {
		buildQuarantineLog := func(maxAttrs int) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "agent")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr(`{"password":"log-q-body-secret","user.id":"bob-q","note":"Bearer tok-q-log"}`)
			lr.Attributes().PutStr("ctx", `{"api_key":"log-q-attr-secret"}`)
			// Force a structural-limit rejection into quarantine.
			for i := 0; i < maxAttrs+1; i++ {
				lr.Attributes().PutStr("k"+strconv.Itoa(i), "v")
			}
			return ld
		}

		inlineOpts := quarantineOpts()
		inlineOpts.QuarantinePayloadOffloader = nil
		inlineOpts.Limits.MaxAttributeCount = 4
		inlineOpts.Redactor = rd
		ld := buildQuarantineLog(inlineOpts.Limits.MaxAttributeCount)
		before := marshalLogsJSON(t, ld)
		_, rejects := LogRows(ld, inlineOpts)
		qRows := LogQuarantineRows(ld, entriesFor(rejects), inlineOpts)
		if len(qRows) != 1 {
			t.Fatalf("inline log qRows=%d, want 1", len(qRows))
		}
		if after := marshalLogsJSON(t, ld); after != before {
			t.Fatal("LogQuarantineRows mutated caller's batch")
		}
		assertQuarantineRedacted(t, "logs", qRows[0], []string{"log-q-body-secret", "bob-q", "tok-q-log", "log-q-attr-secret"})
		if !strings.Contains(asString(qRows[0]["raw_payload"]), "hmac-sha256:k1:") {
			t.Fatalf("log quarantine raw_payload missing pseudonym: %s", asString(qRows[0]["raw_payload"]))
		}

		offOpts := quarantineOpts()
		offOpts.Limits.MaxAttributeCount = 4
		offOpts.Redactor = rd
		var uploaded []byte
		offOpts.QuarantinePayloadOffloader = func(_ context.Context, _ string, payload []byte) ObjectRef {
			uploaded = append([]byte(nil), payload...)
			return ObjectRef{URI: "gs://bucket/log-q.json"}
		}
		ldOff := buildQuarantineLog(offOpts.Limits.MaxAttributeCount)
		_, offRejects := LogRows(ldOff, offOpts)
		offRows := LogQuarantineRows(ldOff, entriesFor(offRejects), offOpts)
		if len(offRows) != 1 || uploaded == nil {
			t.Fatalf("offRows=%d uploaded=%v", len(offRows), uploaded != nil)
		}
		for _, secret := range []string{"log-q-body-secret", "bob-q", "tok-q-log", "log-q-attr-secret"} {
			if strings.Contains(string(uploaded), secret) {
				t.Fatalf("offloaded log quarantine payload leaked %q: %s", secret, uploaded)
			}
		}
		if !strings.Contains(string(uploaded), "hmac-sha256:k1:") {
			t.Fatalf("offloaded log quarantine payload missing pseudonym: %s", uploaded)
		}
	})
}

func TestNestedJSONLogRedactionPreservesDistinctRowIDs(t *testing.T) {
	cases := []struct {
		name            string
		cfg             redact.Config
		bodyFmt         string
		wantNotContains string
		wantContains    string
	}{
		{
			name: "compact email with non-quote pattern",
			cfg: redact.Config{
				HMACKey:              "0123456789abcdef0123456789abcdef",
				HMACKeyID:            "k1",
				PseudonymizeKeys:     []string{"email"},
				BlockedValuePatterns: []string{`[^\s"]+@[^\s"]+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"log":"{\"email\":\"a@example.org\",\"n\":%d}"}`,
			wantNotContains: "a@example.org",
			wantContains:    "hmac-sha256:k1:",
		},
		{
			name: "spaced comma email with greedy non-space pattern",
			cfg: redact.Config{
				HMACKey:              "0123456789abcdef0123456789abcdef",
				HMACKeyID:            "k1",
				PseudonymizeKeys:     []string{"email"},
				BlockedValuePatterns: []string{`\S+@\S+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"log":"{\"email\": \"a@example.org\", \"n\": %d}"}`,
			wantNotContains: "a@example.org",
			wantContains:    "hmac-sha256:k1:",
		},
		{
			name: "spaced comma blocked authorization with greedy bearer pattern",
			cfg: redact.Config{
				BlockedKeys:          []string{"authorization"},
				BlockedValuePatterns: []string{`Bearer\s+\S+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"log":"{\"authorization\": \"Bearer secret-tok\", \"n\": %d}"}`,
			wantNotContains: "secret-tok",
			wantContains:    `\\\"authorization\\\": \\\"[REDACTED]\\\"`,
		},
		{
			name: "array of nested JSON strings with greedy non-space pattern",
			cfg: redact.Config{
				HMACKey:              "0123456789abcdef0123456789abcdef",
				HMACKeyID:            "k1",
				PseudonymizeKeys:     []string{"email"},
				BlockedValuePatterns: []string{`\S+@\S+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"logs": ["{\"email\":\"a@example.org\", \"n\": %d}"]}`,
			wantNotContains: "a@example.org",
			wantContains:    "hmac-sha256:k1:",
		},
		{
			name: "leading whitespace before nested JSON string with whitespace-prefixed pattern",
			cfg: redact.Config{
				HMACKey:              "0123456789abcdef0123456789abcdef",
				HMACKeyID:            "k1",
				PseudonymizeKeys:     []string{"email"},
				BlockedValuePatterns: []string{`(?:^|\s)\S+@\S+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"log": "{\"email\":\"a@example.org\", \"n\": %d}"}`,
			wantNotContains: "a@example.org",
			wantContains:    "hmac-sha256:k1:",
		},
		{
			name: "compact container log envelope with greedy bearer pattern spilling into sibling",
			cfg: redact.Config{
				HMACKey:              "0123456789abcdef0123456789abcdef",
				HMACKeyID:            "k1",
				BlockedKeys:          []string{"authorization"},
				PseudonymizeKeys:     []string{"user.id"},
				BlockedValuePatterns: []string{`Bearer\s+\S+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"log":"{\"user.id\":\"alice\",\"seq\":%d,\"authorization\":\"Bearer example\"}","stream":"stdout"}`,
			wantNotContains: "Bearer example",
			wantContains:    "hmac-sha256:k1:",
		},
		{
			name: "flat partial message with greedy bearer pattern crossing closing quote",
			cfg: redact.Config{
				BlockedValuePatterns: []string{`Bearer\s+\S+`},
				RedactLogBody:        true,
				ParseJSONStrings:     true,
			},
			bodyFmt:         `{"message":"request %d failed with Bearer example"}`,
			wantNotContains: "Bearer example",
			wantContains:    "failed with [REDACTED]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rd, err := redact.New(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}

			makeBatch := func(n int) plog.Logs {
				ld := plog.NewLogs()
				rl := ld.ResourceLogs().AppendEmpty()
				rl.Resource().Attributes().PutStr("service.name", "agent")
				lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
				lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				lr.Body().SetStr(fmt.Sprintf(tc.bodyFmt, n))
				return ld
			}

			opts := Options{
				Redactor:           rd,
				Limits:             DefaultLimits(),
				SynthesizeInsertID: true,
			}
			rowsA, rejA := LogRows(makeBatch(41), opts)
			rowsB, rejB := LogRows(makeBatch(42), opts)
			if len(rejA) != 0 || len(rowsA) != 1 || len(rejB) != 0 || len(rowsB) != 1 {
				t.Fatalf("unexpected row counts: A=(%d,%+v) B=(%d,%+v)", len(rowsA), rejA, len(rowsB), rejB)
			}

			idA := asString(rowsA[0]["insert_id"])
			idB := asString(rowsB[0]["insert_id"])
			if !strings.HasPrefix(idA, "id1:") || !strings.HasPrefix(idB, "id1:") {
				t.Fatalf("expected synthesized id1: insert_ids: A=%q B=%q", idA, idB)
			}
			if idA == idB {
				t.Fatalf("distinct nested-JSON log records collapsed to identical insert_id %q (bodyA=%v bodyB=%v)",
					idA, rowsA[0]["body"], rowsB[0]["body"])
			}
			for i, row := range []Row{rowsA[0], rowsB[0]} {
				bodyStr := asString(row["body"])
				if strings.Contains(bodyStr, tc.wantNotContains) {
					t.Fatalf("row %d leaked secret %q: %s", i, tc.wantNotContains, bodyStr)
				}
				if !strings.Contains(bodyStr, tc.wantContains) {
					t.Fatalf("row %d missing %q (collapsed?): %s", i, tc.wantContains, bodyStr)
				}
			}
		})
	}
}
