// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

var fixedNow = time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)

func testOpts() Options {
	return Options{
		Limits:             DefaultLimits(),
		Now:                func() time.Time { return fixedNow },
		SynthesizeInsertID: true,
	}
}

func newTraces() (ptrace.Traces, ptrace.Span) {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	rs.SetSchemaUrl("https://example.test/resource")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("scope")
	ss.Scope().SetVersion("1.2.3")
	ss.SetSchemaUrl("https://example.test/scope")

	span := ss.Spans().AppendEmpty()
	span.SetName("GET /cart")
	span.SetKind(ptrace.SpanKindServer)
	span.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	span.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_123_456_789))
	span.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_123_456_789))
	span.Status().SetCode(ptrace.StatusCodeOk)
	span.Attributes().PutInt("http.status_code", 200)
	return td, span
}

// validSpan gives span the IDs and timestamps the span contract requires, so
// a test that builds its own span exercises only the property it targets.
func validSpan(span ptrace.Span) ptrace.Span {
	span.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	span.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	span.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	return span
}

// TestSpanRow pins the complete row for a representative span: every column,
// every nested STRUCT field, and the Go type the encoder expects for each.
func TestSpanRow(t *testing.T) {
	td, _ := newTraces()
	rows, rejects := SpanRows(td, testOpts())
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejections: %+v", rejects)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}

	want := Row{
		// TIMESTAMP columns truncate to microseconds; the exact nanos live in
		// the paired INT64 column.
		"start_time":             int64(1_700_000_000_123_456),
		"start_time_unix_nano":   int64(1_700_000_000_123_456_789),
		"end_time":               int64(1_700_000_001_123_456),
		"end_time_unix_nano":     int64(1_700_000_001_123_456_789),
		"receive_time":           fixedNow.UnixMicro(),
		"receive_time_unix_nano": fixedNow.UnixNano(),
		"duration_nano":          int64(1_000_000_000),

		"trace_id": "0102030405060708090a0b0c0d0e0f10",
		"span_id":  "0102030405060708",
		"flags":    int64(0),

		"name":                     "GET /cart",
		"kind":                     int64(2),
		"kind_name":                "SPAN_KIND_SERVER",
		"status":                   Row{"code": int64(1), "code_name": "STATUS_CODE_OK"},
		"attributes":               `{"http.status_code":"200"}`,
		"dropped_attributes_count": int64(0),

		"service_name": "checkout",
		"resource": Row{
			"attributes":               `{"service.name":"checkout"}`,
			"dropped_attributes_count": int64(0),
		},
		"resource_schema_url": "https://example.test/resource",
		"instrumentation_scope": Row{
			"name":                     "scope",
			"version":                  "1.2.3",
			"attributes":               "{}",
			"dropped_attributes_count": int64(0),
		},
		"scope_schema_url": "https://example.test/scope",

		"dropped_events_count": int64(0),
		"dropped_links_count":  int64(0),
	}

	got := rows[0]
	for col, w := range want {
		if g, ok := got[col]; !ok || !reflect.DeepEqual(g, w) {
			t.Errorf("%s = %#v, want %#v", col, g, w)
		}
	}
	for col, g := range got {
		if _, ok := want[col]; !ok {
			t.Errorf("unexpected column %s = %#v", col, g)
		}
	}
}

// An absent optional value must leave the column NULL, which means omitting
// the key. Writing "" would turn "no parent" into "a parent whose ID is the
// empty string".
func TestAbsentOptionalColumnsAreOmitted(t *testing.T) {
	td, _ := newTraces()
	rows, _ := SpanRows(td, testOpts())
	for _, col := range []string{"parent_span_id", "trace_state", "events", "links", "object_refs"} {
		if _, present := rows[0][col]; present {
			t.Errorf("%s should be omitted when unset, so the column stays NULL", col)
		}
	}
	if _, present := rows[0]["status"].(Row)["message"]; present {
		t.Error("status.message should be omitted when unset, so the field stays NULL")
	}

	// A span with no resource attributes, scope or schema URLs.
	bare := ptrace.NewTraces()
	validSpan(bare.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
	rows, _ = SpanRows(bare, testOpts())
	for _, col := range []string{"service_name", "resource_schema_url", "scope_schema_url"} {
		if _, present := rows[0][col]; present {
			t.Errorf("%s should be omitted when unset, so the column stays NULL", col)
		}
	}
	for _, fld := range []string{"name", "version"} {
		if _, present := rows[0]["instrumentation_scope"].(Row)[fld]; present {
			t.Errorf("instrumentation_scope.%s should be omitted when unset", fld)
		}
	}
}

func TestSpanEventsAndLinks(t *testing.T) {
	td, span := newTraces()
	e := span.Events().AppendEmpty()
	e.SetName("exception")
	e.SetTimestamp(pcommon.Timestamp(1_700_000_000_500_000_123))
	e.Attributes().PutStr("exception.type", "IOError")
	e.SetDroppedAttributesCount(1)

	l := span.Links().AppendEmpty()
	l.SetTraceID(pcommon.TraceID{9})
	l.SetSpanID(pcommon.SpanID{8})
	l.SetFlags(1)
	l.Attributes().PutBool("sampled", true)

	rows, _ := SpanRows(td, testOpts())
	events, ok := rows[0]["events"].([]Row)
	if !ok || len(events) != 1 {
		t.Fatalf("events = %#v, want one row", rows[0]["events"])
	}
	wantEvent := Row{
		"time":                     int64(1_700_000_000_500_000),
		"time_unix_nano":           int64(1_700_000_000_500_000_123),
		"name":                     "exception",
		"attributes":               `{"exception.type":"IOError"}`,
		"dropped_attributes_count": int64(1),
	}
	if !reflect.DeepEqual(events[0], wantEvent) {
		t.Errorf("event = %#v, want %#v", events[0], wantEvent)
	}

	links, ok := rows[0]["links"].([]Row)
	if !ok || len(links) != 1 {
		t.Fatalf("links = %#v, want one row", rows[0]["links"])
	}
	// The unset trace_state is omitted, so the field stays NULL.
	wantLink := Row{
		"trace_id":                 "09000000000000000000000000000000",
		"span_id":                  "0800000000000000",
		"flags":                    int64(1),
		"attributes":               `{"sampled":true}`,
		"dropped_attributes_count": int64(0),
	}
	if !reflect.DeepEqual(links[0], wantLink) {
		t.Errorf("link = %#v, want %#v", links[0], wantLink)
	}
}

// OTLP lets an event omit its time. time_unix_nano keeps the zero as sent,
// but the TIMESTAMP stays NULL rather than claiming the Unix epoch.
func TestEventWithoutTimeHasNullTimestamp(t *testing.T) {
	td, span := newTraces()
	span.Events().AppendEmpty().SetName("untimed")
	rows, rejects := SpanRows(td, testOpts())
	if len(rejects) != 0 {
		t.Fatalf("an untimed event must not reject its span: %+v", rejects)
	}
	ev := rows[0]["events"].([]Row)[0]
	if _, present := ev["time"]; present {
		t.Errorf("time = %v, want it omitted so the field stays NULL", ev["time"])
	}
	if got := ev["time_unix_nano"]; got != int64(0) {
		t.Errorf("time_unix_nano = %#v, want the raw zero", got)
	}
}

// kind and status.code keep the raw OTLP number. The name columns carry the
// protobuf enum name, and stay NULL for a number outside the enum rather than
// inventing one.
func TestSpanKindAndStatusNames(t *testing.T) {
	for kind, wantName := range map[ptrace.SpanKind]string{
		ptrace.SpanKindUnspecified: "SPAN_KIND_UNSPECIFIED",
		ptrace.SpanKindInternal:    "SPAN_KIND_INTERNAL",
		ptrace.SpanKindServer:      "SPAN_KIND_SERVER",
		ptrace.SpanKindClient:      "SPAN_KIND_CLIENT",
		ptrace.SpanKindProducer:    "SPAN_KIND_PRODUCER",
		ptrace.SpanKindConsumer:    "SPAN_KIND_CONSUMER",
		ptrace.SpanKind(9):         "",
	} {
		td, span := newTraces()
		span.SetKind(kind)
		rows, _ := SpanRows(td, testOpts())
		if got := rows[0]["kind"]; got != int64(kind) {
			t.Errorf("kind %d: kind = %#v", kind, got)
		}
		if got := rows[0]["kind_name"]; (wantName == "" && got != nil) || (wantName != "" && got != wantName) {
			t.Errorf("kind %d: kind_name = %#v, want %q (empty means NULL)", kind, got, wantName)
		}
	}

	for code, wantName := range map[ptrace.StatusCode]string{
		ptrace.StatusCodeUnset: "STATUS_CODE_UNSET",
		ptrace.StatusCodeOk:    "STATUS_CODE_OK",
		ptrace.StatusCodeError: "STATUS_CODE_ERROR",
		ptrace.StatusCode(7):   "",
	} {
		td, span := newTraces()
		span.Status().SetCode(code)
		span.Status().SetMessage("upstream timed out")
		rows, _ := SpanRows(td, testOpts())
		status := rows[0]["status"].(Row)
		if got := status["code"]; got != int64(code) {
			t.Errorf("status %d: code = %#v", code, got)
		}
		if got := status["code_name"]; (wantName == "" && got != nil) || (wantName != "" && got != wantName) {
			t.Errorf("status %d: code_name = %#v, want %q (empty means NULL)", code, got, wantName)
		}
		if got := status["message"]; got != "upstream timed out" {
			t.Errorf("status %d: message = %#v", code, got)
		}
	}
}

// Every NOT NULL span column must be fillable with a value that means what
// the column says. A span that cannot be is rejected before a row is built,
// and only that span: the spans around it are still written.
func TestSpanContractViolationsAreRejected(t *testing.T) {
	tests := map[string]struct {
		mutate    func(ptrace.Span)
		reason    Reason
		fieldPath string
	}{
		"empty trace id": {func(s ptrace.Span) { s.SetTraceID(pcommon.NewTraceIDEmpty()) }, ReasonInvalidID, "trace_id"},
		"empty span id":  {func(s ptrace.Span) { s.SetSpanID(pcommon.NewSpanIDEmpty()) }, ReasonInvalidID, "span_id"},
		"no start time":  {func(s ptrace.Span) { s.SetStartTimestamp(0) }, ReasonMissingTimestamp, "start_time"},
		"no end time":    {func(s ptrace.Span) { s.SetEndTimestamp(0) }, ReasonMissingTimestamp, "end_time"},
		"start time beyond int64": {
			func(s ptrace.Span) { s.SetStartTimestamp(math.MaxInt64 + 1) },
			ReasonTimestampOverflow, "start_time_unix_nano",
		},
		"end time beyond int64": {
			func(s ptrace.Span) { s.SetEndTimestamp(math.MaxUint64) },
			ReasonTimestampOverflow, "end_time_unix_nano",
		},
		"event time beyond int64": {
			func(s ptrace.Span) { s.Events().AppendEmpty().SetTimestamp(math.MaxInt64 + 1) },
			ReasonTimestampOverflow, "events.time_unix_nano",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			td, bad := newTraces()
			tc.mutate(bad)
			validSpan(td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().AppendEmpty())

			rows, rejects := SpanRows(td, testOpts())
			if len(rows) != 1 {
				t.Fatalf("kept %d rows, want only the valid neighbor", len(rows))
			}
			want := Rejection{Index: 0, Reason: tc.reason, FieldPath: tc.fieldPath}
			if len(rejects) != 1 || rejects[0] != want {
				t.Fatalf("rejections = %+v, want [%+v]", rejects, want)
			}
		})
	}
}

// INT64 holds every OTLP timestamp up to math.MaxInt64 nanoseconds, in the
// year 2262. Only values beyond that are rejected.
func TestSpanTimestampsAtTheInt64LimitAreKept(t *testing.T) {
	td, span := newTraces()
	span.SetStartTimestamp(math.MaxInt64)
	span.SetEndTimestamp(math.MaxInt64)
	span.Events().AppendEmpty().SetTimestamp(math.MaxInt64)

	rows, rejects := SpanRows(td, testOpts())
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("rows=%d rejects=%+v, want the span kept", len(rows), rejects)
	}
	if got := rows[0]["end_time_unix_nano"]; got != int64(math.MaxInt64) {
		t.Errorf("end_time_unix_nano = %#v, want math.MaxInt64", got)
	}
	if got := rows[0]["end_time"]; got != int64(math.MaxInt64/1000) {
		t.Errorf("end_time = %#v, want math.MaxInt64 nanos in micros", got)
	}
	if got := rows[0]["events"].([]Row)[0]["time_unix_nano"]; got != int64(math.MaxInt64) {
		t.Errorf("events.time_unix_nano = %#v, want math.MaxInt64", got)
	}
}

// Clock skew between hosts can put a span's end before its start. The raw
// times are kept as sent, but a negative duration means nothing, so
// duration_nano clamps to zero.
func TestNegativeSpanDurationClampsToZero(t *testing.T) {
	td, span := newTraces()
	span.SetStartTimestamp(pcommon.Timestamp(2_000_000_000))
	span.SetEndTimestamp(pcommon.Timestamp(1_000_000_000))

	rows, rejects := SpanRows(td, testOpts())
	if len(rejects) != 0 {
		t.Fatalf("clock skew must not reject the span: %+v", rejects)
	}
	if got := rows[0]["duration_nano"]; got != int64(0) {
		t.Errorf("duration_nano = %#v, want 0", got)
	}
	if rows[0]["start_time_unix_nano"] != int64(2_000_000_000) || rows[0]["end_time_unix_nano"] != int64(1_000_000_000) {
		t.Errorf("raw times were altered: start=%v end=%v",
			rows[0]["start_time_unix_nano"], rows[0]["end_time_unix_nano"])
	}
}

// BigQuery STRING columns must hold valid UTF-8, and nothing on the OTLP wire
// guarantees it. Invalid sequences become U+FFFD instead of failing the row.
func TestSpanStringsAreValidUTF8(t *testing.T) {
	const bad = "a\xffb"
	td, span := newTraces()
	rs := td.ResourceSpans().At(0)
	rs.SetSchemaUrl(bad)
	rs.Resource().Attributes().PutStr("service.name", bad)
	ss := rs.ScopeSpans().At(0)
	ss.SetSchemaUrl(bad)
	ss.Scope().SetName(bad)
	ss.Scope().SetVersion(bad)
	span.SetName(bad)
	span.TraceState().FromRaw(bad)
	span.Status().SetMessage(bad)
	span.Attributes().PutStr(bad, bad)
	span.Events().AppendEmpty().SetName(bad)
	span.Links().AppendEmpty().TraceState().FromRaw(bad)

	rows, rejects := SpanRows(td, testOpts())
	if len(rejects) != 0 {
		t.Fatalf("invalid UTF-8 must be repaired, not rejected: %+v", rejects)
	}
	if got, want := rows[0]["name"], "a\uFFFDb"; got != want {
		t.Errorf("name = %q, want %q", got, want)
	}
	assertValidUTF8(t, "row", rows[0])
}

func assertValidUTF8(t *testing.T, path string, v any) {
	t.Helper()
	switch v := v.(type) {
	case string:
		if !utf8.ValidString(v) {
			t.Errorf("%s = %q is not valid UTF-8", path, v)
		}
	case Row:
		for k, fv := range v {
			assertValidUTF8(t, path+"."+k, fv)
		}
	case []Row:
		for i, r := range v {
			assertValidUTF8(t, fmt.Sprintf("%s[%d]", path, i), r)
		}
	}
}

// Spans under one resource reuse its encoded attributes, but each row must
// get its own STRUCT values, or a change to one row would leak into another.
func TestSpansDoNotShareNestedRows(t *testing.T) {
	td, _ := newTraces()
	validSpan(td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().AppendEmpty())

	rows, _ := SpanRows(td, testOpts())
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	for _, col := range []string{"resource", "instrumentation_scope"} {
		first, second := rows[0][col].(Row), rows[1][col].(Row)
		if !reflect.DeepEqual(first, second) {
			t.Errorf("%s differs between two spans of one resource and scope", col)
		}
		first["attributes"] = "changed"
		if second["attributes"] == "changed" {
			t.Errorf("%s is a single map shared by two rows", col)
		}
	}
}

func newLogs() (plog.Logs, plog.LogRecord) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	rl.SetSchemaUrl("https://example.test/resource")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("scope")
	sl.Scope().SetVersion("1.2.3")
	sl.SetSchemaUrl("https://example.test/scope")

	lr := sl.LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_123_456_789))
	lr.SetObservedTimestamp(pcommon.Timestamp(1_700_000_000_500_000_789))
	lr.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	lr.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	lr.SetFlags(plog.DefaultLogRecordFlags.WithIsSampled(true))
	lr.SetEventName("disk.alert")
	lr.SetSeverityNumber(plog.SeverityNumberError)
	lr.SetSeverityText("ERROR")
	lr.Body().SetStr("disk full")
	lr.Attributes().PutInt("disk.used_pct", 97)
	return ld, lr
}

// TestLogRow pins the complete row for a representative log record: every
// column, every nested STRUCT field, and the Go type the encoder expects for
// each.
func TestLogRow(t *testing.T) {
	ld, _ := newLogs()
	rows, rejects := LogRows(ld, testOpts())
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejections: %+v", rejects)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	got := rows[0]

	// With SynthesizeInsertID=true and no upstream insert_id, insert_id carries
	// the compact 26-byte id1: content digest.
	id, _ := got["insert_id"].(string)
	if !insertIDV1Pattern.MatchString(id) {
		t.Errorf("insert_id = %q, want 26-byte id1:...", id)
	}

	want := Row{
		// TIMESTAMP columns truncate to microseconds; the exact nanos live in
		// the paired INT64 column.
		"timestamp":               int64(1_700_000_000_123_456),
		"timestamp_source":        "event",
		"time_unix_nano":          int64(1_700_000_000_123_456_789),
		"observed_timestamp":      int64(1_700_000_000_500_000),
		"observed_time_unix_nano": int64(1_700_000_000_500_000_789),
		"receive_time":            fixedNow.UnixMicro(),
		"receive_time_unix_nano":  fixedNow.UnixNano(),

		"trace_id": "0102030405060708090a0b0c0d0e0f10",
		"span_id":  "0102030405060708",
		"flags":    int64(1),

		"event_name":      "disk.alert",
		"severity_number": int64(plog.SeverityNumberError),
		"severity_text":   "ERROR",
		// The body is plain JSON too: a string body is a JSON string.
		"body":                     `"disk full"`,
		"attributes":               `{"disk.used_pct":"97"}`,
		"dropped_attributes_count": int64(0),

		"service_name": "checkout",
		"resource": Row{
			"attributes":               `{"service.name":"checkout"}`,
			"dropped_attributes_count": int64(0),
		},
		"resource_schema_url": "https://example.test/resource",
		"instrumentation_scope": Row{
			"name":                     "scope",
			"version":                  "1.2.3",
			"attributes":               "{}",
			"dropped_attributes_count": int64(0),
		},
		"scope_schema_url": "https://example.test/scope",

		// No log name attribute is set, so log_name is the service name.
		"log_name":  "checkout",
		"insert_id": id,
	}
	for col, w := range want {
		if g, ok := got[col]; !ok || !reflect.DeepEqual(g, w) {
			t.Errorf("%s = %#v, want %#v", col, g, w)
		}
	}
	for col, g := range got {
		if _, ok := want[col]; !ok {
			t.Errorf("unexpected column %s = %#v", col, g)
		}
	}
}

// An absent optional value must leave the column NULL, which means omitting
// the key. The raw time columns are NOT NULL and keep the zeros as sent, and
// the NOT NULL identity columns still get a value.
func TestAbsentOptionalLogColumnsAreOmitted(t *testing.T) {
	// A record with no times, body or IDs, under no resource attributes,
	// scope or schema URLs.
	bare := plog.NewLogs()
	bare.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	rows, rejects := LogRows(bare, testOpts())
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("rows=%d rejects=%+v, want the bare record kept", len(rows), rejects)
	}
	r := rows[0]

	for _, col := range []string{
		"observed_timestamp", "trace_id", "span_id", "event_name", "severity_text", "body",
		"service_name", "resource_schema_url", "scope_schema_url", "object_refs",
	} {
		if _, present := r[col]; present {
			t.Errorf("%s should be omitted when unset, so the column stays NULL", col)
		}
	}
	for _, fld := range []string{"name", "version"} {
		if _, present := r["instrumentation_scope"].(Row)[fld]; present {
			t.Errorf("instrumentation_scope.%s should be omitted when unset", fld)
		}
	}

	for col, want := range map[string]any{
		"time_unix_nano":          int64(0),
		"observed_time_unix_nano": int64(0),
		"timestamp":               fixedNow.UnixMicro(),
		"timestamp_source":        "exporter",
		"log_name":                "default",
	} {
		if got := r[col]; got != want {
			t.Errorf("%s = %#v, want %#v", col, got, want)
		}
	}
	if id, _ := r["insert_id"].(string); !insertIDV1Pattern.MatchString(id) {
		t.Errorf("insert_id = %#v, want 26-byte id1:...", r["insert_id"])
	}
}

// The log timestamp fallback chain for the partition key. OTLP permits both
// timestamps to be zero, and a row with no partition key cannot be written at
// all.
func TestLogTimestampFallback(t *testing.T) {
	tests := []struct {
		name       string
		ts, obs    pcommon.Timestamp
		wantSource string
		wantMicros int64
	}{
		{"event time wins", 1_000_000_000, 2_000_000_000, "event", 1_000_000},
		{"observed when event is zero", 0, 2_000_000_000, "observed", 2_000_000},
		{"exporter when both are zero", 0, 0, "exporter", fixedNow.UnixMicro()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ld, lr := newLogs()
			lr.SetTimestamp(tc.ts)
			lr.SetObservedTimestamp(tc.obs)
			rows, _ := LogRows(ld, testOpts())
			if got := rows[0]["timestamp_source"]; got != tc.wantSource {
				t.Errorf("timestamp_source = %v, want %v", got, tc.wantSource)
			}
			if rows[0]["timestamp"] == nil {
				t.Error("timestamp must never be NULL: it is the partition key")
			}
			if got := rows[0]["timestamp"]; got != tc.wantMicros {
				t.Errorf("timestamp = %#v, want %d", got, tc.wantMicros)
			}
		})
	}
}

// Before OTLP gave log records a top-level event name, producers carried it
// in an event.name attribute. The field wins when both are set, and the
// attribute stays among the record's attributes either way.
func TestEventNameFallsBackToAttribute(t *testing.T) {
	tests := map[string]struct {
		field     string
		attrs     map[string]any
		want      string // empty means NULL
		wantAttrs string
	}{
		"attribute only": {
			"", map[string]any{"event.name": "legacy.alert"},
			"legacy.alert", `{"event.name":"legacy.alert"}`,
		},
		"field wins": {
			"disk.alert", map[string]any{"event.name": "legacy.alert"},
			"disk.alert", `{"event.name":"legacy.alert"}`,
		},
		"non-string attribute": {
			"", map[string]any{"event.name": int64(7)},
			"", `{"event.name":"7"}`,
		},
		"neither": {"", nil, "", "{}"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ld, lr := newLogs()
			lr.SetEventName(tc.field)
			if err := lr.Attributes().FromRaw(tc.attrs); err != nil {
				t.Fatal(err)
			}

			rows, _ := LogRows(ld, testOpts())
			got, present := rows[0]["event_name"]
			if (tc.want == "" && present) || (tc.want != "" && got != tc.want) {
				t.Errorf("event_name = %#v, want %q (empty means NULL)", got, tc.want)
			}
			if got := rows[0]["attributes"]; got != tc.wantAttrs {
				t.Errorf("attributes = %#v, want %s", got, tc.wantAttrs)
			}
		})
	}
}

// log_name comes from the configured attribute, then the well-known log name
// attributes in order, then the service name, then "default". Only non-empty
// strings count: a value of another type, or an empty one, is passed over.
func TestLogNameResolution(t *testing.T) {
	tests := map[string]struct {
		configured string
		service    string
		attrs      map[string]any
		want       string
	}{
		"configured attribute wins": {
			"log.file.name", "checkout",
			map[string]any{"log.file.name": "app.log", "gcp.log_name": "gcp"},
			"app.log",
		},
		"first well-known attribute": {
			"log.file.name", "checkout",
			map[string]any{"gcp.log_name": "gcp", "logging.googleapis.com/logName": "lg", "log.iostream": "stdout"},
			"gcp",
		},
		"second well-known attribute": {
			"", "checkout",
			map[string]any{"logging.googleapis.com/logName": "lg", "log.iostream": "stdout"},
			"lg",
		},
		"third well-known attribute": {
			"", "checkout",
			map[string]any{"log.iostream": "stdout"},
			"stdout",
		},
		"service name": {"", "checkout", nil, "checkout"},
		"default":      {"", "", nil, "default"},
		"unconfigured attribute is not consulted": {
			"", "checkout",
			map[string]any{"log.file.name": "app.log"},
			"checkout",
		},
		"non-string values are passed over": {
			"log.file.name", "checkout",
			map[string]any{"log.file.name": int64(7), "gcp.log_name": true, "log.iostream": "stderr"},
			"stderr",
		},
		"empty values are passed over": {
			"log.file.name", "",
			map[string]any{"log.file.name": "", "gcp.log_name": ""},
			"default",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ld, lr := newLogs()
			res := map[string]any{}
			if tc.service != "" {
				res["service.name"] = tc.service
			}
			if err := ld.ResourceLogs().At(0).Resource().Attributes().FromRaw(res); err != nil {
				t.Fatal(err)
			}
			if err := lr.Attributes().FromRaw(tc.attrs); err != nil {
				t.Fatal(err)
			}
			opts := testOpts()
			opts.LogNameAttribute = tc.configured

			rows, _ := LogRows(ld, opts)
			if got := rows[0]["log_name"]; got != tc.want {
				t.Errorf("log_name = %#v, want %q", got, tc.want)
			}
		})
	}
}

// insert_id comes from the configured attribute, then the well-known insert
// ID attributes in order, then the record fingerprint. As for log_name, only
// non-empty strings count.
func TestInsertIDResolution(t *testing.T) {
	tests := map[string]struct {
		configured string
		attrs      map[string]any
		want       string // empty means the record's own fingerprint
	}{
		"configured attribute wins": {
			"my.id",
			map[string]any{"my.id": "abc", "logging.googleapis.com/insertId": "lg"},
			"abc",
		},
		"first well-known attribute": {
			"my.id",
			map[string]any{
				"logging.googleapis.com/insertId": "lg", "gcp.insert.id": "g1",
				"gcp.insert_id": "g2", "log.record.uid": "uid",
			},
			"lg",
		},
		"second well-known attribute": {
			"",
			map[string]any{"gcp.insert.id": "g1", "gcp.insert_id": "g2", "log.record.uid": "uid"},
			"g1",
		},
		"third well-known attribute": {
			"",
			map[string]any{"gcp.insert_id": "g2", "log.record.uid": "uid"},
			"g2",
		},
		"fourth well-known attribute": {"", map[string]any{"log.record.uid": "uid"}, "uid"},
		"record fingerprint":          {"", nil, ""},
		"unconfigured attribute is not consulted": {
			"",
			map[string]any{"my.id": "abc"},
			"",
		},
		"non-string values are passed over": {
			"my.id",
			map[string]any{"my.id": int64(5), "logging.googleapis.com/insertId": []any{"lg"}, "log.record.uid": "uid"},
			"uid",
		},
		"empty values are passed over": {
			"my.id",
			map[string]any{"my.id": "", "gcp.insert.id": ""},
			"",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ld, lr := newLogs()
			if err := lr.Attributes().FromRaw(tc.attrs); err != nil {
				t.Fatal(err)
			}
			opts := testOpts()
			opts.InsertIDAttribute = tc.configured

			rows, _ := LogRows(ld, opts)
			id, _ := rows[0]["insert_id"].(string)
			if tc.want != "" {
				if id != tc.want {
					t.Errorf("insert_id = %#v, want %q", id, tc.want)
				}
				return
			}
			if !insertIDV1Pattern.MatchString(id) {
				t.Errorf("insert_id = %#v, want synthesized id1:... digest", rows[0]["insert_id"])
			}
		})
	}
}

// Identical records in one batch are distinct log entries, so they must not
// share an identity, or the dedup view would collapse them into one. The
// intra_batch_ordinal keeps them apart, and since a retry repeats the batch
// in the same order, it reproduces every synthesized insert_id.
func TestIdenticalRecordsInABatchGetDistinctFingerprints(t *testing.T) {
	fingerprints := func(ld plog.Logs) []string {
		t.Helper()
		rows, rejects := LogRows(ld, testOpts())
		if len(rejects) != 0 {
			t.Fatalf("unexpected rejections: %+v", rejects)
		}
		fps := make([]string, len(rows))
		for i, r := range rows {
			fps[i], _ = r["insert_id"].(string)
			if !insertIDV1Pattern.MatchString(fps[i]) {
				t.Errorf("row %d: insert_id = %#v, want id1:...", i, r["insert_id"])
			}
		}
		return fps
	}

	// The batch is [A, A, B, A], where B differs from A only in its body.
	ld, a := newLogs()
	records := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	a.CopyTo(records.AppendEmpty())
	b := records.AppendEmpty()
	a.CopyTo(b)
	b.Body().SetStr("disk ok")
	a.CopyTo(records.AppendEmpty())

	fps := fingerprints(ld)
	if len(fps) != 4 {
		t.Fatalf("got %d rows, want 4", len(fps))
	}
	if fps[0] == fps[1] || fps[0] == fps[3] || fps[1] == fps[3] {
		t.Errorf("identical records share a fingerprint: %q", []string{fps[0], fps[1], fps[3]})
	}
	if again := fingerprints(ld); !reflect.DeepEqual(again, fps) {
		t.Errorf("a retry of the batch changed its fingerprints:\n got %q\nwant %q", again, fps)
	}

	// The first of the identical records has ordinal 0, as the record sent on
	// its own does, and B is unaffected by the A's around it.
	aloneA, _ := newLogs()
	aloneB, lr := newLogs()
	lr.Body().SetStr("disk ok")
	if want := fingerprints(aloneA)[0]; fps[0] != want {
		t.Errorf("first A = %q, want %q, the fingerprint of A sent alone", fps[0], want)
	}
	if want := fingerprints(aloneB)[0]; fps[2] != want {
		t.Errorf("B = %q, want %q, the fingerprint of B sent alone", fps[2], want)
	}
}

// The row stores values as plain JSON, in which an int64 and its decimal
// string look the same. The fingerprint must still tell them apart, or two
// distinct records would share an identity.
func TestFingerprintDistinguishesTypes(t *testing.T) {
	row := func(mutate func(plog.LogRecord)) Row {
		ld, lr := newLogs()
		mutate(lr)
		rows, _ := LogRows(ld, testOpts())
		return rows[0]
	}
	for _, tc := range []struct {
		name            string
		col             string
		asInt, asString func(plog.LogRecord)
	}{
		{
			"attribute", "attributes",
			func(lr plog.LogRecord) { lr.Attributes().PutInt("n", 42) },
			func(lr plog.LogRecord) { lr.Attributes().PutStr("n", "42") },
		},
		{
			"body", "body",
			func(lr plog.LogRecord) { lr.Body().SetInt(42) },
			func(lr plog.LogRecord) { lr.Body().SetStr("42") },
		},
	} {
		i, s := row(tc.asInt), row(tc.asString)
		if i[tc.col] != s[tc.col] {
			t.Fatalf("%s: plain JSON differs (%v vs %v), so this case proves nothing", tc.name, i[tc.col], s[tc.col])
		}
		if i["insert_id"] == s["insert_id"] {
			t.Errorf("%s: an int64 and its decimal string share an insert_id digest", tc.name)
		}
	}
}

// Every NOT NULL log column must be fillable with a value that means what
// the column says. A record whose times do not fit INT64 is rejected before a
// row is built, and only that record: the records around it are still
// written.
func TestLogContractViolationsAreRejected(t *testing.T) {
	tests := map[string]struct {
		mutate    func(plog.LogRecord)
		fieldPath string
	}{
		"time beyond int64": {
			func(lr plog.LogRecord) { lr.SetTimestamp(math.MaxInt64 + 1) },
			"time_unix_nano",
		},
		"observed time beyond int64": {
			func(lr plog.LogRecord) { lr.SetObservedTimestamp(math.MaxUint64) },
			"observed_time_unix_nano",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ld, bad := newLogs()
			tc.mutate(bad)
			ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().AppendEmpty()

			rows, rejects := LogRows(ld, testOpts())
			if len(rows) != 1 {
				t.Fatalf("kept %d rows, want only the valid neighbor", len(rows))
			}
			want := Rejection{Index: 0, Reason: ReasonTimestampOverflow, FieldPath: tc.fieldPath}
			if len(rejects) != 1 || rejects[0] != want {
				t.Fatalf("rejections = %+v, want [%+v]", rejects, want)
			}
		})
	}
}

// INT64 holds every OTLP timestamp up to math.MaxInt64 nanoseconds, in the
// year 2262. Only values beyond that are rejected.
func TestLogTimestampsAtTheInt64LimitAreKept(t *testing.T) {
	ld, lr := newLogs()
	lr.SetTimestamp(math.MaxInt64)
	lr.SetObservedTimestamp(math.MaxInt64)

	rows, rejects := LogRows(ld, testOpts())
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("rows=%d rejects=%+v, want the record kept", len(rows), rejects)
	}
	for col, want := range map[string]int64{
		"time_unix_nano":          math.MaxInt64,
		"observed_time_unix_nano": math.MaxInt64,
		"timestamp":               math.MaxInt64 / 1000,
		"observed_timestamp":      math.MaxInt64 / 1000,
	} {
		if got := rows[0][col]; got != want {
			t.Errorf("%s = %#v, want %d", col, got, want)
		}
	}
}

// BigQuery STRING columns must hold valid UTF-8, and nothing on the OTLP wire
// guarantees it. Invalid sequences become U+FFFD instead of failing the row.
func TestLogStringsAreValidUTF8(t *testing.T) {
	const bad = "a\xffb"
	ld, lr := newLogs()
	rl := ld.ResourceLogs().At(0)
	rl.SetSchemaUrl(bad)
	rl.Resource().Attributes().PutStr("service.name", bad)
	sl := rl.ScopeLogs().At(0)
	sl.SetSchemaUrl(bad)
	sl.Scope().SetName(bad)
	sl.Scope().SetVersion(bad)
	lr.SetEventName(bad)
	lr.SetSeverityText(bad)
	lr.Body().SetStr(bad)
	lr.Attributes().PutStr(bad, bad)
	lr.Attributes().PutStr("gcp.log_name", bad)
	lr.Attributes().PutStr("log.record.uid", bad)

	rows, rejects := LogRows(ld, testOpts())
	if len(rejects) != 0 {
		t.Fatalf("invalid UTF-8 must be repaired, not rejected: %+v", rejects)
	}
	for _, col := range []string{"event_name", "severity_text", "service_name", "log_name", "insert_id"} {
		if got, want := rows[0][col], "a\uFFFDb"; got != want {
			t.Errorf("%s = %q, want %q", col, got, want)
		}
	}
	assertValidUTF8(t, "row", rows[0])
}

// Records under one resource reuse its encoded attributes, but each row must
// get its own STRUCT values, or a change to one row would leak into another.
func TestLogsDoNotShareNestedRows(t *testing.T) {
	ld, _ := newLogs()
	ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().AppendEmpty()

	rows, _ := LogRows(ld, testOpts())
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	for _, col := range []string{"resource", "instrumentation_scope"} {
		first, second := rows[0][col].(Row), rows[1][col].(Row)
		if !reflect.DeepEqual(first, second) {
			t.Errorf("%s differs between two records of one resource and scope", col)
		}
		first["attributes"] = "changed"
		if second["attributes"] == "changed" {
			t.Errorf("%s is a single map shared by two rows", col)
		}
	}
}

// The fingerprint is what dedup partitions on, so identical content must hash
// identically and any content change must move it.
func TestFingerprintStability(t *testing.T) {
	build := func(body string) string {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(body)
		lr.Attributes().PutStr("a", "1")
		lr.Attributes().PutStr("b", "2")
		rows, _ := LogRows(ld, testOpts())
		return rows[0]["insert_id"].(string)
	}

	first, second := build("same"), build("same")
	if first != second {
		t.Error("identical records must produce identical insert_id digests")
	}
	if build("same") == build("different") {
		t.Error("differing bodies must produce differing insert_id digests")
	}
}

// receive_time is ingestion-local. If it fed the fingerprint, every retry of
// the same record would hash differently and deduplication would never match
// anything.
func TestFingerprintIgnoresIngestionTime(t *testing.T) {
	fp := func(now time.Time) string {
		ld, _ := newLogs()
		opts := testOpts()
		opts.Now = func() time.Time { return now }
		rows, _ := LogRows(ld, opts)
		return rows[0]["insert_id"].(string)
	}
	if fp(fixedNow) != fp(fixedNow.Add(72*time.Hour)) {
		t.Fatal("insert_id digest must not depend on receive_time")
	}
}

// Field boundaries must be unambiguous: moving a character from the end of one
// field to the start of the next must not collide.
func TestFingerprintFieldBoundaries(t *testing.T) {
	fp := func(sevText, eventName string) string {
		ld, lr := newLogs()
		lr.SetSeverityText(sevText)
		lr.SetEventName(eventName)
		rows, _ := LogRows(ld, testOpts())
		return rows[0]["insert_id"].(string)
	}
	if fp("ab", "c") == fp("a", "bc") {
		t.Fatal("adjacent fields collide: the canonical form is ambiguous")
	}
}

// quarantineOpts are testOpts with the options only quarantine rows read.
func quarantineOpts() Options {
	opts := testOpts()
	opts.ExporterInstance = "collector-7"
	opts.MaxRowBytes = 1 << 20
	return opts
}

// entriesFor quarantines every rejection as reported, without a detail.
func entriesFor(rejects []Rejection) []QuarantineEntry {
	entries := make([]QuarantineEntry, len(rejects))
	for i, r := range rejects {
		entries[i] = QuarantineEntry{Rejection: r}
	}
	return entries
}

// spanPayload decodes a quarantine row's raw_payload, which must be a
// complete OTLP/JSON traces request holding only the quarantined span, under
// its own resource and scope.
func spanPayload(t *testing.T, row Row) ptrace.ResourceSpans {
	t.Helper()
	raw, ok := row["raw_payload"].(string)
	if !ok {
		t.Fatalf("raw_payload = %#v, want a string", row["raw_payload"])
	}
	td, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(raw))
	if err != nil {
		t.Fatalf("raw_payload is not an OTLP/JSON traces request: %v", err)
	}
	if td.ResourceSpans().Len() != 1 || td.ResourceSpans().At(0).ScopeSpans().Len() != 1 || td.SpanCount() != 1 {
		t.Fatalf("raw_payload holds %d resources and %d spans, want one span under one resource and scope",
			td.ResourceSpans().Len(), td.SpanCount())
	}
	return td.ResourceSpans().At(0)
}

// logPayload is spanPayload for a quarantined log record.
func logPayload(t *testing.T, row Row) plog.ResourceLogs {
	t.Helper()
	raw, ok := row["raw_payload"].(string)
	if !ok {
		t.Fatalf("raw_payload = %#v, want a string", row["raw_payload"])
	}
	ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(raw))
	if err != nil {
		t.Fatalf("raw_payload is not an OTLP/JSON logs request: %v", err)
	}
	if ld.ResourceLogs().Len() != 1 || ld.ResourceLogs().At(0).ScopeLogs().Len() != 1 || ld.LogRecordCount() != 1 {
		t.Fatalf("raw_payload holds %d resources and %d records, want one record under one resource and scope",
			ld.ResourceLogs().Len(), ld.LogRecordCount())
	}
	return ld.ResourceLogs().At(0)
}

// TestSpanQuarantineRows pins the complete quarantine row for a rejected
// span: every column, and a raw_payload that replays as the span alone with
// its resource and scope.
func TestSpanQuarantineRows(t *testing.T) {
	td, noTrace := newTraces()
	noTrace.SetTraceID(pcommon.NewTraceIDEmpty())
	noTrace.Attributes().PutStr("k", "v")
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	validSpan(spans.AppendEmpty()).SetName("kept")
	noEnd := validSpan(spans.AppendEmpty())
	noEnd.SetName("no end")
	noEnd.SetEndTimestamp(0)

	opts := quarantineOpts()
	kept, rejects := SpanRows(td, opts)
	if len(kept) != 1 || len(rejects) != 2 {
		t.Fatalf("kept %d rows and rejected %+v, want one kept and two rejected", len(kept), rejects)
	}
	rows := SpanQuarantineRows(td, entriesFor(rejects), opts)
	if len(rows) != 2 {
		t.Fatalf("got %d quarantine rows, want one per rejection", len(rows))
	}

	want := Row{
		"ingest_time":       fixedNow.UnixMicro(),
		"signal":            "spans",
		"error_code":        "INVALID_TRACE_ID",
		"error_message":     "invalid_id: trace_id",
		"service_name":      "checkout",
		"span_id":           "0102030405060708",
		"raw_payload":       rows[0]["raw_payload"],
		"raw_attributes":    `{"http.status_code":"200","k":"v"}`,
		"exporter_instance": "collector-7",
	}
	if !reflect.DeepEqual(rows[0], want) {
		t.Errorf("quarantine row mismatch:\n got %#v\nwant %#v", rows[0], want)
	}

	rs := spanPayload(t, rows[0])
	if got := stringAttr(rs.Resource().Attributes(), "service.name"); got != "checkout" {
		t.Errorf("payload service.name = %q, want checkout", got)
	}
	if got := rs.SchemaUrl(); got != "https://example.test/resource" {
		t.Errorf("payload resource schema URL = %q", got)
	}
	ss := rs.ScopeSpans().At(0)
	if ss.Scope().Name() != "scope" || ss.Scope().Version() != "1.2.3" || ss.SchemaUrl() != "https://example.test/scope" {
		t.Errorf("payload scope = %q %q %q, want the span's own scope",
			ss.Scope().Name(), ss.Scope().Version(), ss.SchemaUrl())
	}
	span := ss.Spans().At(0)
	if span.Name() != "GET /cart" || !span.TraceID().IsEmpty() || span.SpanID() != (pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("payload span = %q trace=%s span=%s, want the rejected span as sent",
			span.Name(), span.TraceID(), span.SpanID())
	}
	if v, ok := span.Attributes().Get("k"); !ok || v.Str() != "v" {
		t.Errorf("payload span attribute k = %v, want v", v)
	}

	if got := rows[1]["error_code"]; got != "MISSING_END_TIME" {
		t.Errorf("second row error_code = %v, want MISSING_END_TIME", got)
	}
	if got := rows[1]["trace_id"]; got != "0102030405060708090a0b0c0d0e0f10" {
		t.Errorf("second row trace_id = %v", got)
	}
	if got := spanPayload(t, rows[1]).ScopeSpans().At(0).Spans().At(0).Name(); got != "no end" {
		t.Errorf("second row payload span = %q, want the span without an end time", got)
	}
}

// TestLogQuarantineRows pins the complete quarantine row for a rejected log
// record, and the row for a record with no service name and no IDs, whose
// optional columns stay NULL.
func TestLogQuarantineRows(t *testing.T) {
	ld, overflow := newLogs()
	overflow.SetTimestamp(math.MaxInt64 + 1)
	ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().AppendEmpty().Body().SetStr("kept")
	orphan := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	orphan.SetObservedTimestamp(math.MaxUint64)
	orphan.Body().SetStr("orphan")

	opts := quarantineOpts()
	kept, rejects := LogRows(ld, opts)
	if len(kept) != 1 || len(rejects) != 2 {
		t.Fatalf("kept %d rows and rejected %+v, want one kept and two rejected", len(kept), rejects)
	}
	rows := LogQuarantineRows(ld, entriesFor(rejects), opts)
	if len(rows) != 2 {
		t.Fatalf("got %d quarantine rows, want one per rejection", len(rows))
	}

	want := Row{
		"ingest_time":       fixedNow.UnixMicro(),
		"signal":            "logs",
		"error_code":        "TIMESTAMP_OVERFLOW",
		"error_message":     "timestamp_overflow: time_unix_nano",
		"service_name":      "checkout",
		"trace_id":          "0102030405060708090a0b0c0d0e0f10",
		"span_id":           "0102030405060708",
		"raw_payload":       rows[0]["raw_payload"],
		"raw_attributes":    `{"disk.used_pct":"97"}`,
		"exporter_instance": "collector-7",
	}
	if !reflect.DeepEqual(rows[0], want) {
		t.Errorf("quarantine row mismatch:\n got %#v\nwant %#v", rows[0], want)
	}
	rl := logPayload(t, rows[0])
	if got := stringAttr(rl.Resource().Attributes(), "service.name"); got != "checkout" {
		t.Errorf("payload service.name = %q, want checkout", got)
	}
	lr := rl.ScopeLogs().At(0).LogRecords().At(0)
	if lr.Body().Str() != "disk full" || uint64(lr.Timestamp()) != math.MaxInt64+1 {
		t.Errorf("payload record = %q at %d, want the rejected record as sent", lr.Body().Str(), lr.Timestamp())
	}

	orphanWant := Row{
		"ingest_time":       fixedNow.UnixMicro(),
		"signal":            "logs",
		"error_code":        "TIMESTAMP_OVERFLOW",
		"error_message":     "timestamp_overflow: observed_time_unix_nano",
		"raw_payload":       rows[1]["raw_payload"],
		"raw_attributes":    "{}",
		"exporter_instance": "collector-7",
	}
	if !reflect.DeepEqual(rows[1], orphanWant) {
		t.Errorf("quarantine row mismatch:\n got %#v\nwant %#v", rows[1], orphanWant)
	}
	if got := logPayload(t, rows[1]).ScopeLogs().At(0).LogRecords().At(0).Body().Str(); got != "orphan" {
		t.Errorf("second row payload body = %q, want orphan", got)
	}

	beyond := []QuarantineEntry{{Rejection: Rejection{Index: 3, Reason: ReasonRowError}}}
	if got := LogQuarantineRows(ld, beyond, opts); got != nil {
		t.Errorf("an entry past the last record produced rows: %v", got)
	}
	if got := LogQuarantineRows(ld, nil, opts); got != nil {
		t.Errorf("no entries produced rows: %v", got)
	}
}

// error_code takes the specific code the published contract names wherever
// the rejection pins one down. Every other rejection keeps its reason.
func TestQuarantineErrorCodes(t *testing.T) {
	tests := []struct {
		reason    Reason
		fieldPath string
		want      string
	}{
		{ReasonInvalidID, "trace_id", "INVALID_TRACE_ID"},
		{ReasonInvalidID, "span_id", "INVALID_SPAN_ID"},
		{ReasonInvalidID, "end_time", "INVALID_ID"},
		{ReasonMissingTimestamp, "start_time", "MISSING_START_TIME"},
		{ReasonMissingTimestamp, "end_time", "MISSING_END_TIME"},
		{ReasonMissingTimestamp, "span_id", "MISSING_TIMESTAMP"},
		{ReasonRowBytes, "", "OVERSIZE_ROW"},
		{ReasonTimestampOverflow, "start_time_unix_nano", "TIMESTAMP_OVERFLOW"},
		{ReasonAttributeCount, "attributes", "ATTRIBUTE_COUNT"},
		{ReasonSerialization, "", "SERIALIZATION"},
		{ReasonRowError, "", "ROW_ERROR"},
	}
	for _, tc := range tests {
		r := Rejection{Reason: tc.reason, FieldPath: tc.fieldPath}
		if got := quarantineErrorCode(r); got != tc.want {
			t.Errorf("error code for %s at %q = %q, want %q", tc.reason, tc.fieldPath, got, tc.want)
		}
	}
}

func TestQuarantineMessage(t *testing.T) {
	tests := map[string]struct {
		entry QuarantineEntry
		want  string
	}{
		"contract violation": {
			QuarantineEntry{Rejection: Rejection{Reason: ReasonInvalidID, FieldPath: "span_id"}},
			"invalid_id: span_id",
		},
		"limit breach": {
			QuarantineEntry{Rejection: Rejection{Reason: ReasonAttributeCount, FieldPath: "attributes", Limit: 2, Actual: 3}},
			"attribute_count: attributes exceeds limit (3 > 2)",
		},
		"oversize row": {
			QuarantineEntry{Rejection: Rejection{Reason: ReasonRowBytes, Limit: 100, Actual: 150}},
			"row_bytes exceeds limit (150 > 100)",
		},
		"service row error": {
			QuarantineEntry{Rejection: Rejection{Reason: ReasonRowError}, Detail: "FIELDS_ERROR: bad value"},
			"row_error: FIELDS_ERROR: bad value",
		},
		"invalid UTF-8 detail": {
			QuarantineEntry{Rejection: Rejection{Reason: ReasonSerialization}, Detail: "a\xffb"},
			"serialization: a\uFFFDb",
		},
	}
	for name, tc := range tests {
		if got := quarantineMessage(tc.entry); got != tc.want {
			t.Errorf("%s: message = %q, want %q", name, got, tc.want)
		}
	}

	// "row_error: " is 11 bytes, so the cap falls inside a two-byte rune and
	// the message stops one byte short of it.
	long := QuarantineEntry{Rejection: Rejection{Reason: ReasonRowError}, Detail: strings.Repeat("é", quarantineMessageBytes)}
	got := quarantineMessage(long)
	if len(got) != quarantineMessageBytes-1 || !utf8.ValidString(got) || !strings.HasPrefix(got, "row_error: é") {
		t.Errorf("long message is %d bytes (valid UTF-8: %v), want %d bytes of valid UTF-8",
			len(got), utf8.ValidString(got), quarantineMessageBytes-1)
	}
}

func TestTruncateUTF8(t *testing.T) {
	tests := []struct {
		in   string
		n    int
		want string
	}{
		{"héllo", 2, "h"},
		{"héllo", 3, "hé"},
		{"abc", 5, "abc"},
		{"abc", 3, "abc"},
		{"abc", 0, ""},
		{"€", 2, ""},
		{"a€", 3, "a"},
	}
	for _, tc := range tests {
		if got := truncateUTF8(tc.in, tc.n); got != tc.want {
			t.Errorf("truncateUTF8(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}

// A record too large for one row still gets a quarantine row: raw_payload is
// cut on a rune boundary to fit, and error_message says by how much.
func TestQuarantinePayloadFitsTheRowBudget(t *testing.T) {
	td, span := newTraces()
	span.SetTraceID(pcommon.NewTraceIDEmpty())
	span.Attributes().PutStr("big", strings.Repeat("é", 8<<10))
	entries := []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonInvalidID, FieldPath: "trace_id"}}}

	uncapped := quarantineOpts()
	uncapped.MaxRowBytes = 0
	whole := SpanQuarantineRows(td, entries, uncapped)[0]
	full := whole["raw_payload"].(string)
	if _, ok := whole["raw_attributes"]; !ok || whole["error_message"] != "invalid_id: trace_id" {
		t.Fatalf("an uncapped row must keep the whole record: raw_attributes present=%v, error_message=%q",
			ok, whole["error_message"])
	}

	capped := quarantineOpts()
	capped.MaxRowBytes = 8 << 10
	r := SpanQuarantineRows(td, entries, capped)[0]
	payload, _ := r["raw_payload"].(string)
	if len(payload) == 0 || len(payload) >= len(full) || !strings.HasPrefix(full, payload) {
		t.Fatalf("raw_payload is %d bytes, want a non-empty prefix of the %d byte payload", len(payload), len(full))
	}
	if !utf8.ValidString(payload) {
		t.Error("truncated raw_payload is not valid UTF-8")
	}
	if _, ok := r["raw_attributes"]; ok {
		t.Error("raw_attributes was written although the payload alone overflows the row")
	}
	wantMessage := fmt.Sprintf("invalid_id: trace_id (raw_payload truncated to %d of %d bytes)", len(payload), len(full))
	if got := r["error_message"]; got != wantMessage {
		t.Errorf("error_message = %q, want %q", got, wantMessage)
	}
	total := 0
	for _, v := range r {
		if s, ok := v.(string); ok {
			total += len(s)
		}
	}
	if total > capped.MaxRowBytes {
		t.Errorf("row strings total %d bytes, over the %d byte row cap", total, capped.MaxRowBytes)
	}
}

// The budget is exact: raw_attributes is written only when it fits beside the
// whole payload, and the payload is cut only when it alone does not fit.
func TestQuarantineRowBudgetIsExact(t *testing.T) {
	td, span := newTraces()
	span.SetTraceID(pcommon.NewTraceIDEmpty())
	entries := []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonInvalidID, FieldPath: "trace_id"}}}

	opts := quarantineOpts()
	opts.MaxRowBytes = 0
	whole := SpanQuarantineRows(td, entries, opts)[0]
	payload, attrs := whole["raw_payload"].(string), whole["raw_attributes"].(string)
	if !utf8.ValidString(payload) || len(payload) != len([]rune(payload)) {
		t.Fatal("the payload must be ASCII for an exact one-byte truncation")
	}
	fixed := quarantineRowOverhead
	for k, v := range whole {
		if s, ok := v.(string); ok && k != "raw_payload" && k != "raw_attributes" {
			fixed += len(s)
		}
	}

	tests := []struct {
		name        string
		maxRowBytes int
		wantPayload string
		wantAttrs   bool
	}{
		{"both fit", fixed + len(payload) + len(attrs), payload, true},
		{"attributes one byte over", fixed + len(payload) + len(attrs) - 1, payload, false},
		{"payload fits exactly", fixed + len(payload), payload, false},
		{"payload one byte over", fixed + len(payload) - 1, payload[:len(payload)-1], false},
		{"no room at all", 1, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts.MaxRowBytes = tc.maxRowBytes
			r := SpanQuarantineRows(td, entries, opts)[0]
			got, present := r["raw_payload"].(string)
			if got != tc.wantPayload || present != (tc.wantPayload != "") {
				t.Errorf("raw_payload is %d bytes (present=%v), want %d bytes", len(got), present, len(tc.wantPayload))
			}
			if _, ok := r["raw_attributes"]; ok != tc.wantAttrs {
				t.Errorf("raw_attributes present = %v, want %v", ok, tc.wantAttrs)
			}
			wantMessage := "invalid_id: trace_id"
			if tc.wantPayload != payload {
				wantMessage += fmt.Sprintf(" (raw_payload truncated to %d of %d bytes)", len(tc.wantPayload), len(payload))
			}
			if r["error_message"] != wantMessage {
				t.Errorf("error_message = %q, want %q", r["error_message"], wantMessage)
			}
		})
	}
}

// Attributes that breach a structural limit stay out of raw_attributes, since
// the limits exist to keep unqueryable JSON out of the tables. raw_payload
// still carries them.
func TestQuarantineRawAttributesRespectLimits(t *testing.T) {
	td, span := newTraces()
	span.Attributes().PutStr("second", "x")
	opts := quarantineOpts()
	opts.Limits.MaxAttributeCount = 1

	_, rejects := SpanRows(td, opts)
	rows := SpanQuarantineRows(td, entriesFor(rejects), opts)
	if len(rows) != 1 {
		t.Fatalf("got %d quarantine rows for rejections %+v, want 1", len(rows), rejects)
	}
	if got, ok := rows[0]["raw_attributes"]; ok {
		t.Errorf("raw_attributes = %v, want NULL for attributes over the limit", got)
	}
	if !strings.Contains(rows[0]["raw_payload"].(string), `"second"`) {
		t.Error("raw_payload lost the attributes that breached the limit")
	}
	if got, want := rows[0]["error_message"], "attribute_count: attributes exceeds limit (2 > 1)"; got != want {
		t.Errorf("error_message = %q, want %q", got, want)
	}
	if got := rows[0]["error_code"]; got != "ATTRIBUTE_COUNT" {
		t.Errorf("error_code = %v, want ATTRIBUTE_COUNT", got)
	}
}

// Entry indices are positions in the flattened batch walk, across resources
// and scopes. Rows come out in batch order, and an index that matches no
// record is ignored.
func TestQuarantineRowsFollowBatchPositions(t *testing.T) {
	td, _ := newTraces()
	payments := td.ResourceSpans().AppendEmpty()
	payments.Resource().Attributes().PutStr("service.name", "payments")
	validSpan(payments.ScopeSpans().AppendEmpty().Spans().AppendEmpty()).SetName("first payments span")
	validSpan(payments.ScopeSpans().AppendEmpty().Spans().AppendEmpty()).SetName("second payments span")

	entry := func(i int, detail string) QuarantineEntry {
		return QuarantineEntry{Rejection: Rejection{Index: i, Reason: ReasonRowError}, Detail: detail}
	}
	entries := []QuarantineEntry{entry(99, ""), entry(2, "first"), entry(-1, ""), entry(2, "second"), entry(0, "")}
	rows := SpanQuarantineRows(td, entries, quarantineOpts())
	if len(rows) != 3 {
		t.Fatalf("got %d quarantine rows, want 3", len(rows))
	}
	want := []struct{ service, span, message string }{
		{"checkout", "GET /cart", "row_error"},
		{"payments", "second payments span", "row_error: first"},
		{"payments", "second payments span", "row_error: second"},
	}
	for i, w := range want {
		if got := rows[i]["service_name"]; got != w.service {
			t.Errorf("row %d service_name = %v, want %s", i, got, w.service)
		}
		if got := rows[i]["error_message"]; got != w.message {
			t.Errorf("row %d error_message = %v, want %s", i, got, w.message)
		}
		if got := spanPayload(t, rows[i]).ScopeSpans().At(0).Spans().At(0).Name(); got != w.span {
			t.Errorf("row %d payload span = %q, want %q", i, got, w.span)
		}
	}

	if got := SpanQuarantineRows(td, nil, quarantineOpts()); got != nil {
		t.Errorf("no entries produced rows: %v", got)
	}
}

func TestQuarantineRowsAreValidUTF8(t *testing.T) {
	const bad = "a\xffb"
	td, span := newTraces()
	td.ResourceSpans().At(0).Resource().Attributes().PutStr("service.name", bad+strings.Repeat("x", 2<<10))
	span.SetName(bad)
	span.Attributes().PutStr(bad, bad)
	opts := quarantineOpts()
	opts.ExporterInstance = bad

	entries := []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonRowError}, Detail: bad}}
	rows := SpanQuarantineRows(td, entries, opts)
	if len(rows) != 1 {
		t.Fatalf("got %d quarantine rows, want 1", len(rows))
	}
	assertValidUTF8(t, "row", rows[0])
	if got := rows[0]["service_name"].(string); len(got) != quarantineLabelBytes || !strings.HasPrefix(got, "a\uFFFDb") {
		t.Errorf("service_name is %d bytes, want the repaired name capped at %d", len(got), quarantineLabelBytes)
	}
	if got := rows[0]["exporter_instance"]; got != "a\uFFFDb" {
		t.Errorf("exporter_instance = %q, want a\\uFFFDb", got)
	}
	if got := rows[0]["error_message"]; got != "row_error: a\uFFFDb" {
		t.Errorf("error_message = %q", got)
	}
}

type fakePayloadOffloader struct {
	spanRefs []PayloadRef
	logRefs  []PayloadRef
}

func (f fakePayloadOffloader) OffloadSpan(_ context.Context, span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	span.Attributes().PutStr("gen_ai.prompt", "[offloaded]")
	return f.spanRefs, nil
}

func (f fakePayloadOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	lr.Body().SetStr("[offloaded]")
	return f.logRefs, nil
}

func TestObjectRefToRow(t *testing.T) {
	if got := (ObjectRef{}).ToRow(); got != nil {
		t.Errorf("empty ObjectRef.ToRow() = %v, want nil", got)
	}
	full := ObjectRef{
		URI:        "gs://bucket/spans/123.json",
		Version:    "1712700000000000",
		Authorizer: "projects/my-proj/locations/us/connections/gcs-conn",
		Details:    `{"gcs_metadata":{"content_type":"application/json"}}`,
	}.ToRow()
	want := Row{
		"uri":        "gs://bucket/spans/123.json",
		"version":    "1712700000000000",
		"authorizer": "projects/my-proj/locations/us/connections/gcs-conn",
		"details":    `{"gcs_metadata":{"content_type":"application/json"}}`,
	}
	if !reflect.DeepEqual(full, want) {
		t.Errorf("ObjectRef.ToRow() = %#v, want %#v", full, want)
	}

	minimal := ObjectRef{URI: "gs://bucket/obj\xff"}.ToRow()
	wantMin := Row{"uri": "gs://bucket/obj\uFFFD"}
	if !reflect.DeepEqual(minimal, wantMin) {
		t.Errorf("minimal ObjectRef.ToRow() = %#v, want %#v", minimal, wantMin)
	}
}

func TestObjectRefsToRows(t *testing.T) {
	if got := ObjectRefsToRows(nil); got != nil {
		t.Errorf("ObjectRefsToRows(nil) = %v, want nil", got)
	}
	if got := ObjectRefsToRows([]PayloadRef{{AttributePath: "body"}}); got != nil {
		t.Errorf("ObjectRefsToRows(invalid) = %v, want nil", got)
	}

	valid := PayloadRef{
		AttributePath: "attributes.gen_ai.prompt",
		PartIndex:     2,
		MIMEType:      "application/json",
		StorageMode:   "gcs_object_ref",
		ByteSize:      8192,
		SHA256:        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		ObjectRef: ObjectRef{
			URI:        "gs://bucket/prompts/abc.json",
			Version:    "42",
			Authorizer: "projects/p/locations/us/connections/c",
			Details:    `{"encoding":"utf-8"}`,
		},
	}
	minimal := PayloadRef{
		AttributePath: "body",
		PartIndex:     -1,
		ByteSize:      -1,
		ObjectRef:     ObjectRef{URI: "gs://bucket/body/def.txt"},
	}
	rows := ObjectRefsToRows([]PayloadRef{{}, valid, minimal})
	if len(rows) != 2 {
		t.Fatalf("len(ObjectRefsToRows) = %d, want 2", len(rows))
	}
	if got := rows[0]["uri"]; got != "gs://bucket/prompts/abc.json" {
		t.Errorf("rows[0][uri] = %v, want gs://bucket/prompts/abc.json", got)
	}
	if got := rows[0]["version"]; got != "42" {
		t.Errorf("rows[0][version] = %v, want 42", got)
	}
	if got := rows[0]["authorizer"]; got != "projects/p/locations/us/connections/c" {
		t.Errorf("rows[0][authorizer] = %v", got)
	}
	if _, hasAttrPath := rows[0]["attribute_path"]; hasAttrPath {
		t.Errorf("unexpected attribute_path key in ObjectRef row: %v", rows[0])
	}
}

func TestSpanAndLogRowsWithPayloadOffloader(t *testing.T) {
	spanRef := PayloadRef{
		AttributePath: "attributes.gen_ai.prompt",
		PartIndex:     0,
		MIMEType:      "application/json",
		StorageMode:   "gcs_object_ref",
		ByteSize:      2048,
		SHA256:        strings.Repeat("a", 64),
		ObjectRef: ObjectRef{
			URI:        "gs://bucket/spans/prompt.json",
			Version:    "1",
			Authorizer: "projects/p/locations/us/connections/c",
			Details:    `{"part":0}`,
		},
	}
	logRef := PayloadRef{
		AttributePath: "body",
		PartIndex:     0,
		MIMEType:      "text/plain",
		StorageMode:   "gcs_object_ref",
		ByteSize:      4096,
		SHA256:        strings.Repeat("b", 64),
		ObjectRef: ObjectRef{
			URI: "gs://bucket/logs/body.txt",
		},
	}

	opts := testOpts()
	opts.PayloadOffloader = fakePayloadOffloader{
		spanRefs: []PayloadRef{spanRef},
		logRefs:  []PayloadRef{logRef},
	}

	td, span := newTraces()
	span.Attributes().PutStr("gen_ai.prompt", "very large prompt")
	spanRows, rejects := SpanRows(td, opts)
	if len(rejects) != 0 || len(spanRows) != 1 {
		t.Fatalf("SpanRows() = (%d rows, %v rejects), want (1, nil)", len(spanRows), rejects)
	}
	gotSpanRefs, ok := spanRows[0]["object_refs"].([]Row)
	if !ok || len(gotSpanRefs) != 1 {
		t.Fatalf("span row object_refs = %#v, want 1 Row", spanRows[0]["object_refs"])
	}
	if got := gotSpanRefs[0]["uri"]; got != "gs://bucket/spans/prompt.json" {
		t.Errorf("span object_refs[0].uri = %v", got)
	}

	ld, lr := newLogs()
	lr.Body().SetStr("very large log body")
	logRows, logRejects := LogRows(ld, opts)
	if len(logRejects) != 0 || len(logRows) != 1 {
		t.Fatalf("LogRows() = (%d rows, %v rejects), want (1, nil)", len(logRows), logRejects)
	}
	gotLogRefs, ok := logRows[0]["object_refs"].([]Row)
	if !ok || len(gotLogRefs) != 1 {
		t.Fatalf("log row object_refs = %#v, want 1 Row", logRows[0]["object_refs"])
	}
	if got := gotLogRefs[0]["uri"]; got != "gs://bucket/logs/body.txt" {
		t.Errorf("log object_refs[0].uri = %v", got)
	}
}

func TestQuarantineRowsWithPayloadOffloader(t *testing.T) {
	td, _ := newTraces()
	opts := quarantineOpts()
	var gotSignal string
	var gotBytes int
	opts.QuarantinePayloadOffloader = func(_ context.Context, signal string, payload []byte) ObjectRef {
		gotSignal = signal
		gotBytes = len(payload)
		return ObjectRef{
			URI:        "gs://bucket/quarantine/span-0.json",
			Version:    "99",
			Authorizer: "projects/p/locations/us/connections/q",
			Details:    `{"compressed":false}`,
		}
	}

	entries := []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonRowBytes, Limit: 100, Actual: 200}}}
	rows := SpanQuarantineRows(td, entries, opts)
	if len(rows) != 1 {
		t.Fatalf("got %d quarantine rows, want 1", len(rows))
	}
	if gotSignal != schema.SignalSpans || gotBytes == 0 {
		t.Errorf("offloader called with (%q, %d bytes), want (%q, >0)", gotSignal, gotBytes, schema.SignalSpans)
	}
	if _, hasInline := rows[0]["raw_payload"]; hasInline {
		t.Errorf("raw_payload should be omitted when offloaded, got %v", rows[0]["raw_payload"])
	}
	ref, ok := rows[0]["payload_ref"].(Row)
	if !ok {
		t.Fatalf("payload_ref = %#v, want Row", rows[0]["payload_ref"])
	}
	if got := ref["uri"]; got != "gs://bucket/quarantine/span-0.json" {
		t.Errorf("payload_ref.uri = %v, want gs://bucket/quarantine/span-0.json", got)
	}
}

type thresholdOffloader struct{}

func (thresholdOffloader) OffloadSpan(_ context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	var refs []PayloadRef
	if v, ok := span.Attributes().Get("gen_ai.prompt"); ok && len(v.Str()) > 10 {
		span.Attributes().PutStr("gen_ai.prompt", "[offloaded]")
		refs = append(refs, PayloadRef{
			AttributePath: "attributes.gen_ai.prompt",
			ObjectRef:     ObjectRef{URI: "gs://bucket/spans/prompt.txt"},
		})
	}
	if v, ok := res.Attributes().Get("service.name"); ok && v.Str() != "" {
		res.Attributes().PutStr("resource.note", "[offloaded-res]")
	}
	scope.Attributes().PutStr("scope.note", "[offloaded-scope]")
	return refs, nil
}

func (thresholdOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	var refs []PayloadRef
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) > 10 {
		lr.Body().SetStr("[offloaded]")
		refs = append(refs, PayloadRef{
			AttributePath: "body",
			ObjectRef:     ObjectRef{URI: "gs://bucket/logs/body.txt"},
		})
	}
	for _, key := range []string{"event.name", "gcp.log_name", "logging.googleapis.com/insertId"} {
		if v, ok := lr.Attributes().Get(key); ok && len(v.Str()) > 10 {
			lr.Attributes().PutStr(key, "[offloaded]")
			refs = append(refs, PayloadRef{
				AttributePath: "attributes." + key,
				ObjectRef:     ObjectRef{URI: "gs://bucket/logs/" + key},
			})
		}
	}
	res.Attributes().PutStr("service.name", "[offloaded-svc]")
	scope.Attributes().PutStr("scope.note", "[offloaded-scope]")
	return refs, nil
}

func TestLogOffloaderPreservesOriginalIdentityAndRetryPayload(t *testing.T) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("agent.logger")

	lr1 := sl.LogRecords().AppendEmpty()
	lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr1.Body().SetStr("first oversized body payload A")
	lr1.Attributes().PutStr("event.name", "gen_ai.user.message.long")
	lr1.Attributes().PutStr("gcp.log_name", "long-custom-log-stream-name")

	lr2 := sl.LogRecords().AppendEmpty()
	lr2.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr2.Body().SetStr("second oversized body payload B")
	lr2.Attributes().PutStr("event.name", "gen_ai.user.message.long")
	lr2.Attributes().PutStr("gcp.log_name", "long-custom-log-stream-name")

	// Compute baseline identity without an offloader.
	baseLD := plog.NewLogs()
	ld.CopyTo(baseLD)
	baseRows, baseRejects := LogRows(baseLD, testOpts())
	if len(baseRejects) != 0 || len(baseRows) != 2 {
		t.Fatalf("baseline LogRows = (%d, %v), want (2, nil)", len(baseRows), baseRejects)
	}

	// Mark original batch read-only to mirror Collector fanout.
	ld.MarkReadOnly()

	opts := testOpts()
	opts.PayloadOffloader = thresholdOffloader{}

	firstRows, rejects := LogRows(ld, opts)
	if len(rejects) != 0 || len(firstRows) != 2 {
		t.Fatalf("first LogRows = (%d, %v), want (2, nil)", len(firstRows), rejects)
	}
	secondRows, rejects := LogRows(ld, opts)
	if len(rejects) != 0 || len(secondRows) != 2 {
		t.Fatalf("second LogRows = (%d, %v), want (2, nil)", len(secondRows), rejects)
	}

	// Original batch must remain untouched.
	if got := lr1.Body().Str(); got != "first oversized body payload A" {
		t.Errorf("original lr1 body mutated to %q", got)
	}
	if got := lr2.Body().Str(); got != "second oversized body payload B" {
		t.Errorf("original lr2 body mutated to %q", got)
	}

	// Distinct original bodies must keep their distinct original insert_ids
	// even when OffloadLog replaces both bodies with "[offloaded]".
	for i := range 2 {
		if got, want := firstRows[i]["insert_id"], baseRows[i]["insert_id"]; got != want {
			t.Errorf("row %d insert_id = %v, want original %v", i, got, want)
		}
		if got, want := firstRows[i]["log_name"], "long-custom-log-stream-name"; got != want {
			t.Errorf("row %d log_name = %v, want %q", i, got, want)
		}
		if got, want := firstRows[i]["event_name"], "gen_ai.user.message.long"; got != want {
			t.Errorf("row %d event_name = %v, want %q", i, got, want)
		}
		if got, want := firstRows[i]["service_name"], "checkout"; got != want {
			t.Errorf("row %d service_name = %v, want %q", i, got, want)
		}
		if got := firstRows[i]["body"]; got != `"[offloaded]"` {
			t.Errorf("row %d body = %v, want \"[offloaded]\"", i, got)
		}
	}
	if firstRows[0]["insert_id"] == firstRows[1]["insert_id"] {
		t.Errorf("distinct records collapsed to same insert_id %v after offload", firstRows[0]["insert_id"])
	}
	if !reflect.DeepEqual(firstRows, secondRows) {
		t.Errorf("retry of LogRows produced different rows:\nfirst:  %#v\nsecond: %#v", firstRows, secondRows)
	}
}

func TestSpanOffloaderPreservesOriginalAndReadOnlyBatch(t *testing.T) {
	td, span := newTraces()
	span.Attributes().PutStr("gen_ai.prompt", "oversized span prompt payload")
	td.MarkReadOnly()

	opts := testOpts()
	opts.PayloadOffloader = thresholdOffloader{}

	firstRows, rejects := SpanRows(td, opts)
	if len(rejects) != 0 || len(firstRows) != 1 {
		t.Fatalf("first SpanRows = (%d, %v), want (1, nil)", len(firstRows), rejects)
	}
	secondRows, rejects := SpanRows(td, opts)
	if len(rejects) != 0 || len(secondRows) != 1 {
		t.Fatalf("second SpanRows = (%d, %v), want (1, nil)", len(secondRows), rejects)
	}

	if v, _ := span.Attributes().Get("gen_ai.prompt"); v.Str() != "oversized span prompt payload" {
		t.Errorf("original span attribute mutated to %q", v.Str())
	}
	if got, want := firstRows[0]["service_name"], "checkout"; got != want {
		t.Errorf("service_name = %v, want %q", got, want)
	}
	if !reflect.DeepEqual(firstRows, secondRows) {
		t.Errorf("retry of SpanRows produced different rows:\nfirst:  %#v\nsecond: %#v", firstRows[0], secondRows[0])
	}
}

func populateByteTree(m pcommon.Map) {
	m.PutEmptyBytes("raw").FromRaw([]byte{1, 2, 3})
	nestedMap := m.PutEmptyMap("nested_map")
	nestedMap.PutEmptyBytes("inner_bytes").FromRaw([]byte{1, 2, 3})
	nestedSlice := m.PutEmptySlice("nested_slice")
	nestedSlice.AppendEmpty().SetEmptyBytes().FromRaw([]byte{1, 2, 3})
}

func mutateByteValueInPlace(v pcommon.Value) {
	switch v.Type() {
	case pcommon.ValueTypeBytes:
		if v.Bytes().Len() > 0 {
			v.Bytes().SetAt(0, 9)
		}
	case pcommon.ValueTypeMap:
		mutateByteMapInPlace(v.Map())
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		for i := 0; i < s.Len(); i++ {
			mutateByteValueInPlace(s.At(i))
		}
	}
}

func mutateByteMapInPlace(m pcommon.Map) {
	m.Range(func(_ string, v pcommon.Value) bool {
		mutateByteValueInPlace(v)
		return true
	})
}

func assertByteTreeUnmodified(t *testing.T, label string, m pcommon.Map) {
	t.Helper()
	want := []byte{1, 2, 3}
	raw, ok := m.Get("raw")
	if !ok || !bytes.Equal(raw.Bytes().AsRaw(), want) {
		t.Errorf("%s raw bytes = %v, want %v", label, raw.Bytes().AsRaw(), want)
	}
	nestedMap, ok := m.Get("nested_map")
	if !ok {
		t.Fatalf("%s missing nested_map", label)
	}
	inner, ok := nestedMap.Map().Get("inner_bytes")
	if !ok || !bytes.Equal(inner.Bytes().AsRaw(), want) {
		t.Errorf("%s nested_map.inner_bytes = %v, want %v", label, inner.Bytes().AsRaw(), want)
	}
	nestedSlice, ok := m.Get("nested_slice")
	if !ok || nestedSlice.Slice().Len() != 1 {
		t.Fatalf("%s missing nested_slice", label)
	}
	elem := nestedSlice.Slice().At(0)
	if !bytes.Equal(elem.Bytes().AsRaw(), want) {
		t.Errorf("%s nested_slice[0] = %v, want %v", label, elem.Bytes().AsRaw(), want)
	}
}

type byteMutatingOffloader struct{}

func (byteMutatingOffloader) OffloadSpan(_ context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	mutateByteMapInPlace(span.Attributes())
	for i := 0; i < span.Events().Len(); i++ {
		mutateByteMapInPlace(span.Events().At(i).Attributes())
	}
	for i := 0; i < span.Links().Len(); i++ {
		mutateByteMapInPlace(span.Links().At(i).Attributes())
	}
	mutateByteMapInPlace(res.Attributes())
	mutateByteMapInPlace(scope.Attributes())
	return nil, nil
}

func (byteMutatingOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	mutateByteValueInPlace(lr.Body())
	mutateByteMapInPlace(lr.Attributes())
	mutateByteMapInPlace(res.Attributes())
	mutateByteMapInPlace(scope.Attributes())
	return nil, nil
}

func TestLogBytePayloadCopyIsIsolated(t *testing.T) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	populateByteTree(rl.Resource().Attributes())
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("agent.logger")
	populateByteTree(sl.Scope().Attributes())

	lr := sl.LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1700000000123456789))
	lr.Body().SetEmptyBytes().FromRaw([]byte{1, 2, 3})
	populateByteTree(lr.Attributes())

	lrNestedBody := sl.LogRecords().AppendEmpty()
	lrNestedBody.SetTimestamp(pcommon.Timestamp(1700000000123456789))
	populateByteTree(lrNestedBody.Body().SetEmptyMap())
	populateByteTree(lrNestedBody.Attributes())

	baseLD := plog.NewLogs()
	ld.CopyTo(baseLD)
	baseRows, baseRejects := LogRows(baseLD, testOpts())
	if len(baseRejects) != 0 || len(baseRows) != 2 {
		t.Fatalf("baseline LogRows = (%d, %v), want (2, nil)", len(baseRows), baseRejects)
	}

	ld.MarkReadOnly()

	opts := testOpts()
	opts.PayloadOffloader = byteMutatingOffloader{}

	firstRows, rejects := LogRows(ld, opts)
	if len(rejects) != 0 || len(firstRows) != 2 {
		t.Fatalf("first LogRows = (%d, %v), want (2, nil)", len(firstRows), rejects)
	}
	secondRows, rejects := LogRows(ld, opts)
	if len(rejects) != 0 || len(secondRows) != 2 {
		t.Fatalf("second LogRows = (%d, %v), want (2, nil)", len(secondRows), rejects)
	}

	if got := lr.Body().Bytes().AsRaw(); !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Errorf("original lr.Body().Bytes() = %v, want [1 2 3]", got)
	}
	assertByteTreeUnmodified(t, "lrNestedBody.Body()", lrNestedBody.Body().Map())
	assertByteTreeUnmodified(t, "lr.Attributes()", lr.Attributes())
	assertByteTreeUnmodified(t, "lrNestedBody.Attributes()", lrNestedBody.Attributes())
	assertByteTreeUnmodified(t, "resource.Attributes()", rl.Resource().Attributes())
	assertByteTreeUnmodified(t, "scope.Attributes()", sl.Scope().Attributes())

	for i := range 2 {
		if got, want := firstRows[i]["insert_id"], baseRows[i]["insert_id"]; got != want {
			t.Errorf("row %d insert_id = %v, want baseline %v", i, got, want)
		}
	}
	if got := firstRows[0]["body"]; got != `"CQID"` {
		t.Errorf("offloaded row 0 body = %v, want base64 of [9,2,3] (\"CQID\")", got)
	}
	if !reflect.DeepEqual(firstRows, secondRows) {
		t.Errorf("retry of LogRows changed output:\nfirst:  %#v\nsecond: %#v", firstRows, secondRows)
	}
}

func TestSpanBytePayloadCopiesAreIsolated(t *testing.T) {
	td, span := newTraces()
	res := td.ResourceSpans().At(0).Resource()
	scope := td.ResourceSpans().At(0).ScopeSpans().At(0).Scope()

	populateByteTree(res.Attributes())
	populateByteTree(scope.Attributes())
	populateByteTree(span.Attributes())

	ev := span.Events().AppendEmpty()
	ev.SetName("ev")
	ev.SetTimestamp(span.StartTimestamp())
	populateByteTree(ev.Attributes())

	lk := span.Links().AppendEmpty()
	populateByteTree(lk.Attributes())

	td.MarkReadOnly()

	opts := testOpts()
	opts.PayloadOffloader = byteMutatingOffloader{}

	firstRows, rejects := SpanRows(td, opts)
	if len(rejects) != 0 || len(firstRows) != 1 {
		t.Fatalf("first SpanRows = (%d, %v), want (1, nil)", len(firstRows), rejects)
	}
	secondRows, rejects := SpanRows(td, opts)
	if len(rejects) != 0 || len(secondRows) != 1 {
		t.Fatalf("second SpanRows = (%d, %v), want (1, nil)", len(secondRows), rejects)
	}

	assertByteTreeUnmodified(t, "span.Attributes()", span.Attributes())
	assertByteTreeUnmodified(t, "span.Events[0].Attributes()", span.Events().At(0).Attributes())
	assertByteTreeUnmodified(t, "span.Links[0].Attributes()", span.Links().At(0).Attributes())
	assertByteTreeUnmodified(t, "resource.Attributes()", res.Attributes())
	assertByteTreeUnmodified(t, "scope.Attributes()", scope.Attributes())

	if !strings.Contains(firstRows[0]["attributes"].(string), `"CQID"`) {
		t.Errorf("offloaded span attributes = %s, want base64 of [9,2,3] (\"CQID\")", firstRows[0]["attributes"])
	}
	if !reflect.DeepEqual(firstRows, secondRows) {
		t.Errorf("retry of SpanRows changed output:\nfirst:  %#v\nsecond: %#v", firstRows[0], secondRows[0])
	}
}

type selectiveOffloader struct {
	minBytes  int
	spanCalls int
	logCalls  int
	skipAttr  string
	skipLogs  bool
	failErr   error
}

func (s *selectiveOffloader) OffloadSpan(_ context.Context, span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	s.spanCalls++
	if s.failErr != nil {
		return nil, s.failErr
	}
	var refs []PayloadRef
	span.Attributes().Range(func(k string, v pcommon.Value) bool {
		if k == s.skipAttr {
			return true
		}
		if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= s.minBytes {
			v.SetStr("<offloaded:gs://bucket/spans/prompt>")
			refs = append(refs, PayloadRef{
				AttributePath: "attributes." + k,
				StorageMode:   "gcs_object_ref",
				ByteSize:      int64(s.minBytes),
				ObjectRef:     ObjectRef{URI: "gs://bucket/spans/prompt"},
			})
		}
		return true
	})
	return refs, nil
}

func (s *selectiveOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	s.logCalls++
	if s.failErr != nil {
		return nil, s.failErr
	}
	if s.skipLogs {
		return nil, nil
	}
	var refs []PayloadRef
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= s.minBytes {
		lr.Body().SetStr("<offloaded:gs://bucket/logs/body>")
		refs = append(refs, PayloadRef{
			AttributePath: "body",
			StorageMode:   "gcs_object_ref",
			ByteSize:      int64(s.minBytes),
			ObjectRef:     ObjectRef{URI: "gs://bucket/logs/body"},
		})
	}
	return refs, nil
}

// A 512 KiB prompt or log body exceeds DefaultLimits().MaxValueBytes (256 KiB).
// When PayloadOffloader is configured, MaxValueBytes must be evaluated AFTER
// offloading so values offloaded below MaxValueBytes succeed rather than being
// rejected pre-offload.
func TestPreOffloadOrderingAllowsLargeValuesOffloadedBelowMaxValueBytes(t *testing.T) {
	largePayload := strings.Repeat("p", 512*1024)
	offloader := &selectiveOffloader{minBytes: 256 * 1024}

	opts := testOpts()
	opts.PayloadOffloader = offloader

	td, span := newTraces()
	span.Attributes().PutStr("gen_ai.prompt", largePayload)
	spanRows, spanRejects := SpanRows(td, opts)
	if len(spanRejects) != 0 || len(spanRows) != 1 {
		t.Fatalf("SpanRows = (%d rows, %+v rejects), want (1, nil)", len(spanRows), spanRejects)
	}
	if !strings.Contains(spanRows[0]["attributes"].(string), "<offloaded:gs://bucket/spans/prompt>") {
		t.Errorf("span attributes = %s, want offloaded placeholder", spanRows[0]["attributes"])
	}

	ld, lr := newLogs()
	lr.Body().SetStr(largePayload)
	logRows, logRejects := LogRows(ld, opts)
	if len(logRejects) != 0 || len(logRows) != 1 {
		t.Fatalf("LogRows = (%d rows, %+v rejects), want (1, nil)", len(logRows), logRejects)
	}
	if logRows[0]["body"] != `"<offloaded:gs://bucket/logs/body>"` {
		t.Errorf("log body = %v, want offloaded placeholder", logRows[0]["body"])
	}
}

// Structural breaches (attribute count, key size, depth) must still reject
// BEFORE PayloadOffloader runs, while values remaining above MaxValueBytes
// after offload must reject with ReasonValueSize without advancing log
// fingerprinter ordinals.
func TestPreAndPostOffloadLimitRejections(t *testing.T) {
	largePayload := strings.Repeat("x", 512*1024)

	t.Run("structural breach skips offloader", func(t *testing.T) {
		offloader := &selectiveOffloader{minBytes: 256 * 1024}
		opts := testOpts()
		opts.Limits.MaxAttributeKeyBytes = 16
		opts.PayloadOffloader = offloader

		td, span := newTraces()
		span.Attributes().PutStr("attribute.key.way.over.sixteen.bytes", largePayload)
		rows, rejects := SpanRows(td, opts)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonAttributeKeySize {
			t.Fatalf("SpanRows = (%d, %+v), want 1 ReasonAttributeKeySize rejection", len(rows), rejects)
		}
		if offloader.spanCalls != 0 {
			t.Errorf("OffloadSpan called %d times on structurally invalid span, want 0", offloader.spanCalls)
		}
	})

	t.Run("unoffloaded oversized value rejected post-offload without advancing log ordinal", func(t *testing.T) {
		offloader := &selectiveOffloader{minBytes: 256 * 1024, skipAttr: "unoffloaded", skipLogs: true}
		opts := testOpts()
		opts.PayloadOffloader = offloader

		td, span := newTraces()
		span.Attributes().PutStr("unoffloaded", largePayload)
		spanRows, spanRejects := SpanRows(td, opts)
		if len(spanRows) != 0 || len(spanRejects) != 1 || spanRejects[0].Reason != ReasonValueSize {
			t.Fatalf("SpanRows = (%d, %+v), want 1 ReasonValueSize rejection", len(spanRows), spanRejects)
		}

		// Two log records: first fails post-offload MaxValueBytes; second is valid.
		// Compare second record's fingerprint against a batch containing only the second record.
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		badLR := sl.LogRecords().AppendEmpty()
		badLR.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		badLR.Body().SetStr(largePayload)
		goodLR := sl.LogRecords().AppendEmpty()
		goodLR.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		goodLR.Body().SetStr("small valid body")

		singleLD := plog.NewLogs()
		goodLR.CopyTo(singleLD.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty())
		wantRows, _ := LogRows(singleLD, testOpts())

		gotRows, logRejects := LogRows(ld, opts)
		if len(gotRows) != 1 || len(logRejects) != 1 || logRejects[0].Reason != ReasonValueSize {
			t.Fatalf("LogRows = (%d, %+v), want 1 row and 1 ReasonValueSize rejection", len(gotRows), logRejects)
		}
		if gotRows[0]["insert_id"] != wantRows[0]["insert_id"] {
			t.Errorf("kept record insert_id = %v, want %v (rejected record must not advance ordinal)",
				gotRows[0]["insert_id"], wantRows[0]["insert_id"])
		}
	})
}

func TestOffloadUploadErrorReportsViaCallbackWithoutRejecting(t *testing.T) {
	largePayload := strings.Repeat("u", 512*1024)
	uploadErr := errors.New("GCS 503 Service Unavailable")
	offloader := &selectiveOffloader{minBytes: 256 * 1024, failErr: uploadErr}

	var failedIndices []int
	var gotErr error
	opts := testOpts()
	opts.PayloadOffloader = offloader
	opts.OnOffloadError = func(idx int, err error) {
		failedIndices = append(failedIndices, idx)
		gotErr = err
	}

	td, span := newTraces()
	span.Attributes().PutStr("gen_ai.prompt", largePayload)
	spanRows, spanRejects := SpanRows(td, opts)
	if len(spanRows) != 0 || len(spanRejects) != 0 {
		t.Fatalf("SpanRows = (%d rows, %+v rejects), want (0, nil)", len(spanRows), spanRejects)
	}
	if !reflect.DeepEqual(failedIndices, []int{0}) || !errors.Is(gotErr, uploadErr) {
		t.Errorf("OnOffloadError got (%v, %v), want ([0], %v)", failedIndices, gotErr, uploadErr)
	}

	// For LogRows, a record whose offload fails must also not advance fingerprinter ordinals.
	failedIndices = nil
	gotErr = nil
	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	lr0 := sl.LogRecords().AppendEmpty()
	lr0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr0.Body().SetStr(largePayload)

	logRows, logRejects := LogRows(ld, opts)
	if len(logRows) != 0 || len(logRejects) != 0 {
		t.Fatalf("LogRows = (%d rows, %+v rejects), want (0, nil)", len(logRows), logRejects)
	}
	if !reflect.DeepEqual(failedIndices, []int{0}) || !errors.Is(gotErr, uploadErr) {
		t.Errorf("OnOffloadError for logs got (%v, %v), want ([0], %v)", failedIndices, gotErr, uploadErr)
	}
}

func TestQuarantineMetadataOnlyAndMaxPayloadBytes(t *testing.T) {
	td, span := newTraces()
	span.SetTraceID(pcommon.NewTraceIDEmpty())
	span.Attributes().PutStr("secret", "sensitive-pii-value")
	entries := []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonInvalidID, FieldPath: "trace_id"}}}

	t.Run("metadata_only omits payload and attributes and skips offloader", func(t *testing.T) {
		opts := quarantineOpts()
		opts.QuarantineMetadataOnly = true
		offloadCalled := false
		opts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
			offloadCalled = true
			return ObjectRef{URI: "gs://bucket/quarantine/should-not-be-called"}
		}

		rows := SpanQuarantineRows(td, entries, opts)
		if len(rows) != 1 {
			t.Fatalf("got %d rows, want 1", len(rows))
		}
		r := rows[0]
		if offloadCalled {
			t.Error("QuarantinePayloadOffloader must not be called when QuarantineMetadataOnly is true")
		}
		for _, forbidden := range []string{"raw_payload", "raw_attributes", "payload_ref"} {
			if _, exists := r[forbidden]; exists {
				t.Errorf("metadata_only row contains %q = %v, want NULL/omitted", forbidden, r[forbidden])
			}
		}
		for _, required := range []string{"ingest_time", "signal", "error_code", "error_message", "service_name", "span_id", "exporter_instance"} {
			if _, exists := r[required]; !exists {
				t.Errorf("metadata_only row missing %q", required)
			}
		}
	})

	t.Run("metadata_only strips raw Detail from error_message", func(t *testing.T) {
		detailEntries := []QuarantineEntry{
			{
				Rejection: Rejection{Index: 0, Reason: ReasonRowError},
				Detail:    `FIELDS_ERROR: invalid value "secret-ssn-123-45-6789"`,
			},
			{
				Rejection: Rejection{Index: 0, Reason: ReasonSerialization},
				Detail:    `proto marshal: bad field "secret-token-abc"`,
			},
		}

		metaOpts := quarantineOpts()
		metaOpts.QuarantineMetadataOnly = true
		metaRows := SpanQuarantineRows(td, detailEntries, metaOpts)
		if len(metaRows) != 2 {
			t.Fatalf("got %d metadata_only rows, want 2", len(metaRows))
		}
		if got := metaRows[0]["error_message"]; got != "row_error" {
			t.Errorf("metadata_only row_error error_message = %q, want %q (must omit Detail)", got, "row_error")
		}
		if got := metaRows[1]["error_message"]; got != "serialization" {
			t.Errorf("metadata_only serialization error_message = %q, want %q (must omit Detail)", got, "serialization")
		}

		// When QuarantineMetadataOnly is false, Detail is still included.
		fullOpts := quarantineOpts()
		fullRows := SpanQuarantineRows(td, detailEntries, fullOpts)
		if !strings.Contains(fullRows[0]["error_message"].(string), "secret-ssn-123-45-6789") {
			t.Errorf("full mode error_message = %q, want Detail included", fullRows[0]["error_message"])
		}
	})

	t.Run("max_quarantine_payload_bytes truncates inline raw_payload", func(t *testing.T) {
		opts := quarantineOpts()
		opts.MaxQuarantinePayloadBytes = 64
		rows := SpanQuarantineRows(td, entries, opts)
		if len(rows) != 1 {
			t.Fatalf("got %d rows, want 1", len(rows))
		}
		raw, ok := rows[0]["raw_payload"].(string)
		if !ok || len(raw) > 64 || len(raw) == 0 {
			t.Fatalf("raw_payload length = %d (present=%v), want 1..64 bytes", len(raw), ok)
		}
		if !utf8.ValidString(raw) {
			t.Error("truncated raw_payload is not valid UTF-8")
		}
		if !strings.Contains(rows[0]["error_message"].(string), "raw_payload truncated to") {
			t.Errorf("error_message = %q, want truncation note", rows[0]["error_message"])
		}
	})
}

var insertIDV1Pattern = regexp.MustCompile(`^id1:[A-Za-z0-9_-]{22}$`)

func assertNoV1ForbiddenFields(t *testing.T, row Row) {
	t.Helper()
	for _, k := range []string{"attributes_schema", "record_fingerprint", "schema_version", "payload_refs"} {
		if _, ok := row[k]; ok {
			t.Errorf("ContractV1Candidate row unexpectedly contains %q", k)
		}
	}
	for _, bagKey := range []string{"resource", "instrumentation_scope"} {
		if bag, ok := row[bagKey].(Row); ok {
			if _, hasSchema := bag["attributes_schema"]; hasSchema {
				t.Errorf("ContractV1Candidate %s unexpectedly contains attributes_schema", bagKey)
			}
		}
	}
}

func TestV1CandidateLogRowsFastPathsAndTypeTaggedInsertID(t *testing.T) {
	t.Parallel()

	t.Run("upstream insert_id executes 0 SHA-256 calls and skips fingerprinter", func(t *testing.T) {
		t.Parallel()
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
		sl := rl.ScopeLogs().AppendEmpty()
		for _, id := range []string{"upstream-1", "upstream-2"} {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr("GET /index.html 200")
			lr.Attributes().PutStr("logging.googleapis.com/insertId", id)
			lr.Attributes().PutInt("http.response.status_code", 200)
		}

		var sha256Calls atomic.Int64
		opts := testOpts()
		opts.Contract = schema.ContractV1Candidate
		opts.SynthesizeInsertID = true
		opts.onSHA256 = func() { sha256Calls.Add(1) }

		rows, rejects := LogRows(ld, opts)

		if len(rejects) != 0 || len(rows) != 2 {
			t.Fatalf("LogRows = (%d rows, %+v rejects), want (2, nil)", len(rows), rejects)
		}
		if got := sha256Calls.Load(); got != 0 {
			t.Fatalf("SHA-256 call count with upstream insert_id = %d, want 0", got)
		}
		for i, wantID := range []string{"upstream-1", "upstream-2"} {
			assertNoV1ForbiddenFields(t, rows[i])
			if rows[i]["insert_id"] != wantID {
				t.Errorf("rows[%d].insert_id = %v, want %q", i, rows[i]["insert_id"], wantID)
			}
		}
	})

	t.Run("SynthesizeInsertID=false emits nil insert_id and executes 0 SHA-256 calls", func(t *testing.T) {
		t.Parallel()
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
		sl := rl.ScopeLogs().AppendEmpty()
		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr1.Body().SetStr("id-less log")
		lr2 := sl.LogRecords().AppendEmpty()
		lr2.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr2.Body().SetStr("has explicit id")
		lr2.Attributes().PutStr("gcp.insert.id", "explicit-2")

		var sha256Calls atomic.Int64
		opts := testOpts()
		opts.Contract = schema.ContractV1Candidate
		opts.SynthesizeInsertID = false
		opts.onSHA256 = func() { sha256Calls.Add(1) }

		rows, rejects := LogRows(ld, opts)

		if len(rejects) != 0 || len(rows) != 2 {
			t.Fatalf("LogRows = (%d rows, %+v rejects), want (2, nil)", len(rows), rejects)
		}
		if got := sha256Calls.Load(); got != 0 {
			t.Fatalf("SHA-256 call count with SynthesizeInsertID=false = %d, want 0", got)
		}
		assertNoV1ForbiddenFields(t, rows[0])
		assertNoV1ForbiddenFields(t, rows[1])
		if v, exists := rows[0]["insert_id"]; exists || v != nil {
			t.Errorf("rows[0].insert_id = (%v, exists=%v), want omitted/nil", v, exists)
		}
		if rows[1]["insert_id"] != "explicit-2" {
			t.Errorf("rows[1].insert_id = %v, want explicit-2", rows[1]["insert_id"])
		}
		if got := PreserveLogOrdinalPeersForContract(ld, []int{0, 1}, []int{1}, opts); len(got) != 1 || got[0] != 1 {
			t.Errorf("PreserveLogOrdinalPeersForContract = %v, want [1]", got)
		}
		if got := sha256Calls.Load(); got != 0 {
			t.Fatalf("SHA-256 call count after PreserveLogOrdinalPeersForContract with SynthesizeInsertID=false = %d, want 0", got)
		}
	})

	t.Run("synthesized id1: distinguishes int 42 vs string 42 and bytes vs base64 string with 0 sidecars", func(t *testing.T) {
		build := func(set func(plog.LogRecord)) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "svc")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			set(lr)
			return ld
		}

		opts := testOpts()
		opts.Contract = schema.ContractV1Candidate
		opts.SynthesizeInsertID = true

		rInt, _ := LogRows(build(func(lr plog.LogRecord) { lr.Attributes().PutInt("k", 42) }), opts)
		rStr, _ := LogRows(build(func(lr plog.LogRecord) { lr.Attributes().PutStr("k", "42") }), opts)
		idInt := rInt[0]["insert_id"].(string)
		idStr := rStr[0]["insert_id"].(string)
		if len(idInt) != 26 || !insertIDV1Pattern.MatchString(idInt) {
			t.Fatalf("idInt = %q (len %d), want 26-byte id1:...", idInt, len(idInt))
		}
		if len(idStr) != 26 || !insertIDV1Pattern.MatchString(idStr) {
			t.Fatalf("idStr = %q (len %d), want 26-byte id1:...", idStr, len(idStr))
		}
		if idInt == idStr {
			t.Fatalf("int 42 and string \"42\" collided to the same insert_id %q", idInt)
		}

		// Also verify body 42 vs "42" and bytes vs base64 string.
		bInt, _ := LogRows(build(func(lr plog.LogRecord) { lr.Body().SetInt(42) }), opts)
		bStr, _ := LogRows(build(func(lr plog.LogRecord) { lr.Body().SetStr("42") }), opts)
		if bInt[0]["insert_id"] == bStr[0]["insert_id"] {
			t.Fatalf("body int 42 and string \"42\" collided to %v", bInt[0]["insert_id"])
		}
		yRaw, _ := LogRows(build(func(lr plog.LogRecord) { lr.Attributes().PutEmptyBytes("b").FromRaw([]byte{1, 2, 3, 4}) }), opts)
		yStr, _ := LogRows(build(func(lr plog.LogRecord) { lr.Attributes().PutStr("b", "AQIDBA==") }), opts)
		if yRaw[0]["insert_id"] == yStr[0]["insert_id"] {
			t.Fatalf("bytes and base64 string collided to %v", yRaw[0]["insert_id"])
		}
	})

	t.Run("mixed batch preserves ordinal peers only for ID-less records", func(t *testing.T) {
		t.Parallel()
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for i := 0; i < 3; i++ {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr("dup")
			if i == 2 {
				lr.Attributes().PutStr("logging.googleapis.com/insertId", "explicit-2")
			}
		}
		var sha256Calls atomic.Int64
		opts := testOpts()
		opts.Contract = schema.ContractV1Candidate
		opts.SynthesizeInsertID = true
		opts.onSHA256 = func() { sha256Calls.Add(1) }

		rows, _ := LogRows(ld, opts)
		if rows[0]["insert_id"] == rows[1]["insert_id"] {
			t.Fatalf("duplicate ID-less records shared insert_id %v", rows[0]["insert_id"])
		}
		if rows[2]["insert_id"] != "explicit-2" {
			t.Fatalf("rows[2].insert_id = %v, want explicit-2", rows[2]["insert_id"])
		}
		if got := sha256Calls.Load(); got == 0 {
			t.Fatal("LogRows with ID-less records recorded 0 SHA-256 calls, want > 0")
		}

		// Retrying record 2 (explicit ID) must not pull in 0 or 1, and must use 0 SHA-256 calls.
		sha256Calls.Store(0)
		gotExplicit := PreserveLogOrdinalPeersForContract(ld, []int{0, 1, 2}, []int{2}, opts)
		if got := sha256Calls.Load(); got != 0 {
			t.Errorf("PreserveLogOrdinalPeersForContract on explicit retry used %d SHA-256 calls, want 0", got)
		}
		if !reflect.DeepEqual(gotExplicit, []int{2}) {
			t.Errorf("PreserveLogOrdinalPeersForContract(retry=[2]) = %v, want [2]", gotExplicit)
		}
		// Retrying record 1 (ID-less) must pull in its ordinal peer 0, not explicit record 2.
		gotIDLess := PreserveLogOrdinalPeersForContract(ld, []int{0, 1, 2}, []int{1}, opts)
		if !reflect.DeepEqual(gotIDLess, []int{0, 1}) {
			t.Errorf("PreserveLogOrdinalPeersForContract(retry=[1]) = %v, want [0 1]", gotIDLess)
		}
		if got := sha256Calls.Load(); got == 0 {
			t.Error("PreserveLogOrdinalPeersForContract on ID-less retry recorded 0 SHA-256 calls, want > 0")
		}
	})

	t.Run("ContractV1Candidate SpanRows, LogRows, and QuarantineRows emit object_refs without sidecars or schema_version", func(t *testing.T) {
		td, sp := newTraces()
		sp.Attributes().PutStr("gen_ai.prompt", strings.Repeat("p", 32))
		opts := testOpts()
		opts.Contract = schema.ContractV1Candidate
		opts.PayloadOffloader = thresholdOffloader{}

		sRows, sRejects := SpanRows(td, opts)
		if len(sRejects) != 0 || len(sRows) != 1 {
			t.Fatalf("SpanRows = (%d, %+v)", len(sRows), sRejects)
		}
		assertNoV1ForbiddenFields(t, sRows[0])
		refs, ok := sRows[0]["object_refs"].([]Row)
		if !ok || len(refs) != 1 {
			t.Fatalf("span object_refs = %#v, want 1 Row", sRows[0]["object_refs"])
		}
		for k := range refs[0] {
			switch k {
			case "uri", "version", "authorizer", "details":
			default:
				t.Errorf("object_refs[0] has unexpected key %q", k)
			}
		}

		// LogRows with PayloadOffloader under ContractV1Candidate emits object_refs and keeps identity from pre-offload origLR.
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(strings.Repeat("b", 32))
		opts.SynthesizeInsertID = true
		lRows, lRejects := LogRows(ld, opts)
		if len(lRejects) != 0 || len(lRows) != 1 {
			t.Fatalf("LogRows = (%d, %+v)", len(lRows), lRejects)
		}
		assertNoV1ForbiddenFields(t, lRows[0])
		if lRefs, ok := lRows[0]["object_refs"].([]Row); !ok || len(lRefs) != 1 {
			t.Fatalf("log object_refs = %#v, want 1 Row", lRows[0]["object_refs"])
		}

		// Quarantine under ContractV1Candidate omits schema_version and keeps payload_ref.
		opts.QuarantinePayloadOffloader = func(_ context.Context, _ string, _ []byte) ObjectRef {
			return ObjectRef{URI: "gs://bucket/q.json", Version: "1", Details: `{"gcs_metadata":{"content_type":"application/json","size":10,"md5_hash":"0123456789abcdef0123456789abcdef"}}`}
		}
		qRows := SpanQuarantineRows(td, []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonRowBytes}}}, opts)
		if len(qRows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(qRows))
		}
		if _, ok := qRows[0]["schema_version"]; ok {
			t.Error("v1 quarantine row unexpectedly contains schema_version")
		}
		if _, ok := qRows[0]["payload_ref"].(Row); !ok {
			t.Errorf("v1 quarantine row missing payload_ref: %#v", qRows[0]["payload_ref"])
		}
	})
}

type trackedTestOffloader struct {
	calls        atomic.Int64
	bodyMinBytes int
	withElig     bool
	conc         int
}

func (o *trackedTestOffloader) MaxConcurrency() int { return o.conc }

func (o *trackedTestOffloader) HasEligibleSpan(span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) bool {
	if !o.withElig || o.bodyMinBytes <= 0 {
		return true
	}
	v, ok := span.Attributes().Get("large")
	return ok && v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.bodyMinBytes
}

func (o *trackedTestOffloader) HasEligibleLog(lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) bool {
	if !o.withElig || o.bodyMinBytes <= 0 {
		return true
	}
	return lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.bodyMinBytes
}

func (o *trackedTestOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	o.calls.Add(1)
	return nil, nil
}

func (o *trackedTestOffloader) OffloadLog(_ context.Context, _ plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	o.calls.Add(1)
	return nil, nil
}

func (o *trackedTestOffloader) OffloadSpanTracked(_ context.Context, span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) (OffloadReport, error) {
	o.calls.Add(1)
	if o.bodyMinBytes > 0 {
		if v, ok := span.Attributes().Get("large"); ok && len(v.Str()) >= o.bodyMinBytes {
			v.SetStr("<offloaded>")
			return OffloadReport{
				Refs:    []PayloadRef{{AttributePath: "attributes.large", ObjectRef: ObjectRef{URI: "gs://b/s"}}},
				Mutated: true,
			}, nil
		}
	}
	return OffloadReport{Mutated: false}, nil
}

func (o *trackedTestOffloader) OffloadLogTracked(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) (OffloadReport, error) {
	o.calls.Add(1)
	if o.bodyMinBytes > 0 && lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.bodyMinBytes {
		lr.Body().SetStr("<offloaded>")
		return OffloadReport{
			Refs:    []PayloadRef{{AttributePath: "body", ObjectRef: ObjectRef{URI: "gs://b/l"}}},
			Mutated: true,
		}, nil
	}
	return OffloadReport{Mutated: false}, nil
}

type stubCountingSink struct {
	resCalls    atomic.Int64
	scopeCalls  atomic.Int64
	recordCalls atomic.Int64
}

func (s *stubCountingSink) EncodeSpanResource(_ pcommon.Map, _ uint32) []byte {
	s.resCalls.Add(1)
	return []byte("res")
}

func (s *stubCountingSink) EncodeSpanScope(_, _ string, _ pcommon.Map, _ uint32) []byte {
	s.scopeCalls.Add(1)
	return []byte("scope")
}

func (s *stubCountingSink) EncodeSpanWire(in *SpanWireInput, _ int) ([]byte, int, bool) {
	s.recordCalls.Add(1)
	return append([]byte{}, in.ResourceWire...), len(in.ResourceWire), false
}

func (s *stubCountingSink) EncodeLogResource(_ pcommon.Map, _ uint32) []byte {
	s.resCalls.Add(1)
	return []byte("res")
}

func (s *stubCountingSink) EncodeLogScope(_, _ string, _ pcommon.Map, _ uint32) []byte {
	s.scopeCalls.Add(1)
	return []byte("scope")
}

func (s *stubCountingSink) EncodeLogWire(in *LogWireInput, _ int) ([]byte, int, bool) {
	s.recordCalls.Add(1)
	return append([]byte{}, in.ResourceWire...), len(in.ResourceWire), false
}

// Verifies that Resource and InstrumentationScope are encoded exactly once per
// ResourceLogs/ScopeLogs (and ResourceSpans/ScopeSpans) and that un-offloaded
// records never trigger resource, scope, or record double-encoding even when a
// PayloadOffloader is enabled (both sequential and concurrent offload paths).
func TestResourceEncodedOnceAndNoOffloadDoubleEncode(t *testing.T) {
	const batchSize = 10

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
	rl.Resource().Attributes().PutStr("k8s.pod.name", "edge-1")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("access-log")
	for i := range batchSize {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
		lr.Body().SetStr("GET /index.html 200")
		lr.Attributes().PutStr("http.request.method", "GET")
	}

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "edge-proxy")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("edge-tracer")
	for i := range batchSize {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
		sp.SetName("GET /")
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
	}

	for _, tc := range []struct {
		name     string
		withElig bool
		conc     int
	}{
		{name: "tracked_mutated_false_seq", withElig: false, conc: 1},
		{name: "tracked_mutated_false_conc", withElig: false, conc: 4},
		{name: "tracked_with_elig_check", withElig: true, conc: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var resCount, scopeCount, recCount atomic.Int64
			off := &trackedTestOffloader{bodyMinBytes: 4096, withElig: tc.withElig, conc: tc.conc}
			opts := testOpts()
			opts.PayloadOffloader = off
			opts.onEncodeResource = func() { resCount.Add(1) }
			opts.onEncodeScope = func() { scopeCount.Add(1) }
			opts.onEncodeRecord = func() { recCount.Add(1) }

			// 1. LogRows (Row path)
			rows, rejects := LogRows(ld, opts)
			if len(rejects) != 0 || len(rows) != batchSize {
				t.Fatalf("LogRows = (%d, %+v)", len(rows), rejects)
			}
			if resCount.Load() != 1 {
				t.Errorf("LogRows resource encodes = %d, want 1", resCount.Load())
			}
			if scopeCount.Load() != 1 {
				t.Errorf("LogRows scope encodes = %d, want 1", scopeCount.Load())
			}
			if recCount.Load() != batchSize {
				t.Errorf("LogRows record encodes = %d, want %d", recCount.Load(), batchSize)
			}

			// 2. StreamLogRows (streaming wire path)
			resCount.Store(0)
			scopeCount.Store(0)
			recCount.Store(0)
			sink := &stubCountingSink{}
			encLogs, kept, lRej, lDrops := StreamLogRows(ld, opts, 0, sink)
			if len(lRej) != 0 || len(lDrops) != 0 || len(encLogs) != batchSize || len(kept) != batchSize {
				t.Fatalf("StreamLogRows = (%d, %d, %+v, %+v)", len(encLogs), len(kept), lRej, lDrops)
			}
			if sink.resCalls.Load() != 1 || resCount.Load() != 1 {
				t.Errorf("StreamLogRows resource encodes = (%d, %d), want (1, 1)", sink.resCalls.Load(), resCount.Load())
			}
			if sink.scopeCalls.Load() != 1 || scopeCount.Load() != 1 {
				t.Errorf("StreamLogRows scope encodes = (%d, %d), want (1, 1)", sink.scopeCalls.Load(), scopeCount.Load())
			}
			if sink.recordCalls.Load() != batchSize || recCount.Load() != batchSize {
				t.Errorf("StreamLogRows record encodes = (%d, %d), want (%d, %d)", sink.recordCalls.Load(), recCount.Load(), batchSize, batchSize)
			}

			// 3. SpanRows + StreamSpanRows
			resCount.Store(0)
			scopeCount.Store(0)
			recCount.Store(0)
			sRows, sRej := SpanRows(td, opts)
			if len(sRej) != 0 || len(sRows) != batchSize {
				t.Fatalf("SpanRows = (%d, %+v)", len(sRows), sRej)
			}
			if resCount.Load() != 1 || scopeCount.Load() != 1 || recCount.Load() != batchSize {
				t.Errorf("SpanRows encode counts = (res=%d, scope=%d, rec=%d), want (1, 1, %d)",
					resCount.Load(), scopeCount.Load(), recCount.Load(), batchSize)
			}

			resCount.Store(0)
			scopeCount.Store(0)
			recCount.Store(0)
			sSink := &stubCountingSink{}
			encSpans, sKept, ssRej, ssDrops := StreamSpanRows(td, opts, 0, sSink)
			if len(ssRej) != 0 || len(ssDrops) != 0 || len(encSpans) != batchSize || len(sKept) != batchSize {
				t.Fatalf("StreamSpanRows = (%d, %d, %+v, %+v)", len(encSpans), len(sKept), ssRej, ssDrops)
			}
			if sSink.resCalls.Load() != 1 || sSink.scopeCalls.Load() != 1 || sSink.recordCalls.Load() != batchSize {
				t.Errorf("StreamSpanRows sink counts = (res=%d, scope=%d, rec=%d), want (1, 1, %d)",
					sSink.resCalls.Load(), sSink.scopeCalls.Load(), sSink.recordCalls.Load(), batchSize)
			}
		})
	}

	// Partial offload: record 0's body is offloaded (Mutated=true, ResourceMutated=false,
	// ScopeMutated=false) while records 1..9 are not. Resource and scope must
	// still encode exactly once!
	t.Run("partial_record_offload_reuses_resource_and_scope", func(t *testing.T) {
		partialLD := plog.NewLogs()
		prl := partialLD.ResourceLogs().AppendEmpty()
		prl.Resource().Attributes().PutStr("service.name", "edge-proxy")
		psl := prl.ScopeLogs().AppendEmpty()
		for i := range batchSize {
			lr := psl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			if i == 0 {
				lr.Body().SetStr(strings.Repeat("x", 5000))
			} else {
				lr.Body().SetStr("small log")
			}
		}
		var resCount, scopeCount, recCount atomic.Int64
		opts := testOpts()
		opts.PayloadOffloader = &trackedTestOffloader{bodyMinBytes: 4096, withElig: true, conc: 4}
		opts.onEncodeResource = func() { resCount.Add(1) }
		opts.onEncodeScope = func() { scopeCount.Add(1) }
		opts.onEncodeRecord = func() { recCount.Add(1) }
		sink := &stubCountingSink{}
		encLogs, _, lRej, lDrops := StreamLogRows(partialLD, opts, 0, sink)
		if len(lRej) != 0 || len(lDrops) != 0 || len(encLogs) != batchSize {
			t.Fatalf("StreamLogRows = (%d, %+v, %+v)", len(encLogs), lRej, lDrops)
		}
		if resCount.Load() != 1 || scopeCount.Load() != 1 || recCount.Load() != batchSize {
			t.Errorf("partial offload encode counts = (res=%d, scope=%d, rec=%d), want (1, 1, %d)",
				resCount.Load(), scopeCount.Load(), recCount.Load(), batchSize)
		}
	})
}

type boundedConcurrentTestOffloader struct {
	conc     int
	minBytes int
	maxBytes int
}

func (o *boundedConcurrentTestOffloader) OffloadSpan(context.Context, ptrace.Span, pcommon.Resource, pcommon.InstrumentationScope) ([]PayloadRef, error) {
	return nil, nil
}

func (o *boundedConcurrentTestOffloader) OffloadLog(context.Context, plog.LogRecord, pcommon.Resource, pcommon.InstrumentationScope) ([]PayloadRef, error) {
	return nil, nil
}

func (o *boundedConcurrentTestOffloader) MaxConcurrency() int { return o.conc }

func (o *boundedConcurrentTestOffloader) QuarantineOffloadBounds() (int, int) {
	return o.minBytes, o.maxBytes
}

func TestQuarantineConcurrentOffloadWithinInlineLimit(t *testing.T) {
	const (
		minOffload  = 256 * 1024
		payloadSize = 512 * 1024
		inlineLimit = 1024 * 1024
		maxObject   = 50 * 1024 * 1024
		poolLimit   = 3
		numRecords  = 6
	)

	makeConcurrentOffloadFn := func(t *testing.T, requireParallel bool) (func(context.Context, string, []byte) ObjectRef, *atomic.Int32, *atomic.Int32, *atomic.Pointer[string]) {
		t.Helper()
		var (
			inFlight      atomic.Int32
			maxInFlight   atomic.Int32
			totalCalls    atomic.Int32
			serialErr     atomic.Pointer[string]
			secondEntered = make(chan struct{})
			barrierOnce   sync.Once
		)
		fn := func(ctx context.Context, signal string, payload []byte) ObjectRef {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			seq := totalCalls.Add(1)

			if requireParallel {
				if cur >= 2 {
					barrierOnce.Do(func() { close(secondEntered) })
				} else if !waitBarrierSignal(ctx, secondEntered, 2*time.Second) {
					msg := fmt.Sprintf("signal=%s quarantine offload ran serially (len=%d)", signal, len(payload))
					serialErr.CompareAndSwap(nil, &msg)
				}
			}
			if len(payload) < minOffload || len(payload) > maxObject {
				return ObjectRef{}
			}
			return ObjectRef{
				URI:     fmt.Sprintf("gs://bucket/quarantine/%s/%d.json", signal, seq),
				Version: "1",
			}
		}
		return fn, &maxInFlight, &totalCalls, &serialErr
	}

	t.Run("spans_512KiB_payloads_offload_concurrently_within_pool_bound", func(t *testing.T) {
		td := ptrace.NewTraces()
		ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
		entries := make([]QuarantineEntry, numRecords)
		for i := range numRecords {
			sp := ss.Spans().AppendEmpty()
			sp.SetName(fmt.Sprintf("span-%d", i))
			sp.Attributes().PutStr("blob", fmt.Sprintf("rec-%d-", i)+strings.Repeat("a", payloadSize))
			entries[i] = QuarantineEntry{Rejection: Rejection{Index: i, Reason: ReasonMissingTimestamp}}
		}

		fn, maxInFlight, totalCalls, serialErr := makeConcurrentOffloadFn(t, true)
		opts := testOpts()
		opts.MaxQuarantinePayloadBytes = inlineLimit
		opts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: poolLimit, minBytes: minOffload, maxBytes: maxObject}
		opts.QuarantinePayloadOffloader = fn

		rows := SpanQuarantineRows(td, entries, opts)
		if msg := serialErr.Load(); msg != nil {
			t.Fatal(*msg)
		}
		if len(rows) != numRecords {
			t.Fatalf("SpanQuarantineRows len = %d, want %d", len(rows), numRecords)
		}
		if got := totalCalls.Load(); got != numRecords {
			t.Fatalf("offload calls = %d, want %d", got, numRecords)
		}
		if got := maxInFlight.Load(); got < 2 || got > poolLimit {
			t.Fatalf("maxInFlight = %d, want in [2, %d]", got, poolLimit)
		}
		for i, r := range rows {
			if _, ok := r["payload_ref"].(Row); !ok {
				t.Fatalf("row[%d] missing payload_ref: %#v", i, r)
			}
		}
	})

	t.Run("below_min_bytes_stays_inline_without_deferral", func(t *testing.T) {
		td := ptrace.NewTraces()
		ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
		entries := make([]QuarantineEntry, 4)
		for i := range 4 {
			sp := ss.Spans().AppendEmpty()
			sp.SetName(fmt.Sprintf("small-span-%d", i))
			sp.Attributes().PutStr("small", "tiny-value")
			entries[i] = QuarantineEntry{Rejection: Rejection{Index: i, Reason: ReasonMissingTimestamp}}
		}

		var inFlight, maxInFlight, totalCalls atomic.Int32
		overlapSeen := make(chan struct{})
		var overlapOnce sync.Once
		opts := testOpts()
		opts.MaxQuarantinePayloadBytes = inlineLimit
		opts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: poolLimit, minBytes: minOffload, maxBytes: maxObject}
		opts.QuarantinePayloadOffloader = func(ctx context.Context, _ string, _ []byte) ObjectRef {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			totalCalls.Add(1)
			if cur >= 2 {
				overlapOnce.Do(func() { close(overlapSeen) })
			} else {
				// Briefly hold the first call so a buggy deferred pool would
				// reliably overlap a second worker and trip maxInFlight >= 2.
				waitBarrierSignal(ctx, overlapSeen, 20*time.Millisecond)
			}
			return ObjectRef{}
		}

		rows := SpanQuarantineRows(td, entries, opts)
		if len(rows) != 4 {
			t.Fatalf("SpanQuarantineRows len = %d, want 4", len(rows))
		}
		if got := totalCalls.Load(); got != 4 {
			t.Fatalf("offload calls = %d, want 4", got)
		}
		if got := maxInFlight.Load(); got != 1 {
			t.Fatalf("maxInFlight = %d, want 1 (below min_bytes must stay inline)", got)
		}
		for i, r := range rows {
			if _, ok := r["raw_payload"].(string); !ok {
				t.Fatalf("row[%d] missing inline raw_payload: %#v", i, r)
			}
		}
	})

	t.Run("logs_and_metrics_512KiB_payloads_offload_concurrently", func(t *testing.T) {
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		logEntries := make([]QuarantineEntry, 4)
		for i := range 4 {
			lr := sl.LogRecords().AppendEmpty()
			lr.Body().SetStr(fmt.Sprintf("log-%d-", i) + strings.Repeat("b", payloadSize))
			logEntries[i] = QuarantineEntry{Rejection: Rejection{Index: i, Reason: ReasonMissingTimestamp}}
		}

		logFn, logMax, logCalls, logSerialErr := makeConcurrentOffloadFn(t, true)
		logOpts := testOpts()
		logOpts.MaxQuarantinePayloadBytes = inlineLimit
		logOpts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: poolLimit, minBytes: minOffload, maxBytes: maxObject}
		logOpts.QuarantinePayloadOffloader = logFn
		logRows := LogQuarantineRows(ld, logEntries, logOpts)
		if msg := logSerialErr.Load(); msg != nil {
			t.Fatal(*msg)
		}
		if len(logRows) != 4 {
			t.Fatalf("LogQuarantineRows len = %d, want 4", len(logRows))
		}
		if got := logCalls.Load(); got != 4 {
			t.Fatalf("logs offload calls = %d, want 4", got)
		}
		if got := logMax.Load(); got < 2 || got > poolLimit {
			t.Fatalf("logs maxInFlight = %d, want in [2, %d]", got, poolLimit)
		}
		for i, r := range logRows {
			if _, ok := r["payload_ref"].(Row); !ok {
				t.Fatalf("logRows[%d] missing payload_ref: %#v", i, r)
			}
		}

		md := pmetric.NewMetrics()
		sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
		m := sm.Metrics().AppendEmpty()
		m.SetName("quarantine.metric")
		g := m.SetEmptyGauge()
		metEntries := make([]QuarantineEntry, 4)
		for i := range 4 {
			dp := g.DataPoints().AppendEmpty()
			dp.SetDoubleValue(float64(i))
			dp.Attributes().PutStr("blob", fmt.Sprintf("met-%d-", i)+strings.Repeat("c", payloadSize))
			metEntries[i] = QuarantineEntry{Rejection: Rejection{Index: i, Reason: ReasonMissingTimestamp}}
		}

		metFn, metMax, metCalls, metSerialErr := makeConcurrentOffloadFn(t, true)
		metOpts := testOpts()
		metOpts.MaxQuarantinePayloadBytes = inlineLimit
		metOpts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: poolLimit, minBytes: minOffload, maxBytes: maxObject}
		metOpts.QuarantinePayloadOffloader = metFn
		metRows := MetricQuarantineRows(md, metEntries, metOpts)
		if msg := metSerialErr.Load(); msg != nil {
			t.Fatal(*msg)
		}
		if len(metRows) != 4 {
			t.Fatalf("MetricQuarantineRows len = %d, want 4", len(metRows))
		}
		if got := metCalls.Load(); got != 4 {
			t.Fatalf("metrics offload calls = %d, want 4", got)
		}
		if got := metMax.Load(); got < 2 || got > poolLimit {
			t.Fatalf("metrics maxInFlight = %d, want in [2, %d]", got, poolLimit)
		}
		for i, r := range metRows {
			if _, ok := r["payload_ref"].(Row); !ok {
				t.Fatalf("metRows[%d] missing payload_ref: %#v", i, r)
			}
		}
	})

	t.Run("batch_upload_cache_attached_only_when_multiple_deferred_uploads_exist", func(t *testing.T) {
		buildMixedTraces := func(numBig int) (ptrace.Traces, []QuarantineEntry) {
			td := ptrace.NewTraces()
			ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
			var entries []QuarantineEntry
			sp0 := ss.Spans().AppendEmpty()
			sp0.SetName("small-span")
			sp0.Attributes().PutStr("k", "tiny")
			entries = append(entries, QuarantineEntry{Rejection: Rejection{Index: 0, Reason: ReasonMissingTimestamp}})
			for i := range numBig {
				sp := ss.Spans().AppendEmpty()
				sp.SetName(fmt.Sprintf("big-span-%d", i))
				sp.Attributes().PutStr("blob", fmt.Sprintf("b-%d-", i)+strings.Repeat("z", payloadSize))
				entries = append(entries, QuarantineEntry{Rejection: Rejection{Index: i + 1, Reason: ReasonMissingTimestamp}})
			}
			return td, entries
		}

		singleTD, singleEntries := buildMixedTraces(1)
		var sawCacheSingle atomic.Bool
		singleOpts := testOpts()
		singleOpts.MaxQuarantinePayloadBytes = inlineLimit
		singleOpts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: poolLimit, minBytes: minOffload, maxBytes: maxObject}
		singleOpts.QuarantinePayloadOffloader = func(ctx context.Context, _ string, payload []byte) ObjectRef {
			if len(payload) >= minOffload && BatchUploadCacheFromContext(ctx) != nil {
				sawCacheSingle.Store(true)
			}
			if len(payload) < minOffload {
				return ObjectRef{}
			}
			return ObjectRef{URI: "gs://bucket/q/single.json", Version: "1"}
		}
		if rows := SpanQuarantineRows(singleTD, singleEntries, singleOpts); len(rows) != 2 {
			t.Fatalf("single deferred SpanQuarantineRows len = %d, want 2", len(rows))
		}
		if sawCacheSingle.Load() {
			t.Fatal("single deferred quarantine upload unexpectedly received a BatchUploadCache")
		}

		multiTD, multiEntries := buildMixedTraces(2)
		var sawCacheMulti atomic.Int32
		multiOpts := testOpts()
		multiOpts.MaxQuarantinePayloadBytes = inlineLimit
		multiOpts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: poolLimit, minBytes: minOffload, maxBytes: maxObject}
		multiOpts.QuarantinePayloadOffloader = func(ctx context.Context, _ string, payload []byte) ObjectRef {
			if len(payload) >= minOffload && BatchUploadCacheFromContext(ctx) != nil {
				sawCacheMulti.Add(1)
			}
			if len(payload) < minOffload {
				return ObjectRef{}
			}
			return ObjectRef{URI: "gs://bucket/q/multi.json", Version: "1"}
		}
		if rows := SpanQuarantineRows(multiTD, multiEntries, multiOpts); len(rows) != 3 {
			t.Fatalf("multi deferred SpanQuarantineRows len = %d, want 3", len(rows))
		}
		if got := sawCacheMulti.Load(); got != 2 {
			t.Fatalf("multi deferred uploads with BatchUploadCache = %d, want 2", got)
		}
	})

	t.Run("mixed_batch_conc1_vs_conc3_parity_failure_fallback_and_max_bound", func(t *testing.T) {
		const (
			subMin    = 2048
			subMax    = 8192
			subInline = 6144
		)
		buildBatch := func() (ptrace.Traces, []QuarantineEntry) {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", "mixed-svc")
			ss := rs.ScopeSpans().AppendEmpty()
			specs := []struct {
				name string
				val  string
			}{
				{name: "0-below-min", val: "tiny"},
				{name: "1-mid-ok", val: "ok-1-" + strings.Repeat("A", 3000)},
				{name: "2-mid-fail", val: "fail-2-" + strings.Repeat("B", 3000)},
				{name: "3-above-max", val: "overmax-3-" + strings.Repeat("C", subMax+1024)},
				{name: "4-above-inline-within-max", val: "bigok-4-" + strings.Repeat("D", 7000)},
			}
			entries := make([]QuarantineEntry, len(specs))
			for i, s := range specs {
				sp := ss.Spans().AppendEmpty()
				sp.SetName(s.name)
				sp.Attributes().PutStr("marker", s.val)
				entries[i] = QuarantineEntry{
					Rejection: Rejection{Index: i, Reason: ReasonMissingTimestamp, FieldPath: "end_time"},
					Detail:    "entry-" + s.name,
				}
			}
			return td, entries
		}

		runWithConc := func(conc int) ([]Row, int32) {
			td, entries := buildBatch()
			var maxAboveMaxInFlight atomic.Int32
			var inFlight atomic.Int32
			opts := testOpts()
			opts.MaxQuarantinePayloadBytes = subInline
			opts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: conc, minBytes: subMin, maxBytes: subMax}
			opts.QuarantinePayloadOffloader = func(_ context.Context, signal string, payload []byte) ObjectRef {
				cur := inFlight.Add(1)
				defer inFlight.Add(-1)
				s := string(payload)
				if len(payload) > subMax {
					for {
						prev := maxAboveMaxInFlight.Load()
						if cur <= prev || maxAboveMaxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					return ObjectRef{}
				}
				if len(payload) < subMin || strings.Contains(s, "fail-2-") {
					return ObjectRef{}
				}
				switch {
				case strings.Contains(s, "ok-1-"):
					return ObjectRef{URI: "gs://bucket/q/" + signal + "/ok-1.json", Version: "1"}
				case strings.Contains(s, "bigok-4-"):
					return ObjectRef{URI: "gs://bucket/q/" + signal + "/bigok-4.json", Version: "4"}
				default:
					return ObjectRef{}
				}
			}
			return SpanQuarantineRows(td, entries, opts), maxAboveMaxInFlight.Load()
		}

		rows1, _ := runWithConc(1)
		rows3, aboveMaxConc := runWithConc(3)
		if len(rows1) != 5 || len(rows3) != 5 {
			t.Fatalf("row counts = (%d, %d), want (5, 5)", len(rows1), len(rows3))
		}
		if aboveMaxConc != 1 {
			t.Errorf("above-maxBytes maxInFlight = %d, want 1 (must stay inline without deferral)", aboveMaxConc)
		}
		if !reflect.DeepEqual(rows1, rows3) {
			t.Fatalf("conc=1 and conc=3 quarantine rows diverged:\nconc=1: %#v\nconc=3: %#v", rows1, rows3)
		}
		// Verify per-slot outcomes and ordering.
		if _, ok := rows3[0]["raw_payload"].(string); !ok || rows3[0]["payload_ref"] != nil {
			t.Errorf("row[0] (below min) expected inline raw_payload without payload_ref: %#v", rows3[0])
		}
		if ref, ok := rows3[1]["payload_ref"].(Row); !ok || ref["uri"] != "gs://bucket/q/spans/ok-1.json" {
			t.Errorf("row[1] (mid ok) payload_ref = %#v, want ok-1.json", rows3[1]["payload_ref"])
		}
		if raw, ok := rows3[2]["raw_payload"].(string); !ok || !strings.Contains(raw, "fail-2-") || rows3[2]["payload_ref"] != nil {
			t.Errorf("row[2] (mid upload failure) expected inline raw_payload fallback: %#v", rows3[2])
		}
		if rows3[2]["error_message"] != rows1[2]["error_message"] {
			t.Errorf("row[2] error_message = %v, want %v", rows3[2]["error_message"], rows1[2]["error_message"])
		}
		if raw, ok := rows3[3]["raw_payload"].(string); !ok || rows3[3]["payload_ref"] != nil || !strings.Contains(rows3[3]["error_message"].(string), "raw_payload truncated") {
			t.Errorf("row[3] (above maxBytes) expected truncated inline raw_payload without payload_ref: raw=%d err=%v", len(raw), rows3[3]["error_message"])
		}
		if ref, ok := rows3[4]["payload_ref"].(Row); !ok || ref["uri"] != "gs://bucket/q/spans/bigok-4.json" {
			t.Errorf("row[4] (above inline within max) payload_ref = %#v, want bigok-4.json", rows3[4]["payload_ref"])
		}
	})

	t.Run("skips_bounds_lookup_when_conc_le_1", func(t *testing.T) {
		var boundsCalls atomic.Int32
		spy := &spyBoundsTestOffloader{
			boundedConcurrentTestOffloader: boundedConcurrentTestOffloader{conc: 3, minBytes: 1024, maxBytes: 8192},
			onBounds:                       func() { boundsCalls.Add(1) },
		}

		td := ptrace.NewTraces()
		ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
		for i := range 2 {
			sp := ss.Spans().AppendEmpty()
			sp.SetName(fmt.Sprintf("sp-%d", i))
			sp.Attributes().PutStr("k", strings.Repeat("x", 2048))
		}

		// Metadata-only skips QuarantineOffloadBounds.
		metaOpts := testOpts()
		metaOpts.QuarantineMetadataOnly = true
		metaOpts.PayloadOffloader = spy
		metaOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef { return ObjectRef{} }
		_ = SpanQuarantineRows(td, []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonMissingTimestamp}},
			{Rejection: Rejection{Index: 1, Reason: ReasonMissingTimestamp}},
		}, metaOpts)
		if got := boundsCalls.Load(); got != 0 {
			t.Fatalf("metadata-only QuarantineOffloadBounds calls = %d, want 0", got)
		}

		// Single-entry batch skips QuarantineOffloadBounds.
		singleOpts := testOpts()
		singleOpts.PayloadOffloader = spy
		singleOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef { return ObjectRef{} }
		_ = SpanQuarantineRows(td, []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonMissingTimestamp}},
		}, singleOpts)
		if got := boundsCalls.Load(); got != 0 {
			t.Fatalf("single-entry QuarantineOffloadBounds calls = %d, want 0", got)
		}

		// conc == 1 offloader skips QuarantineOffloadBounds.
		serialSpy := &spyBoundsTestOffloader{
			boundedConcurrentTestOffloader: boundedConcurrentTestOffloader{conc: 1, minBytes: 1024, maxBytes: 8192},
			onBounds:                       func() { boundsCalls.Add(1) },
		}
		serialOpts := testOpts()
		serialOpts.PayloadOffloader = serialSpy
		serialOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef { return ObjectRef{} }
		_ = SpanQuarantineRows(td, []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonMissingTimestamp}},
			{Rejection: Rejection{Index: 1, Reason: ReasonMissingTimestamp}},
		}, serialOpts)
		if got := boundsCalls.Load(); got != 0 {
			t.Fatalf("conc=1 QuarantineOffloadBounds calls = %d, want 0", got)
		}

		// Multi-entry conc > 1 queries QuarantineOffloadBounds once.
		multiOpts := testOpts()
		multiOpts.PayloadOffloader = spy
		multiOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef { return ObjectRef{} }
		_ = SpanQuarantineRows(td, []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonMissingTimestamp}},
			{Rejection: Rejection{Index: 1, Reason: ReasonMissingTimestamp}},
		}, multiOpts)
		if got := boundsCalls.Load(); got != 1 {
			t.Fatalf("multi-entry conc>1 QuarantineOffloadBounds calls = %d, want 1", got)
		}
	})

	t.Run("inverted_bounds_falls_back_to_inline_limit", func(t *testing.T) {
		inverted := &boundedConcurrentTestOffloader{conc: 3, minBytes: 4096, maxBytes: 1024}
		if minB, maxB, ok := quarantineOffloadBounds(inverted); ok || minB != 0 || maxB != 0 {
			t.Fatalf("quarantineOffloadBounds(inverted) = (%d, %d, %v), want (0, 0, false)", minB, maxB, ok)
		}
		unbounded := &boundedConcurrentTestOffloader{conc: 3, minBytes: 4096, maxBytes: 0}
		if minB, maxB, ok := quarantineOffloadBounds(unbounded); !ok || minB != 4096 || maxB != 0 {
			t.Fatalf("quarantineOffloadBounds(unbounded) = (%d, %d, %v), want (4096, 0, true)", minB, maxB, ok)
		}
	})

	t.Run("budget_cancel_preserves_already_uploaded_and_inline_slots_after_unstarted_slot", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), transformTestWaitTimeout)
		defer cancel()

		td := ptrace.NewTraces()
		ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
		// With conc=2 and 3 deferred slots (0, 1, 2) followed by inline slot 3:
		// workers pick slots 0 and 1, slot 1 finishes and cancels ctx while
		// slot 0 is blocked, leaving slot 2 never started (!hasPreOffload).
		// Both slot 1 (uploaded) and slot 3 (inline, after unstarted slot 2)
		// must be preserved.
		sp0 := ss.Spans().AppendEmpty()
		sp0.SetName("slot-0-stuck")
		sp0.Attributes().PutStr("blob", "slot-0-"+strings.Repeat("0", 2048))

		sp1 := ss.Spans().AppendEmpty()
		sp1.SetName("slot-1-uploaded")
		sp1.Attributes().PutStr("blob", "slot-1-"+strings.Repeat("1", 2048))

		sp2 := ss.Spans().AppendEmpty()
		sp2.SetName("slot-2-unstarted")
		sp2.Attributes().PutStr("blob", "slot-2-"+strings.Repeat("2", 2048))

		sp3 := ss.Spans().AppendEmpty()
		sp3.SetName("slot-3-inline")
		sp3.Attributes().PutStr("k", "tiny")

		slot0Started := make(chan struct{})
		var slot0Once sync.Once
		var slot2Calls atomic.Int32
		opts := testOpts()
		opts.Context = ctx
		opts.MaxQuarantinePayloadBytes = 64 * 1024
		opts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: 2, minBytes: 1024, maxBytes: 64 * 1024}
		opts.QuarantinePayloadOffloader = func(callCtx context.Context, _ string, payload []byte) ObjectRef {
			s := string(payload)
			if strings.Contains(s, "slot-0-") {
				slot0Once.Do(func() { close(slot0Started) })
				<-callCtx.Done()
				return ObjectRef{}
			}
			if strings.Contains(s, "slot-1-") {
				waitBarrierSignal(callCtx, slot0Started, 2*time.Second)
				cancel()
				return ObjectRef{URI: "gs://bucket/q/slot-1.json", Version: "v1"}
			}
			if strings.Contains(s, "slot-2-") {
				slot2Calls.Add(1)
				return ObjectRef{}
			}
			return ObjectRef{}
		}

		entries := []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonMissingTimestamp}, Detail: "slot-0"},
			{Rejection: Rejection{Index: 1, Reason: ReasonMissingTimestamp}, Detail: "slot-1"},
			{Rejection: Rejection{Index: 2, Reason: ReasonMissingTimestamp}, Detail: "slot-2"},
			{Rejection: Rejection{Index: 3, Reason: ReasonMissingTimestamp}, Detail: "slot-3"},
		}
		rows := SpanQuarantineRows(td, entries, opts)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("slot 1 never canceled ctx within %v while slot 0 was blocked; offloads may have run serially", transformTestWaitTimeout)
		}
		if slot2Calls.Load() != 0 {
			t.Fatalf("slot-2 offload calls = %d, want 0 (unstarted after cancel)", slot2Calls.Load())
		}
		if len(rows) != 2 {
			t.Fatalf("len(rows) = %d, want 2 (already-uploaded slot 1 and inline slot 3 preserved past unstarted slot 2): %#v", len(rows), rows)
		}
		ref1, ok := rows[0]["payload_ref"].(Row)
		if !ok || ref1["uri"] != "gs://bucket/q/slot-1.json" {
			t.Errorf("rows[0] = %#v, want preserved slot-1 payload_ref", rows[0])
		}
		raw3, ok := rows[1]["raw_payload"].(string)
		if !ok || !strings.Contains(raw3, "slot-3-inline") {
			t.Errorf("rows[1] = %#v, want preserved slot-3 inline raw_payload", rows[1])
		}
	})
}

type spyBoundsTestOffloader struct {
	boundedConcurrentTestOffloader
	onBounds func()
}

func (s *spyBoundsTestOffloader) QuarantineOffloadBounds() (int, int) {
	if s.onBounds != nil {
		s.onBounds()
	}
	return s.boundedConcurrentTestOffloader.QuarantineOffloadBounds()
}

func TestBatchUploadCacheCreatorDeadlineBounding(t *testing.T) {
	t.Run("leader_bounded_by_cache_creator_deadline", func(t *testing.T) {
		batchCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		var leaderStarted atomic.Bool
		leaderDrained := false
		leaderDone := make(chan error, 1)
		defer func() {
			if leaderStarted.Load() && !leaderDrained {
				drainTransformValue(t, leaderDone, "leader upload exit")
			}
		}()
		defer cancel()
		cachedCtx := WithBatchUploadCache(batchCtx)
		cache := BatchUploadCacheFromContext(cachedCtx)

		start := time.Now()
		_, _, err := cache.DoMeta(cachedCtx, "k-batch", func(leaderCtx context.Context) (BatchUploadResult, error) {
			leaderStarted.Store(true)
			<-leaderCtx.Done()
			leaderDone <- leaderCtx.Err()
			return BatchUploadResult{}, leaderCtx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DoMeta() error = %v, want context.DeadlineExceeded", err)
		}
		lerr := awaitTransformValueTimeout(t, leaderDone, time.Second, "leader goroutine to stop at cache creator's 50ms deadline")
		leaderDrained = true
		if !errors.Is(lerr, context.DeadlineExceeded) {
			t.Fatalf("leader err = %v, want context.DeadlineExceeded", lerr)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("leader took %v, want ~50ms creator deadline", elapsed)
		}
	})

	t.Run("shared_cache_creator_longer_deadline_decouples_waiter1_tight_deadline", func(t *testing.T) {
		outerCtx, outerCancel := context.WithTimeout(context.Background(), 2*time.Second)
		sharedCtx := WithBatchUploadCache(outerCtx)
		cache := BatchUploadCacheFromContext(sharedCtx)

		started := make(chan struct{})
		release := make(chan struct{})
		var startedOnce sync.Once
		unblock := sync.OnceFunc(func() { close(release) })
		fn := func(leaderCtx context.Context) (BatchUploadResult, error) {
			startedOnce.Do(func() { close(started) })
			select {
			case <-release:
				return BatchUploadResult{Version: "v-shared"}, nil
			case <-leaderCtx.Done():
				return BatchUploadResult{}, leaderCtx.Err()
			}
		}

		type waiter2Outcome struct {
			res BatchUploadResult
			err error
		}
		errCh1 := make(chan error, 1)
		done2 := make(chan waiter2Outcome, 1)
		err1Drained := false
		done2Started := false
		done2Drained := false
		defer func() {
			deadline := time.Now().Add(transformTestWaitTimeout)
			if done2Started && !done2Drained {
				drainTransformValueUntil(t, done2, deadline, "waiter2 DoMeta exit")
			}
			if !err1Drained {
				drainTransformValueUntil(t, errCh1, deadline, "waiter1 DoMeta exit")
			}
		}()
		defer outerCancel()
		defer unblock()

		waiter1Ctx, cancel1 := context.WithTimeout(sharedCtx, 40*time.Millisecond)
		defer cancel1()
		go func() {
			_, _, err := cache.DoMeta(waiter1Ctx, "k-shared", fn)
			errCh1 <- err
		}()
		awaitTransformSignal(t, started, "shared cache leader upload start")

		done2Started = true
		go func() {
			res, shared, err := cache.DoMeta(sharedCtx, "k-shared", fn)
			if err == nil && !shared {
				err = errors.New("waiter2 expected shared=true")
			}
			done2 <- waiter2Outcome{res: res, err: err}
		}()

		err1 := awaitTransformValue(t, errCh1, "waiter1 DoMeta result")
		err1Drained = true
		if !errors.Is(err1, context.DeadlineExceeded) {
			t.Fatalf("waiter1 error = %v, want context.DeadlineExceeded", err1)
		}
		unblock()
		out2 := awaitTransformValue(t, done2, "waiter2 DoMeta result")
		done2Drained = true
		if out2.err != nil {
			t.Fatalf("waiter2 error = %v, want nil", out2.err)
		}
		if out2.res.Version != "v-shared" {
			t.Fatalf("waiter2 version = %q, want v-shared", out2.res.Version)
		}
	})

	t.Run("leader_canceled_by_cache_creator_explicit_cancel", func(t *testing.T) {
		creatorCtx, creatorCancel := context.WithCancel(context.Background())
		cachedCtx, release := WithScopedBatchUploadCache(creatorCtx)
		cache := BatchUploadCacheFromContext(cachedCtx)

		started := make(chan struct{})
		var startedOnce sync.Once
		var leaderStarted atomic.Bool
		leaderDone := make(chan error, 1)
		callErr := make(chan error, 1)
		callErrDrained := false
		leaderDrained := false
		defer release()
		defer func() {
			deadline := time.Now().Add(transformTestWaitTimeout)
			if !callErrDrained {
				drainTransformValueUntil(t, callErr, deadline, "DoMeta exit")
			}
			if leaderStarted.Load() && !leaderDrained {
				drainTransformValueUntil(t, leaderDone, deadline, "leader upload exit")
			}
		}()
		defer creatorCancel()

		go func() {
			_, _, err := cache.DoMeta(cachedCtx, "k-cancel", func(leaderCtx context.Context) (BatchUploadResult, error) {
				leaderStarted.Store(true)
				startedOnce.Do(func() { close(started) })
				<-leaderCtx.Done()
				leaderDone <- leaderCtx.Err()
				return BatchUploadResult{}, leaderCtx.Err()
			})
			callErr <- err
		}()

		awaitTransformSignalTimeout(t, started, time.Second, "leader upload to start")
		creatorCancel()

		err := awaitTransformValueTimeout(t, callErr, time.Second, "DoMeta to return after creator cancel")
		callErrDrained = true
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DoMeta() error = %v, want context.Canceled", err)
		}
		lerr := awaitTransformValueTimeout(t, leaderDone, time.Second, "leader goroutine to stop on creator explicit cancel")
		leaderDrained = true
		if !errors.Is(lerr, context.Canceled) {
			t.Fatalf("leader err = %v, want context.Canceled", lerr)
		}
	})

	t.Run("release_while_leader_in_flight_still_honors_creator_cancel", func(t *testing.T) {
		creatorCtx, creatorCancel := context.WithCancel(context.Background())
		cachedCtx, release := WithScopedBatchUploadCache(creatorCtx)
		releaseOnce := sync.OnceFunc(release)
		cache := BatchUploadCacheFromContext(cachedCtx)

		waiterCtx, waiterCancel := context.WithCancel(cachedCtx)
		started := make(chan struct{})
		startedOnce := sync.OnceFunc(func() { close(started) })
		var leaderStarted atomic.Bool
		leaderDone := make(chan error, 1)
		waiterErr := make(chan error, 1)
		waiterDrained := false
		leaderDrained := false
		defer releaseOnce()
		defer func() {
			deadline := time.Now().Add(transformTestWaitTimeout)
			if !waiterDrained {
				drainTransformValueUntil(t, waiterErr, deadline, "waiter DoMeta exit")
			}
			if leaderStarted.Load() && !leaderDrained {
				drainTransformValueUntil(t, leaderDone, deadline, "leader upload exit")
			}
		}()
		defer creatorCancel()
		defer waiterCancel()

		go func() {
			_, _, err := cache.DoMeta(waiterCtx, "k-release-cancel", func(leaderCtx context.Context) (BatchUploadResult, error) {
				leaderStarted.Store(true)
				startedOnce()
				<-leaderCtx.Done()
				leaderDone <- leaderCtx.Err()
				return BatchUploadResult{}, leaderCtx.Err()
			})
			waiterErr <- err
		}()
		awaitTransformSignal(t, started, "leader upload start")
		waiterCancel()
		err := awaitTransformValue(t, waiterErr, "waiter DoMeta result")
		waiterDrained = true
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error = %v, want context.Canceled", err)
		}
		// Calling release while a leader is still active must keep creator
		// cancellation wired until that leader exits.
		releaseOnce()
		creatorCancel()
		lerr := awaitTransformValueTimeout(t, leaderDone, time.Second, "leader to stop when creator canceled after release")
		leaderDrained = true
		if !errors.Is(lerr, context.Canceled) {
			t.Fatalf("leader err = %v, want context.Canceled", lerr)
		}
	})

	t.Run("concurrent_creator_cancel_and_cache_creation_race_free", func(t *testing.T) {
		for range 200 {
			parentCtx, cancel := context.WithCancel(context.Background())
			cancelDone := make(chan struct{})
			go func() {
				defer close(cancelDone)
				cancel()
			}()
			cachedCtx, release := WithScopedBatchUploadCache(parentCtx)
			awaitTransformSignal(t, cancelDone, "concurrent creator cancel")
			cache := BatchUploadCacheFromContext(cachedCtx)
			if cache == nil {
				release()
				t.Fatal("BatchUploadCacheFromContext returned nil")
			}
			_, _, _ = cache.DoMeta(cachedCtx, "k-race", func(leaderCtx context.Context) (BatchUploadResult, error) {
				if err := leaderCtx.Err(); err != nil {
					return BatchUploadResult{}, err
				}
				return BatchUploadResult{Version: "ok"}, nil
			})
			release()
		}
	})
}

// deadlineStepContext simulates a context whose deadline expires after a fixed
// number of Deadline() checks while Err() remains nil (matching Go's
// time.AfterFunc timer-goroutine scheduling lag under GOMAXPROCS=1).
type deadlineStepContext struct {
	context.Context
	remainingLive atomic.Int32
}

func newDeadlineStepContext(liveChecks int32) *deadlineStepContext {
	c := &deadlineStepContext{Context: context.Background()}
	c.remainingLive.Store(liveChecks)
	return c
}

func (c *deadlineStepContext) Deadline() (time.Time, bool) {
	if c.remainingLive.Add(-1) >= 0 {
		return time.Now().Add(time.Hour), true
	}
	return time.Now().Add(-time.Second), true
}

func (c *deadlineStepContext) Err() error { return nil }

// countingDeadlineContext counts Deadline() checks while remaining live,
// allowing tests to calibrate the exact check immediately preceding
// QuarantinePayloadOffloader without hardcoding step numbers.
type countingDeadlineContext struct {
	context.Context
	checks atomic.Int32
}

func (c *countingDeadlineContext) Deadline() (time.Time, bool) {
	c.checks.Add(1)
	return time.Now().Add(time.Hour), true
}

func (c *countingDeadlineContext) Err() error { return nil }

// calibrateOffloadGateLiveChecks runs build once with a live counting context
// to determine how many Deadline() checks occur before QuarantinePayloadOffloader
// is invoked, returning liveChecks = checksAtOffload - 1 so expiring on the
// next check hits the offload gate deterministically regardless of upstream
// check additions or removals.
func calibrateOffloadGateLiveChecks(t *testing.T, build func(opts Options) []Row) int32 {
	t.Helper()
	probeCtx := &countingDeadlineContext{Context: context.Background()}
	var checksAtOffload atomic.Int32
	var calls atomic.Int32
	probeOpts := quarantineOpts()
	probeOpts.Context = probeCtx
	probeOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
		calls.Add(1)
		checksAtOffload.CompareAndSwap(0, probeCtx.checks.Load())
		return ObjectRef{URI: "gs://bucket/probe"}
	}
	_ = build(probeOpts)
	if calls.Load() != 1 || checksAtOffload.Load() < 1 {
		t.Fatalf("calibration probe: calls=%d checksAtOffload=%d, want 1 and >=1", calls.Load(), checksAtOffload.Load())
	}
	return checksAtOffload.Load() - 1
}

func TestQuarantineRowPopulatesRequiredErrorMessageOnContextExpiry(t *testing.T) {
	t.Run("direct_row_early_return_on_expired_context", func(t *testing.T) {
		var offloadCalls atomic.Int32
		opts := quarantineOpts()
		opts.Context = newDeadlineStepContext(0)
		opts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
			offloadCalls.Add(1)
			return ObjectRef{URI: "gs://bucket/obj"}
		}
		rec := quarantinedRecord{
			signal:  schema.SignalSpans,
			service: "checkout",
			traceID: "0102030405060708090a0b0c0d0e0f10",
			spanID:  "0102030405060708",
			payload: []byte(`{"resourceSpans":[]}`),
		}
		entry := QuarantineEntry{
			Rejection: Rejection{Index: 0, Reason: ReasonInvalidID, FieldPath: "trace_id"},
			Detail:    "empty trace_id",
		}
		row := rec.row(entry, fixedNow.UnixMicro(), opts)
		if offloadCalls.Load() != 0 {
			t.Fatalf("QuarantinePayloadOffloader calls = %d, want 0 after context expiry", offloadCalls.Load())
		}
		msg, ok := row["error_message"].(string)
		if !ok || msg == "" {
			t.Fatalf("row[\"error_message\"] = %#v, want non-empty string for REQUIRED column", row["error_message"])
		}
		if want := "invalid_id: trace_id: empty trace_id"; msg != want {
			t.Fatalf("row[\"error_message\"] = %q, want %q", msg, want)
		}
		if _, hasRef := row["payload_ref"]; hasRef {
			t.Fatalf("row[\"payload_ref\"] = %#v, want omitted after context expiry", row["payload_ref"])
		}
		if raw, ok := row["raw_payload"].(string); !ok || raw != `{"resourceSpans":[]}` {
			t.Fatalf("row[\"raw_payload\"] = %#v, want inline payload fallback", row["raw_payload"])
		}
	})

	t.Run("oversize_payload_falling_through_on_expired_context_is_bounded_inline", func(t *testing.T) {
		var offloadCalls atomic.Int32
		opts := quarantineOpts()
		opts.MaxRowBytes = 2048
		opts.Context = newDeadlineStepContext(0)
		opts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
			offloadCalls.Add(1)
			return ObjectRef{URI: "gs://bucket/obj"}
		}
		rec := quarantinedRecord{
			signal:  schema.SignalSpans,
			service: "checkout",
			payload: []byte(`{"resourceSpans":[{"blob":"` + strings.Repeat("Z", 4096) + `"}]}`),
		}
		row := rec.row(QuarantineEntry{
			Rejection: Rejection{Index: 0, Reason: ReasonRowError},
			Detail:    "row error",
		}, fixedNow.UnixMicro(), opts)
		if offloadCalls.Load() != 0 {
			t.Fatalf("QuarantinePayloadOffloader calls = %d, want 0", offloadCalls.Load())
		}
		if _, hasRef := row["payload_ref"]; hasRef {
			t.Fatalf("unexpected payload_ref on expired context: %#v", row["payload_ref"])
		}
		raw, _ := row["raw_payload"].(string)
		if raw == "" || len(raw) > opts.MaxRowBytes {
			t.Fatalf("len(raw_payload) = %d, want non-empty bounded <= %d", len(raw), opts.MaxRowBytes)
		}
		msg, _ := row["error_message"].(string)
		if !strings.Contains(msg, "raw_payload truncated") {
			t.Fatalf("error_message = %q, want truncation note on bounded inline fallback", msg)
		}
	})

	t.Run("span_and_log_builders_expire_just_before_offload", func(t *testing.T) {
		td, span := newTraces()
		span.SetTraceID(pcommon.NewTraceIDEmpty())
		spanEntries := []QuarantineEntry{{
			Rejection: Rejection{Index: 0, Reason: ReasonInvalidID, FieldPath: "trace_id"},
		}}
		spanLiveChecks := calibrateOffloadGateLiveChecks(t, func(opts Options) []Row {
			return SpanQuarantineRows(td, spanEntries, opts)
		})
		var spanOffloads atomic.Int32
		sOpts := quarantineOpts()
		sOpts.Context = newDeadlineStepContext(spanLiveChecks)
		sOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
			spanOffloads.Add(1)
			return ObjectRef{URI: "gs://bucket/span"}
		}
		sRows := SpanQuarantineRows(td, spanEntries, sOpts)
		if len(sRows) != 1 {
			t.Fatalf("len(SpanQuarantineRows) = %d, want 1", len(sRows))
		}
		if spanOffloads.Load() != 0 {
			t.Fatalf("span QuarantinePayloadOffloader calls = %d, want 0", spanOffloads.Load())
		}
		if msg, ok := sRows[0]["error_message"].(string); !ok || msg == "" {
			t.Fatalf("span quarantine row missing REQUIRED error_message: %#v", sRows[0]["error_message"])
		}
		if raw, ok := sRows[0]["raw_payload"].(string); !ok || raw == "" {
			t.Fatalf("span quarantine row missing inline raw_payload fallback: %#v", sRows[0]["raw_payload"])
		}

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("quarantined log")
		logEntries := []QuarantineEntry{{
			Rejection: Rejection{Index: 0, Reason: ReasonRowError},
			Detail:    "schema drift",
		}}
		logLiveChecks := calibrateOffloadGateLiveChecks(t, func(opts Options) []Row {
			return LogQuarantineRows(ld, logEntries, opts)
		})
		var logOffloads atomic.Int32
		lOpts := quarantineOpts()
		lOpts.Context = newDeadlineStepContext(logLiveChecks)
		lOpts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
			logOffloads.Add(1)
			return ObjectRef{URI: "gs://bucket/log"}
		}
		lRows := LogQuarantineRows(ld, logEntries, lOpts)
		if len(lRows) != 1 {
			t.Fatalf("len(LogQuarantineRows) = %d, want 1", len(lRows))
		}
		if logOffloads.Load() != 0 {
			t.Fatalf("log QuarantinePayloadOffloader calls = %d, want 0", logOffloads.Load())
		}
		if msg, ok := lRows[0]["error_message"].(string); !ok || msg == "" {
			t.Fatalf("log quarantine row missing REQUIRED error_message: %#v", lRows[0]["error_message"])
		}
		if raw, ok := lRows[0]["raw_payload"].(string); !ok || !strings.Contains(raw, "quarantined log") {
			t.Fatalf("log quarantine row missing inline raw_payload fallback: %#v", lRows[0]["raw_payload"])
		}
	})
}

func TestQuarantineRowsSkipsPayloadOffloaderOnPermanentOffloadFailure(t *testing.T) {
	t.Run("single_inline_permanent_offload_entry", func(t *testing.T) {
		td, span := newTraces()
		span.Attributes().PutStr("blob", strings.Repeat("A", 4096))
		var offloadCalls atomic.Int32
		opts := quarantineOpts()
		opts.MaxRowBytes = 2048
		opts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
			offloadCalls.Add(1)
			return ObjectRef{URI: "gs://broken-bucket/should-not-upload"}
		}
		rows := SpanQuarantineRows(td, []QuarantineEntry{{
			Rejection: Rejection{Index: 0, Reason: ReasonOffloadPermanent},
			Detail:    "http_403: GCS HTTP 403: access denied",
		}}, opts)
		if offloadCalls.Load() != 0 {
			t.Fatalf("QuarantinePayloadOffloader calls = %d, want 0 for ReasonOffloadPermanent", offloadCalls.Load())
		}
		if len(rows) != 1 {
			t.Fatalf("len(rows) = %d, want 1", len(rows))
		}
		if rows[0]["error_code"] != "OFFLOAD_PERMANENT" {
			t.Errorf("error_code = %v, want OFFLOAD_PERMANENT", rows[0]["error_code"])
		}
		if _, hasRef := rows[0]["payload_ref"]; hasRef {
			t.Errorf("unexpected payload_ref on ReasonOffloadPermanent row: %v", rows[0]["payload_ref"])
		}
		msg, _ := rows[0]["error_message"].(string)
		if !strings.Contains(msg, "offload_permanent") || !strings.Contains(msg, "raw_payload truncated") {
			t.Errorf("error_message = %q, want offload_permanent and truncation note", msg)
		}
		if raw, _ := rows[0]["raw_payload"].(string); raw == "" || len(raw) > opts.MaxRowBytes {
			t.Errorf("len(raw_payload) = %d, want non-empty and <= %d", len(raw), opts.MaxRowBytes)
		}
	})

	t.Run("multi_entry_oversize_batch_and_mixed_reasons", func(t *testing.T) {
		// 4 records where records 0 and 1 failed with ReasonOffloadPermanent
		// (denied primary create) while records 2 and 3 failed with
		// ReasonRowError (both oversized > inlineLimit, so the concurrent
		// worker pool runs with 2 deferred entries).
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for i := range 4 {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			lr.Body().SetStr(fmt.Sprintf("rec-%d-%s", i, strings.Repeat("B", 4096)))
		}
		var (
			mu                sync.Mutex
			offloadedPayloads []string
			inFlight          atomic.Int32
			maxInFlight       atomic.Int32
			secondEntered     = make(chan struct{})
			barrierOnce       sync.Once
		)
		opts := quarantineOpts()
		opts.MaxRowBytes = 2048 // inlineLimit = 1024 < 4096 payload, and numEntries = 4 -> b.conc > 1
		opts.QuarantinePayloadOffloader = func(ctx context.Context, _ string, payload []byte) ObjectRef {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			if cur >= 2 {
				barrierOnce.Do(func() { close(secondEntered) })
			} else {
				waitBarrierSignal(ctx, secondEntered, 2*time.Second)
			}
			s := string(payload)
			mu.Lock()
			offloadedPayloads = append(offloadedPayloads, s)
			mu.Unlock()
			switch {
			case strings.Contains(s, "rec-2-"):
				return ObjectRef{URI: "gs://healthy-for-rec/rec-2"}
			case strings.Contains(s, "rec-3-"):
				return ObjectRef{URI: "gs://healthy-for-rec/rec-3"}
			default:
				return ObjectRef{URI: "gs://unexpected/obj"}
			}
		}
		entries := []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonOffloadPermanent}, Detail: "http_403: access denied", OffloadErrorClass: "http_403", OffloadErrorOp: "upload"},
			{Rejection: Rejection{Index: 1, Reason: ReasonOffloadPermanent}, Detail: "http_403: access denied", OffloadErrorClass: "http_403", OffloadErrorOp: "upload"},
			{Rejection: Rejection{Index: 2, Reason: ReasonRowError}, Detail: "row error 2"},
			{Rejection: Rejection{Index: 3, Reason: ReasonRowError}, Detail: "row error 3"},
		}
		rows := LogQuarantineRows(ld, entries, opts)
		if len(rows) != 4 {
			t.Fatalf("len(rows) = %d, want 4", len(rows))
		}
		if got := maxInFlight.Load(); got < 2 {
			t.Fatalf("maxInFlight = %d, want >= 2 (mixed batch must exercise concurrent worker pool)", got)
		}
		if len(offloadedPayloads) != 2 {
			t.Fatalf("QuarantinePayloadOffloader called %d times, want 2 calls strictly for rec-2 and rec-3", len(offloadedPayloads))
		}
		for _, p := range offloadedPayloads {
			if strings.Contains(p, "rec-0-") || strings.Contains(p, "rec-1-") {
				t.Fatalf("unexpected offload attempt for ReasonOffloadPermanent record: %.64s", p)
			}
		}
		for i := range 2 {
			if rows[i]["error_code"] != "OFFLOAD_PERMANENT" {
				t.Errorf("rows[%d] error_code = %v, want OFFLOAD_PERMANENT", i, rows[i]["error_code"])
			}
			if _, hasRef := rows[i]["payload_ref"]; hasRef {
				t.Errorf("rows[%d] unexpectedly set payload_ref: %v", i, rows[i]["payload_ref"])
			}
			if msg, _ := rows[i]["error_message"].(string); msg == "" {
				t.Errorf("rows[%d] missing REQUIRED error_message", i)
			}
		}
		if ref2, ok := rows[2]["payload_ref"].(Row); !ok || ref2["uri"] != "gs://healthy-for-rec/rec-2" {
			t.Errorf("rows[2] payload_ref = %#v, want gs://healthy-for-rec/rec-2", rows[2]["payload_ref"])
		}
		if ref3, ok := rows[3]["payload_ref"].(Row); !ok || ref3["uri"] != "gs://healthy-for-rec/rec-3" {
			t.Errorf("rows[3] payload_ref = %#v, want gs://healthy-for-rec/rec-3", rows[3]["payload_ref"])
		}
	})

	t.Run("oversize_conflict_or_metadata_read_allows_bounded_quarantine_offload", func(t *testing.T) {
		cases := []struct {
			name         string
			class        string
			op           string
			payloadBytes int
			wantOffload  bool
		}{
			{name: "oversize_metadata_get_403_offloads", class: "http_403", op: "metadata_get", payloadBytes: 4096, wantOffload: true},
			{name: "inline_metadata_get_403_stays_inline", class: "http_403", op: "metadata_get", payloadBytes: 128, wantOffload: false},
			{name: "oversize_md5_mismatch_offloads", class: "md5_mismatch", op: "upload", payloadBytes: 4096, wantOffload: true},
			{name: "oversize_size_mismatch_offloads", class: "size_mismatch", op: "metadata_get", payloadBytes: 4096, wantOffload: true},
			{name: "oversize_content_type_mismatch_offloads", class: "content_type_mismatch", op: "metadata_get", payloadBytes: 4096, wantOffload: true},
			{name: "inline_md5_mismatch_stays_inline", class: "md5_mismatch", op: "upload", payloadBytes: 128, wantOffload: false},
			{name: "oversize_denied_create_403_skips_offload", class: "http_403", op: "upload", payloadBytes: 4096, wantOffload: false},
			{name: "oversize_unclassified_permanent_skips_offload", class: "", op: "", payloadBytes: 4096, wantOffload: false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				td, span := newTraces()
				span.Attributes().PutStr("blob", strings.Repeat("M", tc.payloadBytes))
				var offloadCalls atomic.Int32
				opts := quarantineOpts()
				opts.MaxRowBytes = 2048 // inlineLimit = 1024
				opts.QuarantinePayloadOffloader = func(context.Context, string, []byte) ObjectRef {
					offloadCalls.Add(1)
					return ObjectRef{URI: "gs://bucket/quarantine/spans/recovered.json", Version: "1"}
				}
				rows := SpanQuarantineRows(td, []QuarantineEntry{{
					Rejection:         Rejection{Index: 0, Reason: ReasonOffloadPermanent},
					Detail:            tc.class + ": synthetic",
					OffloadErrorClass: tc.class,
					OffloadErrorOp:    tc.op,
				}}, opts)
				if len(rows) != 1 {
					t.Fatalf("len(rows) = %d, want 1", len(rows))
				}
				wantCalls := int32(0)
				if tc.wantOffload {
					wantCalls = 1
				}
				if got := offloadCalls.Load(); got != wantCalls {
					t.Fatalf("QuarantinePayloadOffloader calls = %d, want %d", got, wantCalls)
				}
				_, hasRef := rows[0]["payload_ref"]
				if hasRef != tc.wantOffload {
					t.Errorf("has payload_ref = %v, want %v", hasRef, tc.wantOffload)
				}
				if !tc.wantOffload {
					if raw, _ := rows[0]["raw_payload"].(string); raw == "" {
						t.Errorf("expected inline raw_payload when offload skipped")
					}
				}
			})
		}
	})

	t.Run("conflict_in_payloadBudget_to_inlineLimit_window_defers_concurrently", func(t *testing.T) {
		// Construct two records whose marshaled OTLP JSON size sits strictly in
		// (payloadBudget, inlineLimit] so inline storage would truncate even
		// though len(payload) <= inlineLimit. Both records must defer into the
		// concurrent worker pool rather than uploading serially in add().
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "window-service")
		sl := rl.ScopeLogs().AppendEmpty()
		for i := range 2 {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			lr.Body().SetStr(fmt.Sprintf("win-%d-%s", i, strings.Repeat("W", 820)))
		}
		// Measure exact marshaled payload length of record 0.
		one := plog.NewLogs()
		oneRL := one.ResourceLogs().AppendEmpty()
		rl.Resource().CopyTo(oneRL.Resource())
		oneLR := oneRL.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		sl.LogRecords().At(0).CopyTo(oneLR)
		samplePayload, err := (&plog.JSONMarshaler{}).MarshalLogs(one)
		if err != nil {
			t.Fatal(err)
		}
		// Pick MaxRowBytes so inlineLimit = MaxRowBytes - 1024 is >= len(samplePayload),
		// while subtracting error_message (~100B) and string columns puts payloadBudget
		// strictly below len(samplePayload).
		maxRowBytes := len(samplePayload) + quarantineRowOverhead + 40
		detail := "http_403: " + strings.Repeat("d", 120)

		for _, withBounds := range []bool{false, true} {
			name := "unbounded_offloader"
			if withBounds {
				name = "bounded_offloader"
			}
			t.Run(name, func(t *testing.T) {
				var inFlight, maxInFlight atomic.Int32
				secondEntered := make(chan struct{})
				var barrierOnce sync.Once
				opts := quarantineOpts()
				opts.MaxRowBytes = maxRowBytes
				if withBounds {
					opts.PayloadOffloader = &boundedConcurrentTestOffloader{conc: 2, minBytes: 256, maxBytes: 64 * 1024}
				}
				opts.QuarantinePayloadOffloader = func(ctx context.Context, _ string, payload []byte) ObjectRef {
					cur := inFlight.Add(1)
					for {
						prev := maxInFlight.Load()
						if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					defer inFlight.Add(-1)
					if cur >= 2 {
						barrierOnce.Do(func() { close(secondEntered) })
					} else {
						waitBarrierSignal(ctx, secondEntered, 2*time.Second)
					}
					return ObjectRef{URI: fmt.Sprintf("gs://bucket/q/window-%d.json", len(payload)), Version: "1"}
				}
				entries := []QuarantineEntry{
					{Rejection: Rejection{Index: 0, Reason: ReasonOffloadPermanent}, Detail: detail, OffloadErrorClass: "http_403", OffloadErrorOp: "metadata_get"},
					{Rejection: Rejection{Index: 1, Reason: ReasonOffloadPermanent}, Detail: detail, OffloadErrorClass: "http_403", OffloadErrorOp: "metadata_get"},
				}
				rows := LogQuarantineRows(ld, entries, opts)
				if len(rows) != 2 {
					t.Fatalf("len(rows) = %d, want 2", len(rows))
				}
				if got := maxInFlight.Load(); got < 2 {
					t.Fatalf("maxInFlight = %d, want >= 2 (payload in (payloadBudget, inlineLimit] must defer concurrently)", got)
				}
				for i, r := range rows {
					if _, ok := r["payload_ref"].(Row); !ok {
						t.Errorf("rows[%d] missing payload_ref: %#v", i, r)
					}
				}
			})
		}
	})

	t.Run("bounded_offloader_within_inline_limit_still_skips_permanent_offload_failure", func(t *testing.T) {
		// Regression for #308 + #317 interaction: when PayloadOffloader exposes
		// QuarantineOffloadBounds covering payloads below inlineLimit, eligible
		// entries defer to the concurrent worker pool while ReasonOffloadPermanent
		// entries must still bypass both deferred and inline offloading.
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for i := range 3 {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			lr.Body().SetStr(fmt.Sprintf("bounded-%d-%s", i, strings.Repeat("C", 1024)))
		}
		var offloadedPayloads []string
		var mu sync.Mutex
		opts := quarantineOpts()
		opts.MaxRowBytes = 1024 * 1024 // payload (~1 KiB) is well below inlineLimit
		opts.PayloadOffloader = &boundedConcurrentTestOffloader{
			conc:     4,
			minBytes: 512,
			maxBytes: 64 * 1024,
		}
		opts.QuarantinePayloadOffloader = func(_ context.Context, _ string, payload []byte) ObjectRef {
			mu.Lock()
			offloadedPayloads = append(offloadedPayloads, string(payload))
			mu.Unlock()
			return ObjectRef{URI: "gs://healthy-bounded/obj"}
		}
		entries := []QuarantineEntry{
			{Rejection: Rejection{Index: 0, Reason: ReasonOffloadPermanent}, Detail: "http_403: access denied"},
			{Rejection: Rejection{Index: 1, Reason: ReasonRowError}, Detail: "row error 1"},
			{Rejection: Rejection{Index: 2, Reason: ReasonRowError}, Detail: "row error 2"},
		}
		rows := LogQuarantineRows(ld, entries, opts)
		if len(rows) != 3 {
			t.Fatalf("len(rows) = %d, want 3", len(rows))
		}
		if len(offloadedPayloads) != 2 {
			t.Fatalf("QuarantinePayloadOffloader calls = %d, want 2 (only non-offload-permanent records)", len(offloadedPayloads))
		}
		for _, p := range offloadedPayloads {
			if strings.Contains(p, "bounded-0-") {
				t.Fatalf("unexpected offload attempt for ReasonOffloadPermanent record 0")
			}
		}
		if _, hasRef := rows[0]["payload_ref"]; hasRef {
			t.Errorf("rows[0] (ReasonOffloadPermanent) unexpectedly set payload_ref: %v", rows[0]["payload_ref"])
		}
		if _, hasRef := rows[1]["payload_ref"]; !hasRef {
			t.Errorf("rows[1] (ReasonRowError) expected offloaded payload_ref")
		}
		if _, hasRef := rows[2]["payload_ref"]; !hasRef {
			t.Errorf("rows[2] (ReasonRowError) expected offloaded payload_ref")
		}
	})
}

func TestDefaultLogIdentityAttributeListsCloneIsolation(t *testing.T) {
	wantInsert := []string{"logging.googleapis.com/insertId", "gcp.insert.id", "gcp.insert_id", "log.record.uid"}
	gotInsert := DefaultInsertIDAttributes()
	if !slices.Equal(gotInsert, wantInsert) {
		t.Fatalf("DefaultInsertIDAttributes() = %v, want %v", gotInsert, wantInsert)
	}
	gotInsert[0] = "mutated.insert_id"
	if again := DefaultInsertIDAttributes(); !slices.Equal(again, wantInsert) {
		t.Fatalf("mutating DefaultInsertIDAttributes() result affected future call: %v", again)
	}

	wantLogName := []string{"gcp.log_name", "logging.googleapis.com/logName", "log.iostream"}
	gotLogName := DefaultLogNameAttributes()
	if !slices.Equal(gotLogName, wantLogName) {
		t.Fatalf("DefaultLogNameAttributes() = %v, want %v", gotLogName, wantLogName)
	}
	gotLogName[0] = "mutated.log_name"
	if again := DefaultLogNameAttributes(); !slices.Equal(again, wantLogName) {
		t.Fatalf("mutating DefaultLogNameAttributes() result affected future call: %v", again)
	}
}

func TestLogRedactionEventNameAndSeverityTextReachInsertIDAndQuarantine(t *testing.T) {
	const secret = "sk-live-secret-9988"
	rd, err := redact.New(redact.Config{
		BlockedValuePatterns: []string{`sk-live-[a-z0-9-]+`},
		RedactLogBody:        false,
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	makeLogs := func(eventName, sevText string) plog.Logs {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "checkout")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.SetEventName(eventName)
		lr.SetSeverityText(sevText)
		lr.Body().SetStr("plain body")
		return ld
	}

	raw := makeLogs("login."+secret, "ERR "+secret)
	alreadyMasked := makeLogs("login."+redact.DefaultMaskReplacement, "ERR "+redact.DefaultMaskReplacement)

	opts := testOpts()
	opts.Redactor = rd
	rows, rejects := LogRows(raw, opts)
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("LogRows rows=%d rejects=%+v, want 1 row and 0 rejects", len(rows), rejects)
	}
	if got := rows[0]["event_name"]; got != "login."+redact.DefaultMaskReplacement {
		t.Errorf("row event_name = %v, want redacted", got)
	}
	if got := rows[0]["severity_text"]; got != "ERR "+redact.DefaultMaskReplacement {
		t.Errorf("row severity_text = %v, want redacted", got)
	}

	noRedactOpts := testOpts()
	maskedRows, _ := LogRows(alreadyMasked, noRedactOpts)
	unredactedRows, _ := LogRows(raw, noRedactOpts)
	if rows[0]["insert_id"] != maskedRows[0]["insert_id"] {
		t.Errorf("redacted insert_id = %v, want %v (matching pre-masked input)",
			rows[0]["insert_id"], maskedRows[0]["insert_id"])
	}
	if rows[0]["insert_id"] == unredactedRows[0]["insert_id"] {
		t.Errorf("redacted insert_id %v matched cleartext insert_id", rows[0]["insert_id"])
	}

	resolved := ResolveLogInsertIDs(raw, opts)
	if len(resolved) != 1 || resolved[0] != rows[0]["insert_id"] {
		t.Errorf("ResolveLogInsertIDs = %v, want [%v]", resolved, rows[0]["insert_id"])
	}

	qRows := LogQuarantineRows(raw, []QuarantineEntry{{
		Rejection: Rejection{Index: 0, Reason: ReasonRowError},
		Detail:    "row_error",
	}}, opts)
	if len(qRows) != 1 {
		t.Fatalf("LogQuarantineRows = %d, want 1", len(qRows))
	}
	payload, _ := qRows[0]["raw_payload"].(string)
	if strings.Contains(payload, secret) {
		t.Fatalf("quarantine raw_payload leaked secret: %s", payload)
	}
	if !strings.Contains(payload, "login."+redact.DefaultMaskReplacement) ||
		!strings.Contains(payload, "ERR "+redact.DefaultMaskReplacement) {
		t.Fatalf("quarantine raw_payload missing masked event_name/severity_text: %s", payload)
	}
}

func TestRedactionFallbackCollisionsAndResolutionSemantics(t *testing.T) {
	if got := RedactionFallbackCollisions(nil, "", ""); got != nil {
		t.Fatalf("RedactionFallbackCollisions(nil) = %+v, want nil", got)
	}

	rd, err := redact.New(redact.Config{
		BlockedKeys: []string{"gcp.insert.id", "log.iostream"},
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	t.Run("message wording reflects non-empty string requirement and earlier fallbacks", func(t *testing.T) {
		unset := RedactionFallbackCollisions(rd, "", "")
		if len(unset) != 2 {
			t.Fatalf("unset collisions = %d, want 2 (%+v)", len(unset), unset)
		}
		for _, c := range unset {
			msg := c.Message()
			if !strings.Contains(msg, fmt.Sprintf("while %s is unset", c.ConfigField)) ||
				!strings.Contains(msg, fmt.Sprintf("records without a non-empty string in an earlier unblocked fallback may use a masked fallback for %s", c.Column)) ||
				!strings.Contains(msg, fmt.Sprintf("explicit %s with a non-empty string on every record", c.ConfigField)) {
				t.Errorf("unset %s message = %q, missing expected phrasing", c.Column, msg)
			}
		}

		explicit := RedactionFallbackCollisions(rd, "custom.insert_id", "custom.log_name")
		if len(explicit) != 2 {
			t.Fatalf("explicit collisions = %d, want 2 (%+v)", len(explicit), explicit)
		}
		for _, c := range explicit {
			msg := c.Message()
			if !strings.Contains(msg, fmt.Sprintf("records without a non-empty string in %s (%q) may use a masked fallback for %s", c.ConfigField, c.ExplicitAttribute, c.Column)) ||
				!strings.Contains(msg, fmt.Sprintf("ensure every record sets %s to a non-empty string", c.ConfigField)) ||
				strings.Contains(msg, "is unset") {
				t.Errorf("explicit %s message = %q, missing expected phrasing", c.Column, msg)
			}
		}
	})

	t.Run("empty or non-string explicit attributes fall back to masked key while earlier unblocked fallbacks win", func(t *testing.T) {
		makeRecord := func(setAttrs func(pcommon.Map)) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "checkout")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr("entry")
			setAttrs(lr.Attributes())
			return ld
		}

		cases := []struct {
			name         string
			insertIDAttr string
			logNameAttr  string
			setAttrs     func(pcommon.Map)
			wantInsertID string
			wantLogName  string
		}{
			{
				name:         "empty explicit attributes fall back to masked fallback keys",
				insertIDAttr: "custom.insert_id",
				logNameAttr:  "custom.log_name",
				setAttrs: func(m pcommon.Map) {
					m.PutStr("custom.insert_id", "")
					m.PutStr("gcp.insert.id", "raw-id")
					m.PutStr("custom.log_name", "")
					m.PutStr("log.iostream", "stdout")
				},
				wantInsertID: redact.DefaultMaskReplacement,
				wantLogName:  redact.DefaultMaskReplacement,
			},
			{
				name:         "non-string explicit attributes fall back to masked fallback keys",
				insertIDAttr: "custom.insert_id",
				logNameAttr:  "custom.log_name",
				setAttrs: func(m pcommon.Map) {
					m.PutInt("custom.insert_id", 12345)
					m.PutStr("gcp.insert.id", "raw-id")
					m.PutBool("custom.log_name", true)
					m.PutStr("log.iostream", "stdout")
				},
				wantInsertID: redact.DefaultMaskReplacement,
				wantLogName:  redact.DefaultMaskReplacement,
			},
			{
				name:         "non-empty string explicit attributes avoid masked fallback keys",
				insertIDAttr: "custom.insert_id",
				logNameAttr:  "custom.log_name",
				setAttrs: func(m pcommon.Map) {
					m.PutStr("custom.insert_id", "req-99")
					m.PutStr("gcp.insert.id", "raw-id")
					m.PutStr("custom.log_name", "audit-log")
					m.PutStr("log.iostream", "stdout")
				},
				wantInsertID: "req-99",
				wantLogName:  "audit-log",
			},
			{
				name: "earlier unblocked fallback wins before blocked fallback key",
				setAttrs: func(m pcommon.Map) {
					m.PutStr("logging.googleapis.com/insertId", "upstream-id")
					m.PutStr("gcp.insert.id", "raw-id")
					m.PutStr("gcp.log_name", "upstream-log")
					m.PutStr("log.iostream", "stdout")
				},
				wantInsertID: "upstream-id",
				wantLogName:  "upstream-log",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				opts := testOpts()
				opts.Redactor = rd
				opts.InsertIDAttribute = tc.insertIDAttr
				opts.LogNameAttribute = tc.logNameAttr
				rows, rejects := LogRows(makeRecord(tc.setAttrs), opts)
				if len(rejects) != 0 || len(rows) != 1 {
					t.Fatalf("LogRows rows=%d rejects=%+v, want 1 row and 0 rejects", len(rows), rejects)
				}
				if got := rows[0]["insert_id"]; got != tc.wantInsertID {
					t.Errorf("insert_id = %v, want %q", got, tc.wantInsertID)
				}
				if got := rows[0]["log_name"]; got != tc.wantLogName {
					t.Errorf("log_name = %v, want %q", got, tc.wantLogName)
				}
			})
		}
	})
}

// TestRedactionFallbackCollisionsReportPseudonymizedFallbacks covers fallback
// identity attributes that redaction.pseudonymize_keys rewrites: such a
// fallback puts a pseudonym in the identity column, so it warns like a
// masked one, and the warning names the key list that matched.
func TestRedactionFallbackCollisionsReportPseudonymizedFallbacks(t *testing.T) {
	const hmacKey = "fallback-test-hmac-key-01"
	newRedactor := func(t *testing.T, blocked, pseudonymize []string) *redact.Redactor {
		t.Helper()
		rd, err := redact.New(redact.Config{BlockedKeys: blocked, PseudonymizeKeys: pseudonymize, HMACKey: hmacKey})
		if err != nil {
			t.Fatalf("redact.New: %v", err)
		}
		return rd
	}

	t.Run("pseudonymize keys only", func(t *testing.T) {
		rd := newRedactor(t, nil, []string{"gcp.insert.id", "log.iostream"})
		unset := RedactionFallbackCollisions(rd, "", "")
		want := []RedactionFallbackCollision{
			{Column: "insert_id", ConfigField: "logs.insert_id_attribute", MatchedAttributes: []string{"gcp.insert.id"}, PseudonymizedAttributes: []string{"gcp.insert.id"}},
			{Column: "log_name", ConfigField: "logs.log_name_attribute", MatchedAttributes: []string{"log.iostream"}, PseudonymizedAttributes: []string{"log.iostream"}},
		}
		if !reflect.DeepEqual(unset, want) {
			t.Fatalf("collisions = %+v, want %+v", unset, want)
		}
		for _, c := range unset {
			msg := c.Message()
			if !strings.HasPrefix(msg, "redaction.pseudonymize_keys matches built-in fallback "+c.Column+" attribute(s) while "+c.ConfigField+" is unset") ||
				!strings.Contains(msg, "records without a non-empty string in an earlier unmatched fallback may use a pseudonymized fallback for "+c.Column) ||
				!strings.HasSuffix(msg, "or narrow redaction.pseudonymize_keys)") ||
				strings.Contains(msg, "blocked_keys") || strings.Contains(msg, "masked") {
				t.Errorf("unset %s message = %q", c.Column, msg)
			}
		}
		for _, c := range RedactionFallbackCollisions(rd, "custom.insert_id", "custom.log_name") {
			msg := c.Message()
			if !strings.Contains(msg, fmt.Sprintf("records without a non-empty string in %s (%q) may use a pseudonymized fallback for %s", c.ConfigField, c.ExplicitAttribute, c.Column)) ||
				!strings.HasSuffix(msg, "or narrow redaction.pseudonymize_keys)") ||
				strings.Contains(msg, "is unset") {
				t.Errorf("explicit %s message = %q", c.Column, msg)
			}
		}
	})

	t.Run("blocked and pseudonymize keys", func(t *testing.T) {
		rd := newRedactor(t, []string{"gcp.insert.id"}, []string{"log.record.uid"})
		got := RedactionFallbackCollisions(rd, "", "")
		want := []RedactionFallbackCollision{{
			Column:                  "insert_id",
			ConfigField:             "logs.insert_id_attribute",
			MatchedAttributes:       []string{"gcp.insert.id", "log.record.uid"},
			PseudonymizedAttributes: []string{"log.record.uid"},
		}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("collisions = %+v, want %+v", got, want)
		}
		msg := got[0].Message()
		if !strings.HasPrefix(msg, "redaction.blocked_keys and redaction.pseudonymize_keys match built-in fallback insert_id attribute(s)") ||
			!strings.Contains(msg, "may use a masked or pseudonymized fallback for insert_id") ||
			!strings.HasSuffix(msg, "or narrow redaction.blocked_keys or redaction.pseudonymize_keys)") {
			t.Errorf("message = %q", msg)
		}
	})

	t.Run("blocked keys only report no pseudonymized attributes", func(t *testing.T) {
		rd := newRedactor(t, []string{"gcp.insert.id"}, []string{"enduser.id"})
		got := RedactionFallbackCollisions(rd, "", "")
		if len(got) != 1 || got[0].PseudonymizedAttributes != nil ||
			!strings.HasPrefix(got[0].Message(), "redaction.blocked_keys matches built-in fallback insert_id") {
			t.Fatalf("collisions = %+v", got)
		}
	})

	t.Run("a pseudonymized fallback fills the identity column", func(t *testing.T) {
		opts := testOpts()
		opts.Redactor = newRedactor(t, nil, []string{"gcp.insert.id"})
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("entry")
		lr.Attributes().PutStr("gcp.insert.id", "raw-id")
		rows, rejects := LogRows(ld, opts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("LogRows rows=%d rejects=%+v, want 1 row and 0 rejects", len(rows), rejects)
		}
		mac := hmac.New(sha256.New, []byte(hmacKey))
		mac.Write([]byte("raw-id"))
		if got, want := rows[0]["insert_id"], "hmac-sha256:"+hex.EncodeToString(mac.Sum(nil)); got != want {
			t.Fatalf("insert_id = %v, want the pseudonym %q", got, want)
		}
	})
}

// TestQuarantineHasIntendedDestinationClearsPreExistingAttribute verifies that
// setting HasIntendedDestination=true with an empty IntendedDestination
// authoritatively clears any pre-existing routing.intended_destination attribute
// across spans, logs, and metrics instead of leaving a spoofed value behind.
func TestQuarantineHasIntendedDestinationClearsPreExistingAttribute(t *testing.T) {
	opts := testOpts()
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	entry := QuarantineEntry{
		Rejection:              Rejection{Index: 0, Reason: ReasonUnmatchedRoute},
		Detail:                 "empty route",
		IntendedDestination:    "",
		HasIntendedDestination: true,
	}

	t.Run("spans", func(t *testing.T) {
		td, sp := newTraces()
		sp.Attributes().PutStr("routing.intended_destination", "spoofed-span-dest")
		sp.Attributes().PutStr("keep", "span-ok")
		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rows[0]["raw_attributes"].(string)), &attrs); err != nil {
			t.Fatalf("unmarshal raw_attributes: %v", err)
		}
		if _, exists := attrs["routing.intended_destination"]; exists {
			t.Fatalf("pre-existing routing.intended_destination survived: %v", attrs)
		}
		if attrs["keep"] != "span-ok" {
			t.Fatalf("keep = %v, want span-ok", attrs["keep"])
		}
		if got, ok := sp.Attributes().Get("routing.intended_destination"); !ok {
			t.Fatal("caller span routing.intended_destination was deleted")
		} else if got.Str() != "spoofed-span-dest" {
			t.Fatalf("caller span routing.intended_destination mutated: got %q, want %q", got.AsString(), "spoofed-span-dest")
		}
	})

	t.Run("logs", func(t *testing.T) {
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(now)
		lr.Body().SetStr("hello")
		lr.Attributes().PutStr("routing.intended_destination", "spoofed-log-dest")
		lr.Attributes().PutStr("keep", "log-ok")
		rows := LogQuarantineRows(ld, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("LogQuarantineRows len = %d, want 1", len(rows))
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rows[0]["raw_attributes"].(string)), &attrs); err != nil {
			t.Fatalf("unmarshal raw_attributes: %v", err)
		}
		if _, exists := attrs["routing.intended_destination"]; exists {
			t.Fatalf("pre-existing routing.intended_destination survived: %v", attrs)
		}
		if attrs["keep"] != "log-ok" {
			t.Fatalf("keep = %v, want log-ok", attrs["keep"])
		}
		if got, ok := lr.Attributes().Get("routing.intended_destination"); !ok {
			t.Fatal("caller log routing.intended_destination was deleted")
		} else if got.Str() != "spoofed-log-dest" {
			t.Fatalf("caller log routing.intended_destination mutated: got %q, want %q", got.AsString(), "spoofed-log-dest")
		}
	})

	t.Run("metrics", func(t *testing.T) {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("req.count")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(now)
		dp.SetIntValue(1)
		dp.Attributes().PutStr("routing.intended_destination", "spoofed-metric-dest")
		dp.Attributes().PutStr("keep", "metric-ok")
		rows := MetricQuarantineRows(md, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("MetricQuarantineRows len = %d, want 1", len(rows))
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rows[0]["raw_attributes"].(string)), &attrs); err != nil {
			t.Fatalf("unmarshal raw_attributes: %v", err)
		}
		if _, exists := attrs["routing.intended_destination"]; exists {
			t.Fatalf("pre-existing routing.intended_destination survived: %v", attrs)
		}
		if attrs["keep"] != "metric-ok" {
			t.Fatalf("keep = %v, want metric-ok", attrs["keep"])
		}
		if got, ok := dp.Attributes().Get("routing.intended_destination"); !ok {
			t.Fatal("caller metric routing.intended_destination was deleted")
		} else if got.Str() != "spoofed-metric-dest" {
			t.Fatalf("caller metric routing.intended_destination mutated: got %q, want %q", got.AsString(), "spoofed-metric-dest")
		}
	})
}

func TestQuarantineIntendedDestinationMetadataOnlyAndTightBudget(t *testing.T) {
	t.Run("metadata_only_includes_intended_destination_without_raw_detail", func(t *testing.T) {
		opts := testOpts()
		opts.QuarantineMetadataOnly = true
		td, _ := newTraces()
		entry := QuarantineEntry{
			Rejection:                              Rejection{Index: 0, Reason: ReasonRequestPermanent},
			Detail:                                 "secret raw error detail should be stripped",
			IntendedDestination:                    "tenant-a-proj.otel_a.spans_a",
			HasIntendedDestination:                 true,
			IntendedDestinationSafeForMetadataOnly: true,
		}
		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		msg, _ := rows[0]["error_message"].(string)
		if !strings.Contains(msg, "intended_destination=tenant-a-proj.otel_a.spans_a") {
			t.Fatalf("error_message = %q, want intended_destination=tenant-a-proj.otel_a.spans_a", msg)
		}
		if strings.Contains(msg, "secret raw error detail") {
			t.Fatalf("error_message leaked raw detail in metadata_only mode: %q", msg)
		}
		if _, hasPayload := rows[0]["raw_payload"]; hasPayload {
			t.Fatal("raw_payload must be omitted in metadata_only mode")
		}
		if _, hasAttrs := rows[0]["raw_attributes"]; hasAttrs {
			t.Fatal("raw_attributes must be omitted in metadata_only mode")
		}
	})

	t.Run("tight_payload_truncation_preserves_intended_destination", func(t *testing.T) {
		opts := testOpts()
		opts.MaxRowBytes = quarantineRowOverhead + 700
		td, sp := newTraces()
		sp.Attributes().PutStr("large_attr", strings.Repeat("x", 1500))
		entry := QuarantineEntry{
			Rejection:              Rejection{Index: 0, Reason: ReasonUnmatchedRoute},
			Detail:                 "destination not in allowlist",
			IntendedDestination:    "tenant-unknown",
			HasIntendedDestination: true,
		}
		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		rawAttrsStr, ok := rows[0]["raw_attributes"].(string)
		if !ok || rawAttrsStr == "" {
			t.Fatalf("raw_attributes missing under tight payload truncation: row=%v", rows[0])
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rawAttrsStr), &attrs); err != nil {
			t.Fatalf("unmarshal raw_attributes: %v", err)
		}
		if attrs["routing.intended_destination"] != "tenant-unknown" {
			t.Fatalf("routing.intended_destination = %v, want tenant-unknown", attrs["routing.intended_destination"])
		}
		rawPayload, _ := rows[0]["raw_payload"].(string)
		if len(rawPayload)+len(rawAttrsStr) > opts.MaxRowBytes {
			t.Fatalf("raw_payload(%d) + raw_attributes(%d) exceeds MaxRowBytes(%d)", len(rawPayload), len(rawAttrsStr), opts.MaxRowBytes)
		}
	})

	t.Run("large_attributes_fallback_preserves_intended_destination", func(t *testing.T) {
		opts := testOpts()
		td, sp := newTraces()
		sp.Attributes().PutStr("big_tag", strings.Repeat("a", 600))
		entry := QuarantineEntry{
			Rejection:              Rejection{Index: 0, Reason: ReasonUnmatchedRoute},
			Detail:                 "destination not in allowlist",
			IntendedDestination:    "tenant-fallback",
			HasIntendedDestination: true,
		}
		// Compute payload size with unlimited budget, then pick MaxRowBytes so
		// full payload fits, full merged attributes do NOT fit, but
		// intended-destination-only raw_attributes DOES fit.
		probe := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		payloadLen := len(probe[0]["raw_payload"].(string))
		msgLen := len(probe[0]["error_message"].(string))
		opts.MaxRowBytes = quarantineRowOverhead + msgLen + len("spans") + len("UNMATCHED_ROUTE") + len(sp.TraceID().String()) + len(sp.SpanID().String()) + payloadLen + 120

		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		rawAttrsStr, ok := rows[0]["raw_attributes"].(string)
		if !ok || rawAttrsStr == "" {
			t.Fatalf("raw_attributes dropped instead of preserving intended_destination: row=%v", rows[0])
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rawAttrsStr), &attrs); err != nil {
			t.Fatalf("unmarshal raw_attributes: %v", err)
		}
		if attrs["routing.intended_destination"] != "tenant-fallback" {
			t.Fatalf("routing.intended_destination = %v, want tenant-fallback", attrs["routing.intended_destination"])
		}
	})

	t.Run("near_cap_untruncated_payload_not_truncated_for_intended_destination", func(t *testing.T) {
		opts := testOpts()
		td, sp := newTraces()
		sp.Attributes().PutStr("k", strings.Repeat("v", 200))
		entry := QuarantineEntry{
			Rejection:              Rejection{Index: 0, Reason: ReasonUnmatchedRoute},
			Detail:                 "destination not in allowlist",
			IntendedDestination:    "tenant-near-cap",
			HasIntendedDestination: true,
		}
		probe := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		payloadLen := len(probe[0]["raw_payload"].(string))
		msgLen := len(probe[0]["error_message"].(string))
		sigStr, _ := probe[0]["signal"].(string)
		codeStr, _ := probe[0]["error_code"].(string)
		svcStr, _ := probe[0]["service_name"].(string)
		traceStr, _ := probe[0]["trace_id"].(string)
		spanStr, _ := probe[0]["span_id"].(string)
		instStr, _ := probe[0]["exporter_instance"].(string)
		// Exact budget equal to the complete raw_payload (no room left for raw_attributes):
		// full replayable raw_payload must stay intact instead of truncating.
		opts.MaxRowBytes = quarantineRowOverhead + msgLen + len(sigStr) + len(codeStr) + len(svcStr) + len(traceStr) + len(spanStr) + len(instStr) + payloadLen

		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		msg, _ := rows[0]["error_message"].(string)
		if strings.Contains(msg, "raw_payload truncated") {
			t.Fatalf("near-cap full payload was needlessly truncated: error_message=%q", msg)
		}
		gotPayload, _ := rows[0]["raw_payload"].(string)
		if len(gotPayload) != payloadLen {
			t.Fatalf("raw_payload len = %d, want full %d bytes", len(gotPayload), payloadLen)
		}
		if rawAttrs, ok := rows[0]["raw_attributes"].(string); ok && len(gotPayload)+len(rawAttrs) > payloadLen {
			t.Fatalf("raw_payload(%d) + raw_attributes(%d) exceeded row budget(%d)", len(gotPayload), len(rawAttrs), payloadLen)
		}
	})

	t.Run("metadata_only_scrubs_control_chars_and_caps_intended_destination", func(t *testing.T) {
		opts := testOpts()
		opts.QuarantineMetadataOnly = true
		td, _ := newTraces()
		rawIntended := "ten\nant\x01\r\t\x7f\xff-" + strings.Repeat("z", 320)
		entry := QuarantineEntry{
			Rejection:                              Rejection{Index: 0, Reason: ReasonUnmatchedRoute},
			Detail:                                 "raw detail must stay hidden",
			IntendedDestination:                    rawIntended,
			HasIntendedDestination:                 true,
			IntendedDestinationSafeForMetadataOnly: true,
		}
		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		msg, _ := rows[0]["error_message"].(string)
		const prefix = "intended_destination="
		idx := strings.Index(msg, prefix)
		if idx < 0 {
			t.Fatalf("error_message = %q, missing %q", msg, prefix)
		}
		gotIntended := msg[idx+len(prefix):]
		if len(gotIntended) > maxRoutingIntendedDestinationBytes {
			t.Fatalf("intended_destination len = %d, want <= %d", len(gotIntended), maxRoutingIntendedDestinationBytes)
		}
		if !utf8.ValidString(gotIntended) {
			t.Fatalf("intended_destination is not valid UTF-8: %q", gotIntended)
		}
		for _, r := range gotIntended {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("intended_destination kept control char %U in %q", r, gotIntended)
			}
		}
		if !strings.HasPrefix(gotIntended, "ten ant    \uFFFD-") {
			t.Fatalf("intended_destination = %q, want scrubbed prefix %q", gotIntended, "ten ant    \uFFFD-")
		}
	})

	t.Run("metadata_only_omits_telemetry_intended_destination_by_default", func(t *testing.T) {
		opts := testOpts()
		opts.QuarantineMetadataOnly = true
		td, _ := newTraces()
		entry := QuarantineEntry{
			Rejection:              Rejection{Index: 0, Reason: ReasonUnmatchedRoute, FieldPath: "resource.attributes.tenant.id"},
			Detail:                 "destination not in routing.allowed_destinations: customer-ssn-123-45-6789",
			IntendedDestination:    "customer-ssn-123-45-6789",
			HasIntendedDestination: true,
		}
		rows := SpanQuarantineRows(td, []QuarantineEntry{entry}, opts)
		if len(rows) != 1 {
			t.Fatalf("SpanQuarantineRows len = %d, want 1", len(rows))
		}
		msg, _ := rows[0]["error_message"].(string)
		if strings.Contains(msg, "customer-ssn-123-45-6789") {
			t.Fatalf("metadata_only mode leaked telemetry IntendedDestination into error_message: %q", msg)
		}
		if _, hasPayload := rows[0]["raw_payload"]; hasPayload {
			t.Fatal("raw_payload must be omitted in metadata_only mode")
		}
		if _, hasAttrs := rows[0]["raw_attributes"]; hasAttrs {
			t.Fatal("raw_attributes must be omitted in metadata_only mode")
		}
	})
}

// WithTestHooks returns a copy of opts wired with internal instrumentation
// callbacks so external transform_test suites can assert single-pass envelope
// limits validation, encoding, and hashing alongside concrete offloader and
// protobuf encoder implementations.
func WithTestHooks(
	opts Options,
	onEncodeResource, onEncodeScope, onEncodeRecord, onSHA256, onCheckEnvelopeLimits func(),
) Options {
	opts.onEncodeResource = onEncodeResource
	opts.onEncodeScope = onEncodeScope
	opts.onEncodeRecord = onEncodeRecord
	opts.onSHA256 = onSHA256
	opts.onCheckEnvelopeLimits = onCheckEnvelopeLimits
	return opts
}
