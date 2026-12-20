// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package protoenc

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func opts() transform.Options {
	fixed := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	return transform.Options{
		Limits: transform.DefaultLimits(),
		Now:    func() time.Time { return fixed },
	}
}

// The full chain: pdata to rows to protobuf bytes, against the real span table
// schema. If the transform emits a column the schema does not declare, or a Go
// type the descriptor does not accept, this is where it surfaces.
func TestEncodeSpanRow(t *testing.T) {
	enc, err := New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("GET /cart")
	span.SetTraceID(pcommon.TraceID{1, 2, 3})
	span.SetSpanID(pcommon.SpanID{4, 5, 6})
	span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	span.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	span.Attributes().PutInt("http.status_code", 200)
	ev := span.Events().AppendEmpty()
	ev.SetName("cache.miss")
	ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_500_000_000))

	rows, rejects := transform.SpanRows(td, opts())
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejections: %+v", rejects)
	}

	b, err := enc.Encode(rows[0])
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if len(b) == 0 {
		t.Fatal("encoded row is empty")
	}

	// Decode against the same descriptor and confirm the values survived.
	msg := dynamicpb.NewMessage(enc.md)
	if err := proto.Unmarshal(b, msg); err != nil {
		t.Fatalf("round trip failed: %v", err)
	}
	if got := stringField(t, msg, "name"); got != "GET /cart" {
		t.Errorf("name = %q", got)
	}
	if got := stringField(t, msg, "service_name"); got != "checkout" {
		t.Errorf("service_name = %q", got)
	}

	// Repeated STRUCT columns must survive as nested messages, not JSON.
	fd := enc.md.Fields().ByName("events")
	if !fd.IsList() {
		t.Fatal("events must be a repeated field")
	}
	if n := msg.Get(fd).List().Len(); n != 1 {
		t.Fatalf("events length = %d, want 1", n)
	}

	// The singular STRUCT columns and INT64 nanos must reach the service
	// intact, so check them through the descriptor the write stream gets.
	norm := decodeNormalized(t, enc, b)
	for path, want := range map[string]string{
		"kind_name":                        "SPAN_KIND_UNSPECIFIED",
		"status.code_name":                 "STATUS_CODE_UNSET",
		"resource.attributes":              `{"service.name":"checkout"}`,
		"instrumentation_scope.attributes": "{}",
	} {
		if got := get(t, norm, path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if got := get(t, norm, "end_time_unix_nano").Int(); got != 1_700_000_001_000_000_000 {
		t.Errorf("end_time_unix_nano = %d, want the exact nanos", got)
	}
}

func TestEncodeLogRow(t *testing.T) {
	enc, err := New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr.Body().SetStr("disk full")

	o := opts()
	o.SynthesizeInsertID = true
	rows, rejects := transform.LogRows(ld, o)
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejections: %+v", rejects)
	}
	b, err := enc.Encode(rows[0])
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	msg := dynamicpb.NewMessage(enc.md)
	if err := proto.Unmarshal(b, msg); err != nil {
		t.Fatal(err)
	}
	if got := stringField(t, msg, "body"); got != `"disk full"` {
		t.Errorf("body = %q", got)
	}

	// The singular STRUCT columns, identity columns and INT64 nanos must
	// reach the service intact, so check them through the descriptor the
	// write stream gets.
	norm := decodeNormalized(t, enc, b)
	for path, want := range map[string]string{
		"resource.attributes": `{"service.name":"checkout"}`,
		"log_name":            "checkout",
	} {
		if got := get(t, norm, path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if got := get(t, norm, "time_unix_nano").Int(); got != 1_700_000_000_000_000_000 {
		t.Errorf("time_unix_nano = %d, want the exact nanos", got)
	}
	if got := get(t, norm, "insert_id").String(); !strings.HasPrefix(got, schema.InsertIDPrefixV1) || got != rows[0]["insert_id"] {
		t.Errorf("insert_id = %q, want %s... (%q)", got, schema.InsertIDPrefixV1, rows[0]["insert_id"])
	}
}

// A column the table does not have must fail loudly. Dropping it silently
// would turn a schema drift bug into missing data nobody notices.
func TestEncodeRejectsUnknownColumn(t *testing.T) {
	enc, err := New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	_, err = enc.Encode(transform.Row{"not_a_column": "x"})
	if err == nil {
		t.Fatal("expected an error for an unknown column")
	}
}

func TestSchemaMismatch(t *testing.T) {
	want := schema.LogsTableSchema()

	if got := SchemaMismatch(want, want); len(got) != 0 {
		t.Errorf("identical schemas reported a mismatch: %v", got)
	}

	// Additive evolution: an extra column in the table is fine, since a writer
	// pinned to an older contract just leaves it NULL.
	extra := schema.LogsTableSchema()
	extra.Fields = append(extra.Fields, &storagepb.TableFieldSchema{
		Name: "future_column", Type: storagepb.TableFieldSchema_STRING,
		Mode: storagepb.TableFieldSchema_NULLABLE,
	})
	if got := SchemaMismatch(want, extra); len(got) != 0 {
		t.Errorf("an extra table column must not be a mismatch, got %v", got)
	}

	// A missing column is a real mismatch: rows would target a shape the
	// table cannot accept.
	short := &storagepb.TableSchema{Fields: want.GetFields()[:3]}
	if got := SchemaMismatch(want, short); len(got) == 0 {
		t.Error("missing columns must be reported")
	}
}

func TestDescriptorIsSelfContained(t *testing.T) {
	enc, err := New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	d := enc.Descriptor()
	if d == nil {
		t.Fatal("descriptor is nil")
	}
	// Nested types must be inlined: the service has no access to our registry,
	// so a descriptor that merely references them would be unusable.
	if len(d.GetNestedType()) == 0 {
		t.Error("expected the events and links struct types to be inlined")
	}
}

func stringField(t *testing.T, msg protoreflect.Message, name string) string {
	t.Helper()
	fd := msg.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		t.Fatalf("field %q not found", name)
	}
	return msg.Get(fd).String()
}

// Shorthand for the table schemas in the nested STRUCT tests.
const (
	nullable = storagepb.TableFieldSchema_NULLABLE
	required = storagepb.TableFieldSchema_REQUIRED
	repeated = storagepb.TableFieldSchema_REPEATED

	tString    = storagepb.TableFieldSchema_STRING
	tInt64     = storagepb.TableFieldSchema_INT64
	tJSON      = storagepb.TableFieldSchema_JSON
	tTimestamp = storagepb.TableFieldSchema_TIMESTAMP
	tStruct    = storagepb.TableFieldSchema_STRUCT
)

func col(name string, typ storagepb.TableFieldSchema_Type, mode storagepb.TableFieldSchema_Mode, fields ...*storagepb.TableFieldSchema) *storagepb.TableFieldSchema {
	return &storagepb.TableFieldSchema{Name: name, Type: typ, Mode: mode, Fields: fields}
}

// attrCols appends the attribute columns that every STRUCT in the nested
// schema carries, so sibling STRUCTs share these sub-field names.
func attrCols(lead ...*storagepb.TableFieldSchema) []*storagepb.TableFieldSchema {
	return append(lead,
		col("attributes", tJSON, nullable),
		col("attributes_schema", tJSON, nullable),
		col("dropped_attributes_count", tInt64, nullable),
	)
}

// nestedSchema has the nested shape of a span table with STRUCT columns:
// singular STRUCTs whose sub-fields share names, repeated STRUCTs, and a
// singular STRUCT inside a repeated one.
func nestedSchema() *storagepb.TableSchema {
	return &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("span_id", tString, required),
		col("status", tStruct, nullable,
			col("code", tInt64, nullable),
			col("code_name", tString, nullable),
			col("message", tString, nullable)),
		col("resource", tStruct, nullable, attrCols()...),
		col("instrumentation_scope", tStruct, nullable, attrCols(
			col("name", tString, nullable),
			col("version", tString, nullable))...),
		col("events", tStruct, repeated, attrCols(
			col("time", tTimestamp, nullable),
			col("time_unix_nano", tInt64, nullable),
			col("name", tString, nullable))...),
		col("links", tStruct, repeated, attrCols(
			col("trace_id", tString, nullable),
			col("span_id", tString, nullable),
			col("trace_state", tString, nullable),
			col("flags", tInt64, nullable))...),
		col("nested_refs", tStruct, repeated,
			col("attribute_path", tString, nullable),
			col("part_index", tInt64, nullable),
			col("mime_type", tString, nullable),
			col("storage_mode", tString, nullable),
			col("byte_size", tInt64, nullable),
			col("sha256", tString, nullable),
			col("object_ref", tStruct, nullable,
				col("uri", tString, nullable),
				col("version", tString, nullable),
				col("authorizer", tString, nullable),
				col("details", tJSON, nullable))),
	}}
}

func newNestedEncoder(t *testing.T) *Encoder {
	t.Helper()
	enc, err := New(nestedSchema())
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// Singular STRUCT columns encode as nested messages with every sub-field in
// place, and sub-fields the row leaves out stay NULL.
func TestEncodeSingularStruct(t *testing.T) {
	enc := newNestedEncoder(t)
	b, err := enc.Encode(transform.Row{
		"span_id": "0102030405060708",
		"status":  transform.Row{"code": int64(2), "code_name": "STATUS_CODE_ERROR", "message": "upstream timeout"},
		"resource": transform.Row{
			"attributes":               `{"service.name":"checkout"}`,
			"attributes_schema":        `{"service.name":"string"}`,
			"dropped_attributes_count": int64(0),
		},
		"instrumentation_scope": transform.Row{"name": "otel-go", "version": "1.2.3"},
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	msg := decode(t, enc, b)

	for path, want := range map[string]any{
		"status.code":                       int64(2),
		"status.code_name":                  "STATUS_CODE_ERROR",
		"status.message":                    "upstream timeout",
		"resource.attributes":               `{"service.name":"checkout"}`,
		"resource.attributes_schema":        `{"service.name":"string"}`,
		"resource.dropped_attributes_count": int64(0),
		"instrumentation_scope.name":        "otel-go",
		"instrumentation_scope.version":     "1.2.3",
	} {
		if got := get(t, msg, path).Interface(); got != want {
			t.Errorf("%s = %v (%T), want %v (%T)", path, got, got, want, want)
		}
	}
	if scope := get(t, msg, "instrumentation_scope").Message(); has(t, scope, "attributes") {
		t.Error("instrumentation_scope.attributes is set, but the row left it out")
	}
}

// A nil STRUCT value, typed or untyped, leaves the field unset, which BigQuery
// stores as a NULL STRUCT.
func TestEncodeNullStruct(t *testing.T) {
	enc := newNestedEncoder(t)
	for name, val := range map[string]any{
		"untyped nil":   nil,
		"nil Row":       transform.Row(nil),
		"nil plain map": map[string]any(nil),
	} {
		t.Run(name, func(t *testing.T) {
			b, err := enc.Encode(transform.Row{"span_id": "0102030405060708", "status": val})
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if has(t, decode(t, enc, b), "status") {
				t.Error("status is set, want it left NULL")
			}
		})
	}
}

// An empty but non-nil row is a present STRUCT whose sub-fields are all NULL,
// which BigQuery distinguishes from a NULL STRUCT.
func TestEncodeEmptyStructIsPresent(t *testing.T) {
	enc := newNestedEncoder(t)
	b, err := enc.Encode(transform.Row{"span_id": "0102030405060708", "status": transform.Row{}})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	status := get(t, decode(t, enc, b), "status").Message()
	for _, name := range []string{"code", "code_name", "message"} {
		if has(t, status, name) {
			t.Errorf("status.%s is set, want NULL", name)
		}
	}
}

// A STRUCT built as a plain map is accepted just like a transform.Row.
func TestEncodeStructAcceptsPlainMap(t *testing.T) {
	enc := newNestedEncoder(t)
	b, err := enc.Encode(transform.Row{
		"span_id": "0102030405060708",
		"status":  map[string]any{"code": int64(1)},
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if got := get(t, decode(t, enc, b), "status.code").Int(); got != 1 {
		t.Errorf("status.code = %d, want 1", got)
	}
}

// A STRUCT value of the wrong shape fails the row, and the error names the
// column path down to the offending field.
func TestEncodeStructErrors(t *testing.T) {
	enc := newNestedEncoder(t)
	tests := []struct {
		name string
		row  transform.Row
		want []string // substrings the error must contain
	}{
		{"scalar for struct", transform.Row{"status": "ERROR"},
			[]string{`column "status"`, "got string"}},
		{"list for singular struct", transform.Row{"status": []transform.Row{{"code": int64(1)}}},
			[]string{`column "status"`, "got []transform.Row"}},
		{"unknown sub-column", transform.Row{"status": transform.Row{"bogus": "x"}},
			[]string{`column "status"`, `column "bogus" is not present`}},
		{"sub-column type mismatch", transform.Row{"status": transform.Row{"code": "two"}},
			[]string{`column "status"`, `column "code"`, "expected int64"}},
		{"inside repeated struct", transform.Row{"nested_refs": []transform.Row{{"object_ref": "not a struct"}}},
			[]string{`column "nested_refs"[0]`, `column "object_ref"`, "got string"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.row["span_id"] = "0102030405060708"
			_, err := enc.Encode(tc.row)
			if err == nil {
				t.Fatal("Encode succeeded, want an error")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

// A singular STRUCT inside a repeated STRUCT, as nested_refs[].object_ref
// is, can be present on one element and NULL on the next.
func TestEncodeStructInsideRepeatedStruct(t *testing.T) {
	enc := newNestedEncoder(t)
	b, err := enc.Encode(transform.Row{
		"span_id": "0102030405060708",
		"nested_refs": []transform.Row{
			{
				"attribute_path": "gen_ai.input.messages",
				"part_index":     int64(0),
				"mime_type":      "image/png",
				"storage_mode":   "OBJECT_REF",
				"byte_size":      int64(2048),
				"sha256":         "9f86d081884c7d65",
				"object_ref": transform.Row{
					"uri":        "gs://bucket/object.png",
					"version":    "1700000000000000",
					"authorizer": "project.us.connection",
					"details":    `{"content_type":"image/png"}`,
				},
			},
			{"attribute_path": "gen_ai.output.messages", "part_index": int64(1), "object_ref": nil},
		},
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	refs := decode(t, enc, b).Get(enc.md.Fields().ByName("nested_refs")).List()
	if refs.Len() != 2 {
		t.Fatalf("nested_refs length = %d, want 2", refs.Len())
	}
	first, second := refs.Get(0).Message(), refs.Get(1).Message()
	for path, want := range map[string]any{
		"byte_size":             int64(2048),
		"object_ref.uri":        "gs://bucket/object.png",
		"object_ref.version":    "1700000000000000",
		"object_ref.authorizer": "project.us.connection",
		"object_ref.details":    `{"content_type":"image/png"}`,
	} {
		if got := get(t, first, path).Interface(); got != want {
			t.Errorf("nested_refs[0].%s = %v, want %v", path, got, want)
		}
	}
	if got := get(t, second, "attribute_path").String(); got != "gen_ai.output.messages" {
		t.Errorf("nested_refs[1].attribute_path = %q", got)
	}
	if has(t, second, "object_ref") {
		t.Error("nested_refs[1].object_ref is set, want NULL")
	}
}

// Sibling STRUCTs share the sub-field names attributes, attributes_schema and
// dropped_attributes_count. Decoded against the normalized descriptor that the
// write stream receives, every value must land in its own STRUCT, which holds
// only if each nested message type keeps a distinct name.
func TestEncodeSiblingStructsThroughNormalizedDescriptor(t *testing.T) {
	enc := newNestedEncoder(t)
	b, err := enc.Encode(transform.Row{
		"span_id":               "0102030405060708",
		"resource":              transform.Row{"attributes": `{"from":"resource"}`, "dropped_attributes_count": int64(1)},
		"instrumentation_scope": transform.Row{"name": "otel-go", "attributes": `{"from":"scope"}`, "dropped_attributes_count": int64(2)},
		"events":                []transform.Row{{"name": "retry", "attributes": `{"from":"event"}`, "dropped_attributes_count": int64(3)}},
		"links":                 []transform.Row{{"span_id": "1112131415161718", "attributes": `{"from":"link"}`, "dropped_attributes_count": int64(4)}},
		"nested_refs":           []transform.Row{{"object_ref": transform.Row{"uri": "gs://bucket/o", "details": `{"from":"object_ref"}`}}},
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	msg := decodeNormalized(t, enc, b)
	only := func(name string) protoreflect.Message {
		t.Helper()
		l := msg.Get(msg.Descriptor().Fields().ByName(protoreflect.Name(name))).List()
		if l.Len() != 1 {
			t.Fatalf("%s length = %d, want 1", name, l.Len())
		}
		return l.Get(0).Message()
	}
	for _, c := range []struct {
		where string
		msg   protoreflect.Message
		path  string
		want  any
	}{
		{"row", msg, "resource.attributes", `{"from":"resource"}`},
		{"row", msg, "resource.dropped_attributes_count", int64(1)},
		{"row", msg, "instrumentation_scope.attributes", `{"from":"scope"}`},
		{"row", msg, "instrumentation_scope.dropped_attributes_count", int64(2)},
		{"events[0]", only("events"), "attributes", `{"from":"event"}`},
		{"events[0]", only("events"), "dropped_attributes_count", int64(3)},
		{"links[0]", only("links"), "attributes", `{"from":"link"}`},
		{"links[0]", only("links"), "dropped_attributes_count", int64(4)},
		{"nested_refs[0]", only("nested_refs"), "object_ref.details", `{"from":"object_ref"}`},
	} {
		if got := get(t, c.msg, c.path).Interface(); got != c.want {
			t.Errorf("%s: %s = %v, want %v", c.where, c.path, got, c.want)
		}
	}

	seen := make(map[string]bool)
	for _, nt := range enc.Descriptor().GetNestedType() {
		if seen[nt.GetName()] {
			t.Errorf("nested type %q is defined more than once", nt.GetName())
		}
		seen[nt.GetName()] = true
	}
}

// Sibling STRUCTs that each hold a STRUCT sub-field of the same name but a
// different shape need distinct message types. Naming nested types without
// their parent would give both the same type and encode one with the other's
// layout.
func TestDescriptorScopesNestedStructNames(t *testing.T) {
	enc, err := New(&storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("resource", tStruct, nullable,
			col("meta", tStruct, nullable, col("origin", tString, nullable))),
		col("instrumentation_scope", tStruct, nullable,
			col("meta", tStruct, nullable, col("depth", tInt64, nullable))),
	}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := enc.Encode(transform.Row{
		"resource":              transform.Row{"meta": transform.Row{"origin": "sdk"}},
		"instrumentation_scope": transform.Row{"meta": transform.Row{"depth": int64(7)}},
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	msg := decodeNormalized(t, enc, b)
	if got := get(t, msg, "resource.meta.origin").String(); got != "sdk" {
		t.Errorf("resource.meta.origin = %q, want sdk", got)
	}
	if got := get(t, msg, "instrumentation_scope.meta.depth").Int(); got != 7 {
		t.Errorf("instrumentation_scope.meta.depth = %d, want 7", got)
	}
	resMeta := get(t, msg, "resource.meta").Message().Descriptor().FullName()
	scopeMeta := get(t, msg, "instrumentation_scope.meta").Message().Descriptor().FullName()
	if resMeta == scopeMeta {
		t.Errorf("both meta sub-fields use message type %s", resMeta)
	}
}

// decode decodes b against the encoder's own descriptor.
func decode(t *testing.T, enc *Encoder, b []byte) protoreflect.Message {
	t.Helper()
	msg := dynamicpb.NewMessage(enc.md)
	if err := proto.Unmarshal(b, msg); err != nil {
		t.Fatalf("round trip failed: %v", err)
	}
	return msg
}

// decodeNormalized decodes b against the normalized descriptor the encoder
// hands to the write stream, which is the only view of the bytes the service
// has.
func decodeNormalized(t *testing.T, enc *Encoder, b []byte) protoreflect.Message {
	t.Helper()
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:        proto.String("normalized.proto"),
		Syntax:      proto.String("proto2"),
		MessageType: []*descriptorpb.DescriptorProto{enc.Descriptor()},
	}, nil)
	if err != nil {
		t.Fatalf("normalized descriptor does not form a valid file: %v", err)
	}
	msg := dynamicpb.NewMessage(fd.Messages().Get(0))
	if err := proto.Unmarshal(b, msg); err != nil {
		t.Fatalf("decoding against the normalized descriptor: %v", err)
	}
	return msg
}

// get returns the value at a dotted path of singular fields, failing the test
// if a step does not exist or is unset.
func get(t *testing.T, msg protoreflect.Message, path string) protoreflect.Value {
	t.Helper()
	names := strings.Split(path, ".")
	for _, name := range names[:len(names)-1] {
		if !has(t, msg, name) {
			t.Fatalf("%s: %q is unset", path, name)
		}
		msg = msg.Get(msg.Descriptor().Fields().ByName(protoreflect.Name(name))).Message()
	}
	last := names[len(names)-1]
	if !has(t, msg, last) {
		t.Fatalf("%s: %q is unset", path, last)
	}
	return msg.Get(msg.Descriptor().Fields().ByName(protoreflect.Name(last)))
}

// has reports whether the named field is set on msg.
func has(t *testing.T, msg protoreflect.Message, name string) bool {
	t.Helper()
	fd := msg.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		t.Fatalf("%s has no field %q", msg.Descriptor().FullName(), name)
	}
	return msg.Has(fd)
}

// Quarantine rows must encode against the published quarantine schema, with
// every absent optional column left NULL rather than empty.
func TestEncodeQuarantineRow(t *testing.T) {
	enc, err := New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	o := opts()
	o.ExporterInstance = "collector-7"
	o.MaxRowBytes = 1 << 20

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("GET /cart")
	span.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	span.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	span.Attributes().PutInt("http.status_code", 200)

	_, rejects := transform.SpanRows(td, o)
	if len(rejects) != 1 {
		t.Fatalf("rejections = %+v, want the span without a trace ID", rejects)
	}
	rows := transform.SpanQuarantineRows(td, []transform.QuarantineEntry{{Rejection: rejects[0]}}, o)
	if len(rows) != 1 {
		t.Fatalf("got %d quarantine rows, want 1", len(rows))
	}
	b, err := enc.Encode(rows[0])
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	norm := decodeNormalized(t, enc, b)
	for path, want := range map[string]string{
		"signal":            "spans",
		"error_code":        "INVALID_TRACE_ID",
		"error_message":     "invalid_id: trace_id",
		"service_name":      "checkout",
		"span_id":           "0102030405060708",
		"raw_attributes":    `{"http.status_code":"200"}`,
		"exporter_instance": "collector-7",
	} {
		if got := get(t, norm, path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	wantIngest := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC).UnixMicro()
	if got := get(t, norm, "ingest_time").Int(); got != wantIngest {
		t.Errorf("ingest_time = %d, want %d", got, wantIngest)
	}
	if got := get(t, norm, "raw_payload").String(); !strings.Contains(got, `"spanId":"0102030405060708"`) {
		t.Errorf("raw_payload = %q, want the span as OTLP/JSON", got)
	}
	for _, name := range []string{"trace_id", "payload_ref"} {
		if has(t, norm, name) {
			t.Errorf("%s is set, want NULL", name)
		}
	}

	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1 << 63))
	lr.Body().SetStr("disk full")
	_, logRejects := transform.LogRows(ld, o)
	if len(logRejects) != 1 {
		t.Fatalf("rejections = %+v, want the record with an overflowing time", logRejects)
	}
	entries := []transform.QuarantineEntry{{Rejection: logRejects[0], Detail: "seen twice"}}
	logRows := transform.LogQuarantineRows(ld, entries, o)
	if len(logRows) != 1 {
		t.Fatalf("got %d quarantine rows, want 1", len(logRows))
	}
	lb, err := enc.Encode(logRows[0])
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	logNorm := decodeNormalized(t, enc, lb)
	for path, want := range map[string]string{
		"signal":         "logs",
		"error_code":     "TIMESTAMP_OVERFLOW",
		"error_message":  "timestamp_overflow: time_unix_nano: seen twice",
		"raw_attributes": "{}",
	} {
		if got := get(t, logNorm, path).String(); got != want {
			t.Errorf("log %s = %q, want %q", path, got, want)
		}
	}
	if got := get(t, logNorm, "raw_payload").String(); !strings.Contains(got, `"disk full"`) {
		t.Errorf("log raw_payload = %q, want the record as OTLP/JSON", got)
	}
	for _, name := range []string{"service_name", "trace_id", "span_id", "payload_ref"} {
		if has(t, logNorm, name) {
			t.Errorf("log %s is set, want NULL", name)
		}
	}
}

type stubOffloader struct {
	refs []transform.PayloadRef
}

func (s stubOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return s.refs, nil
}

func (s stubOffloader) OffloadLog(_ context.Context, _ plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return s.refs, nil
}

func TestEncodeSpanAndLogRowsWithPayloadRefs(t *testing.T) {
	ref := transform.PayloadRef{
		AttributePath: "attributes.gen_ai.prompt",
		PartIndex:     0,
		MIMEType:      "application/json",
		StorageMode:   "gcs_object_ref",
		ByteSize:      16384,
		SHA256:        strings.Repeat("c", 64),
		ObjectRef: transform.ObjectRef{
			URI:        "gs://bucket/offload/prompt-1.json",
			Version:    "101",
			Authorizer: "projects/my-proj/locations/us/connections/gcs",
			Details:    `{"gcs_metadata":{"content_type":"application/json"}}`,
		},
	}
	o := opts()
	o.PayloadOffloader = stubOffloader{refs: []transform.PayloadRef{ref}}

	td := ptrace.NewTraces()
	span := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	span.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	span.SetName("chat")
	span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	span.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))

	spanRows, rejects := transform.SpanRows(td, o)
	if len(rejects) != 0 || len(spanRows) != 1 {
		t.Fatalf("SpanRows = (%d, %v), want (1, nil)", len(spanRows), rejects)
	}
	spanEnc, err := New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	sb, err := spanEnc.Encode(spanRows[0])
	if err != nil {
		t.Fatalf("spanEnc.Encode: %v", err)
	}
	spanNorm := decodeNormalized(t, spanEnc, sb)
	spanRefList := spanNorm.Get(spanNorm.Descriptor().Fields().ByName("object_refs")).List()
	if spanRefList.Len() != 1 {
		t.Fatalf("span object_refs len = %d, want 1", spanRefList.Len())
	}
	spanRefMsg := spanRefList.Get(0).Message()
	if got := get(t, spanRefMsg, "uri").String(); got != "gs://bucket/offload/prompt-1.json" {
		t.Errorf("span object_refs[0].uri = %q", got)
	}
	if got := get(t, spanRefMsg, "version").String(); got != "101" {
		t.Errorf("span object_refs[0].version = %q, want 101", got)
	}

	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr.Body().SetStr("ok")
	logRows, logRejects := transform.LogRows(ld, o)
	if len(logRejects) != 0 || len(logRows) != 1 {
		t.Fatalf("LogRows = (%d, %v), want (1, nil)", len(logRows), logRejects)
	}
	logEnc, err := New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	lb, err := logEnc.Encode(logRows[0])
	if err != nil {
		t.Fatalf("logEnc.Encode: %v", err)
	}
	logNorm := decodeNormalized(t, logEnc, lb)
	logRefList := logNorm.Get(logNorm.Descriptor().Fields().ByName("object_refs")).List()
	if logRefList.Len() != 1 {
		t.Fatalf("log object_refs len = %d, want 1", logRefList.Len())
	}
	if got := get(t, logRefList.Get(0).Message(), "authorizer").String(); got != "projects/my-proj/locations/us/connections/gcs" {
		t.Errorf("log object_refs[0].authorizer = %q", got)
	}

	qo := opts()
	qo.QuarantinePayloadOffloader = func(_ context.Context, _ string, _ []byte) transform.ObjectRef {
		return ref.ObjectRef
	}
	qRows := transform.SpanQuarantineRows(td, []transform.QuarantineEntry{{Rejection: transform.Rejection{Index: 0, Reason: transform.ReasonRowBytes, Limit: 10, Actual: 20}}}, qo)
	qEnc, err := New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	qb, err := qEnc.Encode(qRows[0])
	if err != nil {
		t.Fatalf("qEnc.Encode: %v", err)
	}
	qNorm := decodeNormalized(t, qEnc, qb)
	if has(t, qNorm, "raw_payload") {
		t.Errorf("quarantine raw_payload is set when offloaded, want NULL")
	}
	if got := get(t, qNorm, "payload_ref.uri").String(); got != "gs://bucket/offload/prompt-1.json" {
		t.Errorf("quarantine payload_ref.uri = %q", got)
	}
}

func TestEncodeRepeatedScalarsAndStructSlices(t *testing.T) {
	ts := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "tags", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "counts", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "scores", Type: storagepb.TableFieldSchema_DOUBLE, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "flags", Type: storagepb.TableFieldSchema_BOOL, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "blobs", Type: storagepb.TableFieldSchema_BYTES, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "mixed", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "empty_list", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "meta", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_NULLABLE, Fields: []*storagepb.TableFieldSchema{
				{Name: "k", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			}},
			{Name: "items", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_REPEATED, Fields: []*storagepb.TableFieldSchema{
				{Name: "id", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
			}},
		},
	}

	enc, err := New(ts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := ProtoDescriptorFor(ts); err != nil {
		t.Fatalf("ProtoDescriptorFor: %v", err)
	}

	type customStringSlice []string
	for _, tc := range []struct {
		name string
		row  transform.Row
	}{
		{
			name: "typed slices and map[string]any structs",
			row: transform.Row{
				"tags":       []string{"alpha", "beta"},
				"counts":     []int64{10, 20},
				"scores":     []float64{1.5, 2.5},
				"flags":      []bool{true, false},
				"blobs":      [][]byte{{1, 2}, {3, 4}},
				"mixed":      []any{"x", "y"},
				"empty_list": nil,
				"meta":       map[string]any{"k": "v"},
				"items":      []map[string]any{{"id": 1}, {"id": int64(2)}},
			},
		},
		{
			name: "int slice and custom reflect slice",
			row: transform.Row{
				"tags":   customStringSlice{"custom1", "custom2"},
				"counts": []int{3, 4},
				"items":  nil,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := enc.Encode(tc.row)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if len(b) == 0 {
				t.Fatal("expected non-empty wire bytes")
			}
		})
	}
}

func TestEncodeInt32FieldAndOverflowRejection(t *testing.T) {
	// DATE maps to Proto2 int32 in adapt.StorageSchemaToProto2Descriptor.
	ts := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "day", Type: storagepb.TableFieldSchema_DATE, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "days", Type: storagepb.TableFieldSchema_DATE, Mode: storagepb.TableFieldSchema_REPEATED},
		},
	}
	enc, err := New(ts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, valid := range []transform.Row{
		{"day": int32(19000), "days": []int32{1, 2}},
		{"day": int64(19000)},
		{"day": int(19000)},
	} {
		if _, err := enc.Encode(valid); err != nil {
			t.Fatalf("Encode(%v) unexpected error: %v", valid, err)
		}
	}

	for _, invalid := range []transform.Row{
		{"day": int64(math.MaxInt32) + 1},
		{"day": int64(math.MinInt32) - 1},
		{"day": int(math.MaxInt32) + 1},
		{"day": "not-an-int32"},
		{"days": []int64{int64(math.MaxInt32) + 5}},
		{"days": []int{int(math.MinInt32) - 5}},
		{"days": []any{"bad-int32"}},
	} {
		if _, err := enc.Encode(invalid); err == nil {
			t.Fatalf("Encode(%v) succeeded, want int32 error", invalid)
		}
	}
}

func TestEncodeValidationErrors(t *testing.T) {
	if _, err := New(&storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{{Name: "bad"}},
	}); err == nil {
		t.Fatal("expected error for schema field without type")
	}
	if _, err := ProtoDescriptorFor(&storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{{Name: "bad"}},
	}); err == nil {
		t.Fatal("expected ProtoDescriptorFor error for schema field without type")
	}

	ts := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "s", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "i", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "d", Type: storagepb.TableFieldSchema_DOUBLE, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "b", Type: storagepb.TableFieldSchema_BOOL, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "raw", Type: storagepb.TableFieldSchema_BYTES, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "rep_s", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "rep_i", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "rec", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_NULLABLE, Fields: []*storagepb.TableFieldSchema{
				{Name: "inner", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			}},
			{Name: "recs", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_REPEATED, Fields: []*storagepb.TableFieldSchema{
				{Name: "inner", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			}},
		},
	}
	enc, err := New(ts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for name, row := range map[string]transform.Row{
		"wrong string type":        {"s": 123},
		"wrong int64 type":         {"i": "123"},
		"wrong double type":        {"d": "1.5"},
		"wrong bool type":          {"b": "true"},
		"wrong bytes type":         {"raw": "bytes"},
		"non-slice repeated":       {"rep_s": 123},
		"bad element in []any":     {"rep_s": []any{123}},
		"bad element in []string":  {"rep_i": []string{"not-int"}},
		"bad element in []int64":   {"rep_s": []int64{1}},
		"bad element in []int":     {"rep_s": []int{1}},
		"bad element in []int32":   {"rep_s": []int32{1}},
		"bad element in []float64": {"rep_s": []float64{1.0}},
		"bad element in []bool":    {"rep_s": []bool{true}},
		"bad element in [][]byte":  {"rep_s": [][]byte{{1}}},
		"bad element in reflect":   {"rep_i": []uint{1}},
		"wrong singular struct":    {"rec": "not-a-row"},
		"bad nested struct field":  {"rec": transform.Row{"inner": 999}},
		"wrong repeated struct":    {"recs": "not-a-list"},
		"bad repeated struct elem": {"recs": []transform.Row{{"inner": 999}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := enc.Encode(row); err == nil {
				t.Fatalf("Encode(%v) succeeded, want error", row)
			}
		})
	}
}

func BenchmarkEncodeSpanRow(b *testing.B) {
	enc, err := New(schema.SpansTableSchema())
	if err != nil {
		b.Fatal(err)
	}
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("POST /v1/chat/completions")
	span.SetTraceID(pcommon.TraceID{1, 2, 3})
	span.SetSpanID(pcommon.SpanID{4, 5, 6})
	span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	span.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	span.Attributes().PutStr("gen_ai.request.model", "gpt-4o")
	rows, _ := transform.SpanRows(td, opts())

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := enc.Encode(rows[0]); err != nil {
			b.Fatal(err)
		}
	}
}

func TestEncodeMetricRow(t *testing.T) {
	enc, err := New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	row := transform.Row{
		"timestamp":               int64(1_700_000_000_000_000),
		"time_unix_nano":          int64(1_700_000_000_000_000_000),
		"receive_time":            int64(1_700_000_001_000_000),
		"receive_time_unix_nano":  int64(1_700_000_001_000_000_000),
		"service_name":            "checkout",
		"metric_name":             "gen_ai.client.operation.duration",
		"metric_type":             "HISTOGRAM",
		"aggregation_temporality": "DELTA",
		"is_monotonic":            true,
		"flags":                   int64(0),
		"attributes":              `{"gen_ai.provider.name":"gcp.vertex_ai"}`,
		"count":                   int64(3),
		"sum":                     1.75,
		"explicit_bounds":         []float64{0.25, 0.5, 1.0},
		"bucket_counts":           []int64{1, 1, 1, 0},
		"exp_positive": transform.Row{
			"offset":        int64(1),
			"bucket_counts": []int64{2, 3},
		},
		"summary_quantiles": []transform.Row{
			{"quantile": 0.95, "value": 0.9},
		},
		"exemplars": []transform.Row{
			{
				"time":                int64(1_700_000_000_000_000),
				"time_unix_nano":      int64(1_700_000_000_000_000_000),
				"value_double":        0.42,
				"trace_id":            "0102030405060708090a0b0c0d0e0f10",
				"span_id":             "0102030405060708",
				"filtered_attributes": "{}",
			},
		},
		"resource": transform.Row{
			"attributes":               `{"service.name":"checkout"}`,
			"dropped_attributes_count": int64(0),
		},
		"instrumentation_scope": transform.Row{
			"name":                     "otel-genai",
			"attributes":               "{}",
			"dropped_attributes_count": int64(0),
		},
		"point_fingerprint": "fp1:0123456789abcdef",
	}

	b, err := enc.Encode(row)
	if err != nil {
		t.Fatalf("Encode metric row: %v", err)
	}
	norm := decodeNormalized(t, enc, b)
	if got := get(t, norm, "metric_name").String(); got != "gen_ai.client.operation.duration" {
		t.Errorf("metric_name = %q", got)
	}
	if got := get(t, norm, "is_monotonic").Bool(); !got {
		t.Errorf("is_monotonic = %v, want true", got)
	}
	if bounds := norm.Get(norm.Descriptor().Fields().ByName("explicit_bounds")).List(); bounds.Len() != 3 {
		t.Errorf("explicit_bounds len = %d, want 3", bounds.Len())
	}
	if buckets := norm.Get(norm.Descriptor().Fields().ByName("bucket_counts")).List(); buckets.Len() != 4 {
		t.Errorf("bucket_counts len = %d, want 4", buckets.Len())
	}
}

func TestEncodeMetricNonFiniteFloats(t *testing.T) {
	enc, err := New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	const ts = pcommon.Timestamp(1_700_000_000_000_000_000)
	md := pmetric.NewMetrics()
	sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()

	gm := sm.Metrics().AppendEmpty()
	gm.SetName("m.gauge.nonfinite")
	g := gm.SetEmptyGauge()
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetDoubleValue(v)
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(ts)
		ex.SetDoubleValue(v)
	}

	rows, rejects := transform.MetricRows(md, opts())
	if len(rejects) != 0 || len(rows) != 3 {
		t.Fatalf("MetricRows() rows=%d rejects=%+v", len(rows), rejects)
	}

	checks := []func(float64) bool{
		math.IsNaN,
		func(v float64) bool { return math.IsInf(v, 1) },
		func(v float64) bool { return math.IsInf(v, -1) },
	}
	for i, check := range checks {
		b, err := enc.Encode(rows[i])
		if err != nil {
			t.Fatalf("Encode(rows[%d]) error = %v", i, err)
		}
		norm := decodeNormalized(t, enc, b)
		if got := get(t, norm, "value_double").Float(); !check(got) {
			t.Errorf("rows[%d] decoded value_double = %v", i, got)
		}
		exList := norm.Get(norm.Descriptor().Fields().ByName("exemplars")).List()
		if exList.Len() != 1 {
			t.Fatalf("rows[%d] exemplars len = %d, want 1", i, exList.Len())
		}
		if got := get(t, exList.Get(0).Message(), "value_double").Float(); !check(got) {
			t.Errorf("rows[%d] decoded exemplars[0].value_double = %v", i, got)
		}
	}
}

func TestEncodeNullableScalarNil(t *testing.T) {
	enc := newNestedEncoder(t)
	b, err := enc.Encode(transform.Row{
		"span_id": "0102030405060708",
		"status": transform.Row{
			"code":      nil,
			"code_name": "OK",
			"message":   nil,
		},
	})
	if err != nil {
		t.Fatalf("Encode with nil nullable scalars failed: %v", err)
	}
	norm := decodeNormalized(t, enc, b)
	statusMsg := get(t, norm, "status").Message()
	if has(t, statusMsg, "code") || has(t, statusMsg, "message") {
		t.Errorf("nil nullable subfields should stay unset, got status=%v", statusMsg)
	}
	if got := get(t, norm, "status.code_name").String(); got != "OK" {
		t.Errorf("status.code_name = %q, want OK", got)
	}

	if _, err := enc.Encode(transform.Row{"span_id": nil}); err == nil {
		t.Fatal("Encode with nil required scalar unexpectedly succeeded")
	}
}

func TestSchemaMismatchCaseInsensitiveAndNestedStruct(t *testing.T) {
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("span_id", tString, required),
		col("duration_nano", tInt64, required),
		col("parent_span_id", tString, nullable),
		col("resource", tStruct, nullable,
			col("attributes", tJSON, nullable),
			col("attributes_schema", tJSON, nullable),
		),
	}}

	t.Run("case-insensitive column names pass", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("SPAN_ID", tString, required),
			col("DURATION_NANO", tInt64, nullable),
			col("PARENT_SPAN_ID", tString, nullable),
			col("RESOURCE", tStruct, nullable,
				col("ATTRIBUTES", tJSON, nullable),
				col("Attributes_Schema", tJSON, nullable),
			),
		}}
		if got := SchemaMismatch(want, have); len(got) != 0 {
			t.Errorf("case-insensitive match reported mismatch: %v", got)
		}
	})

	t.Run("nested struct and type/mode drift detected", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("span_id", tString, required),
			col("duration_nano", tString, required),
			col("parent_span_id", tString, required),
			col("resource", tStruct, nullable,
				col("attributes", tJSON, nullable),
			),
		}}
		got := strings.Join(SchemaMismatch(want, have), ";")
		for _, sub := range []string{"duration_nano", "parent_span_id", "resource.attributes_schema"} {
			if !strings.Contains(got, sub) {
				t.Errorf("SchemaMismatch = %q, want %q reported", got, sub)
			}
		}
	})
}

type v1TestOffloader struct{}

func (v1TestOffloader) OffloadSpan(_ context.Context, span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	span.Attributes().PutStr("large", "<offloaded:gs://bucket/spans/obj>")
	return []transform.PayloadRef{{
		AttributePath: "attributes.large",
		ObjectRef: transform.ObjectRef{
			URI:        "gs://bucket/spans/obj",
			Version:    "1",
			Authorizer: "projects/p/locations/us/connections/c",
			Details:    `{"gcs_metadata":{"content_type":"text/plain; charset=utf-8","size":128,"md5_hash":"0123456789abcdef0123456789abcdef"}}`,
		},
	}}, nil
}

func (v1TestOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	lr.Body().SetStr("<offloaded:gs://bucket/logs/obj>")
	return []transform.PayloadRef{{
		AttributePath: "body",
		ObjectRef: transform.ObjectRef{
			URI:        "gs://bucket/logs/obj",
			Version:    "2",
			Authorizer: "projects/p/locations/us/connections/c",
			Details:    `{"gcs_metadata":{"content_type":"text/plain; charset=utf-8","size":256,"md5_hash":"fedcba9876543210fedcba9876543210"}}`,
		},
	}}, nil
}

func TestEncodeContractV1CandidateAllFourTables(t *testing.T) {
	fixed := time.Date(2026, 11, 13, 5, 0, 0, 0, time.UTC)
	ts := pcommon.Timestamp(1_700_000_000_000_000_000)

	// 1. Spans V1 with object_refs
	spanEnc, err := New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("New(SpansTableSchema): %v", err)
	}
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("GET /checkout")
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	sp.SetStartTimestamp(ts)
	sp.SetEndTimestamp(ts + 1_000_000)
	sp.Attributes().PutStr("large", strings.Repeat("x", 64))

	sOpts := transform.Options{
		Limits:           transform.DefaultLimits(),
		Now:              func() time.Time { return fixed },
		Contract:         schema.ContractV1Candidate,
		PayloadOffloader: v1TestOffloader{},
	}
	sRows, sRej := transform.SpanRows(td, sOpts)
	if len(sRej) != 0 || len(sRows) != 1 {
		t.Fatalf("SpanRows = (%d, %+v)", len(sRows), sRej)
	}
	sb, err := spanEnc.Encode(sRows[0])
	if err != nil {
		t.Fatalf("spanEnc.Encode: %v", err)
	}
	sNorm := decodeNormalized(t, spanEnc, sb)
	if refs := sNorm.Get(sNorm.Descriptor().Fields().ByName("object_refs")).List(); refs.Len() != 1 {
		t.Fatalf("decoded object_refs len = %d, want 1", refs.Len())
	}

	// 2. Logs V1: upstream insert_id, synthesized id1: insert_id, SynthesizeInsertID=false NULL insert_id, and object_refs
	logEnc, err := New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("New(LogsTableSchema): %v", err)
	}
	ld := plog.NewLogs()
	lrs := ld.ResourceLogs().AppendEmpty()
	lrs.Resource().Attributes().PutStr("service.name", "edge")
	lsl := lrs.ScopeLogs().AppendEmpty()
	l1 := lsl.LogRecords().AppendEmpty()
	l1.SetTimestamp(ts)
	l1.Body().SetStr("with upstream id")
	l1.Attributes().PutStr("logging.googleapis.com/insertId", "up-1")
	l2 := lsl.LogRecords().AppendEmpty()
	l2.SetTimestamp(ts)
	l2.Body().SetStr("without upstream id")

	lOptsSynth := transform.Options{
		Limits:             transform.DefaultLimits(),
		Now:                func() time.Time { return fixed },
		Contract:           schema.ContractV1Candidate,
		SynthesizeInsertID: true,
		PayloadOffloader:   v1TestOffloader{},
	}
	lRows, lRej := transform.LogRows(ld, lOptsSynth)
	if len(lRej) != 0 || len(lRows) != 2 {
		t.Fatalf("LogRows(synth=true) = (%d, %+v)", len(lRows), lRej)
	}
	for i, r := range lRows {
		lb, err := logEnc.Encode(r)
		if err != nil {
			t.Fatalf("logEnc.Encode[%d]: %v", i, err)
		}
		lNorm := decodeNormalized(t, logEnc, lb)
		gotID := get(t, lNorm, "insert_id").String()
		if i == 0 && gotID != "up-1" {
			t.Errorf("row 0 insert_id = %q, want up-1", gotID)
		}
		if i == 1 && (!strings.HasPrefix(gotID, "id1:") || len(gotID) != 26) {
			t.Errorf("row 1 insert_id = %q, want 26-byte id1:...", gotID)
		}
	}

	lOptsNoSynth := lOptsSynth
	lOptsNoSynth.SynthesizeInsertID = false
	lOptsNoSynth.PayloadOffloader = nil
	lRowsNoSynth, _ := transform.LogRows(ld, lOptsNoSynth)
	lbNoSynth, err := logEnc.Encode(lRowsNoSynth[1])
	if err != nil {
		t.Fatalf("logEnc.Encode(synth=false): %v", err)
	}
	lNormNoSynth := decodeNormalized(t, logEnc, lbNoSynth)
	if has(t, lNormNoSynth, "insert_id") {
		t.Errorf("SynthesizeInsertID=false row unexpectedly set insert_id=%q", get(t, lNormNoSynth, "insert_id").String())
	}

	// 3. Metrics V1 (42 vs "42" distinct point_fingerprint)
	metEnc, err := New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("New(MetricsTableSchema): %v", err)
	}
	md := pmetric.NewMetrics()
	mrm := md.ResourceMetrics().AppendEmpty()
	mrm.Resource().Attributes().PutStr("service.name", "checkout")
	gm := mrm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	gm.SetName("req.count")
	g := gm.SetEmptyGauge()
	dp1 := g.DataPoints().AppendEmpty()
	dp1.SetTimestamp(ts)
	dp1.SetIntValue(1)
	dp1.Attributes().PutInt("k", 42)
	dp2 := g.DataPoints().AppendEmpty()
	dp2.SetTimestamp(ts)
	dp2.SetIntValue(1)
	dp2.Attributes().PutStr("k", "42")

	mRows, mRej := transform.MetricRows(md, transform.Options{
		Limits:   transform.DefaultLimits(),
		Now:      func() time.Time { return fixed },
		Contract: schema.ContractV1Candidate,
	})
	if len(mRej) != 0 || len(mRows) != 2 {
		t.Fatalf("MetricRows = (%d, %+v)", len(mRows), mRej)
	}
	var fps [2]string
	for i, r := range mRows {
		mb, err := metEnc.Encode(r)
		if err != nil {
			t.Fatalf("metEnc.Encode[%d]: %v", i, err)
		}
		mNorm := decodeNormalized(t, metEnc, mb)
		fps[i] = get(t, mNorm, "point_fingerprint").String()
	}
	if fps[0] == fps[1] {
		t.Fatalf("encoded v1 metric point_fingerprints collided for 42 vs \"42\": %q", fps[0])
	}

	// 4. Quarantine V1
	qEnc, err := New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("New(QuarantineTableSchema): %v", err)
	}
	qOpts := transform.Options{
		Limits:   transform.DefaultLimits(),
		Now:      func() time.Time { return fixed },
		Contract: schema.ContractV1Candidate,
		QuarantinePayloadOffloader: func(_ context.Context, _ string, _ []byte) transform.ObjectRef {
			return transform.ObjectRef{
				URI:     "gs://bucket/q.json",
				Version: "9",
				Details: `{"gcs_metadata":{"content_type":"application/json","size":42,"md5_hash":"0123456789abcdef0123456789abcdef"}}`,
			}
		},
	}
	qRows := transform.SpanQuarantineRows(td, []transform.QuarantineEntry{{Rejection: transform.Rejection{Index: 0, Reason: transform.ReasonRowBytes}}}, qOpts)
	if len(qRows) != 1 {
		t.Fatalf("SpanQuarantineRows = %d, want 1", len(qRows))
	}
	if _, err := qEnc.Encode(qRows[0]); err != nil {
		t.Fatalf("qEnc.Encode: %v", err)
	}
}

// Verifies that adapt.StorageSchemaToProto2Descriptor enables packed encoding on
// repeated scalar metric fields and that EncodeMetricWire matches both
// Encoder.Encode and dynamicpb in decoded equality AND serialized byte length.
func TestEncodeMetricWireMatchesPlanAndDynamicPBPackedWireBytes(t *testing.T) {
	metEnc, err := New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("New(MetricsTableSchema): %v", err)
	}

	for _, name := range []string{"explicit_bounds", "bucket_counts"} {
		fd := metEnc.md.Fields().ByName(protoreflect.Name(name))
		if fd == nil {
			t.Fatalf("missing field %q", name)
		}
		if !fd.IsPacked() {
			t.Fatalf("MetricsTableSchema field %q IsPacked() = false, want true", name)
		}
	}
	for _, parentName := range []string{"exp_positive", "exp_negative"} {
		pfd := metEnc.md.Fields().ByName(protoreflect.Name(parentName))
		if pfd == nil {
			t.Fatalf("missing field %q", parentName)
		}
		bfd := pfd.Message().Fields().ByName("bucket_counts")
		if bfd == nil || !bfd.IsPacked() {
			t.Fatalf("%s.bucket_counts IsPacked() = false, want true", parentName)
		}
	}

	fixed := time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC)
	ts := pcommon.Timestamp(1_700_000_000_000_000_000)

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("http")

	mh := sm.Metrics().AppendEmpty()
	mh.SetName("http.latency")
	h := mh.SetEmptyHistogram()
	h.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	hdp := h.DataPoints().AppendEmpty()
	hdp.SetStartTimestamp(ts)
	hdp.SetTimestamp(ts + 1_000_000)
	hdp.SetCount(10)
	hdp.SetSum(42.5)
	hdp.SetMin(0.5)
	hdp.SetMax(15.0)
	hdp.ExplicitBounds().FromRaw([]float64{1.0, 5.0, 10.0})
	hdp.BucketCounts().FromRaw([]uint64{2, 3, 4, 1})

	me := sm.Metrics().AppendEmpty()
	me.SetName("http.exp_latency")
	eh := me.SetEmptyExponentialHistogram()
	eh.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
	ehdp := eh.DataPoints().AppendEmpty()
	ehdp.SetStartTimestamp(ts)
	ehdp.SetTimestamp(ts + 1_000_000)
	ehdp.SetCount(7)
	ehdp.SetSum(19.25)
	ehdp.SetScale(2)
	ehdp.SetZeroCount(1)
	ehdp.SetZeroThreshold(0.01)
	ehdp.Positive().SetOffset(-1)
	ehdp.Positive().BucketCounts().FromRaw([]uint64{1, 2, 0, 3})
	ehdp.Negative().SetOffset(1)
	ehdp.Negative().BucketCounts().FromRaw([]uint64{0, 1, 0})

	mOpts := transform.Options{
		Limits:   transform.DefaultLimits(),
		Now:      func() time.Time { return fixed },
		Contract: schema.ContractV1Candidate,
	}
	mRows, mRej := transform.MetricRows(md, mOpts)
	if len(mRej) != 0 || len(mRows) != 2 {
		t.Fatalf("MetricRows = (%d, %+v)", len(mRows), mRej)
	}
	streamWire, _, sRej, sDrops := transform.StreamMetricRows(md, mOpts, 0, metEnc)
	if len(sRej) != 0 || len(sDrops) != 0 || len(streamWire) != 2 {
		t.Fatalf("StreamMetricRows = (%d, %+v, %+v)", len(streamWire), sRej, sDrops)
	}

	dynMD := buildDynamicDescriptor(t, metEnc.Descriptor())
	for i := range mRows {
		dynBytes, err := metEnc.encodeDynamicPB(mRows[i])
		if err != nil {
			t.Fatalf("metric[%d] encodeDynamicPB: %v", i, err)
		}
		planBytes, err := metEnc.Encode(mRows[i])
		if err != nil {
			t.Fatalf("metric[%d] Encode: %v", i, err)
		}
		if len(streamWire[i]) != len(dynBytes) || len(planBytes) != len(dynBytes) {
			t.Errorf("metric[%d] wire length mismatch: stream=%d plan=%d dynamicpb=%d",
				i, len(streamWire[i]), len(planBytes), len(dynBytes))
		}
		wantMsg := dynamicpb.NewMessage(dynMD)
		if err := proto.Unmarshal(dynBytes, wantMsg); err != nil {
			t.Fatalf("metric[%d] unmarshal dyn: %v", i, err)
		}
		gotPlanMsg := dynamicpb.NewMessage(dynMD)
		if err := proto.Unmarshal(planBytes, gotPlanMsg); err != nil {
			t.Fatalf("metric[%d] unmarshal plan: %v", i, err)
		}
		gotStreamMsg := dynamicpb.NewMessage(dynMD)
		if err := proto.Unmarshal(streamWire[i], gotStreamMsg); err != nil {
			t.Fatalf("metric[%d] unmarshal stream: %v", i, err)
		}
		if !proto.Equal(gotPlanMsg, wantMsg) || !proto.Equal(gotStreamMsg, wantMsg) {
			t.Errorf("metric[%d] proto equality mismatch", i)
		}
	}
}

func TestEncodeMetricWireExemplarValueTypes(t *testing.T) {
	metEnc, err := New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	const ts = pcommon.Timestamp(1_700_000_000_000_000_000)
	fixed := time.Unix(1_700_000_000, 0).UTC()

	md := pmetric.NewMetrics()
	sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("http.requests")
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(ts)
	dp.SetDoubleValue(1.5)

	exDouble := dp.Exemplars().AppendEmpty()
	exDouble.SetTimestamp(ts + 1)
	exDouble.SetDoubleValue(12.5)
	exDouble.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	exDouble.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	exDouble.FilteredAttributes().PutStr("k", "double")

	exDoubleZero := dp.Exemplars().AppendEmpty()
	exDoubleZero.SetTimestamp(ts + 2)
	exDoubleZero.SetDoubleValue(0)

	exInt := dp.Exemplars().AppendEmpty()
	exInt.SetTimestamp(ts + 3)
	exInt.SetIntValue(-42)
	exInt.FilteredAttributes().PutStr("k", "int")

	exIntZero := dp.Exemplars().AppendEmpty()
	exIntZero.SetTimestamp(ts + 4)
	exIntZero.SetIntValue(0)

	exEmpty := dp.Exemplars().AppendEmpty()
	exEmpty.SetTimestamp(ts + 5)
	exEmpty.FilteredAttributes().PutStr("k", "empty")

	mOpts := transform.Options{
		Limits:   transform.DefaultLimits(),
		Now:      func() time.Time { return fixed },
		Contract: schema.ContractV1Candidate,
	}
	mRows, mRej := transform.MetricRows(md, mOpts)
	if len(mRej) != 0 || len(mRows) != 1 {
		t.Fatalf("MetricRows = (%d, %+v)", len(mRows), mRej)
	}
	streamWire, _, sRej, sDrops := transform.StreamMetricRows(md, mOpts, 0, metEnc)
	if len(sRej) != 0 || len(sDrops) != 0 || len(streamWire) != 1 {
		t.Fatalf("StreamMetricRows = (%d, %+v, %+v)", len(streamWire), sRej, sDrops)
	}

	dynMD := buildDynamicDescriptor(t, metEnc.Descriptor())
	dynBytes, err := metEnc.encodeDynamicPB(mRows[0])
	if err != nil {
		t.Fatalf("encodeDynamicPB: %v", err)
	}
	planBytes, err := metEnc.Encode(mRows[0])
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Report three-way parity mismatches non-fatally (with want, plan, and
	// stream messages) so the named per-exemplar assertions below still run
	// to pinpoint which case regressed.
	decoded := checkWireParity(t, "exemplar value types", dynMD, dynBytes, planBytes, streamWire[0])

	wantCases := []struct {
		name       string
		hasDouble  bool
		wantDouble float64
		hasInt     bool
		wantInt    int64
	}{
		{name: "double_nonzero", hasDouble: true, wantDouble: 12.5},
		{name: "double_zero", hasDouble: true, wantDouble: 0},
		{name: "int_negative", hasInt: true, wantInt: -42},
		{name: "int_zero", hasInt: true, wantInt: 0},
		{name: "empty", hasDouble: false, hasInt: false},
	}

	exField := dynMD.Fields().ByName("exemplars")
	for _, enc := range []struct {
		name string
		msg  *dynamicpb.Message
	}{
		{name: "stream", msg: decoded.stream},
		{name: "plan", msg: decoded.plan},
	} {
		exList := enc.msg.Get(exField).List()
		if exList.Len() != len(wantCases) {
			t.Errorf("%s: exemplars len = %d, want %d", enc.name, exList.Len(), len(wantCases))
			continue
		}
		for i, tc := range wantCases {
			exMsg := exList.Get(i).Message()
			if gotHasDouble := has(t, exMsg, "value_double"); gotHasDouble != tc.hasDouble {
				t.Errorf("%s/%s: has(value_double) = %v, want %v", enc.name, tc.name, gotHasDouble, tc.hasDouble)
			} else if tc.hasDouble {
				if got := get(t, exMsg, "value_double").Float(); got != tc.wantDouble {
					t.Errorf("%s/%s: value_double = %v, want %v", enc.name, tc.name, got, tc.wantDouble)
				}
			}
			if gotHasInt := has(t, exMsg, "value_int64"); gotHasInt != tc.hasInt {
				t.Errorf("%s/%s: has(value_int64) = %v, want %v", enc.name, tc.name, gotHasInt, tc.hasInt)
			} else if tc.hasInt {
				if got := get(t, exMsg, "value_int64").Int(); got != tc.wantInt {
					t.Errorf("%s/%s: value_int64 = %d, want %d", enc.name, tc.name, got, tc.wantInt)
				}
			}
		}
	}

	// Guard against future pdata releases introducing a new ExemplarValueType
	// constant without updating the switches in internal/protoenc/wire_encoder.go
	// and internal/transform/metrics.go (writeHashExemplarsV1, encodeExemplarsV1).
	//
	// Because the covered set is derived directly from dp.Exemplars() exercised
	// above, adding support for any new ExemplarValueType requires adding a real
	// exemplar fixture and wantCases assertion here paired with updating both
	// switches in internal/protoenc/wire_encoder.go and internal/transform/metrics.go.
	t.Run("known_pmetric_exemplar_value_types_are_exhaustive", func(t *testing.T) {
		exercised := make(map[pmetric.ExemplarValueType]bool, dp.Exemplars().Len())
		for i := range dp.Exemplars().Len() {
			exercised[dp.Exemplars().At(i).ValueType()] = true
		}
		for v := pmetric.ExemplarValueType(0); v < 16; v++ {
			if name := v.String(); name != "" && !exercised[v] {
				t.Errorf("unhandled pmetric.ExemplarValueType %d (%q): update switches in internal/protoenc/wire_encoder.go and internal/transform/metrics.go and add an exemplar case above", v, name)
			}
		}
	})
}

func TestContractV1_1WireEncodingAndParity(t *testing.T) {
	t.Run("spans", func(t *testing.T) {
		encV1, err := New(schema.SpansTableSchemaForContract(schema.ContractV1))
		if err != nil {
			t.Fatal(err)
		}
		encV11, err := New(schema.SpansTableSchemaForContract(schema.ContractV1_1))
		if err != nil {
			t.Fatal(err)
		}
		if !encV1.SupportsStreaming(schema.SignalSpans) || !encV11.SupportsStreaming(schema.SignalSpans) {
			t.Fatalf("SupportsStreaming v1=%v v1.1=%v, want both true", encV1.SupportsStreaming(schema.SignalSpans), encV11.SupportsStreaming(schema.SignalSpans))
		}

		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4})
		sp.SetSpanID(pcommon.SpanID{5, 6, 7, 8})
		sp.SetName("op")
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		sp.Attributes().PutStr("big", strings.Repeat("a", 30))

		o := opts()
		o.Limits.MaxValueBytes = 10
		o.Limits.OnOversize = transform.OnOversizeTruncate
		rows, rejects := transform.SpanRows(td, o)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows rejects=%+v len=%d", rejects, len(rows))
		}
		streamedV11, _, sRej, sDrops := transform.StreamSpanRows(td, o, 0, encV11)
		if len(sRej) != 0 || len(sDrops) != 0 || len(streamedV11) != 1 {
			t.Fatalf("StreamSpanRows rej=%+v drops=%+v len=%d", sRej, sDrops, len(streamedV11))
		}

		planBytes, err := encV11.Encode(rows[0])
		if err != nil {
			t.Fatalf("encV11.Encode: %v", err)
		}
		wireBytes := streamedV11[0]
		dynBytes, err := encV11.encodeDynamicPB(rows[0])
		if err != nil {
			t.Fatalf("encV11.encodeDynamicPB: %v", err)
		}
		for _, tc := range []struct {
			name string
			raw  []byte
		}{{"plan", planBytes}, {"wire", wireBytes}, {"dyn", dynBytes}} {
			msg := dynamicpb.NewMessage(encV11.md)
			if err := proto.Unmarshal(tc.raw, msg); err != nil {
				t.Fatalf("%s unmarshal: %v", tc.name, err)
			}
			fd := encV11.md.Fields().ByName("is_truncated")
			if fd == nil || !msg.Has(fd) || !msg.Get(fd).Bool() {
				t.Errorf("%s: is_truncated has=%v val=%v, want true", tc.name, fd != nil && msg.Has(fd), fd != nil && msg.Get(fd).Bool())
			}
		}

		// ContractV1 encoder must never emit is_truncated and keeps byte-for-byte identity on untruncated spans.
		oBig := opts()
		oBig.Limits.MaxValueBytes = 256
		oBig.Limits.OnOversize = transform.OnOversizeTruncate
		v1Stream, _, _, _ := transform.StreamSpanRows(td, oBig, 0, encV1)
		v11Stream, _, _, _ := transform.StreamSpanRows(td, oBig, 0, encV11)
		if len(v1Stream) != 1 || len(v11Stream) != 1 || string(v1Stream[0]) != string(v11Stream[0]) {
			t.Errorf("untruncated wire bytes differ between ContractV1 and ContractV1_1")
		}
	})

	t.Run("logs", func(t *testing.T) {
		encV11, err := New(schema.LogsTableSchemaForContract(schema.ContractV1_1))
		if err != nil {
			t.Fatal(err)
		}
		if !encV11.SupportsStreaming(schema.SignalLogs) {
			t.Fatal("logs ContractV1_1 SupportsStreaming = false, want true")
		}
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(strings.Repeat("b", 30))

		o := opts()
		o.SynthesizeInsertID = true
		o.Limits.MaxValueBytes = 10
		o.Limits.OnOversize = transform.OnOversizeTruncate
		rows, rejects := transform.LogRows(ld, o)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("LogRows rejects=%+v len=%d", rejects, len(rows))
		}
		streamedV11, _, sRej, sDrops := transform.StreamLogRows(ld, o, 0, encV11)
		if len(sRej) != 0 || len(sDrops) != 0 || len(streamedV11) != 1 {
			t.Fatalf("StreamLogRows rej=%+v drops=%+v len=%d", sRej, sDrops, len(streamedV11))
		}
		planBytes, err := encV11.Encode(rows[0])
		if err != nil {
			t.Fatal(err)
		}
		wireBytes := streamedV11[0]
		for _, tc := range []struct {
			name string
			raw  []byte
		}{{"plan", planBytes}, {"wire", wireBytes}} {
			msg := dynamicpb.NewMessage(encV11.md)
			if err := proto.Unmarshal(tc.raw, msg); err != nil {
				t.Fatalf("%s unmarshal: %v", tc.name, err)
			}
			fd := encV11.md.Fields().ByName("is_truncated")
			if fd == nil || !msg.Has(fd) || !msg.Get(fd).Bool() {
				t.Errorf("%s: is_truncated not set true", tc.name)
			}
		}

		encV1, err := New(schema.LogsTableSchemaForContract(schema.ContractV1))
		if err != nil {
			t.Fatal(err)
		}
		oBig := opts()
		oBig.SynthesizeInsertID = true
		oBig.Limits.MaxValueBytes = 256
		oBig.Limits.OnOversize = transform.OnOversizeTruncate
		v1Stream, _, _, _ := transform.StreamLogRows(ld, oBig, 0, encV1)
		v11Stream, _, _, _ := transform.StreamLogRows(ld, oBig, 0, encV11)
		if len(v1Stream) != 1 || len(v11Stream) != 1 || string(v1Stream[0]) != string(v11Stream[0]) {
			t.Errorf("untruncated log wire bytes differ between ContractV1 and ContractV1_1")
		}
	})

	t.Run("metrics", func(t *testing.T) {
		encV11, err := New(schema.MetricsTableSchemaForContract(schema.ContractV1_1))
		if err != nil {
			t.Fatal(err)
		}
		if !encV11.SupportsStreaming(schema.SignalMetrics) {
			t.Fatal("metrics ContractV1_1 SupportsStreaming = false, want true")
		}
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc")
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m.lat")
		m.SetDescription(strings.Repeat("d", 30))
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(7)

		o := opts()
		o.Limits.MaxValueBytes = 10
		o.Limits.OnOversize = transform.OnOversizeTruncate
		rows, rejects := transform.MetricRows(md, o)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("MetricRows rejects=%+v len=%d", rejects, len(rows))
		}
		streamedV11, _, sRej, sDrops := transform.StreamMetricRows(md, o, 0, encV11)
		if len(sRej) != 0 || len(sDrops) != 0 || len(streamedV11) != 1 {
			t.Fatalf("StreamMetricRows rej=%+v drops=%+v len=%d", sRej, sDrops, len(streamedV11))
		}
		planBytes, err := encV11.Encode(rows[0])
		if err != nil {
			t.Fatal(err)
		}
		wireBytes := streamedV11[0]
		for _, tc := range []struct {
			name string
			raw  []byte
		}{{"plan", planBytes}, {"wire", wireBytes}} {
			msg := dynamicpb.NewMessage(encV11.md)
			if err := proto.Unmarshal(tc.raw, msg); err != nil {
				t.Fatalf("%s unmarshal: %v", tc.name, err)
			}
			fd := encV11.md.Fields().ByName("is_truncated")
			if fd == nil || !msg.Has(fd) || !msg.Get(fd).Bool() {
				t.Errorf("%s: is_truncated not set true", tc.name)
			}
		}

		encV1, err := New(schema.MetricsTableSchemaForContract(schema.ContractV1))
		if err != nil {
			t.Fatal(err)
		}
		oBig := opts()
		oBig.Limits.MaxValueBytes = 256
		oBig.Limits.OnOversize = transform.OnOversizeTruncate
		v1Stream, _, _, _ := transform.StreamMetricRows(md, oBig, 0, encV1)
		v11Stream, _, _, _ := transform.StreamMetricRows(md, oBig, 0, encV11)
		if len(v1Stream) != 1 || len(v11Stream) != 1 || string(v1Stream[0]) != string(v11Stream[0]) {
			t.Errorf("untruncated metric wire bytes differ between ContractV1 and ContractV1_1")
		}
	})
}
