// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package protoenc

import (
	"strings"
	"testing"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func uppercaseTableSchema(ts *storagepb.TableSchema) *storagepb.TableSchema {
	cloned := proto.Clone(ts).(*storagepb.TableSchema)
	var walk func([]*storagepb.TableFieldSchema)
	walk = func(fields []*storagepb.TableFieldSchema) {
		for _, f := range fields {
			f.Name = strings.ToUpper(f.GetName())
			walk(f.GetFields())
		}
	}
	walk(cloned.GetFields())
	return cloned
}

func assertMessagesEqual(t *testing.T, label string, enc *Encoder, a, b []byte) {
	t.Helper()
	ma := dynamicpb.NewMessage(enc.md)
	if err := proto.Unmarshal(a, ma); err != nil {
		t.Fatalf("%s unmarshal a: %v", label, err)
	}
	mb := dynamicpb.NewMessage(enc.md)
	if err := proto.Unmarshal(b, mb); err != nil {
		t.Fatalf("%s unmarshal b: %v", label, err)
	}
	if !proto.Equal(ma, mb) {
		t.Fatalf("%s wire mismatch:\na=%v\nb=%v", label, ma, mb)
	}
}

func fieldByColumnName(t *testing.T, md protoreflect.MessageDescriptor, colName string) protoreflect.FieldDescriptor {
	t.Helper()
	fds := md.Fields()
	for i := 0; i < fds.Len(); i++ {
		fd := fds.Get(i)
		if fieldColumnName(fd) == colName {
			return fd
		}
	}
	t.Fatalf("message %q has no field with column name %q", md.FullName(), colName)
	return nil
}

func collectDescriptorColumnNames(dp *descriptorpb.DescriptorProto) map[string]string {
	out := make(map[string]string)
	var walk func(prefix string, d *descriptorpb.DescriptorProto)
	walk = func(prefix string, d *descriptorpb.DescriptorProto) {
		nestedByType := make(map[string]*descriptorpb.DescriptorProto, len(d.GetNestedType()))
		for _, nt := range d.GetNestedType() {
			nestedByType[nt.GetName()] = nt
		}
		for _, f := range d.GetField() {
			colName := ""
			if opts := f.GetOptions(); opts != nil && proto.HasExtension(opts, storagepb.E_ColumnName) {
				if v, ok := proto.GetExtension(opts, storagepb.E_ColumnName).(string); ok {
					colName = v
				}
			}
			key := prefix + f.GetName()
			if colName != "" {
				out[prefix+colName] = f.GetName()
				key = prefix + colName
			}
			if f.GetType() == descriptorpb.FieldDescriptorProto_TYPE_MESSAGE {
				typeName := f.GetTypeName()
				if idx := strings.LastIndex(typeName, "."); idx >= 0 {
					typeName = typeName[idx+1:]
				}
				if nt, ok := nestedByType[typeName]; ok {
					walk(key+".", nt)
				}
			}
		}
	}
	walk("", dp)
	return out
}

func nestedStructSchema(depth int) *storagepb.TableSchema {
	leaf := col("val", tString, nullable)
	cur := col("child", tStruct, nullable, leaf, col("tag", tString, nullable))
	for level := depth - 1; level >= 1; level-- {
		cur = col("child", tStruct, nullable, cur, col("tag", tString, nullable))
	}
	return &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		cur,
		col("tag", tString, nullable),
	}}
}

func nestedMixedCaseRow(depth int) transform.Row {
	cur := transform.Row{
		"Tag": "leaf",
		"val": "deep-value",
	}
	for level := depth - 1; level >= 0; level-- {
		cur = transform.Row{
			"Tag":   "lvl",
			"child": cur,
		}
	}
	return cur
}

func TestCaseInsensitiveColumnLookupAndStreaming(t *testing.T) {
	t.Run("uppercase canonical spans v1 and v1.1", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			contract schema.Contract
		}{
			{name: "v1", contract: schema.ContractV1},
			{name: "v1.1", contract: schema.ContractV1_1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				want := schema.SpansTableSchemaForContract(tc.contract)
				have := uppercaseTableSchema(want)

				if diff := SchemaMismatch(want, have); len(diff) != 0 {
					t.Fatalf("SchemaMismatch(want, upper) = %v, want empty", diff)
				}
				enc, err := New(have)
				if err != nil {
					t.Fatalf("New(upper spans): %v", err)
				}
				if !enc.SupportsStreaming(schema.SignalSpans) {
					t.Fatalf("SupportsStreaming(spans) = false for uppercase canonical %s schema, want true", tc.name)
				}

				td := ptrace.NewTraces()
				rs := td.ResourceSpans().AppendEmpty()
				rs.Resource().Attributes().PutStr("service.name", "checkout")
				sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4})
				sp.SetSpanID(pcommon.SpanID{5, 6, 7, 8})
				sp.SetName("GET /items")
				sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
				sp.Attributes().PutStr("big", strings.Repeat("x", 30))
				ev := sp.Events().AppendEmpty()
				ev.SetName("ev")
				ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_500_000_000))

				o := opts()
				o.Contract = tc.contract
				if tc.contract == schema.ContractV1_1 {
					o.Limits.MaxValueBytes = 10
					o.Limits.OnOversize = transform.OnOversizeTruncate
				}
				rows, rejects := transform.SpanRows(td, o)
				if len(rejects) != 0 || len(rows) != 1 {
					t.Fatalf("SpanRows rejects=%+v len=%d", rejects, len(rows))
				}

				planBytes, err := enc.Encode(rows[0])
				if err != nil {
					t.Fatalf("Encode(lowercase row against uppercase schema): %v", err)
				}
				dynBytes, err := enc.encodeDynamicPB(rows[0])
				if err != nil {
					t.Fatalf("encodeDynamicPB(lowercase row against uppercase schema): %v", err)
				}
				assertMessagesEqual(t, "plan vs dynamicpb", enc, planBytes, dynBytes)

				streamed, _, sRej, sDrops := transform.StreamSpanRows(td, o, 0, enc)
				if len(sRej) != 0 || len(sDrops) != 0 || len(streamed) != 1 {
					t.Fatalf("StreamSpanRows rej=%+v drops=%+v len=%d", sRej, sDrops, len(streamed))
				}
				assertMessagesEqual(t, "plan vs stream", enc, planBytes, streamed[0])
			})
		}
	})

	t.Run("uppercase canonical logs and metrics", func(t *testing.T) {
		for _, contract := range []schema.Contract{schema.ContractV1, schema.ContractV1_1} {
			logHave := uppercaseTableSchema(schema.LogsTableSchemaForContract(contract))
			logEnc, err := New(logHave)
			if err != nil {
				t.Fatalf("New(upper logs %v): %v", contract, err)
			}
			if !logEnc.SupportsStreaming(schema.SignalLogs) {
				t.Fatalf("SupportsStreaming(logs) = false for uppercase %v", contract)
			}

			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "auth")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr("hello")

			o := opts()
			o.Contract = contract
			lRows, lRej := transform.LogRows(ld, o)
			if len(lRej) != 0 || len(lRows) != 1 {
				t.Fatalf("LogRows rej=%+v len=%d", lRej, len(lRows))
			}
			lPlan, err := logEnc.Encode(lRows[0])
			if err != nil {
				t.Fatalf("log Encode: %v", err)
			}
			lDyn, err := logEnc.encodeDynamicPB(lRows[0])
			if err != nil {
				t.Fatalf("log encodeDynamicPB: %v", err)
			}
			lStream, _, lsRej, lsDrops := transform.StreamLogRows(ld, o, 0, logEnc)
			if len(lsRej) != 0 || len(lsDrops) != 0 || len(lStream) != 1 {
				t.Fatalf("StreamLogRows rej=%+v drops=%+v len=%d", lsRej, lsDrops, len(lStream))
			}
			assertMessagesEqual(t, "logs plan vs dyn", logEnc, lPlan, lDyn)
			assertMessagesEqual(t, "logs plan vs stream", logEnc, lPlan, lStream[0])

			metHave := uppercaseTableSchema(schema.MetricsTableSchemaForContract(contract))
			metEnc, err := New(metHave)
			if err != nil {
				t.Fatalf("New(upper metrics %v): %v", contract, err)
			}
			if !metEnc.SupportsStreaming(schema.SignalMetrics) {
				t.Fatalf("SupportsStreaming(metrics) = false for uppercase %v", contract)
			}

			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("service.name", "billing")
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("requests_total")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetDoubleValue(42.5)

			mRows, mRej := transform.MetricRows(md, o)
			if len(mRej) != 0 || len(mRows) != 1 {
				t.Fatalf("MetricRows rej=%+v len=%d", mRej, len(mRows))
			}
			mPlan, err := metEnc.Encode(mRows[0])
			if err != nil {
				t.Fatalf("metric Encode: %v", err)
			}
			mDyn, err := metEnc.encodeDynamicPB(mRows[0])
			if err != nil {
				t.Fatalf("metric encodeDynamicPB: %v", err)
			}
			mStream, _, msRej, msDrops := transform.StreamMetricRows(md, o, 0, metEnc)
			if len(msRej) != 0 || len(msDrops) != 0 || len(mStream) != 1 {
				t.Fatalf("StreamMetricRows rej=%+v drops=%+v len=%d", msRej, msDrops, len(mStream))
			}
			assertMessagesEqual(t, "metrics plan vs dyn", metEnc, mPlan, mDyn)
			assertMessagesEqual(t, "metrics plan vs stream", metEnc, mPlan, mStream[0])
		}
	})

	t.Run("mixed case row keys and nested structs", func(t *testing.T) {
		lowerSchema := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("span_id", tString, required),
			col("resource", tStruct, nullable,
				col("attributes", tJSON, nullable),
			),
			col("events", tStruct, repeated,
				col("name", tString, nullable),
			),
		}}
		upperSchema := uppercaseTableSchema(lowerSchema)

		for _, tc := range []struct {
			name    string
			ts      *storagepb.TableSchema
			row     transform.Row
			spanCol string
			resCol  string
			attrCol string
			evCol   string
			evNmCol string
		}{
			{
				name: "mixed row against lower schema",
				ts:   lowerSchema,
				row: transform.Row{
					"Span_Id":  "abc",
					"ReSoUrCe": transform.Row{"AtTrIbUtEs": `{"k":"v"}`},
					"EvEnTs":   []transform.Row{{"NaMe": "e1"}},
				},
				spanCol: "span_id",
				resCol:  "resource",
				attrCol: "attributes",
				evCol:   "events",
				evNmCol: "name",
			},
			{
				name: "lower row against upper schema",
				ts:   upperSchema,
				row: transform.Row{
					"span_id":  "abc",
					"resource": transform.Row{"attributes": `{"k":"v"}`},
					"events":   []transform.Row{{"name": "e1"}},
				},
				spanCol: "SPAN_ID",
				resCol:  "RESOURCE",
				attrCol: "ATTRIBUTES",
				evCol:   "EVENTS",
				evNmCol: "NAME",
			},
			{
				name: "mixed row against upper schema",
				ts:   upperSchema,
				row: transform.Row{
					"Span_Id":  "abc",
					"Resource": transform.Row{"Attributes": `{"k":"v"}`},
					"Events":   []transform.Row{{"Name": "e1"}},
				},
				spanCol: "SPAN_ID",
				resCol:  "RESOURCE",
				attrCol: "ATTRIBUTES",
				evCol:   "EVENTS",
				evNmCol: "NAME",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				enc, err := New(tc.ts)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				gotPlan, err := enc.Encode(tc.row)
				if err != nil {
					t.Fatalf("Encode: %v", err)
				}
				gotDyn, err := enc.encodeDynamicPB(tc.row)
				if err != nil {
					t.Fatalf("encodeDynamicPB: %v", err)
				}
				assertMessagesEqual(t, tc.name, enc, gotPlan, gotDyn)

				norm := decodeNormalized(t, enc, gotPlan)
				spanFD := fieldByColumnName(t, norm.Descriptor(), tc.spanCol)
				if got := norm.Get(spanFD).String(); got != "abc" {
					t.Errorf("%s = %q, want %q", tc.spanCol, got, "abc")
				}
				resFD := fieldByColumnName(t, norm.Descriptor(), tc.resCol)
				if !norm.Has(resFD) {
					t.Fatalf("%s unset", tc.resCol)
				}
				resMsg := norm.Get(resFD).Message()
				attrFD := fieldByColumnName(t, resMsg.Descriptor(), tc.attrCol)
				if got := resMsg.Get(attrFD).String(); got != `{"k":"v"}` {
					t.Errorf("%s.%s = %q, want %q", tc.resCol, tc.attrCol, got, `{"k":"v"}`)
				}
				evFD := fieldByColumnName(t, norm.Descriptor(), tc.evCol)
				evList := norm.Get(evFD).List()
				if evList.Len() != 1 {
					t.Fatalf("%s len = %d, want 1", tc.evCol, evList.Len())
				}
				evMsg := evList.Get(0).Message()
				evNmFD := fieldByColumnName(t, evMsg.Descriptor(), tc.evNmCol)
				if got := evMsg.Get(evNmFD).String(); got != "e1" {
					t.Errorf("%s[0].%s = %q, want %q", tc.evCol, tc.evNmCol, got, "e1")
				}
			})
		}
	})

	t.Run("lowercase top-level with uppercase nested field enables streaming without mutating input", func(t *testing.T) {
		have := proto.Clone(schema.SpansTableSchema()).(*storagepb.TableSchema)
		mutatedNested := false
		for _, f := range have.GetFields() {
			if f.GetName() == "resource" {
				for _, nf := range f.GetFields() {
					if nf.GetName() == "attributes" {
						nf.Name = "ATTRIBUTES"
						mutatedNested = true
					}
				}
			}
		}
		if !mutatedNested {
			t.Fatal("failed to locate resource.attributes in canonical spans schema")
		}
		before := proto.Clone(have).(*storagepb.TableSchema)

		enc, err := New(have)
		if err != nil {
			t.Fatalf("New(nested uppercase spans): %v", err)
		}
		if !enc.SupportsStreaming(schema.SignalSpans) {
			t.Fatal("SupportsStreaming(spans) = false for nested uppercase canonical schema, want true")
		}
		if !proto.Equal(have, before) {
			t.Fatal("New mutated caller TableSchema in place")
		}

		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "orders")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{9, 8, 7, 6})
		sp.SetSpanID(pcommon.SpanID{5, 4, 3, 2})
		sp.SetName("POST /order")
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))

		o := opts()
		rows, rej := transform.SpanRows(td, o)
		if len(rej) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows rej=%+v len=%d", rej, len(rows))
		}
		planBytes, err := enc.Encode(rows[0])
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		streamed, _, sRej, sDrops := transform.StreamSpanRows(td, o, 0, enc)
		if len(sRej) != 0 || len(sDrops) != 0 || len(streamed) != 1 {
			t.Fatalf("StreamSpanRows rej=%+v drops=%+v len=%d", sRej, sDrops, len(streamed))
		}
		assertMessagesEqual(t, "nested uppercase plan vs stream", enc, planBytes, streamed[0])
		norm := decodeNormalized(t, enc, planBytes)
		if got := get(t, norm, "resource.ATTRIBUTES").String(); got != `{"service.name":"orders"}` {
			t.Errorf("resource.ATTRIBUTES = %q, want %q", got, `{"service.name":"orders"}`)
		}
	})

	t.Run("reordered uppercase canonical disables streaming", func(t *testing.T) {
		reordered := uppercaseTableSchema(schema.SpansTableSchema())
		reordered.Fields[0], reordered.Fields[1] = reordered.Fields[1], reordered.Fields[0]
		enc, err := New(reordered)
		if err != nil {
			t.Fatalf("New(reordered): %v", err)
		}
		if enc.SupportsStreaming(schema.SignalSpans) {
			t.Fatal("SupportsStreaming(spans) = true for reordered columns, want false")
		}
	})

	t.Run("duplicate case variant row keys rejected", func(t *testing.T) {
		ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("SPAN_ID", tString, required),
			col("NOTE", tString, nullable),
			col("RESOURCE", tStruct, nullable,
				col("ATTRIBUTES", tJSON, nullable),
			),
		}}
		enc, err := New(ts)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cases := []struct {
			name     string
			row      transform.Row
			wantSubs []string
		}{
			{
				name: "top-level exact and lowercase duplicate",
				row: transform.Row{
					"SPAN_ID": "a",
					"span_id": "b",
				},
				wantSubs: []string{`duplicate column "SPAN_ID" and "span_id" for schema column "SPAN_ID"`},
			},
			{
				name: "top-level mixed duplicates",
				row: transform.Row{
					"Span_Id": "a",
					"span_ID": "b",
				},
				wantSubs: []string{`duplicate column "Span_Id" and "span_ID" for schema column "SPAN_ID"`},
			},
			{
				name: "nested struct duplicate",
				row: transform.Row{
					"span_id": "a",
					"resource": transform.Row{
						"attributes": "{}",
						"ATTRIBUTES": `{"x":1}`,
					},
				},
				wantSubs: []string{`column "RESOURCE":`, `duplicate column "ATTRIBUTES" and "attributes" for schema column "ATTRIBUTES"`},
			},
			{
				name: "top-level nil and non-nil scalar duplicate",
				row: transform.Row{
					"SPAN_ID": "a",
					"NOTE":    nil,
					"note":    "hello",
				},
				wantSubs: []string{`duplicate column "NOTE" and "note" for schema column "NOTE"`},
			},
			{
				name: "top-level non-nil and nil scalar duplicate",
				row: transform.Row{
					"SPAN_ID": "a",
					"NOTE":    "hello",
					"note":    nil,
				},
				wantSubs: []string{`duplicate column "NOTE" and "note" for schema column "NOTE"`},
			},
			{
				name: "top-level both nil scalar duplicate",
				row: transform.Row{
					"SPAN_ID": "a",
					"NOTE":    nil,
					"note":    nil,
				},
				wantSubs: []string{`duplicate column "NOTE" and "note" for schema column "NOTE"`},
			},
			{
				name: "nested nil and non-nil attributes duplicate",
				row: transform.Row{
					"span_id": "a",
					"resource": transform.Row{
						"ATTRIBUTES": nil,
						"attributes": "{}",
					},
				},
				wantSubs: []string{`column "RESOURCE":`, `duplicate column "ATTRIBUTES" and "attributes" for schema column "ATTRIBUTES"`},
			},
			{
				name: "nested non-nil and nil attributes duplicate",
				row: transform.Row{
					"span_id": "a",
					"resource": transform.Row{
						"ATTRIBUTES": "{}",
						"attributes": nil,
					},
				},
				wantSubs: []string{`column "RESOURCE":`, `duplicate column "ATTRIBUTES" and "attributes" for schema column "ATTRIBUTES"`},
			},
			{
				name: "nullable struct nil and non-nil duplicate",
				row: transform.Row{
					"SPAN_ID":  "a",
					"RESOURCE": nil,
					"resource": transform.Row{"attributes": "{}"},
				},
				wantSubs: []string{`duplicate column "RESOURCE" and "resource" for schema column "RESOURCE"`},
			},
			{
				name: "nullable struct non-nil and nil duplicate",
				row: transform.Row{
					"SPAN_ID":  "a",
					"RESOURCE": transform.Row{"attributes": "{}"},
					"resource": nil,
				},
				wantSubs: []string{`duplicate column "RESOURCE" and "resource" for schema column "RESOURCE"`},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, errPlan := enc.Encode(tc.row)
				if errPlan == nil {
					t.Fatalf("Encode(%+v) succeeded, want duplicate column error", tc.row)
				}
				_, errDyn := enc.encodeDynamicPB(tc.row)
				if errDyn == nil {
					t.Fatalf("encodeDynamicPB(%+v) succeeded, want duplicate column error", tc.row)
				}
				for _, sub := range tc.wantSubs {
					if !strings.Contains(errPlan.Error(), sub) {
						t.Errorf("Encode error = %q, want substring %q", errPlan.Error(), sub)
					}
					if !strings.Contains(errDyn.Error(), sub) {
						t.Errorf("encodeDynamicPB error = %q, want substring %q", errDyn.Error(), sub)
					}
				}
			})
		}
	})

	t.Run("duplicate case variant schema columns rejected", func(t *testing.T) {
		topDup := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("span_id", tString, required),
			col("SPAN_ID", tString, nullable),
		}}
		if _, err := New(topDup); err == nil {
			t.Fatal("New(top-level duplicate ASCII-folded columns) succeeded, want error")
		} else if !strings.Contains(err.Error(), `duplicate column "SPAN_ID" (case-insensitive conflict with "span_id")`) {
			t.Errorf("New(top-level dup) error = %q, want duplicate conflict details", err.Error())
		}
		nestedDup := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("resource", tStruct, nullable,
				col("attributes", tJSON, nullable),
				col("ATTRIBUTES", tJSON, nullable),
			),
		}}
		if _, err := New(nestedDup); err == nil {
			t.Fatal("New(nested duplicate ASCII-folded columns) succeeded, want error")
		} else if !strings.Contains(err.Error(), `column "resource": duplicate column "ATTRIBUTES" (case-insensitive conflict with "attributes")`) {
			t.Errorf("New(nested dup) error = %q, want wrapped nested duplicate error", err.Error())
		}
	})

	t.Run("non-ASCII homoglyphs do not fold onto ASCII", func(t *testing.T) {
		// U+212A (Kelvin sign) folds to "k" under strings.ToLower, and U+017F
		// (long s, already lowercase) folds to "s" under strings.EqualFold.
		// BigQuery folding is ASCII-only.
		ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("k", tString, nullable),
			col("s", tString, nullable),
		}}
		enc, err := New(ts)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for _, key := range []string{"\u212a", "\u017f"} {
			wantErr := `column "` + key + `" is not present in the destination table schema`
			if _, err := enc.Encode(transform.Row{key: "val"}); err == nil {
				t.Fatalf("Encode accepted non-ASCII homoglyph %q for ASCII column", key)
			} else if !strings.Contains(err.Error(), wantErr) {
				t.Errorf("Encode(%q) error = %q, want substring %q", key, err.Error(), wantErr)
			}
			if _, err := enc.encodeDynamicPB(transform.Row{key: "val"}); err == nil {
				t.Fatalf("encodeDynamicPB accepted non-ASCII homoglyph %q for ASCII column", key)
			} else if !strings.Contains(err.Error(), wantErr) {
				t.Errorf("encodeDynamicPB(%q) error = %q, want substring %q", key, err.Error(), wantErr)
			}
		}

		// Both "k" and U+212A can coexist in the same schema without colliding.
		distinct := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("k", tString, nullable),
			col("\u212a", tString, nullable),
		}}
		encDistinct, err := New(distinct)
		if err != nil {
			t.Fatalf("New(k and Kelvin): %v", err)
		}
		row := transform.Row{"k": "ascii", "\u212a": "kelvin"}
		pBytes, err := encDistinct.Encode(row)
		if err != nil {
			t.Fatalf("Encode(k and Kelvin): %v", err)
		}
		dBytes, err := encDistinct.encodeDynamicPB(row)
		if err != nil {
			t.Fatalf("encodeDynamicPB(k and Kelvin): %v", err)
		}
		assertMessagesEqual(t, "k and Kelvin", encDistinct, pBytes, dBytes)

		colNames := collectDescriptorColumnNames(encDistinct.Descriptor())
		if _, ok := colNames["\u212a"]; !ok {
			t.Errorf("normalized Descriptor() missing E_ColumnName for U+212A: %+v", colNames)
		}
		norm := decodeNormalized(t, encDistinct, pBytes)
		kFD := fieldByColumnName(t, norm.Descriptor(), "k")
		if got := norm.Get(kFD).String(); got != "ascii" {
			t.Errorf("k = %q, want %q", got, "ascii")
		}
		kelvinFD := fieldByColumnName(t, norm.Descriptor(), "\u212a")
		if got := norm.Get(kelvinFD).String(); got != "kelvin" {
			t.Errorf("U+212A = %q, want %q", got, "kelvin")
		}
	})

	t.Run("folded fallback rolls back partial wire bytes without duplicating repeated fields", func(t *testing.T) {
		t.Run("flat repeated scalar plus mixed-case sibling", func(t *testing.T) {
			ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
				col("tags", tString, repeated),
				col("label", tString, nullable),
			}}
			enc, err := New(ts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for _, f := range enc.plan.fields {
				if f.nested != nil {
					t.Fatalf("expected flat schema without nested plans, found %q", f.name)
				}
			}
			row := transform.Row{
				"tags":  []string{"t1"},
				"Label": "ok",
			}
			gotPlan, err := enc.Encode(row)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			gotDyn, err := enc.encodeDynamicPB(row)
			if err != nil {
				t.Fatalf("encodeDynamicPB: %v", err)
			}
			assertMessagesEqual(t, "flat rollback plan vs dyn", enc, gotPlan, gotDyn)
			norm := decodeNormalized(t, enc, gotPlan)
			tagsFD := fieldByColumnName(t, norm.Descriptor(), "tags")
			list := norm.Get(tagsFD).List()
			if list.Len() != 1 || list.Get(0).String() != "t1" {
				t.Fatalf("tags = len %d, want single element [t1]", list.Len())
			}
			labelFD := fieldByColumnName(t, norm.Descriptor(), "label")
			if got := norm.Get(labelFD).String(); got != "ok" {
				t.Errorf("label = %q, want %q", got, "ok")
			}
		})

		t.Run("repeated nested struct plus mixed-case sibling", func(t *testing.T) {
			ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
				col("events", tStruct, repeated,
					col("name", tString, nullable),
				),
				col("label", tString, nullable),
			}}
			enc, err := New(ts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			row := transform.Row{
				"events": []transform.Row{{"name": "e1"}},
				"Label":  "ok",
			}
			gotPlan, err := enc.Encode(row)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			gotDyn, err := enc.encodeDynamicPB(row)
			if err != nil {
				t.Fatalf("encodeDynamicPB: %v", err)
			}
			assertMessagesEqual(t, "nested repeated rollback plan vs dyn", enc, gotPlan, gotDyn)
			norm := decodeNormalized(t, enc, gotPlan)
			evFD := fieldByColumnName(t, norm.Descriptor(), "events")
			list := norm.Get(evFD).List()
			if list.Len() != 1 {
				t.Fatalf("events len = %d, want 1", list.Len())
			}
			evMsg := list.Get(0).Message()
			nmFD := fieldByColumnName(t, evMsg.Descriptor(), "name")
			if got := evMsg.Get(nmFD).String(); got != "e1" {
				t.Errorf("events[0].name = %q, want %q", got, "e1")
			}
			labelFD := fieldByColumnName(t, norm.Descriptor(), "label")
			if got := norm.Get(labelFD).String(); got != "ok" {
				t.Errorf("label = %q, want %q", got, "ok")
			}
		})
	})

	t.Run("folded fallback enforces missing REQUIRED fields", func(t *testing.T) {
		cases := []struct {
			name    string
			ts      *storagepb.TableSchema
			row     transform.Row
			wantSub string
		}{
			{
				name: "standard missing required scalar with mixed-case sibling",
				ts: &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
					col("span_id", tString, required),
					col("label", tString, nullable),
				}},
				row:     transform.Row{"Label": "ok"},
				wantSub: `required field "span_id" not set`,
			},
			{
				name: "flexible missing required scalar with mixed-case sibling",
				ts: &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
					col("trace-id", tString, required),
					col("label-col", tString, nullable),
				}},
				row:     transform.Row{"Label-Col": "ok"},
				wantSub: `required field "trace-id" not set`,
			},
			{
				name: "folded nil required struct with mixed-case sibling",
				ts: &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
					col("meta", tStruct, required,
						col("id", tString, nullable),
					),
					col("label", tString, nullable),
				}},
				row:     transform.Row{"Label": "ok", "meta": nil},
				wantSub: `required field "meta" not set`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				enc, err := New(tc.ts)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				_, errPlan := enc.Encode(tc.row)
				if errPlan == nil {
					t.Fatalf("Encode(%+v) succeeded, want missing required error", tc.row)
				}
				if !strings.Contains(errPlan.Error(), tc.wantSub) {
					t.Errorf("Encode error = %q, want substring %q", errPlan.Error(), tc.wantSub)
				}
				if strings.Contains(errPlan.Error(), "col_") {
					t.Errorf("Encode error = %q leaked synthetic proto name", errPlan.Error())
				}
				if _, errDyn := enc.encodeDynamicPB(tc.row); errDyn == nil {
					t.Fatalf("encodeDynamicPB(%+v) succeeded, want missing required error", tc.row)
				}
			})
		}
	})

	t.Run("deep nested structs with mixed-case siblings scale linearly", func(t *testing.T) {
		const depth = 15
		enc, err := New(nestedStructSchema(depth))
		if err != nil {
			t.Fatalf("New(depth=%d): %v", depth, err)
		}
		row := nestedMixedCaseRow(depth)

		gotPlan, err := enc.Encode(row)
		if err != nil {
			t.Fatalf("Encode(depth=%d): %v", depth, err)
		}
		gotDyn, err := enc.encodeDynamicPB(row)
		if err != nil {
			t.Fatalf("encodeDynamicPB(depth=%d): %v", depth, err)
		}
		assertMessagesEqual(t, "deep nested mixed-case", enc, gotPlan, gotDyn)

		norm := decodeNormalized(t, enc, gotPlan)
		cur := norm
		for level := 0; level < depth; level++ {
			tagFD := fieldByColumnName(t, cur.Descriptor(), "tag")
			if got := cur.Get(tagFD).String(); got != "lvl" {
				t.Fatalf("level %d tag = %q, want %q", level, got, "lvl")
			}
			childFD := fieldByColumnName(t, cur.Descriptor(), "child")
			if !cur.Has(childFD) {
				t.Fatalf("level %d child unset", level)
			}
			cur = cur.Get(childFD).Message()
		}
		leafTagFD := fieldByColumnName(t, cur.Descriptor(), "tag")
		if got := cur.Get(leafTagFD).String(); got != "leaf" {
			t.Errorf("leaf tag = %q, want %q", got, "leaf")
		}
		valFD := fieldByColumnName(t, cur.Descriptor(), "val")
		if got := cur.Get(valFD).String(); got != "deep-value" {
			t.Errorf("leaf val = %q, want %q", got, "deep-value")
		}

		// Linear encoding allocates O(depth) scratch slices across the 15 levels;
		// exponential O(2^depth) re-encoding would allocate >100,000 objects.
		allocs := testing.AllocsPerRun(5, func() {
			if _, err := enc.Encode(row); err != nil {
				t.Fatalf("Encode: %v", err)
			}
		})
		const maxLinearAllocs = float64(depth * 20)
		if allocs > maxLinearAllocs {
			t.Fatalf("Encode(depth=%d) allocated %.0f objects/op (want <= %.0f for linear O(D) scaling)", depth, allocs, maxLinearAllocs)
		}
	})
}

func TestSchemaMismatchExtraRequiredAndASCIIFolding(t *testing.T) {
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("span_id", tString, required),
		col("resource", tStruct, nullable,
			col("attributes", tJSON, nullable),
		),
		col("events", tStruct, repeated,
			col("name", tString, nullable),
		),
	}}

	t.Run("extra top-level REQUIRED column rejected", func(t *testing.T) {
		have := proto.Clone(want).(*storagepb.TableSchema)
		have.Fields = append(have.Fields, col("tenant_id", tString, required))
		got := SchemaMismatch(want, have)
		joined := strings.Join(got, "; ")
		if !strings.Contains(joined, "tenant_id") || !strings.Contains(joined, "REQUIRED") {
			t.Fatalf("SchemaMismatch = %v, want extra REQUIRED tenant_id reported", got)
		}
	})

	t.Run("extra nested REQUIRED columns rejected", func(t *testing.T) {
		have := proto.Clone(want).(*storagepb.TableSchema)
		have.Fields[1].Fields = append(have.Fields[1].Fields, col("tenant_id", tString, required))
		have.Fields[2].Fields = append(have.Fields[2].Fields, col("event_id", tString, required))
		got := SchemaMismatch(want, have)
		joined := strings.Join(got, "; ")
		for _, sub := range []string{"resource.tenant_id", "events.event_id"} {
			if !strings.Contains(joined, sub) {
				t.Fatalf("SchemaMismatch = %v, want %q reported", got, sub)
			}
		}
	})

	t.Run("extra REQUIRED inside empty-want STRUCT rejected", func(t *testing.T) {
		wantEmptyStruct := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("resource", tStruct, nullable),
		}}
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("resource", tStruct, nullable,
				col("tenant_id", tString, required),
			),
		}}
		got := SchemaMismatch(wantEmptyStruct, have)
		joined := strings.Join(got, "; ")
		if !strings.Contains(joined, "resource.tenant_id") {
			t.Fatalf("SchemaMismatch = %v, want resource.tenant_id reported", got)
		}
	})

	t.Run("extra NULLABLE and REPEATED columns allowed", func(t *testing.T) {
		have := proto.Clone(want).(*storagepb.TableSchema)
		have.Fields = append(have.Fields,
			col("future_nullable", tString, nullable),
			col("future_repeated", tString, repeated),
			col("future_nullable_struct", tStruct, nullable,
				col("inner_required", tString, required),
			),
			col("future_repeated_struct", tStruct, repeated,
				col("inner_required", tString, required),
			),
		)
		have.Fields[1].Fields = append(have.Fields[1].Fields,
			col("extra_attr", tString, nullable),
			col("extra_tags", tString, repeated),
		)
		if got := SchemaMismatch(want, have); len(got) != 0 {
			t.Fatalf("SchemaMismatch = %v, want empty for additive nullable/repeated columns", got)
		}
	})

	t.Run("duplicate case-colliding columns in have rejected with first-wins comparison", func(t *testing.T) {
		wantNullable := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("span_id", tString, nullable),
			col("resource", tStruct, nullable,
				col("attributes", tJSON, nullable),
			),
		}}

		t.Run("wanted column duplicate type mismatch uses first-wins", func(t *testing.T) {
			have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
				col("SPAN_ID", tInt64, required),
				col("span_id", tString, nullable),
				col("resource", tStruct, nullable,
					col("attributes", tJSON, nullable),
				),
			}}
			got := SchemaMismatch(wantNullable, have)
			joined := strings.Join(got, "; ")
			for _, sub := range []string{
				`span_id (duplicate column, conflicts with "SPAN_ID")`,
				"span_id (type INT64, want STRING)",
			} {
				if !strings.Contains(joined, sub) {
					t.Fatalf("SchemaMismatch = %v, want %q reported", got, sub)
				}
			}
		})

		t.Run("wanted column duplicate mode mismatch uses first-wins", func(t *testing.T) {
			have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
				col("SPAN_ID", tString, required),
				col("span_id", tString, nullable),
				col("resource", tStruct, nullable,
					col("attributes", tJSON, nullable),
				),
			}}
			got := SchemaMismatch(wantNullable, have)
			joined := strings.Join(got, "; ")
			for _, sub := range []string{
				`span_id (duplicate column, conflicts with "SPAN_ID")`,
				"span_id (mode REQUIRED, want NULLABLE)",
			} {
				if !strings.Contains(joined, sub) {
					t.Fatalf("SchemaMismatch = %v, want %q reported", got, sub)
				}
			}
		})

		t.Run("nested wanted column duplicate rejected", func(t *testing.T) {
			have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
				col("span_id", tString, nullable),
				col("resource", tStruct, nullable,
					col("attributes", tJSON, nullable),
					col("ATTRIBUTES", tJSON, nullable),
				),
			}}
			got := SchemaMismatch(wantNullable, have)
			joined := strings.Join(got, "; ")
			wantSub := `resource.ATTRIBUTES (duplicate column, conflicts with "attributes")`
			if !strings.Contains(joined, wantSub) {
				t.Fatalf("SchemaMismatch = %v, want %q reported", got, wantSub)
			}
		})

		t.Run("extra top-level duplicate rejected", func(t *testing.T) {
			have := proto.Clone(wantNullable).(*storagepb.TableSchema)
			have.Fields = append(have.Fields,
				col("extra", tString, nullable),
				col("EXTRA", tString, nullable),
			)
			got := SchemaMismatch(wantNullable, have)
			joined := strings.Join(got, "; ")
			wantSub := `EXTRA (duplicate column, conflicts with "extra")`
			if !strings.Contains(joined, wantSub) {
				t.Fatalf("SchemaMismatch = %v, want %q reported", got, wantSub)
			}
		})

		t.Run("duplicate inside extra NULLABLE and REPEATED STRUCT rejected", func(t *testing.T) {
			have := proto.Clone(wantNullable).(*storagepb.TableSchema)
			have.Fields = append(have.Fields,
				col("extra_struct", tStruct, nullable,
					col("k", tString, nullable),
					col("K", tString, nullable),
				),
				col("extra_rep", tStruct, repeated,
					col("inner", tStruct, nullable,
						col("tag", tString, nullable),
						col("TAG", tString, nullable),
					),
				),
			)
			got := SchemaMismatch(wantNullable, have)
			joined := strings.Join(got, "; ")
			for _, sub := range []string{
				`extra_struct.K (duplicate column, conflicts with "k")`,
				`extra_rep.inner.TAG (duplicate column, conflicts with "tag")`,
			} {
				if !strings.Contains(joined, sub) {
					t.Fatalf("SchemaMismatch = %v, want %q reported", got, sub)
				}
			}
		})
	})

	t.Run("non-ASCII homoglyphs do not match ASCII columns", func(t *testing.T) {
		wantASCII := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("k", tString, nullable),
			col("s", tString, nullable),
		}}
		haveUnicode := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("\u212a", tString, required),
			col("\u017f", tString, nullable),
		}}
		got := SchemaMismatch(wantASCII, haveUnicode)
		joined := strings.Join(got, "; ")
		for _, sub := range []string{"k", "s", "\u212a (extra REQUIRED column)"} {
			if !strings.Contains(joined, sub) {
				t.Fatalf("SchemaMismatch(wantASCII, haveUnicode) = %v, want %q reported", got, sub)
			}
		}

		// Symmetric direction: homoglyphs on the want side must not match ASCII
		// columns in have either.
		wantUnicode := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("\u212a", tString, nullable),
			col("\u017f", tString, nullable),
		}}
		haveASCII := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("k", tString, required),
			col("s", tString, nullable),
		}}
		gotRev := SchemaMismatch(wantUnicode, haveASCII)
		joinedRev := strings.Join(gotRev, "; ")
		for _, sub := range []string{"\u212a", "\u017f", "k (extra REQUIRED column)"} {
			if !strings.Contains(joinedRev, sub) {
				t.Fatalf("SchemaMismatch(wantUnicode, haveASCII) = %v, want %q reported", gotRev, sub)
			}
		}
	})
}

func TestFlexibleColumnNames(t *testing.T) {
	ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("trace-id", tString, required),
		col("0_col", tInt64, nullable),
		col("space col", storagepb.TableFieldSchema_BOOL, nullable),
		col("resource", tStruct, nullable,
			col("service-name", tString, required),
			col("tag-list", tString, repeated),
		),
		col("events", tStruct, repeated,
			col("event-name", tString, required),
		),
	}}

	enc, err := New(ts)
	if err != nil {
		t.Fatalf("New(flexible columns): %v", err)
	}

	// Confirm adapt actually synthesized proto identifiers with E_ColumnName.
	sawExtension := false
	for i := 0; i < enc.md.Fields().Len(); i++ {
		fd := enc.md.Fields().Get(i)
		if opts := fd.Options(); opts != nil && proto.HasExtension(opts, storagepb.E_ColumnName) {
			sawExtension = true
			break
		}
	}
	if !sawExtension {
		t.Fatal("expected adapt.StorageSchemaToProto2Descriptor to populate storagepb.E_ColumnName")
	}

	exactRow := transform.Row{
		"trace-id":  "0123456789abcdef",
		"0_col":     int64(7),
		"space col": true,
		"resource": transform.Row{
			"service-name": "payments",
			"tag-list":     []string{"prod", "us"},
		},
		"events": []transform.Row{
			{"event-name": "started"},
		},
	}
	caseFoldedRow := transform.Row{
		"TRACE-ID":  "0123456789abcdef",
		"0_COL":     int64(7),
		"SPACE COL": true,
		"Resource": transform.Row{
			"Service-Name": "payments",
			"TAG-LIST":     []string{"prod", "us"},
		},
		"EVENTS": []transform.Row{
			{"Event-Name": "started"},
		},
	}

	exactPlan, err := enc.Encode(exactRow)
	if err != nil {
		t.Fatalf("Encode(exact flexible): %v", err)
	}
	exactDyn, err := enc.encodeDynamicPB(exactRow)
	if err != nil {
		t.Fatalf("encodeDynamicPB(exact flexible): %v", err)
	}
	assertMessagesEqual(t, "exact flexible plan vs dyn", enc, exactPlan, exactDyn)

	foldedPlan, err := enc.Encode(caseFoldedRow)
	if err != nil {
		t.Fatalf("Encode(case-folded flexible): %v", err)
	}
	foldedDyn, err := enc.encodeDynamicPB(caseFoldedRow)
	if err != nil {
		t.Fatalf("encodeDynamicPB(case-folded flexible): %v", err)
	}
	assertMessagesEqual(t, "folded flexible plan vs dyn", enc, foldedPlan, foldedDyn)
	assertMessagesEqual(t, "exact vs folded flexible", enc, exactPlan, foldedPlan)

	// Confirm the normalized descriptor sent to the Storage Write API preserves
	// storagepb.E_ColumnName on every top-level and nested flexible column.
	colNames := collectDescriptorColumnNames(enc.Descriptor())
	for _, wantCol := range []string{
		"trace-id",
		"0_col",
		"space col",
		"resource.service-name",
		"resource.tag-list",
		"events.event-name",
	} {
		if _, ok := colNames[wantCol]; !ok {
			t.Errorf("normalized Descriptor() missing E_ColumnName for %q (have %+v)", wantCol, colNames)
		}
	}

	for _, decoded := range []struct {
		name string
		wire []byte
	}{
		{name: "exact", wire: exactPlan},
		{name: "folded", wire: foldedPlan},
	} {
		norm := decodeNormalized(t, enc, decoded.wire)
		traceFD := fieldByColumnName(t, norm.Descriptor(), "trace-id")
		if got := norm.Get(traceFD).String(); got != "0123456789abcdef" {
			t.Errorf("%s trace-id = %q, want %q", decoded.name, got, "0123456789abcdef")
		}
		numFD := fieldByColumnName(t, norm.Descriptor(), "0_col")
		if got := norm.Get(numFD).Int(); got != 7 {
			t.Errorf("%s 0_col = %d, want 7", decoded.name, got)
		}
		boolFD := fieldByColumnName(t, norm.Descriptor(), "space col")
		if got := norm.Get(boolFD).Bool(); !got {
			t.Errorf("%s space col = %v, want true", decoded.name, got)
		}
		resFD := fieldByColumnName(t, norm.Descriptor(), "resource")
		resMsg := norm.Get(resFD).Message()
		svcFD := fieldByColumnName(t, resMsg.Descriptor(), "service-name")
		if got := resMsg.Get(svcFD).String(); got != "payments" {
			t.Errorf("%s resource.service-name = %q, want %q", decoded.name, got, "payments")
		}
		tagFD := fieldByColumnName(t, resMsg.Descriptor(), "tag-list")
		tagList := resMsg.Get(tagFD).List()
		if tagList.Len() != 2 || tagList.Get(0).String() != "prod" || tagList.Get(1).String() != "us" {
			t.Errorf("%s resource.tag-list len=%d, want [prod us]", decoded.name, tagList.Len())
		}
		evFD := fieldByColumnName(t, norm.Descriptor(), "events")
		evList := norm.Get(evFD).List()
		if evList.Len() != 1 {
			t.Fatalf("%s events len = %d, want 1", decoded.name, evList.Len())
		}
		evMsg := evList.Get(0).Message()
		evNmFD := fieldByColumnName(t, evMsg.Descriptor(), "event-name")
		if got := evMsg.Get(evNmFD).String(); got != "started" {
			t.Errorf("%s events[0].event-name = %q, want %q", decoded.name, got, "started")
		}
	}

	// Error messages must cite the real BigQuery column name, not synthetic
	// proto identifiers ("col_...").
	for _, tc := range []struct {
		name    string
		row     transform.Row
		wantCol string
	}{
		{
			name:    "type mismatch on flexible scalar",
			row:     transform.Row{"trace-id": 123},
			wantCol: "trace-id",
		},
		{
			name:    "type mismatch on case-folded flexible scalar",
			row:     transform.Row{"TRACE-ID": 123},
			wantCol: "trace-id",
		},
		{
			name:    "nil required flexible scalar",
			row:     transform.Row{"trace-id": nil},
			wantCol: "trace-id",
		},
		{
			name:    "missing required flexible scalar",
			row:     transform.Row{"0_col": int64(1)},
			wantCol: "trace-id",
		},
		{
			name:    "duplicate case-folded flexible key",
			row:     transform.Row{"trace-id": "a", "TRACE-ID": "b"},
			wantCol: "trace-id",
		},
		{
			name: "nested flexible scalar type mismatch",
			row: transform.Row{
				"trace-id": "ok",
				"resource": transform.Row{"service-name": 42},
			},
			wantCol: "service-name",
		},
		{
			name: "nested case-folded flexible scalar type mismatch",
			row: transform.Row{
				"TRACE-ID": "ok",
				"RESOURCE": transform.Row{"SERVICE-NAME": 42},
			},
			wantCol: "service-name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, errPlan := enc.Encode(tc.row)
			if errPlan == nil {
				t.Fatalf("Encode(%s) succeeded, want error", tc.name)
			}
			if !strings.Contains(errPlan.Error(), tc.wantCol) {
				t.Errorf("Encode error = %q, want column name %q", errPlan.Error(), tc.wantCol)
			}
			if strings.Contains(errPlan.Error(), "col_") {
				t.Errorf("Encode error = %q leaked synthetic proto field name", errPlan.Error())
			}

			_, errDyn := enc.encodeDynamicPB(tc.row)
			if errDyn == nil {
				t.Fatalf("encodeDynamicPB(%s) succeeded, want error", tc.name)
			}
			if tc.name != "missing required flexible scalar" {
				if !strings.Contains(errDyn.Error(), tc.wantCol) {
					t.Errorf("encodeDynamicPB error = %q, want column name %q", errDyn.Error(), tc.wantCol)
				}
				if strings.Contains(errDyn.Error(), "col_") {
					t.Errorf("encodeDynamicPB error = %q leaked synthetic proto field name", errDyn.Error())
				}
			}
		})
	}
}

func TestFastPathMatchesAll(t *testing.T) {
	ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("SPAN_ID", tString, required),
		col("RESOURCE", tStruct, nullable,
			col("ATTRIBUTES", tJSON, nullable),
		),
		col("NOTE", tString, nullable),
	}}
	enc, err := New(ts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if !enc.plan.hasNested {
		t.Fatal("expected plan.hasNested == true")
	}

	tests := []struct {
		name string
		row  transform.Row
		want bool
	}{
		{
			name: "exact match with nested struct",
			row: transform.Row{
				"SPAN_ID":  "s1",
				"RESOURCE": transform.Row{"ATTRIBUTES": "{}"},
			},
			want: true,
		},
		{
			name: "lowercase match on uppercase schema with nested struct",
			row: transform.Row{
				"span_id":  "s1",
				"resource": transform.Row{"attributes": "{}"},
			},
			want: true,
		},
		{
			name: "same-length case-colliding keys with omitted sibling rejected",
			row: transform.Row{
				"SPAN_ID": "s1",
				"span_id": "s2",
			},
			want: false,
		},
		{
			name: "mixed-case non-lowercase key rejected",
			row: transform.Row{
				"Span_Id":  "s1",
				"RESOURCE": transform.Row{"ATTRIBUTES": "{}"},
			},
			want: false,
		},
		{
			name: "unknown column rejected",
			row: transform.Row{
				"SPAN_ID": "s1",
				"UNKNOWN": "x",
			},
			want: false,
		},
		{
			name: "empty row matches",
			row:  transform.Row{},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := fastPathMatchesAll(enc.plan, tc.row); got != tc.want {
				t.Fatalf("fastPathMatchesAll(%+v) = %v, want %v", tc.row, got, tc.want)
			}
		})
	}
}

func TestRequiredSingularStructNil(t *testing.T) {
	ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("meta", tStruct, required,
			col("id", tString, nullable),
		),
		col("label", tString, nullable),
	}}
	enc, err := New(ts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Positive control: a non-nil empty struct satisfies the REQUIRED singular
	// STRUCT constraint and encodes identically on both paths.
	validRow := transform.Row{"meta": transform.Row{}, "label": "ok"}
	wirePlan, err := enc.Encode(validRow)
	if err != nil {
		t.Fatalf("Encode(non-nil empty required struct): %v", err)
	}
	wireDyn, err := enc.encodeDynamicPB(validRow)
	if err != nil {
		t.Fatalf("encodeDynamicPB(non-nil empty required struct): %v", err)
	}
	assertMessagesEqual(t, "non-nil empty required struct plan vs dyn", enc, wirePlan, wireDyn)

	tests := []struct {
		name         string
		row          transform.Row
		wantFastPath bool
	}{
		{
			name:         "fast-path untyped nil",
			row:          transform.Row{"meta": nil, "label": "ok"},
			wantFastPath: true,
		},
		{
			name:         "fast-path typed nil transform.Row",
			row:          transform.Row{"meta": transform.Row(nil), "label": "ok"},
			wantFastPath: true,
		},
		{
			name:         "fast-path typed nil map[string]any",
			row:          transform.Row{"meta": map[string]any(nil), "label": "ok"},
			wantFastPath: true,
		},
		{
			name:         "folded-path untyped nil",
			row:          transform.Row{"Meta": nil, "label": "ok"},
			wantFastPath: false,
		},
		{
			name:         "folded-path typed nil transform.Row",
			row:          transform.Row{"Meta": transform.Row(nil), "label": "ok"},
			wantFastPath: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := fastPathMatchesAll(enc.plan, tc.row); got != tc.wantFastPath {
				t.Fatalf("fastPathMatchesAll = %v, want %v", got, tc.wantFastPath)
			}
			_, errPlan := enc.Encode(tc.row)
			if errPlan == nil {
				t.Fatalf("Encode(%s) succeeded, want required field error", tc.name)
			}
			if !strings.Contains(errPlan.Error(), `required field "meta" not set`) {
				t.Errorf("Encode error = %q, want %q", errPlan.Error(), `required field "meta" not set`)
			}
			if strings.Contains(errPlan.Error(), "col_") {
				t.Errorf("Encode error = %q leaked synthetic proto field name", errPlan.Error())
			}

			_, errDyn := enc.encodeDynamicPB(tc.row)
			if errDyn == nil {
				t.Fatalf("encodeDynamicPB(%s) succeeded, want required field error", tc.name)
			}
		})
	}
}

func BenchmarkAppendWireRowExactMatch(b *testing.B) {
	enc, err := New(schema.SpansTableSchema())
	if err != nil {
		b.Fatalf("New(SpansTableSchema): %v", err)
	}
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4})
	sp.SetSpanID(pcommon.SpanID{5, 6, 7, 8})
	sp.SetName("GET /items")
	sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	ev := sp.Events().AppendEmpty()
	ev.SetName("ev")
	ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_500_000_000))

	rows, rej := transform.SpanRows(td, opts())
	if len(rej) != 0 || len(rows) != 1 {
		b.Fatalf("SpanRows rej=%+v len=%d", rej, len(rows))
	}
	row := rows[0]
	buf := make([]byte, 0, 4096)
	var wire []byte

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire, err = appendWireRow(buf[:0], enc.plan, row)
		if err != nil || len(wire) == 0 {
			b.Fatalf("appendWireRow failed: %v", err)
		}
		buf = wire
	}
}
