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
			name string
			ts   *storagepb.TableSchema
			row  transform.Row
		}{
			{
				name: "mixed row against lower schema",
				ts:   lowerSchema,
				row: transform.Row{
					"Span_Id":  "abc",
					"ReSoUrCe": transform.Row{"AtTrIbUtEs": `{"k":"v"}`},
					"EvEnTs":   []transform.Row{{"NaMe": "e1"}},
				},
			},
			{
				name: "lower row against upper schema",
				ts:   upperSchema,
				row: transform.Row{
					"span_id":  "abc",
					"resource": transform.Row{"attributes": `{"k":"v"}`},
					"events":   []transform.Row{{"name": "e1"}},
				},
			},
			{
				name: "mixed row against upper schema",
				ts:   upperSchema,
				row: transform.Row{
					"Span_Id":  "abc",
					"Resource": transform.Row{"Attributes": `{"k":"v"}`},
					"Events":   []transform.Row{{"Name": "e1"}},
				},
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
			})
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
			col("RESOURCE", tStruct, nullable,
				col("ATTRIBUTES", tJSON, nullable),
			),
		}}
		enc, err := New(ts)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cases := []struct {
			name string
			row  transform.Row
		}{
			{
				name: "top-level exact and lowercase duplicate",
				row: transform.Row{
					"SPAN_ID": "a",
					"span_id": "b",
				},
			},
			{
				name: "top-level mixed duplicates",
				row: transform.Row{
					"Span_Id": "a",
					"span_ID": "b",
				},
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
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := enc.Encode(tc.row); err == nil {
					t.Fatalf("Encode(%+v) succeeded, want duplicate column error", tc.row)
				}
				if _, err := enc.encodeDynamicPB(tc.row); err == nil {
					t.Fatalf("encodeDynamicPB(%+v) succeeded, want duplicate column error", tc.row)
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
		}
		nestedDup := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("resource", tStruct, nullable,
				col("attributes", tJSON, nullable),
				col("ATTRIBUTES", tJSON, nullable),
			),
		}}
		if _, err := New(nestedDup); err == nil {
			t.Fatal("New(nested duplicate ASCII-folded columns) succeeded, want error")
		}
	})

	t.Run("non-ASCII homoglyphs do not fold onto ASCII", func(t *testing.T) {
		// U+212A (Kelvin sign) folds to "k" under strings.ToLower, and U+017F
		// (long s) folds to "s". BigQuery folding is ASCII-only.
		ts := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("k", tString, nullable),
			col("s", tString, nullable),
		}}
		enc, err := New(ts)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for _, key := range []string{"\u212a", "\u017f"} {
			if _, err := enc.Encode(transform.Row{key: "val"}); err == nil {
				t.Fatalf("Encode accepted non-ASCII homoglyph %q for ASCII column", key)
			}
			if _, err := enc.encodeDynamicPB(transform.Row{key: "val"}); err == nil {
				t.Fatalf("encodeDynamicPB accepted non-ASCII homoglyph %q for ASCII column", key)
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
		)
		have.Fields[1].Fields = append(have.Fields[1].Fields,
			col("extra_attr", tString, nullable),
			col("extra_tags", tString, repeated),
		)
		if got := SchemaMismatch(want, have); len(got) != 0 {
			t.Fatalf("SchemaMismatch = %v, want empty for additive nullable/repeated columns", got)
		}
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
		for _, sub := range []string{"k", "s", "\u212a"} {
			if !strings.Contains(joined, sub) {
				t.Fatalf("SchemaMismatch = %v, want %q reported", got, sub)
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
