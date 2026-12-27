// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bqfake

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	bqfakeTestWaitTimeout       = 5 * time.Second
	bqfakeTestConcurrentTimeout = 30 * time.Second
)

func waitBQFakeWaitGroupDone(wg *sync.WaitGroup, timeout time.Duration) (bool, <-chan struct{}) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true, done
	case <-timer.C:
		return false, done
	}
}

func waitBQFakeWaitGroup(wg *sync.WaitGroup, timeout time.Duration) bool {
	ok, _ := waitBQFakeWaitGroupDone(wg, timeout)
	return ok
}

func awaitBQFakeWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitBQFakeWaitGroup(wg, timeout) {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func drainBQFakeWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitBQFakeWaitGroup(wg, timeout) {
		t.Errorf("cleanup: timed out after %v waiting for %s", timeout, what)
	}
}

func TestWaitBQFakeWaitGroup(t *testing.T) {
	t.Run("completes_before_timeout", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
		}()
		awaitBQFakeWaitGroup(t, &wg, bqfakeTestWaitTimeout, "completing worker")
	})

	t.Run("times_out_when_blocked", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		ok, done := waitBQFakeWaitGroupDone(&wg, 20*time.Millisecond)
		wg.Done()
		timer := time.NewTimer(bqfakeTestWaitTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			t.Fatal("wait helper goroutine did not exit after wg.Done")
		}
		if ok {
			t.Fatal("waitBQFakeWaitGroupDone returned true for blocked WaitGroup, want false")
		}
	})
}

func TestServerDecodeSpanLogAndQuarantineRows(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(SpansTableSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_spans"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(spanEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	start := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	end := start.Add(25 * time.Millisecond)
	row := transform.Row{
		"start_time":             start.UnixMicro(),
		"start_time_unix_nano":   start.UnixNano(),
		"end_time":               end.UnixMicro(),
		"end_time_unix_nano":     end.UnixNano(),
		"receive_time":           end.UnixMicro(),
		"receive_time_unix_nano": end.UnixNano(),
		"duration_nano":          int64(25 * time.Millisecond),
		"trace_id":               "0102030405060708090a0b0c0d0e0f10",
		"span_id":                "0102030405060708",
		"name":                   "invoke_agent",
		"kind":                   int64(2),
		"kind_name":              "SPAN_KIND_SERVER",
		"service_name":           "adk-service",
		"attributes":             `{"gen_ai.system":"gcp.vertex.agent"}`,
	}
	encoded, err := spanEnc.Encode(row)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	res, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows: %v", err)
	}
	if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult: %v", err)
	}

	gotRows := srv.Rows("otel_spans")
	if len(gotRows) != 1 {
		t.Fatalf("got %d rows, want 1", len(gotRows))
	}
	got := gotRows[0]
	if got["trace_id"] != "0102030405060708090a0b0c0d0e0f10" {
		t.Errorf("trace_id = %v, want 0102030405060708090a0b0c0d0e0f10", got["trace_id"])
	}
	if got["name"] != "invoke_agent" {
		t.Errorf("name = %v, want invoke_agent", got["name"])
	}
	hour, ok := StartTimeHour(got)
	if !ok || !hour.Equal(time.Date(2026, 8, 12, 14, 0, 0, 0, time.UTC)) {
		t.Errorf("StartTimeHour = (%v, %v), want 2026-08-12T14:00:00Z", hour, ok)
	}
}

func TestRESTMetadataEndpoints(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	httpClient, httpBase := srv.NewHTTPClient()
	t.Cleanup(func() { httpBase.CloseIdleConnections() })

	client, err := bq.NewClient(ctx, "test-project", option.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("bq.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ds := client.Dataset("otel_ds")
	if _, err := ds.Metadata(ctx); err == nil {
		t.Fatal("expected 404 before dataset creation")
	}
	if err := ds.Create(ctx, &bq.DatasetMetadata{Location: "US"}); err != nil {
		t.Fatalf("Dataset.Create: %v", err)
	}
	md, err := ds.Metadata(ctx)
	if err != nil || md.Location != "US" {
		t.Fatalf("Dataset.Metadata = (%#v, %v), want Location US", md, err)
	}

	tblMD, viewQuery, err := schema.DestinationMetadata(schema.SpansTableSchema(), "test-project", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("DestinationMetadata: %v", err)
	}
	if err := ds.Table("otel_spans").Create(ctx, tblMD); err != nil {
		t.Fatalf("Table.Create: %v", err)
	}
	gotTbl, err := ds.Table("otel_spans").Metadata(ctx)
	if err != nil || len(gotTbl.Schema) != len(schema.SpansTableSchema().GetFields()) {
		t.Fatalf("Table.Metadata fields = %d (err=%v), want %d", len(gotTbl.Schema), err, len(schema.SpansTableSchema().GetFields()))
	}

	if err := ds.Table("otel_spans_dedup").Create(ctx, &bq.TableMetadata{ViewQuery: viewQuery, UseLegacySQL: false}); err != nil {
		t.Fatalf("View.Create: %v", err)
	}
	gotView, err := ds.Table("otel_spans_dedup").Metadata(ctx)
	if err != nil || gotView.ViewQuery != viewQuery {
		t.Fatalf("View.Metadata query = %q (err=%v), want %q", gotView.ViewQuery, err, viewQuery)
	}
}

func TestAppendRowsDecodesWithWriterDescriptorAndValidatesAgainstTableSchema(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	if err := srv.RegisterTableSchema("pair_table", &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "first", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "second", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}); err != nil {
		t.Fatalf("RegisterTableSchema: %v", err)
	}

	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	writeClient := storagepb.NewBigQueryWriteClient(conn)

	const streamName = "projects/test-project/datasets/otel/tables/pair_table/streams/_default"

	// 1. Reordered field numbers in the writer descriptor must decode by the
	// writer's field numbers rather than swapping values by table column order.
	reorderedDP := &descriptorpb.DescriptorProto{
		Name: proto.String("ReorderedRow"),
		Field: []*descriptorpb.FieldDescriptorProto{
			{
				Name:   proto.String("second"),
				Number: proto.Int32(1),
				Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
				Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			},
			{
				Name:   proto.String("first"),
				Number: proto.Int32(2),
				Label:  descriptorpb.FieldDescriptorProto_LABEL_REQUIRED.Enum(),
				Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			},
		},
	}
	fileDesc, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:        proto.String("reordered.proto"),
		Syntax:      proto.String("proto2"),
		MessageType: []*descriptorpb.DescriptorProto{reorderedDP},
	}, nil)
	if err != nil {
		t.Fatalf("protodesc.NewFile: %v", err)
	}
	msg := dynamicpb.NewMessage(fileDesc.Messages().ByName("ReorderedRow"))
	msg.Set(msg.Descriptor().Fields().ByName("first"), protoreflect.ValueOfString("alpha"))
	msg.Set(msg.Descriptor().Fields().ByName("second"), protoreflect.ValueOfString("beta"))
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}

	stream, err := writeClient.AppendRows(ctx)
	if err != nil {
		t.Fatalf("AppendRows: %v", err)
	}
	if err := stream.Send(&storagepb.AppendRowsRequest{
		WriteStream: streamName,
		Rows: &storagepb.AppendRowsRequest_ProtoRows{
			ProtoRows: &storagepb.AppendRowsRequest_ProtoData{
				WriterSchema: &storagepb.ProtoSchema{ProtoDescriptor: reorderedDP},
				Rows:         &storagepb.ProtoRows{SerializedRows: [][]byte{raw}},
			},
		},
	}); err != nil {
		t.Fatalf("Send reordered row: %v", err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv reordered row: %v", err)
	}
	if resp.GetError() != nil {
		t.Fatalf("unexpected error for reordered writer descriptor: %v", resp.GetError())
	}
	rows := srv.Rows("pair_table")
	if len(rows) != 1 || rows[0]["first"] != "alpha" || rows[0]["second"] != "beta" {
		t.Fatalf("decoded rows = %#v, want first=alpha and second=beta", rows)
	}

	// 2. Unknown column, incompatible type, missing required column, and
	// missing/invalid writer descriptor must be rejected with InvalidArgument.
	for _, tc := range []struct {
		name string
		dp   *descriptorpb.DescriptorProto
	}{
		{
			name: "unknown column",
			dp: &descriptorpb.DescriptorProto{
				Name: proto.String("UnknownColRow"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("first"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_REQUIRED.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:   proto.String("unknown_column"),
						Number: proto.Int32(2),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
				},
			},
		},
		{
			name: "mismatched field type",
			dp: &descriptorpb.DescriptorProto{
				Name: proto.String("BadTypeRow"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("first"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_REQUIRED.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
					},
				},
			},
		},
		{
			name: "missing required column",
			dp: &descriptorpb.DescriptorProto{
				Name: proto.String("MissingReqRow"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("second"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
				},
			},
		},
		{
			name: "missing writer descriptor",
			dp:   nil,
		},
		{
			name: "empty writer descriptor",
			dp:   &descriptorpb.DescriptorProto{Name: proto.String("")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := writeClient.AppendRows(ctx)
			if err != nil {
				t.Fatalf("AppendRows: %v", err)
			}
			var ws *storagepb.ProtoSchema
			if tc.dp != nil {
				ws = &storagepb.ProtoSchema{ProtoDescriptor: tc.dp}
			}
			if err := st.Send(&storagepb.AppendRowsRequest{
				WriteStream: streamName,
				Rows: &storagepb.AppendRowsRequest_ProtoRows{
					ProtoRows: &storagepb.AppendRowsRequest_ProtoData{
						WriterSchema: ws,
						Rows:         &storagepb.ProtoRows{SerializedRows: [][]byte{raw}},
					},
				},
			}); err != nil {
				t.Fatalf("Send: %v", err)
			}
			r, err := st.Recv()
			if err != nil {
				t.Fatalf("Recv: %v", err)
			}
			if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
				t.Fatalf("response error = %v, want InvalidArgument", r.GetError())
			}
		})
	}
}

// relaxRequired returns a copy of ts with every REQUIRED field, at any depth,
// declared NULLABLE: the descriptor a writer built from a looser schema sends.
func relaxRequired(ts *storagepb.TableSchema) *storagepb.TableSchema {
	out := proto.Clone(ts).(*storagepb.TableSchema)
	var relax func([]*storagepb.TableFieldSchema)
	relax = func(fields []*storagepb.TableFieldSchema) {
		for _, f := range fields {
			if f.GetMode() == storagepb.TableFieldSchema_REQUIRED {
				f.Mode = storagepb.TableFieldSchema_NULLABLE
			}
			relax(f.GetFields())
		}
	}
	relax(out.GetFields())
	return out
}

// openAppendStream opens a raw AppendRows stream, bypassing managedwriter so a
// test controls the writer descriptor exactly.
func openAppendStream(t *testing.T, srv *Server) storagepb.BigQueryWrite_AppendRowsClient {
	t.Helper()
	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	st, err := storagepb.NewBigQueryWriteClient(conn).AppendRows(context.Background())
	if err != nil {
		t.Fatalf("AppendRows: %v", err)
	}
	return st
}

// appendProtoRows sends one request and returns its response. A nil writer
// descriptor reuses the one the stream already carries.
func appendProtoRows(t *testing.T, st storagepb.BigQueryWrite_AppendRowsClient, streamName string, writer *descriptorpb.DescriptorProto, rows ...[]byte) *storagepb.AppendRowsResponse {
	t.Helper()
	data := &storagepb.AppendRowsRequest_ProtoData{Rows: &storagepb.ProtoRows{SerializedRows: rows}}
	if writer != nil {
		data.WriterSchema = &storagepb.ProtoSchema{ProtoDescriptor: writer}
	}
	if err := st.Send(&storagepb.AppendRowsRequest{
		WriteStream: streamName,
		Rows:        &storagepb.AppendRowsRequest_ProtoRows{ProtoRows: data},
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	resp, err := st.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	return resp
}

func TestAppendRowsEnforcesRequiredValuesTheWriterDeclaresOptional(t *testing.T) {
	const (
		required = storagepb.TableFieldSchema_REQUIRED
		nullable = storagepb.TableFieldSchema_NULLABLE
		repeated = storagepb.TableFieldSchema_REPEATED
	)
	nested := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "record_id", Type: storagepb.TableFieldSchema_STRING, Mode: required},
		{Name: "parent", Type: storagepb.TableFieldSchema_STRUCT, Mode: nullable, Fields: []*storagepb.TableFieldSchema{
			{Name: "child", Type: storagepb.TableFieldSchema_STRING, Mode: required},
		}},
		{Name: "items", Type: storagepb.TableFieldSchema_STRUCT, Mode: repeated, Fields: []*storagepb.TableFieldSchema{
			{Name: "child", Type: storagepb.TableFieldSchema_STRING, Mode: required},
		}},
	}}

	start := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	end := start.Add(25 * time.Millisecond)
	span := transform.Row{
		"start_time":             start.UnixMicro(),
		"start_time_unix_nano":   start.UnixNano(),
		"end_time":               end.UnixMicro(),
		"end_time_unix_nano":     end.UnixNano(),
		"receive_time":           end.UnixMicro(),
		"receive_time_unix_nano": end.UnixNano(),
		"duration_nano":          int64(25 * time.Millisecond),
		"trace_id":               "0102030405060708090a0b0c0d0e0f10",
		"span_id":                "0102030405060708",
		"name":                   "invoke_agent",
		"kind":                   int64(2),
	}
	spanWithoutStart := maps.Clone(span)
	delete(spanWithoutStart, "start_time")

	for _, tc := range []struct {
		name   string
		table  string
		schema *storagepb.TableSchema // nil: the otel_spans table New registers
		row    transform.Row
		// wantMissing names the column the row error must report; empty means
		// the row is valid and must be stored.
		wantMissing string
	}{
		{name: "span without start_time", table: "otel_spans", row: spanWithoutStart, wantMissing: "start_time"},
		{name: "span with every required value", table: "otel_spans", row: span},
		{
			name: "top-level value absent", table: "nested", schema: nested,
			row:         transform.Row{"parent": transform.Row{"child": "c"}},
			wantMissing: "record_id",
		},
		{
			name: "present parent without its required child", table: "nested", schema: nested,
			row:         transform.Row{"record_id": "r", "parent": transform.Row{}},
			wantMissing: "parent.child",
		},
		{
			name: "repeated element without its required child", table: "nested", schema: nested,
			row:         transform.Row{"record_id": "r", "items": []transform.Row{{"child": "c"}, {}}},
			wantMissing: "items[1].child",
		},
		{
			name: "absent nullable parent", table: "nested", schema: nested,
			row: transform.Row{"record_id": "r"},
		},
		{
			name: "every required value present", table: "nested", schema: nested,
			row: transform.Row{"record_id": "r", "parent": transform.Row{"child": "c"}, "items": []transform.Row{{"child": "c"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(t)
			destination := schema.SpansTableSchema()
			if tc.schema != nil {
				destination = tc.schema
				if err := srv.RegisterTableSchema(tc.table, destination); err != nil {
					t.Fatalf("RegisterTableSchema: %v", err)
				}
			}
			enc, err := protoenc.New(relaxRequired(destination))
			if err != nil {
				t.Fatalf("protoenc.New: %v", err)
			}
			raw, err := enc.Encode(tc.row)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}

			resp := appendProtoRows(t, openAppendStream(t, srv),
				"projects/test-project/datasets/otel/tables/"+tc.table+"/streams/_default", enc.Descriptor(), raw)
			_, _, acked := srv.Counts()

			if tc.wantMissing == "" {
				if resp.GetError() != nil || srv.RowCount(tc.table) != 1 || acked != 1 {
					t.Fatalf("valid row: response error = %v, stored %d, acked %d; want no error, 1 stored, 1 acked",
						resp.GetError(), srv.RowCount(tc.table), acked)
				}
				return
			}
			if resp.GetError() == nil || codes.Code(resp.GetError().GetCode()) != codes.InvalidArgument {
				t.Fatalf("response error = %v, want InvalidArgument", resp.GetError())
			}
			rowErrs := resp.GetRowErrors()
			if len(rowErrs) != 1 || rowErrs[0].GetIndex() != 0 || rowErrs[0].GetCode() != storagepb.RowError_FIELDS_ERROR {
				t.Fatalf("row errors = %v, want one FIELDS_ERROR at index 0", rowErrs)
			}
			if msg := rowErrs[0].GetMessage(); !strings.Contains(msg, tc.wantMissing) {
				t.Errorf("row error message %q does not name %s", msg, tc.wantMissing)
			}
			if srv.RowCount(tc.table) != 0 || acked != 0 {
				t.Errorf("stored %d rows and acked %d, want neither", srv.RowCount(tc.table), acked)
			}
		})
	}
}

func TestAppendRowsRejectsTheWholeRequestWhenAnyRowLacksARequiredValue(t *testing.T) {
	srv := NewServer(t)
	table := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "record_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
		{Name: "note", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
	}}
	if err := srv.RegisterTableSchema("batch_table", table); err != nil {
		t.Fatalf("RegisterTableSchema: %v", err)
	}
	enc, err := protoenc.New(relaxRequired(table))
	if err != nil {
		t.Fatalf("protoenc.New: %v", err)
	}
	valid, err := enc.Encode(transform.Row{"record_id": "r"})
	if err != nil {
		t.Fatalf("Encode valid: %v", err)
	}
	missing, err := enc.Encode(transform.Row{"note": "no record_id"})
	if err != nil {
		t.Fatalf("Encode missing: %v", err)
	}

	const streamName = "projects/test-project/datasets/otel/tables/batch_table/streams/_default"
	st := openAppendStream(t, srv)

	resp := appendProtoRows(t, st, streamName, enc.Descriptor(), valid, missing, valid, missing)
	if resp.GetError() == nil || codes.Code(resp.GetError().GetCode()) != codes.InvalidArgument {
		t.Fatalf("response error = %v, want InvalidArgument", resp.GetError())
	}
	var indexes []int64
	for _, re := range resp.GetRowErrors() {
		if re.GetCode() != storagepb.RowError_FIELDS_ERROR {
			t.Errorf("row %d error code = %v, want FIELDS_ERROR", re.GetIndex(), re.GetCode())
		}
		indexes = append(indexes, re.GetIndex())
	}
	if !slices.Equal(indexes, []int64{1, 3}) {
		t.Fatalf("row error indexes = %v, want [1 3]", indexes)
	}
	if _, _, acked := srv.Counts(); srv.RowCount("batch_table") != 0 || acked != 0 {
		t.Fatalf("stored %d rows and acked %d after a rejected request, want neither", srv.RowCount("batch_table"), acked)
	}

	// The stream stays usable: the next request reuses its writer descriptor.
	resp = appendProtoRows(t, st, "", nil, valid)
	if _, _, acked := srv.Counts(); resp.GetError() != nil || srv.RowCount("batch_table") != 1 || acked != 1 {
		t.Fatalf("follow-up request: response error = %v, stored %d, acked %d; want no error, 1 stored, 1 acked",
			resp.GetError(), srv.RowCount("batch_table"), acked)
	}
}

func TestConcurrentTableGetAndPatch(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	httpClient, httpBase := srv.NewHTTPClient()
	t.Cleanup(func() { httpBase.CloseIdleConnections() })

	client, err := bq.NewClient(ctx, "test-project", option.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("bq.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ds := client.Dataset("race_ds")
	if err := ds.Create(ctx, &bq.DatasetMetadata{Location: "US"}); err != nil {
		t.Fatalf("Dataset.Create: %v", err)
	}
	tblMD, _, err := schema.DestinationMetadata(schema.SpansTableSchema(), "test-project", "race_ds", "otel_spans")
	if err != nil {
		t.Fatalf("DestinationMetadata: %v", err)
	}
	tbl := ds.Table("otel_spans")
	if err := tbl.Create(ctx, tblMD); err != nil {
		t.Fatalf("Table.Create: %v", err)
	}

	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()

	const pairs = 4
	errCh := make(chan error, pairs*2)
	var wg sync.WaitGroup
	workersDrained := false
	defer func() {
		cancelWork()
		if !workersDrained {
			drainBQFakeWaitGroup(t, &wg, bqfakeTestWaitTimeout, "concurrent table get/patch workers")
		}
	}()
	for range pairs {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 25 {
				if workCtx.Err() != nil {
					return
				}
				if _, err := tbl.Metadata(workCtx); err != nil {
					errCh <- fmt.Errorf("Table.Metadata: %w", err)
					return
				}
				if got, ok := srv.Table("test-project", "race_ds", "otel_spans"); !ok || got == nil {
					errCh <- fmt.Errorf("srv.Table returned (%v, %v)", got, ok)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 25 {
				if workCtx.Err() != nil {
					return
				}
				if _, err := tbl.Update(workCtx, bq.TableMetadataToUpdate{
					Schema: tblMD.Schema,
				}, ""); err != nil {
					errCh <- fmt.Errorf("Table.Update: %w", err)
					return
				}
			}
		}()
	}
	awaitBQFakeWaitGroup(t, &wg, bqfakeTestConcurrentTimeout, "concurrent table get/patch workers")
	workersDrained = true
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestRESTTableUpdateEnforcesIfMatchETagAndAdditiveSchema(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	httpClient, httpBase := srv.NewHTTPClient()
	t.Cleanup(func() { httpBase.CloseIdleConnections() })

	client, err := bq.NewClient(ctx, "test-project", option.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("bq.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ds := client.Dataset("etag_ds")
	if err := ds.Create(ctx, &bq.DatasetMetadata{Location: "US"}); err != nil {
		t.Fatalf("Dataset.Create: %v", err)
	}
	tbl := ds.Table("otel_spans")
	initialSchema := bq.Schema{
		{Name: "trace_id", Type: bq.StringFieldType, Required: true},
	}
	if err := tbl.Create(ctx, &bq.TableMetadata{Schema: initialSchema}); err != nil {
		t.Fatalf("Table.Create: %v", err)
	}
	md1, err := tbl.Metadata(ctx)
	if err != nil || md1.ETag == "" {
		t.Fatalf("Table.Metadata = (%#v, %v), want non-empty ETag", md1, err)
	}

	// 1. Stale ETag must fail with HTTP 412 Precondition Failed.
	additiveSchema := bq.Schema{
		{Name: "trace_id", Type: bq.StringFieldType, Required: true},
		{Name: "custom_note", Type: bq.StringFieldType, Required: false},
	}
	_, err = tbl.Update(ctx, bq.TableMetadataToUpdate{Schema: additiveSchema}, "stale-etag")
	var gerr *googleapi.Error
	if !errors.As(err, &gerr) || gerr.Code != 412 {
		t.Fatalf("Table.Update with stale ETag err = %v, want googleapi.Error with HTTP 412", err)
	}

	// 2. Matching ETag succeeds and advances ETag without inflating AppendRows request count.
	md2, err := tbl.Update(ctx, bq.TableMetadataToUpdate{Schema: additiveSchema}, md1.ETag)
	if err != nil {
		t.Fatalf("Table.Update with matching ETag failed: %v", err)
	}
	if md2.ETag == "" || md2.ETag == md1.ETag {
		t.Errorf("updated ETag = %q, want distinct non-empty ETag from %q", md2.ETag, md1.ETag)
	}
	if _, reqs, _ := srv.Counts(); reqs != 0 {
		t.Errorf("srv.Counts() requests = %d after REST PATCH, want 0", reqs)
	}

	// 3. Removing an existing column fails with HTTP 400 Bad Request.
	_, err = tbl.Update(ctx, bq.TableMetadataToUpdate{Schema: initialSchema}, md2.ETag)
	gerr = nil
	if !errors.As(err, &gerr) || gerr.Code != 400 {
		t.Fatalf("Table.Update removing custom_note err = %v, want googleapi.Error with HTTP 400", err)
	}

	// 4. Adding a new REQUIRED column fails with HTTP 400 Bad Request.
	withNewRequired := bq.Schema{
		{Name: "trace_id", Type: bq.StringFieldType, Required: true},
		{Name: "custom_note", Type: bq.StringFieldType, Required: false},
		{Name: "must_fail", Type: bq.StringFieldType, Required: true},
	}
	_, err = tbl.Update(ctx, bq.TableMetadataToUpdate{Schema: withNewRequired}, md2.ETag)
	gerr = nil
	if !errors.As(err, &gerr) || gerr.Code != 400 {
		t.Fatalf("Table.Update adding new REQUIRED column err = %v, want googleapi.Error with HTTP 400", err)
	}
}

func TestRESTTableKeepsPolicyTagsAsSent(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	httpClient, httpBase := srv.NewHTTPClient()
	t.Cleanup(func() { httpBase.CloseIdleConnections() })

	client, err := bq.NewClient(ctx, "test-project", option.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("bq.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ds := client.Dataset("tags_ds")
	if err := ds.Create(ctx, &bq.DatasetMetadata{Location: "US"}); err != nil {
		t.Fatalf("Dataset.Create: %v", err)
	}
	const tag = "projects/test-project/locations/us/taxonomies/1/policyTags/2"
	tbl := ds.Table("tagged")
	if err := tbl.Create(ctx, &bq.TableMetadata{Schema: bq.Schema{
		{Name: "ingest_time", Type: bq.TimestampFieldType, Required: true},
		{Name: "raw_payload", Type: bq.StringFieldType, PolicyTags: &bq.PolicyTagList{Names: []string{tag}}},
		{Name: "status", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "code", Type: bq.IntegerFieldType},
			{Name: "message", Type: bq.StringFieldType, PolicyTags: &bq.PolicyTagList{Names: []string{tag}}},
		}},
	}}); err != nil {
		t.Fatalf("Table.Create: %v", err)
	}
	wantTags := map[string][]string{"raw_payload": {tag}, "status.message": {tag}}

	// 1. GET returns the tags the table was created with, nested ones
	// included, and so does the server-side snapshot.
	created, err := tbl.Metadata(ctx)
	if err != nil {
		t.Fatalf("Table.Metadata after create: %v", err)
	}
	if got := policyTagsByPath(created.Schema); !maps.EqualFunc(got, wantTags, slices.Equal) {
		t.Errorf("policy tags after create = %v, want %v", got, wantTags)
	}
	snapshot, ok := srv.Table("test-project", "tags_ds", "tagged")
	if !ok {
		t.Fatal("srv.Table did not find the created table")
	}
	if got := snapshot.Schema.Fields[1].PolicyTags; got == nil || !slices.Equal(got.Names, []string{tag}) {
		t.Errorf("snapshot raw_payload policy tags = %#v, want [%s]", got, tag)
	}
	if got := snapshot.Schema.Fields[2].Fields[1].PolicyTags; got == nil || !slices.Equal(got.Names, []string{tag}) {
		t.Errorf("snapshot status.message policy tags = %#v, want [%s]", got, tag)
	}

	// 2. A PATCH that sends the tags back alongside a new column keeps them.
	withAdded := append(slices.Clone(created.Schema), &bq.FieldSchema{Name: "error_message", Type: bq.StringFieldType})
	if _, err := tbl.Update(ctx, bq.TableMetadataToUpdate{Schema: withAdded}, created.ETag); err != nil {
		t.Fatalf("Table.Update with the tags sent back: %v", err)
	}
	patched, err := tbl.Metadata(ctx)
	if err != nil {
		t.Fatalf("Table.Metadata after the first update: %v", err)
	}
	if len(patched.Schema) != 4 || patched.Schema[3].Name != "error_message" {
		t.Errorf("schema after the first update = %v, want error_message appended", schemaNames(patched.Schema))
	}
	if got := policyTagsByPath(patched.Schema); !maps.EqualFunc(got, wantTags, slices.Equal) {
		t.Errorf("policy tags after an update that sent them = %v, want %v", got, wantTags)
	}

	// 3. A PATCH that leaves the tags out stores none, so a test can tell
	// whether an update carried them.
	clearPolicyTags(patched.Schema)
	if _, err := tbl.Update(ctx, bq.TableMetadataToUpdate{Schema: patched.Schema}, patched.ETag); err != nil {
		t.Fatalf("Table.Update without the tags: %v", err)
	}
	untagged, err := tbl.Metadata(ctx)
	if err != nil {
		t.Fatalf("Table.Metadata after the second update: %v", err)
	}
	if got := policyTagsByPath(untagged.Schema); len(got) != 0 {
		t.Errorf("policy tags after an update that left them out = %v, want none", got)
	}
}

// policyTagsByPath maps the dotted path of every field of s that carries
// policy tags, nested fields included, to the tag names.
func policyTagsByPath(s bq.Schema) map[string][]string {
	out := make(map[string][]string)
	var walk func(prefix string, s bq.Schema)
	walk = func(prefix string, s bq.Schema) {
		for _, f := range s {
			if f.PolicyTags != nil {
				out[prefix+f.Name] = f.PolicyTags.Names
			}
			walk(prefix+f.Name+".", f.Schema)
		}
	}
	walk("", s)
	return out
}

// clearPolicyTags removes the policy tags from every field of s, nested
// fields included.
func clearPolicyTags(s bq.Schema) {
	for _, f := range s {
		f.PolicyTags = nil
		clearPolicyTags(f.Schema)
	}
}

func schemaNames(s bq.Schema) []string {
	names := make([]string, 0, len(s))
	for _, f := range s {
		names = append(names, f.Name)
	}
	return names
}

func TestAppendRowsEmitsUpdatedSchemaOnLiveSchemaEvolutionAndQueue(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	baseSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "message", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	if err := srv.SeedTable("proj", "ds", "events", baseSchema); err != nil {
		t.Fatalf("SeedTable: %v", err)
	}
	md, err := descriptorFromTableSchema(baseSchema)
	if err != nil {
		t.Fatalf("descriptorFromTableSchema: %v", err)
	}
	writerDP := protodesc.ToDescriptorProto(md)

	encodeRow := func(id, msgText string) []byte {
		m := dynamicpb.NewMessage(md)
		m.Set(md.Fields().ByName("event_id"), protoreflect.ValueOfString(id))
		m.Set(md.Fields().ByName("message"), protoreflect.ValueOfString(msgText))
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		return b
	}

	client, err := managedwriter.NewClient(ctx, "proj", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	tableRef := managedwriter.TableParentFromParts("proj", "ds", "events")
	openStream := func() *managedwriter.ManagedStream {
		ms, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable(tableRef),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(writerDP),
		)
		if err != nil {
			t.Fatalf("NewManagedStream: %v", err)
		}
		t.Cleanup(func() { _ = ms.Close() })
		return ms
	}

	st1 := openStream()
	st2 := openStream()

	appendOne := func(ms *managedwriter.ManagedStream, id string) *storagepb.AppendRowsResponse {
		res, err := ms.AppendRows(ctx, [][]byte{encodeRow(id, "payload-"+id)})
		if err != nil {
			t.Fatalf("AppendRows(%s): %v", id, err)
		}
		full, err := res.FullResponse(ctx)
		if err != nil {
			t.Fatalf("FullResponse(%s): %v", id, err)
		}
		return full
	}

	// 1. Initial appends before any schema evolution carry nil UpdatedSchema.
	if got := appendOne(st1, "r1").GetUpdatedSchema(); got != nil {
		t.Fatalf("initial st1 UpdatedSchema = %v, want nil", got)
	}
	if got := appendOne(st2, "r2").GetUpdatedSchema(); got != nil {
		t.Fatalf("initial st2 UpdatedSchema = %v, want nil", got)
	}

	// 2. Live additive ALTER TABLE ADD COLUMN while st1 and st2 remain open.
	evolvedSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "message", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{
				Name: "rollout_meta",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "region", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
		},
	}
	if err := srv.UpdateTableSchema("proj", "ds", "events", evolvedSchema); err != nil {
		t.Fatalf("UpdateTableSchema: %v", err)
	}

	// Both pre-existing open streams observe UpdatedSchema once on their next ack,
	// and subsequent appends on those streams see nil UpdatedSchema.
	u1 := appendOne(st1, "r3").GetUpdatedSchema()
	u2 := appendOne(st2, "r4").GetUpdatedSchema()
	if !proto.Equal(u1, evolvedSchema) {
		t.Fatalf("st1 UpdatedSchema = %v, want %v", u1, evolvedSchema)
	}
	if !proto.Equal(u2, evolvedSchema) {
		t.Fatalf("st2 UpdatedSchema = %v, want %v", u2, evolvedSchema)
	}
	if got := appendOne(st1, "r5").GetUpdatedSchema(); got != nil {
		t.Fatalf("second post-evolution st1 UpdatedSchema = %v, want nil", got)
	}

	// A stream opened after the evolution starts at the current schema version.
	st3 := openStream()
	if got := appendOne(st3, "r6").GetUpdatedSchema(); got != nil {
		t.Fatalf("fresh post-evolution st3 UpdatedSchema = %v, want nil", got)
	}

	// 3. Explicit EnqueueUpdatedSchema delivers exact requested count.
	qualKey := CanonicalTableKey("proj", "ds", "events")
	srv.EnqueueUpdatedSchema(qualKey, evolvedSchema, 2)
	if got := appendOne(st1, "r7").GetUpdatedSchema(); !proto.Equal(got, evolvedSchema) {
		t.Fatalf("queued #1 UpdatedSchema = %v, want evolvedSchema", got)
	}
	if got := appendOne(st1, "r8").GetUpdatedSchema(); !proto.Equal(got, evolvedSchema) {
		t.Fatalf("queued #2 UpdatedSchema = %v, want evolvedSchema", got)
	}
	if got := appendOne(st1, "r9").GetUpdatedSchema(); got != nil {
		t.Fatalf("post-queue UpdatedSchema = %v, want nil", got)
	}
	if sent := srv.UpdatedSchemaSentCount(qualKey); sent != 4 {
		t.Fatalf("UpdatedSchemaSentCount = %d, want 4 (2 live-stream + 2 queued)", sent)
	}
	if rows := srv.RowCount(qualKey); rows != 9 {
		t.Fatalf("RowCount = %d, want 9", rows)
	}
}

func TestAppendRowsMultiplexedTracksUpdatedSchemaPerTable(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	baseSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "message", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	for _, tbl := range []string{"table_a", "table_b", "table_c"} {
		if err := srv.SeedTable("proj", "ds", tbl, baseSchema); err != nil {
			t.Fatalf("SeedTable(ds.%s): %v", tbl, err)
		}
	}
	if err := srv.SeedTable("proj", "ds2", "table_a", baseSchema); err != nil {
		t.Fatalf("SeedTable(ds2.table_a): %v", err)
	}
	md, err := descriptorFromTableSchema(baseSchema)
	if err != nil {
		t.Fatalf("descriptorFromTableSchema: %v", err)
	}
	writerDP := protodesc.ToDescriptorProto(md)

	encodeRow := func(id string) []byte {
		m := dynamicpb.NewMessage(md)
		m.Set(md.Fields().ByName("event_id"), protoreflect.ValueOfString(id))
		m.Set(md.Fields().ByName("message"), protoreflect.ValueOfString("payload-"+id))
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		return b
	}

	opts := append(srv.WriteClientOptions(), managedwriter.WithMultiplexing())
	client, err := managedwriter.NewClient(ctx, "proj", opts...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	openStream := func(ds, tbl string) *managedwriter.ManagedStream {
		ms, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable(managedwriter.TableParentFromParts("proj", ds, tbl)),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(writerDP),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(%s.%s): %v", ds, tbl, err)
		}
		t.Cleanup(func() { _ = ms.Close() })
		return ms
	}

	appendOne := func(ms *managedwriter.ManagedStream, id string) *storagepb.AppendRowsResponse {
		res, err := ms.AppendRows(ctx, [][]byte{encodeRow(id)})
		if err != nil {
			t.Fatalf("AppendRows(%s): %v", id, err)
		}
		full, err := res.FullResponse(ctx)
		if err != nil {
			t.Fatalf("FullResponse(%s): %v", id, err)
		}
		return full
	}

	stA := openStream("ds", "table_a")
	stADs2 := openStream("ds2", "table_a")
	stB := openStream("ds", "table_b")

	// Initial writes bind proj.ds.table_a, proj.ds2.table_a, and proj.ds.table_b independently at v1.
	if got := appendOne(stA, "a1").GetUpdatedSchema(); got != nil {
		t.Fatalf("initial ds.table_a UpdatedSchema = %v, want nil", got)
	}
	if got := appendOne(stADs2, "a2_ds2").GetUpdatedSchema(); got != nil {
		t.Fatalf("initial ds2.table_a UpdatedSchema = %v, want nil", got)
	}
	if got := appendOne(stB, "b1").GetUpdatedSchema(); got != nil {
		t.Fatalf("initial table_b UpdatedSchema = %v, want nil", got)
	}
	if conns, _, _ := srv.Counts(); conns != 1 {
		t.Fatalf("connections = %d, want 1 multiplexed connection", conns)
	}

	// Evolve ds.table_a twice (v1 -> v2 -> v3), ds2.table_a once (v1 -> v2),
	// and ds.table_b once (v1 -> v2).
	// Both ds2.table_a (same bare name "table_a") and ds.table_b have version 2 < 3.
	withExtraCol := func(col string) *storagepb.TableSchema {
		s := proto.CloneOf(baseSchema)
		s.Fields = append(s.Fields, &storagepb.TableFieldSchema{
			Name: col,
			Type: storagepb.TableFieldSchema_STRING,
			Mode: storagepb.TableFieldSchema_NULLABLE,
		})
		return s
	}
	schemaAv2 := withExtraCol("col_a2")
	schemaAv3 := withExtraCol("col_a3")
	schemaDs2Av2 := withExtraCol("col_ds2_a2")
	schemaBv2 := withExtraCol("col_b2")
	schemaCv2 := withExtraCol("col_c2")
	schemaCv3 := withExtraCol("col_c3")

	if err := srv.UpdateTableSchema("proj", "ds", "table_a", schemaAv2); err != nil {
		t.Fatalf("UpdateTableSchema(ds.table_a, v2): %v", err)
	}
	if err := srv.UpdateTableSchema("proj", "ds", "table_a", schemaAv3); err != nil {
		t.Fatalf("UpdateTableSchema(ds.table_a, v3): %v", err)
	}
	if err := srv.UpdateTableSchema("proj", "ds2", "table_a", schemaDs2Av2); err != nil {
		t.Fatalf("UpdateTableSchema(ds2.table_a, v2): %v", err)
	}
	// ds.table_a sees v3; ds2.table_a must independently see its v2 (not collide on bare "table_a");
	// ds.table_b (still v1) must NOT see a spurious update.
	if got := appendOne(stA, "a2").GetUpdatedSchema(); !proto.Equal(got, schemaAv3) {
		t.Fatalf("ds.table_a post-evolution UpdatedSchema = %v, want %v", got, schemaAv3)
	}
	if got := appendOne(stADs2, "a2_ds2_evol").GetUpdatedSchema(); !proto.Equal(got, schemaDs2Av2) {
		t.Fatalf("ds2.table_a post-evolution UpdatedSchema = %v, want %v", got, schemaDs2Av2)
	}
	if got := appendOne(stB, "b2").GetUpdatedSchema(); got != nil {
		t.Fatalf("table_b pre-evolution UpdatedSchema = %v, want nil", got)
	}

	// Now evolve table_b to v2 while ds.table_a is already at v3.
	if err := srv.UpdateTableSchema("proj", "ds", "table_b", schemaBv2); err != nil {
		t.Fatalf("UpdateTableSchema(table_b, v2): %v", err)
	}
	if got := appendOne(stB, "b3").GetUpdatedSchema(); !proto.Equal(got, schemaBv2) {
		t.Fatalf("table_b post-evolution UpdatedSchema = %v, want %v", got, schemaBv2)
	}
	if got := appendOne(stB, "b4").GetUpdatedSchema(); got != nil {
		t.Fatalf("table_b second post-evolution UpdatedSchema = %v, want nil", got)
	}

	// Evolve table_c (v1 -> v2 -> v3) before its first write on the same
	// multiplexed connection; its first write binds v3 without a spurious update.
	if err := srv.UpdateTableSchema("proj", "ds", "table_c", schemaCv2); err != nil {
		t.Fatalf("UpdateTableSchema(table_c, v2): %v", err)
	}
	if err := srv.UpdateTableSchema("proj", "ds", "table_c", schemaCv3); err != nil {
		t.Fatalf("UpdateTableSchema(table_c, v3): %v", err)
	}
	stC := openStream("ds", "table_c")
	if got := appendOne(stC, "c1").GetUpdatedSchema(); got != nil {
		t.Fatalf("initial table_c UpdatedSchema = %v, want nil", got)
	}

	if conns, _, _ := srv.Counts(); conns != 1 {
		t.Fatalf("final connections = %d, want 1 multiplexed connection", conns)
	}
	if got := srv.UpdatedSchemaSentCount(CanonicalTableKey("proj", "ds", "table_a")); got != 1 {
		t.Fatalf("ds.table_a UpdatedSchemaSentCount = %d, want 1", got)
	}
	if got := srv.UpdatedSchemaSentCount(CanonicalTableKey("proj", "ds2", "table_a")); got != 1 {
		t.Fatalf("ds2.table_a UpdatedSchemaSentCount = %d, want 1", got)
	}
	if got := srv.UpdatedSchemaSentCount(CanonicalTableKey("proj", "ds", "table_b")); got != 1 {
		t.Fatalf("table_b UpdatedSchemaSentCount = %d, want 1", got)
	}
	if got := srv.UpdatedSchemaSentCount(CanonicalTableKey("proj", "ds", "table_c")); got != 0 {
		t.Fatalf("table_c UpdatedSchemaSentCount = %d, want 0", got)
	}
	// Bare table name sums across both datasets; empty string sums across all tables.
	if got := srv.UpdatedSchemaSentCount("table_a"); got != 2 {
		t.Fatalf("bare table_a UpdatedSchemaSentCount = %d, want 2", got)
	}
	if got := srv.UpdatedSchemaSentCount(""); got != 3 {
		t.Fatalf("total UpdatedSchemaSentCount = %d, want 3", got)
	}
}

func TestAppendRowsUpdateTableSchemaAndEnqueueUpdatedSchemaCoincide(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	baseSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "message", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	if err := srv.SeedTable("proj", "ds", "events", baseSchema); err != nil {
		t.Fatalf("SeedTable: %v", err)
	}
	md, err := descriptorFromTableSchema(baseSchema)
	if err != nil {
		t.Fatalf("descriptorFromTableSchema: %v", err)
	}
	writerDP := protodesc.ToDescriptorProto(md)

	encodeRow := func(id string) []byte {
		m := dynamicpb.NewMessage(md)
		m.Set(md.Fields().ByName("event_id"), protoreflect.ValueOfString(id))
		m.Set(md.Fields().ByName("message"), protoreflect.ValueOfString("payload-"+id))
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		return b
	}

	client, err := managedwriter.NewClient(ctx, "proj", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	openStream := func() *managedwriter.ManagedStream {
		ms, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable(managedwriter.TableParentFromParts("proj", "ds", "events")),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(writerDP),
		)
		if err != nil {
			t.Fatalf("NewManagedStream: %v", err)
		}
		t.Cleanup(func() { _ = ms.Close() })
		return ms
	}
	appendOne := func(ms *managedwriter.ManagedStream, id string) *storagepb.AppendRowsResponse {
		res, err := ms.AppendRows(ctx, [][]byte{encodeRow(id)})
		if err != nil {
			t.Fatalf("AppendRows(%s): %v", id, err)
		}
		full, err := res.FullResponse(ctx)
		if err != nil {
			t.Fatalf("FullResponse(%s): %v", id, err)
		}
		return full
	}

	qualKey := CanonicalTableKey("proj", "ds", "events")
	queuedSchema := proto.CloneOf(baseSchema)
	queuedSchema.Fields = append(queuedSchema.Fields, &storagepb.TableFieldSchema{
		Name: "queued_col",
		Type: storagepb.TableFieldSchema_STRING,
		Mode: storagepb.TableFieldSchema_NULLABLE,
	})
	evolvedV2 := proto.CloneOf(baseSchema)
	evolvedV2.Fields = append(evolvedV2.Fields, &storagepb.TableFieldSchema{
		Name: "live_v2_col",
		Type: storagepb.TableFieldSchema_STRING,
		Mode: storagepb.TableFieldSchema_NULLABLE,
	})
	evolvedV3 := proto.CloneOf(evolvedV2)
	evolvedV3.Fields = append(evolvedV3.Fields, &storagepb.TableFieldSchema{
		Name: "live_v3_col",
		Type: storagepb.TableFieldSchema_INT64,
		Mode: storagepb.TableFieldSchema_NULLABLE,
	})

	// Case A: initial (!bound) append with queued schema still binds the stream's
	// starting version (v1) so a subsequent UpdateTableSchema(v2) is delivered.
	stInit := openStream()
	srv.EnqueueUpdatedSchema(qualKey, queuedSchema, 1)
	if got := appendOne(stInit, "init-1").GetUpdatedSchema(); !proto.Equal(got, queuedSchema) {
		t.Fatalf("initial queued UpdatedSchema = %v, want %v", got, queuedSchema)
	}
	if err := srv.UpdateTableSchema("proj", "ds", "events", evolvedV2); err != nil {
		t.Fatalf("UpdateTableSchema(v2): %v", err)
	}
	if got := appendOne(stInit, "init-2").GetUpdatedSchema(); !proto.Equal(got, evolvedV2) {
		t.Fatalf("post-init-queue UpdateTableSchema(v2) = %v, want %v", got, evolvedV2)
	}
	if got := appendOne(stInit, "init-3").GetUpdatedSchema(); got != nil {
		t.Fatalf("post-v2 steady state UpdatedSchema = %v, want nil", got)
	}

	// Case B: already-bound stream where UpdateTableSchema(v3) and
	// EnqueueUpdatedSchema coincide on the next append must deliver queued on
	// that append and NOT lose v3 on the following append.
	stBound := openStream()
	if got := appendOne(stBound, "bound-1").GetUpdatedSchema(); got != nil {
		t.Fatalf("bound-1 UpdatedSchema = %v, want nil", got)
	}
	if err := srv.UpdateTableSchema("proj", "ds", "events", evolvedV3); err != nil {
		t.Fatalf("UpdateTableSchema(v3): %v", err)
	}
	srv.EnqueueUpdatedSchema(qualKey, queuedSchema, 1)

	if got := appendOne(stBound, "bound-2").GetUpdatedSchema(); !proto.Equal(got, queuedSchema) {
		t.Fatalf("coincident append UpdatedSchema = %v, want queued %v", got, queuedSchema)
	}
	if got := appendOne(stBound, "bound-3").GetUpdatedSchema(); !proto.Equal(got, evolvedV3) {
		t.Fatalf("follow-up append UpdatedSchema = %v, want live %v (not dropped)", got, evolvedV3)
	}
	if got := appendOne(stBound, "bound-4").GetUpdatedSchema(); got != nil {
		t.Fatalf("post-v3 steady state UpdatedSchema = %v, want nil", got)
	}
	if got := srv.UpdatedSchemaSentCount("events"); got != 4 {
		t.Fatalf("bare UpdatedSchemaSentCount(events) = %d, want 4", got)
	}
}

func TestASCIILower(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "upper_and_lower", in: "AZ_az", want: "az_az"},
		{name: "upper_z_boundary", in: "Z", want: "z"},
		{name: "before_upper_a", in: "@", want: "@"},
		{name: "after_upper_z", in: "[", want: "["},
		{name: "kelvin_sign", in: "\u212Aey", want: "\u212Aey"},
		{name: "turkish_dotted_i", in: "\u0130", want: "\u0130"},
		{name: "latin_long_s", in: "\u017F", want: "\u017F"},
		{name: "empty", in: "", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := asciiLower(tc.in); got != tc.want {
				t.Errorf("asciiLower(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRESTTableUpdateASCIICaseFolding(t *testing.T) {
	srv := NewServer(t)
	ctx := t.Context()

	httpClient, httpBase := srv.NewHTTPClient()
	t.Cleanup(func() { httpBase.CloseIdleConnections() })

	client, err := bq.NewClient(ctx, "test-project", option.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("bq.NewClient() err = %v, want nil", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ds := client.Dataset("case_ds")
	if err := ds.Create(ctx, &bq.DatasetMetadata{Location: "US"}); err != nil {
		t.Fatalf("Dataset.Create() err = %v, want nil", err)
	}
	tbl := ds.Table("mixed_case_tbl")
	initialSchema := bq.Schema{
		{Name: "Trace_Id", Type: bq.StringFieldType, Required: true},
		{Name: "Service_Name", Type: bq.StringFieldType, Required: false},
		{Name: "Status", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "Code", Type: bq.IntegerFieldType},
			{Name: "Message", Type: bq.StringFieldType},
		}},
		{Name: "k", Type: bq.StringFieldType},
	}
	if err := tbl.Create(ctx, &bq.TableMetadata{Schema: initialSchema}); err != nil {
		t.Fatalf("Table.Create(mixed_case_tbl) err = %v, want nil", err)
	}
	md1, err := tbl.Metadata(ctx)
	if err != nil {
		t.Fatalf("Table.Metadata(mixed_case_tbl) err = %v, want nil", err)
	}

	rejectTests := []struct {
		name       string
		next       bq.Schema
		wantSubstr string
	}{
		{
			name: "top_level_case_twin",
			next: append(slices.Clone(initialSchema),
				&bq.FieldSchema{Name: "service_name", Type: bq.StringFieldType},
			),
			wantSubstr: "service_name",
		},
		{
			name: "nested_case_twin_in_existing_record",
			next: bq.Schema{
				{Name: "Trace_Id", Type: bq.StringFieldType, Required: true},
				{Name: "Service_Name", Type: bq.StringFieldType},
				{Name: "Status", Type: bq.RecordFieldType, Schema: bq.Schema{
					{Name: "Code", Type: bq.IntegerFieldType},
					{Name: "Message", Type: bq.StringFieldType},
					{Name: "code", Type: bq.IntegerFieldType},
				}},
				{Name: "k", Type: bq.StringFieldType},
			},
			wantSubstr: "code",
		},
		{
			name: "new_top_level_case_twins",
			next: append(slices.Clone(initialSchema),
				&bq.FieldSchema{Name: "Custom_Col", Type: bq.StringFieldType},
				&bq.FieldSchema{Name: "custom_col", Type: bq.StringFieldType},
			),
			wantSubstr: "custom_col",
		},
		{
			name: "nested_case_twins_in_new_record",
			next: append(slices.Clone(initialSchema),
				&bq.FieldSchema{Name: "Extra_Rec", Type: bq.RecordFieldType, Schema: bq.Schema{
					{Name: "Sub_Field", Type: bq.StringFieldType},
					{Name: "sub_field", Type: bq.StringFieldType},
				}},
			),
			wantSubstr: "sub_field",
		},
		{
			name: "deep_nested_case_twins_in_new_record",
			next: append(slices.Clone(initialSchema),
				&bq.FieldSchema{Name: "Extra_Rec", Type: bq.RecordFieldType, Schema: bq.Schema{
					{Name: "Inner_Rec", Type: bq.RecordFieldType, Schema: bq.Schema{
						{Name: "Sub_Field", Type: bq.StringFieldType},
						{Name: "sub_field", Type: bq.StringFieldType},
					}},
				}},
			),
			wantSubstr: "Inner_Rec",
		},
	}
	for _, tc := range rejectTests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tbl.Update(t.Context(), bq.TableMetadataToUpdate{Schema: tc.next}, md1.ETag)
			var gerr *googleapi.Error
			if !errors.As(err, &gerr) {
				t.Errorf("Table.Update() err = %v, want *googleapi.Error", err)
				return
			}
			if gerr.Code != 400 {
				t.Errorf("Table.Update() HTTP status = %d, want 400 (err=%v)", gerr.Code, err)
			}
			if !strings.Contains(gerr.Message, "case-insensitive") || !strings.Contains(gerr.Message, tc.wantSubstr) {
				t.Errorf("Table.Update() message = %q, want substrings %q and %q", gerr.Message, "case-insensitive", tc.wantSubstr)
			}
		})
	}

	// POST with duplicate case-twin columns must be rejected with HTTP 400.
	t.Run("post_create_rejects_case_twins", func(t *testing.T) {
		twinTbl := ds.Table("post_twin_tbl")
		err := twinTbl.Create(t.Context(), &bq.TableMetadata{
			Schema: bq.Schema{
				{Name: "Service_Name", Type: bq.StringFieldType},
				{Name: "service_name", Type: bq.StringFieldType},
			},
		})
		var gerr *googleapi.Error
		if !errors.As(err, &gerr) {
			t.Errorf("Table.Create() err = %v, want *googleapi.Error", err)
			return
		}
		if gerr.Code != 400 {
			t.Errorf("Table.Create() HTTP status = %d, want 400 (err=%v)", gerr.Code, err)
		}
		if !strings.Contains(gerr.Message, "case-insensitive") || !strings.Contains(gerr.Message, "service_name") {
			t.Errorf("Table.Create() message = %q, want %q and %q", gerr.Message, "case-insensitive", "service_name")
		}
	})

	// PATCH on an existing table with nil schema must reject case twins.
	t.Run("patch_nil_existing_schema_rejects_case_twins", func(t *testing.T) {
		schemaless := ds.Table("schemaless_tbl")
		if err := schemaless.Create(t.Context(), &bq.TableMetadata{}); err != nil {
			t.Fatalf("Table.Create(schemaless_tbl) err = %v, want nil", err)
		}
		md, err := schemaless.Metadata(t.Context())
		if err != nil {
			t.Fatalf("Table.Metadata(schemaless_tbl) err = %v, want nil", err)
		}
		_, err = schemaless.Update(t.Context(), bq.TableMetadataToUpdate{
			Schema: bq.Schema{
				{Name: "Service_Name", Type: bq.StringFieldType},
				{Name: "service_name", Type: bq.StringFieldType},
			},
		}, md.ETag)
		var gerr *googleapi.Error
		if !errors.As(err, &gerr) {
			t.Errorf("Table.Update(schemaless_tbl) err = %v, want *googleapi.Error", err)
			return
		}
		if gerr.Code != 400 {
			t.Errorf("Table.Update(schemaless_tbl) HTTP status = %d, want 400", gerr.Code)
		}
		if !strings.Contains(gerr.Message, "case-insensitive") || !strings.Contains(gerr.Message, "service_name") {
			t.Errorf("Table.Update(schemaless_tbl) message = %q, want %q and %q", gerr.Message, "case-insensitive", "service_name")
		}
	})

	// Distinct additive column and Kelvin sign (\u212A) next to "k" pass.
	t.Run("distinct_additive_and_kelvin_sign_columns", func(t *testing.T) {
		additive := append(slices.Clone(initialSchema),
			&bq.FieldSchema{Name: "custom_note", Type: bq.StringFieldType},
			&bq.FieldSchema{Name: "\u212a", Type: bq.StringFieldType},
		)
		md2, err := tbl.Update(t.Context(), bq.TableMetadataToUpdate{Schema: additive}, md1.ETag)
		if err != nil {
			t.Fatalf("Table.Update(additive) err = %v, want nil", err)
		}
		if len(md2.Schema) != len(initialSchema)+2 {
			t.Fatalf("len(Table.Update().Schema) = %d, want %d", len(md2.Schema), len(initialSchema)+2)
		}
		if md2.Schema[1].Name != "Service_Name" {
			t.Errorf("md2.Schema[1].Name = %q, want Service_Name", md2.Schema[1].Name)
		}
	})

	// PATCH matching existing REQUIRED and nested RECORD fields only by
	// ASCII case (Trace_Id -> trace_id, Group.ID -> group.id) returns 200.
	// Real BigQuery preserves column casing on PATCH, so assert HTTP 200
	// acceptance rather than stored casing mutation.
	t.Run("case_differing_required_and_nested_patch_accepted", func(t *testing.T) {
		subCtx := t.Context()
		casePatchTbl := ds.Table("case_patch_tbl")
		err := casePatchTbl.Create(subCtx, &bq.TableMetadata{
			Schema: bq.Schema{
				{Name: "Trace_Id", Type: bq.StringFieldType, Required: true},
				{Name: "Group", Type: bq.RecordFieldType, Schema: bq.Schema{
					{Name: "ID", Type: bq.IntegerFieldType},
				}},
			},
		})
		if err != nil {
			t.Fatalf("Table.Create(case_patch_tbl) err = %v, want nil", err)
		}
		md, err := casePatchTbl.Metadata(subCtx)
		if err != nil {
			t.Fatalf("Table.Metadata(case_patch_tbl) err = %v, want nil", err)
		}
		_, err = casePatchTbl.Update(subCtx, bq.TableMetadataToUpdate{
			Schema: bq.Schema{
				{Name: "trace_id", Type: bq.StringFieldType, Required: true},
				{Name: "group", Type: bq.RecordFieldType, Schema: bq.Schema{
					{Name: "id", Type: bq.IntegerFieldType},
				}},
			},
		}, md.ETag)
		if err != nil {
			t.Fatalf("Table.Update(case_differing) err = %v, want nil (HTTP 200)", err)
		}
	})
}

func TestAppendRowsMixedCaseWriterDescriptorAndRequiredValues(t *testing.T) {
	srv := NewServer(t)
	ctx := t.Context()

	mixedTable := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "Service_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{
				Name: "Status",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Code", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REQUIRED},
					{Name: "Message", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			{
				Name: "Object_Refs",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_REPEATED,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "URI", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
					{Name: "Details", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
		},
	}
	if err := srv.SeedTable("proj", "ds", "mixed_spans", mixedTable); err != nil {
		t.Fatalf("SeedTable() err = %v, want nil", err)
	}

	lowerWriter := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "trace_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "service_name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{
				Name: "status",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "code", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REQUIRED},
					{Name: "message", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			{
				Name: "object_refs",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_REPEATED,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "uri", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
					{Name: "details", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
		},
	}
	lowerEnc, err := protoenc.New(lowerWriter)
	if err != nil {
		t.Fatalf("protoenc.New(lowerWriter) err = %v, want nil", err)
	}

	client, err := managedwriter.NewClient(ctx, "proj", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient() err = %v, want nil", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	const tablePath = "projects/proj/datasets/ds/tables/mixed_spans"
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable(tablePath),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(lowerEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream() err = %v, want nil", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	validRow, err := lowerEnc.Encode(transform.Row{
		"trace_id":     "0123456789abcdef0123456789abcdef",
		"service_name": "checkout-api",
		"status": transform.Row{
			"code":    int64(1),
			"message": "ok",
		},
		"object_refs": []transform.Row{
			{"uri": "gs://bucket/a.json", "details": `{"k":"v"}`},
		},
	})
	if err != nil {
		t.Fatalf("lowerEnc.Encode(validRow) err = %v, want nil", err)
	}
	res, err := stream.AppendRows(ctx, [][]byte{validRow})
	if err != nil {
		t.Fatalf("AppendRows(validRow) err = %v, want nil", err)
	}
	if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("AppendRows(validRow).GetResult() err = %v, want nil", err)
	}

	rows := srv.Rows("mixed_spans")
	if len(rows) != 1 || rows[0]["trace_id"] != "0123456789abcdef0123456789abcdef" || rows[0]["service_name"] != "checkout-api" {
		t.Fatalf("srv.Rows(mixed_spans) = %#v, want 1 row with trace_id and service_name", rows)
	}

	// Omitting a nested REQUIRED field (Object_Refs[0].URI) under a relaxed
	// writer must still fail required-value validation case-insensitively.
	relaxedEnc, err := protoenc.New(relaxRequired(lowerWriter))
	if err != nil {
		t.Fatalf("protoenc.New(relaxed) err = %v, want nil", err)
	}
	missingNestedURI, err := relaxedEnc.Encode(transform.Row{
		"trace_id": "0123456789abcdef0123456789abcdef",
		"object_refs": []transform.Row{
			{"details": `{"k":"v"}`},
		},
	})
	if err != nil {
		t.Fatalf("relaxedEnc.Encode(missingNestedURI) err = %v, want nil", err)
	}
	rawSt := openAppendStream(t, srv)
	resp := appendProtoRows(t, rawSt, tablePath+"/streams/_default", relaxedEnc.Descriptor(), missingNestedURI)
	if resp.GetError() == nil || codes.Code(resp.GetError().GetCode()) != codes.InvalidArgument {
		t.Fatalf("AppendRows(missingNestedURI) error = %v, want InvalidArgument", resp.GetError())
	}
	if len(resp.GetRowErrors()) != 1 || !strings.Contains(resp.GetRowErrors()[0].GetMessage(), "Object_Refs[0].URI") {
		t.Errorf("AppendRows(missingNestedURI) rowErrors = %v, want message naming Object_Refs[0].URI", resp.GetRowErrors())
	}

	// Writer descriptors omitting REQUIRED mixed-case columns or declaring
	// top-level/nested case twins must fail with InvalidArgument.
	for _, tc := range []struct {
		name       string
		dp         *descriptorpb.DescriptorProto
		wantSubstr string
	}{
		{
			name: "missing_required_mixed_case_column",
			dp: &descriptorpb.DescriptorProto{
				Name: proto.String("MissingReq"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("service_name"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
				},
			},
			wantSubstr: "Trace_Id",
		},
		{
			name: "duplicate_case_twin_fields_in_writer_descriptor",
			dp: &descriptorpb.DescriptorProto{
				Name: proto.String("DupTwinWriter"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("trace_id"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_REQUIRED.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:   proto.String("service_name"),
						Number: proto.Int32(2),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:   proto.String("Service_Name"),
						Number: proto.Int32(3),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
				},
			},
			wantSubstr: "case-insensitive",
		},
		{
			name: "nested_case_twin_fields_in_writer_descriptor",
			dp: &descriptorpb.DescriptorProto{
				Name: proto.String("NestedDupTwinWriter"),
				NestedType: []*descriptorpb.DescriptorProto{
					{
						Name: proto.String("StatusMsg"),
						Field: []*descriptorpb.FieldDescriptorProto{
							{
								Name:   proto.String("code"),
								Number: proto.Int32(1),
								Label:  descriptorpb.FieldDescriptorProto_LABEL_REQUIRED.Enum(),
								Type:   descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
							},
							{
								Name:   proto.String("Code"),
								Number: proto.Int32(2),
								Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
								Type:   descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
							},
						},
					},
				},
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("trace_id"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_REQUIRED.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:     proto.String("status"),
						Number:   proto.Int32(2),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
						TypeName: proto.String(".NestedDupTwinWriter.StatusMsg"),
					},
				},
			},
			wantSubstr: "case-insensitive",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openAppendStream(t, srv)
			r := appendProtoRows(t, st, tablePath+"/streams/_default", tc.dp, validRow)
			if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
				t.Errorf("AppendRows(%s) error = %v, want InvalidArgument", tc.name, r.GetError())
				return
			}
			if !strings.Contains(r.GetError().GetMessage(), tc.wantSubstr) {
				t.Errorf("AppendRows(%s) message = %q, want substring %q", tc.name, r.GetError().GetMessage(), tc.wantSubstr)
			}
		})
	}

	// Destination table schemas carrying case-twin columns via low-level
	// RegisterTableSchema must fail validation with InvalidArgument.
	t.Run("duplicate_case_twins_in_table_schema", func(t *testing.T) {
		dupTable := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Service_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "service_name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		if err := srv.RegisterTableSchema("dup_table_desc", dupTable); err != nil {
			t.Fatalf("RegisterTableSchema(dup_table_desc) err = %v, want nil", err)
		}
		st := openAppendStream(t, srv)
		const dupStream = "projects/proj/datasets/ds/tables/dup_table_desc/streams/_default"
		r := appendProtoRows(t, st, dupStream, lowerEnc.Descriptor(), validRow)
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(dup_table_desc) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "case-insensitive") {
			t.Errorf("AppendRows(dup_table_desc) message = %q, want substring %q", r.GetError().GetMessage(), "case-insensitive")
		}
	})

	// Appending to an unregistered table (tableDesc == nil) with case-twin
	// writer fields must still fail duplicate-name validation.
	t.Run("unregistered_table_duplicate_case_twins_in_writer", func(t *testing.T) {
		dupWriterDP := &descriptorpb.DescriptorProto{
			Name: proto.String("UnregDupWriter"),
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:   proto.String("A"),
					Number: proto.Int32(1),
					Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
				},
				{
					Name:   proto.String("a"),
					Number: proto.Int32(2),
					Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
				},
			},
		}
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unregistered_dup_tbl/streams/_default"
		r := appendProtoRows(t, st, unregStream, dupWriterDP, []byte{})
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(unregistered_dup_tbl) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "case-insensitive") {
			t.Errorf("AppendRows(unregistered_dup_tbl) message = %q, want substring %q", r.GetError().GetMessage(), "case-insensitive")
		}
	})

	// Appending to an unregistered table with case-twin fields inside a
	// nested RECORD must also fail duplicate-name validation.
	t.Run("unregistered_table_nested_duplicate_case_twins_in_writer", func(t *testing.T) {
		nestedDupDP := &descriptorpb.DescriptorProto{
			Name: proto.String("UnregNestedDupWriter"),
			NestedType: []*descriptorpb.DescriptorProto{
				{
					Name: proto.String("ExtraMsg"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("A"),
							Number: proto.Int32(1),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
						{
							Name:   proto.String("a"),
							Number: proto.Int32(2),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
			},
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:     proto.String("extra"),
					Number:   proto.Int32(1),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
					TypeName: proto.String(".UnregNestedDupWriter.ExtraMsg"),
				},
			},
		}
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unregistered_nested_dup_tbl/streams/_default"
		r := appendProtoRows(t, st, unregStream, nestedDupDP, []byte{})
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(unregistered_nested_dup_tbl) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "case-insensitive") {
			t.Errorf("AppendRows(unregistered_nested_dup_tbl) message = %q, want substring %q", r.GetError().GetMessage(), "case-insensitive")
		}
	})

	// Cyclic self-recursive writer descriptors must terminate without
	// hanging or stack overflow, while rejecting downstream case twins.
	t.Run("unregistered_table_cyclic_writer_descriptor", func(t *testing.T) {
		cyclicDP := &descriptorpb.DescriptorProto{
			Name: proto.String("CyclicWriter"),
			NestedType: []*descriptorpb.DescriptorProto{
				{
					Name: proto.String("Node"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:     proto.String("next"),
							Number:   proto.Int32(1),
							Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
							TypeName: proto.String(".CyclicWriter.Node"),
						},
						{
							Name:   proto.String("val"),
							Number: proto.Int32(2),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
				{
					Name: proto.String("Twin"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("A"),
							Number: proto.Int32(1),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
						{
							Name:   proto.String("a"),
							Number: proto.Int32(2),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
			},
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:     proto.String("node"),
					Number:   proto.Int32(1),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
					TypeName: proto.String(".CyclicWriter.Node"),
				},
				{
					Name:     proto.String("twin"),
					Number:   proto.Int32(2),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
					TypeName: proto.String(".CyclicWriter.Twin"),
				},
			},
		}
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unregistered_cyclic_tbl/streams/_default"
		r := appendProtoRows(t, st, unregStream, cyclicDP, []byte{})
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(unregistered_cyclic_tbl) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "case-insensitive") {
			t.Errorf("AppendRows(unregistered_cyclic_tbl) message = %q, want substring %q", r.GetError().GetMessage(), "case-insensitive")
		}
	})

	// Proto2 groups on an unregistered stream must still be traversed so
	// case-twin fields inside the group fail validation.
	t.Run("unregistered_table_group_duplicate_case_twins_in_writer", func(t *testing.T) {
		groupDupDP := &descriptorpb.DescriptorProto{
			Name: proto.String("GroupTwinWriter"),
			NestedType: []*descriptorpb.DescriptorProto{
				{
					Name: proto.String("Foo"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("A"),
							Number: proto.Int32(2),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
						{
							Name:   proto.String("a"),
							Number: proto.Int32(3),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
			},
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:     proto.String("foo"),
					Number:   proto.Int32(1),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_GROUP.Enum(),
					TypeName: proto.String(".GroupTwinWriter.Foo"),
				},
			},
		}
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unregistered_group_dup_tbl/streams/_default"
		r := appendProtoRows(t, st, unregStream, groupDupDP, []byte{})
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(unregistered_group_dup_tbl) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "case-insensitive") {
			t.Errorf("AppendRows(unregistered_group_dup_tbl) message = %q, want substring %q", r.GetError().GetMessage(), "case-insensitive")
		}
	})

	// Appending to a registered table with case-twin fields inside an
	// optional nested RECORD omitted by the writer must still fail.
	t.Run("unreferenced_optional_nested_record_case_twins_in_table_schema", func(t *testing.T) {
		nestedDupTable := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{
					Name: "Extra",
					Type: storagepb.TableFieldSchema_STRUCT,
					Mode: storagepb.TableFieldSchema_NULLABLE,
					Fields: []*storagepb.TableFieldSchema{
						{Name: "A", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						{Name: "a", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					},
				},
			},
		}
		if err := srv.SeedTable("proj", "ds", "unreferenced_nested_dup", nestedDupTable); err != nil {
			t.Fatalf("SeedTable(unreferenced_nested_dup) err = %v, want nil", err)
		}
		omitExtraEnc, err := protoenc.New(&storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "trace_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			},
		})
		if err != nil {
			t.Fatalf("protoenc.New(omitExtraEnc) err = %v, want nil", err)
		}
		row, err := omitExtraEnc.Encode(transform.Row{"trace_id": "0123456789abcdef0123456789abcdef"})
		if err != nil {
			t.Fatalf("omitExtraEnc.Encode() err = %v, want nil", err)
		}
		st := openAppendStream(t, srv)
		const streamPath = "projects/proj/datasets/ds/tables/unreferenced_nested_dup/streams/_default"
		r := appendProtoRows(t, st, streamPath, omitExtraEnc.Descriptor(), row)
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(unreferenced_nested_dup) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "case-insensitive") || !strings.Contains(r.GetError().GetMessage(), "Extra") {
			t.Errorf("AppendRows(unreferenced_nested_dup) message = %q, want substrings %q and %q", r.GetError().GetMessage(), "case-insensitive", "Extra")
		}
	})
}

func TestAppendRowsMixedCaseSequenceKeysAndIngestionTimestamps(t *testing.T) {
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)

	t.Run("mixed_case_span_sequence_key_tracking", func(t *testing.T) {
		mixedSpanSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Start_Time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Receive_Time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Receive_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Span_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Service_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		if err := srv.SeedTable("proj", "ds", "mixed_seq_spans", mixedSpanSchema); err != nil {
			t.Fatalf("SeedTable(mixed_seq_spans) err = %v, want nil", err)
		}
		enc, err := protoenc.New(mixedSpanSchema)
		if err != nil {
			t.Fatalf("protoenc.New(mixedSpanSchema) err = %v, want nil", err)
		}
		stNano, ok := generatedSeqTimeNano(0)
		if !ok {
			t.Fatal("generatedSeqTimeNano(0) = false, want true")
		}
		traceID := fmt.Sprintf("%016x%016x", uint64(0x0102030405060708^1), uint64(1))
		spanID := fmt.Sprintf("%016x", uint64(1<<4))
		makeSpanRow := func(recvMicro int64) []byte {
			b, err := enc.Encode(transform.Row{
				"Start_Time":             stNano / 1000,
				"Start_Time_Unix_Nano":   stNano,
				"Receive_Time":           recvMicro,
				"Receive_Time_Unix_Nano": recvMicro * 1000,
				"Trace_Id":               traceID,
				"Span_Id":                spanID,
				"Service_Name":           generatedFrameworkServiceNames[0],
				"Name":                   generatedSpanName(0, 0),
			})
			if err != nil {
				t.Fatalf("enc.Encode(span) err = %v, want nil", err)
			}
			return b
		}
		const streamName = "projects/proj/datasets/ds/tables/mixed_seq_spans/streams/_default"
		st := openAppendStream(t, srv)
		if r := appendProtoRows(t, st, streamName, enc.Descriptor(), makeSpanRow(100)); r.GetError() != nil {
			t.Fatalf("AppendRows(first span) error = %v, want nil", r.GetError())
		}
		if r := appendProtoRows(t, st, streamName, nil, makeSpanRow(200)); r.GetError() != nil {
			t.Fatalf("AppendRows(replay span) error = %v, want nil", r.GetError())
		}
		qual := CanonicalTableKey("proj", "ds", "mixed_seq_spans")
		if got := srv.AckedRowsForTable(qual); got != 2 {
			t.Errorf("AckedRowsForTable() = %d, want 2", got)
		}
		if got := srv.UniqueAckedRowsForTable(qual); got != 1 {
			t.Errorf("UniqueAckedRowsForTable() = %d, want 1", got)
		}
		tier1, tier2 := srv.UniqueAckedTierCountsForTable(qual)
		if tier1 != 1 || tier2 != 0 {
			t.Errorf("UniqueAckedTierCountsForTable() = (%d, %d), want (1, 0)", tier1, tier2)
		}
	})

	t.Run("mixed_case_ingestion_timestamps_ignored_in_tier2_hash", func(t *testing.T) {
		customSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Event_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Receive_Time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Receive_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Ingest_Time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		if err := srv.SeedTable("proj", "ds", "mixed_ingest_events", customSchema); err != nil {
			t.Fatalf("SeedTable(mixed_ingest_events) err = %v, want nil", err)
		}
		enc, err := protoenc.New(customSchema)
		if err != nil {
			t.Fatalf("protoenc.New(customSchema) err = %v, want nil", err)
		}
		makeEventRow := func(recvMicro int64) []byte {
			b, err := enc.Encode(transform.Row{
				"Event_Id":               "evt-1",
				"Receive_Time":           recvMicro,
				"Receive_Time_Unix_Nano": recvMicro * 1000,
				"Ingest_Time":            recvMicro + 5,
			})
			if err != nil {
				t.Fatalf("enc.Encode(event) err = %v, want nil", err)
			}
			return b
		}
		const streamName = "projects/proj/datasets/ds/tables/mixed_ingest_events/streams/_default"
		st := openAppendStream(t, srv)
		if r := appendProtoRows(t, st, streamName, enc.Descriptor(), makeEventRow(100)); r.GetError() != nil {
			t.Fatalf("AppendRows(first event) error = %v, want nil", r.GetError())
		}
		if r := appendProtoRows(t, st, streamName, nil, makeEventRow(200)); r.GetError() != nil {
			t.Fatalf("AppendRows(replay event) error = %v, want nil", r.GetError())
		}
		qual := CanonicalTableKey("proj", "ds", "mixed_ingest_events")
		if got := srv.AckedRowsForTable(qual); got != 2 {
			t.Errorf("AckedRowsForTable() = %d, want 2", got)
		}
		if got := srv.UniqueAckedRowsForTable(qual); got != 1 {
			t.Errorf("UniqueAckedRowsForTable() = %d, want 1", got)
		}
	})
}

func TestAppendRowsUniqueTrackingUnexpectedFieldTypes(t *testing.T) {
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)

	cases := []struct {
		name       string
		table      string
		schema     *storagepb.TableSchema
		rows       []transform.Row
		wantAcked  int64
		wantUnique int64
	}{
		{
			name:  "repeated_int64_time_unix_nano",
			table: "rep_int64_time_nano",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REPEATED},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": []int64{1000}, "Insert_Id": "id-1", "Body": "body-1"},
				{"Time_Unix_Nano": []int64{2000}, "Insert_Id": "id-1", "Body": "body-2"},
				{"Time_Unix_Nano": []int64{1000}, "Insert_Id": "id-1", "Body": "body-1"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "string_time_unix_nano",
			table: "str_time_nano",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": "1000", "Insert_Id": "id-1", "Body": "body-1"},
				{"Time_Unix_Nano": "2000", "Insert_Id": "id-1", "Body": "body-2"},
				{"Time_Unix_Nano": "1000", "Insert_Id": "id-1", "Body": "body-1"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "int64_insert_id",
			table: "int64_insert_id",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": int64(1), "Body": "body-1"},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": int64(2), "Body": "body-2"},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": int64(1), "Body": "body-1"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "repeated_string_insert_id",
			table: "rep_str_insert_id",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REPEATED},
					{Name: "Body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": int64(1000), "Insert_Id": []string{"id-1"}, "Body": "body-1"},
				{"Time_Unix_Nano": int64(1000), "Insert_Id": []string{"id-1"}, "Body": "body-1"},
				{"Time_Unix_Nano": int64(1000), "Insert_Id": []string{"id-2"}, "Body": "body-1"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "repeated_int64_start_time_unix_nano",
			table: "rep_int64_start_time",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REPEATED},
					{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Span_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Start_Time_Unix_Nano": []int64{1000}, "Trace_Id": "t1", "Span_Id": "s1", "Body": "b1"},
				{"Start_Time_Unix_Nano": []int64{2000}, "Trace_Id": "t1", "Span_Id": "s1", "Body": "b2"},
				{"Start_Time_Unix_Nano": []int64{1000}, "Trace_Id": "t1", "Span_Id": "s1", "Body": "b1"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "repeated_int64_metric_time_unix_nano",
			table: "rep_int64_metric_time",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REPEATED},
					{Name: "Metric_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Point_Fingerprint", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": []int64{1000}, "Metric_Name": "m1", "Point_Fingerprint": "fp1"},
				{"Time_Unix_Nano": []int64{2000}, "Metric_Name": "m1", "Point_Fingerprint": "fp1"},
				{"Time_Unix_Nano": []int64{1000}, "Metric_Name": "m1", "Point_Fingerprint": "fp1"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "repeated_int64_log_severity_number",
			table: "rep_int64_log_severity",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Severity_Number", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REPEATED},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Severity_Number": []int64{9}},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Severity_Number": []int64{17}},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Severity_Number": []int64{9}},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "int64_metric_service_name",
			table: "int64_metric_service_name",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Metric_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Point_Fingerprint", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Service_Name", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": int64(1000), "Metric_Name": "m1", "Point_Fingerprint": "fp1", "Service_Name": int64(1)},
				{"Time_Unix_Nano": int64(1000), "Metric_Name": "m1", "Point_Fingerprint": "fp1", "Service_Name": int64(2)},
				{"Time_Unix_Nano": int64(1000), "Metric_Name": "m1", "Point_Fingerprint": "fp1", "Service_Name": int64(1)},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "int64_span_name",
			table: "int64_span_name",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Span_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Name", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Start_Time_Unix_Nano": int64(1000), "Trace_Id": "t1", "Span_Id": "s1", "Name": int64(1)},
				{"Start_Time_Unix_Nano": int64(1000), "Trace_Id": "t1", "Span_Id": "s1", "Name": int64(2)},
				{"Start_Time_Unix_Nano": int64(1000), "Trace_Id": "t1", "Span_Id": "s1", "Name": int64(1)},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "int64_log_metric_name_discriminator",
			table: "int64_log_metric_disc",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Metric_Name", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Metric_Name": int64(1)},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Metric_Name": int64(2)},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Metric_Name": int64(1)},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
		{
			name:  "string_log_start_time_unix_nano_discriminator",
			table: "str_log_span_disc",
			schema: &storagepb.TableSchema{
				Fields: []*storagepb.TableFieldSchema{
					{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			rows: []transform.Row{
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Start_Time_Unix_Nano": "1000"},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Start_Time_Unix_Nano": "2000"},
				{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Start_Time_Unix_Nano": "1000"},
			},
			wantAcked:  3,
			wantUnique: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := srv.SeedTable("proj", "ds", tc.table, tc.schema); err != nil {
				t.Fatalf("SeedTable(%s) err = %v, want nil", tc.table, err)
			}
			enc, err := protoenc.New(tc.schema)
			if err != nil {
				t.Fatalf("protoenc.New(%s) err = %v, want nil", tc.table, err)
			}
			streamName := "projects/proj/datasets/ds/tables/" + tc.table + "/streams/_default"
			st := openAppendStream(t, srv)
			for i, row := range tc.rows {
				b, err := enc.Encode(row)
				if err != nil {
					t.Fatalf("enc.Encode(row %d) err = %v, want nil", i, err)
				}
				var dp *descriptorpb.DescriptorProto
				if i == 0 {
					dp = enc.Descriptor()
				}
				if r := appendProtoRows(t, st, streamName, dp, b); r.GetError() != nil {
					t.Fatalf("AppendRows(row %d) error = %v, want nil", i, r.GetError())
				}
			}
			qual := CanonicalTableKey("proj", "ds", tc.table)
			if got := srv.AckedRowsForTable(qual); got != tc.wantAcked {
				t.Errorf("AckedRowsForTable(%s) = %d, want %d", tc.table, got, tc.wantAcked)
			}
			if got := srv.UniqueAckedRowsForTable(qual); got != tc.wantUnique {
				t.Errorf("UniqueAckedRowsForTable(%s) = %d, want %d", tc.table, got, tc.wantUnique)
			}
		})
	}
}

func TestDecodeProtoRowAndAppendMapAndGroupFields(t *testing.T) {
	mapRowDP := &descriptorpb.DescriptorProto{
		Name: proto.String("Row"),
		NestedType: []*descriptorpb.DescriptorProto{
			{
				Name: proto.String("TimeUnixNanoEntry"),
				Options: &descriptorpb.MessageOptions{
					MapEntry: proto.Bool(true),
				},
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   proto.String("key"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:   proto.String("value"),
						Number: proto.Int32(2),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
					},
				},
			},
		},
		Field: []*descriptorpb.FieldDescriptorProto{
			{
				Name:     proto.String("time_unix_nano"),
				Number:   proto.Int32(1),
				Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
				Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
				TypeName: proto.String(".Row.TimeUnixNanoEntry"),
			},
		},
	}
	// Wire bytes for {time_unix_nano: {"t": 1}}:
	// tag 1 (len-delim), len 5, entry {key="t", value=1}.
	mapRowBytes := []byte{0x0a, 0x05, 0x0a, 0x01, 0x74, 0x10, 0x01}

	t.Run("decode_populated_string_int64_map", func(t *testing.T) {
		md, err := descriptorFromProto(mapRowDP)
		if err != nil {
			t.Fatalf("descriptorFromProto(Row) err = %v, want nil", err)
		}
		got, err := DecodeProtoRow(md, mapRowBytes)
		if err != nil {
			t.Fatalf("DecodeProtoRow(Row) err = %v, want nil", err)
		}
		entries, ok := got["time_unix_nano"].(map[string]any)
		if !ok {
			t.Fatalf("got[time_unix_nano] type = %T, want map[string]any", got["time_unix_nano"])
		}
		if entries["t"] != int64(1) {
			t.Errorf("entries[t] = %v (%T), want int64(1)", entries["t"], entries["t"])
		}
	})

	t.Run("decode_populated_int64_message_map_and_clone", func(t *testing.T) {
		intMapDP := &descriptorpb.DescriptorProto{
			Name: proto.String("IntMapRow"),
			NestedType: []*descriptorpb.DescriptorProto{
				{
					Name: proto.String("Item"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("label"),
							Number: proto.Int32(1),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
				{
					Name: proto.String("ItemsEntry"),
					Options: &descriptorpb.MessageOptions{
						MapEntry: proto.Bool(true),
					},
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("key"),
							Number: proto.Int32(1),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
						},
						{
							Name:     proto.String("value"),
							Number:   proto.Int32(2),
							Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
							TypeName: proto.String(".IntMapRow.Item"),
						},
					},
				},
			},
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:     proto.String("items"),
					Number:   proto.Int32(1),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
					TypeName: proto.String(".IntMapRow.ItemsEntry"),
				},
			},
		}
		md, err := descriptorFromProto(intMapDP)
		if err != nil {
			t.Fatalf("descriptorFromProto(IntMapRow) err = %v, want nil", err)
		}
		msg := dynamicpb.NewMessage(md)
		itemsFD := md.Fields().ByName("items")
		valMsg := msg.Mutable(itemsFD).Map().Mutable(protoreflect.ValueOfInt64(7).MapKey()).Message()
		valMsg.Set(valMsg.Descriptor().Fields().ByName("label"), protoreflect.ValueOfString("ok"))
		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("proto.Marshal(IntMapRow) err = %v, want nil", err)
		}

		got, err := DecodeProtoRow(md, raw)
		if err != nil {
			t.Fatalf("DecodeProtoRow(IntMapRow) err = %v, want nil", err)
		}
		cloned := cloneMap(got)
		gotItems, ok := cloned["items"].(map[any]any)
		if !ok {
			t.Fatalf("cloned[items] type = %T, want map[any]any", cloned["items"])
		}
		gotItem, ok := gotItems[int64(7)].(map[string]any)
		if !ok {
			t.Fatalf("gotItems[7] type = %T, want map[string]any", gotItems[int64(7)])
		}
		if gotItem["label"] != "ok" {
			t.Errorf("gotItem[label] = %v, want %q", gotItem["label"], "ok")
		}
		// Mutating the clone must not mutate the original decoded map.
		gotItem["label"] = "mutated"
		origItems := got["items"].(map[any]any)
		if origLabel := origItems[int64(7)].(map[string]any)["label"]; origLabel != "ok" {
			t.Errorf("original label = %v after clone mutation, want %q", origLabel, "ok")
		}
	})

	t.Run("append_unregistered_table_populated_map_row", func(t *testing.T) {
		srv := NewServer(t)
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unregistered_map_tbl/streams/_default"
		r := appendProtoRows(t, st, unregStream, mapRowDP, mapRowBytes)
		if r.GetError() != nil {
			t.Fatalf("AppendRows(unregistered_map_tbl) error = %v, want nil", r.GetError())
		}
		rows := srv.Rows("unregistered_map_tbl")
		if len(rows) != 1 {
			t.Fatalf("len(Rows) = %d, want 1", len(rows))
		}
		entries, ok := rows[0]["time_unix_nano"].(map[string]any)
		if !ok {
			t.Fatalf("rows[0][time_unix_nano] type = %T, want map[string]any", rows[0]["time_unix_nano"])
		}
		if entries["t"] != int64(1) {
			t.Errorf("entries[t] = %v (%T), want int64(1)", entries["t"], entries["t"])
		}
	})

	t.Run("reject_map_writer_against_registered_struct_table", func(t *testing.T) {
		srv := NewServer(t)
		tblSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{
					Name: "time_unix_nano",
					Type: storagepb.TableFieldSchema_STRUCT,
					Mode: storagepb.TableFieldSchema_NULLABLE,
					Fields: []*storagepb.TableFieldSchema{
						{Name: "key", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						{Name: "value", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					},
				},
			},
		}
		if err := srv.SeedTable("proj", "ds", "map_vs_struct_tbl", tblSchema); err != nil {
			t.Fatalf("SeedTable(map_vs_struct_tbl) err = %v, want nil", err)
		}
		st := openAppendStream(t, srv)
		const streamPath = "projects/proj/datasets/ds/tables/map_vs_struct_tbl/streams/_default"
		r := appendProtoRows(t, st, streamPath, mapRowDP, mapRowBytes)
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(map_vs_struct_tbl) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "map=true") {
			t.Errorf("AppendRows(map_vs_struct_tbl) message = %q, want substring %q", r.GetError().GetMessage(), "map=true")
		}
	})

	t.Run("reject_map_writer_against_registered_repeated_struct_table", func(t *testing.T) {
		srv := NewServer(t)
		tblSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{
					Name: "time_unix_nano",
					Type: storagepb.TableFieldSchema_STRUCT,
					Mode: storagepb.TableFieldSchema_REPEATED,
					Fields: []*storagepb.TableFieldSchema{
						{Name: "key", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						{Name: "value", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
					},
				},
			},
		}
		if err := srv.SeedTable("proj", "ds", "map_vs_repeated_struct_tbl", tblSchema); err != nil {
			t.Fatalf("SeedTable(map_vs_repeated_struct_tbl) err = %v, want nil", err)
		}
		st := openAppendStream(t, srv)
		const streamPath = "projects/proj/datasets/ds/tables/map_vs_repeated_struct_tbl/streams/_default"
		r := appendProtoRows(t, st, streamPath, mapRowDP, mapRowBytes)
		if r.GetError() == nil || codes.Code(r.GetError().GetCode()) != codes.InvalidArgument {
			t.Errorf("AppendRows(map_vs_repeated_struct_tbl) error = %v, want InvalidArgument", r.GetError())
			return
		}
		if !strings.Contains(r.GetError().GetMessage(), "map=true") {
			t.Errorf("AppendRows(map_vs_repeated_struct_tbl) message = %q, want substring %q", r.GetError().GetMessage(), "map=true")
		}
	})

	t.Run("decode_and_append_uint64_and_fixed64_maps", func(t *testing.T) {
		makeUnsignedMapDP := func(msgName string, keyType, valType descriptorpb.FieldDescriptorProto_Type) *descriptorpb.DescriptorProto {
			return &descriptorpb.DescriptorProto{
				Name: proto.String(msgName),
				NestedType: []*descriptorpb.DescriptorProto{
					{
						Name: proto.String("CountsEntry"),
						Options: &descriptorpb.MessageOptions{
							MapEntry: proto.Bool(true),
						},
						Field: []*descriptorpb.FieldDescriptorProto{
							{
								Name:   proto.String("key"),
								Number: proto.Int32(1),
								Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
								Type:   keyType.Enum(),
							},
							{
								Name:   proto.String("value"),
								Number: proto.Int32(2),
								Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
								Type:   valType.Enum(),
							},
						},
					},
				},
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:     proto.String("counts"),
						Number:   proto.Int32(1),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
						TypeName: proto.String("." + msgName + ".CountsEntry"),
					},
					{
						Name:   proto.String("non_map_u64"),
						Number: proto.Int32(2),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum(),
					},
				},
			}
		}

		uint64MapDP := makeUnsignedMapDP(
			"Uint64MapRow",
			descriptorpb.FieldDescriptorProto_TYPE_UINT64,
			descriptorpb.FieldDescriptorProto_TYPE_UINT64,
		)
		// Wire bytes for {counts: {MaxUint64: MaxUint64}}:
		// tag 1 (len-delim), len 22, key=MaxUint64, value=MaxUint64.
		wireMaxUint64 := []byte{
			0x0a, 0x16,
			0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
			0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
		}
		mdU64, err := descriptorFromProto(uint64MapDP)
		if err != nil {
			t.Fatalf("descriptorFromProto(Uint64MapRow) err = %v, want nil", err)
		}
		decoded, err := DecodeProtoRow(mdU64, wireMaxUint64)
		if err != nil {
			t.Fatalf("DecodeProtoRow(Uint64MapRow) err = %v, want nil", err)
		}
		entries, ok := decoded["counts"].(map[any]any)
		if !ok {
			t.Fatalf("decoded[counts] type = %T, want map[any]any", decoded["counts"])
		}
		if got, exists := entries[uint64(math.MaxUint64)]; !exists || got != uint64(math.MaxUint64) {
			t.Errorf("entries[MaxUint64] = %v (%T), exists=%v, want uint64(MaxUint64)", got, got, exists)
		}
		if _, hasNeg := entries[int64(-1)]; hasNeg {
			t.Errorf("entries[int64(-1)] unexpectedly present; unsigned entry wrapped negative")
		}

		// Verify AppendRows preserves uint64 keys/values for uint64 and
		// fixed64 maps while keeping non-map scalarToGo on int64.
		const aboveMaxInt64 = uint64(math.MaxInt64) + 1
		msgU64 := dynamicpb.NewMessage(mdU64)
		u64Map := msgU64.Mutable(mdU64.Fields().ByName("counts")).Map()
		u64Map.Set(protoreflect.ValueOfUint64(math.MaxUint64).MapKey(), protoreflect.ValueOfUint64(math.MaxUint64))
		u64Map.Set(protoreflect.ValueOfUint64(aboveMaxInt64).MapKey(), protoreflect.ValueOfUint64(aboveMaxInt64+1))
		msgU64.Set(mdU64.Fields().ByName("non_map_u64"), protoreflect.ValueOfUint64(42))
		rawU64, err := proto.Marshal(msgU64)
		if err != nil {
			t.Fatalf("proto.Marshal(Uint64MapRow) err = %v, want nil", err)
		}

		fixed64MapDP := makeUnsignedMapDP(
			"Fixed64MapRow",
			descriptorpb.FieldDescriptorProto_TYPE_FIXED64,
			descriptorpb.FieldDescriptorProto_TYPE_FIXED64,
		)
		mdF64, err := descriptorFromProto(fixed64MapDP)
		if err != nil {
			t.Fatalf("descriptorFromProto(Fixed64MapRow) err = %v, want nil", err)
		}
		msgF64 := dynamicpb.NewMessage(mdF64)
		f64Map := msgF64.Mutable(mdF64.Fields().ByName("counts")).Map()
		f64Map.Set(protoreflect.ValueOfUint64(math.MaxUint64).MapKey(), protoreflect.ValueOfUint64(aboveMaxInt64))
		rawF64, err := proto.Marshal(msgF64)
		if err != nil {
			t.Fatalf("proto.Marshal(Fixed64MapRow) err = %v, want nil", err)
		}

		srv := NewServer(t)
		st := openAppendStream(t, srv)
		rU64 := appendProtoRows(t, st, "projects/proj/datasets/ds/tables/unreg_uint64_map_tbl/streams/_default", uint64MapDP, rawU64)
		if rU64.GetError() != nil {
			t.Fatalf("AppendRows(unreg_uint64_map_tbl) error = %v, want nil", rU64.GetError())
		}
		rowsU64 := srv.Rows("unreg_uint64_map_tbl")
		if len(rowsU64) != 1 {
			t.Fatalf("len(Rows(unreg_uint64_map_tbl)) = %d, want 1", len(rowsU64))
		}
		gotU64, ok := rowsU64[0]["counts"].(map[any]any)
		if !ok {
			t.Fatalf("rowsU64[0][counts] type = %T, want map[any]any", rowsU64[0]["counts"])
		}
		if got := gotU64[uint64(math.MaxUint64)]; got != uint64(math.MaxUint64) {
			t.Errorf("gotU64[MaxUint64] = %v (%T), want uint64(MaxUint64)", got, got)
		}
		if got := gotU64[aboveMaxInt64]; got != aboveMaxInt64+1 {
			t.Errorf("gotU64[aboveMaxInt64] = %v (%T), want %d", got, got, aboveMaxInt64+1)
		}
		if nonMap, ok := rowsU64[0]["non_map_u64"].(int64); !ok || nonMap != 42 {
			t.Errorf("rowsU64[0][non_map_u64] = %v (%T), want int64(42)", rowsU64[0]["non_map_u64"], rowsU64[0]["non_map_u64"])
		}

		rF64 := appendProtoRows(t, st, "projects/proj/datasets/ds/tables/unreg_fixed64_map_tbl/streams/_default", fixed64MapDP, rawF64)
		if rF64.GetError() != nil {
			t.Fatalf("AppendRows(unreg_fixed64_map_tbl) error = %v, want nil", rF64.GetError())
		}
		rowsF64 := srv.Rows("unreg_fixed64_map_tbl")
		if len(rowsF64) != 1 {
			t.Fatalf("len(Rows(unreg_fixed64_map_tbl)) = %d, want 1", len(rowsF64))
		}
		gotF64, ok := rowsF64[0]["counts"].(map[any]any)
		if !ok {
			t.Fatalf("rowsF64[0][counts] type = %T, want map[any]any", rowsF64[0]["counts"])
		}
		if got := gotF64[uint64(math.MaxUint64)]; got != aboveMaxInt64 {
			t.Errorf("gotF64[MaxUint64] = %v (%T), want uint64(%d)", got, got, aboveMaxInt64)
		}

		// The fixtures above pair each unsigned 64-bit kind with itself, and
		// only the uint64 one is decoded directly. Map keys and values are
		// converted by separate calls and string-keyed maps take their own
		// branch, so these rows also pair the two kinds with each other, with
		// a string key, and with a signed kind. Every row has a small entry
		// beside a large one: uint64 and fixed64 map entries are uint64 at
		// every magnitude, so int64(7) is a different key from uint64(7). The
		// uint32 row pins the contrast: 32-bit unsigned entries decode as
		// int64, like every other integer.
		const (
			typeString  = descriptorpb.FieldDescriptorProto_TYPE_STRING
			typeInt64   = descriptorpb.FieldDescriptorProto_TYPE_INT64
			typeUint32  = descriptorpb.FieldDescriptorProto_TYPE_UINT32
			typeFixed32 = descriptorpb.FieldDescriptorProto_TYPE_FIXED32
			typeUint64  = descriptorpb.FieldDescriptorProto_TYPE_UINT64
			typeFixed64 = descriptorpb.FieldDescriptorProto_TYPE_FIXED64
		)
		unsignedWant := map[any]any{uint64(math.MaxUint64): aboveMaxInt64, uint64(7): uint64(9)}
		stringKeyWant := map[string]any{"large": uint64(math.MaxUint64), "small": uint64(7)}
		mixedKindCases := []struct {
			name    string
			keyType descriptorpb.FieldDescriptorProto_Type
			valType descriptorpb.FieldDescriptorProto_Type
			want    any // the decoded map, with the exact Go type of each key and value
		}{
			{name: "uint64_key_fixed64_value", keyType: typeUint64, valType: typeFixed64, want: unsignedWant},
			{name: "fixed64_key_uint64_value", keyType: typeFixed64, valType: typeUint64, want: unsignedWant},
			{name: "fixed64_key_fixed64_value", keyType: typeFixed64, valType: typeFixed64, want: unsignedWant},
			{name: "string_key_uint64_value", keyType: typeString, valType: typeUint64, want: stringKeyWant},
			{name: "string_key_fixed64_value", keyType: typeString, valType: typeFixed64, want: stringKeyWant},
			{
				name: "uint64_key_int64_value", keyType: typeUint64, valType: typeInt64,
				want: map[any]any{uint64(math.MaxUint64): int64(math.MinInt64), uint64(7): int64(9)},
			},
			{
				name: "int64_key_uint64_value", keyType: typeInt64, valType: typeUint64,
				want: map[any]any{int64(math.MinInt64): uint64(math.MaxUint64), int64(7): uint64(9)},
			},
			{
				name: "uint32_key_fixed32_value", keyType: typeUint32, valType: typeFixed32,
				want: map[any]any{int64(math.MaxUint32): int64(math.MaxUint32 - 1), int64(7): int64(9)},
			},
		}
		type mapEntry struct{ key, val any }
		// entriesOf flattens either decoded map shape, so one loop fills a
		// fixture and one renders a result.
		entriesOf := func(m any) ([]mapEntry, bool) {
			var entries []mapEntry
			switch m := m.(type) {
			case map[any]any:
				for k, v := range m {
					entries = append(entries, mapEntry{k, v})
				}
			case map[string]any:
				for k, v := range m {
					entries = append(entries, mapEntry{k, v})
				}
			default:
				return nil, false
			}
			return entries, true
		}
		// renderMap spells out the Go type of a decoded map and of each key
		// and value, so a failure shows int64(7) where uint64(7) was wanted.
		renderMap := func(m any) string {
			entries, ok := entriesOf(m)
			if !ok {
				return fmt.Sprintf("%#v (%T)", m, m)
			}
			pairs := make([]string, len(entries))
			for i, e := range entries {
				pairs[i] = fmt.Sprintf("%T(%v): %T(%v)", e.key, e.key, e.val, e.val)
			}
			slices.Sort(pairs)
			return fmt.Sprintf("%T{%s}", m, strings.Join(pairs, ", "))
		}
		// protoValue turns a wanted Go value into the protoreflect value its
		// field kind holds. Only the 32-bit kinds differ: they hold uint32
		// and decode as int64.
		protoValue := func(kind descriptorpb.FieldDescriptorProto_Type, decoded any) protoreflect.Value {
			if kind == typeUint32 || kind == typeFixed32 {
				return protoreflect.ValueOfUint32(uint32(decoded.(int64)))
			}
			return protoreflect.ValueOf(decoded)
		}
		for _, tc := range mixedKindCases {
			t.Run(tc.name, func(t *testing.T) {
				dp := makeUnsignedMapDP("MixedKindMapRow", tc.keyType, tc.valType)
				md, err := descriptorFromProto(dp)
				if err != nil {
					t.Fatalf("descriptorFromProto(%s) err = %v, want nil", tc.name, err)
				}
				wantEntries, _ := entriesOf(tc.want)
				msg := dynamicpb.NewMessage(md)
				counts := msg.Mutable(md.Fields().ByName("counts")).Map()
				for _, e := range wantEntries {
					counts.Set(protoValue(tc.keyType, e.key).MapKey(), protoValue(tc.valType, e.val))
				}
				raw, err := proto.Marshal(msg)
				if err != nil {
					t.Fatalf("proto.Marshal(%s) err = %v, want nil", tc.name, err)
				}

				decoded, err := DecodeProtoRow(md, raw)
				if err != nil {
					t.Fatalf("DecodeProtoRow(%s) err = %v, want nil", tc.name, err)
				}
				if got := decoded["counts"]; !reflect.DeepEqual(got, tc.want) {
					t.Errorf("DecodeProtoRow(%s)[counts] = %s, want %s", tc.name, renderMap(got), renderMap(tc.want))
				}

				table := "unreg_" + tc.name + "_tbl"
				if r := appendProtoRows(t, st, "projects/proj/datasets/ds/tables/"+table+"/streams/_default", dp, raw); r.GetError() != nil {
					t.Fatalf("AppendRows(%s) error = %v, want nil", table, r.GetError())
				}
				rows := srv.Rows(table)
				if len(rows) != 1 {
					t.Fatalf("len(Rows(%s)) = %d, want 1", table, len(rows))
				}
				if got := rows[0]["counts"]; !reflect.DeepEqual(got, tc.want) {
					t.Errorf("Rows(%s)[0][counts] = %s, want %s", table, renderMap(got), renderMap(tc.want))
				}
			})
		}
	})

	t.Run("append_message_map_with_repeated_bytes_deep_clone", func(t *testing.T) {
		bytesMapDP := &descriptorpb.DescriptorProto{
			Name: proto.String("BytesMapRow"),
			NestedType: []*descriptorpb.DescriptorProto{
				{
					Name: proto.String("ChunkItem"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("chunks"),
							Number: proto.Int32(1),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(),
						},
						{
							Name:   proto.String("labels"),
							Number: proto.Int32(2),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
				{
					Name: proto.String("ItemsEntry"),
					Options: &descriptorpb.MessageOptions{
						MapEntry: proto.Bool(true),
					},
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("key"),
							Number: proto.Int32(1),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum(),
						},
						{
							Name:     proto.String("value"),
							Number:   proto.Int32(2),
							Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
							TypeName: proto.String(".BytesMapRow.ChunkItem"),
						},
					},
				},
			},
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:     proto.String("items"),
					Number:   proto.Int32(1),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
					TypeName: proto.String(".BytesMapRow.ItemsEntry"),
				},
			},
		}
		md, err := descriptorFromProto(bytesMapDP)
		if err != nil {
			t.Fatalf("descriptorFromProto(BytesMapRow) err = %v, want nil", err)
		}
		msg := dynamicpb.NewMessage(md)
		itemsFD := md.Fields().ByName("items")
		valMsg := msg.Mutable(itemsFD).Map().Mutable(protoreflect.ValueOfUint64(math.MaxUint64).MapKey()).Message()
		chunksList := valMsg.Mutable(valMsg.Descriptor().Fields().ByName("chunks")).List()
		chunksList.Append(protoreflect.ValueOfBytes([]byte("alpha")))
		chunksList.Append(protoreflect.ValueOfBytes([]byte("beta")))
		labelsList := valMsg.Mutable(valMsg.Descriptor().Fields().ByName("labels")).List()
		labelsList.Append(protoreflect.ValueOfString("one"))
		labelsList.Append(protoreflect.ValueOfString("two"))
		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("proto.Marshal(BytesMapRow) err = %v, want nil", err)
		}

		srv := NewServer(t)
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unreg_msg_map_bytes_tbl/streams/_default"
		r := appendProtoRows(t, st, unregStream, bytesMapDP, raw)
		if r.GetError() != nil {
			t.Fatalf("AppendRows(unreg_msg_map_bytes_tbl) error = %v, want nil", r.GetError())
		}

		rows1 := srv.Rows("unreg_msg_map_bytes_tbl")
		if len(rows1) != 1 {
			t.Fatalf("len(Rows) = %d, want 1", len(rows1))
		}
		items1, ok := rows1[0]["items"].(map[any]any)
		if !ok {
			t.Fatalf("rows1[0][items] type = %T, want map[any]any", rows1[0]["items"])
		}
		item1, ok := items1[uint64(math.MaxUint64)].(map[string]any)
		if !ok {
			t.Fatalf("items1[MaxUint64] type = %T, want map[string]any", items1[uint64(math.MaxUint64)])
		}
		chunks1, ok := item1["chunks"].([]any)
		if !ok || len(chunks1) != 2 {
			t.Fatalf("item1[chunks] = %#v, want len-2 []any", item1["chunks"])
		}
		labels1, ok := item1["labels"].([]any)
		if !ok || len(labels1) != 2 {
			t.Fatalf("item1[labels] = %#v, want len-2 []any", item1["labels"])
		}

		// Mutate the inner []byte, []any slice slots, and map itself.
		chunks1[0].([]byte)[0] = 'X'
		chunks1[1] = []byte("mutated")
		labels1[0] = "changed"
		items1[uint64(99)] = "extra"

		rows2 := srv.Rows("unreg_msg_map_bytes_tbl")
		items2 := rows2[0]["items"].(map[any]any)
		if _, exists := items2[uint64(99)]; exists {
			t.Errorf("mutated map entry key 99 leaked into stored server row")
		}
		item2 := items2[uint64(math.MaxUint64)].(map[string]any)
		chunks2 := item2["chunks"].([]any)
		if got0 := chunks2[0].([]byte); !bytes.Equal(got0, []byte("alpha")) {
			t.Errorf("chunks2[0] = %q after slice element byte mutation, want %q", got0, "alpha")
		}
		if got1 := chunks2[1].([]byte); !bytes.Equal(got1, []byte("beta")) {
			t.Errorf("chunks2[1] = %q after []any slot mutation, want %q", got1, "beta")
		}
		labels2 := item2["labels"].([]any)
		if labels2[0] != "one" {
			t.Errorf("labels2[0] = %v after []any slot mutation, want %q", labels2[0], "one")
		}
	})

	t.Run("clone_value_preserves_typed_nil_containers", func(t *testing.T) {
		// Compare and print the interface value cloneValue returned:
		// reflect.DeepEqual tells a typed nil from an untyped nil and from an
		// empty container, while the value of a failed type assertion would
		// print as the wanted typed nil whatever the clone was.
		for _, in := range []any{
			map[string]any(nil),
			map[any]any(nil),
			[]map[string]any(nil),
			[]any(nil),
			[]byte(nil),
		} {
			if got := cloneValue(in); !reflect.DeepEqual(got, in) {
				t.Errorf("cloneValue(%#v) = %#v (%T), want %#v (%T)", in, got, got, in, in)
			}
		}
	})

	t.Run("decode_and_append_populated_proto2_groups", func(t *testing.T) {
		groupDP := &descriptorpb.DescriptorProto{
			Name: proto.String("GroupRow"),
			NestedType: []*descriptorpb.DescriptorProto{
				{
					Name: proto.String("Foo"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("val"),
							Number: proto.Int32(2),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
				{
					Name: proto.String("Items"),
					Field: []*descriptorpb.FieldDescriptorProto{
						{
							Name:   proto.String("id"),
							Number: proto.Int32(4),
							Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
							Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						},
					},
				},
			},
			Field: []*descriptorpb.FieldDescriptorProto{
				{
					Name:     proto.String("foo"),
					Number:   proto.Int32(1),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_GROUP.Enum(),
					TypeName: proto.String(".GroupRow.Foo"),
				},
				{
					Name:     proto.String("items"),
					Number:   proto.Int32(3),
					Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
					Type:     descriptorpb.FieldDescriptorProto_TYPE_GROUP.Enum(),
					TypeName: proto.String(".GroupRow.Items"),
				},
			},
		}
		// Wire bytes for foo { val: "x" } + items { id: "y" }:
		// 0b 12 01 78 0c (start group 1, field 2="x", end group 1)
		// 1b 22 01 79 1c (start group 3, field 4="y", end group 3)
		raw := []byte{0x0b, 0x12, 0x01, 0x78, 0x0c, 0x1b, 0x22, 0x01, 0x79, 0x1c}

		md, err := descriptorFromProto(groupDP)
		if err != nil {
			t.Fatalf("descriptorFromProto(GroupRow) err = %v, want nil", err)
		}
		decoded, err := DecodeProtoRow(md, raw)
		if err != nil {
			t.Fatalf("DecodeProtoRow(GroupRow) err = %v, want nil", err)
		}
		fooMap, ok := decoded["foo"].(map[string]any)
		if !ok {
			t.Fatalf("decoded[foo] type = %T, want map[string]any", decoded["foo"])
		}
		if fooMap["val"] != "x" {
			t.Errorf("fooMap[val] = %v, want %q", fooMap["val"], "x")
		}
		itemsSlice, ok := decoded["items"].([]map[string]any)
		if !ok {
			t.Fatalf("decoded[items] type = %T, want []map[string]any", decoded["items"])
		}
		if len(itemsSlice) != 1 || itemsSlice[0]["id"] != "y" {
			t.Errorf("decoded[items] = %v, want [{id: y}]", itemsSlice)
		}

		srv := NewServer(t)
		st := openAppendStream(t, srv)
		const unregStream = "projects/proj/datasets/ds/tables/unregistered_group_row/streams/_default"
		r := appendProtoRows(t, st, unregStream, groupDP, raw)
		if r.GetError() != nil {
			t.Fatalf("AppendRows(unregistered_group_row) error = %v, want nil", r.GetError())
		}
		rows := srv.Rows("unregistered_group_row")
		if len(rows) != 1 {
			t.Fatalf("len(Rows) = %d, want 1", len(rows))
		}
		if gotFoo, ok := rows[0]["foo"].(map[string]any); !ok || gotFoo["val"] != "x" {
			t.Errorf("rows[0][foo] = %v (%T), want map[string]any{val: x}", rows[0]["foo"], rows[0]["foo"])
		}
	})
}

func TestLookupSequenceKeyFieldsDiscriminatorGuards(t *testing.T) {
	encodeRows := func(t *testing.T, tblSchema *storagepb.TableSchema, rows []transform.Row) (protoreflect.MessageDescriptor, [][]byte, []protoreflect.Message) {
		t.Helper()
		enc, err := protoenc.New(tblSchema)
		if err != nil {
			t.Fatalf("protoenc.New err = %v, want nil", err)
		}
		md, err := descriptorFromProto(enc.Descriptor())
		if err != nil {
			t.Fatalf("descriptorFromProto err = %v, want nil", err)
		}
		raws := make([][]byte, len(rows))
		msgs := make([]protoreflect.Message, len(rows))
		for i, row := range rows {
			b, err := enc.Encode(row)
			if err != nil {
				t.Fatalf("enc.Encode(row %d) err = %v, want nil", i, err)
			}
			m, err := unmarshalRow(md, b)
			if err != nil {
				t.Fatalf("unmarshalRow(row %d) err = %v, want nil", i, err)
			}
			raws[i] = b
			msgs[i] = m
		}
		return md, raws, msgs
	}

	t.Run("bad_metric_disc_isolates_int64_metric_name", func(t *testing.T) {
		tblSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Metric_Name", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		md, raws, msgs := encodeRows(t, tblSchema, []transform.Row{
			{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Metric_Name": int64(1)},
			{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Metric_Name": int64(2)},
		})
		fds := lookupSequenceKeyFields(md)
		if !fds.badMetricDisc || fds.badSpanDisc {
			t.Fatalf("flags = (badMetricDisc=%v, badSpanDisc=%v), want (true, false)", fds.badMetricDisc, fds.badSpanDisc)
		}
		if isLogRowDescriptor(fds) {
			t.Fatal("isLogRowDescriptor(fds) = true, want false when badMetricDisc is set")
		}
		ignore := ingestionTimestampFieldNumbers(md)
		h0 := hashDedupIdentityWithFallback(msgs[0], fds, raws[0], ignore)
		h1 := hashDedupIdentityWithFallback(msgs[1], fds, raws[1], ignore)
		if h0 == h1 {
			t.Fatal("hashDedupIdentityWithFallback collapsed rows differing in int64 Metric_Name")
		}

		// Clearing only badMetricDisc shows the flag alone blocks log
		// misclassification after Metric_Name is nulled out.
		mutated := fds
		mutated.badMetricDisc = false
		if !isLogRowDescriptor(mutated) {
			t.Fatal("isLogRowDescriptor(mutated) = false, want true with badMetricDisc cleared")
		}
		mh0 := hashDedupIdentityWithFallback(msgs[0], mutated, raws[0], ignore)
		mh1 := hashDedupIdentityWithFallback(msgs[1], mutated, raws[1], ignore)
		if mh0 != mh1 {
			t.Fatalf("mutated hashes differ (%x != %x), want log misclassification collapse", mh0, mh1)
		}
	})

	t.Run("bad_metric_disc_isolates_int64_point_fingerprint", func(t *testing.T) {
		tblSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Point_Fingerprint", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		md, raws, msgs := encodeRows(t, tblSchema, []transform.Row{
			{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Point_Fingerprint": int64(1)},
			{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Point_Fingerprint": int64(2)},
		})
		fds := lookupSequenceKeyFields(md)
		if !fds.badMetricDisc || fds.badSpanDisc {
			t.Fatalf("flags = (badMetricDisc=%v, badSpanDisc=%v), want (true, false)", fds.badMetricDisc, fds.badSpanDisc)
		}
		if isLogRowDescriptor(fds) {
			t.Fatal("isLogRowDescriptor(fds) = true, want false when badMetricDisc is set")
		}
		ignore := ingestionTimestampFieldNumbers(md)
		h0 := hashDedupIdentityWithFallback(msgs[0], fds, raws[0], ignore)
		h1 := hashDedupIdentityWithFallback(msgs[1], fds, raws[1], ignore)
		if h0 == h1 {
			t.Fatal("hashDedupIdentityWithFallback collapsed rows differing in int64 Point_Fingerprint")
		}

		mutated := fds
		mutated.badMetricDisc = false
		if !isLogRowDescriptor(mutated) {
			t.Fatal("isLogRowDescriptor(mutated) = false, want true with badMetricDisc cleared")
		}
		mh0 := hashDedupIdentityWithFallback(msgs[0], mutated, raws[0], ignore)
		mh1 := hashDedupIdentityWithFallback(msgs[1], mutated, raws[1], ignore)
		if mh0 != mh1 {
			t.Fatalf("mutated hashes differ (%x != %x), want log misclassification collapse", mh0, mh1)
		}
	})

	t.Run("bad_span_disc_isolates_string_start_time_unix_nano", func(t *testing.T) {
		tblSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Log_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Insert_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		md, raws, msgs := encodeRows(t, tblSchema, []transform.Row{
			{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Start_Time_Unix_Nano": "1000"},
			{"Time_Unix_Nano": int64(1000), "Log_Name": "app", "Insert_Id": "id-1", "Start_Time_Unix_Nano": "2000"},
		})
		fds := lookupSequenceKeyFields(md)
		if !fds.badSpanDisc || fds.badMetricDisc {
			t.Fatalf("flags = (badMetricDisc=%v, badSpanDisc=%v), want (false, true)", fds.badMetricDisc, fds.badSpanDisc)
		}
		if isLogRowDescriptor(fds) {
			t.Fatal("isLogRowDescriptor(fds) = true, want false when badSpanDisc is set")
		}
		ignore := ingestionTimestampFieldNumbers(md)
		h0 := hashDedupIdentityWithFallback(msgs[0], fds, raws[0], ignore)
		h1 := hashDedupIdentityWithFallback(msgs[1], fds, raws[1], ignore)
		if h0 == h1 {
			t.Fatal("hashDedupIdentityWithFallback collapsed rows differing in string Start_Time_Unix_Nano")
		}

		// Clearing only badSpanDisc shows the flag alone blocks log
		// misclassification after Start_Time_Unix_Nano is nulled out.
		mutated := fds
		mutated.badSpanDisc = false
		if !isLogRowDescriptor(mutated) {
			t.Fatal("isLogRowDescriptor(mutated) = false, want true with badSpanDisc cleared")
		}
		mh0 := hashDedupIdentityWithFallback(msgs[0], mutated, raws[0], ignore)
		mh1 := hashDedupIdentityWithFallback(msgs[1], mutated, raws[1], ignore)
		if mh0 != mh1 {
			t.Fatalf("mutated hashes differ (%x != %x), want log misclassification collapse", mh0, mh1)
		}
	})

	t.Run("bad_metric_disc_blocks_span_classification", func(t *testing.T) {
		tblSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Span_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "Service_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Metric_Name", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		stNano, ok := generatedSeqTimeNano(0)
		if !ok {
			t.Fatal("generatedSeqTimeNano(0) = false, want true")
		}
		traceID := fmt.Sprintf("%016x%016x", uint64(0x0102030405060708^1), uint64(1))
		spanID := fmt.Sprintf("%016x", uint64(1<<4))
		md, raws, msgs := encodeRows(t, tblSchema, []transform.Row{
			{
				"Start_Time_Unix_Nano": stNano,
				"Trace_Id":             traceID,
				"Span_Id":              spanID,
				"Service_Name":         generatedFrameworkServiceNames[0],
				"Name":                 generatedSpanName(0, 0),
				"Metric_Name":          int64(1),
			},
			{
				"Start_Time_Unix_Nano": stNano,
				"Trace_Id":             traceID,
				"Span_Id":              spanID,
				"Service_Name":         generatedFrameworkServiceNames[0],
				"Name":                 generatedSpanName(0, 0),
				"Metric_Name":          int64(2),
			},
		})
		fds := lookupSequenceKeyFields(md)
		if !fds.badMetricDisc {
			t.Fatal("badMetricDisc = false, want true")
		}
		if sk := extractGeneratedSequenceKey(msgs[0], fds); sk.ok {
			t.Fatalf("extractGeneratedSequenceKey(fds) = %+v, want ok=false", sk)
		}
		ignore := ingestionTimestampFieldNumbers(md)
		h0 := hashDedupIdentityWithFallback(msgs[0], fds, raws[0], ignore)
		h1 := hashDedupIdentityWithFallback(msgs[1], fds, raws[1], ignore)
		if h0 == h1 {
			t.Fatal("hashDedupIdentityWithFallback collapsed span-like rows differing in int64 Metric_Name")
		}

		mutated := fds
		mutated.badMetricDisc = false
		if sk := extractGeneratedSequenceKey(msgs[0], mutated); !sk.ok || sk.domain != seqDomainSpan {
			t.Fatalf("extractGeneratedSequenceKey(mutated) = %+v, want seqDomainSpan ok=true", sk)
		}
	})
}

func TestAppendRowsUniqueTrackingGeneratedSpanRepeatedStartTime(t *testing.T) {
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)

	mixedSpanSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "Start_Time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_REPEATED},
			{Name: "Start_Time_Unix_Nano", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "Trace_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "Span_Id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "Service_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	if err := srv.SeedTable("proj", "ds", "rep_start_time_gen_spans", mixedSpanSchema); err != nil {
		t.Fatalf("SeedTable(rep_start_time_gen_spans) err = %v, want nil", err)
	}
	enc, err := protoenc.New(mixedSpanSchema)
	if err != nil {
		t.Fatalf("protoenc.New(mixedSpanSchema) err = %v, want nil", err)
	}
	stNano, ok := generatedSeqTimeNano(0)
	if !ok {
		t.Fatal("generatedSeqTimeNano(0) = false, want true")
	}
	traceID := fmt.Sprintf("%016x%016x", uint64(0x0102030405060708^1), uint64(1))
	spanID := fmt.Sprintf("%016x", uint64(1<<4))
	makeRow := func(startMicro int64) []byte {
		b, err := enc.Encode(transform.Row{
			"Start_Time":           []int64{startMicro},
			"Start_Time_Unix_Nano": stNano,
			"Trace_Id":             traceID,
			"Span_Id":              spanID,
			"Service_Name":         generatedFrameworkServiceNames[0],
			"Name":                 generatedSpanName(0, 0),
		})
		if err != nil {
			t.Fatalf("enc.Encode(span) err = %v, want nil", err)
		}
		return b
	}

	row1 := makeRow(stNano / 1000)
	row2 := makeRow(stNano/1000 + 1000)
	const streamName = "projects/proj/datasets/ds/tables/rep_start_time_gen_spans/streams/_default"
	st := openAppendStream(t, srv)
	if r := appendProtoRows(t, st, streamName, enc.Descriptor(), row1); r.GetError() != nil {
		t.Fatalf("AppendRows(row1) error = %v, want nil", r.GetError())
	}
	if r := appendProtoRows(t, st, streamName, nil, row2); r.GetError() != nil {
		t.Fatalf("AppendRows(row2) error = %v, want nil", r.GetError())
	}
	if r := appendProtoRows(t, st, streamName, nil, row1); r.GetError() != nil {
		t.Fatalf("AppendRows(replay row1) error = %v, want nil", r.GetError())
	}

	qual := CanonicalTableKey("proj", "ds", "rep_start_time_gen_spans")
	if got := srv.AckedRowsForTable(qual); got != 3 {
		t.Errorf("AckedRowsForTable() = %d, want 3", got)
	}
	if got := srv.UniqueAckedRowsForTable(qual); got != 2 {
		t.Errorf("UniqueAckedRowsForTable() = %d, want 2", got)
	}
	tier1, tier2 := srv.UniqueAckedTierCountsForTable(qual)
	if tier1 != 0 || tier2 != 2 {
		t.Errorf("UniqueAckedTierCountsForTable() = (%d, %d), want (0, 2)", tier1, tier2)
	}
}

func TestCreditUncertainSubmittedKeysConcurrentReconcileNoDeadlock(t *testing.T) {
	t.Parallel()

	srv, err := New()
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	table := CanonicalTableKey("proj", "ds", "concurrent_credit_reconcile")
	submitted := NewSubmittedKeySet()
	for i := range 64 {
		submitted.RecordLog(int64(1700000000000000000+i), "svc", "projects/proj/logs/app", "", "", 9, fmt.Sprintf("ins-%d", i), false)
	}

	stop := make(chan struct{})
	stopOnce := sync.OnceFunc(func() { close(stop) })
	var wg sync.WaitGroup
	workersDrained := false
	defer func() {
		stopOnce()
		if !workersDrained {
			drainBQFakeWaitGroup(t, &wg, bqfakeTestWaitTimeout, "concurrent credit/reconcile workers")
		}
	}()
	wg.Add(3)
	go func() {
		defer wg.Done()
		for range 100 {
			select {
			case <-stop:
				return
			default:
			}
			srv.CreditUncertainSubmittedKeys(table, submitted)
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			select {
			case <-stop:
				return
			default:
			}
			_, _ = srv.ReconcileAndSnapshotForTable(table, submitted)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 100 {
			select {
			case <-stop:
				return
			default:
			}
			submitted.RecordLog(int64(1700000001000000000+i), "svc", "projects/proj/logs/app", "", "", 9, fmt.Sprintf("ins-late-%d", i), false)
		}
	}()
	awaitBQFakeWaitGroup(t, &wg, bqfakeTestConcurrentTimeout, "concurrent credit/reconcile workers")
	workersDrained = true
}
