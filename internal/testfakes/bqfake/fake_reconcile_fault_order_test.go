// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bqfake

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func testCanonicalLogRow(
	t *testing.T,
	enc *protoenc.Encoder,
	seq uint64,
	insertID string,
) (int64, string, string, string, []byte) {
	t.Helper()
	treeID, step := seq/4, seq%4
	lo := treeID + 1
	hi := uint64(0x0102030405060708) ^ lo
	traceID := fmt.Sprintf("%016x%016x", hi, lo)
	spanID := fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	svc := generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))]
	tNano := generatedBaseUnixNano + int64(seq)*100_000
	raw, err := enc.Encode(transform.Row{
		"timestamp":               tNano / 1000,
		"timestamp_source":        "event",
		"time_unix_nano":          tNano,
		"observed_time_unix_nano": tNano + 1_000_000,
		"receive_time":            tNano / 1000,
		"receive_time_unix_nano":  tNano,
		"severity_number":         int64(9),
		"service_name":            svc,
		"trace_id":                traceID,
		"span_id":                 spanID,
		"log_name":                svc,
		"insert_id":               insertID,
	})
	if err != nil {
		t.Fatalf("enc.Encode(seq=%d, id=%q): %v", seq, insertID, err)
	}
	return tNano, svc, traceID, spanID, raw
}

func testSynthInsertID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
}

func TestCreditUncertainSubmittedKeysMultiTagNoDoubleCredit(t *testing.T) {
	t.Parallel()

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	const (
		table      = "otel_logs"
		streamName = "projects/test-project/datasets/otel/tables/otel_logs/streams/_default"
	)

	newTrackedServer := func(t *testing.T) (*Server, storagepb.BigQueryWrite_AppendRowsClient) {
		t.Helper()
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		if err := srv.RegisterTableSchema(table, schema.LogsTableSchema()); err != nil {
			t.Fatalf("RegisterTableSchema: %v", err)
		}
		srv.BeginUniqueAckedPhase(table)
		return srv, openAppendStream(t, srv)
	}

	mustAppendOK := func(t *testing.T, st storagepb.BigQueryWrite_AppendRowsClient, writer *descriptorpb.DescriptorProto, rows ...[]byte) {
		t.Helper()
		resp := appendProtoRows(t, st, streamName, writer, rows...)
		if resp.GetError() != nil {
			t.Fatalf("appendProtoRows unexpected error: %v", resp.GetError())
		}
	}

	t.Run("sparse_chunk_credits_primary_and_secondary_tags_once", func(t *testing.T) {
		t.Parallel()
		srv, st := newTrackedServer(t)

		idPrimary := testSynthInsertID("sparse-primary")
		idSecondary := testSynthInsertID("sparse-secondary")
		tNano, svc, traceID, spanID, rawPrimary := testCanonicalLogRow(t, encLogs, 0, idPrimary)
		_, _, _, _, rawSecondary := testCanonicalLogRow(t, encLogs, 0, idSecondary)

		sub := NewSubmittedKeySet()
		sub.RecordLog(tNano, svc, svc, traceID, spanID, 9, idPrimary, true)
		sub.RecordLog(tNano, svc, svc, traceID, spanID, 9, idSecondary, true)

		sub.mu.Lock()
		sparseChunks := 0
		denseChunks := 0
		for _, ch := range sub.chunks {
			if ch.bits != nil {
				denseChunks++
			} else {
				sparseChunks++
			}
		}
		multiLen := len(sub.multiTags)
		sub.mu.Unlock()
		if sparseChunks != 1 || denseChunks != 0 || multiLen != 1 {
			t.Fatalf("unexpected sparse keyset layout: sparse=%d dense=%d multiTags=%d, want 1/0/1", sparseChunks, denseChunks, multiLen)
		}

		// One uncertain submission grants at most 1 replay credit per colliding tag.
		srv.CreditUncertainSubmittedKeys(table, sub)

		// Commit primary 3 times (1 initial + 1 credited replay + 1 unexplained replay)
		// and secondary 2 times (1 initial + 1 credited replay).
		mustAppendOK(t, st, encLogs.Descriptor(), rawPrimary, rawSecondary)
		mustAppendOK(t, st, nil, rawPrimary, rawSecondary)
		mustAppendOK(t, st, nil, rawPrimary)

		res := srv.ReconcileTablePhase(table, sub)
		if res.SubmittedRows != 2 || res.MatchedRows != 2 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("unexpected reconciliation counts: %+v", res)
		}
		if res.UnexplainedReplayRows != 1 {
			t.Fatalf("sparse UnexplainedReplayRows = %d, want 1 (full=%+v)", res.UnexplainedReplayRows, res)
		}

		// A third commit of secondary must now also surface as unexplained, proving
		// secondary received exactly 1 credit as well.
		mustAppendOK(t, st, nil, rawSecondary)
		res2 := srv.ReconcileTablePhase(table, sub)
		if res2.UnexplainedReplayRows != 2 {
			t.Fatalf("sparse UnexplainedReplayRows after 3rd secondary = %d, want 2 (full=%+v)", res2.UnexplainedReplayRows, res2)
		}
	})

	t.Run("dense_chunk_credits_primary_and_secondary_tags_once", func(t *testing.T) {
		t.Parallel()
		srv, st := newTrackedServer(t)

		idPrimary := testSynthInsertID("dense-primary")
		idSecondary := testSynthInsertID("dense-secondary")
		tNano0, svc0, traceID0, spanID0, rawPrimary := testCanonicalLogRow(t, encLogs, 0, idPrimary)
		_, _, _, _, rawSecondary := testCanonicalLogRow(t, encLogs, 0, idSecondary)

		sub := NewSubmittedKeySet()
		sub.RecordLog(tNano0, svc0, svc0, traceID0, spanID0, 9, idPrimary, true)
		sub.RecordLog(tNano0, svc0, svc0, traceID0, spanID0, 9, idSecondary, true)

		// Fill enough unique slots in the same chunk to trigger sparse -> dense promotion.
		const totalSlots = 8192
		for seq := uint64(1); seq < totalSlots; seq++ {
			treeID, step := seq/4, seq%4
			lo := treeID + 1
			hi := uint64(0x0102030405060708) ^ lo
			trID := fmt.Sprintf("%016x%016x", hi, lo)
			spID := fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
			svc := generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))]
			tNano := generatedBaseUnixNano + int64(seq)*100_000
			sub.RecordLog(tNano, svc, svc, trID, spID, 9, testSynthInsertID(fmt.Sprintf("dense-fill-%d", seq)), true)
		}

		sub.mu.Lock()
		denseChunks := 0
		for _, ch := range sub.chunks {
			if ch.bits != nil {
				denseChunks++
			}
		}
		multiLen := len(sub.multiTags)
		sub.mu.Unlock()
		if denseChunks != 1 || multiLen != 1 {
			t.Fatalf("expected dense chunk promotion with 1 multiTag slot, got denseChunks=%d multiTags=%d", denseChunks, multiLen)
		}

		srv.CreditUncertainSubmittedKeys(table, sub)

		// Commit primary 3 times (1 initial + 1 credited + 1 unexplained) and
		// secondary 2 times (1 initial + 1 credited).
		mustAppendOK(t, st, encLogs.Descriptor(), rawPrimary, rawSecondary)
		mustAppendOK(t, st, nil, rawPrimary, rawSecondary)
		mustAppendOK(t, st, nil, rawPrimary)

		res := srv.ReconcileTablePhase(table, sub)
		if res.MatchedRows != 2 || res.UnexpectedRows != 0 {
			t.Fatalf("unexpected dense reconciliation counts: %+v", res)
		}
		if res.UnexplainedReplayRows != 1 {
			t.Fatalf("dense UnexplainedReplayRows = %d, want 1 (full=%+v)", res.UnexplainedReplayRows, res)
		}

		mustAppendOK(t, st, nil, rawSecondary)
		res2 := srv.ReconcileTablePhase(table, sub)
		if res2.UnexplainedReplayRows != 2 {
			t.Fatalf("dense UnexplainedReplayRows after 3rd secondary = %d, want 2 (full=%+v)", res2.UnexplainedReplayRows, res2)
		}
	})

	t.Run("merged_multitag_set_credits_every_colliding_tag_once", func(t *testing.T) {
		t.Parallel()
		srv, st := newTrackedServer(t)

		idA := testSynthInsertID("merge-a")
		idB := testSynthInsertID("merge-b")
		idC := testSynthInsertID("merge-c")
		tNano, svc, traceID, spanID, rawA := testCanonicalLogRow(t, encLogs, 0, idA)
		_, _, _, _, rawB := testCanonicalLogRow(t, encLogs, 0, idB)
		_, _, _, _, rawC := testCanonicalLogRow(t, encLogs, 0, idC)

		subA := NewSubmittedKeySet()
		subA.RecordLog(tNano, svc, svc, traceID, spanID, 9, idA, true)
		subB := NewSubmittedKeySet()
		subB.RecordLog(tNano, svc, svc, traceID, spanID, 9, idB, true)
		subC := NewSubmittedKeySet()
		subC.RecordLog(tNano, svc, svc, traceID, spanID, 9, idC, true)

		subA.Merge(subB)
		subA.Merge(subC)

		srv.CreditUncertainSubmittedKeys(table, subA)

		// Commit A 3 times (1 unexplained), B 2 times (0 unexplained), C 2 times (0 unexplained).
		mustAppendOK(t, st, encLogs.Descriptor(), rawA, rawB, rawC)
		mustAppendOK(t, st, nil, rawA, rawB, rawC)
		mustAppendOK(t, st, nil, rawA)

		res := srv.ReconcileTablePhase(table, subA)
		if res.SubmittedRows != 3 || res.MatchedRows != 3 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("unexpected merged reconciliation counts: %+v", res)
		}
		if res.UnexplainedReplayRows != 1 {
			t.Fatalf("merged UnexplainedReplayRows = %d, want 1 (full=%+v)", res.UnexplainedReplayRows, res)
		}

		mustAppendOK(t, st, nil, rawC)
		res2 := srv.ReconcileTablePhase(table, subA)
		if res2.UnexplainedReplayRows != 2 {
			t.Fatalf("merged UnexplainedReplayRows after 3rd C = %d, want 2 (full=%+v)", res2.UnexplainedReplayRows, res2)
		}
	})
}

func TestAppendRowsDescriptorValidationPrecedesFaultPop(t *testing.T) {
	t.Parallel()

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	encQuar, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Quarantine): %v", err)
	}
	const (
		table      = "otel_logs"
		streamName = "projects/test-project/datasets/otel/tables/otel_logs/streams/_default"
	)

	_, _, _, _, validLogRow := testCanonicalLogRow(t, encLogs, 0, testSynthInsertID("fault-order-valid"))
	_, _, _, _, validLogRow2 := testCanonicalLogRow(t, encLogs, 1, testSynthInsertID("fault-order-valid-2"))

	duplicateFieldDesc := &descriptorpb.DescriptorProto{
		Name: proto.String("DupRow"),
		Field: []*descriptorpb.FieldDescriptorProto{
			{
				Name:     proto.String("severity_number"),
				Number:   proto.Int32(1),
				Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
				Type:     descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
				JsonName: proto.String("severityNumber"),
			},
			{
				Name:     proto.String("severity_number"),
				Number:   proto.Int32(2),
				Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
				Type:     descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
				JsonName: proto.String("severityNumberDup"),
			},
		},
	}
	emptyNameDesc := &descriptorpb.DescriptorProto{Name: proto.String("")}

	t.Run("queued_oneshot_fault_not_consumed_by_invalid_writer_schemas", func(t *testing.T) {
		t.Parallel()
		srv := NewServer(t)
		if err := srv.RegisterTableSchema(table, schema.LogsTableSchema()); err != nil {
			t.Fatalf("RegisterTableSchema: %v", err)
		}
		srv.EnqueueFault(Fault{Mode: FaultResourceExhausted, Table: table})

		invalidCases := []struct {
			name string
			desc *descriptorpb.DescriptorProto
		}{
			{name: "missing_writer_schema", desc: nil},
			{name: "empty_writer_schema", desc: emptyNameDesc},
			{name: "incompatible_writer_schema", desc: encQuar.Descriptor()},
			{name: "duplicate_field_writer_schema", desc: duplicateFieldDesc},
		}

		for _, tc := range invalidCases {
			st := openAppendStream(t, srv)
			resp := appendProtoRows(t, st, streamName, tc.desc, validLogRow)
			if resp.GetError() == nil || codes.Code(resp.GetError().GetCode()) != codes.InvalidArgument {
				t.Fatalf("%s: response error = %v, want InvalidArgument", tc.name, resp.GetError())
			}
			if got := srv.PendingFaultsForTable(table); got != 1 {
				t.Fatalf("%s: PendingFaultsForTable = %d, want 1 (fault must not be consumed on InvalidArgument)", tc.name, got)
			}
			if got := srv.ThrottlesInjectedForTable(table); got != 0 {
				t.Fatalf("%s: ThrottlesInjectedForTable = %d, want 0", tc.name, got)
			}
		}

		// First valid request must receive the preserved queued fault.
		stValid := openAppendStream(t, srv)
		respFault := appendProtoRows(t, stValid, streamName, encLogs.Descriptor(), validLogRow)
		if respFault.GetError() == nil || codes.Code(respFault.GetError().GetCode()) != codes.ResourceExhausted {
			t.Fatalf("first valid request error = %v, want ResourceExhausted", respFault.GetError())
		}
		if got := srv.PendingFaultsForTable(table); got != 0 {
			t.Fatalf("PendingFaultsForTable after valid throttled request = %d, want 0", got)
		}
		if got := srv.ThrottlesInjectedForTable(table); got != 1 {
			t.Fatalf("ThrottlesInjectedForTable after valid throttled request = %d, want 1", got)
		}

		// Subsequent valid request succeeds and commits the row.
		respOK := appendProtoRows(t, stValid, streamName, nil, validLogRow)
		if respOK.GetError() != nil {
			t.Fatalf("retry valid request error = %v, want nil", respOK.GetError())
		}
		if got := srv.RowCount(table); got != 1 {
			t.Fatalf("RowCount(%s) = %d, want 1", table, got)
		}
	})

	t.Run("periodic_faults_not_consumed_or_skewed_by_invalid_writer_schemas", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		srv := NewServer(t)
		if err := srv.RegisterTableSchema(table, schema.LogsTableSchema()); err != nil {
			t.Fatalf("RegisterTableSchema: %v", err)
		}
		srv.SetPeriodicFaults(ctx, table, 1, 0)

		for _, tc := range []struct {
			name string
			desc *descriptorpb.DescriptorProto
		}{
			{name: "missing_writer_schema", desc: nil},
			{name: "incompatible_writer_schema", desc: encQuar.Descriptor()},
			{name: "duplicate_field_writer_schema", desc: duplicateFieldDesc},
		} {
			st := openAppendStream(t, srv)
			resp := appendProtoRows(t, st, streamName, tc.desc, validLogRow)
			if resp.GetError() == nil || codes.Code(resp.GetError().GetCode()) != codes.InvalidArgument {
				t.Fatalf("%s: response error = %v, want InvalidArgument", tc.name, resp.GetError())
			}
		}

		if got := srv.PeriodicThrottlesInjected(table); got != 0 {
			t.Fatalf("PeriodicThrottlesInjected after invalid schemas = %d, want 0", got)
		}
		if got := srv.ThrottlesInjectedForTable(table); got != 0 {
			t.Fatalf("ThrottlesInjectedForTable after invalid schemas = %d, want 0", got)
		}
		srv.mu.Lock()
		pf := srv.periodicFaults[table]
		logicalSeq := pf.logicalSeq
		pendingRetries := len(pf.pendingRetries)
		srv.mu.Unlock()
		if logicalSeq != 0 || pendingRetries != 0 {
			t.Fatalf("periodic fault state polluted by invalid schema requests: logicalSeq=%d pendingRetries=%d, want 0/0", logicalSeq, pendingRetries)
		}

		// First valid request triggers periodic throttle; both counters advance in lockstep.
		stValid := openAppendStream(t, srv)
		respThrottled := appendProtoRows(t, stValid, streamName, encLogs.Descriptor(), validLogRow)
		if respThrottled.GetError() == nil || codes.Code(respThrottled.GetError().GetCode()) != codes.ResourceExhausted {
			t.Fatalf("first valid request error = %v, want ResourceExhausted", respThrottled.GetError())
		}
		if pGot, tGot := srv.PeriodicThrottlesInjected(table), srv.ThrottlesInjectedForTable(table); pGot != 1 || tGot != 1 {
			t.Fatalf("throttle counters after first valid request: periodic=%d total=%d, want 1/1", pGot, tGot)
		}

		// Retrying the identical batch succeeds without a second throttle.
		respRetryOK := appendProtoRows(t, stValid, streamName, nil, validLogRow)
		if respRetryOK.GetError() != nil {
			t.Fatalf("retry of throttled batch error = %v, want nil", respRetryOK.GetError())
		}
		if pGot, tGot := srv.PeriodicThrottlesInjected(table), srv.ThrottlesInjectedForTable(table); pGot != 1 || tGot != 1 {
			t.Fatalf("throttle counters after retry = periodic:%d total:%d, want 1/1", pGot, tGot)
		}

		// Next distinct valid batch triggers throttle #2 (logicalSeq == 2).
		respSecond := appendProtoRows(t, stValid, streamName, nil, validLogRow2)
		if respSecond.GetError() == nil || codes.Code(respSecond.GetError().GetCode()) != codes.ResourceExhausted {
			t.Fatalf("second distinct valid batch error = %v, want ResourceExhausted", respSecond.GetError())
		}
		if pGot, tGot := srv.PeriodicThrottlesInjected(table), srv.ThrottlesInjectedForTable(table); pGot != 2 || tGot != 2 {
			t.Fatalf("throttle counters after second batch: periodic=%d total=%d, want 2/2", pGot, tGot)
		}
	})
}
