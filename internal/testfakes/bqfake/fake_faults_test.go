// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bqfake

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const bqfakeFaultsWaitTimeout = 10 * time.Second

func TestServerFaultInjectionModes(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New: %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_quarantine"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(qEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	encoded, err := qEnc.Encode(transform.Row{
		"ingest_time":   time.Now().UnixMicro(),
		"signal":        schema.SignalSpans,
		"error_code":    "INVALID_SPAN_ID",
		"error_message": "invalid_id: span_id",
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	srv.EnqueueFault(
		Fault{
			Mode:  FaultRowErrors,
			Table: "otel_quarantine",
			RowErrors: []*storagepb.RowError{
				{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad field"},
			},
		},
		Fault{Mode: FaultUnavailable, Table: "otel_quarantine"},
		Fault{Mode: FaultResourceExhausted, Table: "otel_quarantine"},
		Fault{Mode: FaultDelayedAck, Table: "otel_quarantine", Delay: 10 * time.Millisecond},
	)

	// 1. RowErrors fault: GetResult returns error, FullResponse carries RowErrors, 0 rows stored.
	res1, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #1: %v", err)
	}
	if _, err := res1.GetResult(ctx); err == nil {
		t.Fatal("expected RowErrors fault to return an error")
	}
	full1, err := res1.FullResponse(ctx)
	if status.Code(err) != codes.InvalidArgument || len(full1.GetRowErrors()) != 1 {
		t.Fatalf("FullResponse RowErrors = %v (err=%v), want 1 row error with InvalidArgument", full1.GetRowErrors(), err)
	}
	if srv.RowCount("otel_quarantine") != 0 {
		t.Fatalf("RowCount after RowErrors = %d, want 0", srv.RowCount("otel_quarantine"))
	}

	// 2. Unavailable fault.
	res2, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #2: %v", err)
	}
	if _, err := res2.GetResult(ctx); status.Code(err) != codes.Unavailable {
		t.Fatalf("GetResult #2 status = %v, want Unavailable", status.Code(err))
	}

	// 3. ResourceExhausted fault.
	res3, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #3: %v", err)
	}
	if _, err := res3.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("GetResult #3 status = %v, want ResourceExhausted", status.Code(err))
	}

	// 4. DelayedAck fault succeeds after delay and stores the row.
	res4, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #4: %v", err)
	}
	if _, err := res4.GetResult(ctx); err != nil {
		t.Fatalf("GetResult #4: %v", err)
	}
	if srv.RowCount("otel_quarantine") != 1 {
		t.Fatalf("RowCount after DelayedAck = %d, want 1", srv.RowCount("otel_quarantine"))
	}
}

func TestServerFaultContextExpiry(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(QuarantineTableSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_quarantine"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(qEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	encoded, err := qEnc.Encode(transform.Row{
		"ingest_time":   time.Now().UnixMicro(),
		"signal":        schema.SignalSpans,
		"error_code":    "INVALID_SPAN_ID",
		"error_message": "invalid_id: span_id",
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	otherStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_other"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(qEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_other): %v", err)
	}
	t.Cleanup(func() { _ = otherStream.Close() })

	expiredCtx, cancelExpired := context.WithCancel(ctx)
	cancelExpired()
	srv.EnqueueFault(
		Fault{Mode: FaultUnavailable, Table: "otel_quarantine", Ctx: expiredCtx},
		Fault{Mode: FaultUnavailable, Table: "otel_other", Ctx: ctx},
		Fault{Mode: FaultInvalidArgument, Table: "otel_quarantine", Ctx: expiredCtx},
		Fault{Mode: FaultResourceExhausted, Table: "otel_quarantine", Ctx: ctx},
	)

	// Expired t1 faults are discarded while active(otherTable) survives slice
	// compaction and active(t1) still triggers on the first append.
	res1, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #1: %v", err)
	}
	if _, err := res1.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("GetResult #1 status = %v, want ResourceExhausted (expired faults should be skipped)", status.Code(err))
	}

	// Subsequent append on t1 sees no leftover faults and succeeds cleanly.
	res2, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #2: %v", err)
	}
	if _, err := res2.GetResult(ctx); err != nil {
		t.Fatalf("GetResult #2 error = %v, want nil", err)
	}
	if srv.RowCount("otel_quarantine") != 1 {
		t.Fatalf("RowCount(otel_quarantine) = %d, want 1", srv.RowCount("otel_quarantine"))
	}

	// Active fault queued for otel_other survived compaction across expired(t1) entries.
	resOther1, err := otherStream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows(otel_other #1): %v", err)
	}
	if _, err := resOther1.GetResult(ctx); status.Code(err) != codes.Unavailable {
		t.Fatalf("GetResult(otel_other #1) status = %v, want Unavailable", status.Code(err))
	}
	resOther2, err := otherStream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows(otel_other #2): %v", err)
	}
	if _, err := resOther2.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(otel_other #2) error = %v, want nil", err)
	}
	if srv.RowCount("otel_other") != 1 {
		t.Fatalf("RowCount(otel_other) = %d, want 1", srv.RowCount("otel_other"))
	}

	// Reused stream with FaultDelayedAck aborts early when fault.Ctx cancels
	// mid-delay instead of blocking for the full 5s delay, and recovers cleanly.
	delayedCtx, cancelDelayed := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancelDelayed()
	srv.EnqueueFault(Fault{
		Mode:  FaultDelayedAck,
		Table: "otel_quarantine",
		Delay: 5 * time.Second,
		Ctx:   delayedCtx,
	})

	delayStart := time.Now()
	resDelayed, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows(delayed): %v", err)
	}
	_, delayedErr := resDelayed.GetResult(ctx)
	delayElapsed := time.Since(delayStart)
	if delayElapsed >= 2*time.Second {
		t.Fatalf("FaultDelayedAck with canceled fault.Ctx took %s, want early abort < 2s", delayElapsed)
	}
	if status.Code(delayedErr) != codes.DeadlineExceeded {
		t.Fatalf("GetResult(delayed) error = %v (code=%v), want DeadlineExceeded", delayedErr, status.Code(delayedErr))
	}
	if srv.RowCount("otel_quarantine") != 1 {
		t.Fatalf("RowCount(otel_quarantine) after aborted delay = %d, want 1", srv.RowCount("otel_quarantine"))
	}

	// managedwriter detects the closed bidi stream on the next Send (io.EOF -> reconnect=true),
	// so the subsequent append on the same ManagedStream reconnects and succeeds cleanly.
	resAfterDelay, err := stream.AppendRows(ctx, [][]byte{encoded})
	if errors.Is(err, io.EOF) {
		resAfterDelay, err = stream.AppendRows(ctx, [][]byte{encoded})
	}
	if err != nil {
		t.Fatalf("AppendRows(after delay abort): %v", err)
	}
	if _, err := resAfterDelay.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(after delay abort) error = %v, want nil", err)
	}
	if srv.RowCount("otel_quarantine") != 2 {
		t.Fatalf("RowCount(otel_quarantine) after recovery = %d, want 2", srv.RowCount("otel_quarantine"))
	}
}

func TestServerSetDiscardRows(t *testing.T) {
	srv := NewServer(t)
	srv.SetDiscardRows(true)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// Use an optional-field writer descriptor so missing REQUIRED trace_id passes
	// client encoding and must be caught by bqfake's server-side validation.
	optSchema := &storagepb.TableSchema{
		Fields: func() []*storagepb.TableFieldSchema {
			orig := schema.SpansTableSchema().GetFields()
			out := make([]*storagepb.TableFieldSchema, len(orig))
			for i, f := range orig {
				cp := proto.Clone(f).(*storagepb.TableFieldSchema)
				if cp.GetMode() == storagepb.TableFieldSchema_REQUIRED {
					cp.Mode = storagepb.TableFieldSchema_NULLABLE
				}
				out[i] = cp
			}
			return out
		}(),
	}
	spanEnc, err := protoenc.New(optSchema)
	if err != nil {
		t.Fatalf("protoenc.New(optSchema): %v", err)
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
	validEncoded, err := spanEnc.Encode(transform.Row{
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
	})
	if err != nil {
		t.Fatalf("Encode(valid): %v", err)
	}

	// 1. Valid append updates ackedRows/ackedBytes while leaving Rows() empty.
	res1, err := stream.AppendRows(ctx, [][]byte{validEncoded})
	if err != nil {
		t.Fatalf("AppendRows #1: %v", err)
	}
	if _, err := res1.GetResult(ctx); err != nil {
		t.Fatalf("GetResult #1: %v", err)
	}
	_, reqs, acked := srv.Counts()
	if reqs != 1 || acked != 1 {
		t.Fatalf("Counts() after valid append = (reqs=%d, acked=%d), want (1, 1)", reqs, acked)
	}
	if gotBytes, wantBytes := srv.AckedBytes(), int64(len(validEncoded)); gotBytes != wantBytes {
		t.Fatalf("AckedBytes() = %d, want %d", gotBytes, wantBytes)
	}
	if srv.RowCount("otel_spans") != 0 || len(srv.Rows("otel_spans")) != 0 {
		t.Fatalf("expected 0 retained rows in discard mode, got RowCount=%d len(Rows)=%d",
			srv.RowCount("otel_spans"), len(srv.Rows("otel_spans")))
	}

	// 2. Invalid row (missing REQUIRED trace_id) is still rejected in discard mode.
	missingRequiredEncoded, err := spanEnc.Encode(transform.Row{
		"start_time":   start.UnixMicro(),
		"end_time":     end.UnixMicro(),
		"receive_time": end.UnixMicro(),
		"span_id":      "0102030405060708",
		"name":         "invoke_agent",
		"kind":         int64(2),
	})
	if err != nil {
		t.Fatalf("Encode(missingRequired): %v", err)
	}
	res2, err := stream.AppendRows(ctx, [][]byte{missingRequiredEncoded})
	if err != nil {
		t.Fatalf("AppendRows #2: %v", err)
	}
	if _, err := res2.GetResult(ctx); err == nil {
		t.Fatal("expected missing REQUIRED column to fail in discard mode")
	}
	full2, err := res2.FullResponse(ctx)
	if status.Code(err) != codes.InvalidArgument || len(full2.GetRowErrors()) != 1 {
		t.Fatalf("FullResponse RowErrors = %v (err=%v), want 1 InvalidArgument row error", full2.GetRowErrors(), err)
	}
	_, reqs, acked = srv.Counts()
	if reqs != 2 || acked != 1 {
		t.Fatalf("Counts() after rejected append = (reqs=%d, acked=%d), want (2, 1)", reqs, acked)
	}
	if srv.AckedBytes() != int64(len(validEncoded)) {
		t.Fatalf("AckedBytes() changed on rejected append: got %d, want %d", srv.AckedBytes(), len(validEncoded))
	}

	// 3. Disabling discard mode resumes retaining subsequent rows.
	srv.SetDiscardRows(false)
	res3, err := stream.AppendRows(ctx, [][]byte{validEncoded})
	if err != nil {
		t.Fatalf("AppendRows #3: %v", err)
	}
	if _, err := res3.GetResult(ctx); err != nil {
		t.Fatalf("GetResult #3: %v", err)
	}
	if srv.RowCount("otel_spans") != 1 {
		t.Fatalf("RowCount after SetDiscardRows(false) = %d, want 1", srv.RowCount("otel_spans"))
	}
	_, reqs, acked = srv.Counts()
	if reqs != 3 || acked != 2 {
		t.Fatalf("Counts() after retained append = (reqs=%d, acked=%d), want (3, 2)", reqs, acked)
	}
}

func TestServerSetPeriodicFaultsThrottleAndDelayedRetry(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	encoded, err := logEnc.Encode(transform.Row{
		"timestamp":               ts.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          ts.UnixNano(),
		"observed_time_unix_nano": ts.UnixNano(),
		"receive_time":            ts.UnixMicro(),
		"receive_time_unix_nano":  ts.UnixNano(),
		"log_name":                "projects/test-project/logs/app",
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	srv.SetPeriodicFaults(ctx, "otel_logs", 1, 50*time.Millisecond)

	// Logical batch 1, attempt 1: throttled with ResourceExhausted.
	res1, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #1: %v", err)
	}
	if _, err := res1.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("GetResult #1 status = %v, want ResourceExhausted", status.Code(err))
	}

	// Logical batch 1, retry attempt 2: delayed ack (>= 40ms) because logicalSeq == 1.
	delayedBefore2 := srv.DelayedAcksInjectedForTable("otel_logs")
	start2 := time.Now()
	res2, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #2: %v", err)
	}
	if _, err := res2.GetResult(ctx); err != nil {
		t.Fatalf("GetResult #2: %v", err)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedBefore2+1 {
		t.Fatalf("attempt 2 DelayedAcksInjectedForTable(otel_logs) = %d, want %d", got, delayedBefore2+1)
	}
	if dur2 := time.Since(start2); dur2 < 40*time.Millisecond {
		t.Fatalf("attempt 2 duration = %s, want >= 40ms delayed ack", dur2)
	}

	// Logical batch 2, attempt 3: throttled with ResourceExhausted.
	res3, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #3: %v", err)
	}
	if _, err := res3.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("GetResult #3 status = %v, want ResourceExhausted", status.Code(err))
	}

	// Logical batch 2, retry attempt 4: immediate ack without ackDelay (logicalSeq == 2).
	delayedBefore4 := srv.DelayedAcksInjectedForTable("otel_logs")
	res4, err := stream.AppendRows(ctx, [][]byte{encoded})
	if err != nil {
		t.Fatalf("AppendRows #4: %v", err)
	}
	if _, err := res4.GetResult(ctx); err != nil {
		t.Fatalf("GetResult #4: %v", err)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedBefore4 {
		t.Fatalf("attempt 4 DelayedAcksInjectedForTable(otel_logs) = %d, want %d (no ackDelay on logicalSeq 2)", got, delayedBefore4)
	}

	if got := srv.RowCount("otel_logs"); got != 2 {
		t.Fatalf("RowCount(otel_logs) = %d, want 2", got)
	}
}

func TestServerSetPeriodicFaultsMultiStreamIsolation(t *testing.T) {
	srv := NewServer(t)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	stream1, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(stream1): %v", err)
	}
	t.Cleanup(func() { _ = stream1.Close() })

	stream2, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(stream2): %v", err)
	}
	t.Cleanup(func() { _ = stream2.Close() })

	ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	encodeLog := func(logName string) []byte {
		t.Helper()
		raw, encErr := logEnc.Encode(transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts.UnixMicro(),
			"receive_time_unix_nano":  ts.UnixNano(),
			"log_name":                logName,
		})
		if encErr != nil {
			t.Fatalf("Encode(%q): %v", logName, encErr)
		}
		return raw
	}

	warmup1 := [][]byte{encodeLog("projects/test-project/logs/warmup-1")}
	warmup2 := [][]byte{encodeLog("projects/test-project/logs/warmup-2")}
	batchA := [][]byte{encodeLog("projects/test-project/logs/batch-a")}
	batchB := [][]byte{encodeLog("projects/test-project/logs/batch-b")}

	srv.SetPeriodicFaults(ctx, "otel_logs", 3, 50*time.Millisecond)

	// Send 2 non-throttled warmup batches (logicalSeq=1, logicalSeq=2) so logicalSeq=3 is ready.
	for i, wb := range [][][]byte{warmup1, warmup2} {
		res, appendErr := stream1.AppendRows(ctx, wb)
		if appendErr != nil {
			t.Fatalf("warmup #%d AppendRows: %v", i+1, appendErr)
		}
		if _, getErr := res.GetResult(ctx); getErr != nil {
			t.Fatalf("warmup #%d GetResult: %v", i+1, getErr)
		}
	}

	// Send batchA on stream1 (logicalSeq=3, 3%3 == 0) -> ResourceExhausted, queuing 50ms retry delay keyed to hash(batchA).
	resA1, err := stream1.AppendRows(ctx, batchA)
	if err != nil {
		t.Fatalf("batchA attempt 1 AppendRows: %v", err)
	}
	if _, err := resA1.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("batchA attempt 1 GetResult status = %v, want ResourceExhausted", status.Code(err))
	}

	// Send fresh batchB on stream2 (logicalSeq=4) -> succeeds cleanly without stealing batchA's retry delay.
	delayedBeforeB := srv.DelayedAcksInjectedForTable("otel_logs")
	resB, err := stream2.AppendRows(ctx, batchB)
	if err != nil {
		t.Fatalf("batchB AppendRows: %v", err)
	}
	if _, err := resB.GetResult(ctx); err != nil {
		t.Fatalf("batchB GetResult: %v", err)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedBeforeB {
		t.Fatalf("batchB DelayedAcksInjectedForTable(otel_logs) = %d, want %d (must not steal batchA's retry delay)", got, delayedBeforeB)
	}

	// Retry batchA on stream1 -> matches queued 50ms retry delay (>= 40ms) and succeeds.
	delayedBeforeA2 := srv.DelayedAcksInjectedForTable("otel_logs")
	startA2 := time.Now()
	resA2, err := stream1.AppendRows(ctx, batchA)
	if err != nil {
		t.Fatalf("batchA retry AppendRows: %v", err)
	}
	if _, err := resA2.GetResult(ctx); err != nil {
		t.Fatalf("batchA retry GetResult: %v", err)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedBeforeA2+1 {
		t.Fatalf("batchA retry DelayedAcksInjectedForTable(otel_logs) = %d, want %d", got, delayedBeforeA2+1)
	}
	if durA2 := time.Since(startA2); durA2 < 40*time.Millisecond {
		t.Fatalf("batchA retry duration = %s, want >= 40ms delayed ack", durA2)
	}

	if got := srv.RowCount("otel_logs"); got != 4 {
		t.Fatalf("RowCount(otel_logs) = %d, want 4", got)
	}
}

func TestServerUniqueAckedTracking(t *testing.T) {
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)
	ctx := context.Background()

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// Use an optional-field writer descriptor so a row missing REQUIRED columns
	// passes client encoding and is rejected by bqfake's server-side validation.
	optSchema := &storagepb.TableSchema{
		Fields: func() []*storagepb.TableFieldSchema {
			orig := schema.LogsTableSchema().GetFields()
			out := make([]*storagepb.TableFieldSchema, len(orig))
			for i, f := range orig {
				cp := proto.Clone(f).(*storagepb.TableFieldSchema)
				if cp.GetMode() == storagepb.TableFieldSchema_REQUIRED {
					cp.Mode = storagepb.TableFieldSchema_NULLABLE
				}
				out[i] = cp
			}
			return out
		}(),
	}
	logEnc, err := protoenc.New(optSchema)
	if err != nil {
		t.Fatalf("protoenc.New(optSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	row1, err := logEnc.Encode(transform.Row{
		"timestamp":               ts.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          ts.UnixNano(),
		"observed_time_unix_nano": ts.UnixNano(),
		"receive_time":            ts.UnixMicro(),
		"receive_time_unix_nano":  ts.UnixNano(),
		"log_name":                "projects/test-project/logs/row-1",
		"insert_id":               "test-unique-row-1",
	})
	if err != nil {
		t.Fatalf("Encode(row1): %v", err)
	}
	row2, err := logEnc.Encode(transform.Row{
		"timestamp":               ts.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          ts.UnixNano(),
		"observed_time_unix_nano": ts.UnixNano(),
		"receive_time":            ts.UnixMicro(),
		"receive_time_unix_nano":  ts.UnixNano(),
		"log_name":                "projects/test-project/logs/row-2-distinct-length",
		"insert_id":               "test-unique-row-2",
	})
	if err != nil {
		t.Fatalf("Encode(row2): %v", err)
	}

	// 1. Append row1 twice: total acked is 2x, unique acked stays 1x.
	for i := range 2 {
		res, appendErr := stream.AppendRows(ctx, [][]byte{row1})
		if appendErr != nil {
			t.Fatalf("row1 AppendRows #%d: %v", i+1, appendErr)
		}
		if _, getErr := res.GetResult(ctx); getErr != nil {
			t.Fatalf("row1 GetResult #%d: %v", i+1, getErr)
		}
	}
	_, _, acked := srv.Counts()
	if acked != 2 {
		t.Fatalf("Counts() acked = %d, want 2", acked)
	}
	if got, want := srv.AckedBytes(), 2*int64(len(row1)); got != want {
		t.Fatalf("AckedBytes() = %d, want %d", got, want)
	}
	if got := srv.UniqueAckedRows(); got != 1 {
		t.Fatalf("UniqueAckedRows() = %d, want 1", got)
	}
	if got, want := srv.UniqueAckedBytes(), int64(len(row1)); got != want {
		t.Fatalf("UniqueAckedBytes() = %d, want %d", got, want)
	}

	// 2. Append distinct row2: unique counters advance to include row2.
	res2, err := stream.AppendRows(ctx, [][]byte{row2})
	if err != nil {
		t.Fatalf("row2 AppendRows: %v", err)
	}
	if _, err := res2.GetResult(ctx); err != nil {
		t.Fatalf("row2 GetResult: %v", err)
	}
	if got := srv.UniqueAckedRows(); got != 2 {
		t.Fatalf("UniqueAckedRows() after row2 = %d, want 2", got)
	}
	wantUniqueBytes := int64(len(row1) + len(row2))
	if got := srv.UniqueAckedBytes(); got != wantUniqueBytes {
		t.Fatalf("UniqueAckedBytes() after row2 = %d, want %d", got, wantUniqueBytes)
	}

	// 3. Invalid/rejected row (missing REQUIRED timestamp columns) leaves unique counters unchanged.
	invalidRow, err := logEnc.Encode(transform.Row{
		"log_name": "projects/test-project/logs/missing-required",
	})
	if err != nil {
		t.Fatalf("Encode(invalidRow): %v", err)
	}
	resBad, err := stream.AppendRows(ctx, [][]byte{invalidRow})
	if err != nil {
		t.Fatalf("invalidRow AppendRows: %v", err)
	}
	if _, err := resBad.GetResult(ctx); err == nil {
		t.Fatal("expected invalidRow missing REQUIRED columns to fail")
	}
	if got := srv.UniqueAckedRows(); got != 2 {
		t.Fatalf("UniqueAckedRows() after rejected row = %d, want 2", got)
	}
	if got := srv.UniqueAckedBytes(); got != wantUniqueBytes {
		t.Fatalf("UniqueAckedBytes() after rejected row = %d, want %d", got, wantUniqueBytes)
	}

	// 4. ResetRows() resets unique counters to 0 while keeping tracking enabled.
	srv.ResetRows()
	if got := srv.UniqueAckedRows(); got != 0 {
		t.Fatalf("UniqueAckedRows() after ResetRows = %d, want 0", got)
	}
	if got := srv.UniqueAckedBytes(); got != 0 {
		t.Fatalf("UniqueAckedBytes() after ResetRows = %d, want 0", got)
	}
	resAfterReset, err := stream.AppendRows(ctx, [][]byte{row1})
	if err != nil {
		t.Fatalf("AppendRows after ResetRows: %v", err)
	}
	if _, err := resAfterReset.GetResult(ctx); err != nil {
		t.Fatalf("GetResult after ResetRows: %v", err)
	}
	if got := srv.UniqueAckedRows(); got != 1 {
		t.Fatalf("UniqueAckedRows() on subsequent append after ResetRows = %d, want 1", got)
	}
	if got, want := srv.UniqueAckedBytes(), int64(len(row1)); got != want {
		t.Fatalf("UniqueAckedBytes() on subsequent append after ResetRows = %d, want %d", got, want)
	}

	// 5. SetTrackUniqueAcked(false) resets counters to 0 and keeps them 0 on subsequent appends.
	srv.SetTrackUniqueAcked(false)
	if got := srv.UniqueAckedRows(); got != 0 {
		t.Fatalf("UniqueAckedRows() after SetTrackUniqueAcked(false) = %d, want 0", got)
	}
	if got := srv.UniqueAckedBytes(); got != 0 {
		t.Fatalf("UniqueAckedBytes() after SetTrackUniqueAcked(false) = %d, want 0", got)
	}
	resDisabled, err := stream.AppendRows(ctx, [][]byte{row2})
	if err != nil {
		t.Fatalf("AppendRows with tracking disabled: %v", err)
	}
	if _, err := resDisabled.GetResult(ctx); err != nil {
		t.Fatalf("GetResult with tracking disabled: %v", err)
	}
	if got := srv.UniqueAckedRows(); got != 0 {
		t.Fatalf("UniqueAckedRows() while disabled = %d, want 0", got)
	}
	if got := srv.UniqueAckedBytes(); got != 0 {
		t.Fatalf("UniqueAckedBytes() while disabled = %d, want 0", got)
	}

	t.Run("UpdatedReceiveTimeReplayDeduplicated", func(t *testing.T) {
		srv.ResetRows()
		srv.SetTrackUniqueAcked(true)

		ts2 := ts.Add(5 * time.Second)
		row1Updated, encErr := logEnc.Encode(transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts2.UnixMicro(),
			"receive_time_unix_nano":  ts2.UnixNano(),
			"log_name":                "projects/test-project/logs/row-1",
			"insert_id":               "test-unique-row-1",
		})
		if encErr != nil {
			t.Fatalf("Encode(row1Updated): %v", encErr)
		}
		if bytes.Equal(row1, row1Updated) {
			t.Fatal("expected updated receive_time wire bytes to differ from initial encoding")
		}

		for i, candidate := range [][]byte{row1, row1Updated} {
			res, appendErr := stream.AppendRows(ctx, [][]byte{candidate})
			if appendErr != nil {
				t.Fatalf("AppendRows #%d: %v", i+1, appendErr)
			}
			if _, getErr := res.GetResult(ctx); getErr != nil {
				t.Fatalf("GetResult #%d: %v", i+1, getErr)
			}
		}

		_, _, ackedRows := srv.Counts()
		if ackedRows != 2 {
			t.Fatalf("Counts() acked = %d, want 2", ackedRows)
		}
		if got, want := srv.AckedBytes(), int64(len(row1)+len(row1Updated)); got != want {
			t.Fatalf("AckedBytes() = %d, want %d", got, want)
		}
		if got := srv.UniqueAckedRows(); got != 1 {
			t.Fatalf("UniqueAckedRows() = %d, want 1", got)
		}
		if got, want := srv.UniqueAckedBytes(), int64(len(row1)); got != want {
			t.Fatalf("UniqueAckedBytes() = %d, want %d", got, want)
		}
	})
}

func TestServerSetPeriodicFaultsRetryWithUpdatedReceiveTime(t *testing.T) {
	eventTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	ts1 := eventTS
	ts2 := ts1.Add(5 * time.Second)

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	encodeLogAt := func(t *testing.T, logName string, recvTS time.Time) []byte {
		t.Helper()
		raw, encErr := logEnc.Encode(transform.Row{
			"timestamp":               eventTS.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          eventTS.UnixNano(),
			"observed_time_unix_nano": eventTS.UnixNano(),
			"receive_time":            recvTS.UnixMicro(),
			"receive_time_unix_nano":  recvTS.UnixNano(),
			"log_name":                logName,
		})
		if encErr != nil {
			t.Fatalf("Encode(%q): %v", logName, encErr)
		}
		return raw
	}

	t.Run("throttleEvery1", func(t *testing.T) {
		srv := NewServer(t)
		ctx := context.Background()

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		stream, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream: %v", err)
		}
		t.Cleanup(func() { _ = stream.Close() })

		srv.SetPeriodicFaults(ctx, "otel_logs", 1, 50*time.Millisecond)

		batchA1 := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-a", ts1)}
		batchA2 := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-a", ts2)}
		if bytes.Equal(batchA1[0], batchA2[0]) {
			t.Fatal("expected batchA wire bytes at ts1 and ts2 to differ")
		}

		// Batch A attempt 1 (logicalSeq=1): throttled and queues 50ms retry delay.
		resA1, err := stream.AppendRows(ctx, batchA1)
		if err != nil {
			t.Fatalf("batchA attempt 1 AppendRows: %v", err)
		}
		if _, err := resA1.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("batchA attempt 1 status = %v, want ResourceExhausted", status.Code(err))
		}

		// Batch A retry with updated receive_time matches pendingRetries and takes >= 40ms.
		startA2 := time.Now()
		resA2, err := stream.AppendRows(ctx, batchA2)
		if err != nil {
			t.Fatalf("batchA retry AppendRows: %v", err)
		}
		if _, err := resA2.GetResult(ctx); err != nil {
			t.Fatalf("batchA retry GetResult: %v", err)
		}
		if durA2 := time.Since(startA2); durA2 < 40*time.Millisecond {
			t.Fatalf("batchA retry duration = %s, want >= 40ms delayed ack", durA2)
		}
		if got := srv.RowCount("otel_logs"); got != 1 {
			t.Fatalf("RowCount(otel_logs) after batchA = %d, want 1", got)
		}

		// Distinct batch B still gets throttled on attempt 1, then succeeds on retry with updated receive_time.
		batchB1 := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-b", ts1)}
		batchB2 := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-b", ts2)}
		if bytes.Equal(batchB1[0], batchB2[0]) {
			t.Fatal("expected batchB wire bytes at ts1 and ts2 to differ")
		}

		resB1, err := stream.AppendRows(ctx, batchB1)
		if err != nil {
			t.Fatalf("batchB attempt 1 AppendRows: %v", err)
		}
		if _, err := resB1.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("batchB attempt 1 status = %v, want ResourceExhausted", status.Code(err))
		}

		resB2, err := stream.AppendRows(ctx, batchB2)
		if err != nil {
			t.Fatalf("batchB retry AppendRows: %v", err)
		}
		if _, err := resB2.GetResult(ctx); err != nil {
			t.Fatalf("batchB retry GetResult: %v", err)
		}
		if got := srv.RowCount("otel_logs"); got != 2 {
			t.Fatalf("RowCount(otel_logs) after batchB = %d, want 2", got)
		}
	})

	t.Run("throttleEvery2WithAckDelay", func(t *testing.T) {
		srv := NewServer(t)
		ctx := context.Background()

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		stream1, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(stream1): %v", err)
		}
		t.Cleanup(func() { _ = stream1.Close() })

		stream2, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(stream2): %v", err)
		}
		t.Cleanup(func() { _ = stream2.Close() })

		srv.SetPeriodicFaults(ctx, "otel_logs", 2, 50*time.Millisecond)

		// Advance warmups to logicalSeq=5; logicalSeq 2 and 4 throttle and are retried cleanly.
		for seq := 1; seq <= 5; seq++ {
			warmupName := "projects/test-project/logs/warmup-" + strconv.Itoa(seq)
			wb := [][]byte{encodeLogAt(t, warmupName, ts1)}
			res, appendErr := stream1.AppendRows(ctx, wb)
			if appendErr != nil {
				t.Fatalf("warmup #%d AppendRows: %v", seq, appendErr)
			}
			_, getErr := res.GetResult(ctx)
			if seq%2 == 0 {
				if status.Code(getErr) != codes.ResourceExhausted {
					t.Fatalf("warmup #%d attempt 1 status = %v, want ResourceExhausted", seq, status.Code(getErr))
				}
				retryWB := [][]byte{encodeLogAt(t, warmupName, ts2)}
				retryRes, retryAppendErr := stream1.AppendRows(ctx, retryWB)
				if retryAppendErr != nil {
					t.Fatalf("warmup #%d retry AppendRows: %v", seq, retryAppendErr)
				}
				if _, retryGetErr := retryRes.GetResult(ctx); retryGetErr != nil {
					t.Fatalf("warmup #%d retry GetResult: %v", seq, retryGetErr)
				}
				continue
			}
			if getErr != nil {
				t.Fatalf("warmup #%d GetResult: %v", seq, getErr)
			}
		}

		// logicalSeq=6 (6%2==0 && 6%3==0): throttles batchA and queues 50ms delayed ack on retry.
		batchA1 := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-a", ts1)}
		batchA2 := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-a", ts2)}
		if bytes.Equal(batchA1[0], batchA2[0]) {
			t.Fatal("expected batchA wire bytes at ts1 and ts2 to differ")
		}
		resA1, err := stream1.AppendRows(ctx, batchA1)
		if err != nil {
			t.Fatalf("batchA attempt 1 AppendRows: %v", err)
		}
		if _, err := resA1.GetResult(ctx); status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("batchA attempt 1 status = %v, want ResourceExhausted", status.Code(err))
		}

		// logicalSeq=7 on stream2 (7%2 != 0 && 7%3 != 0): succeeds cleanly without stealing batchA's retry entry.
		batchB := [][]byte{encodeLogAt(t, "projects/test-project/logs/batch-b", ts1)}
		delayedBeforeB := srv.DelayedAcksInjectedForTable("otel_logs")
		resB, err := stream2.AppendRows(ctx, batchB)
		if err != nil {
			t.Fatalf("batchB AppendRows: %v", err)
		}
		if _, err := resB.GetResult(ctx); err != nil {
			t.Fatalf("batchB GetResult: %v", err)
		}
		if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedBeforeB {
			t.Fatalf("batchB DelayedAcksInjectedForTable(otel_logs) = %d, want %d (must not steal batchA's retry delay)", got, delayedBeforeB)
		}

		// Retry batchA on stream1 with updated receive_time: matches pendingRetries, takes >= 40ms, and succeeds.
		delayedBeforeA2 := srv.DelayedAcksInjectedForTable("otel_logs")
		startA2 := time.Now()
		resA2, err := stream1.AppendRows(ctx, batchA2)
		if err != nil {
			t.Fatalf("batchA retry AppendRows: %v", err)
		}
		if _, err := resA2.GetResult(ctx); err != nil {
			t.Fatalf("batchA retry GetResult: %v", err)
		}
		if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedBeforeA2+1 {
			t.Fatalf("batchA retry DelayedAcksInjectedForTable(otel_logs) = %d, want %d", got, delayedBeforeA2+1)
		}
		if durA2 := time.Since(startA2); durA2 < 40*time.Millisecond {
			t.Fatalf("batchA retry duration = %s, want >= 40ms delayed ack", durA2)
		}

		if got := srv.RowCount("otel_logs"); got != 7 {
			t.Fatalf("RowCount(otel_logs) = %d, want 7", got)
		}
	})
}

func TestHashCanonicalRowIgnoresIngestionTimestampsAndMalformedWire(t *testing.T) {
	if got := ingestionTimestampFieldNumbers(nil); got != ([3]protowire.Number{}) {
		t.Fatalf("ingestionTimestampFieldNumbers(nil) = %v, want zero array", got)
	}

	// 1. Quarantine descriptor: changing ingest_time across varint byte boundaries keeps hashes identical.
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(QuarantineTableSchema): %v", err)
	}
	qMD, err := descriptorFromProto(qEnc.Descriptor())
	if err != nil {
		t.Fatalf("descriptorFromProto(quarantine): %v", err)
	}
	qIgnore := ingestionTimestampFieldNumbers(qMD)
	if qIgnore[2] == 0 {
		t.Fatalf("quarantine ignore fields = %v, want non-zero ingest_time field number", qIgnore)
	}
	qSmall, err := qEnc.Encode(transform.Row{
		"ingest_time":   int64(1),
		"signal":        schema.SignalSpans,
		"error_code":    "INVALID_SPAN_ID",
		"error_message": "bad span",
	})
	if err != nil {
		t.Fatalf("Encode(qSmall): %v", err)
	}
	qLarge, err := qEnc.Encode(transform.Row{
		"ingest_time":   int64(1_786_545_310_000_000),
		"signal":        schema.SignalSpans,
		"error_code":    "INVALID_SPAN_ID",
		"error_message": "bad span",
	})
	if err != nil {
		t.Fatalf("Encode(qLarge): %v", err)
	}
	if len(qSmall) == len(qLarge) {
		t.Fatalf("expected varint length difference between qSmall (%d) and qLarge (%d)", len(qSmall), len(qLarge))
	}
	if got1, got2 := hashCanonicalRow(qSmall, qIgnore), hashCanonicalRow(qLarge, qIgnore); got1 != got2 {
		t.Fatalf("hashCanonicalRow quarantine mismatch across ingest_time varint boundary: %x != %x", got1, got2)
	}
	if got1, got2 := hashSerializedRows([][]byte{qSmall}, qIgnore), hashSerializedRows([][]byte{qLarge}, qIgnore); got1 != got2 {
		t.Fatalf("hashSerializedRows quarantine mismatch across ingest_time varint boundary: %x != %x", got1, got2)
	}

	// 2. Logs descriptor: changing receive_time & receive_time_unix_nano keeps hashes identical; changing log_name changes hash.
	lEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	lMD, err := descriptorFromProto(lEnc.Descriptor())
	if err != nil {
		t.Fatalf("descriptorFromProto(logs): %v", err)
	}
	lIgnore := ingestionTimestampFieldNumbers(lMD)
	if lIgnore[0] == 0 || lIgnore[1] == 0 {
		t.Fatalf("logs ignore fields = %v, want non-zero receive_time and receive_time_unix_nano", lIgnore)
	}
	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	lRow1, err := lEnc.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            int64(1),
		"receive_time_unix_nano":  int64(1000),
		"log_name":                "projects/test-project/logs/a",
	})
	if err != nil {
		t.Fatalf("Encode(lRow1): %v", err)
	}
	lRow2, err := lEnc.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            int64(1_786_545_310_000_000),
		"receive_time_unix_nano":  int64(1_786_545_310_000_000_000),
		"log_name":                "projects/test-project/logs/a",
	})
	if err != nil {
		t.Fatalf("Encode(lRow2): %v", err)
	}
	lRowDiff, err := lEnc.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            int64(1_786_545_310_000_000),
		"receive_time_unix_nano":  int64(1_786_545_310_000_000_000),
		"log_name":                "projects/test-project/logs/b",
	})
	if err != nil {
		t.Fatalf("Encode(lRowDiff): %v", err)
	}
	if got1, got2 := hashCanonicalRow(lRow1, lIgnore), hashCanonicalRow(lRow2, lIgnore); got1 != got2 {
		t.Fatalf("hashCanonicalRow logs mismatch across receive_time update: %x != %x", got1, got2)
	}
	if got1, got2 := hashSerializedRows([][]byte{lRow1}, lIgnore), hashSerializedRows([][]byte{lRow2}, lIgnore); got1 != got2 {
		t.Fatalf("hashSerializedRows logs mismatch across receive_time update: %x != %x", got1, got2)
	}
	if hashCanonicalRow(lRow1, lIgnore) == hashCanonicalRow(lRowDiff, lIgnore) {
		t.Fatal("expected distinct log_name to produce distinct canonical row hash")
	}

	// 3. Malformed truncated wire bytes with non-zero ignore return deterministically without panicking.
	malformedTag := []byte{0x80}
	malformedVal := append(protowire.AppendTag(nil, 99, protowire.BytesType), 0x10, 'x')
	truncLen := len(lRow1) - 1
	for _, sample := range [][]byte{malformedTag, malformedVal, lRow1[:truncLen]} {
		if got1, got2 := hashCanonicalRow(sample, lIgnore), hashCanonicalRow(sample, lIgnore); got1 != got2 {
			t.Fatalf("non-deterministic hash for malformed wire %x: %x != %x", sample, got1, got2)
		}
	}
	if hashCanonicalRow(malformedTag, lIgnore) == hashCanonicalRow(malformedVal, lIgnore) {
		t.Fatal("expected distinct malformed wire payloads to hash distinctly")
	}
}

func TestPerTableAckedAndUniqueCountersIsolation(t *testing.T) {
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)
	if err := srv.RegisterTableSchema("otel_logs_shadow", schema.LogsTableSchema()); err != nil {
		t.Fatalf("RegisterTableSchema(otel_logs_shadow): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(QuarantineTableSchema): %v", err)
	}

	openStream := func(table string, desc *descriptorpb.DescriptorProto) *managedwriter.ManagedStream {
		t.Helper()
		st, sErr := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/"+table),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(desc),
		)
		if sErr != nil {
			t.Fatalf("NewManagedStream(%s): %v", table, sErr)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}

	logStream := openStream("otel_logs", logEnc.Descriptor())
	shadowStream := openStream("otel_logs_shadow", logEnc.Descriptor())
	qStream := openStream("otel_quarantine", qEnc.Descriptor())

	appendBatch := func(st *managedwriter.ManagedStream, rows ...[]byte) {
		t.Helper()
		res, aErr := st.AppendRows(ctx, rows)
		if aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		}
		if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult: %v", gErr)
		}
	}

	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	logRow1, err := logEnc.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            int64(1),
		"receive_time_unix_nano":  int64(1000),
		"log_name":                "projects/test-project/logs/primary-a",
		"insert_id":               "isolation-primary-a",
	})
	if err != nil {
		t.Fatalf("Encode(logRow1): %v", err)
	}
	logRow1Replay, err := logEnc.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            int64(1_786_545_310_000_000),
		"receive_time_unix_nano":  int64(1_786_545_310_000_000_000),
		"log_name":                "projects/test-project/logs/primary-a",
		"insert_id":               "isolation-primary-a",
	})
	if err != nil {
		t.Fatalf("Encode(logRow1Replay): %v", err)
	}
	logRow2, err := logEnc.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            int64(1),
		"receive_time_unix_nano":  int64(1000),
		"log_name":                "projects/test-project/logs/primary-b",
		"insert_id":               "isolation-primary-b",
	})
	if err != nil {
		t.Fatalf("Encode(logRow2): %v", err)
	}

	qRow1, err := qEnc.Encode(transform.Row{
		"ingest_time":   int64(1),
		"signal":        schema.SignalLogs,
		"error_code":    "INVALID_UTF8",
		"error_message": "bad utf8 in log body",
	})
	if err != nil {
		t.Fatalf("Encode(qRow1): %v", err)
	}
	qRow1Replay, err := qEnc.Encode(transform.Row{
		"ingest_time":   int64(1_786_545_310_000_000),
		"signal":        schema.SignalLogs,
		"error_code":    "INVALID_UTF8",
		"error_message": "bad utf8 in log body",
	})
	if err != nil {
		t.Fatalf("Encode(qRow1Replay): %v", err)
	}
	qRow2, err := qEnc.Encode(transform.Row{
		"ingest_time":   int64(1),
		"signal":        schema.SignalLogs,
		"error_code":    "OVERSIZE_ROW",
		"error_message": "row exceeds limit",
	})
	if err != nil {
		t.Fatalf("Encode(qRow2): %v", err)
	}

	appendBatch(logStream, logRow1, logRow2)
	appendBatch(logStream, logRow1Replay)
	appendBatch(qStream, qRow1, qRow2)
	appendBatch(qStream, qRow1Replay)
	// Append exact identical row bytes to otel_logs_shadow to confirm per-table
	// seenAckedRowsByTable does not suppress unique counts on a second table.
	appendBatch(shadowStream, logRow1)

	wantLogsAckedBytes := int64(len(logRow1) + len(logRow2) + len(logRow1Replay))
	wantLogsUniqueBytes := int64(len(logRow1) + len(logRow2))
	wantQuarAckedBytes := int64(len(qRow1) + len(qRow2) + len(qRow1Replay))
	wantQuarUniqueBytes := int64(len(qRow1) + len(qRow2))

	if got := srv.AckedRowsForTable("otel_logs"); got != 3 {
		t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 3", got)
	}
	if got := srv.AckedBytesForTable("otel_logs"); got != wantLogsAckedBytes {
		t.Fatalf("AckedBytesForTable(otel_logs) = %d, want %d", got, wantLogsAckedBytes)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 2 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) = %d, want 2", got)
	}
	if got := srv.UniqueAckedBytesForTable("otel_logs"); got != wantLogsUniqueBytes {
		t.Fatalf("UniqueAckedBytesForTable(otel_logs) = %d, want %d", got, wantLogsUniqueBytes)
	}

	if got := srv.AckedRowsForTable("otel_quarantine"); got != 3 {
		t.Fatalf("AckedRowsForTable(otel_quarantine) = %d, want 3", got)
	}
	if got := srv.AckedBytesForTable("otel_quarantine"); got != wantQuarAckedBytes {
		t.Fatalf("AckedBytesForTable(otel_quarantine) = %d, want %d", got, wantQuarAckedBytes)
	}
	if got := srv.UniqueAckedRowsForTable("otel_quarantine"); got != 2 {
		t.Fatalf("UniqueAckedRowsForTable(otel_quarantine) = %d, want 2", got)
	}
	if got := srv.UniqueAckedBytesForTable("otel_quarantine"); got != wantQuarUniqueBytes {
		t.Fatalf("UniqueAckedBytesForTable(otel_quarantine) = %d, want %d", got, wantQuarUniqueBytes)
	}

	if got := srv.AckedRowsForTable("otel_logs_shadow"); got != 1 {
		t.Fatalf("AckedRowsForTable(otel_logs_shadow) = %d, want 1", got)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs_shadow"); got != 1 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs_shadow) = %d, want 1", got)
	}
	if got := srv.UniqueAckedBytesForTable("otel_logs_shadow"); got != int64(len(logRow1)) {
		t.Fatalf("UniqueAckedBytesForTable(otel_logs_shadow) = %d, want %d", got, len(logRow1))
	}

	if srv.AckedRowsForTable("otel_spans") != 0 || srv.AckedBytesForTable("otel_spans") != 0 ||
		srv.UniqueAckedRowsForTable("otel_spans") != 0 || srv.UniqueAckedBytesForTable("otel_spans") != 0 {
		t.Fatal("expected untouched table otel_spans to have zero per-table counters")
	}

	// SetTrackUniqueAcked(false) clears unique maps while preserving total per-table acks.
	srv.SetTrackUniqueAcked(false)
	if srv.UniqueAckedRowsForTable("otel_logs") != 0 || srv.UniqueAckedBytesForTable("otel_logs") != 0 ||
		srv.UniqueAckedRowsForTable("otel_quarantine") != 0 || srv.UniqueAckedBytesForTable("otel_quarantine") != 0 {
		t.Fatal("expected SetTrackUniqueAcked(false) to zero per-table unique counters")
	}
	if got := srv.AckedRowsForTable("otel_logs"); got != 3 {
		t.Fatalf("AckedRowsForTable(otel_logs) after SetTrackUniqueAcked(false) = %d, want 3", got)
	}
	if got := srv.AckedBytesForTable("otel_quarantine"); got != wantQuarAckedBytes {
		t.Fatalf("AckedBytesForTable(otel_quarantine) after SetTrackUniqueAcked(false) = %d, want %d", got, wantQuarAckedBytes)
	}

	// Re-enabling unique tracking starts fresh per-table unique state, and ResetRows clears all per-table maps.
	srv.SetTrackUniqueAcked(true)
	appendBatch(logStream, logRow1)
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 1 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) after re-enabling = %d, want 1", got)
	}
	if got := srv.AckedRowsForTable("otel_logs"); got != 4 {
		t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 4", got)
	}

	srv.ResetRows()
	for _, tbl := range []string{"otel_logs", "otel_quarantine", "otel_logs_shadow"} {
		if srv.AckedRowsForTable(tbl) != 0 || srv.AckedBytesForTable(tbl) != 0 ||
			srv.UniqueAckedRowsForTable(tbl) != 0 || srv.UniqueAckedBytesForTable(tbl) != 0 {
			t.Fatalf("expected ResetRows to clear all per-table counters for %s", tbl)
		}
	}
	appendBatch(logStream, logRow1)
	if srv.AckedRowsForTable("otel_logs") != 1 || srv.UniqueAckedRowsForTable("otel_logs") != 1 {
		t.Fatalf("expected post-ResetRows append to record 1 acked and 1 unique row, got acked=%d unique=%d",
			srv.AckedRowsForTable("otel_logs"), srv.UniqueAckedRowsForTable("otel_logs"))
	}

	srv.SetTrackUniqueAcked(false)
	srv.ResetRows()
	srv.mu.Lock()
	seenByTableNil := srv.seenAckedRowsByTable == nil
	srv.mu.Unlock()
	if !seenByTableNil {
		t.Fatal("expected ResetRows with trackUniqueAcked=false to leave seenAckedRowsByTable nil")
	}
}

func TestPeriodicThrottlesInjectedPerTableAndNoFaultFastPath(t *testing.T) {
	srv := NewServer(t)
	if srv.hasPeriodicFaults.Load() {
		t.Fatal("expected hasPeriodicFaults to default to false on new Server")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(QuarantineTableSchema): %v", err)
	}

	logStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_logs): %v", err)
	}
	t.Cleanup(func() { _ = logStream.Close() })

	qStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_quarantine"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(qEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_quarantine): %v", err)
	}
	t.Cleanup(func() { _ = qStream.Close() })

	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	makeLogRow := func(seq int) ([]byte, error) {
		return logEnc.Encode(transform.Row{
			"timestamp":               baseTS.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          baseTS.UnixNano(),
			"observed_time_unix_nano": baseTS.UnixNano(),
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"log_name":                "projects/test-project/logs/item-" + strconv.Itoa(seq),
		})
	}
	mustLogRow := func(seq int) []byte {
		t.Helper()
		b, encErr := makeLogRow(seq)
		if encErr != nil {
			t.Fatalf("Encode log row %d: %v", seq, encErr)
		}
		return b
	}
	mustQuarRow := func(seq int) []byte {
		t.Helper()
		b, encErr := qEnc.Encode(transform.Row{
			"ingest_time":   int64(1),
			"signal":        schema.SignalLogs,
			"error_code":    "INVALID_UTF8",
			"error_message": "err-" + strconv.Itoa(seq),
		})
		if encErr != nil {
			t.Fatalf("Encode quarantine row %d: %v", seq, encErr)
		}
		return b
	}
	appendRetryThrottle := func(callCtx context.Context, st *managedwriter.ManagedStream, row []byte) (throttled bool, retErr error) {
		for attempt := range 4 {
			res, aErr := st.AppendRows(callCtx, [][]byte{row})
			if aErr != nil {
				return throttled, aErr
			}
			_, gErr := res.GetResult(callCtx)
			if gErr == nil {
				return throttled, nil
			}
			if status.Code(gErr) == codes.ResourceExhausted && attempt < 3 {
				throttled = true
				continue
			}
			return throttled, gErr
		}
		return throttled, nil
	}
	mustAppend := func(st *managedwriter.ManagedStream, row []byte) bool {
		t.Helper()
		throttled, aErr := appendRetryThrottle(ctx, st, row)
		if aErr != nil {
			t.Fatalf("appendRetryThrottle: %v", aErr)
		}
		return throttled
	}

	// 1. No-fault fast path (hasPeriodicFaults == false): zero throttles, clean acks.
	if mustAppend(logStream, mustLogRow(0)) {
		t.Fatal("unexpected throttle on otel_logs no-fault path")
	}
	if mustAppend(qStream, mustQuarRow(0)) {
		t.Fatal("unexpected throttle on otel_quarantine no-fault path")
	}
	if srv.hasPeriodicFaults.Load() {
		t.Fatal("expected hasPeriodicFaults to remain false on no-fault path")
	}
	if srv.PeriodicThrottlesInjected("") != 0 || srv.PeriodicThrottlesInjected("otel_logs") != 0 {
		t.Fatalf("expected 0 periodic throttles on no-fault path, got total=%d logs=%d",
			srv.PeriodicThrottlesInjected(""), srv.PeriodicThrottlesInjected("otel_logs"))
	}

	// 2. Throttle otel_logs only: otel_logs and "" increment; otel_quarantine stays 0.
	srv.SetPeriodicFaults(ctx, "otel_logs", 1, 0)
	if !srv.hasPeriodicFaults.Load() {
		t.Fatal("expected hasPeriodicFaults=true after SetPeriodicFaults")
	}
	if !mustAppend(logStream, mustLogRow(1)) {
		t.Fatal("expected throttle on otel_logs row 1")
	}
	if !mustAppend(logStream, mustLogRow(2)) {
		t.Fatal("expected throttle on otel_logs row 2")
	}
	if mustAppend(qStream, mustQuarRow(1)) {
		t.Fatal("unexpected throttle on unthrottled otel_quarantine")
	}

	if got := srv.PeriodicThrottlesInjected("otel_logs"); got != 2 {
		t.Fatalf("PeriodicThrottlesInjected(otel_logs) = %d, want 2", got)
	}
	if got := srv.PeriodicThrottlesInjected("otel_quarantine"); got != 0 {
		t.Fatalf("PeriodicThrottlesInjected(otel_quarantine) = %d, want 0", got)
	}
	if got := srv.PeriodicThrottlesInjected(""); got != 2 {
		t.Fatalf("PeriodicThrottlesInjected(\"\") = %d, want 2", got)
	}

	// 3. Add periodic fault on otel_quarantine; verify aggregate sum across tables and selective clear.
	srv.SetPeriodicFaults(ctx, "otel_quarantine", 1, 0)
	if !mustAppend(qStream, mustQuarRow(2)) {
		t.Fatal("expected throttle on otel_quarantine row 2")
	}
	if got := srv.PeriodicThrottlesInjected("otel_quarantine"); got != 1 {
		t.Fatalf("PeriodicThrottlesInjected(otel_quarantine) = %d, want 1", got)
	}
	if got := srv.PeriodicThrottlesInjected(""); got != 3 {
		t.Fatalf("PeriodicThrottlesInjected(\"\") = %d, want 3", got)
	}

	srv.SetPeriodicFaults(ctx, "otel_logs", 0, 0)
	if got := srv.PeriodicThrottlesInjected("otel_logs"); got != 0 {
		t.Fatalf("expected SetPeriodicFaults reset to clear otel_logs count, got %d", got)
	}
	if got := srv.PeriodicThrottlesInjected("otel_quarantine"); got != 1 {
		t.Fatalf("expected otel_quarantine count preserved at 1, got %d", got)
	}
	if !srv.hasPeriodicFaults.Load() {
		t.Fatal("expected hasPeriodicFaults=true while otel_quarantine periodic fault remains active")
	}

	srv.SetPeriodicFaults(ctx, "otel_quarantine", 0, 0)
	if srv.hasPeriodicFaults.Load() {
		t.Fatal("expected hasPeriodicFaults=false once all periodic faults are cleared")
	}
	if got := srv.PeriodicThrottlesInjected(""); got != 0 {
		t.Fatalf("PeriodicThrottlesInjected(\"\") after clearing both tables = %d, want 0", got)
	}

	// 4. Exercise lazy batchKey computation in popMatchingFaultLocked (when hasPeriodicFaults
	// flipped between Load() and s.mu.Lock()) and context expiry resetting hasPeriodicFaults.
	expCtx, expCancel := context.WithCancel(ctx)
	srv.SetPeriodicFaults(expCtx, "", 1, 0)
	lazyRows := [][]byte{mustLogRow(99)}
	srv.mu.Lock()
	f1 := srv.popMatchingFaultLocked("otel_logs", [32]byte{}, false, lazyRows, [3]protowire.Number{})
	f2 := srv.popMatchingFaultLocked("otel_logs", [32]byte{}, false, lazyRows, [3]protowire.Number{})
	srv.mu.Unlock()
	if f1.Mode != FaultResourceExhausted {
		t.Fatalf("lazy first attempt fault = %v, want FaultResourceExhausted", f1.Mode)
	}
	if f2.Mode != FaultNone {
		t.Fatalf("lazy retry fault = %v, want FaultNone", f2.Mode)
	}
	if got := srv.PeriodicThrottlesInjected("otel_logs"); got != 1 {
		t.Fatalf("PeriodicThrottlesInjected(otel_logs) after lazy throttle = %d, want 1", got)
	}

	srv.ResetRows()
	if got := srv.PeriodicThrottlesInjected(""); got != 0 {
		t.Fatalf("PeriodicThrottlesInjected(\"\") after ResetRows = %d, want 0", got)
	}

	expCancel()
	if mustAppend(logStream, mustLogRow(3)) {
		t.Fatal("unexpected throttle from canceled periodic fault context")
	}
	if srv.hasPeriodicFaults.Load() {
		t.Fatal("expected expired periodic fault context to reset hasPeriodicFaults=false")
	}

	// 5. Concurrent appends while SetPeriodicFaults toggles on and off until
	// all appends complete, guaranteeing concurrent overlap under -race.
	const wantAppendIters = 20
	var (
		appendIters          atomic.Int32
		toggleIters          atomic.Int64
		togglesDuringAppends atomic.Int64
		stoppedByAppendsDone atomic.Bool
	)
	workCtx, cancelWork := context.WithCancel(ctx)
	togglingStarted := make(chan struct{})
	toggleObservedAppend := make(chan struct{})
	appendsDone := make(chan struct{})
	toggleDone := make(chan struct{})
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	workersDrained := false
	defer func() {
		cancelWork()
		if !workersDrained {
			drainBQFakeWaitGroup(t, &wg, bqfakeFaultsWaitTimeout, "concurrent periodic fault workers")
		}
	}()
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(appendsDone)
		select {
		case <-togglingStarted:
		case <-workCtx.Done():
			return
		}
		for i := range wantAppendIters {
			if workCtx.Err() != nil {
				return
			}
			if i == wantAppendIters-1 {
				select {
				case <-toggleObservedAppend:
				case <-toggleDone:
				case <-workCtx.Done():
					return
				}
			}
			row, encErr := makeLogRow(100 + i)
			if encErr != nil {
				errCh <- fmt.Errorf("Encode concurrent log row %d: %w", i, encErr)
				return
			}
			if _, aErr := appendRetryThrottle(workCtx, logStream, row); aErr != nil {
				if ctx.Err() == nil && workCtx.Err() != nil {
					return
				}
				errCh <- fmt.Errorf("concurrent append %d: %w", i, aErr)
				return
			}
			appendIters.Add(1)
		}
	}()
	go func() {
		defer wg.Done()
		defer close(toggleDone)
		defer srv.SetPeriodicFaults(ctx, "otel_logs", 0, 0)
		observed := false
		for i := int64(0); ; i++ {
			if workCtx.Err() != nil {
				return
			}
			appendsStarted := appendIters.Load() > 0
			if i%2 == 0 {
				srv.SetPeriodicFaults(workCtx, "otel_logs", 2, 0)
			} else {
				srv.SetPeriodicFaults(workCtx, "otel_logs", 0, 0)
			}
			toggleIters.Add(1)
			if i == 0 {
				close(togglingStarted)
			}
			if appendsStarted && i >= 1 {
				togglesDuringAppends.Add(1)
				if !observed {
					observed = true
					close(toggleObservedAppend)
				}
			}
			select {
			case <-appendsDone:
				stoppedByAppendsDone.Store(true)
				return
			case <-workCtx.Done():
				return
			default:
				runtime.Gosched()
			}
		}
	}()
	awaitBQFakeWaitGroup(t, &wg, bqfakeFaultsWaitTimeout, "concurrent periodic fault workers")
	workersDrained = true
	cancelWork()
	close(errCh)
	for workerErr := range errCh {
		t.Error(workerErr)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("parent test context expired before/during phase 5: %v", err)
	}
	if got := appendIters.Load(); got != wantAppendIters {
		t.Fatalf("concurrent append worker completed %d iterations, want %d", got, wantAppendIters)
	}
	if got := toggleIters.Load(); got < 2 {
		t.Fatalf("concurrent toggle worker completed %d iterations, want >= 2", got)
	}
	if got := togglesDuringAppends.Load(); got == 0 {
		t.Fatal("expected SetPeriodicFaults toggling to remain active after appends began")
	}
	if !stoppedByAppendsDone.Load() {
		t.Fatal("expected SetPeriodicFaults toggling to continue until all appends finished")
	}
	if srv.hasPeriodicFaults.Load() {
		t.Fatal("expected hasPeriodicFaults=false after concurrent toggle loop")
	}
}

func TestServerFaultCommitThenStreamClosed(t *testing.T) {
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// Use an optional-field writer descriptor so both valid rows and rows missing
	// REQUIRED columns can be encoded client-side and validated by bqfake.
	optSchema := &storagepb.TableSchema{
		Fields: func() []*storagepb.TableFieldSchema {
			orig := schema.LogsTableSchema().GetFields()
			out := make([]*storagepb.TableFieldSchema, len(orig))
			for i, f := range orig {
				cp := proto.Clone(f).(*storagepb.TableFieldSchema)
				if cp.GetMode() == storagepb.TableFieldSchema_REQUIRED {
					cp.Mode = storagepb.TableFieldSchema_NULLABLE
				}
				out[i] = cp
			}
			return out
		}(),
	}
	logEnc, err := protoenc.New(optSchema)
	if err != nil {
		t.Fatalf("protoenc.New(optSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_logs): %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	appendReconnect := func(st *managedwriter.ManagedStream, batch [][]byte) (*managedwriter.AppendResult, error) {
		res, appendErr := st.AppendRows(ctx, batch)
		if errors.Is(appendErr, io.EOF) {
			res, appendErr = st.AppendRows(ctx, batch)
		}
		return res, appendErr
	}

	ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	row, err := logEnc.Encode(transform.Row{
		"timestamp":               ts.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          ts.UnixNano(),
		"observed_time_unix_nano": ts.UnixNano(),
		"receive_time":            ts.UnixMicro(),
		"receive_time_unix_nano":  ts.UnixNano(),
		"log_name":                "projects/test-project/logs/commit-then-abort-1",
		"insert_id":               "commit-then-abort-1",
	})
	if err != nil {
		t.Fatalf("Encode(row): %v", err)
	}

	// 1. FaultCommitThenStreamClosed commits the row and aborts the stream before sending an ack.
	srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
	res1, err := stream.AppendRows(ctx, [][]byte{row})
	if err != nil {
		t.Fatalf("AppendRows #1: %v", err)
	}
	_, getErr1 := res1.GetResult(ctx)
	if status.Code(getErr1) != codes.Aborted {
		t.Fatalf("GetResult #1 status = %v (err=%v), want Aborted", status.Code(getErr1), getErr1)
	}

	// Verify row and counters are already committed BEFORE retry.
	wantRowBytes := int64(len(row))
	if got := srv.RowCount("otel_logs"); got != 1 {
		t.Fatalf("RowCount(otel_logs) before retry = %d, want 1", got)
	}
	if got := srv.AckedRowsForTable("otel_logs"); got != 1 {
		t.Fatalf("AckedRowsForTable(otel_logs) before retry = %d, want 1", got)
	}
	if got := srv.AckedBytesForTable("otel_logs"); got != wantRowBytes {
		t.Fatalf("AckedBytesForTable(otel_logs) before retry = %d, want %d", got, wantRowBytes)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 1 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) before retry = %d, want 1", got)
	}
	if got := srv.UniqueAckedBytesForTable("otel_logs"); got != wantRowBytes {
		t.Fatalf("UniqueAckedBytesForTable(otel_logs) before retry = %d, want %d", got, wantRowBytes)
	}

	// 2. Retry the same row on the managed stream -> reconnects cleanly, total acked doubles while unique stays 1.
	resRetry, err := appendReconnect(stream, [][]byte{row})
	if err != nil {
		t.Fatalf("AppendRows retry: %v", err)
	}
	if _, getErr := resRetry.GetResult(ctx); getErr != nil {
		t.Fatalf("GetResult retry: %v", getErr)
	}
	if got := srv.RowCount("otel_logs"); got != 2 {
		t.Fatalf("RowCount(otel_logs) after retry = %d, want 2", got)
	}
	if got := srv.AckedRowsForTable("otel_logs"); got != 2 {
		t.Fatalf("AckedRowsForTable(otel_logs) after retry = %d, want 2", got)
	}
	if got := srv.AckedBytesForTable("otel_logs"); got != 2*wantRowBytes {
		t.Fatalf("AckedBytesForTable(otel_logs) after retry = %d, want %d", got, 2*wantRowBytes)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 1 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) after retry = %d, want 1", got)
	}
	if got := srv.UniqueAckedBytesForTable("otel_logs"); got != wantRowBytes {
		t.Fatalf("UniqueAckedBytesForTable(otel_logs) after retry = %d, want %d", got, wantRowBytes)
	}

	// 3. Custom Message on FaultCommitThenStreamClosed is surfaced in the Aborted error.
	row2, err := logEnc.Encode(transform.Row{
		"timestamp":               ts.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          ts.UnixNano(),
		"observed_time_unix_nano": ts.UnixNano(),
		"receive_time":            ts.UnixMicro(),
		"receive_time_unix_nano":  ts.UnixNano(),
		"log_name":                "projects/test-project/logs/commit-then-abort-custom-msg",
		"insert_id":               "commit-then-abort-2",
	})
	if err != nil {
		t.Fatalf("Encode(row2): %v", err)
	}
	const customMsg = "simulated post-commit transport teardown"
	srv.EnqueueFault(Fault{
		Mode:    FaultCommitThenStreamClosed,
		Table:   "otel_logs",
		Message: customMsg,
	})
	resCustom, err := appendReconnect(stream, [][]byte{row2})
	if err != nil {
		t.Fatalf("AppendRows custom msg: %v", err)
	}
	_, customErr := resCustom.GetResult(ctx)
	if status.Code(customErr) != codes.Aborted || !strings.Contains(customErr.Error(), customMsg) {
		t.Fatalf("GetResult custom msg = %v (code=%v), want Aborted containing %q",
			customErr, status.Code(customErr), customMsg)
	}
	if got := srv.RowCount("otel_logs"); got != 3 {
		t.Fatalf("RowCount(otel_logs) after custom-msg commit = %d, want 3", got)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 2 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) after custom-msg commit = %d, want 2", got)
	}

	// 4. Invalid row (missing REQUIRED fields) with FaultCommitThenStreamClosed queued returns
	// InvalidArgument with RowErrors and commits 0 extra rows.
	rowsBeforeInvalid := srv.RowCount("otel_logs")
	ackedRowsBeforeInvalid := srv.AckedRowsForTable("otel_logs")
	ackedBytesBeforeInvalid := srv.AckedBytesForTable("otel_logs")
	uniqueRowsBeforeInvalid := srv.UniqueAckedRowsForTable("otel_logs")

	invalidRow, err := logEnc.Encode(transform.Row{
		"log_name": "projects/test-project/logs/missing-required-fields",
	})
	if err != nil {
		t.Fatalf("Encode(invalidRow): %v", err)
	}
	srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
	resInvalid, err := appendReconnect(stream, [][]byte{invalidRow})
	if err != nil {
		t.Fatalf("AppendRows invalidRow: %v", err)
	}
	fullInvalid, invalidErr := resInvalid.FullResponse(ctx)
	if status.Code(invalidErr) != codes.InvalidArgument || len(fullInvalid.GetRowErrors()) != 1 {
		t.Fatalf("FullResponse(invalidRow) = (rowErrs=%v, err=%v), want InvalidArgument with 1 RowError",
			fullInvalid.GetRowErrors(), invalidErr)
	}
	if srv.RowCount("otel_logs") != rowsBeforeInvalid ||
		srv.AckedRowsForTable("otel_logs") != ackedRowsBeforeInvalid ||
		srv.AckedBytesForTable("otel_logs") != ackedBytesBeforeInvalid ||
		srv.UniqueAckedRowsForTable("otel_logs") != uniqueRowsBeforeInvalid {
		t.Fatalf("expected 0 extra rows committed for invalid row, got rows=%d acked=%d bytes=%d unique=%d",
			srv.RowCount("otel_logs"), srv.AckedRowsForTable("otel_logs"),
			srv.AckedBytesForTable("otel_logs"), srv.UniqueAckedRowsForTable("otel_logs"))
	}

	// Also verify bad writer schema with FaultCommitThenStreamClosed queued returns InvalidArgument and commits 0 extra rows.
	badSchema := &storagepb.TableSchema{
		Fields: append(slices.Clone(optSchema.GetFields()), &storagepb.TableFieldSchema{
			Name: "unknown_extra_column",
			Type: storagepb.TableFieldSchema_STRING,
			Mode: storagepb.TableFieldSchema_NULLABLE,
		}),
	}
	badEnc, err := protoenc.New(badSchema)
	if err != nil {
		t.Fatalf("protoenc.New(badSchema): %v", err)
	}
	badStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(badEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(badSchema): %v", err)
	}
	t.Cleanup(func() { _ = badStream.Close() })

	srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
	resBadSchema, err := badStream.AppendRows(ctx, [][]byte{row})
	if err != nil {
		t.Fatalf("AppendRows(badSchema): %v", err)
	}
	if _, badSchemaErr := resBadSchema.GetResult(ctx); status.Code(badSchemaErr) != codes.InvalidArgument {
		t.Fatalf("GetResult(badSchema) status = %v (err=%v), want InvalidArgument", status.Code(badSchemaErr), badSchemaErr)
	}
	if srv.RowCount("otel_logs") != rowsBeforeInvalid || srv.AckedRowsForTable("otel_logs") != ackedRowsBeforeInvalid {
		t.Fatalf("expected 0 extra rows committed for bad schema, got rows=%d acked=%d",
			srv.RowCount("otel_logs"), srv.AckedRowsForTable("otel_logs"))
	}
}

func TestServerThrottlesAndDelayedAcksInjectedForTable(t *testing.T) {
	srv := NewServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(QuarantineTableSchema): %v", err)
	}

	logStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_logs): %v", err)
	}
	t.Cleanup(func() { _ = logStream.Close() })

	qStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_quarantine"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(qEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_quarantine): %v", err)
	}
	t.Cleanup(func() { _ = qStream.Close() })

	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	mustLogRow := func(seq int) []byte {
		t.Helper()
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               baseTS.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          baseTS.UnixNano(),
			"observed_time_unix_nano": baseTS.UnixNano(),
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"log_name":                "projects/test-project/logs/counter-" + strconv.Itoa(seq),
		})
		if encErr != nil {
			t.Fatalf("Encode log row %d: %v", seq, encErr)
		}
		return b
	}
	mustQuarRow := func(seq int) []byte {
		t.Helper()
		b, encErr := qEnc.Encode(transform.Row{
			"ingest_time":   int64(1),
			"signal":        schema.SignalLogs,
			"error_code":    "INVALID_UTF8",
			"error_message": "quar-" + strconv.Itoa(seq),
		})
		if encErr != nil {
			t.Fatalf("Encode quarantine row %d: %v", seq, encErr)
		}
		return b
	}
	appendRetryThrottle := func(st *managedwriter.ManagedStream, row []byte) int {
		t.Helper()
		throttles := 0
		for attempt := range 5 {
			res, aErr := st.AppendRows(ctx, [][]byte{row})
			if aErr != nil {
				t.Fatalf("AppendRows attempt %d: %v", attempt+1, aErr)
			}
			_, gErr := res.GetResult(ctx)
			if gErr == nil {
				return throttles
			}
			if status.Code(gErr) == codes.ResourceExhausted && attempt < 4 {
				throttles++
				continue
			}
			t.Fatalf("GetResult attempt %d: %v", attempt+1, gErr)
		}
		return throttles
	}

	// Initial counters are all 0.
	if srv.ThrottlesInjectedForTable("") != 0 || srv.DelayedAcksInjectedForTable("") != 0 ||
		srv.ThrottlesInjectedForTable("otel_spans") != 0 || srv.DelayedAcksInjectedForTable("otel_spans") != 0 {
		t.Fatal("expected initial throttle and delayed-ack counters to be 0")
	}

	// 1. One-shot EnqueueFault(FaultResourceExhausted) on otel_logs (2x) and otel_quarantine (1x).
	srv.EnqueueFault(
		Fault{Mode: FaultResourceExhausted, Table: "otel_logs"},
		Fault{Mode: FaultResourceExhausted, Table: "otel_logs"},
		Fault{Mode: FaultResourceExhausted, Table: "otel_quarantine"},
	)
	if got := appendRetryThrottle(logStream, mustLogRow(1)); got != 2 {
		t.Fatalf("otel_logs one-shot throttles observed = %d, want 2", got)
	}
	if got := appendRetryThrottle(qStream, mustQuarRow(1)); got != 1 {
		t.Fatalf("otel_quarantine one-shot throttles observed = %d, want 1", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_logs"); got != 2 {
		t.Fatalf("ThrottlesInjectedForTable(otel_logs) = %d, want 2", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_quarantine"); got != 1 {
		t.Fatalf("ThrottlesInjectedForTable(otel_quarantine) = %d, want 1", got)
	}
	if got := srv.ThrottlesInjectedForTable(""); got != 3 {
		t.Fatalf("ThrottlesInjectedForTable(\"\") = %d, want 3", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_spans"); got != 0 {
		t.Fatalf("ThrottlesInjectedForTable(otel_spans) = %d, want 0", got)
	}
	if got := srv.PeriodicThrottlesInjected(""); got != 0 {
		t.Fatalf("PeriodicThrottlesInjected(\"\") after one-shot faults = %d, want 0", got)
	}

	// 2. One-shot EnqueueFault(FaultDelayedAck): Delay == 0 and canceled fault.Ctx must NOT increment;
	// Delay > 0 increments per-table and "" aggregate.
	canceledCtx, cancelImmediate := context.WithCancel(ctx)
	cancelImmediate()
	srv.EnqueueFault(
		Fault{Mode: FaultDelayedAck, Table: "otel_logs", Delay: 0},
		Fault{Mode: FaultDelayedAck, Table: "otel_logs", Delay: 5 * time.Millisecond, Ctx: canceledCtx},
		Fault{Mode: FaultDelayedAck, Table: "otel_logs", Delay: 5 * time.Millisecond},
		Fault{Mode: FaultDelayedAck, Table: "otel_quarantine", Delay: 5 * time.Millisecond},
	)
	// First log append consumes Delay == 0 -> counter stays 0.
	appendRetryThrottle(logStream, mustLogRow(2))
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != 0 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_logs) after Delay==0 fault = %d, want 0", got)
	}
	// Second log append skips canceledCtx fault and consumes the 5ms Delay > 0 fault -> counter becomes 1.
	appendRetryThrottle(logStream, mustLogRow(3))
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != 1 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_logs) after active Delay>0 fault = %d, want 1", got)
	}
	// Quarantine append consumes its 5ms Delay > 0 fault -> counter becomes 1.
	appendRetryThrottle(qStream, mustQuarRow(2))
	if got := srv.DelayedAcksInjectedForTable("otel_quarantine"); got != 1 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_quarantine) = %d, want 1", got)
	}
	if got := srv.DelayedAcksInjectedForTable(""); got != 2 {
		t.Fatalf("DelayedAcksInjectedForTable(\"\") = %d, want 2", got)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_spans"); got != 0 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_spans) = %d, want 0", got)
	}

	// 3. Periodic SetPeriodicFaults with both throttling and ackDelay > 0 on otel_logs and otel_quarantine.
	srv.SetPeriodicFaults(ctx, "otel_logs", 1, 5*time.Millisecond)
	srv.SetPeriodicFaults(ctx, "otel_quarantine", 2, 5*time.Millisecond)

	// otel_logs logicalSeq=1: throttles on attempt 1 (+1 periodic & cumulative throttle) and delays 5ms on retry (+1 delayed ack).
	if got := appendRetryThrottle(logStream, mustLogRow(4)); got != 1 {
		t.Fatalf("otel_logs periodic throttles observed = %d, want 1", got)
	}
	// otel_quarantine logicalSeq=1: not throttled (1%2 != 0), delays 5ms (+1 delayed ack).
	if got := appendRetryThrottle(qStream, mustQuarRow(3)); got != 0 {
		t.Fatalf("otel_quarantine logicalSeq=1 throttles observed = %d, want 0", got)
	}
	// otel_quarantine logicalSeq=2: throttled on attempt 1 (+1 periodic & cumulative throttle), retry has no delay.
	if got := appendRetryThrottle(qStream, mustQuarRow(4)); got != 1 {
		t.Fatalf("otel_quarantine logicalSeq=2 throttles observed = %d, want 1", got)
	}

	if got := srv.PeriodicThrottlesInjected("otel_logs"); got != 1 {
		t.Fatalf("PeriodicThrottlesInjected(otel_logs) = %d, want 1", got)
	}
	if got := srv.PeriodicThrottlesInjected("otel_quarantine"); got != 1 {
		t.Fatalf("PeriodicThrottlesInjected(otel_quarantine) = %d, want 1", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_logs"); got != 3 {
		t.Fatalf("ThrottlesInjectedForTable(otel_logs) = %d, want 3 (2 one-shot + 1 periodic)", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_quarantine"); got != 2 {
		t.Fatalf("ThrottlesInjectedForTable(otel_quarantine) = %d, want 2 (1 one-shot + 1 periodic)", got)
	}
	if got := srv.ThrottlesInjectedForTable(""); got != 5 {
		t.Fatalf("ThrottlesInjectedForTable(\"\") = %d, want 5", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_spans"); got != 0 {
		t.Fatalf("ThrottlesInjectedForTable(otel_spans) = %d, want 0", got)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != 2 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_logs) = %d, want 2 (1 one-shot + 1 periodic)", got)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_quarantine"); got != 2 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_quarantine) = %d, want 2 (1 one-shot + 1 periodic)", got)
	}
	if got := srv.DelayedAcksInjectedForTable(""); got != 4 {
		t.Fatalf("DelayedAcksInjectedForTable(\"\") = %d, want 4", got)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_spans"); got != 0 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_spans) = %d, want 0", got)
	}

	// 4. SetPeriodicFaults(..., 0, 0) clears PeriodicThrottlesInjected without clearing cumulative
	// ThrottlesInjectedForTable or DelayedAcksInjectedForTable.
	srv.SetPeriodicFaults(ctx, "otel_logs", 0, 0)
	if got := srv.PeriodicThrottlesInjected("otel_logs"); got != 0 {
		t.Fatalf("PeriodicThrottlesInjected(otel_logs) after SetPeriodicFaults(0,0) = %d, want 0", got)
	}
	if got := srv.ThrottlesInjectedForTable("otel_logs"); got != 3 {
		t.Fatalf("ThrottlesInjectedForTable(otel_logs) after SetPeriodicFaults(0,0) = %d, want 3", got)
	}
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != 2 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_logs) after SetPeriodicFaults(0,0) = %d, want 2", got)
	}
	if got := srv.ThrottlesInjectedForTable(""); got != 5 {
		t.Fatalf("ThrottlesInjectedForTable(\"\") after SetPeriodicFaults(0,0) = %d, want 5", got)
	}
	if got := srv.DelayedAcksInjectedForTable(""); got != 4 {
		t.Fatalf("DelayedAcksInjectedForTable(\"\") after SetPeriodicFaults(0,0) = %d, want 4", got)
	}
	srv.SetPeriodicFaults(ctx, "otel_quarantine", 0, 0)

	// 5. ResetRows() resets ThrottlesInjectedForTable and DelayedAcksInjectedForTable back to 0.
	srv.ResetRows()
	for _, tbl := range []string{"", "otel_logs", "otel_quarantine", "otel_spans"} {
		if got := srv.ThrottlesInjectedForTable(tbl); got != 0 {
			t.Fatalf("ThrottlesInjectedForTable(%q) after ResetRows = %d, want 0", tbl, got)
		}
		if got := srv.DelayedAcksInjectedForTable(tbl); got != 0 {
			t.Fatalf("DelayedAcksInjectedForTable(%q) after ResetRows = %d, want 0", tbl, got)
		}
	}
}

func TestServerSetPeriodicFaultsWildcardIsolatesPendingRetriesByTable(t *testing.T) {
	srv := NewServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	if err := srv.SeedTable("test-project", "otel", "custom_logs", schema.LogsTableSchema()); err != nil {
		t.Fatalf("SeedTable(custom_logs): %v", err)
	}

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}

	logsStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_logs): %v", err)
	}
	t.Cleanup(func() { _ = logsStream.Close() })

	customStream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/custom_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(custom_logs): %v", err)
	}
	t.Cleanup(func() { _ = customStream.Close() })

	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	encodeLog := func(logName string) []byte {
		t.Helper()
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               baseTS.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          baseTS.UnixNano(),
			"observed_time_unix_nano": baseTS.UnixNano(),
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"log_name":                logName,
		})
		if encErr != nil {
			t.Fatalf("Encode(%q): %v", logName, encErr)
		}
		return b
	}
	appendOnce := func(st *managedwriter.ManagedStream, row []byte) error {
		t.Helper()
		res, aErr := st.AppendRows(ctx, [][]byte{row})
		if aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		}
		_, gErr := res.GetResult(ctx)
		return gErr
	}

	srv.SetPeriodicFaults(ctx, "", 2, 50*time.Millisecond)

	// 1. Send 5 warmup distinct rows on otel_logs, retrying throttled seq 2 and seq 4 so logicalSeq reaches 5.
	for seq := 1; seq <= 5; seq++ {
		row := encodeLog("projects/test-project/logs/warmup-" + strconv.Itoa(seq))
		gErr := appendOnce(logsStream, row)
		if seq%2 == 0 {
			if status.Code(gErr) != codes.ResourceExhausted {
				t.Fatalf("warmup seq %d status = %v (err=%v), want ResourceExhausted", seq, status.Code(gErr), gErr)
			}
			if retryErr := appendOnce(logsStream, row); retryErr != nil {
				t.Fatalf("warmup seq %d retry: %v", seq, retryErr)
			}
		} else if gErr != nil {
			t.Fatalf("warmup seq %d: %v", seq, gErr)
		}
	}

	// 2. Send sharedRow to otel_logs -> hits logicalSeq=6 (6%2==0 && 6%3==0), fails with ResourceExhausted,
	// queuing pendingRetryKey{table: "otel_logs", batchHash: H} = 50ms.
	sharedRow := encodeLog("projects/test-project/logs/rowX")
	if gErr := appendOnce(logsStream, sharedRow); status.Code(gErr) != codes.ResourceExhausted {
		t.Fatalf("sharedRow initial append on otel_logs = %v (code=%v), want ResourceExhausted", gErr, status.Code(gErr))
	}

	// 3. Snapshot counters before sending sharedRow to custom_logs.
	delayedCustomBefore := srv.DelayedAcksInjectedForTable("custom_logs")
	throttlesCustomBefore := srv.ThrottlesInjectedForTable("custom_logs")
	delayedLogsBefore := srv.DelayedAcksInjectedForTable("otel_logs")

	// 4. Send the exact same serialized sharedRow bytes to custom_logs -> hits logicalSeq=7,
	// succeeds cleanly without stealing otel_logs's pending retry.
	if gErr := appendOnce(customStream, sharedRow); gErr != nil {
		t.Fatalf("sharedRow append on custom_logs: %v", gErr)
	}
	if got := srv.DelayedAcksInjectedForTable("custom_logs"); got != delayedCustomBefore {
		t.Fatalf("DelayedAcksInjectedForTable(custom_logs) = %d, want %d", got, delayedCustomBefore)
	}
	if got := srv.ThrottlesInjectedForTable("custom_logs"); got != throttlesCustomBefore {
		t.Fatalf("ThrottlesInjectedForTable(custom_logs) = %d, want %d", got, throttlesCustomBefore)
	}

	// 5. Retry sharedRow on otel_logs -> matches pendingRetryKey{table: "otel_logs", batchHash: H},
	// succeeds with delayed ack without advancing logicalSeq or re-throttling.
	retryStart := time.Now()
	if gErr := appendOnce(logsStream, sharedRow); gErr != nil {
		t.Fatalf("sharedRow retry on otel_logs: %v", gErr)
	}
	dur := time.Since(retryStart)
	if got := srv.DelayedAcksInjectedForTable("otel_logs"); got != delayedLogsBefore+1 {
		t.Fatalf("DelayedAcksInjectedForTable(otel_logs) = %d, want %d", got, delayedLogsBefore+1)
	}
	if dur < 40*time.Millisecond {
		t.Fatalf("sharedRow retry duration = %s, want >= 40ms", dur)
	}

	// 6. Send one more distinct row to otel_logs -> hits logicalSeq=8 (8%2==0), fails with ResourceExhausted,
	// proving the retry did not consume logicalSeq=8; retry succeeds.
	rowAfter := encodeLog("projects/test-project/logs/after-retry")
	if gErr := appendOnce(logsStream, rowAfter); status.Code(gErr) != codes.ResourceExhausted {
		t.Fatalf("rowAfter initial append on otel_logs = %v (code=%v), want ResourceExhausted", gErr, status.Code(gErr))
	}
	if gErr := appendOnce(logsStream, rowAfter); gErr != nil {
		t.Fatalf("rowAfter retry on otel_logs: %v", gErr)
	}

	if got := srv.RowCount("otel_logs"); got != 7 {
		t.Fatalf("RowCount(otel_logs) = %d, want 7", got)
	}
	if got := srv.RowCount("custom_logs"); got != 1 {
		t.Fatalf("RowCount(custom_logs) = %d, want 1", got)
	}
}

func TestServerUniqueAckedRowsCapPreventsUnboundedGrowth(t *testing.T) {
	srv := NewServer(t)
	srv.SetMaxUniqueAckedRows(3)
	srv.SetTrackUniqueAcked(true)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_logs): %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	encodeLog := func(seq int) []byte {
		t.Helper()
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               baseTS.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          baseTS.UnixNano(),
			"observed_time_unix_nano": baseTS.UnixNano(),
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"log_name":                "projects/test-project/logs/cap-" + strconv.Itoa(seq),
			"insert_id":               "cap-" + strconv.Itoa(seq),
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", seq, encErr)
		}
		return b
	}
	mustAppend := func(rows ...[]byte) {
		t.Helper()
		res, aErr := stream.AppendRows(ctx, rows)
		if aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		}
		if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult: %v", gErr)
		}
	}

	row1 := encodeLog(1)
	row2 := encodeLog(2)
	row3 := encodeLog(3)
	row4 := encodeLog(4)

	// Send 3 distinct rows up to the cap -> not saturated.
	mustAppend(row1, row2, row3)
	if got := srv.UniqueAckedRows(); got != 3 {
		t.Fatalf("UniqueAckedRows() = %d, want 3", got)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 3 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) = %d, want 3", got)
	}
	if srv.UniqueAckedSaturated() || srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatalf("unexpected saturation at exact cap: global=%v table=%v",
			srv.UniqueAckedSaturated(), srv.UniqueAckedSaturatedForTable("otel_logs"))
	}

	// Resend row 1 (already seen) -> must not trigger saturation.
	mustAppend(row1)
	if got := srv.AckedRowsForTable("otel_logs"); got != 4 {
		t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 4", got)
	}
	if got := srv.UniqueAckedRows(); got != 3 {
		t.Fatalf("UniqueAckedRows() after duplicate = %d, want 3", got)
	}
	if srv.UniqueAckedSaturated() || srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatalf("duplicate row must not trigger saturation: global=%v table=%v",
			srv.UniqueAckedSaturated(), srv.UniqueAckedSaturatedForTable("otel_logs"))
	}

	// Send a 4th distinct row -> saturates without growing unique counts past 3.
	mustAppend(row4)
	if got := srv.AckedRowsForTable("otel_logs"); got != 5 {
		t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 5", got)
	}
	if got := srv.UniqueAckedRows(); got != 3 {
		t.Fatalf("UniqueAckedRows() after saturation = %d, want 3", got)
	}
	if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 3 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) after saturation = %d, want 3", got)
	}
	if !srv.UniqueAckedSaturated() {
		t.Fatal("UniqueAckedSaturated() = false, want true")
	}
	if !srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatal("UniqueAckedSaturatedForTable(otel_logs) = false, want true")
	}
	if !srv.UniqueAckedSaturatedForTable("") {
		t.Fatal("UniqueAckedSaturatedForTable(\"\") = false, want true")
	}
	if srv.UniqueAckedSaturatedForTable("otel_quarantine") {
		t.Fatal("UniqueAckedSaturatedForTable(otel_quarantine) = true, want false")
	}

	// ResetRows clears saturation and unique counts while keeping maxUniqueAckedRows=3.
	srv.ResetRows()
	if srv.UniqueAckedSaturated() || srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatalf("expected ResetRows to clear saturation, got global=%v table=%v",
			srv.UniqueAckedSaturated(), srv.UniqueAckedSaturatedForTable("otel_logs"))
	}
	if srv.UniqueAckedRows() != 0 || srv.UniqueAckedRowsForTable("otel_logs") != 0 {
		t.Fatalf("expected ResetRows to clear unique counts, got global=%d table=%d",
			srv.UniqueAckedRows(), srv.UniqueAckedRowsForTable("otel_logs"))
	}

	// Saturate again, then verify SetTrackUniqueAcked(true) clears saturation back to false.
	mustAppend(row1, row2, row3, row4)
	if !srv.UniqueAckedSaturated() || !srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatalf("expected saturation after re-sending 4 distinct rows under cap=3, got global=%v table=%v",
			srv.UniqueAckedSaturated(), srv.UniqueAckedSaturatedForTable("otel_logs"))
	}
	srv.SetTrackUniqueAcked(true)
	if srv.UniqueAckedSaturated() || srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatalf("expected SetTrackUniqueAcked(true) to clear saturation, got global=%v table=%v",
			srv.UniqueAckedSaturated(), srv.UniqueAckedSaturatedForTable("otel_logs"))
	}

	// SetMaxUniqueAckedRows(0) restores DefaultMaxUniqueAckedRows.
	srv.SetMaxUniqueAckedRows(0)
	mustAppend(row1, row2, row3, row4)
	if got := srv.UniqueAckedRows(); got != 4 {
		t.Fatalf("UniqueAckedRows() with default cap = %d, want 4", got)
	}
	if srv.UniqueAckedSaturated() || srv.UniqueAckedSaturatedForTable("otel_logs") {
		t.Fatalf("unexpected saturation with DefaultMaxUniqueAckedRows: global=%v table=%v",
			srv.UniqueAckedSaturated(), srv.UniqueAckedSaturatedForTable("otel_logs"))
	}
}

func TestUniqueAckedSaturationCallbackAndLimit(t *testing.T) {
	srv := NewServer(t)
	if got := srv.MaxUniqueAckedRows(); got != DefaultMaxUniqueAckedRows {
		t.Fatalf("default MaxUniqueAckedRows() = %d, want %d", got, DefaultMaxUniqueAckedRows)
	}
	srv.SetMaxUniqueAckedRows(2)
	if got := srv.MaxUniqueAckedRows(); got != 2 {
		t.Fatalf("MaxUniqueAckedRows() after SetMaxUniqueAckedRows(2) = %d, want 2", got)
	}
	srv.SetMaxUniqueAckedRows(0)
	if got := srv.MaxUniqueAckedRows(); got != DefaultMaxUniqueAckedRows {
		t.Fatalf("MaxUniqueAckedRows() after SetMaxUniqueAckedRows(0) = %d, want %d", got, DefaultMaxUniqueAckedRows)
	}

	srv.SetTrackUniqueAcked(true)
	srv.SetMaxUniqueAckedRows(2)

	var (
		cbMu        sync.Mutex
		cbTables    []string
		cbSaturated bool
		cbMaxLimit  int
	)
	srv.SetOnUniqueAckedSaturated(func(tbl string) {
		sat := srv.UniqueAckedSaturatedForTable(tbl)
		lim := srv.MaxUniqueAckedRows()
		cbMu.Lock()
		cbTables = append(cbTables, tbl)
		cbSaturated = sat
		cbMaxLimit = lim
		cbMu.Unlock()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	stream, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(otel_logs): %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	encodeLog := func(seq int) []byte {
		t.Helper()
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               baseTS.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          baseTS.UnixNano(),
			"observed_time_unix_nano": baseTS.UnixNano(),
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"log_name":                "projects/test-project/logs/sat-cb-" + strconv.Itoa(seq),
			"insert_id":               "sat-cb-" + strconv.Itoa(seq),
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", seq, encErr)
		}
		return b
	}
	mustAppend := func(rows ...[]byte) {
		t.Helper()
		res, aErr := stream.AppendRows(ctx, rows)
		if aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		}
		if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult: %v", gErr)
		}
	}

	mustAppend(encodeLog(1), encodeLog(2), encodeLog(3), encodeLog(4))

	cbMu.Lock()
	gotTables := slices.Clone(cbTables)
	gotSat := cbSaturated
	gotLim := cbMaxLimit
	cbMu.Unlock()

	wantQualifiedLogs := CanonicalTableKey("test-project", "otel", "otel_logs")
	if !slices.Equal(gotTables, []string{wantQualifiedLogs}) {
		t.Fatalf("callback tables after first saturating batch = %v, want [%s]", gotTables, wantQualifiedLogs)
	}
	if !gotSat {
		t.Fatal("UniqueAckedSaturatedForTable(otel_logs) inside callback = false, want true")
	}
	if gotLim != 2 {
		t.Fatalf("MaxUniqueAckedRows() inside callback = %d, want 2", gotLim)
	}

	mustAppend(encodeLog(5), encodeLog(6))

	cbMu.Lock()
	gotTablesAfter := slices.Clone(cbTables)
	cbMu.Unlock()
	if !slices.Equal(gotTablesAfter, []string{wantQualifiedLogs}) {
		t.Fatalf("callback tables after subsequent batch = %v, want [%s] (must not fire a second time)", gotTablesAfter, wantQualifiedLogs)
	}
}

func TestServerPendingFaultsForTable(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)

	if got := srv.PendingFaultsForTable("otel_logs"); got != 0 {
		t.Fatalf("empty PendingFaultsForTable = %d, want 0", got)
	}

	expiredCtx, cancelExpired := context.WithCancel(context.Background())
	cancelExpired()

	srv.EnqueueFault(
		Fault{Mode: FaultPermissionDenied, Table: "otel_logs"},
		Fault{Mode: FaultInvalidArgument, Table: ""},
		Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_spans"},
		Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs", Ctx: expiredCtx},
		Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"},
		Fault{Mode: FaultResourceExhausted, Table: ""},
		Fault{Mode: FaultDelayedAck, Delay: time.Millisecond, Table: "otel_logs"},
	)

	if got := srv.PendingFaultsForTable("otel_logs"); got != 3 {
		t.Fatalf("PendingFaultsForTable(otel_logs) = %d, want 3 (exact + wildcard active retryable/delay faults)", got)
	}
	if got := srv.PendingFaultsForTable("otel_spans"); got != 2 {
		t.Fatalf("PendingFaultsForTable(otel_spans) = %d, want 2", got)
	}
	if got := srv.PendingFaultsForTable("otel_metrics"); got != 1 {
		t.Fatalf("PendingFaultsForTable(otel_metrics) = %d, want 1 (wildcard FaultResourceExhausted)", got)
	}
	if got := srv.PendingFaultsForTable(""); got != 4 {
		t.Fatalf("PendingFaultsForTable(\"\") = %d, want 4", got)
	}
}

func TestQualifiedTableKeyIsolationAcrossDatasets(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	client, err := managedwriter.NewClient(ctx, "proj-a", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}

	wrongKey := CanonicalTableKey("proj-a", "wrong_ds", "otel_logs")
	expectedKey := CanonicalTableKey("proj-a", "expected_ds", "otel_logs")

	stWrong, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable(wrongKey),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(wrongKey): %v", err)
	}
	t.Cleanup(func() { _ = stWrong.Close() })

	srv.EnqueueFault(Fault{Mode: FaultDelayedAck, Delay: time.Millisecond, Table: wrongKey})
	if got := srv.PendingFaultsForTable(expectedKey); got != 0 {
		t.Fatalf("PendingFaultsForTable(expectedKey) = %d, want 0", got)
	}
	if got := srv.PendingFaultsForTable(wrongKey); got != 1 {
		t.Fatalf("PendingFaultsForTable(wrongKey) = %d, want 1", got)
	}

	srv.BeginUniqueAckedPhase(expectedKey)
	srv.BeginUniqueAckedPhase(wrongKey)

	sub := NewSubmittedKeySet()
	tsNano := int64(generatedBaseUnixNano) + 1_000_000
	sub.RecordLog(tsNano, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, "iso-log-1", true)

	raw, err := logEnc.Encode(transform.Row{
		"timestamp":               tsNano / 1000,
		"timestamp_source":        "event",
		"time_unix_nano":          tsNano,
		"observed_time_unix_nano": tsNano,
		"receive_time":            int64(1),
		"receive_time_unix_nano":  int64(1000),
		"service_name":            "edge-ingress-gateway",
		"log_name":                "edge-ingress-gateway",
		"severity_number":         int64(9),
		"insert_id":               "iso-log-1",
	})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if res, aErr := stWrong.AppendRows(ctx, [][]byte{raw}); aErr != nil {
		t.Fatalf("AppendRows(wrongKey): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(wrongKey): %v", gErr)
	}

	// Rows committed to wrong_ds must NOT satisfy expected_ds reconciliation or counters.
	expSnap, expRec := srv.ReconcileAndSnapshotForTable(expectedKey, sub)
	if expSnap.AckedRows != 0 || expSnap.UniqueAckedRows != 0 {
		t.Fatalf("expectedKey snap = %+v, want 0 rows", expSnap)
	}
	if expRec.MatchedRows != 0 || expRec.MissingRows != 1 {
		t.Fatalf("expectedKey rec = %+v, want MatchedRows=0 MissingRows=1", expRec)
	}
	if srv.RowCount(expectedKey) != 0 || len(srv.Rows(expectedKey)) != 0 {
		t.Fatalf("expectedKey Rows=%d, want 0", srv.RowCount(expectedKey))
	}

	wrongSnap, wrongRec := srv.ReconcileAndSnapshotForTable(wrongKey, sub)
	if wrongSnap.AckedRows != 1 || wrongSnap.UniqueAckedRows != 1 || wrongRec.MatchedRows != 1 || wrongRec.MissingRows != 0 {
		t.Fatalf("wrongKey snap=%+v rec=%+v, want 1 row matched", wrongSnap, wrongRec)
	}
	if srv.RowCount(wrongKey) != 1 || srv.RowCount("otel_logs") != 1 {
		t.Fatalf("RowCount(wrongKey)=%d RowCount(bare)=%d, want 1, 1", srv.RowCount(wrongKey), srv.RowCount("otel_logs"))
	}
}

func TestServerObservedFaultCountersAndPerRowUncertainCommitCredits(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	cli, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	tableName := "projects/test-project/datasets/otel/tables/otel_logs"
	st, err := cli.NewManagedStream(
		ctx,
		managedwriter.WithDestinationTable(tableName),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mkLog := func(seq uint64, id string) ([]byte, int64) {
		tsNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		svc := generatedFrameworkServiceNames[seq%uint64(len(generatedFrameworkServiceNames))]
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               tsNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tsNano,
			"observed_time_unix_nano": tsNano,
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"service_name":            svc,
			"log_name":                svc,
			"severity_number":         int64(9),
			"insert_id":               id,
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", seq, encErr)
		}
		return b, tsNano
	}
	mkNullLog := func(offset time.Duration) ([]byte, int64) {
		tsNano := int64(generatedBaseUnixNano) + int64(offset)
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               tsNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tsNano,
			"observed_time_unix_nano": tsNano,
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"service_name":            "null-credit-svc",
			"log_name":                "null-credit-svc",
			"severity_number":         int64(9),
		})
		if encErr != nil {
			t.Fatalf("Encode null: %v", encErr)
		}
		return b, tsNano
	}

	// 1. Pre-commit retryable faults + delayed acks populate exact fault counters without uncertain credits.
	srv.BeginUniqueAckedPhase("otel_logs")
	srv.EnqueueFault(Fault{Mode: FaultResourceExhausted, Table: "otel_logs"})
	srv.EnqueueFault(Fault{Mode: FaultDelayedAck, Table: "otel_logs", Delay: 2 * time.Millisecond})
	row0, ts0 := mkLog(0, "id-0")
	row1, ts1 := mkLog(1, "id-1")
	row2, ts2 := mkLog(2, "id-2")
	sub1 := NewSubmittedKeySet()
	sub1.RecordLog(ts0, generatedFrameworkServiceNames[0], generatedFrameworkServiceNames[0], "", "", 9, "id-0", true)
	sub1.RecordLog(ts1, generatedFrameworkServiceNames[1], generatedFrameworkServiceNames[1], "", "", 9, "id-1", true)
	sub1.RecordLog(ts2, generatedFrameworkServiceNames[2], generatedFrameworkServiceNames[2], "", "", 9, "id-2", true)

	// Hit FaultResourceExhausted manually first (1 fault, 2 rows).
	rThrottle, err := st.AppendRows(ctx, [][]byte{row0, row1})
	if err != nil {
		t.Fatalf("AppendRows(throttle): %v", err)
	}
	if _, rErr := rThrottle.GetResult(ctx); rErr == nil {
		t.Fatal("expected ResourceExhausted error, got nil")
	}
	// Hit FaultDelayedAck and clean commit.
	rDelay, err := st.AppendRows(ctx, [][]byte{row0, row1})
	if err != nil {
		t.Fatalf("AppendRows(delay): %v", err)
	}
	if _, dErr := rDelay.GetResult(ctx); dErr != nil {
		t.Fatalf("GetResult(delay): %v", dErr)
	}
	rClean, err := st.AppendRows(ctx, [][]byte{row2})
	if err != nil {
		t.Fatalf("AppendRows(clean): %v", err)
	}
	if _, cErr := rClean.GetResult(ctx); cErr != nil {
		t.Fatalf("GetResult(clean): %v", cErr)
	}

	snap1, rec1 := srv.ReconcileAndSnapshotForTable("otel_logs", sub1)
	if snap1.TriggeredRetryableFaults != 1 || snap1.TriggeredRetryableFaultRows != 2 ||
		snap1.TriggeredDelayedAckFaults != 1 || snap1.TriggeredUncertainCommitFaults != 0 || snap1.TriggeredUncertainCommitRows != 0 {
		t.Fatalf("phase1 snap fault counters = %+v, want retryable=(1,2) delayed=1 uncertain=(0,0)", snap1)
	}
	if rec1.UnexplainedReplayRows != 0 || rec1.MatchedRows != 3 {
		t.Fatalf("phase1 rec = %+v, want MatchedRows=3 UnexplainedReplayRows=0", rec1)
	}

	// 2. Uncertain commit on batch A ([row3, row4]) grants credit ONLY for [row3, row4]:
	// replaying batch A once leaves UnexplainedReplayRows=0, while a stray duplicate of clean row5
	// MUST surface as UnexplainedReplayRows=1 (cannot hide behind batch A's dropped ack).
	srv.BeginUniqueAckedPhase("otel_logs")
	row3, ts3 := mkLog(3, "id-3")
	row4, ts4 := mkLog(4, "id-4")
	row5, ts5 := mkLog(5, "id-5")
	sub2 := NewSubmittedKeySet()
	sub2.RecordLog(ts3, generatedFrameworkServiceNames[3%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[3%len(generatedFrameworkServiceNames)], "", "", 9, "id-3", true)
	sub2.RecordLog(ts4, generatedFrameworkServiceNames[4%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[4%len(generatedFrameworkServiceNames)], "", "", 9, "id-4", true)
	sub2.RecordLog(ts5, generatedFrameworkServiceNames[5%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[5%len(generatedFrameworkServiceNames)], "", "", 9, "id-5", true)

	// Reopen a dedicated ManagedWriter stream so we cleanly observe FaultCommitThenStreamClosed -> retry.
	srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
	rBatchA1, err := st.AppendRows(ctx, [][]byte{row3, row4})
	if err != nil {
		t.Fatalf("AppendRows(uncertain commit): %v", err)
	}
	if _, aErr := rBatchA1.GetResult(ctx); aErr == nil {
		t.Fatal("expected FaultCommitThenStreamClosed error on first attempt, got nil")
	}
	// Legitimate retry of [row3, row4].
	rBatchA2, err := st.AppendRows(ctx, [][]byte{row3, row4})
	if err != nil {
		t.Fatalf("AppendRows(retry batch A): %v", err)
	}
	if _, a2Err := rBatchA2.GetResult(ctx); a2Err != nil {
		t.Fatalf("GetResult(retry batch A): %v", a2Err)
	}
	// Clean batch B [row5].
	rBatchB, err := st.AppendRows(ctx, [][]byte{row5})
	if err != nil {
		t.Fatalf("AppendRows(batch B): %v", err)
	}
	if _, bErr := rBatchB.GetResult(ctx); bErr != nil {
		t.Fatalf("GetResult(batch B): %v", bErr)
	}

	snap2, rec2 := srv.ReconcileAndSnapshotForTable("otel_logs", sub2)
	if snap2.TriggeredUncertainCommitFaults != 1 || snap2.TriggeredUncertainCommitRows != 2 {
		t.Fatalf("phase2 uncertain counters = (%d, %d), want (1, 2)", snap2.TriggeredUncertainCommitFaults, snap2.TriggeredUncertainCommitRows)
	}
	if rec2 != (ReconciliationResult{SubmittedRows: 3, MatchedRows: 3, MissingRows: 0, UnexpectedRows: 0, UnexplainedReplayRows: 0}) {
		t.Fatalf("phase2 rec after legitimate retry = %+v, want 3/3/0/0/0", rec2)
	}

	// Inject a stray duplicate of row5 (never experienced uncertain commit) in the same phase -> flagged!
	rStrayB, err := st.AppendRows(ctx, [][]byte{row5})
	if err != nil {
		t.Fatalf("AppendRows(stray B): %v", err)
	}
	if _, sbErr := rStrayB.GetResult(ctx); sbErr != nil {
		t.Fatalf("GetResult(stray B): %v", sbErr)
	}
	rec2Stray := srv.ReconcileTablePhase("otel_logs", sub2)
	if rec2Stray.UnexplainedReplayRows != 1 {
		t.Fatalf("phase2 rec after stray row5 duplicate = %+v, want UnexplainedReplayRows=1", rec2Stray)
	}

	// Replaying batch A a *second* time beyond its single uncertain fault also increments UnexplainedReplayRows by 2!
	rExtraA, err := st.AppendRows(ctx, [][]byte{row3, row4})
	if err != nil {
		t.Fatalf("AppendRows(extra batch A): %v", err)
	}
	if _, eaErr := rExtraA.GetResult(ctx); eaErr != nil {
		t.Fatalf("GetResult(extra batch A): %v", eaErr)
	}
	rec2ExtraA := srv.ReconcileTablePhase("otel_logs", sub2)
	if rec2ExtraA.UnexplainedReplayRows != 3 {
		t.Fatalf("phase2 rec after 2nd replay of batch A = %+v, want UnexplainedReplayRows=3", rec2ExtraA)
	}

	// 3. NULL-insert_id uncertain-commit credits: legitimate retry passes with UnexplainedReplayRows=0; extra uncredited repeat fails.
	srv.BeginUniqueAckedPhase("otel_logs")
	nullA, nullATs := mkNullLog(100 * time.Second)
	nullB, nullBTs := mkNullLog(101 * time.Second)
	sub3 := NewSubmittedKeySet()
	sub3.RecordLog(nullATs, "null-credit-svc", "", "", "", 9, "", false)
	sub3.RecordLog(nullBTs, "null-credit-svc", "", "", "", 9, "", false)

	srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
	rNullDrop, err := st.AppendRows(ctx, [][]byte{nullA})
	if err != nil {
		t.Fatalf("AppendRows(null drop): %v", err)
	}
	if _, ndErr := rNullDrop.GetResult(ctx); ndErr == nil {
		t.Fatal("expected FaultCommitThenStreamClosed on nullA, got nil")
	}
	rNullRetry, err := st.AppendRows(ctx, [][]byte{nullA})
	if err != nil {
		t.Fatalf("AppendRows(null retry): %v", err)
	}
	if _, nrErr := rNullRetry.GetResult(ctx); nrErr != nil {
		t.Fatalf("GetResult(null retry): %v", nrErr)
	}
	rNullB, err := st.AppendRows(ctx, [][]byte{nullB})
	if err != nil {
		t.Fatalf("AppendRows(null B): %v", err)
	}
	if _, nbErr := rNullB.GetResult(ctx); nbErr != nil {
		t.Fatalf("GetResult(null B): %v", nbErr)
	}
	rec3 := srv.ReconcileTablePhase("otel_logs", sub3)
	if rec3 != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, ReplayedNullIDRows: 1, UnexplainedReplayRows: 0}) {
		t.Fatalf("phase3 null uncertain retry rec = %+v, want {2,2,0,0,1,0}", rec3)
	}
	// Extra stray duplicate of nullB has 0 credit -> UnexplainedReplayRows=1.
	rNullBStray, err := st.AppendRows(ctx, [][]byte{nullB})
	if err != nil {
		t.Fatalf("AppendRows(null B stray): %v", err)
	}
	if _, nbsErr := rNullBStray.GetResult(ctx); nbsErr != nil {
		t.Fatalf("GetResult(null B stray): %v", nbsErr)
	}
	rec3Stray := srv.ReconcileTablePhase("otel_logs", sub3)
	if rec3Stray != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, ReplayedNullIDRows: 2, UnexplainedReplayRows: 1}) {
		t.Fatalf("phase3 null stray rec = %+v, want {2,2,0,0,2,1}", rec3Stray)
	}

	// ResetRows clears all triggered fault counters cleanly.
	srv.ResetRows()
	snapReset := srv.TableStatsSnapshotForTable("otel_logs")
	if snapReset.TriggeredRetryableFaults != 0 || snapReset.TriggeredRetryableFaultRows != 0 ||
		snapReset.TriggeredDelayedAckFaults != 0 || snapReset.TriggeredUncertainCommitFaults != 0 ||
		snapReset.TriggeredUncertainCommitRows != 0 {
		t.Fatalf("snapReset fault counters non-zero: %+v", snapReset)
	}
	globalReset := srv.TableStatsSnapshotForTable("")
	if globalReset.TriggeredRetryableFaults != 0 || globalReset.TriggeredDelayedAckFaults != 0 || globalReset.TriggeredUncertainCommitFaults != 0 {
		t.Fatalf("globalReset fault counters non-zero: %+v", globalReset)
	}
}

type mockAppendRowsStream struct {
	grpc.ServerStream
	ctx     context.Context
	reqs    []*storagepb.AppendRowsRequest
	idx     int
	sendErr error
}

func (m *mockAppendRowsStream) Context() context.Context { return m.ctx }

func (m *mockAppendRowsStream) Recv() (*storagepb.AppendRowsRequest, error) {
	if m.idx >= len(m.reqs) {
		return nil, io.EOF
	}
	r := m.reqs[m.idx]
	m.idx++
	return r, nil
}

func (m *mockAppendRowsStream) Send(_ *storagepb.AppendRowsResponse) error {
	return m.sendErr
}

func TestServerBeforeCommitHookAmbiguousAckDoesNotOverCreditReplays(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}

	mkSynthLog := func(seq uint64, id string) ([]byte, int64) {
		tsNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		svc := generatedFrameworkServiceNames[seq%uint64(len(generatedFrameworkServiceNames))]
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               tsNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tsNano,
			"observed_time_unix_nano": tsNano,
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"service_name":            svc,
			"log_name":                svc,
			"severity_number":         int64(9),
			"insert_id":               id,
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", seq, encErr)
		}
		return b, tsNano
	}

	mkNullLog := func(offset time.Duration) ([]byte, int64) {
		tsNano := int64(generatedBaseUnixNano) + int64(offset)
		b, encErr := logEnc.Encode(transform.Row{
			"timestamp":               tsNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tsNano,
			"observed_time_unix_nano": tsNano,
			"receive_time":            int64(1),
			"receive_time_unix_nano":  int64(1000),
			"service_name":            "hook-null-svc",
			"log_name":                "hook-null-svc",
			"severity_number":         int64(9),
		})
		if encErr != nil {
			t.Fatalf("Encode null: %v", encErr)
		}
		return b, tsNano
	}

	newClientAndStream := func(t *testing.T, srv *Server) *managedwriter.ManagedStream {
		t.Helper()
		cli, cErr := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if cErr != nil {
			t.Fatalf("managedwriter.NewClient: %v", cErr)
		}
		t.Cleanup(func() { _ = cli.Close() })
		st, sErr := cli.NewManagedStream(
			ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
		)
		if sErr != nil {
			t.Fatalf("NewManagedStream: %v", sErr)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}

	const tableName = "projects/test-project/datasets/otel/tables/otel_logs"

	t.Run("HookDuplicateOnFaultCommitThenStreamClosedLeavesOneUnexplained", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		srv.BeginUniqueAckedPhase("otel_logs")
		st := newClientAndStream(t, srv)

		var hookMu sync.Mutex
		duplicatedOnce := false
		srv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			hookMu.Lock()
			defer hookMu.Unlock()
			if table == "otel_logs" && !duplicatedOnce && len(serialized) == 1 {
				duplicatedOnce = true
				return [][]byte{slices.Clone(serialized[0]), slices.Clone(serialized[0])}
			}
			return serialized
		})

		row0, ts0 := mkSynthLog(0, "hook-dup-0")
		sub := NewSubmittedKeySet()
		sub.RecordLog(ts0, generatedFrameworkServiceNames[0], generatedFrameworkServiceNames[0], "", "", 9, "hook-dup-0", true)

		srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
		res1, aErr := st.AppendRows(ctx, [][]byte{row0})
		if aErr != nil {
			t.Fatalf("AppendRows(attempt 1): %v", aErr)
		}
		if _, gErr := res1.GetResult(ctx); gErr == nil {
			t.Fatal("expected FaultCommitThenStreamClosed error on attempt 1, got nil")
		}

		// Clean retry sends 1 copy.
		res2, aErr := st.AppendRows(ctx, [][]byte{row0})
		if aErr != nil {
			t.Fatalf("AppendRows(retry): %v", aErr)
		}
		if _, gErr := res2.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(retry): %v", gErr)
		}

		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.AckedRows != 3 || snap.UniqueAckedRows != 1 {
			t.Fatalf("snap acked=%d unique=%d, want 3 / 1", snap.AckedRows, snap.UniqueAckedRows)
		}
		if snap.TriggeredUncertainCommitFaults != 1 || snap.TriggeredUncertainCommitRows != 1 {
			t.Fatalf("uncertain fault=(%d,%d), want (1,1)", snap.TriggeredUncertainCommitFaults, snap.TriggeredUncertainCommitRows)
		}
		wantRec := ReconciliationResult{
			SubmittedRows:         1,
			MatchedRows:           1,
			MissingRows:           0,
			UnexpectedRows:        0,
			UnexplainedReplayRows: 1,
		}
		if rec != wantRec {
			t.Fatalf("rec = %+v, want %+v", rec, wantRec)
		}
	})

	t.Run("HookDuplicateNullIDOnFaultCommitThenStreamClosedLeavesOneUnexplained", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		srv.BeginUniqueAckedPhase("otel_logs")
		st := newClientAndStream(t, srv)

		var hookMu sync.Mutex
		duplicatedOnce := false
		srv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			hookMu.Lock()
			defer hookMu.Unlock()
			if table == "otel_logs" && !duplicatedOnce && len(serialized) == 1 {
				duplicatedOnce = true
				return [][]byte{slices.Clone(serialized[0]), slices.Clone(serialized[0])}
			}
			return serialized
		})

		null0, nullTs := mkNullLog(200 * time.Second)
		sub := NewSubmittedKeySet()
		sub.RecordLog(nullTs, "hook-null-svc", "", "", "", 9, "", false)

		srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
		res1, aErr := st.AppendRows(ctx, [][]byte{null0})
		if aErr != nil {
			t.Fatalf("AppendRows(attempt 1): %v", aErr)
		}
		if _, gErr := res1.GetResult(ctx); gErr == nil {
			t.Fatal("expected FaultCommitThenStreamClosed error on attempt 1, got nil")
		}

		res2, aErr := st.AppendRows(ctx, [][]byte{null0})
		if aErr != nil {
			t.Fatalf("AppendRows(retry): %v", aErr)
		}
		if _, gErr := res2.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(retry): %v", gErr)
		}

		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.AckedRows != 3 || snap.TriggeredUncertainCommitFaults != 1 || snap.TriggeredUncertainCommitRows != 1 {
			t.Fatalf("snap = %+v, want AckedRows=3 TriggeredUncertainCommit=(1,1)", snap)
		}
		wantRec := ReconciliationResult{
			SubmittedRows:         1,
			MatchedRows:           1,
			ReplayedNullIDRows:    2,
			UnexplainedReplayRows: 1,
		}
		if rec != wantRec {
			t.Fatalf("rec = %+v, want %+v", rec, wantRec)
		}
	})

	t.Run("HookDropsRowOnAmbiguousCommitGivesDroppedRowZeroCredit", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		srv.BeginUniqueAckedPhase("otel_logs")
		st := newClientAndStream(t, srv)

		var hookMu sync.Mutex
		droppedOnce := false
		srv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			hookMu.Lock()
			defer hookMu.Unlock()
			if table == "otel_logs" && !droppedOnce && len(serialized) == 2 {
				droppedOnce = true
				return [][]byte{slices.Clone(serialized[0])}
			}
			return serialized
		})

		rowA, tsA := mkSynthLog(10, "hook-drop-a")
		rowB, tsB := mkSynthLog(11, "hook-drop-b")
		sub := NewSubmittedKeySet()
		sub.RecordLog(tsA, generatedFrameworkServiceNames[10%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[10%len(generatedFrameworkServiceNames)], "", "", 9, "hook-drop-a", true)
		sub.RecordLog(tsB, generatedFrameworkServiceNames[11%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[11%len(generatedFrameworkServiceNames)], "", "", 9, "hook-drop-b", true)

		srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
		res1, aErr := st.AppendRows(ctx, [][]byte{rowA, rowB})
		if aErr != nil {
			t.Fatalf("AppendRows(attempt 1): %v", aErr)
		}
		if _, gErr := res1.GetResult(ctx); gErr == nil {
			t.Fatal("expected FaultCommitThenStreamClosed error on attempt 1, got nil")
		}

		// Clean retry sends [rowA, rowB]: rowA consumes its 1 credit, rowB commits for the first time.
		res2, aErr := st.AppendRows(ctx, [][]byte{rowA, rowB})
		if aErr != nil {
			t.Fatalf("AppendRows(retry): %v", aErr)
		}
		if _, gErr := res2.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(retry): %v", gErr)
		}

		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.AckedRows != 3 || snap.TriggeredUncertainCommitFaults != 1 || snap.TriggeredUncertainCommitRows != 1 {
			t.Fatalf("snap = %+v, want AckedRows=3 TriggeredUncertainCommit=(1,1)", snap)
		}
		if rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, UnexplainedReplayRows: 0}) {
			t.Fatalf("rec after retry = %+v, want 2/2/0", rec)
		}

		// An extra duplicate of rowB MUST NOT inherit credit from the dropped attempt.
		res3, aErr := st.AppendRows(ctx, [][]byte{rowB})
		if aErr != nil {
			t.Fatalf("AppendRows(extra rowB): %v", aErr)
		}
		if _, gErr := res3.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(extra rowB): %v", gErr)
		}
		recExtra := srv.ReconcileTablePhase("otel_logs", sub)
		if recExtra.UnexplainedReplayRows != 1 {
			t.Fatalf("rec after stray rowB duplicate = %+v, want UnexplainedReplayRows=1", recExtra)
		}
	})

	t.Run("HookReplacesWithUnsubmittedRowEarnsZeroCredits", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		srv.BeginUniqueAckedPhase("otel_logs")
		st := newClientAndStream(t, srv)

		rowA, tsA := mkSynthLog(20, "hook-sub-a")
		rowRogue, _ := mkSynthLog(21, "hook-rogue")
		sub := NewSubmittedKeySet()
		sub.RecordLog(tsA, generatedFrameworkServiceNames[20%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[20%len(generatedFrameworkServiceNames)], "", "", 9, "hook-sub-a", true)

		var hookMu sync.Mutex
		replacedOnce := false
		srv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			hookMu.Lock()
			defer hookMu.Unlock()
			if table == "otel_logs" && !replacedOnce && len(serialized) == 1 {
				replacedOnce = true
				return [][]byte{slices.Clone(rowRogue)}
			}
			return serialized
		})

		srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
		res1, aErr := st.AppendRows(ctx, [][]byte{rowA})
		if aErr != nil {
			t.Fatalf("AppendRows(attempt 1): %v", aErr)
		}
		if _, gErr := res1.GetResult(ctx); gErr == nil {
			t.Fatal("expected FaultCommitThenStreamClosed error on attempt 1, got nil")
		}

		res2, aErr := st.AppendRows(ctx, [][]byte{rowA})
		if aErr != nil {
			t.Fatalf("AppendRows(retry): %v", aErr)
		}
		if _, gErr := res2.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(retry): %v", gErr)
		}

		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.TriggeredUncertainCommitFaults != 1 || snap.TriggeredUncertainCommitRows != 0 {
			t.Fatalf("snap uncertain = (%d,%d), want (1,0)", snap.TriggeredUncertainCommitFaults, snap.TriggeredUncertainCommitRows)
		}
		if rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 1, UnexpectedRows: 1, UnexplainedReplayRows: 0}) {
			t.Fatalf("rec = %+v, want 1/1/0/1/0", rec)
		}
	})

	t.Run("HookDuplicateOnFailedPostCommitSendWithDelayedAckLeavesOneUnexplained", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		srv.BeginUniqueAckedPhase("otel_logs")

		var hookMu sync.Mutex
		duplicatedOnce := false
		srv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			hookMu.Lock()
			defer hookMu.Unlock()
			if table == "otel_logs" && !duplicatedOnce && len(serialized) == 1 {
				duplicatedOnce = true
				return [][]byte{slices.Clone(serialized[0]), slices.Clone(serialized[0])}
			}
			return serialized
		})

		row0, ts0 := mkSynthLog(30, "hook-senderr-0")
		sub := NewSubmittedKeySet()
		sub.RecordLog(ts0, generatedFrameworkServiceNames[30%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[30%len(generatedFrameworkServiceNames)], "", "", 9, "hook-senderr-0", true)

		srv.EnqueueFault(Fault{Mode: FaultDelayedAck, Table: "otel_logs", Delay: 2 * time.Millisecond})
		mockStream := &mockAppendRowsStream{
			ctx: ctx,
			reqs: []*storagepb.AppendRowsRequest{
				{
					WriteStream: tableName + "/streams/_default",
					Rows: &storagepb.AppendRowsRequest_ProtoRows{
						ProtoRows: &storagepb.AppendRowsRequest_ProtoData{
							WriterSchema: &storagepb.ProtoSchema{
								ProtoDescriptor: logEnc.Descriptor(),
							},
							Rows: &storagepb.ProtoRows{
								SerializedRows: [][]byte{row0},
							},
						},
					},
				},
			},
			sendErr: status.Error(codes.Unavailable, "broken post-commit send"),
		}
		if appErr := srv.AppendRows(mockStream); appErr != nil {
			t.Fatalf("AppendRows(mock send fail) unexpected error: %v", appErr)
		}

		// Clean retry on real ManagedStream sends 1 copy.
		st := newClientAndStream(t, srv)
		resRetry, aErr := st.AppendRows(ctx, [][]byte{row0})
		if aErr != nil {
			t.Fatalf("AppendRows(retry): %v", aErr)
		}
		if _, gErr := resRetry.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(retry): %v", gErr)
		}

		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.AckedRows != 3 || snap.TriggeredDelayedAckFaults != 1 ||
			snap.TriggeredUncertainCommitFaults != 1 || snap.TriggeredUncertainCommitRows != 1 {
			t.Fatalf("snap = %+v, want AckedRows=3 Delayed=1 Uncertain=(1,1)", snap)
		}
		wantRec := ReconciliationResult{
			SubmittedRows:         1,
			MatchedRows:           1,
			UnexplainedReplayRows: 1,
		}
		if rec != wantRec {
			t.Fatalf("rec = %+v, want %+v", rec, wantRec)
		}
	})

	t.Run("CleanMultiRowAndPassthroughHookAmbiguousCommitZeroUnexplained", func(t *testing.T) {
		for _, withPassthroughHook := range []bool{false, true} {
			srv := NewServer(t)
			srv.SetDiscardRows(true)
			srv.SetTrackUniqueAcked(true)
			srv.BeginUniqueAckedPhase("otel_logs")
			if withPassthroughHook {
				srv.SetBeforeCommitHook(func(_ string, serialized [][]byte) [][]byte {
					return serialized
				})
			}
			st := newClientAndStream(t, srv)

			rowA, tsA := mkSynthLog(40, "clean-a")
			rowB, tsB := mkSynthLog(41, "clean-b")
			nullA, tsNull := mkNullLog(300 * time.Second)
			sub := NewSubmittedKeySet()
			sub.RecordLog(tsA, generatedFrameworkServiceNames[40%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[40%len(generatedFrameworkServiceNames)], "", "", 9, "clean-a", true)
			sub.RecordLog(tsB, generatedFrameworkServiceNames[41%len(generatedFrameworkServiceNames)], generatedFrameworkServiceNames[41%len(generatedFrameworkServiceNames)], "", "", 9, "clean-b", true)
			sub.RecordLog(tsNull, "hook-null-svc", "", "", "", 9, "", false)

			srv.EnqueueFault(Fault{Mode: FaultCommitThenStreamClosed, Table: "otel_logs"})
			res1, aErr := st.AppendRows(ctx, [][]byte{rowA, rowB, nullA})
			if aErr != nil {
				t.Fatalf("AppendRows(attempt 1): %v", aErr)
			}
			if _, gErr := res1.GetResult(ctx); gErr == nil {
				t.Fatal("expected FaultCommitThenStreamClosed, got nil")
			}

			res2, aErr := st.AppendRows(ctx, [][]byte{rowA, rowB, nullA})
			if aErr != nil {
				t.Fatalf("AppendRows(retry): %v", aErr)
			}
			if _, gErr := res2.GetResult(ctx); gErr != nil {
				t.Fatalf("GetResult(retry): %v", gErr)
			}

			snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
			if snap.AckedRows != 6 || snap.TriggeredUncertainCommitFaults != 1 || snap.TriggeredUncertainCommitRows != 3 {
				t.Fatalf("passthrough=%t snap=%+v, want AckedRows=6 Uncertain=(1,3)", withPassthroughHook, snap)
			}
			wantRec := ReconciliationResult{
				SubmittedRows:         3,
				MatchedRows:           3,
				ReplayedNullIDRows:    1,
				UnexplainedReplayRows: 0,
			}
			if rec != wantRec {
				t.Fatalf("passthrough=%t rec=%+v, want %+v", withPassthroughHook, rec, wantRec)
			}
		}
	})
}
