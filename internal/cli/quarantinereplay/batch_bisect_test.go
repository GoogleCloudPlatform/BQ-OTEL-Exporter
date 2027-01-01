// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/api/option"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

func buildNamedSpanRecordsJSONL(t *testing.T, names []string) string {
	t.Helper()
	var b strings.Builder
	for i, name := range names {
		rec := Record{
			IngestTime: fmt.Sprintf("2026-10-11T10:00:%02d.%06dZ", (i/1000)%60, i%1000),
			Signal:     "spans",
			ErrorCode:  "OVERSIZE_ROW",
			RawPayload: sampleSpanJSON(t, name),
		}
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestReplayBatchSizeValidation(t *testing.T) {
	input := buildNamedSpanRecordsJSONL(t, []string{"s0"})
	for _, bad := range []int{-1, -100, MaxBatchSize + 1, 50000} {
		_, err := Replay(context.Background(), strings.NewReader(input), NewMemorySink(), Options{BatchSize: bad})
		if err == nil || !strings.Contains(err.Error(), "batch size") {
			t.Errorf("Replay(BatchSize=%d) = %v, want batch size validation error", bad, err)
		}
	}
	for _, good := range []int{0, 1, 64, MaxBatchSize} {
		sink := NewMemorySink()
		sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{BatchSize: good})
		if err != nil || sum.ReplayedSpans != 1 {
			t.Errorf("Replay(BatchSize=%d) = (%+v, %v), want 1 replayed span", good, sum, err)
		}
	}
}

func TestReplayBatchCoalescingSameSignalAndBoundaries(t *testing.T) {
	records := []Record{
		{IngestTime: "2026-10-11T10:00:00Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "span-0")},
		{IngestTime: "2026-10-11T10:00:01Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "span-1")},
		{IngestTime: "2026-10-11T10:00:02Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "span-2")},
		// Filtered out record mid-stream must flush preceding [span-0, span-1, span-2] first.
		{IngestTime: "2026-10-11T10:00:03Z", Signal: "spans", ErrorCode: "OTHER_CODE", RawPayload: sampleSpanJSON(t, "filtered-span")},
		{IngestTime: "2026-10-11T10:00:04Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "span-3")},
		// Signal transition to logs must flush [span-3] before coalescing logs.
		{IngestTime: "2026-10-11T10:00:05Z", Signal: "logs", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleLogJSON(t, "log-0")},
		{IngestTime: "2026-10-11T10:00:06Z", Signal: "logs", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleLogJSON(t, "log-1")},
		// Malformed payload flushes [log-0, log-1] first, records unmarshal error, then continues.
		{IngestTime: "2026-10-11T10:00:07Z", Signal: "logs", ErrorCode: "OVERSIZE_ROW", RawPayload: "{not-json"},
		{IngestTime: "2026-10-11T10:00:08Z", Signal: "metrics", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleMetricJSON(t, "metric-0")},
		{IngestTime: "2026-10-11T10:00:09Z", Signal: "metrics", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleMetricJSON(t, "metric-1")},
	}
	var jsonl strings.Builder
	for _, r := range records {
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		jsonl.Write(line)
		jsonl.WriteByte('\n')
	}

	sink := NewMemorySink()
	ckpt := filepath.Join(t.TempDir(), "coalesce.ckpt")
	sum, err := Replay(context.Background(), strings.NewReader(jsonl.String()), sink, Options{
		Filter:     Filter{ErrorCodes: []string{"OVERSIZE_ROW"}},
		BatchSize:  4,
		Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
	})
	if err == nil || !strings.Contains(err.Error(), "record 7: unmarshaling logs") {
		t.Fatalf("Replay err = %v, want unmarshaling error on record 7", err)
	}
	wantSum := Summary{
		TotalRead:       10,
		Matched:         9,
		ReplayedSpans:   4,
		ReplayedLogs:    2,
		ReplayedMetrics: 2,
		SkippedFiltered: 1,
		FailedUnmarshal: 1,
	}
	if sum != wantSum {
		t.Fatalf("Summary = %+v, want %+v", sum, wantSum)
	}
	if len(sink.Traces) != 2 {
		t.Fatalf("got %d trace batches, want 2 ([span-0..2], [span-3])", len(sink.Traces))
	}
	if got := extractSpanNames(sink.Traces[0]); !slices.Equal(got, []string{"span-0", "span-1", "span-2"}) {
		t.Errorf("trace batch 0 = %v, want [span-0 span-1 span-2]", got)
	}
	if got := extractSpanNames(sink.Traces[1]); !slices.Equal(got, []string{"span-3"}) {
		t.Errorf("trace batch 1 = %v, want [span-3]", got)
	}
	if len(sink.Logs) != 1 || !slices.Equal(extractLogBodies(sink.Logs[0]), []string{"log-0", "log-1"}) {
		t.Errorf("log batches = %d, want 1 batch [log-0 log-1]", len(sink.Logs))
	}
	if len(sink.Metrics) != 1 || !slices.Equal(extractMetricNames(sink.Metrics[0]), []string{"metric-0", "metric-1"}) {
		t.Errorf("metric batches = %d, want 1 batch [metric-0 metric-1]", len(sink.Metrics))
	}

	// Resuming against the completed checkpoint skips all 10 records cleanly.
	sum2, err2 := Replay(context.Background(), strings.NewReader(jsonl.String()), NewMemorySink(), Options{
		Filter:     Filter{ErrorCodes: []string{"OVERSIZE_ROW"}},
		BatchSize:  4,
		Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
	})
	if err2 != nil || sum2.SkippedCheckpointed != 10 || sum2.TotalRead != 0 {
		t.Fatalf("resumed Replay = (%+v, %v), want 10 skipped_checkpointed and nil error", sum2, err2)
	}

	t.Run("unmarshal-corrupt record flushes buffered batch before advancing checkpoint", func(t *testing.T) {
		crashRecords := []Record{
			{IngestTime: "2026-10-11T10:00:00Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "buf-0")},
			{IngestTime: "2026-10-11T10:00:01Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "buf-1")},
			{IngestTime: "2026-10-11T10:00:02Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: "{corrupt-trace-payload"},
			{IngestTime: "2026-10-11T10:00:03Z", Signal: "spans", ErrorCode: "OVERSIZE_ROW", RawPayload: sampleSpanJSON(t, "buf-3")},
		}
		var crashInput strings.Builder
		for _, r := range crashRecords {
			line, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			crashInput.Write(line)
			crashInput.WriteByte('\n')
		}

		// Subtest 1: If flushing [buf-0, buf-1] before corrupt record 2 fails transiently,
		// the checkpoint must NOT advance to record 2 or lose [buf-0, buf-1].
		crashCkpt := filepath.Join(t.TempDir(), "unmarshal-crash.ckpt")
		failingSink := &recordingSink{
			fail: func(call int) error {
				if call == 1 {
					return errors.New("transient flush failure before corrupt record")
				}
				return nil
			},
		}
		_, err := Replay(context.Background(), strings.NewReader(crashInput.String()), failingSink, Options{
			BatchSize:  4,
			Checkpoint: &CheckpointConfig{Path: crashCkpt, Source: "file:unmarshal-crash"},
		})
		if err == nil || !strings.Contains(err.Error(), "transient flush failure") {
			t.Fatalf("Replay during transient pre-unmarshal flush = %v, want transient flush error", err)
		}
		if _, statErr := os.Stat(crashCkpt); !errors.Is(statErr, os.ErrNotExist) {
			st := readCheckpointFile(t, crashCkpt)
			if st.Next != 0 || st.Handled != 0 {
				t.Fatalf("checkpoint advanced on failed flush before unmarshal error: %+v, want Next=0 Handled=0", st)
			}
		}

		// Resuming with a healthy sink must deliver buf-0, buf-1, and buf-3 while recording 1 FailedUnmarshal.
		var events []string
		prevHooks := checkpointHooks
		checkpointHooks.rename = func(oldpath, newpath string) error {
			raw, rerr := os.ReadFile(oldpath)
			if rerr == nil {
				var st checkpointState
				if json.Unmarshal(raw, &st) == nil {
					events = append(events, fmt.Sprintf("ckpt:%d", st.Next))
				}
			}
			return prevHooks.rename(oldpath, newpath)
		}
		t.Cleanup(func() { checkpointHooks = prevHooks })

		healthySink := &recordingSink{
			fail: func(_ int) error { return nil },
		}
		orderCheckSink := &eventRecordingTraceSink{
			inner:  healthySink,
			events: &events,
		}
		sum, err := Replay(context.Background(), strings.NewReader(crashInput.String()), orderCheckSink, Options{
			BatchSize:  4,
			Checkpoint: &CheckpointConfig{Path: crashCkpt, Source: "file:unmarshal-crash"},
		})
		if err == nil || !strings.Contains(err.Error(), "record 2: unmarshaling traces") {
			t.Fatalf("resumed Replay err = %v, want record 2 unmarshal error", err)
		}
		if sum.ReplayedSpans != 3 || sum.FailedUnmarshal != 1 || sum.SkippedCheckpointed != 0 {
			t.Fatalf("resumed Summary = %+v, want ReplayedSpans=3 FailedUnmarshal=1 SkippedCheckpointed=0", sum)
		}
		if want := []string{"buf-0", "buf-1", "buf-3"}; !slices.Equal(healthySink.names, want) {
			t.Fatalf("replayed spans = %v, want %v", healthySink.names, want)
		}
		wantEvents := []string{
			"export:buf-0,buf-1",
			"ckpt:2",
			"ckpt:3",
			"export:buf-3",
			"ckpt:4",
		}
		if !slices.Equal(events, wantEvents) {
			t.Fatalf("durability ordering = %v, want %v (flush export + ckpt:2 must precede corrupt record ckpt:3)", events, wantEvents)
		}
	})
}

type eventRecordingTraceSink struct {
	inner  Sink
	events *[]string
}

func (s *eventRecordingTraceSink) ExportTraces(ctx context.Context, td ptrace.Traces) error {
	*s.events = append(*s.events, "export:"+strings.Join(extractSpanNames(td), ","))
	return s.inner.ExportTraces(ctx, td)
}

func (s *eventRecordingTraceSink) ExportLogs(ctx context.Context, ld plog.Logs) error {
	return s.inner.ExportLogs(ctx, ld)
}

func (s *eventRecordingTraceSink) ExportMetrics(ctx context.Context, md pmetric.Metrics) error {
	return s.inner.ExportMetrics(ctx, md)
}

func TestReplayGRPCBatchThroughput5msRTT(t *testing.T) {
	const (
		numRecords = 1000
		rtt        = 5 * time.Millisecond
	)
	names := make([]string, numRecords)
	for i := range numRecords {
		names[i] = fmt.Sprintf("span-%04d", i)
	}
	input := buildNamedSpanRecordsJSONL(t, names)

	runBench := func(batchSize int) (time.Duration, int, []string) {
		svc := newHermeticOTLPGRPCServer(nil)
		svc.delay = rtt
		addr := startHermeticOTLPGRPCServer(t, svc)

		sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("NewOTLPGRPCSink: %v", err)
		}
		defer sink.Close()

		start := time.Now()
		sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{BatchSize: batchSize})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Replay(batchSize=%d): %v", batchSize, err)
		}
		if sum.ReplayedSpans != numRecords {
			t.Fatalf("ReplayedSpans(batchSize=%d) = %d, want %d", batchSize, sum.ReplayedSpans, numRecords)
		}
		svc.mu.Lock()
		calls := svc.calls["traces"]
		gotItems := slices.Clone(svc.items)
		svc.mu.Unlock()
		return elapsed, calls, gotItems
	}

	elapsed64, calls64, items64 := runBench(64)
	elapsed1, calls1, items1 := runBench(1)

	if calls64 != 16 {
		t.Fatalf("batchSize=64 made %d RPCs, want 16", calls64)
	}
	if calls1 != numRecords {
		t.Fatalf("batchSize=1 made %d RPCs, want %d", calls1, numRecords)
	}
	if !slices.Equal(items64, names) || !slices.Equal(items1, names) {
		t.Fatal("replayed items did not preserve exact 1,000-record order")
	}
	speedup := float64(elapsed1) / float64(elapsed64)
	t.Logf("1,000 records @ 5ms RTT: batch-size=1 took %v (%d RPCs), batch-size=64 took %v (%d RPCs), speedup=%.1fx",
		elapsed1, calls1, elapsed64, calls64, speedup)
	if speedup < 10.0 {
		t.Fatalf("speedup = %.2fx (batch-size=1: %v, batch-size=64: %v), want >= 10x", speedup, elapsed1, elapsed64)
	}
}

func TestReplayPoisonPillBatchBisection(t *testing.T) {
	t.Run("gRPC InvalidArgument isolates single and multiple poison pills in 64-record batch", func(t *testing.T) {
		const total = 64
		poisonSet := map[string]bool{
			"span-00": true,
			"span-17": true,
			"span-63": true,
		}
		names := make([]string, total)
		var wantValid []string
		for i := range total {
			names[i] = fmt.Sprintf("span-%02d", i)
			if !poisonSet[names[i]] {
				wantValid = append(wantValid, names[i])
			}
		}
		input := buildNamedSpanRecordsJSONL(t, names)

		var (
			mu        sync.Mutex
			delivered []string
		)
		svc := newHermeticOTLPGRPCServer(nil)
		svc.onTraces = func(_ context.Context, td ptrace.Traces) (ptraceotlp.ExportResponse, error) {
			got := extractSpanNames(td)
			for _, name := range got {
				if poisonSet[name] {
					return ptraceotlp.NewExportResponse(), status.Errorf(codes.InvalidArgument, "poison span %s", name)
				}
			}
			mu.Lock()
			delivered = append(delivered, got...)
			mu.Unlock()
			return ptraceotlp.NewExportResponse(), nil
		}
		addr := startHermeticOTLPGRPCServer(t, svc)
		sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{})
		if err != nil {
			t.Fatalf("NewOTLPGRPCSink: %v", err)
		}
		defer sink.Close()

		ckpt := filepath.Join(t.TempDir(), "bisect-grpc.ckpt")
		sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
			BatchSize:  64,
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
		})
		if err == nil {
			t.Fatal("Replay succeeded, want permanent errors reported for the 3 poison records")
		}
		if sum.ReplayedSpans != total-len(poisonSet) || sum.FailedExport != len(poisonSet) {
			t.Fatalf("Summary = %+v, want ReplayedSpans=%d FailedExport=%d", sum, total-len(poisonSet), len(poisonSet))
		}
		mu.Lock()
		gotDelivered := slices.Clone(delivered)
		mu.Unlock()
		if !slices.Equal(gotDelivered, wantValid) {
			t.Fatalf("delivered = %v, want exact valid siblings %v", gotDelivered, wantValid)
		}

		// Resuming skips all 64 records (both delivered siblings and isolated permanent poison pills).
		sum2, err2 := Replay(context.Background(), strings.NewReader(input), sink, Options{
			BatchSize:  64,
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
		})
		if err2 != nil || sum2.SkippedCheckpointed != total {
			t.Fatalf("resumed Replay = (%+v, %v), want %d skipped_checkpointed", sum2, err2, total)
		}
	})

	t.Run("HTTP 400 and partial_success bisect while 413 oversized batch recovers completely", func(t *testing.T) {
		names := []string{"s0", "s1", "poison", "s3", "s4", "s5", "s6", "s7"}
		input := buildNamedSpanRecordsJSONL(t, names)

		for _, mode := range []string{"http-400", "partial-success"} {
			t.Run(mode, func(t *testing.T) {
				var (
					mu        sync.Mutex
					delivered []string
				)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					req := ptraceotlp.NewExportRequest()
					if err := req.UnmarshalProto(body); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					batchNames := extractSpanNames(req.Traces())
					if slices.Contains(batchNames, "poison") {
						if mode == "http-400" {
							http.Error(w, "invalid span", http.StatusBadRequest)
							return
						}
						resp := ptraceotlp.NewExportResponse()
						resp.PartialSuccess().SetRejectedSpans(1)
						resp.PartialSuccess().SetErrorMessage("poison rejected")
						raw, _ := resp.MarshalProto()
						w.Header().Set("Content-Type", "application/x-protobuf")
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write(raw)
						return
					}
					mu.Lock()
					delivered = append(delivered, batchNames...)
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
				}))
				defer srv.Close()

				sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
				if err != nil {
					t.Fatal(err)
				}
				defer sink.Close()

				sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{BatchSize: 8})
				if err == nil || sum.ReplayedSpans != 7 || sum.FailedExport != 1 {
					t.Fatalf("Replay(%s) = (%+v, %v), want 7 replayed and 1 failed", mode, sum, err)
				}
				mu.Lock()
				got := slices.Clone(delivered)
				mu.Unlock()
				if want := []string{"s0", "s1", "s3", "s4", "s5", "s6", "s7"}; !slices.Equal(got, want) {
					t.Errorf("delivered = %v, want %v", got, want)
				}
			})
		}

		t.Run("HTTP 413 splits oversized batch into smaller halves with zero failed records", func(t *testing.T) {
			var (
				mu        sync.Mutex
				delivered []string
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				req := ptraceotlp.NewExportRequest()
				_ = req.UnmarshalProto(body)
				batchNames := extractSpanNames(req.Traces())
				if len(batchNames) > 2 {
					http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
					return
				}
				mu.Lock()
				delivered = append(delivered, batchNames...)
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()

			sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{BatchSize: 8})
			if err != nil || sum.ReplayedSpans != 8 || sum.FailedExport != 0 {
				t.Fatalf("Replay(413) = (%+v, %v), want 8 replayed and 0 failed", sum, err)
			}
			mu.Lock()
			got := slices.Clone(delivered)
			mu.Unlock()
			if !slices.Equal(got, names) {
				t.Errorf("delivered = %v, want %v", got, names)
			}
		})

		t.Run("HTTP 400 http.MaxBytesReader bisects without backoff and preserves checkpoint on oversized single record", func(t *testing.T) {
			var (
				maxBytes   atomic.Int64
				tooLargeCt atomic.Int64
				mu         sync.Mutex
				delivered  []string
			)
			maxBytes.Store(450)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes.Load())
				body, err := io.ReadAll(r.Body)
				if err != nil {
					tooLargeCt.Add(1)
					raw, _ := proto.Marshal(&statuspb.Status{Code: 3, Message: err.Error()})
					w.Header().Set("Content-Type", otlpProtobufContentType)
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write(raw)
					return
				}
				req := ptraceotlp.NewExportRequest()
				if err := req.UnmarshalProto(body); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				mu.Lock()
				delivered = append(delivered, extractSpanNames(req.Traces())...)
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()

			var sleepCalls atomic.Int64
			sink.sleep = func(_ context.Context, _ time.Duration) error {
				sleepCalls.Add(1)
				return nil
			}

			// Multi-record batch exceeding http.MaxBytesReader bisects with zero backoff and zero failures.
			paddedNames := make([]string, 8)
			for i := range paddedNames {
				paddedNames[i] = fmt.Sprintf("mb-%d-%s", i, strings.Repeat("p", 80))
			}
			sum, err := Replay(context.Background(), strings.NewReader(buildNamedSpanRecordsJSONL(t, paddedNames)), sink, Options{BatchSize: 8})
			if err != nil || sum.ReplayedSpans != 8 || sum.FailedExport != 0 {
				t.Fatalf("Replay(MaxBytesReader HTTP 400 bisect) = (%+v, %v), want 8 replayed and 0 failed", sum, err)
			}
			if tooLargeCt.Load() == 0 {
				t.Fatal("tooLargeCt = 0, want >= 1 HTTP 400 MaxBytesReader rejection before bisection")
			}
			if sleepCalls.Load() != 0 {
				t.Fatalf("sleepCalls = %d, want 0 (HTTP 400 MaxBytesReader must bisect without backoff)", sleepCalls.Load())
			}
			mu.Lock()
			gotBisect := slices.Clone(delivered)
			delivered = nil
			mu.Unlock()
			if !slices.Equal(gotBisect, paddedNames) {
				t.Fatalf("bisect delivered = %v, want %v", gotBisect, paddedNames)
			}

			// BatchSize=2 with [small, huge] delivers small, stops on huge without advancing checkpoint past huge,
			// and recovers huge once the collector limit is raised.
			mixedNames := []string{
				"small-0",
				"huge-1-" + strings.Repeat("h", 1024),
			}
			mixedInput := buildNamedSpanRecordsJSONL(t, mixedNames)
			ckpt := filepath.Join(t.TempDir(), "maxbytes-400-bisect.ckpt")
			opts := Options{
				BatchSize:  2,
				Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:maxbytes-400-bisect"},
			}
			sum1, err1 := Replay(context.Background(), strings.NewReader(mixedInput), sink, opts)
			if err1 == nil || !strings.Contains(err1.Error(), otlpHTTPRequestBodyTooLargeMessage) {
				t.Fatalf("run 1 = (%+v, %v), want HTTP 400 max-bytes stop on huge-1", sum1, err1)
			}
			if sum1.ReplayedSpans != 1 || sum1.FailedExport != 1 {
				t.Fatalf("run 1 sum = %+v, want ReplayedSpans=1 FailedExport=1", sum1)
			}
			if st := readCheckpointFile(t, ckpt); st.Next != 1 || st.Handled != 1 {
				t.Fatalf("run 1 checkpoint = %+v, want Next=1 Handled=1 (must not advance past huge-1)", st)
			}

			maxBytes.Store(64 * 1024)
			sum2, err2 := Replay(context.Background(), strings.NewReader(mixedInput), sink, opts)
			if err2 != nil {
				t.Fatalf("run 2 failed: %v (sum=%+v)", err2, sum2)
			}
			if sum2.SkippedCheckpointed != 1 || sum2.ReplayedSpans != 1 || sum2.FailedExport != 0 {
				t.Fatalf("run 2 sum = %+v, want SkippedCheckpointed=1 ReplayedSpans=1 FailedExport=0", sum2)
			}
			mu.Lock()
			gotMixed := slices.Clone(delivered)
			mu.Unlock()
			if !slices.Equal(gotMixed, mixedNames) {
				t.Fatalf("delivered = %v, want %v (no data loss and no duplicates)", gotMixed, mixedNames)
			}
		})
	})

	t.Run("auth and transient errors never bisect and never advance checkpoint", func(t *testing.T) {
		names := []string{"a0", "a1", "a2", "a3"}
		input := buildNamedSpanRecordsJSONL(t, names)

		retryThrottleStatus, err := status.New(codes.ResourceExhausted, "rate limit exceeded").WithDetails(&errdetails.RetryInfo{
			RetryDelay: durationpb.New(10 * time.Millisecond),
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			err  error
		}{
			{"gRPC_Unauthenticated", status.Error(codes.Unauthenticated, "fail")},
			{"gRPC_PermissionDenied", status.Error(codes.PermissionDenied, "fail")},
			{"gRPC_Unavailable", status.Error(codes.Unavailable, "fail")},
			{"gRPC_DeadlineExceeded", status.Error(codes.DeadlineExceeded, "fail")},
			{"gRPC_ResourceExhausted_Throttle", status.Error(codes.ResourceExhausted, "rate limit exceeded")},
			{"gRPC_ResourceExhausted_RetryInfo", retryThrottleStatus.Err()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				svc := newHermeticOTLPGRPCServer(map[string][]grpcScriptedStep{
					"traces": {{err: tc.err}},
				})
				addr := startHermeticOTLPGRPCServer(t, svc)
				sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{MaxAttempts: 1})
				if err != nil {
					t.Fatal(err)
				}
				defer sink.Close()

				ckpt := filepath.Join(t.TempDir(), "no-bisect.ckpt")
				_, err = Replay(context.Background(), strings.NewReader(input), sink, Options{
					BatchSize:  4,
					Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
				})
				if err == nil {
					t.Fatal("want error")
				}
				svc.mu.Lock()
				calls := svc.calls["traces"]
				svc.scripts = nil
				svc.items = nil
				svc.mu.Unlock()
				if calls != 1 {
					t.Fatalf("calls = %d, want 1 (must not bisect on %s)", calls, tc.name)
				}

				sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
					BatchSize:  4,
					Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
				})
				if err != nil || sum.ReplayedSpans != 4 || sum.SkippedCheckpointed != 0 {
					t.Fatalf("retry Replay = (%+v, %v), want all 4 records replayed and 0 skipped", sum, err)
				}
			})
		}

		for _, httpStatus := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
			t.Run(fmt.Sprintf("HTTP_%d", httpStatus), func(t *testing.T) {
				var (
					mu      sync.Mutex
					calls   int
					succeed bool
				)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.ReadAll(r.Body)
					mu.Lock()
					calls++
					ok := succeed
					mu.Unlock()
					if !ok {
						http.Error(w, "fail", httpStatus)
						return
					}
					w.WriteHeader(http.StatusOK)
				}))
				defer srv.Close()

				sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{MaxAttempts: 1})
				if err != nil {
					t.Fatal(err)
				}
				defer sink.Close()

				ckpt := filepath.Join(t.TempDir(), "http-no-bisect.ckpt")
				if _, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
					BatchSize:  4,
					Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
				}); err == nil {
					t.Fatal("want error")
				}
				mu.Lock()
				gotCalls := calls
				succeed = true
				mu.Unlock()
				if gotCalls != 1 {
					t.Fatalf("HTTP %d made %d calls, want 1 (no bisection)", httpStatus, gotCalls)
				}

				sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
					BatchSize:  4,
					Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
				})
				if err != nil || sum.ReplayedSpans != 4 || sum.SkippedCheckpointed != 0 {
					t.Fatalf("retry Replay = (%+v, %v), want 4 replayed and 0 skipped", sum, err)
				}
			})
		}
	})

	t.Run("mid-bisect transient failure preserves monotonic checkpoint prefix", func(t *testing.T) {
		names := []string{"m0", "m1", "poison", "m3", "m4", "m5", "m6", "m7"}
		input := buildNamedSpanRecordsJSONL(t, names)

		var (
			mu            sync.Mutex
			failRightHalf = true
			delivered     []string
		)
		svc := newHermeticOTLPGRPCServer(nil)
		svc.onTraces = func(_ context.Context, td ptrace.Traces) (ptraceotlp.ExportResponse, error) {
			batch := extractSpanNames(td)
			mu.Lock()
			transientRight := failRightHalf
			mu.Unlock()
			if slices.Contains(batch, "poison") {
				return ptraceotlp.NewExportResponse(), status.Error(codes.InvalidArgument, "poison")
			}
			if transientRight && slices.Contains(batch, "m4") {
				return ptraceotlp.NewExportResponse(), status.Error(codes.Unavailable, "collector restarting")
			}
			mu.Lock()
			delivered = append(delivered, batch...)
			mu.Unlock()
			return ptraceotlp.NewExportResponse(), nil
		}
		addr := startHermeticOTLPGRPCServer(t, svc)
		sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{MaxAttempts: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()

		ckpt := filepath.Join(t.TempDir(), "mid-bisect.ckpt")
		sum1, err1 := Replay(context.Background(), strings.NewReader(input), sink, Options{
			BatchSize:  8,
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
		})
		if err1 == nil {
			t.Fatal("want transient stop error on right half [m4..m7]")
		}
		// Left half [m0, m1, poison, m3] bisected completely: m0, m1, m3 replayed (3), poison failed (1);
		// right half [m4..m7] failed transiently without advancing checkpoint past index 4.
		if sum1.ReplayedSpans != 3 {
			t.Fatalf("first run ReplayedSpans = %d, want 3 (m0, m1, m3)", sum1.ReplayedSpans)
		}

		mu.Lock()
		failRightHalf = false
		mu.Unlock()

		sum2, err2 := Replay(context.Background(), strings.NewReader(input), sink, Options{
			BatchSize:  8,
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
		})
		if err2 != nil {
			t.Fatalf("resumed Replay failed: %v", err2)
		}
		if sum2.SkippedCheckpointed != 4 || sum2.ReplayedSpans != 4 {
			t.Fatalf("resumed Summary = %+v, want SkippedCheckpointed=4 ReplayedSpans=4", sum2)
		}
		mu.Lock()
		gotDelivered := slices.Clone(delivered)
		mu.Unlock()
		if want := []string{"m0", "m1", "m3", "m4", "m5", "m6", "m7"}; !slices.Equal(gotDelivered, want) {
			t.Fatalf("total delivered across crash/resume = %v, want %v", gotDelivered, want)
		}
	})

	t.Run("mid-bisect context cancellation aborts immediately even without checkpoint", func(t *testing.T) {
		const total = 64
		names := make([]string, total)
		for i := range total {
			names[i] = fmt.Sprintf("cancel-span-%02d", i)
		}
		input := buildNamedSpanRecordsJSONL(t, names)

		for _, returnPermAfterCancel := range []bool{false, true} {
			name := "sink_returns_ctx_canceled"
			if returnPermAfterCancel {
				name = "sink_returns_permanent_after_cancel"
			}
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				calls := 0
				sink := &funcTraceSink{
					onTraces: func(_ context.Context, _ ptrace.Traces) error {
						calls++
						if calls == 1 {
							// Full 64-record batch rejected permanently to trigger bisection.
							return &PermanentError{Err: errors.New("poison in batch")}
						}
						// Cancel context on the very first bisected half ([0..31]); must NOT
						// descend further or invoke [32..63] even with Checkpoint == nil.
						cancel()
						if returnPermAfterCancel {
							return &PermanentError{Err: errors.New("poison in left half")}
						}
						return ctx.Err()
					},
				}

				_, err := Replay(ctx, strings.NewReader(input), sink, Options{BatchSize: total})
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Replay err = %v, want context.Canceled", err)
				}
				if calls != 2 {
					t.Fatalf("export calls = %d, want 2 (must stop bisecting immediately once ctx is canceled)", calls)
				}
			})
		}
	})

	t.Run("gRPC oversize ResourceExhausted bisects multi-record batches while rate-limit ResourceExhausted stays transient", func(t *testing.T) {
		t.Run("oversize batch exceeding gRPC MaxRecvMsgSize splits and delivers all valid records", func(t *testing.T) {
			// Build 8 spans (~450 bytes each) so an 8-span batch (>3.5 KiB) exceeds the
			// server's 1.6 KiB MaxRecvMsgSize while 2-span sub-batches fit cleanly.
			padding := strings.Repeat("x", 350)
			names := make([]string, 8)
			for i := range 8 {
				names[i] = fmt.Sprintf("oversize-%d-%s", i, padding)
			}
			input := buildNamedSpanRecordsJSONL(t, names)

			svc := newHermeticOTLPGRPCServer(nil)
			addr := startHermeticOTLPGRPCServer(t, svc, grpc.MaxRecvMsgSize(1600))
			sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{MaxAttempts: 3})
			if err != nil {
				t.Fatalf("NewOTLPGRPCSink: %v", err)
			}
			defer sink.Close()

			ckpt := filepath.Join(t.TempDir(), "grpc-oversize.ckpt")
			sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
				BatchSize:  8,
				Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:grpc-oversize"},
			})
			if err != nil {
				t.Fatalf("Replay(gRPC oversize batch) failed: %v", err)
			}
			if sum.ReplayedSpans != 8 || sum.FailedExport != 0 {
				t.Fatalf("Summary = %+v, want ReplayedSpans=8 FailedExport=0", sum)
			}
			svc.mu.Lock()
			gotItems := slices.Clone(svc.items)
			svc.mu.Unlock()
			if !slices.Equal(gotItems, names) {
				t.Fatalf("delivered %d items, want all 8 in exact order", len(gotItems))
			}

			// Verify explicit transport overflow phrasings ("exceeds max message size", "max_message_size") bisect cleanly.
			for _, overflowMsg := range []string{
				"exceeds max message size (4194304)",
				"rpc payload exceeds max_message_size",
			} {
				msgNames := []string{"ms-0", "ms-1", "ms-2", "ms-3"}
				msgInput := buildNamedSpanRecordsJSONL(t, msgNames)
				msgSvc := newHermeticOTLPGRPCServer(nil)
				var msgDelivered []string
				msgSvc.onTraces = func(_ context.Context, td ptrace.Traces) (ptraceotlp.ExportResponse, error) {
					got := extractSpanNames(td)
					if len(got) > 2 {
						return ptraceotlp.NewExportResponse(), status.Error(codes.ResourceExhausted, overflowMsg)
					}
					msgSvc.mu.Lock()
					msgDelivered = append(msgDelivered, got...)
					msgSvc.mu.Unlock()
					return ptraceotlp.NewExportResponse(), nil
				}
				msgAddr := startHermeticOTLPGRPCServer(t, msgSvc)
				msgSink, err := NewOTLPGRPCSink("http://"+msgAddr, OTLPGRPCSinkOptions{MaxAttempts: 3})
				if err != nil {
					t.Fatal(err)
				}
				defer msgSink.Close()
				msgSum, err := Replay(context.Background(), strings.NewReader(msgInput), msgSink, Options{BatchSize: 4})
				if err != nil || msgSum.ReplayedSpans != 4 {
					t.Fatalf("Replay(%q) = (%+v, %v), want 4 replayed spans", overflowMsg, msgSum, err)
				}
				if !slices.Equal(msgDelivered, msgNames) {
					t.Fatalf("msgDelivered(%q) = %v, want %v", overflowMsg, msgDelivered, msgNames)
				}
			}
		})

		t.Run("single record exceeding gRPC MaxRecvMsgSize fails without advancing checkpoint", func(t *testing.T) {
			hugeSpan := "huge-" + strings.Repeat("z", 2500)
			singleInput := buildNamedSpanRecordsJSONL(t, []string{hugeSpan})

			svc := newHermeticOTLPGRPCServer(nil)
			addr := startHermeticOTLPGRPCServer(t, svc, grpc.MaxRecvMsgSize(1600))
			sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{MaxAttempts: 3})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()

			ckptSingle := filepath.Join(t.TempDir(), "single-oversize.ckpt")
			sumSingle, err := Replay(context.Background(), strings.NewReader(singleInput), sink, Options{
				BatchSize:  1,
				Checkpoint: &CheckpointConfig{Path: ckptSingle, Source: "file:single-oversize"},
			})
			if err == nil {
				t.Fatal("Replay succeeded on single oversize record, want non-permanent failure")
			}
			if sumSingle.ReplayedSpans != 0 || sumSingle.FailedExport != 1 {
				t.Fatalf("Summary = %+v, want ReplayedSpans=0 FailedExport=1", sumSingle)
			}
			if _, statErr := os.Stat(ckptSingle); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("checkpoint file %q was written on single-record oversize failure (statErr=%v), want untouched", ckptSingle, statErr)
			}

			// Also verify a 2-record batch [small-0, huge] bisects, checkpoints small-0 (Next=1),
			// and stops on huge (len==1) WITHOUT advancing Next to 2!
			pairInput := buildNamedSpanRecordsJSONL(t, []string{"small-0", hugeSpan})
			ckptPair := filepath.Join(t.TempDir(), "pair-oversize.ckpt")
			sumPair, err := Replay(context.Background(), strings.NewReader(pairInput), sink, Options{
				BatchSize:  2,
				Checkpoint: &CheckpointConfig{Path: ckptPair, Source: "file:pair-oversize"},
			})
			if err == nil {
				t.Fatal("Replay succeeded on [small-0, huge], want failure on record 1")
			}
			if sumPair.ReplayedSpans != 1 || sumPair.FailedExport != 1 {
				t.Fatalf("pair Summary = %+v, want ReplayedSpans=1 FailedExport=1", sumPair)
			}
			rawCkpt, err := os.ReadFile(ckptPair)
			if err != nil {
				t.Fatalf("reading pair checkpoint: %v", err)
			}
			var state checkpointState
			if err := json.Unmarshal(rawCkpt, &state); err != nil {
				t.Fatalf("unmarshaling pair checkpoint: %v", err)
			}
			if state.Next != 1 || state.Handled != 1 {
				t.Fatalf("checkpoint state = {Next:%d, Handled:%d}, want {Next:1, Handled:1} (oversize record 1 must remain uncheckpointed)", state.Next, state.Handled)
			}
		})

		t.Run("L7 TLS HTTP/2 413 byte-limit proxy in front of grpc.Server.ServeHTTP bisects oversize batches and preserves single-record checkpoint", func(t *testing.T) {
			svc := newHermeticOTLPGRPCServer(nil)
			gs := newHermeticGRPCServer(svc)
			defer gs.Stop()

			var (
				maxBodyBytes  atomic.Int64
				proxy413Count atomic.Int64
			)
			maxBodyBytes.Store(1800)

			proxySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				limit := maxBodyBytes.Load()
				body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if int64(len(body)) > limit {
					proxy413Count.Add(1)
					http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				gs.ServeHTTP(w, r)
			}))
			proxySrv.EnableHTTP2 = true
			proxySrv.StartTLS()
			defer proxySrv.Close()

			caPool, err := LoadOTLPCAFile(writeTestFile(t, "h2-proxy-ca.pem", serverCertPEM(proxySrv)))
			if err != nil {
				t.Fatalf("LoadOTLPCAFile: %v", err)
			}
			sink, err := NewOTLPGRPCSink(proxySrv.URL, OTLPGRPCSinkOptions{
				RootCAs:     caPool,
				MaxAttempts: 3,
			})
			if err != nil {
				t.Fatalf("NewOTLPGRPCSink: %v", err)
			}
			defer sink.Close()
			var sleepCalls int
			sink.sleep = func(context.Context, time.Duration) error {
				sleepCalls++
				return nil
			}

			padding := strings.Repeat("p", 350)
			names := make([]string, 8)
			for i := range 8 {
				names[i] = fmt.Sprintf("h2-413-%d-%s", i, padding)
			}
			input := buildNamedSpanRecordsJSONL(t, names)
			ckpt := filepath.Join(t.TempDir(), "grpc-h2-413.ckpt")

			sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
				BatchSize:  8,
				Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:grpc-h2-413"},
			})
			if err != nil {
				t.Fatalf("Replay over TLS HTTP/2 413 proxy failed: %v", err)
			}
			if proxy413Count.Load() == 0 {
				t.Fatal("proxy413Count = 0, want >= 1 HTTP 413 rejection before bisection")
			}
			if sleepCalls != 0 {
				t.Fatalf("sleepCalls = %d, want 0 (HTTP 413 oversize must bisect immediately without retry backoff)", sleepCalls)
			}
			if sum.ReplayedSpans != 8 || sum.FailedExport != 0 {
				t.Fatalf("Summary = %+v, want ReplayedSpans=8 FailedExport=0", sum)
			}
			svc.mu.Lock()
			gotItems := slices.Clone(svc.items)
			svc.items = nil
			svc.mu.Unlock()
			if !slices.Equal(gotItems, names) {
				t.Fatalf("delivered %d items, want all 8 in exact order", len(gotItems))
			}

			// Resume confirms all 8 records were monotonically checkpointed.
			sumResume, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
				BatchSize:  8,
				Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:grpc-h2-413"},
			})
			if err != nil || sumResume.SkippedCheckpointed != 8 {
				t.Fatalf("resumed Replay = (%+v, %v), want 8 skipped_checkpointed", sumResume, err)
			}

			// Single record exceeding L7 HTTP 413 limit fails without advancing checkpoint,
			// and succeeds cleanly once the proxy limit is raised.
			singleHuge := "h2-single-" + strings.Repeat("q", 2500)
			singleInput := buildNamedSpanRecordsJSONL(t, []string{singleHuge})
			ckptSingle := filepath.Join(t.TempDir(), "grpc-h2-413-single.ckpt")
			if _, err := Replay(context.Background(), strings.NewReader(singleInput), sink, Options{
				BatchSize:  1,
				Checkpoint: &CheckpointConfig{Path: ckptSingle, Source: "file:grpc-h2-413-single"},
			}); err == nil {
				t.Fatal("want error when single record exceeds HTTP 413 proxy limit")
			}
			if _, statErr := os.Stat(ckptSingle); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("single-record HTTP 413 wrote checkpoint %q (statErr=%v), want untouched", ckptSingle, statErr)
			}
			maxBodyBytes.Store(16384)
			sumRecovered, err := Replay(context.Background(), strings.NewReader(singleInput), sink, Options{
				BatchSize:  1,
				Checkpoint: &CheckpointConfig{Path: ckptSingle, Source: "file:grpc-h2-413-single"},
			})
			if err != nil || sumRecovered.ReplayedSpans != 1 || sumRecovered.SkippedCheckpointed != 0 {
				t.Fatalf("recovered Replay = (%+v, %v), want ReplayedSpans=1 SkippedCheckpointed=0", sumRecovered, err)
			}
		})

		t.Run("rate-limit and quota ResourceExhausted retry transiently without bisecting or advancing checkpoint", func(t *testing.T) {
			names := []string{"rl-0", "rl-1", "rl-2", "rl-3"}
			input := buildNamedSpanRecordsJSONL(t, names)

			msgSizeQuotaWithRetry, err := status.New(codes.ResourceExhausted, "Quota exceeded for quota metric 'Ingested message size per minute'").WithDetails(&errdetails.RetryInfo{
				RetryDelay: durationpb.New(5 * time.Millisecond),
			})
			if err != nil {
				t.Fatal(err)
			}
			largerThanMaxWithQuotaFailure, err := status.New(codes.ResourceExhausted, "received message larger than max quota").WithDetails(&errdetails.QuotaFailure{
				Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:demo", Description: "rate"}},
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, tc := range []struct {
				name string
				err  error
			}{
				{"quota exceeded", status.Error(codes.ResourceExhausted, "quota exceeded for project")},
				{"rate limit exceeded", status.Error(codes.ResourceExhausted, "rate limit exceeded")},
				{"quota metric mentioning message size without details", status.Error(codes.ResourceExhausted, "Quota exceeded for quota metric 'Ingested message size per minute'")},
				{"quota metric mentioning message size with RetryInfo", msgSizeQuotaWithRetry.Err()},
				{"QuotaFailure detail overrides larger than max phrase", largerThanMaxWithQuotaFailure.Err()},
			} {
				t.Run(tc.name, func(t *testing.T) {
					svc := newHermeticOTLPGRPCServer(map[string][]grpcScriptedStep{
						"traces": {{err: tc.err}},
					})
					addr := startHermeticOTLPGRPCServer(t, svc)
					sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{MaxAttempts: 2})
					if err != nil {
						t.Fatal(err)
					}
					defer sink.Close()
					sink.sleep = noSleep

					ckpt := filepath.Join(t.TempDir(), "grpc-ratelimit.ckpt")
					_, err = Replay(context.Background(), strings.NewReader(input), sink, Options{
						BatchSize:  4,
						Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:grpc-ratelimit"},
					})
					if err == nil {
						t.Fatal("want transient rate-limit error")
					}
					svc.mu.Lock()
					calls := svc.calls["traces"]
					svc.scripts = nil
					svc.items = nil
					svc.mu.Unlock()
					// MaxAttempts=2 -> 2 attempts on the full 4-record batch, zero bisection!
					if calls != 2 {
						t.Fatalf("calls = %d, want 2 transient attempts without bisection", calls)
					}

					sum, err := Replay(context.Background(), strings.NewReader(input), sink, Options{
						BatchSize:  4,
						Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:grpc-ratelimit"},
					})
					if err != nil || sum.ReplayedSpans != 4 || sum.SkippedCheckpointed != 0 {
						t.Fatalf("retry Replay = (%+v, %v), want 4 replayed and 0 skipped_checkpointed", sum, err)
					}
				})
			}
		})
	})
}

type funcTraceSink struct {
	onTraces func(context.Context, ptrace.Traces) error
}

func (s *funcTraceSink) ExportTraces(ctx context.Context, td ptrace.Traces) error {
	return s.onTraces(ctx, td)
}

func (s *funcTraceSink) ExportLogs(context.Context, plog.Logs) error { return nil }

func (s *funcTraceSink) ExportMetrics(context.Context, pmetric.Metrics) error { return nil }

func TestReplayBigQueryBatchCoalescingAndCheckpointMonotonicity(t *testing.T) {
	// Verify ReplayBigQuery coalesces batches and updates v2 BigQuery cursor digests monotonically.
	makeRowKey := func(payload string) string {
		raw, err := json.Marshal(map[string]any{
			"error_code":    "OVERSIZE_ROW",
			"error_message": "too big",
			"raw_payload":   payload,
			"signal":        "spans",
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	p0 := sampleSpanJSON(t, "bq-0")
	p1 := sampleSpanJSON(t, "bq-1")
	p2 := sampleSpanJSON(t, "bq-poison")
	p3 := sampleSpanJSON(t, "bq-3")
	keys := []string{makeRowKey(p0), makeRowKey(p1), makeRowKey(p2), makeRowKey(p3)}
	grpSHA := prefixDigest(keys)

	buildRows := func(startOrd int) []map[string]any {
		payloads := []string{p0, p1, p2, p3}
		var out []map[string]any
		for ord := startOrd; ord < len(payloads); ord++ {
			pfx := prefixDigest(keys[:ord+1])
			out = append(out, map[string]any{
				"f": []map[string]any{
					{"v": "1760176800000000"}, // ingest_micros
					{"v": "100"},              // row_fp
					{"v": fmt.Sprintf("%d", ord)},
					{"v": keys[ord]},
					{"v": "4"},
					{"v": pfx},
					{"v": grpSHA},
					{"v": "spans"},
					{"v": "OVERSIZE_ROW"},
					{"v": "too big"},
					{"v": "svc"},
					{"v": nil},
					{"v": nil},
					{"v": payloads[ord]},
					{"v": nil},
				},
			})
		}
		return out
	}

	var (
		bqMu       sync.Mutex
		queryCount int
	)
	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/queries") {
			bqMu.Lock()
			queryCount++
			qNum := queryCount
			bqMu.Unlock()
			var rows []map[string]any
			if qNum == 1 {
				rows = buildRows(0)
			} else {
				rows = buildRows(4) // all 4 already handled on server!
			}
			resp := map[string]any{
				"jobComplete":  true,
				"jobReference": map[string]any{"projectId": "proj", "jobId": fmt.Sprintf("q-%d", qNum), "location": "US"},
				"schema": map[string]any{
					"fields": []map[string]any{
						{"name": "ingest_time_us", "type": "INTEGER"},
						{"name": "row_fp", "type": "INTEGER"},
						{"name": "row_ord", "type": "INTEGER"},
						{"name": "row_key", "type": "STRING"},
						{"name": "group_size", "type": "INTEGER"},
						{"name": "prefix_sha256", "type": "STRING"},
						{"name": "group_sha256", "type": "STRING"},
						{"name": "signal", "type": "STRING"},
						{"name": "error_code", "type": "STRING"},
						{"name": "error_message", "type": "STRING"},
						{"name": "service_name", "type": "STRING"},
						{"name": "trace_id", "type": "STRING"},
						{"name": "span_id", "type": "STRING"},
						{"name": "raw_payload", "type": "STRING"},
						{"name": "payload_ref_uri", "type": "STRING"},
					},
				},
				"totalRows": fmt.Sprintf("%d", len(rows)),
				"rows":      rows,
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"proj","datasetId":"otel"},"location":"US"}`))
	}))
	defer bqSrv.Close()

	svc := newHermeticOTLPGRPCServer(nil)
	svc.onTraces = func(_ context.Context, td ptrace.Traces) (ptraceotlp.ExportResponse, error) {
		if slices.Contains(extractSpanNames(td), "bq-poison") {
			return ptraceotlp.NewExportResponse(), status.Error(codes.InvalidArgument, "poison")
		}
		return ptraceotlp.NewExportResponse(), nil
	}
	addr := startHermeticOTLPGRPCServer(t, svc)
	sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	ckpt := filepath.Join(t.TempDir(), "bq-batch.ckpt")
	sum, err := ReplayBigQuery(
		context.Background(),
		BigQuerySource{Project: "proj", Dataset: "otel"},
		sink,
		Options{BatchSize: 4, Checkpoint: &CheckpointConfig{Path: ckpt}},
		option.WithoutAuthentication(),
		option.WithEndpoint(bqSrv.URL+"/bigquery/v2/"),
	)
	if err == nil || sum.ReplayedSpans != 3 || sum.FailedExport != 1 {
		t.Fatalf("ReplayBigQuery = (%+v, %v), want 3 replayed and 1 failed", sum, err)
	}

	// Resume verifies saved checkpoint state (GroupCount=4, PrefixSHA256==GroupSHA256, Handled=4) parses cleanly.
	sum2, err2 := ReplayBigQuery(
		context.Background(),
		BigQuerySource{Project: "proj", Dataset: "otel"},
		sink,
		Options{BatchSize: 4, Checkpoint: &CheckpointConfig{Path: ckpt}},
		option.WithoutAuthentication(),
		option.WithEndpoint(bqSrv.URL+"/bigquery/v2/"),
	)
	if err2 != nil || sum2.TotalRead != 0 {
		t.Fatalf("resumed ReplayBigQuery = (%+v, %v), want clean 0-row resume", sum2, err2)
	}
}

func TestOTLPHTTPSinkHTTP400StructuredAndTruncatedBodies(t *testing.T) {
	pbWithEmptyMsgAndSpoofedDetails, err := status.New(codes.InvalidArgument, "").WithDetails(&errdetails.BadRequest{
		FieldViolations: []*errdetails.BadRequest_FieldViolation{{
			Field:       "body",
			Description: "echoed log: http: request body too large",
		}},
	})
	if err != nil {
		t.Fatalf("status.WithDetails: %v", err)
	}
	pbEmptyMsgSpoofedBytes, err := proto.Marshal(pbWithEmptyMsgAndSpoofedDetails.Proto())
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}

	oversized400JSON := []byte(`{"details":"` + strings.Repeat("x", otlpMaxResponseBytes+64) + `","message":"http: request body too large"}`)

	cases := []struct {
		name           string
		contentType    string
		body           []byte
		wantPermanent  bool
		wantSplittable bool
		wantErrSubstr  string
	}{
		{
			name:           "json non-message details spoofing remains permanent",
			contentType:    "application/json",
			body:           []byte(`{"code":3,"message":"invalid trace_id","details":["echoed attribute: http: request body too large"]}`),
			wantPermanent:  true,
			wantSplittable: false,
		},
		{
			name:           "json empty message with details spoofing remains permanent",
			contentType:    "application/json",
			body:           []byte(`{"code":3,"message":"","details":["echoed attribute: http: request body too large"]}`),
			wantPermanent:  true,
			wantSplittable: false,
		},
		{
			name:           "json nested error.details spoofing remains permanent",
			contentType:    "application/json",
			body:           []byte(`{"error":{"code":400,"message":"invalid","details":["http: request body too large"]}}`),
			wantPermanent:  true,
			wantSplittable: false,
		},
		{
			name:           "json array remains permanent",
			contentType:    "application/json",
			body:           []byte(`["http: request body too large"]`),
			wantPermanent:  true,
			wantSplittable: false,
		},
		{
			name:           "protobuf empty message with Details spoofing remains permanent",
			contentType:    otlpProtobufContentType,
			body:           pbEmptyMsgSpoofedBytes,
			wantPermanent:  true,
			wantSplittable: false,
		},
		{
			name:           "json nested error.message with unicode escape is splittable",
			contentType:    "application/json; charset=utf-8",
			body:           []byte(`{"error":{"code":400,"message":"http\u003a request body too large"}}`),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "json flat error string with unicode escape is splittable",
			contentType:    "application/json",
			body:           []byte(`{"error":"http\u003a request body too large"}`),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "json top-level string is splittable",
			contentType:    "application/json",
			body:           []byte(`"http\u003a request body too large"`),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "application/problem+json detail is splittable",
			contentType:    "application/problem+json; charset=utf-8",
			body:           []byte(`{"type":"about:blank","title":"Bad Request","status":400,"detail":"http\u003a request body too large"}`),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "application/problem+json explicit non-matching message overrides detail",
			contentType:    "application/problem+json",
			body:           []byte(`{"title":"Bad Request","message":"invalid schema","detail":"echoed: http: request body too large"}`),
			wantPermanent:  true,
			wantSplittable: false,
		},
		{
			name:           "plus-json media type nested error.message is splittable",
			contentType:    "application/vnd.api+json",
			body:           []byte(`{"error":{"code":400,"message":"http\u003a request body too large"}}`),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "plain-text body stamped with json content-type falls back to splittable",
			contentType:    "application/json",
			body:           []byte("http: request body too large\n"),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "plain-text body stamped with protobuf content-type falls back to splittable",
			contentType:    otlpProtobufContentType,
			body:           []byte("http: request body too large\n"),
			wantPermanent:  false,
			wantSplittable: true,
		},
		{
			name:           "oversized 400 body exceeding 1 MiB fails closed as non-permanent",
			contentType:    "application/json",
			body:           oversized400JSON,
			wantPermanent:  false,
			wantSplittable: false,
			wantErrSubstr:  "exceeds 1048576 bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()

			sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()

			err = sink.ExportLogs(context.Background(), plog.NewLogs())
			if err == nil {
				t.Fatal("ExportLogs succeeded, want HTTP 400 error")
			}
			if got := isPermanent(err); got != tc.wantPermanent {
				t.Fatalf("isPermanent(%v) = %v, want %v", err, got, tc.wantPermanent)
			}
			if got := isSplittableBatch(err); got != tc.wantSplittable {
				t.Fatalf("isSplittableBatch(%v) = %v, want %v", err, got, tc.wantSplittable)
			}
			if tc.wantErrSubstr != "" && !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantErrSubstr)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("calls = %d, want 1 (no transport retry backoff)", got)
			}
		})
	}

	t.Run("oversized_400_body_preserves_checkpoint_and_recovers", func(t *testing.T) {
		input := buildNamedSpanRecordsJSONL(t, []string{"oversize-400-body-0"})
		var (
			failOversize atomic.Bool
			mu           sync.Mutex
			delivered    []string
		)
		failOversize.Store(true)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			plain, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if failOversize.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(oversized400JSON)
				return
			}
			req := ptraceotlp.NewExportRequest()
			if err := req.UnmarshalProto(plain); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			delivered = append(delivered, extractSpanNames(req.Traces())...)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()

		ckpt := filepath.Join(t.TempDir(), "oversized-400.ckpt")
		opts := Options{
			BatchSize:  DefaultBatchSize,
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:oversized-400"},
		}
		sum1, err1 := Replay(context.Background(), strings.NewReader(input), sink, opts)
		if err1 == nil || !strings.Contains(err1.Error(), "exceeds 1048576 bytes") {
			t.Fatalf("run 1 = (%+v, %v), want oversized 400 non-permanent error", sum1, err1)
		}
		if sum1.ReplayedSpans != 0 || sum1.FailedExport != 1 {
			t.Fatalf("run 1 sum = %+v, want ReplayedSpans=0 FailedExport=1", sum1)
		}
		if _, statErr := os.Stat(ckpt); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("run 1 wrote checkpoint %q (statErr=%v), want untouched", ckpt, statErr)
		}

		failOversize.Store(false)
		sum2, err2 := Replay(context.Background(), strings.NewReader(input), sink, opts)
		if err2 != nil {
			t.Fatalf("run 2 failed: %v (sum=%+v)", err2, sum2)
		}
		if sum2.ReplayedSpans != 1 || sum2.SkippedCheckpointed != 0 || sum2.FailedExport != 0 {
			t.Fatalf("run 2 sum = %+v, want ReplayedSpans=1 SkippedCheckpointed=0 FailedExport=0", sum2)
		}
		mu.Lock()
		got := slices.Clone(delivered)
		mu.Unlock()
		if !slices.Equal(got, []string{"oversize-400-body-0"}) {
			t.Fatalf("delivered = %v, want [oversize-400-body-0]", got)
		}
	})

	t.Run("mid_body_read_error_on_400_fails_closed_and_preserves_checkpoint", func(t *testing.T) {
		input := buildNamedSpanRecordsJSONL(t, []string{"truncated-read-400-0"})
		var (
			failRead  atomic.Bool
			calls     atomic.Int32
			mu        sync.Mutex
			delivered []string
		)
		failRead.Store(true)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			plain, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if failRead.Load() {
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "hijack unsupported", http.StatusInternalServerError)
					return
				}
				conn, buf, err := hj.Hijack()
				if err != nil {
					return
				}
				_, _ = buf.WriteString("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 256\r\nConnection: close\r\n\r\n{\"code\":3,\"message\":\"")
				_ = buf.Flush()
				_ = conn.Close()
				return
			}
			req := ptraceotlp.NewExportRequest()
			if err := req.UnmarshalProto(plain); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			delivered = append(delivered, extractSpanNames(req.Traces())...)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()

		directErr := sink.ExportLogs(context.Background(), plog.NewLogs())
		if directErr == nil {
			t.Fatal("ExportLogs succeeded, want mid-body read error")
		}
		if isPermanent(directErr) {
			t.Fatalf("isPermanent(%v) = true, want false on truncated HTTP 400 body read", directErr)
		}
		if isSplittableBatch(directErr) {
			t.Fatalf("isSplittableBatch(%v) = true, want false on truncated HTTP 400 body read", directErr)
		}
		if !strings.Contains(directErr.Error(), "reading 400 Bad Request response body") {
			t.Fatalf("directErr = %q, want reading 400 response body context", directErr.Error())
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("direct calls = %d, want 1", got)
		}

		ckpt := filepath.Join(t.TempDir(), "truncated-read-400.ckpt")
		opts := Options{
			BatchSize:  DefaultBatchSize,
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:truncated-read-400"},
		}
		sum1, err1 := Replay(context.Background(), strings.NewReader(input), sink, opts)
		if err1 == nil || !strings.Contains(err1.Error(), "reading 400 Bad Request response body") {
			t.Fatalf("run 1 = (%+v, %v), want HTTP 400 body read error", sum1, err1)
		}
		if sum1.ReplayedSpans != 0 || sum1.FailedExport != 1 {
			t.Fatalf("run 1 sum = %+v, want ReplayedSpans=0 FailedExport=1", sum1)
		}
		if _, statErr := os.Stat(ckpt); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("run 1 wrote checkpoint %q (statErr=%v), want untouched", ckpt, statErr)
		}

		failRead.Store(false)
		sum2, err2 := Replay(context.Background(), strings.NewReader(input), sink, opts)
		if err2 != nil {
			t.Fatalf("run 2 failed: %v (sum=%+v)", err2, sum2)
		}
		if sum2.ReplayedSpans != 1 || sum2.SkippedCheckpointed != 0 || sum2.FailedExport != 0 {
			t.Fatalf("run 2 sum = %+v, want ReplayedSpans=1 SkippedCheckpointed=0 FailedExport=0", sum2)
		}
		mu.Lock()
		got := slices.Clone(delivered)
		mu.Unlock()
		if !slices.Equal(got, []string{"truncated-read-400-0"}) {
			t.Fatalf("delivered = %v, want [truncated-read-400-0]", got)
		}
	})
}
