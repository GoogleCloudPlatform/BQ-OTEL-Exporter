// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
					for _, n := range batchNames {
						if !slices.Contains(delivered, n) {
							delivered = append(delivered, n)
						}
					}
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
	})

	t.Run("auth and transient errors never bisect and never advance checkpoint", func(t *testing.T) {
		names := []string{"a0", "a1", "a2", "a3"}
		input := buildNamedSpanRecordsJSONL(t, names)

		for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.Unavailable, codes.DeadlineExceeded} {
			t.Run("gRPC_"+code.String(), func(t *testing.T) {
				svc := newHermeticOTLPGRPCServer(map[string][]grpcScriptedStep{
					"traces": {{err: status.Error(code, "fail")}},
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
				svc.mu.Unlock()
				if calls != 1 {
					t.Fatalf("calls = %d, want 1 (must not bisect on %s)", calls, code)
				}

				// Now allow requests to succeed and verify all 4 records were left uncheckpointed.
				okSvc := newHermeticOTLPGRPCServer(nil)
				okAddr := startHermeticOTLPGRPCServer(t, okSvc)
				// Re-bind to same port not needed if we clear script on svc!
				_ = okAddr
				svc.mu.Lock()
				svc.scripts = nil
				svc.items = nil
				svc.mu.Unlock()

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
}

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
