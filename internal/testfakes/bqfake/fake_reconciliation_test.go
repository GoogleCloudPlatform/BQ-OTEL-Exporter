// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bqfake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestServerHybridSequenceBitmapAndTier2CustomInsertIDs(t *testing.T) {
	synthInsertID := func(seed string) string {
		sum := sha256.Sum256([]byte(seed))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:16])
	}

	t.Run("Tier1SequenceBitmapExceedsTwoMillionWithoutSaturation", func(t *testing.T) {
		chunks := make(map[sequenceChunkKey]*sequenceBitmapChunk)
		var unique int64
		// Exercise 2,100,000 sequential IDs (> DefaultMaxUniqueAckedRows = 2,000,000)
		// plus sparse high-offset IDs within DefaultMaxSequenceBitmapChunks (1,024 chunks).
		for seq := range uint64(2_100_000) {
			sk := extractedSequenceKey{domain: seqDomainLogEdgeInsertID, seq: seq, ok: true}
			isNew, fallback, sat, _, satUnit := recordSequenceBit(chunks, sk, false, unique, DefaultMaxUniqueAckedRows, nil, 0)
			if sat || satUnit != "" || fallback || !isNew {
				t.Fatalf("seq %d: isNew=%v fallback=%v sat=%v satUnit=%q, want true/false/false/\"\"", seq, isNew, fallback, sat, satUnit)
			}
			unique++
		}
		for _, sparseSeq := range []uint64{2_800_000_000, 1 << 36, 1 << 42} {
			sk := extractedSequenceKey{domain: seqDomainSpan, seq: sparseSeq, ok: true}
			isNew, fallback, sat, _, satUnit := recordSequenceBit(chunks, sk, false, unique, DefaultMaxUniqueAckedRows, nil, 0)
			if sat || satUnit != "" || fallback || !isNew {
				t.Fatalf("sparseSeq %d: isNew=%v fallback=%v sat=%v satUnit=%q, want true/false/false/\"\"", sparseSeq, isNew, fallback, sat, satUnit)
			}
			unique++
		}
		if unique != 2_100_003 {
			t.Fatalf("unique = %d, want 2100003", unique)
		}
		if len(chunks) > 40 {
			t.Fatalf("allocated chunk count = %d, want <= 40 (~320 KiB)", len(chunks))
		}
		for _, dupSeq := range []uint64{0, 65535, 65536, 2_099_999} {
			sk := extractedSequenceKey{domain: seqDomainLogEdgeInsertID, seq: dupSeq, ok: true}
			isNew, fallback, sat, _, satUnit := recordSequenceBit(chunks, sk, false, unique, DefaultMaxUniqueAckedRows, nil, 0)
			if sat || satUnit != "" || fallback || isNew {
				t.Fatalf("replay seq %d: isNew=%v fallback=%v sat=%v satUnit=%q, want false/false/false/\"\"", dupSeq, isNew, fallback, sat, satUnit)
			}
		}
		// Tagged chunks must report fallback=true on differing exact identity tags and replay on matching tag.
		skTag1 := extractedSequenceKey{domain: seqDomainLogAccess, seq: 7, hasTag: true, tag: "id1:11112222aaaaaaaaaaaaaa", ok: true}
		isNew1, fallback1, sat1, _, satUnit1 := recordSequenceBit(chunks, skTag1, false, unique, DefaultMaxUniqueAckedRows, nil, 0)
		if !isNew1 || fallback1 || sat1 || satUnit1 != "" {
			t.Fatalf("tagged initial: isNew=%v fallback=%v sat=%v satUnit=%q, want true/false/false/\"\"", isNew1, fallback1, sat1, satUnit1)
		}
		isNewDup, fallbackDup, satDup, _, satUnitDup := recordSequenceBit(chunks, skTag1, false, unique+1, DefaultMaxUniqueAckedRows, nil, 0)
		if isNewDup || fallbackDup || satDup || satUnitDup != "" {
			t.Fatalf("tagged replay: isNew=%v fallback=%v sat=%v satUnit=%q, want false/false/false/\"\"", isNewDup, fallbackDup, satDup, satUnitDup)
		}
		skTag2 := extractedSequenceKey{domain: seqDomainLogAccess, seq: 7, hasTag: true, tag: "id1:33334444bbbbbbbbbbbbbb", ok: true}
		isNew2, fallback2, sat2, _, satUnit2 := recordSequenceBit(chunks, skTag2, false, unique+1, DefaultMaxUniqueAckedRows, nil, 0)
		if isNew2 || !fallback2 || sat2 || satUnit2 != "" {
			t.Fatalf("tagged collision: isNew=%v fallback=%v sat=%v satUnit=%q, want false/true/false/\"\"", isNew2, fallback2, sat2, satUnit2)
		}
	})

	t.Run("Tier1AndTier2EndToEndOverAppendRows", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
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
		logStream, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(otel_logs): %v", err)
		}
		t.Cleanup(func() { _ = logStream.Close() })

		// 1. Custom insert_ids sharing the exact 2026-01-01T00:00:00Z timestamp MUST NOT
		// collapse into a single Tier 1 timestamp slot; they fall through to Tier 2.
		baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		baseUnixNano := baseTime.UnixNano()

		encodeCustomInsertIDLog := func(customID string, recvNano int64) []byte {
			t.Helper()
			b, encErr := logEnc.Encode(transform.Row{
				"timestamp":               baseUnixNano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          baseUnixNano,
				"observed_time_unix_nano": baseUnixNano + 1_000_000,
				"receive_time":            recvNano / 1000,
				"receive_time_unix_nano":  recvNano,
				"event_name":              "http.server.request",
				"log_name":                "projects/test-project/logs/otel",
				"insert_id":               customID,
			})
			if encErr != nil {
				t.Fatalf("Encode(%s): %v", customID, encErr)
			}
			return b
		}

		r1 := encodeCustomInsertIDLog("id-1", 1000)
		r2 := encodeCustomInsertIDLog("id-2", 1000)
		r3 := encodeCustomInsertIDLog("id-3", 1000)
		r1Replay := encodeCustomInsertIDLog("id-1", 9000) // different receive_time

		res1, err := logStream.AppendRows(ctx, [][]byte{r1, r2, r3, r1Replay})
		if err != nil {
			t.Fatalf("AppendRows custom insert_ids: %v", err)
		}
		if _, err := res1.GetResult(ctx); err != nil {
			t.Fatalf("GetResult custom insert_ids: %v", err)
		}
		if gotAcked := srv.AckedRowsForTable("otel_logs"); gotAcked != 4 {
			t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 4", gotAcked)
		}
		if gotUnique := srv.UniqueAckedRowsForTable("otel_logs"); gotUnique != 3 {
			t.Fatalf("UniqueAckedRowsForTable(otel_logs) = %d, want 3 (id-1, id-2, id-3 distinct via Tier 2)", gotUnique)
		}

		// 2. Canonical generated edge-<16-lower-hex> access-log rows route to Tier 1 without adding Tier 2 hashes.
		_, tier2Before := srv.UniqueAckedTierCountsForTable("otel_logs")
		if tier2Before != 3 {
			t.Fatalf("Tier 2 hash count = %d, want 3", tier2Before)
		}

		encodeGeneratedEdgeAccessLog := func(seq uint64, recvNano int64) []byte {
			t.Helper()
			tNano := baseUnixNano + int64(seq)*100_000
			svc := generatedAccessLogServiceName(seq)
			b, encErr := logEnc.Encode(transform.Row{
				"timestamp":               tNano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          tNano,
				"observed_time_unix_nano": tNano + 1_000_000,
				"observed_timestamp":      (tNano + 1_000_000) / 1000,
				"receive_time":            recvNano / 1000,
				"receive_time_unix_nano":  recvNano,
				"severity_number":         generatedAccessLogSeverity(seq),
				"service_name":            svc,
				"event_name":              "http.server.request",
				"log_name":                svc,
				"insert_id":               fmt.Sprintf("edge-%016x", seq),
			})
			if encErr != nil {
				t.Fatalf("Encode(edge-%016x): %v", seq, encErr)
			}
			return b
		}

		e1 := encodeGeneratedEdgeAccessLog(1, 1000)
		e2 := encodeGeneratedEdgeAccessLog(2, 1000)
		e3 := encodeGeneratedEdgeAccessLog(3, 1000)
		e1Replay := encodeGeneratedEdgeAccessLog(1, 5000)
		res2, err := logStream.AppendRows(ctx, [][]byte{e1, e2, e3, e1Replay})
		if err != nil {
			t.Fatalf("AppendRows edge insert_ids: %v", err)
		}
		if _, err := res2.GetResult(ctx); err != nil {
			t.Fatalf("GetResult edge insert_ids: %v", err)
		}
		if gotUnique := srv.UniqueAckedRowsForTable("otel_logs"); gotUnique != 6 {
			t.Fatalf("UniqueAckedRowsForTable(otel_logs) after edge batch = %d, want 6 (3 Tier 2 + 3 Tier 1)", gotUnique)
		}
		tier1Chunks, tier2After := srv.UniqueAckedTierCountsForTable("otel_logs")
		if tier2After != tier2Before {
			t.Fatalf("Tier 2 hash map grew on generated edge-<hex> rows: got %d, want %d", tier2After, tier2Before)
		}
		if tier1Chunks != 1 {
			t.Fatalf("Tier 1 chunk count = %d, want 1", tier1Chunks)
		}

		// 2b. Producer-supplied edge-<16-hex> insert_id sharing a single ID across distinct
		// log identities (different timestamps, service_name, severity_number, log_name, or
		// non-generated trace/span IDs) MUST fall back to Tier 2 hashing rather than collapsing.
		t.Run("ProducerEdgeInsertIDWithDistinctIdentityUsesTier2AndDoesNotCollapse", func(t *testing.T) {
			srv2 := NewServer(t)
			srv2.SetDiscardRows(true)
			srv2.SetTrackUniqueAcked(true)

			cli2, err := managedwriter.NewClient(ctx, "test-project", srv2.WriteClientOptions()...)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			t.Cleanup(func() { _ = cli2.Close() })

			stream2, err := cli2.NewManagedStream(
				ctx,
				managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
				managedwriter.WithType(managedwriter.DefaultStream),
				managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
			)
			if err != nil {
				t.Fatalf("NewManagedStream(otel_logs): %v", err)
			}
			t.Cleanup(func() { _ = stream2.Close() })

			const sharedEdgeID = "edge-0000000000000001"
			// Four distinct logs stamped with the same edge- ID and different timestamps.
			pRows := make([][]byte, 0, 8)
			for k := range 4 {
				tNano := baseUnixNano + int64(k+10)*1_000_000_000
				b, encErr := logEnc.Encode(transform.Row{
					"timestamp":               tNano / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tNano,
					"observed_time_unix_nano": tNano + 1_000_000,
					"receive_time":            int64(1000 + k),
					"receive_time_unix_nano":  int64(1000+k) * 1000,
					"severity_number":         int64(9),
					"service_name":            "custom-producer-svc",
					"event_name":              "http.server.request",
					"log_name":                "custom-producer-svc",
					"insert_id":               sharedEdgeID,
				})
				if encErr != nil {
					t.Fatalf("Encode distinct ts[%d]: %v", k, encErr)
				}
				pRows = append(pRows, b)
			}
			// Additional row matching seq=1's timestamp, differing only in service_name/log_name/severity.
			seq1Nano := baseUnixNano + 100_000
			diffSvcRow, encErr := logEnc.Encode(transform.Row{
				"timestamp":               seq1Nano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          seq1Nano,
				"observed_time_unix_nano": seq1Nano + 1_000_000,
				"receive_time":            int64(2000),
				"receive_time_unix_nano":  int64(2_000_000),
				"severity_number":         int64(17),
				"service_name":            "other-custom-svc",
				"event_name":              "http.server.request",
				"log_name":                "other-custom-log",
				"insert_id":               sharedEdgeID,
			})
			if encErr != nil {
				t.Fatalf("Encode diffSvcRow: %v", encErr)
			}
			pRows = append(pRows, diffSvcRow)
			// Exact replay of first distinct timestamp row (different receive_time only) MUST still dedup.
			replayFirst, encErr := logEnc.Encode(transform.Row{
				"timestamp":               (baseUnixNano + 10_000_000_000) / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          baseUnixNano + 10_000_000_000,
				"observed_time_unix_nano": baseUnixNano + 10_001_000_000,
				"receive_time":            int64(9999),
				"receive_time_unix_nano":  int64(9_999_000),
				"severity_number":         int64(9),
				"service_name":            "custom-producer-svc",
				"event_name":              "http.server.request",
				"log_name":                "custom-producer-svc",
				"insert_id":               sharedEdgeID,
			})
			if encErr != nil {
				t.Fatalf("Encode replayFirst: %v", encErr)
			}
			pRows = append(pRows, replayFirst)

			r, err := stream2.AppendRows(ctx, pRows)
			if err != nil {
				t.Fatalf("AppendRows: %v", err)
			}
			if _, err := r.GetResult(ctx); err != nil {
				t.Fatalf("GetResult: %v", err)
			}
			if gotAcked := srv2.AckedRowsForTable("otel_logs"); gotAcked != 6 {
				t.Fatalf("AckedRowsForTable = %d, want 6", gotAcked)
			}
			if gotUnique := srv2.UniqueAckedRowsForTable("otel_logs"); gotUnique != 5 {
				t.Fatalf("UniqueAckedRowsForTable = %d, want 5 (4 distinct ts + 1 diff svc, 1 replay); collapsed producer edge- IDs!", gotUnique)
			}
			t1, t2 := srv2.UniqueAckedTierCountsForTable("otel_logs")
			if t1 != 0 || t2 != 5 {
				t.Fatalf("Tier counts = (tier1=%d, tier2=%d), want (0, 5)", t1, t2)
			}
		})

		// 2c. Valid generated access-log stream variants sharing the same seq/timestamp/edge- insert_id
		// across distinct (service_name, log_name, severity_number) tuples must not collapse in Tier 1.
		t.Run("AccessLogDistinctStreamsWithSameSeqAndEdgeInsertIDDoNotCollapse", func(t *testing.T) {
			encodeEdgeRow := func(svc, logName string, sev, recvNano int64) []byte {
				t.Helper()
				tNano := baseUnixNano + 100_000 // seq = 1
				b, encErr := logEnc.Encode(transform.Row{
					"timestamp":               tNano / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tNano,
					"observed_time_unix_nano": tNano + 1_000_000,
					"observed_timestamp":      (tNano + 1_000_000) / 1000,
					"receive_time":            recvNano / 1000,
					"receive_time_unix_nano":  recvNano,
					"severity_number":         sev,
					"service_name":            svc,
					"event_name":              "http.server.request",
					"log_name":                logName,
					"insert_id":               "edge-0000000000000001",
				})
				if encErr != nil {
					t.Fatalf("Encode(%s/%s/%d): %v", svc, logName, sev, encErr)
				}
				return b
			}

			srv2 := NewServer(t)
			srv2.SetDiscardRows(true)
			srv2.SetTrackUniqueAcked(true)

			cli2, err := managedwriter.NewClient(ctx, "test-project", srv2.WriteClientOptions()...)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			t.Cleanup(func() { _ = cli2.Close() })

			stream2, err := cli2.NewManagedStream(
				ctx,
				managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
				managedwriter.WithType(managedwriter.DefaultStream),
				managedwriter.WithSchemaDescriptor(logEnc.Descriptor()),
			)
			if err != nil {
				t.Fatalf("NewManagedStream(otel_logs): %v", err)
			}
			t.Cleanup(func() { _ = stream2.Close() })

			// Scenario A: two rows with the same seq/timestamp and edge- insert_id from two valid
			// generated services plus a real replay of row 1 -> 3 acked, 2 unique, 0 Tier 2 hashes.
			r1 := encodeEdgeRow("edge-ingress-gateway", "edge-ingress-gateway", 9, 1000)
			r2 := encodeEdgeRow("vpc-flow-proxy", "vpc-flow-proxy", 9, 1000)
			r1Replay := encodeEdgeRow("edge-ingress-gateway", "edge-ingress-gateway", 9, 5000)
			resA, err := stream2.AppendRows(ctx, [][]byte{r1, r2, r1Replay})
			if err != nil {
				t.Fatalf("AppendRows distinct services: %v", err)
			}
			if _, err := resA.GetResult(ctx); err != nil {
				t.Fatalf("GetResult distinct services: %v", err)
			}
			if gotAcked := srv2.AckedRowsForTable("otel_logs"); gotAcked != 3 {
				t.Fatalf("AckedRowsForTable(distinct services) = %d, want 3", gotAcked)
			}
			if gotUnique := srv2.UniqueAckedRowsForTable("otel_logs"); gotUnique != 2 {
				t.Fatalf("UniqueAckedRowsForTable(distinct services) = %d, want 2", gotUnique)
			}
			_, tier2Svc := srv2.UniqueAckedTierCountsForTable("otel_logs")
			if tier2Svc != 0 {
				t.Fatalf("Tier 2 hash count (distinct services) = %d, want 0", tier2Svc)
			}

			// Scenario B: distinct severity_number on same service + third valid service + replay of r2.
			rDiffSev := encodeEdgeRow("edge-ingress-gateway", "edge-ingress-gateway", 17, 1000)
			r3 := encodeEdgeRow("api-edge-envoy", "api-edge-envoy", 13, 1000)
			r2Replay := encodeEdgeRow("vpc-flow-proxy", "vpc-flow-proxy", 9, 9000)
			resB, err := stream2.AppendRows(ctx, [][]byte{rDiffSev, r3, r2Replay})
			if err != nil {
				t.Fatalf("AppendRows distinct severity/service: %v", err)
			}
			if _, err := resB.GetResult(ctx); err != nil {
				t.Fatalf("GetResult distinct severity/service: %v", err)
			}
			if gotAcked := srv2.AckedRowsForTable("otel_logs"); gotAcked != 6 {
				t.Fatalf("AckedRowsForTable(after severity/service) = %d, want 6", gotAcked)
			}
			if gotUnique := srv2.UniqueAckedRowsForTable("otel_logs"); gotUnique != 4 {
				t.Fatalf("UniqueAckedRowsForTable(after severity/service) = %d, want 4", gotUnique)
			}
			_, tier2Sev := srv2.UniqueAckedTierCountsForTable("otel_logs")
			if tier2Sev != 0 {
				t.Fatalf("Tier 2 hash count (valid generated streams) = %d, want 0", tier2Sev)
			}

			// Scenario C: trace-less !isEdge synthesized-id1 access-log rows sharing seq=1 across
			// distinct (service_name, log_name, severity_number) tuples plus a replay stay isolated in Tier 1.
			encodeAccessRow := func(svc, logName string, sev, recvNano int64, insertID string) []byte {
				t.Helper()
				tNano := baseUnixNano + 100_000
				b, encErr := logEnc.Encode(transform.Row{
					"timestamp":               tNano / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tNano,
					"observed_time_unix_nano": tNano + 1_000_000,
					"receive_time":            recvNano / 1000,
					"receive_time_unix_nano":  recvNano,
					"severity_number":         sev,
					"service_name":            svc,
					"event_name":              "http.server.request",
					"log_name":                logName,
					"insert_id":               insertID,
				})
				if encErr != nil {
					t.Fatalf("Encode access(%s/%s/%d): %v", svc, logName, sev, encErr)
				}
				return b
			}
			a1 := encodeAccessRow("edge-ingress-gateway", "edge-ingress-gateway", 9, 1000, synthInsertID("a1"))
			aDiffLog := encodeAccessRow("edge-ingress-gateway", "projects/test-project/logs/edge", 9, 1000, synthInsertID("aDiffLog"))
			aDiffSvc := encodeAccessRow("vpc-flow-proxy", "vpc-flow-proxy", 9, 1000, synthInsertID("aDiffSvc"))
			aDiffSev := encodeAccessRow("edge-ingress-gateway", "edge-ingress-gateway", 13, 1000, synthInsertID("aDiffSev"))
			a1Replay := encodeAccessRow("edge-ingress-gateway", "edge-ingress-gateway", 9, 7000, synthInsertID("a1"))
			resC, err := stream2.AppendRows(ctx, [][]byte{a1, aDiffLog, aDiffSvc, aDiffSev, a1Replay})
			if err != nil {
				t.Fatalf("AppendRows non-edge access streams: %v", err)
			}
			if _, err := resC.GetResult(ctx); err != nil {
				t.Fatalf("GetResult non-edge access streams: %v", err)
			}
			if gotAcked := srv2.AckedRowsForTable("otel_logs"); gotAcked != 11 {
				t.Fatalf("AckedRowsForTable(after non-edge access) = %d, want 11", gotAcked)
			}
			if gotUnique := srv2.UniqueAckedRowsForTable("otel_logs"); gotUnique != 8 {
				t.Fatalf("UniqueAckedRowsForTable(after non-edge access) = %d, want 8", gotUnique)
			}
			_, tier2Access := srv2.UniqueAckedTierCountsForTable("otel_logs")
			if tier2Access != 0 {
				t.Fatalf("Tier 2 hash count (non-edge access streams) = %d, want 0", tier2Access)
			}

			// Scenario D: !isEdge access row with mismatched timestamp != time_unix_nano/1000
			// must fall back to Tier 2 instead of colliding on seq.
			tNanoSeq1 := baseUnixNano + 100_000
			mismatchTSRow, encErr := logEnc.Encode(transform.Row{
				"timestamp":               tNanoSeq1/1000 + 1,
				"timestamp_source":        "event",
				"time_unix_nano":          tNanoSeq1,
				"observed_time_unix_nano": tNanoSeq1 + 1_000_000,
				"receive_time":            int64(8),
				"receive_time_unix_nano":  int64(8000),
				"severity_number":         int64(9),
				"service_name":            "edge-ingress-gateway",
				"event_name":              "http.server.request",
				"log_name":                "edge-ingress-gateway",
				"insert_id":               synthInsertID("mismatch-ts"),
			})
			if encErr != nil {
				t.Fatalf("Encode mismatchTSRow: %v", encErr)
			}
			resD, err := stream2.AppendRows(ctx, [][]byte{mismatchTSRow})
			if err != nil {
				t.Fatalf("AppendRows mismatchTSRow: %v", err)
			}
			if _, err := resD.GetResult(ctx); err != nil {
				t.Fatalf("GetResult mismatchTSRow: %v", err)
			}
			if gotUnique := srv2.UniqueAckedRowsForTable("otel_logs"); gotUnique != 9 {
				t.Fatalf("UniqueAckedRowsForTable(after timestamp mismatch) = %d, want 9", gotUnique)
			}
			_, tier2Final := srv2.UniqueAckedTierCountsForTable("otel_logs")
			if tier2Final != 1 {
				t.Fatalf("Tier 2 hash count (after timestamp mismatch) = %d, want 1", tier2Final)
			}
		})

		// 3. Verify all 4 canonical DefaultBaseTime (2026-01-01T00:00:00Z) Tier 1 domains end-to-end
		// over AppendRows with 0 Tier 2 hashes added, exact replay dedup, and saturation enforcement.
		canonicalTraceID := func(treeID uint64) string {
			lo := treeID + 1
			hi := 0x0102030405060708 ^ lo
			return fmt.Sprintf("%016x%016x", hi, lo)
		}
		canonicalSpanID := func(treeID, step uint64) string {
			return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
		}

		verifyDomainTier1 := func(
			t *testing.T,
			table string,
			tsSchema *storagepb.TableSchema,
			makeRow func(seq uint64, recvNano int64) transform.Row,
		) {
			t.Helper()
			dSrv := NewServer(t)
			dSrv.SetDiscardRows(true)
			dSrv.SetTrackUniqueAcked(true)

			dClient, cErr := managedwriter.NewClient(ctx, "test-project", dSrv.WriteClientOptions()...)
			if cErr != nil {
				t.Fatalf("managedwriter.NewClient(%s): %v", table, cErr)
			}
			t.Cleanup(func() { _ = dClient.Close() })

			enc, eErr := protoenc.New(tsSchema)
			if eErr != nil {
				t.Fatalf("protoenc.New(%s): %v", table, eErr)
			}
			st, sErr := dClient.NewManagedStream(ctx,
				managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/"+table),
				managedwriter.WithType(managedwriter.DefaultStream),
				managedwriter.WithSchemaDescriptor(enc.Descriptor()),
			)
			if sErr != nil {
				t.Fatalf("NewManagedStream(%s): %v", table, sErr)
			}
			t.Cleanup(func() { _ = st.Close() })

			encode := func(seq uint64, recvNano int64) []byte {
				t.Helper()
				b, encErr := enc.Encode(makeRow(seq, recvNano))
				if encErr != nil {
					t.Fatalf("Encode(%s seq=%d): %v", table, seq, encErr)
				}
				return b
			}

			resA, aErr := st.AppendRows(ctx, [][]byte{
				encode(0, 1000),
				encode(1, 1000),
				encode(2, 1000),
				encode(0, 9000), // replay with different receive_time must be deduped
			})
			if aErr != nil {
				t.Fatalf("AppendRows(%s): %v", table, aErr)
			}
			if _, gErr := resA.GetResult(ctx); gErr != nil {
				t.Fatalf("GetResult(%s): %v", table, gErr)
			}
			if got := dSrv.AckedRowsForTable(table); got != 4 {
				t.Fatalf("%s AckedRows = %d, want 4", table, got)
			}
			if got := dSrv.UniqueAckedRowsForTable(table); got != 3 {
				t.Fatalf("%s UniqueAckedRows = %d, want 3 (replay deduped)", table, got)
			}
			t1, t2 := dSrv.UniqueAckedTierCountsForTable(table)
			if t1 != 1 || t2 != 0 {
				t.Fatalf("%s Tier counts = (tier1Chunks=%d, tier2Hashes=%d), want (1, 0)", table, t1, t2)
			}

			// Verify SetMaxUniqueAckedRows saturates cleanly on Tier 1 rows.
			dSrv.SetMaxUniqueAckedRows(4)
			resB, bErr := st.AppendRows(ctx, [][]byte{
				encode(3, 2000),
				encode(4, 2000),
			})
			if bErr != nil {
				t.Fatalf("AppendRows saturation(%s): %v", table, bErr)
			}
			if _, gErr := resB.GetResult(ctx); gErr != nil {
				t.Fatalf("GetResult saturation(%s): %v", table, gErr)
			}
			if !dSrv.UniqueAckedSaturatedForTable(table) {
				t.Fatalf("%s UniqueAckedSaturatedForTable = false after hitting cap 4", table)
			}
		}

		t.Run("seqDomainSpan", func(t *testing.T) {
			verifyDomainTier1(t, "otel_spans", schema.SpansTableSchema(), func(seq uint64, recvNano int64) transform.Row {
				treeID, step := seq/4, seq%4
				startNano := baseUnixNano + int64(seq)*100_000
				endNano := startNano + int64(42*time.Millisecond)
				return transform.Row{
					"start_time":             startNano / 1000,
					"start_time_unix_nano":   startNano,
					"end_time":               endNano / 1000,
					"end_time_unix_nano":     endNano,
					"receive_time":           recvNano / 1000,
					"receive_time_unix_nano": recvNano,
					"duration_nano":          int64(42 * time.Millisecond),
					"trace_id":               canonicalTraceID(treeID),
					"span_id":                canonicalSpanID(treeID, step),
					"name":                   generatedSpanName(treeID, step),
					"kind":                   int64(2),
					"kind_name":              "SPAN_KIND_SERVER",
					"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
				}
			})
		})

		t.Run("seqDomainMetric", func(t *testing.T) {
			verifyDomainTier1(t, "otel_metrics", schema.MetricsTableSchema(), func(seq uint64, recvNano int64) transform.Row {
				treeID, step := seq/4, seq%4
				tNano := baseUnixNano + int64(seq)*100_000
				return transform.Row{
					"timestamp":              tNano / 1000,
					"time_unix_nano":         tNano,
					"receive_time":           recvNano / 1000,
					"receive_time_unix_nano": recvNano,
					"metric_name":            generatedMetricName(step),
					"metric_type":            "HISTOGRAM",
					"flags":                  int64(0),
					"point_fingerprint":      fmt.Sprintf("fp1:%064x", seq+1),
					"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
					"exemplars": []transform.Row{{
						"time_unix_nano": tNano,
						"time":           tNano / 1000,
						"trace_id":       canonicalTraceID(treeID),
						"span_id":        canonicalSpanID(treeID, step),
						"value_double":   1.0,
					}},
				}
			})
		})

		t.Run("seqDomainLogTraceStep", func(t *testing.T) {
			genAIEventNames := [4]string{
				"gen_ai.user.message",
				"gen_ai.choice",
				"gen_ai.tool.message",
				"gen_ai.system.instructions",
			}
			verifyDomainTier1(t, "otel_logs", schema.LogsTableSchema(), func(seq uint64, recvNano int64) transform.Row {
				treeID, step := seq/4, seq%4
				tNano := baseUnixNano + int64(seq)*100_000
				svc := generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))]
				return transform.Row{
					"timestamp":               tNano / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tNano,
					"observed_time_unix_nano": tNano + 1_000_000,
					"receive_time":            recvNano / 1000,
					"receive_time_unix_nano":  recvNano,
					"severity_number":         int64(9),
					"service_name":            svc,
					"event_name":              genAIEventNames[step%uint64(len(genAIEventNames))],
					"trace_id":                canonicalTraceID(treeID),
					"span_id":                 canonicalSpanID(treeID, step),
					"log_name":                svc,
					"insert_id":               synthInsertID(fmt.Sprintf("trace-%d", seq)),
				}
			})
		})

		t.Run("seqDomainLogAccess", func(t *testing.T) {
			verifyDomainTier1(t, "otel_logs", schema.LogsTableSchema(), func(seq uint64, recvNano int64) transform.Row {
				tNano := baseUnixNano + int64(seq)*100_000
				svc := generatedAccessLogServiceName(seq)
				return transform.Row{
					"timestamp":               tNano / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tNano,
					"observed_time_unix_nano": tNano + 1_000_000,
					"receive_time":            recvNano / 1000,
					"receive_time_unix_nano":  recvNano,
					"severity_number":         generatedAccessLogSeverity(seq),
					"service_name":            svc,
					"event_name":              "http.server.request",
					"log_name":                svc,
					"insert_id":               synthInsertID(fmt.Sprintf("access-%d", seq)),
				}
			})
		})

		t.Run("AllFourSignalsEnforceFullDedupViewIdentity", func(t *testing.T) {
			dSrv := NewServer(t)
			dSrv.SetDiscardRows(true)
			dSrv.SetTrackUniqueAcked(true)

			dClient, err := managedwriter.NewClient(ctx, "test-project", dSrv.WriteClientOptions()...)
			if err != nil {
				t.Fatalf("managedwriter.NewClient: %v", err)
			}
			t.Cleanup(func() { _ = dClient.Close() })

			openStream := func(table string, ts *storagepb.TableSchema) (*managedwriter.ManagedStream, *protoenc.Encoder) {
				t.Helper()
				enc, encErr := protoenc.New(ts)
				if encErr != nil {
					t.Fatalf("protoenc.New(%s): %v", table, encErr)
				}
				ms, msErr := dClient.NewManagedStream(ctx,
					managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/"+table),
					managedwriter.WithType(managedwriter.DefaultStream),
					managedwriter.WithSchemaDescriptor(enc.Descriptor()),
				)
				if msErr != nil {
					t.Fatalf("NewManagedStream(%s): %v", table, msErr)
				}
				t.Cleanup(func() { _ = ms.Close() })
				return ms, enc
			}

			// A. Access logs: same timestamp+stream with distinct body + id1: insert_id must NOT
			// merge as replay, NULL insert_id rows MUST NOT collapse (matching LogsDedupViewQuery
			// QUALIFY insert_id IS NULL OR ...), and true non-null replays dedup.
			stLogs, encLogs := openStream("otel_logs", schema.LogsTableSchema())
			tSeq1 := baseUnixNano + 100_000
			mkAccessLog := func(tNano int64, body, insertID string, recvNano int64) []byte {
				t.Helper()
				row := transform.Row{
					"timestamp":               tNano / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tNano,
					"observed_time_unix_nano": tNano + 1_000_000,
					"receive_time":            recvNano / 1000,
					"receive_time_unix_nano":  recvNano,
					"severity_number":         int64(9),
					"service_name":            "edge-ingress-gateway",
					"event_name":              "http.server.request",
					"log_name":                "edge-ingress-gateway",
					"body":                    body,
				}
				if insertID != "" {
					row["insert_id"] = insertID
				}
				b, encErr := encLogs.Encode(row)
				if encErr != nil {
					t.Fatalf("Encode access(%s): %v", body, encErr)
				}
				return b
			}
			acc1 := mkAccessLog(tSeq1, `"req-a"`, synthInsertID("acc-a"), 1000)
			acc2 := mkAccessLog(tSeq1, `"req-b"`, synthInsertID("acc-b"), 1000)
			acc1Replay := mkAccessLog(tSeq1, `"req-a"`, synthInsertID("acc-a"), 5000)
			acc2Replay := mkAccessLog(tSeq1, `"req-b"`, synthInsertID("acc-b"), 6000)
			accNull1 := mkAccessLog(tSeq1, `"null-a"`, "", 1000)
			accNull2SameKey := mkAccessLog(tSeq1, `"null-a"`, "", 2000)
			resLogs, err := stLogs.AppendRows(ctx, [][]byte{acc1, acc2, acc1Replay, acc2Replay, accNull1, accNull2SameKey})
			if err != nil {
				t.Fatalf("AppendRows(access logs): %v", err)
			}
			if _, err := resLogs.GetResult(ctx); err != nil {
				t.Fatalf("GetResult(access logs): %v", err)
			}
			if got := dSrv.AckedRowsForTable("otel_logs"); got != 6 {
				t.Fatalf("otel_logs acked = %d, want 6", got)
			}
			if got := dSrv.UniqueAckedRowsForTable("otel_logs"); got != 4 {
				t.Fatalf("otel_logs unique = %d, want 4 (2 distinct id1: + 2 non-collapsing NULL-insert_id rows, 2 replays)", got)
			}

			// B. Trace logs: same (seq, trace_id, span_id) with distinct id1:, service_name,
			// severity_number, or log_name must count distinct, while true replay dedups.
			mkTraceLog := func(svc, logName string, sev int64, body, insertID string, recvNano int64) []byte {
				t.Helper()
				b, encErr := encLogs.Encode(transform.Row{
					"timestamp":               tSeq1 / 1000,
					"timestamp_source":        "event",
					"time_unix_nano":          tSeq1,
					"observed_time_unix_nano": tSeq1 + 1_000_000,
					"receive_time":            recvNano / 1000,
					"receive_time_unix_nano":  recvNano,
					"severity_number":         sev,
					"service_name":            svc,
					"event_name":              "gen_ai.choice",
					"trace_id":                canonicalTraceID(0),
					"span_id":                 canonicalSpanID(0, 1),
					"log_name":                logName,
					"insert_id":               insertID,
					"body":                    body,
				})
				if encErr != nil {
					t.Fatalf("Encode trace log: %v", encErr)
				}
				return b
			}
			tlCanon := mkTraceLog("adk-weather-agent", "adk-weather-agent", 9, `"tl-1"`, synthInsertID("tl-1"), 1000)
			tlDiffID := mkTraceLog("adk-weather-agent", "adk-weather-agent", 9, `"tl-2"`, synthInsertID("tl-2"), 1000)
			tlDiffSvc := mkTraceLog("custom-agent-svc", "custom-agent-svc", 9, `"tl-1"`, synthInsertID("tl-1"), 1000)
			tlDiffSev := mkTraceLog("adk-weather-agent", "adk-weather-agent", 17, `"tl-1"`, synthInsertID("tl-1"), 1000)
			tlDiffLog := mkTraceLog("adk-weather-agent", "projects/test-project/logs/custom", 9, `"tl-1"`, synthInsertID("tl-1"), 1000)
			tlCanonReplay := mkTraceLog("adk-weather-agent", "adk-weather-agent", 9, `"tl-1"`, synthInsertID("tl-1"), 8000)
			resTL, err := stLogs.AppendRows(ctx, [][]byte{tlCanon, tlDiffID, tlDiffSvc, tlDiffSev, tlDiffLog, tlCanonReplay})
			if err != nil {
				t.Fatalf("AppendRows(trace logs): %v", err)
			}
			if _, err := resTL.GetResult(ctx); err != nil {
				t.Fatalf("GetResult(trace logs): %v", err)
			}
			if got := dSrv.UniqueAckedRowsForTable("otel_logs"); got != 9 {
				t.Fatalf("otel_logs unique after trace logs = %d, want 9 (4 access + 5 distinct trace logs)", got)
			}

			// C. Metrics: 4 distinct production keys at seq=1 + mismatches in service/name/type/timestamp
			// must NEVER collapse, while true replay dedups cleanly.
			stMetrics, encMetrics := openStream("otel_metrics", schema.MetricsTableSchema())
			mkMetric := func(tsMicro int64, svc, mName, mType, fp string, recvNano int64) []byte {
				t.Helper()
				b, encErr := encMetrics.Encode(transform.Row{
					"timestamp":              tsMicro,
					"time_unix_nano":         tSeq1,
					"receive_time":           recvNano / 1000,
					"receive_time_unix_nano": recvNano,
					"metric_name":            mName,
					"metric_type":            mType,
					"flags":                  int64(0),
					"point_fingerprint":      fp,
					"service_name":           svc,
					"exemplars": []transform.Row{{
						"time_unix_nano": tSeq1,
						"time":           tSeq1 / 1000,
						"trace_id":       canonicalTraceID(0),
						"span_id":        canonicalSpanID(0, 1),
						"value_double":   1.0,
					}},
				})
				if encErr != nil {
					t.Fatalf("Encode metric(%s/%s): %v", mName, fp, encErr)
				}
				return b
			}
			m1 := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 1), 1000)
			m2 := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 2), 1000)
			m3 := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 3), 1000)
			m4 := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 4), 1000)
			m1Replay := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 1), 5000)
			m2Replay := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 2), 6000)
			mDiffSvc := mkMetric(tSeq1/1000, "custom-metric-svc", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 1), 1000)
			mDiffType := mkMetric(tSeq1/1000, "adk-weather-agent", "gen_ai.client.operation.duration", "SUM", fmt.Sprintf("fp1:%064x", 1), 1000)
			mDiffTS := mkMetric(tSeq1/1000+1, "adk-weather-agent", "gen_ai.client.operation.duration", "HISTOGRAM", fmt.Sprintf("fp1:%064x", 1), 1000)
			resMetrics, err := stMetrics.AppendRows(ctx, [][]byte{m1, m2, m3, m4, m1Replay, m2Replay, mDiffSvc, mDiffType, mDiffTS})
			if err != nil {
				t.Fatalf("AppendRows(metrics): %v", err)
			}
			if _, err := resMetrics.GetResult(ctx); err != nil {
				t.Fatalf("GetResult(metrics): %v", err)
			}
			if got := dSrv.AckedRowsForTable("otel_metrics"); got != 9 {
				t.Fatalf("otel_metrics acked = %d, want 9", got)
			}
			if got := dSrv.UniqueAckedRowsForTable("otel_metrics"); got != 7 {
				t.Fatalf("otel_metrics unique = %d, want 7 (4 fp + diff svc/type/ts, 2 replays)", got)
			}

			// D. Spans: same (trace_id, span_id, start_time_unix_nano) with distinct name,
			// MCP name (step 3), service_name, or start_time must count distinct, while replay dedups.
			stSpans, encSpans := openStream("otel_spans", schema.SpansTableSchema())
			tSeq3 := baseUnixNano + 3*100_000
			mkSpan := func(stMicro int64, svc, spanName string, recvNano int64) []byte {
				t.Helper()
				endNano := tSeq3 + int64(42*time.Millisecond)
				b, encErr := encSpans.Encode(transform.Row{
					"start_time":             stMicro,
					"start_time_unix_nano":   tSeq3,
					"end_time":               endNano / 1000,
					"end_time_unix_nano":     endNano,
					"receive_time":           recvNano / 1000,
					"receive_time_unix_nano": recvNano,
					"duration_nano":          int64(42 * time.Millisecond),
					"trace_id":               canonicalTraceID(0),
					"span_id":                canonicalSpanID(0, 3),
					"name":                   spanName,
					"kind":                   int64(3),
					"kind_name":              "SPAN_KIND_CLIENT",
					"service_name":           svc,
				})
				if encErr != nil {
					t.Fatalf("Encode span(%s/%s): %v", svc, spanName, encErr)
				}
				return b
			}
			spCanon := mkSpan(tSeq3/1000, "adk-weather-agent", generatedMCPSpanNames[0], 1000)
			spOtherMCP := mkSpan(tSeq3/1000, "adk-weather-agent", generatedMCPSpanNames[1], 1000)
			spCustomName := mkSpan(tSeq3/1000, "adk-weather-agent", "custom.span.op", 1000)
			spDiffSvc := mkSpan(tSeq3/1000, "custom-span-svc", generatedMCPSpanNames[0], 1000)
			spDiffStart := mkSpan(tSeq3/1000+1, "adk-weather-agent", generatedMCPSpanNames[0], 1000)
			spCanonReplay := mkSpan(tSeq3/1000, "adk-weather-agent", generatedMCPSpanNames[0], 7000)
			spCustomReplay := mkSpan(tSeq3/1000, "adk-weather-agent", "custom.span.op", 8000)
			resSpans, err := stSpans.AppendRows(ctx, [][]byte{spCanon, spOtherMCP, spCustomName, spDiffSvc, spDiffStart, spCanonReplay, spCustomReplay})
			if err != nil {
				t.Fatalf("AppendRows(spans): %v", err)
			}
			if _, err := resSpans.GetResult(ctx); err != nil {
				t.Fatalf("GetResult(spans): %v", err)
			}
			if got := dSrv.AckedRowsForTable("otel_spans"); got != 7 {
				t.Fatalf("otel_spans acked = %d, want 7", got)
			}
			if got := dSrv.UniqueAckedRowsForTable("otel_spans"); got != 5 {
				t.Fatalf("otel_spans unique = %d, want 5 (canonical + otherMCP + customName + diffSvc + diffStart, 2 replays)", got)
			}
		})
	})
}

func reorderFirstWireFieldToEnd(raw []byte) ([]byte, error) {
	num, typ, tagLen := protowire.ConsumeTag(raw)
	if tagLen < 0 {
		return nil, fmt.Errorf("ConsumeTag: %w", protowire.ParseError(tagLen))
	}
	valLen := protowire.ConsumeFieldValue(num, typ, raw[tagLen:])
	if valLen < 0 {
		return nil, fmt.Errorf("ConsumeFieldValue: %w", protowire.ParseError(valLen))
	}
	firstLen := tagLen + valLen
	out := make([]byte, 0, len(raw))
	out = append(out, raw[firstLen:]...)
	out = append(out, raw[:firstLen]...)
	return out, nil
}

func TestHashCanonicalRowAndAppendRowsRejectsWireReorderedReplay(t *testing.T) {
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	md, err := descriptorFromProto(enc.Descriptor())
	if err != nil {
		t.Fatalf("descriptorFromProto(logs): %v", err)
	}
	ignore := ingestionTimestampFieldNumbers(md)
	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)

	encodeCustomLog := func(idx int, recv time.Time) []byte {
		t.Helper()
		ts := baseTS.Add(time.Duration(idx) * time.Second)
		b, encErr := enc.Encode(transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            recv.UnixMicro(),
			"receive_time_unix_nano":  recv.UnixNano(),
			"log_name":                "projects/test-project/logs/app",
			"insert_id":               fmt.Sprintf("custom-insert-id-%04d", idx),
			"body":                    fmt.Sprintf(`"msg-%d"`, idx),
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", idx, encErr)
		}
		return b
	}

	raw1 := encodeCustomLog(0, baseTS)
	reordered1, err := reorderFirstWireFieldToEnd(raw1)
	if err != nil {
		t.Fatalf("reorderFirstWireFieldToEnd: %v", err)
	}
	if bytes.Equal(raw1, reordered1) {
		t.Fatal("expected reordered wire bytes to differ from original")
	}

	// Canonical hashing must treat reordered wire encodings identically even with zero ignore fields.
	if gotOrig, gotReord := hashCanonicalRow(raw1, ignore), hashCanonicalRow(reordered1, ignore); gotOrig != gotReord {
		t.Fatalf("hashCanonicalRow(ignore) mismatch across reordered wire fields: %x != %x", gotOrig, gotReord)
	}
	if gotOrig, gotReord := hashCanonicalRow(raw1, [3]protowire.Number{}), hashCanonicalRow(reordered1, [3]protowire.Number{}); gotOrig != gotReord {
		t.Fatalf("hashCanonicalRow(zero ignore) mismatch across reordered wire fields: %x != %x", gotOrig, gotReord)
	}

	// Also verify end-to-end AppendRows with fallback hashing: dropping the 4th of 4 logs
	// and replaying the 1st log with a moved field must count 4 acked / 3 unique (NOT 4 unique).
	srv := NewServer(t)
	srv.SetTrackUniqueAcked(true)
	if regErr := srv.RegisterTableSchema("otel_logs", schema.LogsTableSchema()); regErr != nil {
		t.Fatalf("RegisterTableSchema: %v", regErr)
	}

	row0 := raw1
	row1 := encodeCustomLog(1, baseTS)
	row2 := encodeCustomLog(2, baseTS)
	replayedRow0 := encodeCustomLog(0, baseTS.Add(5*time.Minute))
	reorderedReplay0, err := reorderFirstWireFieldToEnd(replayedRow0)
	if err != nil {
		t.Fatalf("reorderFirstWireFieldToEnd(replay): %v", err)
	}

	srv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
		if table == "otel_logs" && len(serialized) == 4 {
			return [][]byte{serialized[0], serialized[1], serialized[2], reorderedReplay0}
		}
		return serialized
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ms, err := client.NewManagedStream(
		ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel_bench/tables/otel_logs"),
		managedwriter.WithSchemaDescriptor(enc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	defer func() { _ = ms.Close() }()

	row3 := encodeCustomLog(3, baseTS)
	res, err := ms.AppendRows(ctx, [][]byte{row0, row1, row2, row3})
	if err != nil {
		t.Fatalf("AppendRows: %v", err)
	}
	if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult: %v", err)
	}

	if gotAcked := srv.AckedRowsForTable("otel_logs"); gotAcked != 4 {
		t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 4", gotAcked)
	}
	if gotUnique := srv.UniqueAckedRowsForTable("otel_logs"); gotUnique != 3 {
		t.Fatalf("UniqueAckedRowsForTable(otel_logs) = %d, want 3 (re-encoded replay of row 0 must not stand in for dropped row 3)", gotUnique)
	}

	// Verify nested submessage field reordering in resource is also canonicalized by hashCanonicalMessage.
	encFull, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema full): %v", err)
	}
	mdFull, err := descriptorFromProto(encFull.Descriptor())
	if err != nil {
		t.Fatalf("descriptorFromProto(mdFull): %v", err)
	}
	ignoreFull := ingestionTimestampFieldNumbers(mdFull)
	withNested, err := encFull.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "observed",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano(),
		"receive_time":            baseTS.UnixMicro(),
		"receive_time_unix_nano":  baseTS.UnixNano(),
		"log_name":                "projects/test-project/logs/app",
		"insert_id":               "custom-nested-0001",
		"service_name":            "nested-svc",
		"body":                    `"msg-nested"`,
		"instrumentation_scope": transform.Row{
			"name":    "scope-a",
			"version": "v1.0.0",
		},
	})
	if err != nil {
		t.Fatalf("Encode(withNested): %v", err)
	}
	scopeFD := mdFull.Fields().ByName("instrumentation_scope")
	if scopeFD == nil {
		t.Fatal("missing instrumentation_scope field descriptor")
	}
	// Permute the inner submessage fields of instrumentation_scope (move its first field to end).
	var mutatedWire []byte
	rem := withNested
	reorderedInner := false
	for len(rem) > 0 {
		num, typ, tagLen := protowire.ConsumeTag(rem)
		if tagLen < 0 {
			t.Fatalf("ConsumeTag(withNested): %v", protowire.ParseError(tagLen))
		}
		valLen := protowire.ConsumeFieldValue(num, typ, rem[tagLen:])
		if valLen < 0 {
			t.Fatalf("ConsumeFieldValue(withNested): %v", protowire.ParseError(valLen))
		}
		if num == scopeFD.Number() && typ == protowire.BytesType {
			innerBytes, n := protowire.ConsumeBytes(rem[tagLen:])
			if n < 0 {
				t.Fatalf("ConsumeBytes(instrumentation_scope): %v", protowire.ParseError(n))
			}
			flippedInner, fErr := reorderFirstWireFieldToEnd(innerBytes)
			if fErr != nil {
				t.Fatalf("reorderFirstWireFieldToEnd(inner): %v", fErr)
			}
			mutatedWire = protowire.AppendTag(mutatedWire, num, protowire.BytesType)
			mutatedWire = protowire.AppendBytes(mutatedWire, flippedInner)
			reorderedInner = true
		} else {
			mutatedWire = append(mutatedWire, rem[:tagLen+valLen]...)
		}
		rem = rem[tagLen+valLen:]
	}
	if !reorderedInner || bytes.Equal(withNested, mutatedWire) {
		t.Fatal("expected inner instrumentation_scope wire bytes to be reordered")
	}
	msgOrig, err := unmarshalRow(mdFull, withNested)
	if err != nil {
		t.Fatalf("unmarshalRow(orig): %v", err)
	}
	msgReordered, err := unmarshalRow(mdFull, mutatedWire)
	if err != nil {
		t.Fatalf("unmarshalRow(reordered): %v", err)
	}
	sumOrig, ok1 := hashCanonicalMessage(msgOrig, ignoreFull)
	sumReord, ok2 := hashCanonicalMessage(msgReordered, ignoreFull)
	if !ok1 || !ok2 || sumOrig != sumReord {
		t.Fatalf("hashCanonicalMessage mismatch across nested submessage reorder: ok=(%t,%t) %x != %x", ok1, ok2, sumOrig, sumReord)
	}
}

func TestServerDedupViewIdentityTier1AndTier2Unified(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}
	openTableStream := func(t *testing.T, client *managedwriter.Client, table string, ts *storagepb.TableSchema) (*managedwriter.ManagedStream, *protoenc.Encoder) {
		t.Helper()
		enc, err := protoenc.New(ts)
		if err != nil {
			t.Fatalf("protoenc.New(%s): %v", table, err)
		}
		st, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/"+table),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(enc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(%s): %v", table, err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st, enc
	}

	t.Run("Tier1IgnoresNonDedupColumnsAcrossAllSignals", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		// 1. Access log with edge- insert_id: replayed with altered observed_time_unix_nano,
		// observed_timestamp, event_name, body, receive_time must remain Tier 1 and deduplicate.
		stLogs, encLogs := openTableStream(t, client, "otel_logs", schema.LogsTableSchema())
		seq0Nano := int64(generatedBaseUnixNano)
		encodeAccess := func(obsNano int64, eventName, body string, recvNano int64) []byte {
			t.Helper()
			b, encErr := encLogs.Encode(transform.Row{
				"timestamp":               seq0Nano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          seq0Nano,
				"observed_timestamp":      obsNano / 1000,
				"observed_time_unix_nano": obsNano,
				"receive_time":            recvNano / 1000,
				"receive_time_unix_nano":  recvNano,
				"severity_number":         int64(9),
				"service_name":            "edge-ingress-gateway",
				"event_name":              eventName,
				"log_name":                "edge-ingress-gateway",
				"insert_id":               fmt.Sprintf("edge-%016x", uint64(0)),
				"body":                    body,
			})
			if encErr != nil {
				t.Fatalf("Encode access: %v", encErr)
			}
			return b
		}
		// 2. Trace log with id1: insert_id: replayed with custom event_name, different body & observed_time_unix_nano.
		seq1Nano := int64(generatedBaseUnixNano) + 100_000
		traceInsertID := synthID("trace-seq-1")
		encodeTraceLog := func(obsNano int64, eventName, body string, recvNano int64) []byte {
			t.Helper()
			b, encErr := encLogs.Encode(transform.Row{
				"timestamp":               seq1Nano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          seq1Nano,
				"observed_timestamp":      obsNano / 1000,
				"observed_time_unix_nano": obsNano,
				"receive_time":            recvNano / 1000,
				"receive_time_unix_nano":  recvNano,
				"severity_number":         int64(9),
				"service_name":            "adk-weather-agent",
				"event_name":              eventName,
				"trace_id":                canonicalTraceID(0),
				"span_id":                 canonicalSpanID(0, 1),
				"log_name":                "adk-weather-agent",
				"insert_id":               traceInsertID,
				"body":                    body,
			})
			if encErr != nil {
				t.Fatalf("Encode trace log: %v", encErr)
			}
			return b
		}

		resL, err := stLogs.AppendRows(ctx, [][]byte{
			encodeAccess(seq0Nano+9_000_000, "custom.access.event", `"first-body"`, 1000),
			encodeAccess(seq0Nano+25_000_000, "other.access.event", `"replay-body"`, 9000),
			encodeTraceLog(seq1Nano+5_000_000, "custom.genai.event", `"first-tl"`, 1000),
			encodeTraceLog(seq1Nano+15_000_000, "another.genai.event", `"replay-tl"`, 9000),
		})
		if err != nil {
			t.Fatalf("AppendRows(logs): %v", err)
		}
		if _, err := resL.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(logs): %v", err)
		}
		if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 2 {
			t.Fatalf("otel_logs unique = %d, want 2", got)
		}
		t1L, t2L := srv.UniqueAckedTierCountsForTable("otel_logs")
		if t1L == 0 || t2L != 0 {
			t.Fatalf("otel_logs tier counts = (chunks=%d, tier2=%d), want non-zero Tier 1 and 0 Tier 2", t1L, t2L)
		}

		// 3. Metric without exemplars and replay with exemplars + altered bucket_counts -> Tier 1, unique=1.
		stMetrics, encMetrics := openTableStream(t, client, "otel_metrics", schema.MetricsTableSchema())
		seq2Nano := int64(generatedBaseUnixNano) + 200_000
		metricFP := fmt.Sprintf("fp1:%064x", 42)
		mNoExemplar, err := encMetrics.Encode(transform.Row{
			"timestamp":              seq2Nano / 1000,
			"time_unix_nano":         seq2Nano,
			"receive_time":           int64(1),
			"receive_time_unix_nano": int64(1000),
			"metric_name":            "gen_ai.client.token.usage",
			"metric_type":            "HISTOGRAM",
			"flags":                  int64(0),
			"point_fingerprint":      metricFP,
			"service_name":           "adk-weather-agent",
			"bucket_counts":          []int64{1, 2, 3},
		})
		if err != nil {
			t.Fatalf("Encode mNoExemplar: %v", err)
		}
		mWithExemplarReplay, err := encMetrics.Encode(transform.Row{
			"timestamp":              seq2Nano / 1000,
			"time_unix_nano":         seq2Nano,
			"receive_time":           int64(9),
			"receive_time_unix_nano": int64(9000),
			"metric_name":            "gen_ai.client.token.usage",
			"metric_type":            "HISTOGRAM",
			"flags":                  int64(1),
			"point_fingerprint":      metricFP,
			"service_name":           "adk-weather-agent",
			"bucket_counts":          []int64{4, 5, 6},
			"exemplars": []transform.Row{{
				"time_unix_nano": seq2Nano,
				"time":           seq2Nano / 1000,
				"trace_id":       "deadbeefdeadbeefdeadbeefdeadbeef",
				"span_id":        "1234567890abcdef",
				"value_double":   9.5,
			}},
		})
		if err != nil {
			t.Fatalf("Encode mWithExemplarReplay: %v", err)
		}
		resM, err := stMetrics.AppendRows(ctx, [][]byte{mNoExemplar, mWithExemplarReplay})
		if err != nil {
			t.Fatalf("AppendRows(metrics): %v", err)
		}
		if _, err := resM.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(metrics): %v", err)
		}
		if got := srv.UniqueAckedRowsForTable("otel_metrics"); got != 1 {
			t.Fatalf("otel_metrics unique = %d, want 1", got)
		}
		t1M, t2M := srv.UniqueAckedTierCountsForTable("otel_metrics")
		if t1M != 1 || t2M != 0 {
			t.Fatalf("otel_metrics tier counts = (chunks=%d, tier2=%d), want (1, 0)", t1M, t2M)
		}

		// 4. Span with changed end_time_unix_nano, kind, receive_time -> Tier 1, unique=1.
		stSpans, encSpans := openTableStream(t, client, "otel_spans", schema.SpansTableSchema())
		seq3Nano := int64(generatedBaseUnixNano) + 300_000
		encodeSpan := func(dur time.Duration, kind int64, recvNano int64) []byte {
			t.Helper()
			endNano := seq3Nano + int64(dur)
			b, encErr := encSpans.Encode(transform.Row{
				"start_time":             seq3Nano / 1000,
				"start_time_unix_nano":   seq3Nano,
				"end_time":               endNano / 1000,
				"end_time_unix_nano":     endNano,
				"receive_time":           recvNano / 1000,
				"receive_time_unix_nano": recvNano,
				"duration_nano":          int64(dur),
				"trace_id":               canonicalTraceID(0),
				"span_id":                canonicalSpanID(0, 3),
				"name":                   generatedSpanName(0, 3),
				"kind":                   kind,
				"kind_name":              "SPAN_KIND_CLIENT",
				"service_name":           "adk-weather-agent",
			})
			if encErr != nil {
				t.Fatalf("Encode span: %v", encErr)
			}
			return b
		}
		resS, err := stSpans.AppendRows(ctx, [][]byte{
			encodeSpan(10*time.Millisecond, 2, 1000),
			encodeSpan(99*time.Millisecond, 3, 9000),
		})
		if err != nil {
			t.Fatalf("AppendRows(spans): %v", err)
		}
		if _, err := resS.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(spans): %v", err)
		}
		if got := srv.UniqueAckedRowsForTable("otel_spans"); got != 1 {
			t.Fatalf("otel_spans unique = %d, want 1", got)
		}
		t1S, t2S := srv.UniqueAckedTierCountsForTable("otel_spans")
		if t1S != 1 || t2S != 0 {
			t.Fatalf("otel_spans tier counts = (chunks=%d, tier2=%d), want (1, 0)", t1S, t2S)
		}
	})

	t.Run("Tier2HashesOnlyDedupViewKeyColumns", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		baseTS := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

		// Custom Logs: same 8 dedup columns with different observed_time_unix_nano / event_name / body collapse;
		// differing severity_number stays distinct.
		stLogs, encLogs := openTableStream(t, client, "otel_logs", schema.LogsTableSchema())
		mkCustomLog := func(sev int64, obsDelta time.Duration, eventName, body string) []byte {
			t.Helper()
			tNano := baseTS.UnixNano()
			obsNano := baseTS.Add(obsDelta).UnixNano()
			b, encErr := encLogs.Encode(transform.Row{
				"timestamp":               tNano / 1000,
				"timestamp_source":        "observed",
				"time_unix_nano":          tNano,
				"observed_timestamp":      obsNano / 1000,
				"observed_time_unix_nano": obsNano,
				"receive_time":            tNano / 1000,
				"receive_time_unix_nano":  tNano,
				"severity_number":         sev,
				"service_name":            "custom-log-svc",
				"event_name":              eventName,
				"log_name":                "projects/test-project/logs/custom",
				"insert_id":               "custom-id-1",
				"body":                    body,
			})
			if encErr != nil {
				t.Fatalf("Encode custom log: %v", encErr)
			}
			return b
		}
		if res, err := stLogs.AppendRows(ctx, [][]byte{
			mkCustomLog(9, 1*time.Millisecond, "ev.a", `"body-a"`),
			mkCustomLog(9, 5*time.Millisecond, "ev.b", `"body-b"`),
			mkCustomLog(17, 1*time.Millisecond, "ev.a", `"body-a"`),
		}); err != nil {
			t.Fatalf("AppendRows(custom logs): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(custom logs): %v", err)
		}
		if got := srv.UniqueAckedRowsForTable("otel_logs"); got != 2 {
			t.Fatalf("custom otel_logs unique = %d, want 2", got)
		}

		// Custom Metrics: same 6 dedup columns with altered exemplars/bucket_counts collapse;
		// different point_fingerprint stays distinct.
		stMetrics, encMetrics := openTableStream(t, client, "otel_metrics", schema.MetricsTableSchema())
		mkCustomMetric := func(fp string, val float64, buckets []int64) []byte {
			t.Helper()
			tNano := baseTS.UnixNano()
			b, encErr := encMetrics.Encode(transform.Row{
				"timestamp":              tNano / 1000,
				"time_unix_nano":         tNano,
				"receive_time":           tNano / 1000,
				"receive_time_unix_nano": tNano,
				"metric_name":            "custom.latency",
				"metric_type":            "HISTOGRAM",
				"flags":                  int64(0),
				"point_fingerprint":      fp,
				"service_name":           "custom-metric-svc",
				"bucket_counts":          buckets,
				"exemplars": []transform.Row{{
					"time_unix_nano": tNano,
					"time":           tNano / 1000,
					"value_double":   val,
				}},
			})
			if encErr != nil {
				t.Fatalf("Encode custom metric: %v", encErr)
			}
			return b
		}
		if res, err := stMetrics.AppendRows(ctx, [][]byte{
			mkCustomMetric("fp-a", 1.0, []int64{1, 2}),
			mkCustomMetric("fp-a", 99.0, []int64{9, 10}),
			mkCustomMetric("fp-b", 1.0, []int64{1, 2}),
		}); err != nil {
			t.Fatalf("AppendRows(custom metrics): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(custom metrics): %v", err)
		}
		if got := srv.UniqueAckedRowsForTable("otel_metrics"); got != 2 {
			t.Fatalf("custom otel_metrics unique = %d, want 2", got)
		}

		// Custom Spans: same 6 dedup columns with altered end_time/kind collapse;
		// different name stays distinct.
		stSpans, encSpans := openTableStream(t, client, "otel_spans", schema.SpansTableSchema())
		mkCustomSpan := func(name string, dur time.Duration, kind int64) []byte {
			t.Helper()
			stNano := baseTS.UnixNano()
			endNano := stNano + int64(dur)
			b, encErr := encSpans.Encode(transform.Row{
				"start_time":             stNano / 1000,
				"start_time_unix_nano":   stNano,
				"end_time":               endNano / 1000,
				"end_time_unix_nano":     endNano,
				"receive_time":           stNano / 1000,
				"receive_time_unix_nano": stNano,
				"duration_nano":          int64(dur),
				"trace_id":               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"span_id":                "bbbbbbbbbbbbbbbb",
				"name":                   name,
				"kind":                   kind,
				"service_name":           "custom-span-svc",
			})
			if encErr != nil {
				t.Fatalf("Encode custom span: %v", encErr)
			}
			return b
		}
		if res, err := stSpans.AppendRows(ctx, [][]byte{
			mkCustomSpan("op.one", 5*time.Millisecond, 1),
			mkCustomSpan("op.one", 50*time.Millisecond, 3),
			mkCustomSpan("op.two", 5*time.Millisecond, 1),
		}); err != nil {
			t.Fatalf("AppendRows(custom spans): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(custom spans): %v", err)
		}
		if got := srv.UniqueAckedRowsForTable("otel_spans"); got != 2 {
			t.Fatalf("custom otel_spans unique = %d, want 2", got)
		}
	})
}

func TestServerTableStatsSnapshotAndPhaseReconciliation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	t.Run("PhaseIsolationReplayMaskSubstitutionCollisionAndSaturatedFallback", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		encLogs, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(Logs): %v", err)
		}
		stLogs, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(Logs): %v", err)
		}
		t.Cleanup(func() { _ = stLogs.Close() })

		encSpans, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(Spans): %v", err)
		}
		stSpans, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_spans"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encSpans.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(Spans): %v", err)
		}
		t.Cleanup(func() { _ = stSpans.Close() })

		encMetrics, err := protoenc.New(schema.MetricsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(Metrics): %v", err)
		}
		stMetrics, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_metrics"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encMetrics.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(Metrics): %v", err)
		}
		t.Cleanup(func() { _ = stMetrics.Close() })

		mkGenLog := func(seq uint64, svc, logName string, sev int64, traceHex, spanHex, insertID string, obsDelta int64) []byte {
			t.Helper()
			tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
			row := transform.Row{
				"timestamp":               tNano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          tNano,
				"observed_time_unix_nano": tNano + obsDelta,
				"receive_time":            tNano / 1000,
				"receive_time_unix_nano":  tNano,
				"severity_number":         sev,
				"log_name":                logName,
			}
			if svc != "" {
				row["service_name"] = svc
			}
			if traceHex != "" {
				row["trace_id"] = traceHex
			}
			if spanHex != "" {
				row["span_id"] = spanHex
			}
			if insertID != "" {
				row["insert_id"] = insertID
			}
			b, encErr := encLogs.Encode(row)
			if encErr != nil {
				t.Fatalf("Encode log: %v", encErr)
			}
			return b
		}
		mkSpan := func(seq uint64) []byte {
			t.Helper()
			treeID, step := seq/4, seq%4
			stNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
			endNano := stNano + int64(25*time.Millisecond)
			b, encErr := encSpans.Encode(transform.Row{
				"start_time":             stNano / 1000,
				"start_time_unix_nano":   stNano,
				"end_time":               endNano / 1000,
				"end_time_unix_nano":     endNano,
				"receive_time":           stNano / 1000,
				"receive_time_unix_nano": stNano,
				"duration_nano":          int64(25 * time.Millisecond),
				"trace_id":               canonicalTraceID(treeID),
				"span_id":                canonicalSpanID(treeID, step),
				"name":                   generatedSpanName(treeID, step),
				"kind":                   int64(2),
				"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
			})
			if encErr != nil {
				t.Fatalf("Encode span: %v", encErr)
			}
			return b
		}
		mkMetric := func(seq uint64) []byte {
			t.Helper()
			treeID, step := seq/4, seq%4
			tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
			b, encErr := encMetrics.Encode(transform.Row{
				"timestamp":              tNano / 1000,
				"time_unix_nano":         tNano,
				"receive_time":           tNano / 1000,
				"receive_time_unix_nano": tNano,
				"metric_name":            generatedMetricName(step),
				"metric_type":            "HISTOGRAM",
				"flags":                  int64(0),
				"point_fingerprint":      fmt.Sprintf("fp:%d", seq),
				"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
			})
			if encErr != nil {
				t.Fatalf("Encode metric: %v", encErr)
			}
			return b
		}

		// Warmup phase: deliver seq 0 log, span, metric before BeginUniqueAckedPhase.
		warmupLog := mkGenLog(0, "edge-ingress-gateway", "edge-ingress-gateway", 9, "", "", synthID("warmup-log-0"), 100)
		if res, err := stLogs.AppendRows(ctx, [][]byte{warmupLog}); err != nil {
			t.Fatalf("AppendRows(warmup log): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(warmup log): %v", err)
		}
		if res, err := stSpans.AppendRows(ctx, [][]byte{mkSpan(0)}); err != nil {
			t.Fatalf("AppendRows(warmup span): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(warmup span): %v", err)
		}
		if res, err := stMetrics.AppendRows(ctx, [][]byte{mkMetric(0)}); err != nil {
			t.Fatalf("AppendRows(warmup metric): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(warmup metric): %v", err)
		}

		// Begin steady measurement phase globally, then send steady rows + a warmup replay.
		srv.BeginUniqueAckedPhase("")

		subLogsA := NewSubmittedKeySet()
		subLogsB := NewSubmittedKeySet()
		seq1Nano := int64(generatedBaseUnixNano) + 100_000
		seq2Nano := int64(generatedBaseUnixNano) + 200_000
		customNano := time.Date(2026, 9, 2, 1, 2, 3, 0, time.UTC).UnixNano()

		// Worker A submits generated trace log (seq=1) + access log with fallback logName="" -> "default".
		subLogsA.RecordLog(seq1Nano, "adk-weather-agent", "adk-weather-agent", canonicalTraceID(0), canonicalSpanID(0, 1), 9, "", true)
		subLogsA.RecordLog(seq2Nano, "", "", "", "", 9, "", true)
		// Worker B submits custom Tier-2 log + non-empty serviceName fallback log.
		subLogsB.RecordLog(customNano, "custom-svc", "", "", "", 17, "cid-1", false)
		subLogsA.Merge(subLogsB)
		if got := subLogsA.Count(); got != 3 {
			t.Fatalf("merged subLogsA.Count() = %d, want 3", got)
		}
		if subLogsA.Saturated() {
			t.Fatal("subLogsA.Saturated() = true, want false")
		}

		subSpans := NewSubmittedKeySet()
		subSpans.RecordSpan(seq1Nano, "adk-weather-agent", canonicalTraceID(0), canonicalSpanID(0, 1), generatedSpanName(0, 1))
		subMetrics := NewSubmittedKeySet()
		subMetrics.RecordMetric(seq1Nano, "adk-weather-agent", generatedMetricName(1), "HISTOGRAM")

		steadyLog1 := mkGenLog(1, "adk-weather-agent", "adk-weather-agent", 9, canonicalTraceID(0), canonicalSpanID(0, 1), synthID("steady-tl-1"), 200)
		steadyLog2 := mkGenLog(2, "", "default", 9, "", "", synthID("steady-acc-2"), 300)
		steadyCustom, err := encLogs.Encode(transform.Row{
			"timestamp":               customNano / 1000,
			"timestamp_source":        "observed",
			"time_unix_nano":          customNano,
			"observed_time_unix_nano": customNano + 999,
			"receive_time":            customNano / 1000,
			"receive_time_unix_nano":  customNano,
			"severity_number":         int64(17),
			"service_name":            "custom-svc",
			"log_name":                "custom-svc",
			"insert_id":               "cid-1",
		})
		if err != nil {
			t.Fatalf("Encode steadyCustom: %v", err)
		}
		warmupReplay := mkGenLog(0, "edge-ingress-gateway", "edge-ingress-gateway", 9, "", "", synthID("warmup-log-0"), 999999)

		if res, err := stLogs.AppendRows(ctx, [][]byte{steadyLog1, steadyLog2, steadyCustom, warmupReplay}); err != nil {
			t.Fatalf("AppendRows(steady logs): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(steady logs): %v", err)
		}
		if res, err := stSpans.AppendRows(ctx, [][]byte{mkSpan(1)}); err != nil {
			t.Fatalf("AppendRows(steady spans): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(steady spans): %v", err)
		}
		if res, err := stMetrics.AppendRows(ctx, [][]byte{mkMetric(1)}); err != nil {
			t.Fatalf("AppendRows(steady metrics): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(steady metrics): %v", err)
		}

		snapLogs, recLogs := srv.ReconcileAndSnapshotForTable("otel_logs", subLogsA)
		if snapLogs.AckedRows != 5 || snapLogs.UniqueAckedRows != 4 || snapLogs.AckedBytes <= 0 || snapLogs.UniqueAckedBytes <= 0 {
			t.Fatalf("unexpected snapLogs = %+v", snapLogs)
		}
		if recLogs != (ReconciliationResult{SubmittedRows: 3, MatchedRows: 3, MissingRows: 0, UnexpectedRows: 1, UnexplainedReplayRows: 1, Saturated: false}) {
			t.Fatalf("steady logs reconciliation = %+v, want MatchedRows=3 UnexpectedRows=1 UnexplainedReplayRows=1 (warmupReplay committed in phase)", recLogs)
		}
		if _, recSpans := srv.ReconcileAndSnapshotForTable("otel_spans", subSpans); recSpans.MatchedRows != 1 || recSpans.MissingRows != 0 || recSpans.UnexpectedRows != 0 {
			t.Fatalf("steady spans reconciliation = %+v, want clean 1/1", recSpans)
		}
		if _, recMetrics := srv.ReconcileAndSnapshotForTable("otel_metrics", subMetrics); recMetrics.MatchedRows != 1 || recMetrics.MissingRows != 0 || recMetrics.UnexpectedRows != 0 {
			t.Fatalf("steady metrics reconciliation = %+v, want clean 1/1", recMetrics)
		}
		globalSnap := srv.TableStatsSnapshotForTable("")
		if globalSnap.AckedRows != 9 || globalSnap.UniqueAckedRows != 8 {
			t.Fatalf("global snapshot = %+v, want AckedRows=9 UniqueAckedRows=8", globalSnap)
		}

		// Phase 2: Drop + replay masking (seq3 replaced with replay of seq1 having altered obsDelta).
		srv.BeginUniqueAckedPhase("otel_logs")
		subDrop := NewSubmittedKeySet()
		seq3Nano := int64(generatedBaseUnixNano) + 300_000
		subDrop.RecordLog(seq3Nano, "adk-weather-agent", "adk-weather-agent", canonicalTraceID(0), canonicalSpanID(0, 3), 9, "", true)
		maskedReplay := mkGenLog(1, "adk-weather-agent", "adk-weather-agent", 9, canonicalTraceID(0), canonicalSpanID(0, 1), synthID("steady-tl-1"), 777777)
		if res, err := stLogs.AppendRows(ctx, [][]byte{maskedReplay}); err != nil {
			t.Fatalf("AppendRows(masked replay): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(masked replay): %v", err)
		}
		if rec := srv.ReconcileTablePhase("otel_logs", subDrop); rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1, UnexplainedReplayRows: 1, Saturated: false}) {
			t.Fatalf("drop+replay reconciliation = %+v, want MissingRows=1 UnexpectedRows=1 UnexplainedReplayRows=1", rec)
		}

		// Phase 3: Drop + substitution -> MissingRows=1, UnexpectedRows=1.
		srv.BeginUniqueAckedPhase("otel_logs")
		subSubst := NewSubmittedKeySet()
		seq4Nano := int64(generatedBaseUnixNano) + 400_000
		svcTree1 := generatedFrameworkServiceNames[1]
		subSubst.RecordLog(seq4Nano, svcTree1, svcTree1, canonicalTraceID(1), canonicalSpanID(1, 0), 9, "", true)
		rogueRow := mkGenLog(5, svcTree1, svcTree1, 9, canonicalTraceID(1), canonicalSpanID(1, 1), synthID("rogue-5"), 100)
		if res, err := stLogs.AppendRows(ctx, [][]byte{rogueRow}); err != nil {
			t.Fatalf("AppendRows(rogue): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(rogue): %v", err)
		}
		if rec := srv.ReconcileTablePhase("otel_logs", subSubst); rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1, Saturated: false}) {
			t.Fatalf("drop+subst reconciliation = %+v, want MissingRows=1 UnexpectedRows=1", rec)
		}

		// Phase 4: Two synthesized-insert_id logs on same Tier-1 generated key -> tag collision
		// sends second row to Tier-2 phase tracking so UnexpectedRows=1 (never silently dropped).
		srv.BeginUniqueAckedPhase("otel_logs")
		subCollision := NewSubmittedKeySet()
		seq6Nano := int64(generatedBaseUnixNano) + 600_000
		subCollision.RecordLog(seq6Nano, svcTree1, svcTree1, canonicalTraceID(1), canonicalSpanID(1, 2), 9, "", true)
		collA := mkGenLog(6, svcTree1, svcTree1, 9, canonicalTraceID(1), canonicalSpanID(1, 2), synthID("coll-a"), 100)
		collB := mkGenLog(6, svcTree1, svcTree1, 9, canonicalTraceID(1), canonicalSpanID(1, 2), synthID("coll-b"), 100)
		if res, err := stLogs.AppendRows(ctx, [][]byte{collA, collB}); err != nil {
			t.Fatalf("AppendRows(collision): %v", err)
		} else if _, err := res.GetResult(ctx); err != nil {
			t.Fatalf("GetResult(collision): %v", err)
		}
		if rec := srv.ReconcileTablePhase("otel_logs", subCollision); rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 1, MissingRows: 0, UnexpectedRows: 1, Saturated: false}) {
			t.Fatalf("tag-collision reconciliation = %+v, want MatchedRows=1 UnexpectedRows=1", rec)
		}

		// Unmatched off-grid non-generated expectSynthesizedInsertID=true fails closed via Saturated=true.
		subFailClosed := NewSubmittedKeySet()
		subFailClosed.RecordLog(customNano+12_345, "custom-svc", "custom-svc", "", "", 9, "", true)
		if !subFailClosed.Saturated() {
			t.Fatal("expected SubmittedKeySet.Saturated()=true for non-generated empty insert_id with expectSynthesizedInsertID=true")
		}
		if rec := srv.ReconcileTablePhase("otel_logs", subFailClosed); !rec.Saturated {
			t.Fatalf("expected ReconcileTablePhase.Saturated=true, got %+v", rec)
		}
	})

	t.Run("ConcurrentTableStatsSnapshotConsistency", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		enc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New: %v", err)
		}
		st, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_spans"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(enc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		const totalRows = 40
		rows := make([][]byte, totalRows)
		for i := range totalRows {
			seq := uint64(i)
			treeID, step := seq/4, seq%4
			stNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
			endNano := stNano + int64(time.Millisecond)
			b, encErr := enc.Encode(transform.Row{
				"start_time":             stNano / 1000,
				"start_time_unix_nano":   stNano,
				"end_time":               endNano / 1000,
				"end_time_unix_nano":     endNano,
				"receive_time":           stNano / 1000,
				"receive_time_unix_nano": stNano,
				"duration_nano":          int64(time.Millisecond),
				"trace_id":               canonicalTraceID(treeID),
				"span_id":                canonicalSpanID(treeID, step),
				"name":                   generatedSpanName(treeID, step),
				"kind":                   int64(2),
				"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
			})
			if encErr != nil {
				t.Fatalf("Encode(%d): %v", i, encErr)
			}
			rows[i] = b
		}

		sub := NewSubmittedKeySet()
		srv.BeginUniqueAckedPhase("otel_spans")
		var wg sync.WaitGroup
		stopPoll := make(chan struct{})
		stopPollOnce := sync.OnceFunc(func() { close(stopPoll) })
		inconsistentCh := make(chan string, 1)
		pollerDrained := false
		defer func() {
			stopPollOnce()
			if !pollerDrained {
				drainBQFakeWaitGroup(t, &wg, bqfakeTestWaitTimeout, "table stats snapshot poller")
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			var prev TableStatsSnapshot
			for {
				select {
				case <-stopPoll:
					return
				default:
					snap := srv.TableStatsSnapshotForTable("otel_spans")
					if snap.AckedRows < prev.AckedRows ||
						snap.UniqueAckedRows < prev.UniqueAckedRows ||
						snap.UniqueAckedRows > snap.AckedRows ||
						snap.UniqueAckedBytes > snap.AckedBytes {
						inconsistentCh <- fmt.Sprintf("inconsistent snapshot %+v (prev %+v)", snap, prev)
						return
					}
					prev = snap
				}
			}
		}()

		for i := range totalRows {
			seq := uint64(i)
			treeID, step := seq/4, seq%4
			stNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
			sub.RecordSpan(
				stNano,
				generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
				canonicalTraceID(treeID),
				canonicalSpanID(treeID, step),
				generatedSpanName(treeID, step),
			)
			res, aErr := st.AppendRows(ctx, [][]byte{rows[i]})
			if aErr != nil {
				t.Fatalf("AppendRows(%d): %v", i, aErr)
			}
			if _, gErr := res.GetResult(ctx); gErr != nil {
				t.Fatalf("GetResult(%d): %v", i, gErr)
			}
		}
		stopPollOnce()
		awaitBQFakeWaitGroup(t, &wg, bqfakeTestWaitTimeout, "table stats snapshot poller")
		pollerDrained = true
		select {
		case msg := <-inconsistentCh:
			t.Error(msg)
		default:
		}

		finalSnap, finalRec := srv.ReconcileAndSnapshotForTable("otel_spans", sub)
		if finalSnap.AckedRows != totalRows || finalSnap.UniqueAckedRows != totalRows {
			t.Fatalf("finalSnap = %+v, want AckedRows=UniqueAckedRows=%d", finalSnap, totalRows)
		}
		if finalRec != (ReconciliationResult{SubmittedRows: totalRows, MatchedRows: totalRows}) {
			t.Fatalf("finalRec = %+v, want MatchedRows=%d", finalRec, totalRows)
		}
	})
}

func TestServerNullInsertIDLogOccurrenceCounting(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	baseTS := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)
	mkNullIDLog := func(offset time.Duration, recvDelta time.Duration) []byte {
		t.Helper()
		tNano := baseTS.Add(offset).UnixNano()
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "observed",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1000,
			"receive_time":            (tNano + int64(recvDelta)) / 1000,
			"receive_time_unix_nano":  tNano + int64(recvDelta),
			"severity_number":         int64(9),
			"service_name":            "null-id-svc",
			"log_name":                "null-id-svc",
		})
		if encErr != nil {
			t.Fatalf("Encode null-id log: %v", encErr)
		}
		return b
	}

	// Two identical NULL-insert_id logs must both count (LogsDedupViewQuery QUALIFY insert_id IS NULL OR ...).
	rowA1 := mkNullIDLog(0, time.Millisecond)
	rowA2 := mkNullIDLog(0, 5*time.Millisecond)
	if res, err := stLogs.AppendRows(ctx, [][]byte{rowA1, rowA2}); err != nil {
		t.Fatalf("AppendRows(2 identical NULL-id logs): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(2 identical NULL-id logs): %v", err)
	}
	snapInit := srv.TableStatsSnapshotForTable("otel_logs")
	if snapInit.AckedRows != 2 || snapInit.UniqueAckedRows != 2 || snapInit.NullIDRepeatRows != 1 || snapInit.NullIDRepeatBytes != int64(len(rowA2)) {
		t.Fatalf("snapInit = %+v, want AckedRows=2 UniqueAckedRows=2 NullIDRepeatRows=1 NullIDRepeatBytes=%d", snapInit, len(rowA2))
	}
	if globalInit := srv.TableStatsSnapshotForTable(""); globalInit.UniqueAckedRows != 2 || globalInit.NullIDRepeatRows != 1 || globalInit.NullIDRepeatBytes != int64(len(rowA2)) {
		t.Fatalf("globalInit = %+v, want UniqueAckedRows=2 NullIDRepeatRows=1 NullIDRepeatBytes=%d", globalInit, len(rowA2))
	}
	if got := srv.UniqueAckedRows(); got != 2 {
		t.Fatalf("global UniqueAckedRows() = %d, want 2", got)
	}

	// Phase 1: 4 submitted NULL-ID rows (split across Merge) + 1 identical replay -> ReplayedNullIDRows=1, UnexpectedRows=0.
	srv.BeginUniqueAckedPhase("otel_logs")
	subA := NewSubmittedKeySet()
	subB := NewSubmittedKeySet()
	t0 := baseTS.Add(10 * time.Second).UnixNano()
	t1 := baseTS.Add(11 * time.Second).UnixNano()
	subA.RecordLog(t0, "null-id-svc", "", "", "", 9, "", false)
	subA.RecordLog(t0, "null-id-svc", "", "", "", 9, "", false)
	subB.RecordLog(t0, "null-id-svc", "", "", "", 9, "", false)
	subB.RecordLog(t1, "null-id-svc", "", "", "", 9, "", false)
	subA.Merge(subB)
	if subA.Count() != 4 {
		t.Fatalf("merged subA.Count() = %d, want 4", subA.Count())
	}
	pRow0 := mkNullIDLog(10*time.Second, time.Millisecond)
	pRow1 := mkNullIDLog(11*time.Second, time.Millisecond)
	if res, err := stLogs.AppendRows(ctx, [][]byte{pRow0, pRow0, pRow0, pRow1, pRow0}); err != nil {
		t.Fatalf("AppendRows(phase 1): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(phase 1): %v", err)
	}
	wantRepeat1Bytes := int64(len(rowA2) + 3*len(pRow0))
	if snap1, rec1 := srv.ReconcileAndSnapshotForTable("otel_logs", subA); snap1.UniqueAckedRows != 7 || snap1.NullIDRepeatRows != 4 || snap1.NullIDRepeatBytes != wantRepeat1Bytes || rec1 != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 4, MissingRows: 0, UnexpectedRows: 0, ReplayedNullIDRows: 1, UnexplainedReplayRows: 1}) {
		t.Fatalf("phase 1 snap=%+v rec=%+v, want UniqueAckedRows=7 NullIDRepeatRows=4 NullIDRepeatBytes=%d rec={4,4,0,0,1,1,false}", snap1, rec1, wantRepeat1Bytes)
	}

	// Phase 2: Drop #4 and mask with an extra replay of #1 -> Matched=3, Missing=1, ReplayedNullIDRows=1, Unexpected=0.
	srv.BeginUniqueAckedPhase("otel_logs")
	subDrop := NewSubmittedKeySet()
	subDrop.RecordLog(baseTS.Add(20*time.Second).UnixNano(), "null-id-svc", "", "", "", 9, "", false)
	subDrop.RecordLog(baseTS.Add(21*time.Second).UnixNano(), "null-id-svc", "", "", "", 9, "", false)
	subDrop.RecordLog(baseTS.Add(22*time.Second).UnixNano(), "null-id-svc", "", "", "", 9, "", false)
	subDrop.RecordLog(baseTS.Add(23*time.Second).UnixNano(), "null-id-svc", "", "", "", 9, "", false)
	d0 := mkNullIDLog(20*time.Second, time.Millisecond)
	d1 := mkNullIDLog(21*time.Second, time.Millisecond)
	d2 := mkNullIDLog(22*time.Second, time.Millisecond)
	if res, err := stLogs.AppendRows(ctx, [][]byte{d0, d1, d2, d0}); err != nil {
		t.Fatalf("AppendRows(phase 2): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(phase 2): %v", err)
	}
	if rec2 := srv.ReconcileTablePhase("otel_logs", subDrop); rec2 != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 3, MissingRows: 1, UnexpectedRows: 0, ReplayedNullIDRows: 1, UnexplainedReplayRows: 1}) {
		t.Fatalf("phase 2 drop+replay rec = %+v, want {4,3,1,0,1,1,false}", rec2)
	}

	// Custom cap saturation applies to NULL-insert_id logs too.
	srvCap := NewServer(t)
	srvCap.SetDiscardRows(true)
	srvCap.SetTrackUniqueAcked(true)
	srvCap.SetMaxUniqueAckedRows(2)
	capCli, err := managedwriter.NewClient(ctx, "test-project", srvCap.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("NewClient(cap): %v", err)
	}
	t.Cleanup(func() { _ = capCli.Close() })
	capSt, err := capCli.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(cap): %v", err)
	}
	t.Cleanup(func() { _ = capSt.Close() })
	srvCap.BeginUniqueAckedPhase("otel_logs")
	if res, err := capSt.AppendRows(ctx, [][]byte{rowA1, rowA1, rowA1}); err != nil {
		t.Fatalf("AppendRows(cap): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(cap): %v", err)
	}
	if snapCap := srvCap.TableStatsSnapshotForTable("otel_logs"); snapCap.UniqueAckedRows != 2 || !snapCap.UniqueSaturated {
		t.Fatalf("snapCap = %+v, want UniqueAckedRows=2 UniqueSaturated=true", snapCap)
	}
}

func TestServerReconcileDetectsTagMutationsInPhase(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	// 1. Single-character insert_id mutation on 1 of 4 trace-linked id1: logs in Tier 1
	// keeps UniqueAckedRows=4 on the same seq, yet ReconcileTablePhase catches Missing=1 Unexpected=1.
	srv.BeginUniqueAckedPhase("otel_logs")
	subLogs := NewSubmittedKeySet()
	svcTree0 := generatedFrameworkServiceNames[0]
	var logRows [][]byte
	for step := range uint64(4) {
		tNano := int64(generatedBaseUnixNano) + int64(step)*100_000
		expectedID := synthID(fmt.Sprintf("trace-log-%d", step))
		subLogs.RecordLog(tNano, svcTree0, svcTree0, canonicalTraceID(0), canonicalSpanID(0, step), 9, expectedID, true)

		actualID := expectedID
		if step == 2 {
			// Flip the last character of id1:<22 chars>.
			last := actualID[len(actualID)-1]
			replacement := byte('A')
			if last == 'A' {
				replacement = 'B'
			}
			actualID = actualID[:len(actualID)-1] + string(replacement)
		}
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"service_name":            svcTree0,
			"trace_id":                canonicalTraceID(0),
			"span_id":                 canonicalSpanID(0, step),
			"log_name":                svcTree0,
			"insert_id":               actualID,
		})
		if encErr != nil {
			t.Fatalf("Encode log %d: %v", step, encErr)
		}
		logRows = append(logRows, b)
	}
	if res, err := stLogs.AppendRows(ctx, logRows); err != nil {
		t.Fatalf("AppendRows(logs): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(logs): %v", err)
	}
	if _, recL := srv.ReconcileAndSnapshotForTable("otel_logs", subLogs); recL != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 3, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("log insert_id mutation rec = %+v, want {4,3,1,1,false}", recL)
	}

	// 2. Single-character point_fingerprint mutation on 1 of 4 histogram metrics in Tier 1.
	encMetrics, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Metrics): %v", err)
	}
	stMetrics, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_metrics"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encMetrics.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Metrics): %v", err)
	}
	t.Cleanup(func() { _ = stMetrics.Close() })

	srv.BeginUniqueAckedPhase("otel_metrics")
	subMetrics := NewSubmittedKeySet()
	subMetricsCompat := NewSubmittedKeySet()
	var metricRows [][]byte
	for step := range uint64(4) {
		tNano := int64(generatedBaseUnixNano) + int64(step)*100_000
		expectedFP := fmt.Sprintf("fp1:%064x", step+1)
		mName := generatedMetricName(step)
		subMetrics.RecordMetricWithFingerprint(tNano, svcTree0, mName, "HISTOGRAM", expectedFP)
		subMetricsCompat.RecordMetric(tNano, svcTree0, mName, "HISTOGRAM")

		actualFP := expectedFP
		if step == 2 {
			actualFP = fmt.Sprintf("fp1:%064x", step+100)
		}
		b, encErr := encMetrics.Encode(transform.Row{
			"timestamp":              tNano / 1000,
			"time_unix_nano":         tNano,
			"receive_time":           tNano / 1000,
			"receive_time_unix_nano": tNano,
			"metric_name":            mName,
			"metric_type":            "HISTOGRAM",
			"flags":                  int64(0),
			"point_fingerprint":      actualFP,
			"service_name":           svcTree0,
		})
		if encErr != nil {
			t.Fatalf("Encode metric %d: %v", step, encErr)
		}
		metricRows = append(metricRows, b)
	}
	if res, err := stMetrics.AppendRows(ctx, metricRows); err != nil {
		t.Fatalf("AppendRows(metrics): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(metrics): %v", err)
	}
	if recM := srv.ReconcileTablePhase("otel_metrics", subMetrics); recM != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 3, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("metric fingerprint mutation rec = %+v, want {4,3,1,1,false}", recM)
	}
	// Untagged RecordMetric wrapper continues to reconcile by sequence bit without false mismatch.
	if recCompat := srv.ReconcileTablePhase("otel_metrics", subMetricsCompat); recCompat != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 4, MissingRows: 0, UnexpectedRows: 0}) {
		t.Fatalf("metric untagged wrapper rec = %+v, want {4,4,0,0,false}", recCompat)
	}

	// 3. Same-seq two distinct explicit id1: logs in one SubmittedKeySet stay symmetric with Server Tier-2 fallback,
	// while cross-worker Merge with conflicting tags on identical seq fails closed (Saturated=true).
	srv.BeginUniqueAckedPhase("otel_logs")
	seq10Nano := int64(generatedBaseUnixNano) + 10*100_000
	svcTree2 := generatedFrameworkServiceNames[2]
	idA := synthID("same-seq-a")
	idB := synthID("same-seq-b")
	subSingle := NewSubmittedKeySet()
	subSingle.RecordLog(seq10Nano, svcTree2, svcTree2, canonicalTraceID(2), canonicalSpanID(2, 2), 9, idA, true)
	subSingle.RecordLog(seq10Nano, svcTree2, svcTree2, canonicalTraceID(2), canonicalSpanID(2, 2), 9, idB, true)
	if subSingle.Count() != 2 || subSingle.Saturated() {
		t.Fatalf("subSingle count=%d saturated=%v, want 2/false", subSingle.Count(), subSingle.Saturated())
	}
	mkTagged := func(id string) []byte {
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               seq10Nano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          seq10Nano,
			"observed_time_unix_nano": seq10Nano + 1_000_000,
			"receive_time":            seq10Nano / 1000,
			"receive_time_unix_nano":  seq10Nano,
			"severity_number":         int64(9),
			"service_name":            svcTree2,
			"trace_id":                canonicalTraceID(2),
			"span_id":                 canonicalSpanID(2, 2),
			"log_name":                svcTree2,
			"insert_id":               id,
		})
		if encErr != nil {
			t.Fatalf("Encode(%s): %v", id, encErr)
		}
		return b
	}
	if res, err := stLogs.AppendRows(ctx, [][]byte{mkTagged(idA), mkTagged(idB)}); err != nil {
		t.Fatalf("AppendRows(same-seq tagged): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(same-seq tagged): %v", err)
	}
	if recSym := srv.ReconcileTablePhase("otel_logs", subSingle); recSym != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, MissingRows: 0, UnexpectedRows: 0}) {
		t.Fatalf("symmetric same-seq tagged fallback rec = %+v, want {2,2,0,0,false}", recSym)
	}

	w1 := NewSubmittedKeySet()
	w2 := NewSubmittedKeySet()
	w1.RecordLog(seq10Nano, svcTree2, svcTree2, canonicalTraceID(2), canonicalSpanID(2, 2), 9, idA, true)
	w2.RecordLog(seq10Nano, svcTree2, svcTree2, canonicalTraceID(2), canonicalSpanID(2, 2), 9, idB, true)
	w1.Merge(w2)
	if w1.Saturated() || w1.Count() != 2 {
		t.Fatalf("merged colliding tags count=%d saturated=%v, want 2/false", w1.Count(), w1.Saturated())
	}
	if recMerged := srv.ReconcileTablePhase("otel_logs", w1); recMerged != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, MissingRows: 0, UnexpectedRows: 0}) {
		t.Fatalf("merged colliding tags rec = %+v, want {2,2,0,0,false}", recMerged)
	}
}

func TestServerCustomLogNameOnGeneratedTraceAndEdgeLogsTier1(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	// 4 genai-mixed trace-linked logs with custom log_name derived from event.name
	// stay in Tier 1 (0 Tier 2 hashes) and never falsely saturate SubmittedKeySet.
	srv.BeginUniqueAckedPhase("otel_logs")
	sub := NewSubmittedKeySet()
	eventLogNames := [4]string{"gen_ai.user.message", "gen_ai.choice", "gen_ai.tool.message", "gen_ai.system.instructions"}
	svc := generatedFrameworkServiceNames[0]
	var rows [][]byte
	for step := range uint64(4) {
		tNano := int64(generatedBaseUnixNano) + int64(step)*100_000
		sub.RecordLog(tNano, svc, eventLogNames[step], canonicalTraceID(0), canonicalSpanID(0, step), 9, "", true)
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"service_name":            svc,
			"event_name":              eventLogNames[step],
			"trace_id":                canonicalTraceID(0),
			"span_id":                 canonicalSpanID(0, step),
			"log_name":                eventLogNames[step],
			"insert_id":               synthID(fmt.Sprintf("custom-logname-%d", step)),
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", step, encErr)
		}
		rows = append(rows, b)
	}
	// Plus an edge- access log with custom log_name on a generated access-log service.
	edgeSeq := uint64(5)
	edgeNano := int64(generatedBaseUnixNano) + int64(edgeSeq)*100_000
	edgeID := fmt.Sprintf("edge-%016x", edgeSeq)
	sub.RecordLog(edgeNano, "edge-ingress-gateway", "projects/test-project/logs/custom-edge", "", "", 9, edgeID, false)
	edgeRow, err := encLogs.Encode(transform.Row{
		"timestamp":               edgeNano / 1000,
		"timestamp_source":        "event",
		"time_unix_nano":          edgeNano,
		"observed_time_unix_nano": edgeNano + 1_000_000,
		"receive_time":            edgeNano / 1000,
		"receive_time_unix_nano":  edgeNano,
		"severity_number":         int64(9),
		"service_name":            "edge-ingress-gateway",
		"event_name":              "http.server.request",
		"log_name":                "projects/test-project/logs/custom-edge",
		"insert_id":               edgeID,
	})
	if err != nil {
		t.Fatalf("Encode edgeRow: %v", err)
	}
	rows = append(rows, edgeRow)

	if sub.Saturated() {
		t.Fatal("sub.Saturated() = true for custom log_name on generated trace/edge logs")
	}
	if res, err := stLogs.AppendRows(ctx, rows); err != nil {
		t.Fatalf("AppendRows: %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult: %v", err)
	}
	t1, t2 := srv.UniqueAckedTierCountsForTable("otel_logs")
	if t1 == 0 || t2 != 0 {
		t.Fatalf("tier counts = (chunks=%d, tier2=%d), want >0 Tier 1 and 0 Tier 2", t1, t2)
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub); snap.UniqueAckedRows != 5 || rec != (ReconciliationResult{SubmittedRows: 5, MatchedRows: 5, MissingRows: 0, UnexpectedRows: 0}) {
		t.Fatalf("custom log_name phase snap=%+v rec=%+v, want UniqueAckedRows=5 rec={5,5,0,0,false}", snap, rec)
	}

	// Mutating custom log_name on committed trace log is detected via distinct Tier-1 identityHash.
	srv.BeginUniqueAckedPhase("otel_logs")
	tSeq6 := int64(generatedBaseUnixNano) + 6*100_000
	subMut := NewSubmittedKeySet()
	subMut.RecordLog(tSeq6, generatedFrameworkServiceNames[1], "gen_ai.choice", canonicalTraceID(1), canonicalSpanID(1, 2), 9, "", true)
	mutRow, err := encLogs.Encode(transform.Row{
		"timestamp":               tSeq6 / 1000,
		"timestamp_source":        "event",
		"time_unix_nano":          tSeq6,
		"observed_time_unix_nano": tSeq6 + 1_000_000,
		"receive_time":            tSeq6 / 1000,
		"receive_time_unix_nano":  tSeq6,
		"severity_number":         int64(9),
		"service_name":            generatedFrameworkServiceNames[1],
		"trace_id":                canonicalTraceID(1),
		"span_id":                 canonicalSpanID(1, 2),
		"log_name":                "gen_ai.wrong",
		"insert_id":               synthID("custom-logname-mut"),
	})
	if err != nil {
		t.Fatalf("Encode mutRow: %v", err)
	}
	if res, err := stLogs.AppendRows(ctx, [][]byte{mutRow}); err != nil {
		t.Fatalf("AppendRows(mutRow): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(mutRow): %v", err)
	}
	if recMut := srv.ReconcileTablePhase("otel_logs", subMut); recMut != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("custom log_name mutation rec = %+v, want {1,0,1,1,false}", recMut)
	}
}

func TestServerLogNullVsEmptyTraceAndSpanIDDistinct(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	encodeAccess := func(seq uint64, insertID string, traceVal, spanVal *string, recvDelta int64) []byte {
		t.Helper()
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		row := transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            (tNano + recvDelta) / 1000,
			"receive_time_unix_nano":  tNano + recvDelta,
			"severity_number":         int64(9),
			"service_name":            "edge-ingress-gateway",
			"log_name":                "edge-ingress-gateway",
			"insert_id":               insertID,
		}
		if traceVal != nil {
			row["trace_id"] = *traceVal
		}
		if spanVal != nil {
			row["span_id"] = *spanVal
		}
		b, encErr := encLogs.Encode(row)
		if encErr != nil {
			t.Fatalf("Encode access(seq=%d): %v", seq, encErr)
		}
		return b
	}

	empty := ""
	edge0 := fmt.Sprintf("edge-%016x", uint64(0))
	synth1 := synthID("null-vs-empty-1")

	// Absent (NULL) vs explicit empty "" on trace_id / span_id must stay distinct on both edge- and id1: rows.
	rowNullEdge := encodeAccess(0, edge0, nil, nil, 1000)
	rowEmptyBothEdge := encodeAccess(0, edge0, &empty, &empty, 1000)
	rowEmptySpanOnlyEdge := encodeAccess(0, edge0, nil, &empty, 1000)
	rowNullEdgeReplay := encodeAccess(0, edge0, nil, nil, 9000)
	rowNullID1 := encodeAccess(1, synth1, nil, nil, 1000)
	rowEmptyBothID1 := encodeAccess(1, synth1, &empty, &empty, 1000)

	if res, err := stLogs.AppendRows(ctx, [][]byte{
		rowNullEdge,
		rowEmptyBothEdge,
		rowEmptySpanOnlyEdge,
		rowNullEdgeReplay,
		rowNullID1,
		rowEmptyBothID1,
	}); err != nil {
		t.Fatalf("AppendRows: %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult: %v", err)
	}
	if snap := srv.TableStatsSnapshotForTable("otel_logs"); snap.AckedRows != 6 || snap.UniqueAckedRows != 5 {
		t.Fatalf("snap = %+v, want AckedRows=6 UniqueAckedRows=5", snap)
	}

	// Reconciling 4 NULL-trace/span submitted logs against 4 committed rows that explicitly set ""
	// must report MissingRows=4 and UnexpectedRows=4.
	srv.BeginUniqueAckedPhase("otel_logs")
	subNull := NewSubmittedKeySet()
	var committedEmpty [][]byte
	for i := range uint64(4) {
		seq := i + 10
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		id := synthID(fmt.Sprintf("phase-empty-%d", seq))
		subNull.RecordLog(tNano, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, id, true)
		committedEmpty = append(committedEmpty, encodeAccess(seq, id, &empty, &empty, 1000))
	}
	if res, err := stLogs.AppendRows(ctx, committedEmpty); err != nil {
		t.Fatalf("AppendRows(committedEmpty): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(committedEmpty): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", subNull); rec != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 0, MissingRows: 4, UnexpectedRows: 4}) {
		t.Fatalf("NULL vs explicit-empty trace/span reconciliation = %+v, want {4,0,4,4,false}", rec)
	}
}

func TestSubmittedKeySetMergeUntaggedChunksAvoidTagAllocation(t *testing.T) {
	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	const numChunks = 32
	src := NewSubmittedKeySet()
	for chunkIdx := range uint64(numChunks) {
		seq := chunkIdx << 16
		treeID, step := seq/4, seq%4
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		src.RecordSpan(
			tNano,
			generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
			canonicalTraceID(treeID),
			canonicalSpanID(treeID, step),
			generatedSpanName(treeID, step),
		)
	}
	if got := src.Count(); got != numChunks || src.Saturated() {
		t.Fatalf("src count=%d saturated=%v, want %d/false", got, src.Saturated(), numChunks)
	}

	dst := NewSubmittedKeySet()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	dst.Merge(src)
	runtime.ReadMemStats(&after)

	if got := dst.Count(); got != numChunks || dst.Saturated() {
		t.Fatalf("dst count=%d saturated=%v, want %d/false", got, dst.Saturated(), numChunks)
	}
	for ck, ch := range dst.chunks {
		if ch.isTagged() {
			t.Fatalf("untagged merged chunk %+v unexpectedly marked tagged", ck)
		}
	}
	// Each chunk's 65,536-entry uint32 tag array would allocate 256 KiB (> 8 MiB across 32 chunks).
	allocBytes := after.TotalAlloc - before.TotalAlloc
	if allocBytes >= 1<<20 {
		t.Fatalf("Merge across %d untagged chunks allocated %d bytes, want < 1 MiB (no 256 KiB tag arrays)", numChunks, allocBytes)
	}

	// Tagged chunks still merge tag values faithfully and catch single-char mutations afterward.
	tWorker1 := NewSubmittedKeySet()
	tWorker2 := NewSubmittedKeySet()
	svc0 := generatedFrameworkServiceNames[0]
	seq0Nano := int64(generatedBaseUnixNano)
	seq1Nano := int64(generatedBaseUnixNano) + 100_000
	tWorker1.RecordLog(seq0Nano, svc0, svc0, canonicalTraceID(0), canonicalSpanID(0, 0), 9, synthID("merge-tag-0"), true)
	tWorker2.RecordLog(seq1Nano, svc0, svc0, canonicalTraceID(0), canonicalSpanID(0, 1), 9, synthID("merge-tag-1"), true)
	tWorker1.Merge(tWorker2)
	if got := tWorker1.Count(); got != 2 || tWorker1.Saturated() {
		t.Fatalf("tagged merged count=%d saturated=%v, want 2/false", got, tWorker1.Saturated())
	}

	// Verify merged tag detects mutation when reconciled against Server.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)
	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	srv.BeginUniqueAckedPhase("otel_logs")
	mkTraceLog := func(step uint64, id string) []byte {
		tNano := int64(generatedBaseUnixNano) + int64(step)*100_000
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"service_name":            svc0,
			"trace_id":                canonicalTraceID(0),
			"span_id":                 canonicalSpanID(0, step),
			"log_name":                svc0,
			"insert_id":               id,
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", step, encErr)
		}
		return b
	}
	if res, err := stLogs.AppendRows(ctx, [][]byte{
		mkTraceLog(0, synthID("merge-tag-0")),
		mkTraceLog(1, synthID("merge-tag-1-mutated")),
	}); err != nil {
		t.Fatalf("AppendRows(merged tags): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(merged tags): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", tWorker1); rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 1, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("merged tagged reconciliation = %+v, want {2,1,1,1,false}", rec)
	}

	// Verify fail-closed tag mismatch if submitted carried a tag while committed row lacked tags.
	srv.BeginUniqueAckedPhase("otel_logs")
	subTagWithoutCommTag := NewSubmittedKeySet()
	seq2Nano := int64(generatedBaseUnixNano) + 200_000
	// Register seq2 as tagged in submitted, then append an edge- row (untagged) at seq2 in Server.
	subTagWithoutCommTag.RecordLog(seq2Nano, svc0, svc0, canonicalTraceID(0), canonicalSpanID(0, 2), 9, synthID("expected-id1"), true)
	edgeAtSeq2, err := encLogs.Encode(transform.Row{
		"timestamp":               seq2Nano / 1000,
		"timestamp_source":        "event",
		"time_unix_nano":          seq2Nano,
		"observed_time_unix_nano": seq2Nano + 1_000_000,
		"receive_time":            seq2Nano / 1000,
		"receive_time_unix_nano":  seq2Nano,
		"severity_number":         int64(9),
		"service_name":            svc0,
		"trace_id":                canonicalTraceID(0),
		"span_id":                 canonicalSpanID(0, 2),
		"log_name":                svc0,
		"insert_id":               fmt.Sprintf("edge-%016x", uint64(2)),
	})
	if err != nil {
		t.Fatalf("Encode edgeAtSeq2: %v", err)
	}
	if res, err := stLogs.AppendRows(ctx, [][]byte{edgeAtSeq2}); err != nil {
		t.Fatalf("AppendRows(edgeAtSeq2): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(edgeAtSeq2): %v", err)
	}
	// edgeAtSeq2 is domain seqDomainLogEdgeTraceStep vs seqDomainLogTraceStep, so MissingRows=1 UnexpectedRows=1.
	if recEdgeMismatch := srv.ReconcileTablePhase("otel_logs", subTagWithoutCommTag); recEdgeMismatch != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("sub tag vs committed edge mismatch = %+v, want {1,0,1,1,false}", recEdgeMismatch)
	}
}

func TestServerLogNullVsEmptyServiceNameDistinct(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	encodeAccess := func(seq uint64, insertID string, svcVal *string, logName string, recvDelta int64) []byte {
		t.Helper()
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		row := transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            (tNano + recvDelta) / 1000,
			"receive_time_unix_nano":  tNano + recvDelta,
			"severity_number":         int64(9),
			"log_name":                logName,
			"insert_id":               insertID,
		}
		if svcVal != nil {
			row["service_name"] = *svcVal
		}
		b, encErr := encLogs.Encode(row)
		if encErr != nil {
			t.Fatalf("Encode(seq=%d): %v", seq, encErr)
		}
		return b
	}

	empty := ""
	id0 := synthID("svc-null-vs-empty-0")

	// Submitting absent (NULL) service_name and committing explicit "" must fail lossless reconciliation.
	srv.BeginUniqueAckedPhase("otel_logs")
	subNullSvc := NewSubmittedKeySet()
	seq0Nano := int64(generatedBaseUnixNano)
	subNullSvc.RecordLog(seq0Nano, "", "default", "", "", 9, id0, true)
	rowEmptySvc := encodeAccess(0, id0, &empty, "default", 1000)
	if res, err := stLogs.AppendRows(ctx, [][]byte{rowEmptySvc}); err != nil {
		t.Fatalf("AppendRows(empty svc): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(empty svc): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", subNullSvc); rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("absent vs empty service_name rec = %+v, want {1,0,1,1,false}", rec)
	}

	// Appending absent (NULL) service_name alongside explicit "" must count 2 distinct rows,
	// while replaying the absent service_name row deduplicates cleanly in Tier 1.
	rowNullSvc := encodeAccess(0, id0, nil, "default", 2000)
	rowNullSvcReplay := encodeAccess(0, id0, nil, "default", 5000)
	if res, err := stLogs.AppendRows(ctx, [][]byte{rowNullSvc, rowNullSvcReplay}); err != nil {
		t.Fatalf("AppendRows(null svc + replay): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(null svc + replay): %v", err)
	}
	if snap := srv.TableStatsSnapshotForTable("otel_logs"); snap.AckedRows != 3 || snap.UniqueAckedRows != 2 {
		t.Fatalf("snap = %+v, want AckedRows=3 UniqueAckedRows=2", snap)
	}
	// Also test absent vs explicit "" on log_name using an all-nullable writer descriptor.
	optSchema := &storagepb.TableSchema{
		Fields: func() []*storagepb.TableFieldSchema {
			orig := schema.LogsTableSchema().GetFields()
			out := make([]*storagepb.TableFieldSchema, len(orig))
			for i, f := range orig {
				cp := proto.Clone(f).(*storagepb.TableFieldSchema)
				if cp.GetMode() == storagepb.TableFieldSchema_REQUIRED && cp.GetName() == "log_name" {
					cp.Mode = storagepb.TableFieldSchema_NULLABLE
				}
				out[i] = cp
			}
			return out
		}(),
	}
	srvOpt := NewServer(t)
	if regErr := srvOpt.RegisterTableSchema("otel_logs", optSchema); regErr != nil {
		t.Fatalf("RegisterTableSchema(optSchema): %v", regErr)
	}
	srvOpt.SetDiscardRows(true)
	srvOpt.SetTrackUniqueAcked(true)
	optClient, err := managedwriter.NewClient(ctx, "test-project", srvOpt.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("NewClient(opt): %v", err)
	}
	t.Cleanup(func() { _ = optClient.Close() })
	optEnc, err := protoenc.New(optSchema)
	if err != nil {
		t.Fatalf("protoenc.New(optSchema): %v", err)
	}
	optStream, err := optClient.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(optEnc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(opt): %v", err)
	}
	t.Cleanup(func() { _ = optStream.Close() })
	encodeOptLogName := func(logVal *string) []byte {
		tNano := int64(generatedBaseUnixNano) + 200_000
		row := transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"insert_id":               synthID("opt-logname"),
		}
		if logVal != nil {
			row["log_name"] = *logVal
		}
		b, encErr := optEnc.Encode(row)
		if encErr != nil {
			t.Fatalf("Encode opt log_name: %v", encErr)
		}
		return b
	}
	if res, err := optStream.AppendRows(ctx, [][]byte{
		encodeOptLogName(nil),
		encodeOptLogName(&empty),
		encodeOptLogName(nil),
	}); err != nil {
		t.Fatalf("AppendRows(opt log_name): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(opt log_name): %v", err)
	}
	if snapOpt := srvOpt.TableStatsSnapshotForTable("otel_logs"); snapOpt.AckedRows != 3 || snapOpt.UniqueAckedRows != 2 {
		t.Fatalf("opt log_name snap = %+v, want AckedRows=3 UniqueAckedRows=2", snapOpt)
	}
}

func TestServerReconcileCollidingSlotTagOrderIndependent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	svc := generatedFrameworkServiceNames[0]
	mkLogAtSeq := func(seq uint64, id string) []byte {
		t.Helper()
		treeID, step := seq/4, seq%4
		rowSvc := generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))]
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1_000_000,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"service_name":            rowSvc,
			"trace_id":                canonicalTraceID(treeID),
			"span_id":                 canonicalSpanID(treeID, step),
			"log_name":                rowSvc,
			"insert_id":               id,
		})
		if encErr != nil {
			t.Fatalf("Encode(seq=%d, id=%s): %v", seq, id, encErr)
		}
		return b
	}

	idA := synthID("collide-a")
	idB := synthID("collide-b")
	idC := synthID("collide-c")

	// 1. Submit [idA, idB] on identical (domain, identityHash, seq=0), commit in REVERSE order [idB, idA].
	srv.BeginUniqueAckedPhase("otel_logs")
	subRev := NewSubmittedKeySet()
	seq0Nano := int64(generatedBaseUnixNano)
	subRev.RecordLog(seq0Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 0), 9, idA, true)
	subRev.RecordLog(seq0Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 0), 9, idB, true)
	if subRev.Count() != 2 || subRev.Saturated() {
		t.Fatalf("subRev count=%d saturated=%v, want 2/false", subRev.Count(), subRev.Saturated())
	}
	if res, err := stLogs.AppendRows(ctx, [][]byte{
		mkLogAtSeq(0, idB),
		mkLogAtSeq(0, idA),
	}); err != nil {
		t.Fatalf("AppendRows(reversed): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(reversed): %v", err)
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", subRev); snap.UniqueAckedRows != 2 || rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, MissingRows: 0, UnexpectedRows: 0}) {
		t.Fatalf("reversed colliding tags snap=%+v rec=%+v, want UniqueAckedRows=2 rec={2,2,0,0,false}", snap, rec)
	}

	// Replaying idB in phase 2 alongside new idC must NOT increment cumulative
	// UniqueAckedRows (stays 3), while still recording idB in phase 2 so
	// unsubmitted warmup/prior-phase replays surface as UnexpectedRows=1.
	srv.BeginUniqueAckedPhase("otel_logs")
	subPhase2 := NewSubmittedKeySet()
	subPhase2.RecordLog(seq0Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 0), 9, idC, true)
	if res, err := stLogs.AppendRows(ctx, [][]byte{
		mkLogAtSeq(0, idB),
		mkLogAtSeq(0, idC),
	}); err != nil {
		t.Fatalf("AppendRows(phase2 replay + idC): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(phase2 replay + idC): %v", err)
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", subPhase2); snap.UniqueAckedRows != 3 || rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 1, MissingRows: 0, UnexpectedRows: 1, UnexplainedReplayRows: 1}) {
		t.Fatalf("phase2 colliding replay exclusion snap=%+v rec = %+v, want UniqueAckedRows=3 rec={1,1,0,1,1,false}", snap, rec)
	}

	// 2. Partial delivery: submit [idA, idB], commit [idB] -> Matched=1, Missing=1, Unexpected=0.
	srv.BeginUniqueAckedPhase("otel_logs")
	seq1Nano := int64(generatedBaseUnixNano) + 100_000
	subPartial := NewSubmittedKeySet()
	subPartial.RecordLog(seq1Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 1), 9, idA, true)
	subPartial.RecordLog(seq1Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 1), 9, idB, true)
	if res, err := stLogs.AppendRows(ctx, [][]byte{mkLogAtSeq(1, idB)}); err != nil {
		t.Fatalf("AppendRows(partial): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(partial): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", subPartial); rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 1, MissingRows: 1, UnexpectedRows: 0}) {
		t.Fatalf("partial colliding rec = %+v, want {2,1,1,0,false}", rec)
	}

	// 3. Substitution: submit [idA, idB], commit [idB, idC] -> Matched=1, Missing=1, Unexpected=1.
	srv.BeginUniqueAckedPhase("otel_logs")
	seq2Nano := int64(generatedBaseUnixNano) + 200_000
	subSubst := NewSubmittedKeySet()
	subSubst.RecordLog(seq2Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 2), 9, idA, true)
	subSubst.RecordLog(seq2Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 2), 9, idB, true)
	if res, err := stLogs.AppendRows(ctx, [][]byte{mkLogAtSeq(2, idB), mkLogAtSeq(2, idC)}); err != nil {
		t.Fatalf("AppendRows(subst): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(subst): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", subSubst); rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 1, MissingRows: 1, UnexpectedRows: 1}) {
		t.Fatalf("subst colliding rec = %+v, want {2,1,1,1,false}", rec)
	}

	// 4. Complete drop: submit [idA, idB], commit nothing -> Matched=0, Missing=2, Unexpected=0.
	srv.BeginUniqueAckedPhase("otel_logs")
	seq3Nano := int64(generatedBaseUnixNano) + 300_000
	subDropped := NewSubmittedKeySet()
	subDropped.RecordLog(seq3Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 3), 9, idA, true)
	subDropped.RecordLog(seq3Nano, svc, svc, canonicalTraceID(0), canonicalSpanID(0, 3), 9, idB, true)
	if rec := srv.ReconcileTablePhase("otel_logs", subDropped); rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 0, MissingRows: 2, UnexpectedRows: 0}) {
		t.Fatalf("complete drop colliding rec = %+v, want {2,0,2,0,false}", rec)
	}

	// 5. Unexpected-only committed colliding pair: submit nothing -> Matched=0, Missing=0, Unexpected=2.
	srv.BeginUniqueAckedPhase("otel_logs")
	if res, err := stLogs.AppendRows(ctx, [][]byte{mkLogAtSeq(3, idA), mkLogAtSeq(3, idB)}); err != nil {
		t.Fatalf("AppendRows(unexpected): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(unexpected): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", NewSubmittedKeySet()); rec != (ReconciliationResult{SubmittedRows: 0, MatchedRows: 0, MissingRows: 0, UnexpectedRows: 2}) {
		t.Fatalf("unexpected-only colliding rec = %+v, want {0,0,0,2,false}", rec)
	}

	// 6. Multi-worker Merge preserves colliding tag sets accurately across replays & order reversal.
	srv.BeginUniqueAckedPhase("otel_logs")
	seq7Nano := int64(generatedBaseUnixNano) + 7*100_000
	svc1 := generatedFrameworkServiceNames[1]
	wA := NewSubmittedKeySet()
	wB := NewSubmittedKeySet()
	wC := NewSubmittedKeySet()
	wA.RecordLog(seq7Nano, svc1, svc1, canonicalTraceID(1), canonicalSpanID(1, 3), 9, idA, true)
	wB.RecordLog(seq7Nano, svc1, svc1, canonicalTraceID(1), canonicalSpanID(1, 3), 9, idB, true)
	wC.RecordLog(seq7Nano, svc1, svc1, canonicalTraceID(1), canonicalSpanID(1, 3), 9, idB, true) // duplicate of wB across workers
	wA.Merge(wB)
	wA.Merge(wC)
	if wA.Count() != 2 || wA.Saturated() {
		t.Fatalf("multi-worker merge count=%d saturated=%v, want 2/false", wA.Count(), wA.Saturated())
	}
	if res, err := stLogs.AppendRows(ctx, [][]byte{mkLogAtSeq(7, idB), mkLogAtSeq(7, idA)}); err != nil {
		t.Fatalf("AppendRows(multi-worker reversed): %v", err)
	} else if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("GetResult(multi-worker reversed): %v", err)
	}
	if rec := srv.ReconcileTablePhase("otel_logs", wA); rec != (ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, MissingRows: 0, UnexpectedRows: 0}) {
		t.Fatalf("multi-worker reversed rec = %+v, want {2,2,0,0,false}", rec)
	}
}

func TestSubmittedKeySetManyWorkersSparseTaggedChunksStayBounded(t *testing.T) {
	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	const (
		numWorkers       = 256
		chunksPerWorker  = 64
		expectedTotalRow = numWorkers * chunksPerWorker
	)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	workers := make([]*SubmittedKeySet, numWorkers)
	for w := range numWorkers {
		wk := NewSubmittedKeySet()
		for c := range chunksPerWorker {
			seq := (uint64(c) << 16) + uint64(w)
			treeID, step := seq/4, seq%4
			tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
			svc := generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))]
			wk.RecordLog(
				tNano,
				svc,
				svc,
				canonicalTraceID(treeID),
				canonicalSpanID(treeID, step),
				9,
				synthID(fmt.Sprintf("w-%d-c-%d", w, c)),
				true,
			)
		}
		workers[w] = wk
	}

	runtime.ReadMemStats(&after)
	allocBytes := after.TotalAlloc - before.TotalAlloc
	t.Logf("256 workers x %d tagged chunks TotalAlloc delta = %d bytes", chunksPerWorker, allocBytes)
	// Eager 256 KiB tag arrays across 256*64 worker-chunks would exceed 4 GiB; sparse storage stays < 64 MiB.
	if allocBytes >= 64<<20 {
		t.Fatalf("256-worker sparse tagged allocations = %d bytes, want < 64 MiB", allocBytes)
	}

	merged := NewSubmittedKeySet()
	for _, wk := range workers {
		merged.Merge(wk)
	}
	runtime.KeepAlive(workers)

	if merged.Saturated() || merged.Count() != expectedTotalRow {
		t.Fatalf("merged count=%d saturated=%v, want %d/false", merged.Count(), merged.Saturated(), expectedTotalRow)
	}
}

func TestServerReconcileDistinctSynthesizedIDsWithSame31BitTagDoNotMatch(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	legacyHash31 := func(s string) uint32 {
		sum := sha256.Sum256([]byte(s))
		return binary.LittleEndian.Uint32(sum[:4]) | 1
	}

	t.Run("Logs31BitTagCollisionExactCounterexample", func(t *testing.T) {
		mkPLog := func(body string) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "edge-ingress-gateway")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(generatedBaseUnixNano))
			lr.SetSeverityNumber(plog.SeverityNumberInfo)
			lr.Body().SetStr(body)
			return ld
		}
		idsA := transform.ResolveLogInsertIDs(mkPLog("41806"), transform.Options{SynthesizeInsertID: true})
		idsB := transform.ResolveLogInsertIDs(mkPLog("42961"), transform.Options{SynthesizeInsertID: true})
		if len(idsA) != 1 || len(idsB) != 1 {
			t.Fatalf("ResolveLogInsertIDs lengths = (%d, %d), want (1, 1)", len(idsA), len(idsB))
		}
		idA, idB := idsA[0], idsB[0]
		if idA == "" || idB == "" || idA == idB || !strings.HasPrefix(idA, schema.InsertIDPrefixV1) || !strings.HasPrefix(idB, schema.InsertIDPrefixV1) {
			t.Fatalf("expected two distinct colliding id1: IDs, got (%q, %q)", idA, idB)
		}
		if hA, hB := legacyHash31(idA), legacyHash31(idB); hA != hB {
			t.Fatalf("expected legacy 31-bit tags for 41806 and 42961 to collide, got (%#08x, %#08x)", hA, hB)
		}

		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		encLogs, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(Logs): %v", err)
		}
		stLogs, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(Logs): %v", err)
		}
		t.Cleanup(func() { _ = stLogs.Close() })

		encodeAccess := func(id string) []byte {
			b, encErr := encLogs.Encode(transform.Row{
				"timestamp":               int64(generatedBaseUnixNano) / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          int64(generatedBaseUnixNano),
				"observed_time_unix_nano": int64(generatedBaseUnixNano) + 1_000_000,
				"receive_time":            int64(generatedBaseUnixNano) / 1000,
				"receive_time_unix_nano":  int64(generatedBaseUnixNano),
				"severity_number":         int64(9),
				"service_name":            "edge-ingress-gateway",
				"log_name":                "edge-ingress-gateway",
				"insert_id":               id,
			})
			if encErr != nil {
				t.Fatalf("Encode(%s): %v", id, encErr)
			}
			return b
		}

		srv.BeginUniqueAckedPhase("otel_logs")
		sub := NewSubmittedKeySet()
		sub.RecordLog(generatedBaseUnixNano, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, idA, true)

		if res, aErr := stLogs.AppendRows(ctx, [][]byte{encodeAccess(idB)}); aErr != nil {
			t.Fatalf("AppendRows(idB): %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(idB): %v", gErr)
		}
		want := ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1}
		if rec := srv.ReconcileTablePhase("otel_logs", sub); rec != want {
			t.Fatalf("reconcile distinct id1: with same 31-bit tag = %+v, want %+v (idA=%s idB=%s)", rec, want, idA, idB)
		}

		// Committing idA alongside idB must count 2 distinct rows on Server.
		if res, aErr := stLogs.AppendRows(ctx, [][]byte{encodeAccess(idA)}); aErr != nil {
			t.Fatalf("AppendRows(idA): %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(idA): %v", gErr)
		}
		if snap := srv.TableStatsSnapshotForTable("otel_logs"); snap.AckedRows != 2 || snap.UniqueAckedRows != 2 {
			t.Fatalf("snap after both 31-bit-colliding id1: rows = %+v, want AckedRows=2 UniqueAckedRows=2", snap)
		}
	})

	t.Run("Metrics31BitTagCollisionDoesNotMatch", func(t *testing.T) {
		seen := make(map[uint32]string)
		var fpA, fpB string
		for i := range 200_000 {
			candidate := fmt.Sprintf("fp1:%064x", i)
			h := legacyHash31(candidate)
			if prev, ok := seen[h]; ok && prev != candidate {
				fpA, fpB = prev, candidate
				break
			}
			seen[h] = candidate
		}
		if fpA == "" || fpB == "" {
			t.Fatal("failed to construct colliding 31-bit fingerprint pair")
		}

		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		encMetrics, err := protoenc.New(schema.MetricsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(Metrics): %v", err)
		}
		stMetrics, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_metrics"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encMetrics.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(Metrics): %v", err)
		}
		t.Cleanup(func() { _ = stMetrics.Close() })

		svc0 := generatedFrameworkServiceNames[0]
		mName := generatedMetricName(0)
		encodeMetric := func(fp string) []byte {
			b, encErr := encMetrics.Encode(transform.Row{
				"timestamp":              int64(generatedBaseUnixNano) / 1000,
				"time_unix_nano":         int64(generatedBaseUnixNano),
				"receive_time":           int64(generatedBaseUnixNano) / 1000,
				"receive_time_unix_nano": int64(generatedBaseUnixNano),
				"metric_name":            mName,
				"metric_type":            "HISTOGRAM",
				"flags":                  int64(0),
				"point_fingerprint":      fp,
				"service_name":           svc0,
			})
			if encErr != nil {
				t.Fatalf("Encode(%s): %v", fp, encErr)
			}
			return b
		}

		srv.BeginUniqueAckedPhase("otel_metrics")
		sub := NewSubmittedKeySet()
		sub.RecordMetricWithFingerprint(generatedBaseUnixNano, svc0, mName, "HISTOGRAM", fpA)

		if res, aErr := stMetrics.AppendRows(ctx, [][]byte{encodeMetric(fpB)}); aErr != nil {
			t.Fatalf("AppendRows(fpB): %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(fpB): %v", gErr)
		}
		want := ReconciliationResult{SubmittedRows: 1, MatchedRows: 0, MissingRows: 1, UnexpectedRows: 1}
		if rec := srv.ReconcileTablePhase("otel_metrics", sub); rec != want {
			t.Fatalf("metric colliding 31-bit fingerprint rec = %+v, want %+v", rec, want)
		}

		if res, aErr := stMetrics.AppendRows(ctx, [][]byte{encodeMetric(fpA)}); aErr != nil {
			t.Fatalf("AppendRows(fpA): %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(fpA): %v", gErr)
		}
		if snap := srv.TableStatsSnapshotForTable("otel_metrics"); snap.AckedRows != 2 || snap.UniqueAckedRows != 2 {
			t.Fatalf("snap after both colliding fingerprints = %+v, want AckedRows=2 UniqueAckedRows=2", snap)
		}
	})

	t.Run("ExactTagByteBudgetSaturation", func(t *testing.T) {
		if DefaultMaxExactTagBytes != 256<<20 {
			t.Fatalf("DefaultMaxExactTagBytes = %d, want %d", DefaultMaxExactTagBytes, 256<<20)
		}
		synthID := func(i int) string {
			sum := sha256.Sum256([]byte(fmt.Sprintf("budget-%d", i)))
			return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
		}
		// Each id1: string is 26 bytes -> 26 + 16 = 42 bytes budget per tag; 128 bytes fits 3 tags (126 <= 128) and rejects the 4th.
		const byteCap = 128

		srv := NewServer(t)
		srv.maxExactTagBytes = byteCap
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		var (
			cbMu     sync.Mutex
			cbTables []string
		)
		srv.SetOnUniqueAckedSaturated(func(tbl string) {
			cbMu.Lock()
			cbTables = append(cbTables, tbl)
			cbMu.Unlock()
		})

		client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		encLogs, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(Logs): %v", err)
		}
		stLogs, err := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream(Logs): %v", err)
		}
		t.Cleanup(func() { _ = stLogs.Close() })

		var rows [][]byte
		for i := range 4 {
			tNano := int64(generatedBaseUnixNano) + int64(i)*100_000
			b, encErr := encLogs.Encode(transform.Row{
				"timestamp":               tNano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          tNano,
				"observed_time_unix_nano": tNano + 1_000_000,
				"receive_time":            tNano / 1000,
				"receive_time_unix_nano":  tNano,
				"severity_number":         int64(9),
				"service_name":            "edge-ingress-gateway",
				"log_name":                "edge-ingress-gateway",
				"insert_id":               synthID(i),
			})
			if encErr != nil {
				t.Fatalf("Encode(%d): %v", i, encErr)
			}
			rows = append(rows, b)
		}

		srv.BeginUniqueAckedPhase("otel_logs")
		if res, aErr := stLogs.AppendRows(ctx, rows); aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult: %v", gErr)
		}

		cbMu.Lock()
		gotCB := slices.Clone(cbTables)
		cbMu.Unlock()
		wantQualifiedLogs := CanonicalTableKey("test-project", "otel", "otel_logs")
		if !slices.Equal(gotCB, []string{wantQualifiedLogs}) {
			t.Fatalf("saturation callback tables = %v, want [%s]", gotCB, wantQualifiedLogs)
		}
		snap := srv.TableStatsSnapshotForTable("otel_logs")
		if snap.AckedRows != 4 || snap.UniqueAckedRows != 3 || !snap.UniqueSaturated || snap.UniqueSaturatedLimit != byteCap || snap.UniqueSaturatedUnit != SaturationUnitTagBytes {
			t.Fatalf("snap = %+v, want AckedRows=4 UniqueAckedRows=3 UniqueSaturated=true UniqueSaturatedLimit=%d UniqueSaturatedUnit=%q",
				snap, byteCap, SaturationUnitTagBytes)
		}

		sub := NewSubmittedKeySet()
		sub.maxExactTagBytes = byteCap
		for i := range 4 {
			tNano := int64(generatedBaseUnixNano) + int64(i)*100_000
			sub.RecordLog(tNano, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, synthID(i), true)
		}
		if !sub.Saturated() || sub.saturatedLimit != byteCap || sub.saturatedUnit != SaturationUnitTagBytes || sub.Count() != 3 {
			t.Fatalf("sub = (count=%d sat=%v limit=%d unit=%q), want (3, true, %d, %q)",
				sub.Count(), sub.Saturated(), sub.saturatedLimit, sub.saturatedUnit, byteCap, SaturationUnitTagBytes)
		}
		rec := srv.ReconcileTablePhase("otel_logs", sub)
		if !rec.Saturated || rec.SaturatedLimit != byteCap || rec.SaturatedUnit != SaturationUnitTagBytes {
			t.Fatalf("rec = %+v, want Saturated=true SaturatedLimit=%d SaturatedUnit=%q", rec, byteCap, SaturationUnitTagBytes)
		}

		// Merge also enforces exact-tag byte budget without exceeding cap.
		w1 := NewSubmittedKeySet()
		w1.maxExactTagBytes = byteCap
		w2 := NewSubmittedKeySet()
		for i := range 2 {
			// seq 0, 1 in w1 and seq 12, 13 in w2 all match edge-ingress-gateway / sev=9 so they merge slot-by-slot in chunk 0.
			w1.RecordLog(int64(generatedBaseUnixNano)+int64(i)*100_000, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, synthID(10+i), true)
			w2.RecordLog(int64(generatedBaseUnixNano)+int64(i+12)*100_000, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, synthID(20+i), true)
		}
		w1.Merge(w2)
		if !w1.Saturated() || w1.saturatedLimit != byteCap || w1.saturatedUnit != SaturationUnitTagBytes || w1.Count() != 3 {
			t.Fatalf("merged tag budget = (count=%d sat=%v limit=%d unit=%q), want (3, true, %d, %q)",
				w1.Count(), w1.Saturated(), w1.saturatedLimit, w1.saturatedUnit, byteCap, SaturationUnitTagBytes)
		}

		// Same-slot multi-tag collisions also enforce exact-tag byte budget cleanly.
		collSub := NewSubmittedKeySet()
		collSub.maxExactTagBytes = byteCap
		baseNano := int64(generatedBaseUnixNano)
		for i := range 4 {
			collSub.RecordLog(baseNano, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, synthID(30+i), true)
		}
		if !collSub.Saturated() || collSub.saturatedLimit != byteCap || collSub.saturatedUnit != SaturationUnitTagBytes || collSub.Count() != 3 || collSub.multiTagExtraCount != 2 {
			t.Fatalf("colliding tag budget = (count=%d sat=%v limit=%d unit=%q extra=%d), want (3, true, %d, %q, 2)",
				collSub.Count(), collSub.Saturated(), collSub.saturatedLimit, collSub.saturatedUnit, collSub.multiTagExtraCount, byteCap, SaturationUnitTagBytes)
		}
	})
}

func TestServerLogOmittedInsertIDColumnCountsOccurrences(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	noInsertIDSchema := &storagepb.TableSchema{
		Fields: func() []*storagepb.TableFieldSchema {
			orig := schema.LogsTableSchema().GetFields()
			out := make([]*storagepb.TableFieldSchema, 0, len(orig)-1)
			for _, f := range orig {
				if f.GetName() == "insert_id" {
					continue
				}
				out = append(out, proto.Clone(f).(*storagepb.TableFieldSchema))
			}
			return out
		}(),
	}
	encNoInsertID, err := protoenc.New(noInsertIDSchema)
	if err != nil {
		t.Fatalf("protoenc.New(noInsertIDSchema): %v", err)
	}
	for _, f := range encNoInsertID.Descriptor().GetField() {
		if f.GetName() == "insert_id" {
			t.Fatal("expected writer descriptor to omit insert_id")
		}
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encNoInsertID.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	baseTS := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	row, err := encNoInsertID.Encode(transform.Row{
		"timestamp":               baseTS.UnixMicro(),
		"timestamp_source":        "event",
		"time_unix_nano":          baseTS.UnixNano(),
		"observed_time_unix_nano": baseTS.UnixNano() + 1000,
		"receive_time":            baseTS.UnixMicro(),
		"receive_time_unix_nano":  baseTS.UnixNano(),
		"severity_number":         int64(9),
		"service_name":            "omitted-id-svc",
		"log_name":                "omitted-id-svc",
	})
	if err != nil {
		t.Fatalf("Encode(omitted insert_id): %v", err)
	}

	srv.BeginUniqueAckedPhase("otel_logs")
	sub := NewSubmittedKeySet()
	sub.RecordLog(baseTS.UnixNano(), "omitted-id-svc", "", "", "", 9, "", false)
	sub.RecordLog(baseTS.UnixNano(), "omitted-id-svc", "", "", "", 9, "", false)

	if res, aErr := stLogs.AppendRows(ctx, [][]byte{row, row}); aErr != nil {
		t.Fatalf("AppendRows: %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult: %v", gErr)
	}

	snap := srv.TableStatsSnapshotForTable("otel_logs")
	if snap.AckedRows != 2 || snap.UniqueAckedRows != 2 || snap.NullIDRepeatRows != 1 || snap.NullIDRepeatBytes != int64(len(row)) {
		t.Fatalf("snap = %+v, want AckedRows=2 UniqueAckedRows=2 NullIDRepeatRows=1 NullIDRepeatBytes=%d", snap, len(row))
	}
	wantRec := ReconciliationResult{SubmittedRows: 2, MatchedRows: 2, MissingRows: 0, UnexpectedRows: 0}
	if rec := srv.ReconcileTablePhase("otel_logs", sub); rec != wantRec {
		t.Fatalf("reconcile omitted insert_id occurrences = %+v, want %+v", rec, wantRec)
	}

	// An extra occurrence of a submitted NULL-ID hash in the next phase must be
	// detected as ReplayedNullIDRows=1 (distinct from unsubmitted UnexpectedRows).
	srv.BeginUniqueAckedPhase("otel_logs")
	sub2 := NewSubmittedKeySet()
	sub2.RecordLog(baseTS.UnixNano(), "omitted-id-svc", "", "", "", 9, "", false)
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{row, row}); aErr != nil {
		t.Fatalf("AppendRows(phase2): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(phase2): %v", gErr)
	}
	wantRec2 := ReconciliationResult{SubmittedRows: 1, MatchedRows: 1, MissingRows: 0, UnexpectedRows: 0, ReplayedNullIDRows: 1, UnexplainedReplayRows: 1}
	if snap2, rec2 := srv.ReconcileAndSnapshotForTable("otel_logs", sub2); rec2 != wantRec2 || snap2.NullIDRepeatRows != 3 {
		t.Fatalf("phase2 extra omitted insert_id occurrence snap2=%+v rec2=%+v, want NullIDRepeatRows=3 rec2=%+v", snap2, rec2, wantRec2)
	}
}

func TestServerNullIDLogMapSaturationSetsSnapshotFiresCallbackAndReportsLimit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	encodeNullLog := func(seq int) ([]byte, int64) {
		tNano := time.Date(2026, 9, 2, 0, 0, seq, 0, time.UTC).UnixNano()
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1000,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"service_name":            "null-sat-svc",
			"log_name":                "null-sat-svc",
		})
		if encErr != nil {
			t.Fatalf("Encode(%d): %v", seq, encErr)
		}
		return b, tNano
	}

	t.Run("PhaseNullIDMapCapWithoutCustomRowCap", func(t *testing.T) {
		const nullMapLimit = 4
		srv := NewServer(t)
		srv.maxPhaseNullIDLogKeys = nullMapLimit
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		var (
			cbMu        sync.Mutex
			cbTables    []string
			cbSnapSatur bool
			cbSnapLimit int
		)
		srv.SetOnUniqueAckedSaturated(func(tbl string) {
			s := srv.TableStatsSnapshotForTable(tbl)
			cbMu.Lock()
			cbTables = append(cbTables, tbl)
			cbSnapSatur = s.UniqueSaturated
			cbSnapLimit = s.UniqueSaturatedLimit
			cbMu.Unlock()
		})

		client, cErr := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if cErr != nil {
			t.Fatalf("managedwriter.NewClient: %v", cErr)
		}
		t.Cleanup(func() { _ = client.Close() })

		stLogs, sErr := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
		)
		if sErr != nil {
			t.Fatalf("NewManagedStream(Logs): %v", sErr)
		}
		t.Cleanup(func() { _ = stLogs.Close() })

		srv.BeginUniqueAckedPhase("otel_logs")
		sub := NewSubmittedKeySet()
		var rows [][]byte
		for i := range 5 {
			raw, tNano := encodeNullLog(i)
			rows = append(rows, raw)
			sub.RecordLog(tNano, "null-sat-svc", "", "", "", 9, "", false)
		}
		if res, aErr := stLogs.AppendRows(ctx, rows); aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult: %v", gErr)
		}

		cbMu.Lock()
		gotTables := slices.Clone(cbTables)
		gotCBSat := cbSnapSatur
		gotCBLimit := cbSnapLimit
		cbMu.Unlock()
		wantQualifiedLogs := CanonicalTableKey("test-project", "otel", "otel_logs")
		if !slices.Equal(gotTables, []string{wantQualifiedLogs}) || !gotCBSat || gotCBLimit != nullMapLimit {
			t.Fatalf("callback = (tables=%v sat=%v limit=%d), want ([%s], true, %d)", gotTables, gotCBSat, gotCBLimit, wantQualifiedLogs, nullMapLimit)
		}

		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.AckedRows != 5 || snap.UniqueAckedRows != nullMapLimit || !snap.UniqueSaturated || snap.UniqueSaturatedLimit != nullMapLimit || snap.UniqueSaturatedUnit != SaturationUnitRows {
			t.Fatalf("snap = %+v, want AckedRows=5 UniqueAckedRows=%d UniqueSaturated=true UniqueSaturatedLimit=%d UniqueSaturatedUnit=%q",
				snap, nullMapLimit, nullMapLimit, SaturationUnitRows)
		}
		if !rec.Saturated || rec.SaturatedLimit != nullMapLimit || rec.SaturatedUnit != SaturationUnitRows {
			t.Fatalf("rec = %+v, want Saturated=true SaturatedLimit=%d SaturatedUnit=%q", rec, nullMapLimit, SaturationUnitRows)
		}
		if spanSnap := srv.TableStatsSnapshotForTable("otel_spans"); spanSnap.UniqueSaturated || spanSnap.UniqueSaturatedLimit != 0 || spanSnap.UniqueSaturatedUnit != "" {
			t.Fatalf("other table otel_spans unexpectedly saturated: %+v", spanSnap)
		}
	})

	t.Run("CustomMaxUniqueAckedRowsOnNullIDLogs", func(t *testing.T) {
		const rowLimit = 3
		srv := NewServer(t)
		srv.SetMaxUniqueAckedRows(rowLimit)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)

		var cbTables []string
		var cbMu sync.Mutex
		srv.SetOnUniqueAckedSaturated(func(tbl string) {
			cbMu.Lock()
			cbTables = append(cbTables, tbl)
			cbMu.Unlock()
		})

		client, cErr := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
		if cErr != nil {
			t.Fatalf("managedwriter.NewClient: %v", cErr)
		}
		t.Cleanup(func() { _ = client.Close() })

		stLogs, sErr := client.NewManagedStream(ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
		)
		if sErr != nil {
			t.Fatalf("NewManagedStream(Logs): %v", sErr)
		}
		t.Cleanup(func() { _ = stLogs.Close() })

		srv.BeginUniqueAckedPhase("otel_logs")
		sub := NewSubmittedKeySet()
		var rows [][]byte
		for i := range 4 {
			raw, tNano := encodeNullLog(100 + i)
			rows = append(rows, raw)
			sub.RecordLog(tNano, "null-sat-svc", "", "", "", 9, "", false)
		}
		if res, aErr := stLogs.AppendRows(ctx, rows); aErr != nil {
			t.Fatalf("AppendRows: %v", aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult: %v", gErr)
		}

		cbMu.Lock()
		gotTables := slices.Clone(cbTables)
		cbMu.Unlock()
		wantQualifiedLogs := CanonicalTableKey("test-project", "otel", "otel_logs")
		if !slices.Equal(gotTables, []string{wantQualifiedLogs}) {
			t.Fatalf("callback tables = %v, want [%s]", gotTables, wantQualifiedLogs)
		}
		snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
		if snap.UniqueAckedRows != rowLimit || !snap.UniqueSaturated || snap.UniqueSaturatedLimit != rowLimit || snap.UniqueSaturatedUnit != SaturationUnitRows {
			t.Fatalf("snap = %+v, want UniqueAckedRows=%d UniqueSaturated=true UniqueSaturatedLimit=%d UniqueSaturatedUnit=%q",
				snap, rowLimit, rowLimit, SaturationUnitRows)
		}
		if !rec.Saturated || rec.SaturatedLimit != rowLimit || rec.SaturatedUnit != SaturationUnitRows {
			t.Fatalf("rec = %+v, want Saturated=true SaturatedLimit=%d SaturatedUnit=%q", rec, rowLimit, SaturationUnitRows)
		}
	})

	t.Run("SubmittedKeySetNullIDMapSaturation", func(t *testing.T) {
		const subLimit = 3
		srv := NewServer(t)
		srv.SetDiscardRows(true)
		srv.SetTrackUniqueAcked(true)
		srv.BeginUniqueAckedPhase("otel_logs")

		sub := NewSubmittedKeySet()
		sub.maxNullIDLogKeys = subLimit
		for i := range 4 {
			_, tNano := encodeNullLog(200 + i)
			sub.RecordLog(tNano, "null-sat-svc", "", "", "", 9, "", false)
		}
		if !sub.Saturated() || sub.saturatedLimit != subLimit || sub.saturatedUnit != SaturationUnitRows {
			t.Fatalf("sub = (sat=%v limit=%d unit=%q), want (true, %d, %q)", sub.Saturated(), sub.saturatedLimit, sub.saturatedUnit, subLimit, SaturationUnitRows)
		}
		rec := srv.ReconcileTablePhase("otel_logs", sub)
		if !rec.Saturated || rec.SaturatedLimit != subLimit || rec.SaturatedUnit != SaturationUnitRows {
			t.Fatalf("rec = %+v, want Saturated=true SaturatedLimit=%d SaturatedUnit=%q", rec, subLimit, SaturationUnitRows)
		}
	})
}

func TestServerCollidingMultiTagSlotsScaleLinearly(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(slot uint64, variant int) string {
		sum := sha256.Sum256([]byte(fmt.Sprintf("linear-%d-%d", slot, variant)))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	const numSlots = 8192
	const batchSize = 512

	srv.BeginUniqueAckedPhase("otel_logs")
	sub := NewSubmittedKeySet()
	rows := make([][]byte, 0, numSlots*2)
	for seq := range uint64(numSlots) {
		treeID, step := seq/4, seq%4
		svc := generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))]
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		trID := canonicalTraceID(treeID)
		spID := canonicalSpanID(treeID, step)
		for v := range 2 {
			id := synthID(seq, v)
			sub.RecordLog(tNano, svc, svc, trID, spID, 9, id, true)
			b, encErr := encLogs.Encode(transform.Row{
				"timestamp":               tNano / 1000,
				"timestamp_source":        "event",
				"time_unix_nano":          tNano,
				"observed_time_unix_nano": tNano + 1_000_000,
				"receive_time":            tNano / 1000,
				"receive_time_unix_nano":  tNano,
				"severity_number":         int64(9),
				"service_name":            svc,
				"trace_id":                trID,
				"span_id":                 spID,
				"log_name":                svc,
				"insert_id":               id,
			})
			if encErr != nil {
				t.Fatalf("Encode(%d, %d): %v", seq, v, encErr)
			}
			rows = append(rows, b)
		}
	}

	start := time.Now()
	for i := 0; i < len(rows); i += batchSize {
		end := min(i+batchSize, len(rows))
		if res, aErr := stLogs.AppendRows(ctx, rows[i:end]); aErr != nil {
			t.Fatalf("AppendRows(%d:%d): %v", i, end, aErr)
		} else if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("GetResult(%d:%d): %v", i, end, gErr)
		}
	}
	elapsed := time.Since(start)
	t.Logf("8,192 paired colliding slots (16,384 rows) committed in %v", elapsed)

	if sub.Count() != numSlots*2 || sub.Saturated() || sub.multiTagExtraCount != numSlots {
		t.Fatalf("sub = (count=%d sat=%v extra=%d), want (%d, false, %d)",
			sub.Count(), sub.Saturated(), sub.multiTagExtraCount, numSlots*2, numSlots)
	}

	snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
	if snap.AckedRows != numSlots*2 || snap.UniqueAckedRows != numSlots*2 || snap.UniqueSaturated || snap.UniqueSaturatedLimit != 0 {
		t.Fatalf("snap = %+v, want AckedRows=%d UniqueAckedRows=%d UniqueSaturated=false UniqueSaturatedLimit=0",
			snap, numSlots*2, numSlots*2)
	}
	wantRec := ReconciliationResult{SubmittedRows: numSlots * 2, MatchedRows: numSlots * 2}
	if rec != wantRec {
		t.Fatalf("rec = %+v, want %+v", rec, wantRec)
	}

	logsTableKey := CanonicalTableKey("test-project", "otel", "otel_logs")
	srv.mu.Lock()
	globalExtra := srv.seenSeqMultiTagExtraCount
	tblExtra := srv.seenSeqMultiTagExtraCountByTable[logsTableKey]
	phaseExtra := srv.phaseSeqMultiTagExtraCountByTable[logsTableKey]
	srv.mu.Unlock()
	if globalExtra != numSlots || tblExtra != numSlots || phaseExtra != numSlots {
		t.Fatalf("extra counts = (global=%d, table=%d, phase=%d), want (%d, %d, %d)",
			globalExtra, tblExtra, phaseExtra, numSlots, numSlots, numSlots)
	}

	srv.BeginUniqueAckedPhase("otel_logs")
	srv.mu.Lock()
	afterPhaseGlobal := srv.seenSeqMultiTagExtraCount
	afterPhaseTbl := srv.seenSeqMultiTagExtraCountByTable[logsTableKey]
	afterPhasePhase := srv.phaseSeqMultiTagExtraCountByTable[logsTableKey]
	srv.mu.Unlock()
	if afterPhaseGlobal != numSlots || afterPhaseTbl != numSlots || afterPhasePhase != 0 {
		t.Fatalf("after BeginUniqueAckedPhase extra counts = (global=%d, table=%d, phase=%d), want (%d, %d, 0)",
			afterPhaseGlobal, afterPhaseTbl, afterPhasePhase, numSlots, numSlots)
	}

	srv.ResetRows()
	srv.mu.Lock()
	afterResetGlobal := srv.seenSeqMultiTagExtraCount
	afterResetTbl := srv.seenSeqMultiTagExtraCountByTable[logsTableKey]
	afterResetPhase := srv.phaseSeqMultiTagExtraCountByTable[logsTableKey]
	srv.mu.Unlock()
	if afterResetGlobal != 0 || afterResetTbl != 0 || afterResetPhase != 0 {
		t.Fatalf("after ResetRows extra counts = (global=%d, table=%d, phase=%d), want (0, 0, 0)",
			afterResetGlobal, afterResetTbl, afterResetPhase)
	}
}

func TestServerMaxTrackedGeneratedRowsForSignalAndSaturationUnits(t *testing.T) {
	t.Parallel()

	srv := NewServer(t)
	if got := srv.MaxTrackedGeneratedRowsForSignal("logs", true); got != 6391320 {
		t.Fatalf("MaxTrackedGeneratedRowsForSignal(\"logs\", true) = %d, want 6391320", got)
	}
	if got := srv.MaxTrackedGeneratedRowsForSignal("metrics", true); got != 3195660 {
		t.Fatalf("MaxTrackedGeneratedRowsForSignal(\"metrics\", true) = %d, want 3195660", got)
	}
	if got := srv.MaxTrackedGeneratedRowsForSignal("spans", false); got != 67108864 {
		t.Fatalf("MaxTrackedGeneratedRowsForSignal(\"spans\", false) = %d, want 67108864", got)
	}
	if got := srv.MaxTrackedGeneratedRowsForTagged(true); got != 6391320 {
		t.Fatalf("MaxTrackedGeneratedRowsForTagged(true) = %d, want 6391320", got)
	}
	if got := srv.MaxTrackedGeneratedRowsForTagged(false); got != 67108864 {
		t.Fatalf("MaxTrackedGeneratedRowsForTagged(false) = %d, want 67108864", got)
	}
	if got := srv.MaxTrackedSynthesizedLogRows(); got != 6391320 {
		t.Fatalf("MaxTrackedSynthesizedLogRows() = %d, want 6391320", got)
	}
	if got := srv.MaxTrackedGeneratedRows(); got != 67108864 {
		t.Fatalf("MaxTrackedGeneratedRows() = %d, want 67108864", got)
	}
	// Unknown signal tagged falls back conservatively to metric fingerprint size.
	if got := srv.MaxTrackedGeneratedRowsForSignal("unknown", true); got != 3195660 {
		t.Fatalf("MaxTrackedGeneratedRowsForSignal(\"unknown\", true) = %d, want 3195660", got)
	}

	// Custom row cap clamps both untagged and tagged signals.
	srv.SetMaxUniqueAckedRows(1000)
	for _, sig := range []string{"logs", "metrics"} {
		if got := srv.MaxTrackedGeneratedRowsForSignal(sig, true); got != 1000 {
			t.Fatalf("custom cap MaxTrackedGeneratedRowsForSignal(%q, true) = %d, want 1000", sig, got)
		}
	}
	if got := srv.MaxTrackedGeneratedRowsForSignal("spans", false); got != 1000 {
		t.Fatalf("custom cap MaxTrackedGeneratedRowsForSignal(\"spans\", false) = %d, want 1000", got)
	}

	// Smaller exact-tag byte budget further clamps tagged signals without changing untagged spans.
	srv.maxExactTagBytes = 420 // fits 10 log tags or 5 metric tags
	if got := srv.MaxTrackedGeneratedRowsForSignal("logs", true); got != 10 {
		t.Fatalf("byte-clamped MaxTrackedGeneratedRowsForSignal(\"logs\", true) = %d, want 10", got)
	}
	if got := srv.MaxTrackedGeneratedRowsForSignal("metrics", true); got != 5 {
		t.Fatalf("byte-clamped MaxTrackedGeneratedRowsForSignal(\"metrics\", true) = %d, want 5", got)
	}
	if got := srv.MaxTrackedGeneratedRowsForSignal("spans", false); got != 1000 {
		t.Fatalf("byte-clamped untagged MaxTrackedGeneratedRowsForSignal(\"spans\", false) = %d, want 1000", got)
	}

	// Cross-unit combination preserves matching (limit, unit) and never mixes row vs byte limits.
	lim, unit := preferSaturationCap(128, SaturationUnitTagBytes, 2_000_000, SaturationUnitRows)
	if lim != 2_000_000 || unit != SaturationUnitRows {
		t.Fatalf("preferSaturationCap(bytes, rows) = (%d, %q), want (2000000, %q)", lim, unit, SaturationUnitRows)
	}
	lim, unit = preferSaturationCap(2_000_000, SaturationUnitRows, 128, SaturationUnitTagBytes)
	if lim != 2_000_000 || unit != SaturationUnitRows {
		t.Fatalf("preferSaturationCap(rows, bytes) = (%d, %q), want (2000000, %q)", lim, unit, SaturationUnitRows)
	}
	lim, unit = preferSaturationCap(268_435_456, SaturationUnitTagBytes, 128, SaturationUnitTagBytes)
	if lim != 128 || unit != SaturationUnitTagBytes {
		t.Fatalf("preferSaturationCap(bytes, smaller bytes) = (%d, %q), want (128, %q)", lim, unit, SaturationUnitTagBytes)
	}

	// End-to-end mixed saturation in ReconcileTablePhase: submitted hits byte cap (128 tag bytes)
	// while server hits row cap (50 unique rows) -> ReconcileTablePhase must keep (50, "unique rows")
	// and never pair 128 with "unique rows" or 50 with "tag bytes".
	srvMix := NewServer(t)
	srvMix.SetMaxUniqueAckedRows(50)
	srvMix.SetDiscardRows(true)
	srvMix.SetTrackUniqueAcked(true)
	srvMix.BeginUniqueAckedPhase("otel_logs")
	srvMix.mu.Lock()
	srvMix.markPhaseSaturatedLocked("otel_logs", 50, SaturationUnitRows)
	srvMix.mu.Unlock()
	subByte := NewSubmittedKeySet()
	subByte.maxExactTagBytes = 128
	for i := range 4 {
		sum := sha256.Sum256([]byte(fmt.Sprintf("mix-%d", i)))
		id := schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
		tNano := int64(generatedBaseUnixNano) + int64(i)*100_000
		subByte.RecordLog(tNano, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, id, true)
	}
	recMix := srvMix.ReconcileTablePhase("otel_logs", subByte)
	if !recMix.Saturated || recMix.SaturatedLimit != 50 || recMix.SaturatedUnit != SaturationUnitRows {
		t.Fatalf("mixed saturation rec = %+v, want Saturated=true SaturatedLimit=50 SaturatedUnit=%q", recMix, SaturationUnitRows)
	}

	// Unsaturated snapshot & reconciliation carry zero limit and empty unit.
	srvClean := NewServer(t)
	srvClean.SetDiscardRows(true)
	srvClean.SetTrackUniqueAcked(true)
	srvClean.BeginUniqueAckedPhase("otel_logs")
	snapClean, recClean := srvClean.ReconcileAndSnapshotForTable("otel_logs", NewSubmittedKeySet())
	if snapClean.UniqueSaturated || snapClean.UniqueSaturatedLimit != 0 || snapClean.UniqueSaturatedUnit != "" {
		t.Fatalf("clean snap = %+v, want empty saturation fields", snapClean)
	}
	if recClean.Saturated || recClean.SaturatedLimit != 0 || recClean.SaturatedUnit != "" {
		t.Fatalf("clean rec = %+v, want empty saturation fields", recClean)
	}
}

func TestServerNullIDLogFirstSeenVsReplayedReconciliation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	baseTS := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	mkNullLog := func(offset, recvDelta time.Duration) []byte {
		t.Helper()
		tNano := baseTS.Add(offset).UnixNano()
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "observed",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 1000,
			"receive_time":            (tNano + int64(recvDelta)) / 1000,
			"receive_time_unix_nano":  tNano + int64(recvDelta),
			"severity_number":         int64(9),
			"service_name":            "null-replay-svc",
			"log_name":                "null-replay-svc",
		})
		if encErr != nil {
			t.Fatalf("Encode null log: %v", encErr)
		}
		return b
	}

	// Warmup commits w0, a warmup replay of w0, and w1.
	w0 := mkNullLog(0, time.Millisecond)
	w0Replay := mkNullLog(0, 7*time.Millisecond)
	w1 := mkNullLog(time.Second, time.Millisecond)
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{w0, w0Replay, w1}); aErr != nil {
		t.Fatalf("AppendRows(warmup): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(warmup): %v", gErr)
	}
	snapWarm := srv.TableStatsSnapshotForTable("otel_logs")
	if snapWarm.AckedRows != 3 || snapWarm.UniqueAckedRows != 3 || snapWarm.NullIDRepeatRows != 1 || snapWarm.NullIDRepeatBytes != int64(len(w0Replay)) {
		t.Fatalf("snapWarm = %+v, want AckedRows=3 UniqueAckedRows=3 NullIDRepeatRows=1 NullIDRepeatBytes=%d", snapWarm, len(w0Replay))
	}
	if globalWarm := srv.TableStatsSnapshotForTable(""); globalWarm.NullIDRepeatRows != 1 || globalWarm.NullIDRepeatBytes != int64(len(w0Replay)) {
		t.Fatalf("globalWarm = %+v, want NullIDRepeatRows=1 NullIDRepeatBytes=%d", globalWarm, len(w0Replay))
	}

	// BeginUniqueAckedPhase clears per-phase maps while preserving cumulative seen NULL-ID hashes.
	// Phase submits p0 once, and receives: p0, p0Replay (submitted replay -> ReplayedNullIDRows=1),
	// w1Replay (warmup replay -> UnexpectedRows + NullIDRepeatRows across phase boundary),
	// and unsubNew (unsubmitted new hash -> UnexpectedRows, NOT NullIDRepeatRows).
	srv.BeginUniqueAckedPhase("otel_logs")
	sub := NewSubmittedKeySet()
	p0Offset := 10 * time.Second
	sub.RecordLog(baseTS.Add(p0Offset).UnixNano(), "null-replay-svc", "", "", "", 9, "", false)

	p0 := mkNullLog(p0Offset, time.Millisecond)
	p0Replay := mkNullLog(p0Offset, 9*time.Millisecond)
	w1Replay := mkNullLog(time.Second, 11*time.Millisecond)
	unsubNew := mkNullLog(11*time.Second, time.Millisecond)
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{p0, p0Replay, w1Replay, unsubNew}); aErr != nil {
		t.Fatalf("AppendRows(phase): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(phase): %v", gErr)
	}

	wantRepeatBytes := int64(len(w0Replay) + len(p0Replay) + len(w1Replay))
	snapPhase, recPhase := srv.ReconcileAndSnapshotForTable("otel_logs", sub)
	if snapPhase.AckedRows != 7 || snapPhase.UniqueAckedRows != 7 || snapPhase.NullIDRepeatRows != 3 || snapPhase.NullIDRepeatBytes != wantRepeatBytes {
		t.Fatalf("snapPhase = %+v, want AckedRows=7 UniqueAckedRows=7 NullIDRepeatRows=3 NullIDRepeatBytes=%d", snapPhase, wantRepeatBytes)
	}
	if gotDistinct := snapPhase.UniqueAckedRows - snapPhase.NullIDRepeatRows; gotDistinct != 4 {
		t.Fatalf("distinct first-seen NULL-ID rows = %d, want 4", gotDistinct)
	}
	wantRec := ReconciliationResult{
		SubmittedRows:         1,
		MatchedRows:           1,
		MissingRows:           0,
		UnexpectedRows:        2, // w1Replay + unsubNew (unsubmitted hashes only)
		ReplayedNullIDRows:    1, // extra occurrence of submitted p0
		UnexplainedReplayRows: 1, // uncredited extra occurrence of submitted p0
	}
	if recPhase != wantRec {
		t.Fatalf("recPhase = %+v, want %+v", recPhase, wantRec)
	}
	if globalPhase := srv.TableStatsSnapshotForTable(""); globalPhase.NullIDRepeatRows != 3 || globalPhase.NullIDRepeatBytes != wantRepeatBytes {
		t.Fatalf("globalPhase = %+v, want NullIDRepeatRows=3 NullIDRepeatBytes=%d", globalPhase, wantRepeatBytes)
	}

	// ResetRows clears NullIDRepeatRows/Bytes and cumulative seen NULL-ID hashes.
	srv.ResetRows()
	if snapAfterReset := srv.TableStatsSnapshotForTable("otel_logs"); snapAfterReset.UniqueAckedRows != 0 || snapAfterReset.NullIDRepeatRows != 0 || snapAfterReset.NullIDRepeatBytes != 0 {
		t.Fatalf("snapAfterReset = %+v, want zeroed counters", snapAfterReset)
	}
	if globalAfterReset := srv.TableStatsSnapshotForTable(""); globalAfterReset.UniqueAckedRows != 0 || globalAfterReset.NullIDRepeatRows != 0 || globalAfterReset.NullIDRepeatBytes != 0 {
		t.Fatalf("globalAfterReset = %+v, want zeroed counters", globalAfterReset)
	}
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{w0}); aErr != nil {
		t.Fatalf("AppendRows(post-reset): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(post-reset): %v", gErr)
	}
	if snapPostReset := srv.TableStatsSnapshotForTable("otel_logs"); snapPostReset.UniqueAckedRows != 1 || snapPostReset.NullIDRepeatRows != 0 || snapPostReset.NullIDRepeatBytes != 0 {
		t.Fatalf("w0 after ResetRows should be first-seen, got %+v", snapPostReset)
	}

	// Toggling SetTrackUniqueAcked(false) -> SetTrackUniqueAcked(true) also resets seen state.
	srv.SetTrackUniqueAcked(false)
	srv.SetTrackUniqueAcked(true)
	if snapAfterToggle := srv.TableStatsSnapshotForTable("otel_logs"); snapAfterToggle.UniqueAckedRows != 0 || snapAfterToggle.NullIDRepeatRows != 0 || snapAfterToggle.NullIDRepeatBytes != 0 {
		t.Fatalf("snapAfterToggle = %+v, want zeroed counters", snapAfterToggle)
	}
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{w0}); aErr != nil {
		t.Fatalf("AppendRows(post-toggle): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(post-toggle): %v", gErr)
	}
	if snapPostToggle := srv.TableStatsSnapshotForTable("otel_logs"); snapPostToggle.UniqueAckedRows != 1 || snapPostToggle.NullIDRepeatRows != 0 || snapPostToggle.NullIDRepeatBytes != 0 {
		t.Fatalf("w0 after SetTrackUniqueAcked toggle should be first-seen, got %+v", snapPostToggle)
	}
}

func TestServerMaxTrackedNullIDLogRows(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)

	if got := srv.MaxTrackedNullIDLogRows(); got != DefaultMaxUniqueAckedRows {
		t.Fatalf("default MaxTrackedNullIDLogRows() = %d, want %d", got, DefaultMaxUniqueAckedRows)
	}

	srv.SetMaxUniqueAckedRows(1234)
	if got := srv.MaxTrackedNullIDLogRows(); got != 1234 {
		t.Fatalf("custom small MaxTrackedNullIDLogRows() = %d, want 1234", got)
	}

	srv.SetMaxUniqueAckedRows(DefaultMaxUniqueAckedRows + 5000)
	if got := srv.MaxTrackedNullIDLogRows(); got != DefaultMaxUniqueAckedRows {
		t.Fatalf("above-default MaxTrackedNullIDLogRows() = %d, want %d", got, DefaultMaxUniqueAckedRows)
	}

	srv.SetMaxUniqueAckedRows(0)
	if got := srv.MaxTrackedNullIDLogRows(); got != DefaultMaxUniqueAckedRows {
		t.Fatalf("reset MaxTrackedNullIDLogRows() = %d, want %d", got, DefaultMaxUniqueAckedRows)
	}
}

func TestServerPhaseReconciliationFlagsCrossPhaseReplayAsUnexpected(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	synthID := func(tag string) string {
		sum := sha256.Sum256([]byte(tag))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
	}
	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	client, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	encLogs, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	stLogs, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_logs"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encLogs.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Logs): %v", err)
	}
	t.Cleanup(func() { _ = stLogs.Close() })

	encSpans, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Spans): %v", err)
	}
	stSpans, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_spans"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encSpans.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Spans): %v", err)
	}
	t.Cleanup(func() { _ = stSpans.Close() })

	encMetrics, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Metrics): %v", err)
	}
	stMetrics, err := client.NewManagedStream(ctx,
		managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/otel_metrics"),
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithSchemaDescriptor(encMetrics.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream(Metrics): %v", err)
	}
	t.Cleanup(func() { _ = stMetrics.Close() })

	mkTier1Log := func(seq uint64, tag string) []byte {
		t.Helper()
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		b, encErr := encLogs.Encode(transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 100,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(9),
			"log_name":                "default",
			"insert_id":               synthID(tag),
		})
		if encErr != nil {
			t.Fatalf("Encode Tier-1 log: %v", encErr)
		}
		return b
	}
	mkCustomLog := func(tNano int64, insertID, body string) []byte {
		t.Helper()
		row := transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "observed",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano + 200,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"severity_number":         int64(17),
			"service_name":            "custom-svc",
			"log_name":                "custom-svc",
			"body":                    fmt.Sprintf("%q", body),
		}
		if insertID != "" {
			row["insert_id"] = insertID
		}
		b, encErr := encLogs.Encode(row)
		if encErr != nil {
			t.Fatalf("Encode custom log: %v", encErr)
		}
		return b
	}
	mkSpan := func(seq uint64) []byte {
		t.Helper()
		treeID, step := seq/4, seq%4
		stNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		endNano := stNano + int64(25*time.Millisecond)
		b, encErr := encSpans.Encode(transform.Row{
			"start_time":             stNano / 1000,
			"start_time_unix_nano":   stNano,
			"end_time":               endNano / 1000,
			"end_time_unix_nano":     endNano,
			"receive_time":           stNano / 1000,
			"receive_time_unix_nano": stNano,
			"duration_nano":          int64(25 * time.Millisecond),
			"trace_id":               canonicalTraceID(treeID),
			"span_id":                canonicalSpanID(treeID, step),
			"name":                   generatedSpanName(treeID, step),
			"kind":                   int64(2),
			"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
		})
		if encErr != nil {
			t.Fatalf("Encode span: %v", encErr)
		}
		return b
	}
	mkMetric := func(seq uint64) []byte {
		t.Helper()
		treeID, step := seq/4, seq%4
		tNano := int64(generatedBaseUnixNano) + int64(seq)*100_000
		b, encErr := encMetrics.Encode(transform.Row{
			"timestamp":              tNano / 1000,
			"time_unix_nano":         tNano,
			"receive_time":           tNano / 1000,
			"receive_time_unix_nano": tNano,
			"metric_name":            generatedMetricName(step),
			"metric_type":            "HISTOGRAM",
			"flags":                  int64(0),
			"point_fingerprint":      fmt.Sprintf("fp:%d", seq),
			"service_name":           generatedFrameworkServiceNames[treeID%uint64(len(generatedFrameworkServiceNames))],
		})
		if encErr != nil {
			t.Fatalf("Encode metric: %v", encErr)
		}
		return b
	}

	// Warmup phase delivers Tier-1 (log/span/metric), Tier-2 custom insert_id log, and NULL-insert_id log.
	warmupCustomNano := time.Date(2026, 9, 2, 1, 0, 0, 0, time.UTC).UnixNano()
	warmupNullNano := time.Date(2026, 9, 2, 1, 0, 1, 0, time.UTC).UnixNano()
	warmupTier1Log := mkTier1Log(0, "warmup-t1")
	warmupTier2Log := mkCustomLog(warmupCustomNano, "cid-warmup", "warmup-tier2")
	warmupNullLog := mkCustomLog(warmupNullNano, "", "warmup-null")
	warmupSpan := mkSpan(0)
	warmupMetric := mkMetric(0)

	for _, step := range []struct {
		name string
		st   *managedwriter.ManagedStream
		rows [][]byte
	}{
		{"logs", stLogs, [][]byte{warmupTier1Log, warmupTier2Log, warmupNullLog}},
		{"spans", stSpans, [][]byte{warmupSpan}},
		{"metrics", stMetrics, [][]byte{warmupMetric}},
	} {
		res, aErr := step.st.AppendRows(ctx, step.rows)
		if aErr != nil {
			t.Fatalf("warmup AppendRows(%s): %v", step.name, aErr)
		}
		if _, gErr := res.GetResult(ctx); gErr != nil {
			t.Fatalf("warmup GetResult(%s): %v", step.name, gErr)
		}
	}

	// Start steady phase: submit distinct steady rows (plus a same-phase retry of steady rows),
	// while ALSO replaying one warmup row per category alongside all steady rows.
	srv.BeginUniqueAckedPhase("")
	steadyCustomNano := time.Date(2026, 9, 2, 2, 0, 0, 0, time.UTC).UnixNano()
	steadyNullNano := time.Date(2026, 9, 2, 2, 0, 1, 0, time.UTC).UnixNano()

	subLogs := NewSubmittedKeySet()
	subLogs.RecordLog(int64(generatedBaseUnixNano)+100_000, "", "default", "", "", 9, "", true)
	subLogs.RecordLog(steadyCustomNano, "custom-svc", "custom-svc", "", "", 17, "cid-steady", false)
	subLogs.RecordLog(steadyNullNano, "custom-svc", "custom-svc", "", "", 17, "", false)

	subSpans := NewSubmittedKeySet()
	subSpans.RecordSpan(int64(generatedBaseUnixNano)+100_000, generatedFrameworkServiceNames[0], canonicalTraceID(0), canonicalSpanID(0, 1), generatedSpanName(0, 1))

	subMetrics := NewSubmittedKeySet()
	subMetrics.RecordMetric(int64(generatedBaseUnixNano)+100_000, generatedFrameworkServiceNames[0], generatedMetricName(1), "HISTOGRAM")

	steadyTier1Log := mkTier1Log(1, "steady-t1")
	steadyTier2Log := mkCustomLog(steadyCustomNano, "cid-steady", "steady-tier2")
	steadyNullLog := mkCustomLog(steadyNullNano, "", "steady-null")
	steadySpan := mkSpan(1)
	steadyMetric := mkMetric(1)

	// Include same-phase duplicate of steadyTier1Log and steadyTier2Log (must NOT double count
	// or create UnexpectedRows), PLUS cross-phase replays from warmup (MUST surface as UnexpectedRows).
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{
		steadyTier1Log,
		steadyTier1Log,
		steadyTier2Log,
		steadyTier2Log,
		steadyNullLog,
		warmupTier1Log,
		warmupTier2Log,
		warmupNullLog,
	}); aErr != nil {
		t.Fatalf("steady AppendRows(logs): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("steady GetResult(logs): %v", gErr)
	}
	if res, aErr := stSpans.AppendRows(ctx, [][]byte{steadySpan, warmupSpan}); aErr != nil {
		t.Fatalf("steady AppendRows(spans): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("steady GetResult(spans): %v", gErr)
	}
	if res, aErr := stMetrics.AppendRows(ctx, [][]byte{steadyMetric, warmupMetric}); aErr != nil {
		t.Fatalf("steady AppendRows(metrics): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("steady GetResult(metrics): %v", gErr)
	}

	snapLogs, recLogs := srv.ReconcileAndSnapshotForTable("otel_logs", subLogs)
	if snapLogs.UniqueAckedRows != 7 {
		t.Fatalf("snapLogs.UniqueAckedRows = %d, want 7 (3 warmup + 3 steady + 1 steady null repeat)", snapLogs.UniqueAckedRows)
	}
	wantLogsRec := ReconciliationResult{
		SubmittedRows:         3,
		MatchedRows:           3,
		MissingRows:           0,
		UnexpectedRows:        3, // warmupTier1Log + warmupTier2Log + warmupNullLog
		UnexplainedReplayRows: 4, // 2 same-phase duplicates + warmupTier1Log + warmupTier2Log
	}
	if recLogs != wantLogsRec {
		t.Fatalf("logs phase rec = %+v, want %+v", recLogs, wantLogsRec)
	}

	_, recSpans := srv.ReconcileAndSnapshotForTable("otel_spans", subSpans)
	wantSpansRec := ReconciliationResult{SubmittedRows: 1, MatchedRows: 1, MissingRows: 0, UnexpectedRows: 1, UnexplainedReplayRows: 1}
	if recSpans != wantSpansRec {
		t.Fatalf("spans phase rec = %+v, want %+v", recSpans, wantSpansRec)
	}

	_, recMetrics := srv.ReconcileAndSnapshotForTable("otel_metrics", subMetrics)
	wantMetricsRec := ReconciliationResult{SubmittedRows: 1, MatchedRows: 1, MissingRows: 0, UnexpectedRows: 1, UnexplainedReplayRows: 1}
	if recMetrics != wantMetricsRec {
		t.Fatalf("metrics phase rec = %+v, want %+v", recMetrics, wantMetricsRec)
	}
}

func TestServerWarmupPlus50usTimestampsTrackInTier1(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	// 1. Unit checks for generatedSeqTimeNano, decodeGeneratedTimeSeq, anti-aliasing, and overflow guards.
	if got, ok := generatedSeqTimeNano(0); !ok || got != generatedBaseUnixNano {
		t.Fatalf("generatedSeqTimeNano(0) = (%d, %v), want (%d, true)", got, ok, generatedBaseUnixNano)
	}
	wantWarmup0 := generatedBaseUnixNano + WarmupTimeSubstepNano
	if got, ok := generatedSeqTimeNano(WarmupSeqOffset); !ok || got != wantWarmup0 {
		t.Fatalf("generatedSeqTimeNano(WarmupSeqOffset) = (%d, %v), want (%d, true)", got, ok, wantWarmup0)
	}
	wantWarmup5 := generatedBaseUnixNano + 5*generatedSeqStepNano + WarmupTimeSubstepNano
	if got, ok := generatedSeqTimeNano(WarmupSeqOffset + 5); !ok || got != wantWarmup5 {
		t.Fatalf("generatedSeqTimeNano(WarmupSeqOffset+5) = (%d, %v), want (%d, true)", got, ok, wantWarmup5)
	}
	if seq, ok := decodeGeneratedTimeSeq(wantWarmup0); !ok || seq != WarmupSeqOffset {
		t.Fatalf("decodeGeneratedTimeSeq(wantWarmup0) = (%d, %v), want (%d, true)", seq, ok, WarmupSeqOffset)
	}
	if seq, ok := decodeGeneratedTimeSeq(wantWarmup5); !ok || seq != WarmupSeqOffset+5 {
		t.Fatalf("decodeGeneratedTimeSeq(wantWarmup5) = (%d, %v), want (%d, true)", seq, ok, WarmupSeqOffset+5)
	}
	// Old +77h46m timestamp (rem == 0, localSeq == WarmupSeqOffset) must NOT alias into Tier-1 warmup.
	oldWarmup77h := generatedBaseUnixNano + int64(WarmupSeqOffset)*generatedSeqStepNano
	if seq, ok := decodeGeneratedTimeSeq(oldWarmup77h); ok {
		t.Fatalf("decodeGeneratedTimeSeq(old +77h) = (%d, true), want (0, false)", seq)
	}
	// Off-grid remainder (e.g. +25us) or pre-base timestamp must be rejected cleanly.
	if seq, ok := decodeGeneratedTimeSeq(generatedBaseUnixNano + 25_000); ok {
		t.Fatalf("decodeGeneratedTimeSeq(+25us) = (%d, true), want (0, false)", seq)
	}
	if seq, ok := decodeGeneratedTimeSeq(generatedBaseUnixNano - 1); ok {
		t.Fatalf("decodeGeneratedTimeSeq(base-1) = (%d, true), want (0, false)", seq)
	}
	// Overflow bounds fail cleanly without int64 wraparound.
	if _, ok := generatedSeqTimeNano(math.MaxUint64); ok {
		t.Fatal("generatedSeqTimeNano(MaxUint64) = true, want false")
	}
	if _, ok := generatedSeqTimeNano(WarmupSeqOffset + uint64(1)<<60); ok {
		t.Fatal("generatedSeqTimeNano(WarmupSeqOffset + 1<<60) = true, want false")
	}

	// 2. End-to-end Tier-1 reconciliation across spans, trace/access edge+id1 logs, and fp1 metrics
	// with zero Tier-2 spill, plus cross-phase separation from steady seq=0 at +0us.
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Logs): %v", err)
	}
	metricEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(Metrics): %v", err)
	}

	srv := NewServer(t)
	srv.SetDiscardRows(true)
	srv.SetTrackUniqueAcked(true)

	cli, err := managedwriter.NewClient(ctx, "test-project", srv.WriteClientOptions()...)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	openStream := func(table string, desc *descriptorpb.DescriptorProto) *managedwriter.ManagedStream {
		t.Helper()
		ms, mErr := cli.NewManagedStream(
			ctx,
			managedwriter.WithDestinationTable("projects/test-project/datasets/otel/tables/"+table),
			managedwriter.WithType(managedwriter.DefaultStream),
			managedwriter.WithSchemaDescriptor(desc),
		)
		if mErr != nil {
			t.Fatalf("NewManagedStream(%s): %v", table, mErr)
		}
		t.Cleanup(func() { _ = ms.Close() })
		return ms
	}
	stSpans := openStream("otel_spans", spanEnc.Descriptor())
	stLogs := openStream("otel_logs", logEnc.Descriptor())
	stMetrics := openStream("otel_metrics", metricEnc.Descriptor())

	const (
		warmupLocalSeq uint64 = 5
		warmupSeq             = WarmupSeqOffset + warmupLocalSeq
	)
	warmupTree, warmupStep := warmupSeq/4, warmupSeq%4
	warmupNano, ok := generatedSeqTimeNano(warmupSeq)
	if !ok {
		t.Fatalf("generatedSeqTimeNano(%d) failed", warmupSeq)
	}
	warmupSvc := generatedFrameworkServiceNames[warmupTree%uint64(len(generatedFrameworkServiceNames))]

	// Also verify seq=WarmupSeqOffset (localSeq=0 at +50us) across access logs + trace logs.
	warmupNano0, ok := generatedSeqTimeNano(WarmupSeqOffset)
	if !ok {
		t.Fatal("generatedSeqTimeNano(WarmupSeqOffset) failed")
	}
	edge0 := fmt.Sprintf("edge-%016x", WarmupSeqOffset)
	canonicalTraceID := func(treeID uint64) string {
		lo := treeID + 1
		hi := uint64(0x0102030405060708) ^ lo
		return fmt.Sprintf("%016x%016x", hi, lo)
	}
	canonicalSpanID := func(treeID, step uint64) string {
		return fmt.Sprintf("%016x", ((treeID+1)<<4)|(step&0x0f))
	}
	synthID := func(suffix string) string {
		h := sha256.Sum256([]byte(suffix))
		return schema.InsertIDPrefixV1 + base64.RawURLEncoding.EncodeToString(h[:])[:22]
	}
	fpWarmup := func(suffix string) string {
		h := sha256.Sum256([]byte(suffix))
		return fmt.Sprintf("fp1:%016x%016x", binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16]))
	}

	encSpan := func(seq uint64, stNano int64) []byte {
		t.Helper()
		tr, st := seq/4, seq%4
		endNano := stNano + int64(25*time.Millisecond)
		b, encErr := spanEnc.Encode(transform.Row{
			"start_time":             stNano / 1000,
			"start_time_unix_nano":   stNano,
			"end_time":               endNano / 1000,
			"end_time_unix_nano":     endNano,
			"receive_time":           stNano / 1000,
			"receive_time_unix_nano": stNano,
			"duration_nano":          int64(25 * time.Millisecond),
			"trace_id":               canonicalTraceID(tr),
			"span_id":                canonicalSpanID(tr, st),
			"name":                   generatedSpanName(tr, st),
			"kind":                   int64(2),
			"service_name":           generatedFrameworkServiceNames[tr%uint64(len(generatedFrameworkServiceNames))],
		})
		if encErr != nil {
			t.Fatalf("Encode span: %v", encErr)
		}
		return b
	}
	encLog := func(tNano int64, svc, logName, trHex, spHex, insID string) []byte {
		t.Helper()
		row := transform.Row{
			"timestamp":               tNano / 1000,
			"timestamp_source":        "event",
			"time_unix_nano":          tNano,
			"observed_time_unix_nano": tNano,
			"receive_time":            tNano / 1000,
			"receive_time_unix_nano":  tNano,
			"log_name":                logName,
			"severity_number":         int64(9),
			"insert_id":               insID,
		}
		if svc != "" {
			row["service_name"] = svc
		}
		if trHex != "" {
			row["trace_id"] = trHex
		}
		if spHex != "" {
			row["span_id"] = spHex
		}
		b, encErr := logEnc.Encode(row)
		if encErr != nil {
			t.Fatalf("Encode log: %v", encErr)
		}
		return b
	}
	encMetric := func(seq uint64, tNano int64, fp string) []byte {
		t.Helper()
		tr, st := seq/4, seq%4
		b, encErr := metricEnc.Encode(transform.Row{
			"timestamp":              tNano / 1000,
			"time_unix_nano":         tNano,
			"receive_time":           tNano / 1000,
			"receive_time_unix_nano": tNano,
			"metric_name":            generatedMetricName(st),
			"metric_type":            "HISTOGRAM",
			"flags":                  int64(0),
			"point_fingerprint":      fp,
			"service_name":           generatedFrameworkServiceNames[tr%uint64(len(generatedFrameworkServiceNames))],
		})
		if encErr != nil {
			t.Fatalf("Encode metric: %v", encErr)
		}
		return b
	}

	// Warmup phase at seq >= WarmupSeqOffset (+50us).
	srv.BeginUniqueAckedPhase("")
	subWarmSpans := NewSubmittedKeySet()
	subWarmSpans.RecordSpan(warmupNano, warmupSvc, canonicalTraceID(warmupTree), canonicalSpanID(warmupTree, warmupStep), generatedSpanName(warmupTree, warmupStep))

	idTraceSynth := synthID("warmup-trace-id1")
	idAccessSynth := synthID("warmup-access-id1")
	edgeTrace := fmt.Sprintf("edge-%016x", warmupSeq)
	subWarmLogs := NewSubmittedKeySet()
	subWarmLogs.RecordLog(warmupNano, warmupSvc, warmupSvc, canonicalTraceID(warmupTree), canonicalSpanID(warmupTree, warmupStep), 9, edgeTrace, false)
	subWarmLogs.RecordLog(warmupNano, warmupSvc, warmupSvc, canonicalTraceID(warmupTree), canonicalSpanID(warmupTree, warmupStep), 9, idTraceSynth, true)
	subWarmLogs.RecordLog(warmupNano0, "edge-ingress-gateway", "edge-ingress-gateway", "", "", 9, edge0, false)
	subWarmLogs.RecordLog(warmupNano0, "", "", "", "", 9, idAccessSynth, true)

	fp1Metric := fpWarmup("warmup-metric-5")
	subWarmMetrics := NewSubmittedKeySet()
	subWarmMetrics.RecordMetricWithFingerprint(warmupNano, warmupSvc, generatedMetricName(warmupStep), "HISTOGRAM", fp1Metric)

	// Confirm SubmittedKeySet tracked all rows strictly in Tier 1 (0 Tier-2 digests).
	if len(subWarmSpans.tier2) != 0 || len(subWarmLogs.tier2) != 0 || len(subWarmMetrics.tier2) != 0 {
		t.Fatalf("warmup SubmittedKeySet spilled to Tier 2: spans=%d logs=%d metrics=%d",
			len(subWarmSpans.tier2), len(subWarmLogs.tier2), len(subWarmMetrics.tier2))
	}

	if res, aErr := stSpans.AppendRows(ctx, [][]byte{encSpan(warmupSeq, warmupNano)}); aErr != nil {
		t.Fatalf("AppendRows(warmup span): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(warmup span): %v", gErr)
	}
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{
		encLog(warmupNano, warmupSvc, warmupSvc, canonicalTraceID(warmupTree), canonicalSpanID(warmupTree, warmupStep), edgeTrace),
		encLog(warmupNano, warmupSvc, warmupSvc, canonicalTraceID(warmupTree), canonicalSpanID(warmupTree, warmupStep), idTraceSynth),
		encLog(warmupNano0, "edge-ingress-gateway", "edge-ingress-gateway", "", "", edge0),
		encLog(warmupNano0, "", "default", "", "", idAccessSynth),
	}); aErr != nil {
		t.Fatalf("AppendRows(warmup logs): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(warmup logs): %v", gErr)
	}
	if res, aErr := stMetrics.AppendRows(ctx, [][]byte{encMetric(warmupSeq, warmupNano, fp1Metric)}); aErr != nil {
		t.Fatalf("AppendRows(warmup metric): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(warmup metric): %v", gErr)
	}

	for _, tbl := range []string{"otel_spans", "otel_logs", "otel_metrics"} {
		t1, t2 := srv.UniqueAckedTierCountsForTable(tbl)
		if t1 == 0 || t2 != 0 {
			t.Fatalf("%s warmup tier counts = (tier1=%d, tier2=%d), want >0 / 0 (no Tier-2 spill)", tbl, t1, t2)
		}
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_spans", subWarmSpans); snap.UniqueAckedRows != 1 || rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 1}) {
		t.Fatalf("warmup spans snap=%+v rec=%+v", snap, rec)
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", subWarmLogs); snap.UniqueAckedRows != 4 || rec != (ReconciliationResult{SubmittedRows: 4, MatchedRows: 4}) {
		t.Fatalf("warmup logs snap=%+v rec=%+v", snap, rec)
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_metrics", subWarmMetrics); snap.UniqueAckedRows != 1 || rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 1}) {
		t.Fatalf("warmup metrics snap=%+v rec=%+v", snap, rec)
	}

	// Steady phase seq=0 (+0us) must be accepted cleanly without colliding with warmup localSeq=0 (+50us).
	srv.BeginUniqueAckedPhase("otel_logs")
	steadyNano0, _ := generatedSeqTimeNano(0)
	idSteady0 := synthID("steady-access-id0")
	subSteady0 := NewSubmittedKeySet()
	subSteady0.RecordLog(steadyNano0, "", "", "", "", 9, idSteady0, true)
	if res, aErr := stLogs.AppendRows(ctx, [][]byte{encLog(steadyNano0, "", "default", "", "", idSteady0)}); aErr != nil {
		t.Fatalf("AppendRows(steady seq=0): %v", aErr)
	} else if _, gErr := res.GetResult(ctx); gErr != nil {
		t.Fatalf("GetResult(steady seq=0): %v", gErr)
	}
	if snap, rec := srv.ReconcileAndSnapshotForTable("otel_logs", subSteady0); snap.UniqueAckedRows != 5 || rec != (ReconciliationResult{SubmittedRows: 1, MatchedRows: 1}) {
		t.Fatalf("steady seq=0 snap=%+v rec=%+v, want UniqueAckedRows=5 MatchedRows=1", snap, rec)
	}

	// Old +77h46m timestamp at seq=WarmupSeqOffset must NOT match Tier 1 (spills to Tier 2 on both sides).
	oldDesc, dErr := descriptorFromProto(logEnc.Descriptor())
	if dErr != nil {
		t.Fatalf("descriptorFromProto(log): %v", dErr)
	}
	oldSeqFDs := lookupSequenceKeyFields(oldDesc)
	oldMsg, uErr := unmarshalRow(oldDesc, encLog(oldWarmup77h, "edge-ingress-gateway", "edge-ingress-gateway", "", "", edge0))
	if uErr != nil {
		t.Fatalf("unmarshalRow(old77h): %v", uErr)
	}
	if skOld := extractGeneratedSequenceKey(oldMsg, oldSeqFDs); skOld.ok {
		t.Fatalf("extractGeneratedSequenceKey(old +77h) = %+v, want ok=false", skOld)
	}
}
