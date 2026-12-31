// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func awaitStreamResult[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	const timeout = 5 * time.Second
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed while waiting for %s", what)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
		var zero T
		return zero
	}
}

func buildTestMessageDescriptor(t *testing.T, name string, dp *descriptorpb.DescriptorProto) protoreflect.MessageDescriptor {
	t.Helper()
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Syntax:      proto.String("proto2"),
		Name:        proto.String(name + ".proto"),
		MessageType: []*descriptorpb.DescriptorProto{dp},
	}, nil)
	if err != nil {
		t.Fatalf("protodesc.NewFile(%s): %v", name, err)
	}
	return fd.Messages().Get(0)
}

func assertStreamMatchesLegacyWire(
	t *testing.T,
	label string,
	md protoreflect.MessageDescriptor,
	gotWire, wantWire []byte,
) {
	t.Helper()
	wantMsg := dynamicpb.NewMessage(md)
	if err := proto.Unmarshal(wantWire, wantMsg); err != nil {
		t.Fatalf("%s: unmarshal legacy wire: %v", label, err)
	}
	gotMsg := dynamicpb.NewMessage(md)
	if err := proto.Unmarshal(gotWire, gotMsg); err != nil {
		t.Fatalf("%s: unmarshal stream wire: %v", label, err)
	}
	if !proto.Equal(gotMsg, wantMsg) {
		t.Fatalf("%s: decoded protobuf mismatch:\ngot:  %v\nwant: %v", label, gotMsg, wantMsg)
	}
}

type countingBlobStore struct {
	inner   *offload.MemoryBlobStore
	puts    atomic.Int64
	onWrite func()
}

func (c *countingBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	c.puts.Add(1)
	if c.onWrite != nil {
		c.onWrite()
	}
	return c.inner.WriteObject(ctx, bucket, object, contentType, data)
}

type spyEligOffloader struct {
	inner     *offload.Offloader
	eligSpans atomic.Int64
	eligLogs  atomic.Int64
}

var (
	_ transform.ConcurrentPayloadOffloader = (*spyEligOffloader)(nil)
	_ transform.ConcurrentPayloadOffloader = (*flakyOffloadRecord)(nil)
)

func (s *spyEligOffloader) MaxConcurrency() int {
	return s.inner.MaxConcurrency()
}

func (s *spyEligOffloader) HasEligibleSpan(span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	s.eligSpans.Add(1)
	return s.inner.HasEligibleSpan(span, res, scope)
}

func (s *spyEligOffloader) HasEligibleLog(lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	s.eligLogs.Add(1)
	return s.inner.HasEligibleLog(lr, res, scope)
}

func (s *spyEligOffloader) OffloadSpan(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return s.inner.OffloadSpan(ctx, span, res, scope)
}

func (s *spyEligOffloader) OffloadLog(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return s.inner.OffloadLog(ctx, lr, res, scope)
}

func (s *spyEligOffloader) OffloadSpanTracked(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) (transform.OffloadReport, error) {
	return s.inner.OffloadSpanTracked(ctx, span, res, scope)
}

func (s *spyEligOffloader) OffloadLogTracked(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) (transform.OffloadReport, error) {
	return s.inner.OffloadLogTracked(ctx, lr, res, scope)
}

type flakyOffloadRecord struct {
	spanErrByName map[string]error
	logErrByAttr  map[string]error
	inner         *offload.Offloader
	conc          int
}

func (f *flakyOffloadRecord) MaxConcurrency() int { return f.conc }

func (f *flakyOffloadRecord) HasEligibleSpan(span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	if _, hasErr := f.spanErrByName[span.Name()]; hasErr {
		return true
	}
	return f.inner.HasEligibleSpan(span, res, scope)
}

func (f *flakyOffloadRecord) HasEligibleLog(lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	if v, ok := lr.Attributes().Get("flaky_key"); ok {
		if _, hasErr := f.logErrByAttr[v.Str()]; hasErr {
			return true
		}
	}
	return f.inner.HasEligibleLog(lr, res, scope)
}

func (f *flakyOffloadRecord) OffloadSpan(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	if err := f.spanErrByName[span.Name()]; err != nil {
		return nil, err
	}
	return f.inner.OffloadSpan(ctx, span, res, scope)
}

func (f *flakyOffloadRecord) OffloadLog(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	if v, ok := lr.Attributes().Get("flaky_key"); ok {
		if err := f.logErrByAttr[v.Str()]; err != nil {
			return nil, err
		}
	}
	return f.inner.OffloadLog(ctx, lr, res, scope)
}

func (f *flakyOffloadRecord) OffloadSpanTracked(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) (transform.OffloadReport, error) {
	if err := f.spanErrByName[span.Name()]; err != nil {
		return transform.OffloadReport{}, err
	}
	return f.inner.OffloadSpanTracked(ctx, span, res, scope)
}

func (f *flakyOffloadRecord) OffloadLogTracked(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) (transform.OffloadReport, error) {
	if v, ok := lr.Attributes().Get("flaky_key"); ok {
		if err := f.logErrByAttr[v.Str()]; err != nil {
			return transform.OffloadReport{}, err
		}
	}
	return f.inner.OffloadLogTracked(ctx, lr, res, scope)
}

func putNestedMapDepth(dst pcommon.Map, key string, depth int) {
	cur := dst.PutEmptyMap(key)
	for i := 2; i < depth; i++ {
		cur = cur.PutEmptyMap("n")
	}
	cur.PutStr("leaf", "deep")
}

func setNestedBodyDepth(body pcommon.Value, depth int) {
	cur := body.SetEmptyMap()
	for i := 2; i < depth; i++ {
		cur = cur.PutEmptyMap("n")
	}
	cur.PutStr("leaf", "deep")
}

// Verifies that structural pre-offload checks (including nesting depth > 16)
// run BEFORE HasEligibleSpan / HasEligibleLog on both sequential and parallel
// paths, both for Row maps and Stream*Rows, so rejected records never walk
// nested structures for offload eligibility, never upload to the blob store,
// and keep their structural rejection reason instead of shifting to value_size.
func TestPreOffloadStructuralRejectsBeforeEligibilityScan(t *testing.T) {
	limits := transform.DefaultLimits()
	limits.MaxNestingDepth = 16
	limits.MaxValueBytes = 180

	for _, tc := range []struct {
		name string
		conc int
	}{
		{name: "sequential_pre_offload", conc: 1},
		{name: "parallel_pre_offload", conc: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &countingBlobStore{inner: offload.NewMemoryBlobStore()}
			off, err := offload.New(store, offload.Options{
				Bucket:         "test-bucket",
				Prefix:         "otel",
				Authorizer:     "projects/p/locations/us/connections/c",
				MinBytes:       180,
				MaxObjectBytes: 4096,
				MaxConcurrency: tc.conc,
				Timeout:        5 * time.Second,
			})
			if err != nil {
				t.Fatalf("offload.New: %v", err)
			}
			spy := &spyEligOffloader{inner: off}
			opts := transform.Options{
				Limits:           limits,
				Now:              func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
				Contract:         schema.ContractV1Candidate,
				PayloadOffloader: spy,
			}

			// Spans: record 0 has depth 18 > 16 AND an oversized (>64B) attribute;
			// record 1 (for parallel path) is valid and eligible for offload.
			spanEnc, err := protoenc.New(schema.SpansTableSchema())
			if err != nil {
				t.Fatalf("protoenc.New(spans): %v", err)
			}
			buildTraces := func() ptrace.Traces {
				td := ptrace.NewTraces()
				rs := td.ResourceSpans().AppendEmpty()
				rs.Resource().Attributes().PutStr("service.name", "svc-a")
				ss := rs.ScopeSpans().AppendEmpty()

				sp0 := ss.Spans().AppendEmpty()
				sp0.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1})
				sp0.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 1})
				sp0.SetName("deep-span")
				sp0.SetStartTimestamp(1_700_000_000_000_000_000)
				sp0.SetEndTimestamp(1_700_000_000_001_000_000)
				// Insert oversized value before the deep attribute so any premature
				// checkSpan(..., checkValueBytes=true) would shift the reject to value_size.
				sp0.Attributes().PutStr("aaa_large", strings.Repeat("X", 256))
				putNestedMapDepth(sp0.Attributes(), "zzz_deep", 18)

				if tc.conc > 1 {
					sp1 := ss.Spans().AppendEmpty()
					sp1.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 2})
					sp1.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 2})
					sp1.SetName("valid-span-1")
					sp1.SetStartTimestamp(1_700_000_000_000_000_000)
					sp1.SetEndTimestamp(1_700_000_000_001_000_000)
					sp1.Attributes().PutStr("payload", strings.Repeat("Y", 256))

					sp2 := ss.Spans().AppendEmpty()
					sp2.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 3})
					sp2.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 3})
					sp2.SetName("valid-span-2")
					sp2.SetStartTimestamp(1_700_000_000_000_000_000)
					sp2.SetEndTimestamp(1_700_000_000_001_000_000)
					sp2.Attributes().PutStr("payload", strings.Repeat("U", 256))
				}
				return td
			}

			wantEligCalls := int64(0)
			wantPuts := int64(0)
			var (
				barrierMu sync.Mutex
				arrived   int
				bothReady chan struct{}
			)
			resetBarrier := func() {
				if tc.conc <= 1 {
					return
				}
				barrierMu.Lock()
				arrived = 0
				bothReady = make(chan struct{})
				barrierMu.Unlock()
			}
			if tc.conc > 1 {
				wantEligCalls = 2
				wantPuts = 2
				// Two-party rendezvous proves preOffloadSpans/preOffloadLogs executes
				// uploads concurrently (if sequential, the first upload would time out).
				store.onWrite = func() {
					barrierMu.Lock()
					arrived++
					n := arrived
					ch := bothReady
					if n == 2 {
						close(ch)
					}
					barrierMu.Unlock()
					if n != 2 {
						timer := time.NewTimer(2 * time.Second)
						defer timer.Stop()
						select {
						case <-ch:
						case <-timer.C:
							t.Errorf("expected parallel pre-offload concurrency=%d, timed out waiting for peer upload", tc.conc)
						}
					}
				}
			}

			spy.eligSpans.Store(0)
			store.puts.Store(0)
			resetBarrier()
			sRows, sRej := transform.SpanRows(buildTraces(), opts)
			if len(sRej) != 1 || sRej[0].Index != 0 || sRej[0].Reason != transform.ReasonNestingDepth {
				t.Fatalf("SpanRows rejects = %+v, want [index=0 reason=nesting_depth]", sRej)
			}
			if spy.eligSpans.Load() != wantEligCalls {
				t.Errorf("SpanRows HasEligibleSpan calls = %d, want %d (rejected span must not be walked)", spy.eligSpans.Load(), wantEligCalls)
			}
			if store.puts.Load() != wantPuts {
				t.Errorf("SpanRows blob puts = %d, want %d", store.puts.Load(), wantPuts)
			}

			spy.eligSpans.Store(0)
			store.puts.Store(0)
			resetBarrier()
			encSpans, sKept, ssRej, ssDrops := transform.StreamSpanRows(buildTraces(), opts, 0, spanEnc)
			if !slices.Equal(ssRej, sRej) || len(ssDrops) != 0 || len(encSpans) != len(sRows) || len(sKept) != len(sRows) {
				t.Fatalf("StreamSpanRows mismatch: enc=%d kept=%v rej=%+v drops=%+v wantRej=%+v",
					len(encSpans), sKept, ssRej, ssDrops, sRej)
			}
			if spy.eligSpans.Load() != wantEligCalls {
				t.Errorf("StreamSpanRows HasEligibleSpan calls = %d, want %d", spy.eligSpans.Load(), wantEligCalls)
			}
			if store.puts.Load() != wantPuts {
				t.Errorf("StreamSpanRows blob puts = %d, want %d", store.puts.Load(), wantPuts)
			}

			// Logs: record 0 has oversized (>64B) attribute AND deeply nested (>16) body.
			logEnc, err := protoenc.New(schema.LogsTableSchema())
			if err != nil {
				t.Fatalf("protoenc.New(logs): %v", err)
			}
			buildLogs := func() plog.Logs {
				ld := plog.NewLogs()
				rl := ld.ResourceLogs().AppendEmpty()
				rl.Resource().Attributes().PutStr("service.name", "svc-a")
				sl := rl.ScopeLogs().AppendEmpty()

				lr0 := sl.LogRecords().AppendEmpty()
				lr0.SetTimestamp(1_700_000_000_000_000_000)
				lr0.Attributes().PutStr("large_attr", strings.Repeat("Z", 256))
				setNestedBodyDepth(lr0.Body(), 18)

				if tc.conc > 1 {
					lr1 := sl.LogRecords().AppendEmpty()
					lr1.SetTimestamp(1_700_000_000_001_000_000)
					lr1.Body().SetStr(strings.Repeat("W", 256))

					lr2 := sl.LogRecords().AppendEmpty()
					lr2.SetTimestamp(1_700_000_000_002_000_000)
					lr2.Body().SetStr(strings.Repeat("V", 256))
				}
				return ld
			}

			spy.eligLogs.Store(0)
			store.puts.Store(0)
			resetBarrier()
			lRows, lRej := transform.LogRows(buildLogs(), opts)
			if len(lRej) != 1 || lRej[0].Index != 0 || lRej[0].Reason != transform.ReasonNestingDepth || lRej[0].FieldPath != "body" {
				t.Fatalf("LogRows rejects = %+v, want [index=0 reason=nesting_depth field=body]", lRej)
			}
			if spy.eligLogs.Load() != wantEligCalls {
				t.Errorf("LogRows HasEligibleLog calls = %d, want %d", spy.eligLogs.Load(), wantEligCalls)
			}
			if store.puts.Load() != wantPuts {
				t.Errorf("LogRows blob puts = %d, want %d", store.puts.Load(), wantPuts)
			}

			spy.eligLogs.Store(0)
			store.puts.Store(0)
			resetBarrier()
			encLogs, lKept, slRej, slDrops := transform.StreamLogRows(buildLogs(), opts, 0, logEnc)
			if !slices.Equal(slRej, lRej) || len(slDrops) != 0 || len(encLogs) != len(lRows) || len(lKept) != len(lRows) {
				t.Fatalf("StreamLogRows mismatch: enc=%d kept=%v rej=%+v drops=%+v wantRej=%+v",
					len(encLogs), lKept, slRej, slDrops, lRej)
			}
			if spy.eligLogs.Load() != wantEligCalls {
				t.Errorf("StreamLogRows HasEligibleLog calls = %d, want %d", spy.eligLogs.Load(), wantEligCalls)
			}
			if store.puts.Load() != wantPuts {
				t.Errorf("StreamLogRows blob puts = %d, want %d", store.puts.Load(), wantPuts)
			}
		})
	}
}

// Runs seeded multi-record differential checks comparing StreamSpanRows and
// StreamLogRows against SpanRows / LogRows + protobuf serialization across:
//   - small maxRowBytes triggering real ReasonRowBytes drops,
//   - redaction, multi-resource/scope grouping, and synthesized insert_ids,
//   - structural rejects alongside flaky transient/permanent offload errors,
//   - quarantine row parity and log drop-candidate ordinal preservation.
func TestStreamSpanAndLogRowsDifferential(t *testing.T) {
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	spanMD := buildTestMessageDescriptor(t, "otel_spans_diff", spanEnc.Descriptor())
	logMD := buildTestMessageDescriptor(t, "otel_logs_diff", logEnc.Descriptor())

	redactor, err := redact.New(redact.Config{
		BlockedKeys:          []string{"authorization", "x-api-key"},
		BlockedValuePatterns: []string{`secret-[a-z0-9]+`},
		RedactLogBody:        true,
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	rng := rand.New(rand.NewPCG(20261115, 98))
	fixedNow := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

	for _, conc := range []int{1, 3} {
		for seedIdx := 0; seedIdx < 6; seedIdx++ {
			t.Run(fmt.Sprintf("conc_%d/seed_%d", conc, seedIdx), func(t *testing.T) {
				store := offload.NewMemoryBlobStore()
				baseOff, err := offload.New(store, offload.Options{
					Bucket:         "diff-bucket",
					Prefix:         "otel",
					Authorizer:     "projects/p/locations/us/connections/c",
					MinBytes:       96,
					MaxObjectBytes: 4096,
					MaxConcurrency: conc,
					Timeout:        5 * time.Second,
				})
				if err != nil {
					t.Fatalf("offload.New: %v", err)
				}
				flakyOff := &flakyOffloadRecord{
					inner: baseOff,
					conc:  conc,
					spanErrByName: map[string]error{
						"offload-transient": errors.New("transient 503"),
						"offload-permanent": context.DeadlineExceeded,
					},
					logErrByAttr: map[string]error{
						"transient": errors.New("transient blob timeout"),
						"permanent": errors.New("permission denied"),
					},
				}

				limits := transform.DefaultLimits()
				limits.MaxNestingDepth = 6
				limits.MaxValueBytes = 256

				// --- Spans ---
				traceBatch := func() ptrace.Traces {
					td := ptrace.NewTraces()
					for r := 0; r < 2; r++ {
						rs := td.ResourceSpans().AppendEmpty()
						rs.SetSchemaUrl("https://opentelemetry.io/schemas/1.26.0")
						rs.Resource().Attributes().PutStr("service.name", fmt.Sprintf("svc-%d", r))
						rs.Resource().Attributes().PutStr("authorization", "Bearer secret-tok")
						for s := 0; s < 2; s++ {
							ss := rs.ScopeSpans().AppendEmpty()
							ss.Scope().SetName(fmt.Sprintf("scope-%d", s))
							ss.Scope().SetVersion("1.0.0")
							for i := 0; i < 4; i++ {
								sp := ss.Spans().AppendEmpty()
								id := byte(r*8 + s*4 + i + 1)
								sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, id})
								sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, id})
								start := pcommon.Timestamp(1_700_000_000_000_000_000 + int64(id)*1_000_000)
								sp.SetStartTimestamp(start)
								sp.SetEndTimestamp(start + 500_000)
								sp.Attributes().PutStr("token", "value-secret-abc123")
								switch {
								case r == 0 && s == 0 && i == 1:
									// Structural reject (nesting depth > 6)
									sp.SetName("deep-reject")
									putNestedMapDepth(sp.Attributes(), "nested", 8)
								case r == 0 && s == 1 && i == 0:
									sp.SetName("offload-transient")
									sp.Attributes().PutStr("blob", strings.Repeat("T", 140))
								case r == 1 && s == 0 && i == 2:
									sp.SetName("offload-permanent")
									sp.Attributes().PutStr("blob", strings.Repeat("P", 140))
								case rng.IntN(2) == 0:
									// Large attribute offloaded and small enough to survive maxRowBytes,
									// or large non-offloaded padding to trigger ReasonRowBytes.
									sp.SetName(fmt.Sprintf("op-big-%d", id))
									sp.Attributes().PutStr("pad", strings.Repeat("B", 220))
								default:
									sp.SetName(fmt.Sprintf("op-small-%d", id))
									sp.Attributes().PutInt("seq", int64(id))
								}
							}
						}
					}
					return td
				}()
				buildTraces := func() ptrace.Traces {
					cp := ptrace.NewTraces()
					traceBatch.CopyTo(cp)
					return cp
				}

				var legacySpanOffloadErrs, streamSpanOffloadErrs []int
				legacySpanOpts := transform.Options{
					Limits:           limits,
					Now:              func() time.Time { return fixedNow },
					Contract:         schema.ContractV1Candidate,
					Redactor:         redactor,
					PayloadOffloader: flakyOff,
					OnOffloadError: func(idx int, _ error) {
						legacySpanOffloadErrs = append(legacySpanOffloadErrs, idx)
					},
				}
				streamSpanOpts := legacySpanOpts
				streamSpanOpts.OnOffloadError = func(idx int, _ error) {
					streamSpanOffloadErrs = append(streamSpanOffloadErrs, idx)
				}

				sRows, sRej := transform.SpanRows(buildTraces(), legacySpanOpts)
				// Encode legacy rows first to pick a tight maxRowBytes that drops some
				// rows while keeping others.
				maxSpanRowBytes := 0
				var spanLens []int
				for _, r := range sRows {
					b, err := spanEnc.Encode(r)
					if err != nil {
						t.Fatalf("spanEnc.Encode: %v", err)
					}
					spanLens = append(spanLens, len(b))
				}
				sortedSpanLens := slices.Clone(spanLens)
				sort.Ints(sortedSpanLens)
				if len(sortedSpanLens) >= 3 {
					maxSpanRowBytes = sortedSpanLens[len(sortedSpanLens)/2]
				}

				encSpans, sKept, ssRej, ssDrops := transform.StreamSpanRows(buildTraces(), streamSpanOpts, maxSpanRowBytes, spanEnc)
				if !slices.Equal(ssRej, sRej) {
					t.Fatalf("span rejects mismatch: stream=%+v legacy=%+v", ssRej, sRej)
				}
				if !slices.Equal(streamSpanOffloadErrs, legacySpanOffloadErrs) {
					t.Fatalf("span offload error indices mismatch: stream=%v legacy=%v", streamSpanOffloadErrs, legacySpanOffloadErrs)
				}
				// Build expected kept & dropped rows from legacy path.
				rejOrErr := map[int]bool{}
				for _, rj := range sRej {
					rejOrErr[rj.Index] = true
				}
				for _, oi := range legacySpanOffloadErrs {
					rejOrErr[oi] = true
				}
				var wantSpanKeptIdx []int
				var wantSpanDrops []transform.QuarantineEntry
				var wantSpanWires [][]byte
				rowCursor := 0
				for idx := 0; idx < 16; idx++ {
					if rejOrErr[idx] {
						continue
					}
					b, err := spanEnc.Encode(sRows[rowCursor])
					if err != nil {
						t.Fatalf("spanEnc.Encode(%d): %v", rowCursor, err)
					}
					rowCursor++
					if maxSpanRowBytes > 0 && len(b) > maxSpanRowBytes {
						wantSpanDrops = append(wantSpanDrops, transform.QuarantineEntry{
							Rejection: transform.Rejection{Index: idx, Reason: transform.ReasonRowBytes, Limit: maxSpanRowBytes, Actual: len(b)},
						})
						continue
					}
					wantSpanKeptIdx = append(wantSpanKeptIdx, idx)
					wantSpanWires = append(wantSpanWires, b)
				}
				if len(wantSpanDrops) == 0 {
					t.Fatalf("expected >= 1 max_row_bytes span drop with maxSpanRowBytes=%d (lens=%v)", maxSpanRowBytes, sortedSpanLens)
				}
				if !slices.Equal(sKept, wantSpanKeptIdx) {
					t.Fatalf("span keptIndex = %v, want %v", sKept, wantSpanKeptIdx)
				}
				if !slices.Equal(ssDrops, wantSpanDrops) {
					t.Fatalf("span drops = %+v, want %+v", ssDrops, wantSpanDrops)
				}
				if len(encSpans) != len(wantSpanWires) {
					t.Fatalf("len(encSpans) = %d, want %d", len(encSpans), len(wantSpanWires))
				}
				for i := range encSpans {
					assertStreamMatchesLegacyWire(t, fmt.Sprintf("span[%d]", i), spanMD, encSpans[i], wantSpanWires[i])
				}
				// Verify offload retry selection & quarantine rows on rejected+dropped entries.
				allSpanQ := make([]transform.QuarantineEntry, 0, len(ssRej)+len(ssDrops))
				for _, rj := range ssRej {
					allSpanQ = append(allSpanQ, transform.QuarantineEntry{Rejection: rj})
				}
				allSpanQ = append(allSpanQ, ssDrops...)
				if qRows := transform.SpanQuarantineRows(buildTraces(), allSpanQ, streamSpanOpts); len(qRows) != len(allSpanQ) {
					t.Fatalf("SpanQuarantineRows = %d, want %d", len(qRows), len(allSpanQ))
				}
				if retryTD := transform.SelectSpans(buildTraces(), streamSpanOffloadErrs); retryTD.SpanCount() != len(streamSpanOffloadErrs) {
					t.Fatalf("SelectSpans count = %d, want %d", retryTD.SpanCount(), len(streamSpanOffloadErrs))
				}

				// --- Logs ---
				logBatch := func() plog.Logs {
					ld := plog.NewLogs()
					for r := 0; r < 2; r++ {
						rl := ld.ResourceLogs().AppendEmpty()
						rl.SetSchemaUrl("https://opentelemetry.io/schemas/1.26.0")
						rl.Resource().Attributes().PutStr("service.name", fmt.Sprintf("log-svc-%d", r))
						rl.Resource().Attributes().PutStr("x-api-key", "secret-key")
						sl := rl.ScopeLogs().AppendEmpty()
						sl.Scope().SetName("logger")
						for i := 0; i < 6; i++ {
							lr := sl.LogRecords().AppendEmpty()
							idx := r*6 + i
							lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(idx)*1_000_000))
							switch {
							case r == 0 && i == 0:
								lr.Body().SetStr("dup-entry secret-001")
								lr.Attributes().PutStr("k", "dup")
							case r == 0 && i == 1:
								// Exact duplicate of record 0 to exercise ordinal increment.
								lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
								lr.Body().SetStr("dup-entry secret-001")
								lr.Attributes().PutStr("k", "dup")
							case r == 0 && i == 2:
								setNestedBodyDepth(lr.Body(), 8)
							case r == 0 && i == 3:
								lr.Body().SetStr("flaky transient")
								lr.Attributes().PutStr("flaky_key", "transient")
							case r == 1 && i == 0:
								lr.Body().SetStr("flaky permanent")
								lr.Attributes().PutStr("flaky_key", "permanent")
							case r == 1 && i == 1:
								lr.Body().SetStr("oversized-for-drop " + strings.Repeat("M", 220))
								lr.Attributes().PutStr("log.record.uid", "explicit-uid-1")
							default:
								lr.Body().SetStr(fmt.Sprintf("msg-%d-%d", idx, rng.IntN(100)))
								lr.Attributes().PutStr("extra", strings.Repeat("E", 40+rng.IntN(180)))
							}
						}
					}
					return ld
				}()
				buildLogs := func() plog.Logs {
					cp := plog.NewLogs()
					logBatch.CopyTo(cp)
					return cp
				}

				var legacyLogOffloadErrs, streamLogOffloadErrs []int
				legacyLogOpts := transform.Options{
					Limits:             limits,
					Now:                func() time.Time { return fixedNow },
					Contract:           schema.ContractV1Candidate,
					SynthesizeInsertID: seedIdx%2 == 0,
					Redactor:           redactor,
					PayloadOffloader:   flakyOff,
					OnOffloadError: func(idx int, _ error) {
						legacyLogOffloadErrs = append(legacyLogOffloadErrs, idx)
					},
				}
				streamLogOpts := legacyLogOpts
				streamLogOpts.OnOffloadError = func(idx int, _ error) {
					streamLogOffloadErrs = append(streamLogOffloadErrs, idx)
				}

				lRows, lRej := transform.LogRows(buildLogs(), legacyLogOpts)
				var logLens []int
				for _, r := range lRows {
					b, err := logEnc.Encode(r)
					if err != nil {
						t.Fatalf("logEnc.Encode: %v", err)
					}
					logLens = append(logLens, len(b))
				}
				sortedLogLens := slices.Clone(logLens)
				sort.Ints(sortedLogLens)
				maxLogRowBytes := sortedLogLens[len(sortedLogLens)-2]

				encLogs, lKept, slRej, slDrops := transform.StreamLogRows(buildLogs(), streamLogOpts, maxLogRowBytes, logEnc)
				if !slices.Equal(slRej, lRej) {
					t.Fatalf("log rejects mismatch: stream=%+v legacy=%+v", slRej, lRej)
				}
				if !slices.Equal(streamLogOffloadErrs, legacyLogOffloadErrs) {
					t.Fatalf("log offload error indices mismatch: stream=%v legacy=%v", streamLogOffloadErrs, legacyLogOffloadErrs)
				}

				lRejOrErr := map[int]bool{}
				for _, rj := range lRej {
					lRejOrErr[rj.Index] = true
				}
				for _, oi := range legacyLogOffloadErrs {
					lRejOrErr[oi] = true
				}
				var wantLogKeptIdx []int
				var wantLogDrops []transform.QuarantineEntry
				var wantLogWires [][]byte
				lCursor := 0
				for idx := 0; idx < 12; idx++ {
					if lRejOrErr[idx] {
						continue
					}
					b, err := logEnc.Encode(lRows[lCursor])
					if err != nil {
						t.Fatalf("logEnc.Encode(%d): %v", lCursor, err)
					}
					lCursor++
					if maxLogRowBytes > 0 && len(b) > maxLogRowBytes {
						wantLogDrops = append(wantLogDrops, transform.QuarantineEntry{
							Rejection: transform.Rejection{Index: idx, Reason: transform.ReasonRowBytes, Limit: maxLogRowBytes, Actual: len(b)},
						})
						continue
					}
					wantLogKeptIdx = append(wantLogKeptIdx, idx)
					wantLogWires = append(wantLogWires, b)
				}
				if len(wantLogDrops) == 0 {
					t.Fatalf("expected >= 1 max_row_bytes log drop with maxLogRowBytes=%d (lens=%v)", maxLogRowBytes, sortedLogLens)
				}
				if !slices.Equal(lKept, wantLogKeptIdx) {
					t.Fatalf("log keptIndex = %v, want %v", lKept, wantLogKeptIdx)
				}
				if !slices.Equal(slDrops, wantLogDrops) {
					t.Fatalf("log drops = %+v, want %+v", slDrops, wantLogDrops)
				}
				if len(encLogs) != len(wantLogWires) {
					t.Fatalf("len(encLogs) = %d, want %d", len(encLogs), len(wantLogWires))
				}
				for i := range encLogs {
					assertStreamMatchesLegacyWire(t, fmt.Sprintf("log[%d]", i), logMD, encLogs[i], wantLogWires[i])
				}
			})
		}
	}
}

type perCallURILogOffloader struct {
	calls atomic.Int64
}

func (p *perCallURILogOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}

func (p *perCallURILogOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	n := p.calls.Add(1)
	uri := "gs://b/short"
	if n == 1 {
		// Force the first identical record to exceed maxRowBytes via a long URI.
		uri = "gs://b/" + strings.Repeat("long-segment/", 16) + "obj"
	}
	lr.Body().SetStr("<offloaded>")
	return []transform.PayloadRef{{
		AttributePath: "body",
		ObjectRef:     transform.ObjectRef{URI: uri},
	}}, nil
}

// Verifies that when an earlier identical log record is dropped via
// ReasonRowBytes in StreamLogRows, it does NOT consume ordinal 0: surviving
// peers start at ordinal 0 and PreserveLogOrdinalPeersForContract(keptIndex)
// never resurrects the permanently dropped record into the retry payload.
func TestStreamLogRowsDroppedPeerPreservesOrdinal(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := buildTestMessageDescriptor(t, "otel_logs_drop_ordinal", logEnc.Descriptor())

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "dup-svc")
	sl := rl.ScopeLogs().AppendEmpty()
	for i := 0; i < 3; i++ {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(1_700_000_000_000_000_000)
		lr.Body().SetStr("identical-body")
	}

	opts := transform.Options{
		Limits:             transform.DefaultLimits(),
		Now:                func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
		Contract:           schema.ContractV1Candidate,
		SynthesizeInsertID: true,
		PayloadOffloader:   &perCallURILogOffloader{},
	}

	// Measure the smaller record (index 1) vs larger record (index 0) via legacy LogRows.
	lRows, lRej := transform.LogRows(ld, opts)
	if len(lRej) != 0 || len(lRows) != 3 {
		t.Fatalf("LogRows = (%d, %+v)", len(lRows), lRej)
	}
	b0, err := logEnc.Encode(lRows[0])
	if err != nil {
		t.Fatal(err)
	}
	b1, err := logEnc.Encode(lRows[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(b0) <= len(b1) {
		t.Fatalf("expected row 0 (%d B) > row 1 (%d B)", len(b0), len(b1))
	}
	maxRowBytes := len(b1) + 10

	// Fresh offloader so call 1 (record 0) gets the long URI and drops, calls 2 & 3 keep.
	opts.PayloadOffloader = &perCallURILogOffloader{}
	encLogs, keptIndex, rejects, drops := transform.StreamLogRows(ld, opts, maxRowBytes, logEnc)
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejects: %+v", rejects)
	}
	if !slices.Equal(keptIndex, []int{1, 2}) {
		t.Fatalf("keptIndex = %v, want [1 2]", keptIndex)
	}
	if len(drops) != 1 || drops[0].Index != 0 || drops[0].Reason != transform.ReasonRowBytes {
		t.Fatalf("drops = %+v, want [{Index:0 Reason:row_bytes}]", drops)
	}
	if len(encLogs) != 2 {
		t.Fatalf("len(encLogs) = %d, want 2", len(encLogs))
	}

	gotIDs := make([]string, len(encLogs))
	for i, wire := range encLogs {
		gotMsg := dynamicpb.NewMessage(logMD)
		if err := proto.Unmarshal(wire, gotMsg); err != nil {
			t.Fatalf("proto.Unmarshal[%d]: %v", i, err)
		}
		gotIDs[i] = gotMsg.Get(logMD.Fields().ByName("insert_id")).String()
	}
	// Record 0 was dropped and must NOT have consumed ordinal 0, so surviving
	// records 1 and 2 receive ordinal 0 and ordinal 1 respectively.
	if gotIDs[0] != lRows[0]["insert_id"] {
		t.Fatalf("kept peer[0] insert_id = %q, want ordinal 0 (%q)", gotIDs[0], lRows[0]["insert_id"])
	}
	if gotIDs[1] != lRows[1]["insert_id"] {
		t.Fatalf("kept peer[1] insert_id = %q, want ordinal 1 (%q)", gotIDs[1], lRows[1]["insert_id"])
	}

	// Partial retry of record 2 (with record 1 acked in an earlier chunk) uses
	// keptIndex as candidates: record 1 travels along as ordinal peer, dropped
	// record 0 is never pulled back into the retry payload.
	retry := transform.PreserveLogOrdinalPeersForContract(ld, keptIndex, []int{2}, opts)
	if !slices.Equal(retry, []int{1, 2}) {
		t.Fatalf("PreserveLogOrdinalPeersForContract(kept=%v, retryable=[2]) = %v, want [1 2]", keptIndex, retry)
	}
	// Re-encoding the retry payload reproduces exact insert_ids for [1, 2].
	retryLD := transform.SelectLogs(ld, retry)
	retryOpts := opts
	retryOpts.PayloadOffloader = nil
	retryIDs := transform.ResolveLogInsertIDs(retryLD, retryOpts)
	if !slices.Equal(retryIDs, gotIDs) {
		t.Fatalf("retry insert_ids = %v, want original kept insert_ids %v", retryIDs, gotIDs)
	}
}

func TestStreamAndRowParityForMetricBucketsAndTopStrings(t *testing.T) {
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	fixed := time.Unix(1_700_000_000, 0).UTC()
	const maxRowBytes = 4 * 1024 * 1024

	t.Run("span_top_strings", func(t *testing.T) {
		const maxVal = 16
		over := strings.Repeat("s", maxVal+1)
		td := ptrace.NewTraces()
		spans := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()
		initSpan := func(s ptrace.Span, id byte) {
			s.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, id})
			s.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, id})
			s.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			s.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
			s.SetName("ok")
		}
		// 0: valid span
		initSpan(spans.AppendEmpty(), 1)
		// 1: oversized span.Name()
		s1 := spans.AppendEmpty()
		initSpan(s1, 2)
		s1.SetName(over)
		// 2: oversized span.Status().Message()
		s2 := spans.AppendEmpty()
		initSpan(s2, 3)
		s2.Status().SetMessage(over)
		// 3: oversized event.Name()
		s3 := spans.AppendEmpty()
		initSpan(s3, 4)
		ev := s3.Events().AppendEmpty()
		ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_500_000_000))
		ev.SetName(over)

		lim := transform.DefaultLimits()
		lim.MaxValueBytes = maxVal
		opts := transform.Options{
			Limits:   lim,
			Now:      func() time.Time { return fixed },
			Contract: schema.ContractV1Candidate,
		}
		rows, rowRej := transform.SpanRows(td, opts)
		enc, kept, streamRej, drops := transform.StreamSpanRows(td, opts, maxRowBytes, spanEnc)
		if len(drops) != 0 {
			t.Fatalf("unexpected drops: %+v", drops)
		}
		if len(rows) != 1 || len(enc) != 1 || !slices.Equal(kept, []int{0}) {
			t.Fatalf("kept mismatch: rows=%d enc=%d kept=%v, want 1 row at index 0", len(rows), len(enc), kept)
		}
		wantRej := []transform.Rejection{
			{Index: 1, Reason: transform.ReasonValueSize, FieldPath: "name", Limit: maxVal, Actual: maxVal + 1},
			{Index: 2, Reason: transform.ReasonValueSize, FieldPath: "status.message", Limit: maxVal, Actual: maxVal + 1},
			{Index: 3, Reason: transform.ReasonValueSize, FieldPath: "events.name", Limit: maxVal, Actual: maxVal + 1},
		}
		if !slices.Equal(rowRej, wantRej) {
			t.Fatalf("SpanRows rejections =\n  %+v\nwant:\n  %+v", rowRej, wantRej)
		}
		if !slices.Equal(streamRej, wantRej) {
			t.Fatalf("StreamSpanRows rejections =\n  %+v\nwant:\n  %+v", streamRej, wantRej)
		}

		// Zero and negative MaxValueBytes reject strictly on both
		// paths.
		for _, badLim := range []int{0, -1} {
			opts.Limits.MaxValueBytes = badLim
			rows0, rowRej0 := transform.SpanRows(td, opts)
			enc0, kept0, streamRej0, drops0 := transform.StreamSpanRows(td, opts, maxRowBytes, spanEnc)
			if len(rows0) != 0 || len(enc0) != 0 || len(drops0) != 0 || len(kept0) != 0 || !slices.Equal(rowRej0, streamRej0) || len(rowRej0) != 4 {
				t.Fatalf("MaxValueBytes=%d mismatch: rows=%d rowRej=%+v enc=%d streamRej=%+v drops=%+v", badLim, len(rows0), rowRej0, len(enc0), streamRej0, drops0)
			}
		}

		// Concurrent preOffloadSpans rejects oversized top-level
		// strings without uploading payloads on StreamSpanRows either.
		opts.Limits.MaxValueBytes = maxVal
		tdPre := ptrace.NewTraces()
		preSpans := tdPre.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()
		for i := range 3 {
			sp := preSpans.AppendEmpty()
			initSpan(sp, byte(i+1))
			sp.SetName(over)
			sp.Attributes().PutStr("large", strings.Repeat("z", 1024))
		}
		preStore := &countingBlobStore{inner: offload.NewMemoryBlobStore()}
		preOff, err := offload.New(preStore, offload.Options{
			Bucket:         "test-bucket",
			MinBytes:       256,
			MaxObjectBytes: 1 << 20,
			MaxConcurrency: 4,
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		optsPre := opts
		optsPre.PayloadOffloader = preOff
		encPre, keptPre, rejPre, dropsPre := transform.StreamSpanRows(tdPre, optsPre, maxRowBytes, spanEnc)
		if len(encPre) != 0 || len(keptPre) != 0 || len(dropsPre) != 0 || len(rejPre) != 3 {
			t.Fatalf("StreamSpanRows preOffloadSpans: enc=%d kept=%v rej=%+v drops=%+v", len(encPre), keptPre, rejPre, dropsPre)
		}
		if got := preStore.puts.Load(); got != 0 {
			t.Fatalf("StreamSpanRows preOffloadSpans wrote %d objects, want 0", got)
		}
	})

	t.Run("metric_top_strings_and_collections", func(t *testing.T) {
		const (
			maxVal  = 16
			maxColl = 3
		)
		overStr := strings.Repeat("x", maxVal+1)
		ts := pcommon.Timestamp(1_700_000_000_000_000_000)

		md := pmetric.NewMetrics()
		ms := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics()
		addGauge := func(name, desc, unit string) {
			m := ms.AppendEmpty()
			m.SetName(name)
			m.SetDescription(desc)
			m.SetUnit(unit)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetDoubleValue(1.0)
		}
		// 0: valid gauge
		addGauge("ok.gauge", "ok", "1")
		// 1: oversized metric.Name()
		addGauge(overStr, "ok", "1")
		// 2: oversized metric.Description()
		addGauge("ok.desc", overStr, "1")
		// 3: oversized metric.Unit()
		addGauge("ok.unit", "ok", overStr)
		// 4: oversized Histogram.ExplicitBounds()
		mHistBounds := ms.AppendEmpty()
		mHistBounds.SetName("hist.bounds")
		hdp1 := mHistBounds.SetEmptyHistogram().DataPoints().AppendEmpty()
		hdp1.SetTimestamp(ts)
		hdp1.SetCount(1)
		hdp1.ExplicitBounds().FromRaw([]float64{1, 2, 3, 4})
		hdp1.BucketCounts().FromRaw([]uint64{1})
		// 5: oversized Histogram.BucketCounts()
		mHistCounts := ms.AppendEmpty()
		mHistCounts.SetName("hist.counts")
		hdp2 := mHistCounts.SetEmptyHistogram().DataPoints().AppendEmpty()
		hdp2.SetTimestamp(ts)
		hdp2.SetCount(1)
		hdp2.ExplicitBounds().FromRaw([]float64{1})
		hdp2.BucketCounts().FromRaw([]uint64{1, 2, 3, 4})
		// 6: oversized ExponentialHistogram.Positive().BucketCounts()
		mExpPos := ms.AppendEmpty()
		mExpPos.SetName("exp.pos")
		edp1 := mExpPos.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		edp1.SetTimestamp(ts)
		edp1.SetCount(1)
		edp1.Positive().BucketCounts().FromRaw([]uint64{1, 2, 3, 4})
		// 7: oversized ExponentialHistogram.Negative().BucketCounts()
		mExpNeg := ms.AppendEmpty()
		mExpNeg.SetName("exp.neg")
		edp2 := mExpNeg.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		edp2.SetTimestamp(ts)
		edp2.SetCount(1)
		edp2.Negative().BucketCounts().FromRaw([]uint64{1, 2, 3, 4})
		// 8: oversized Summary.QuantileValues()
		mSum := ms.AppendEmpty()
		mSum.SetName("sum.quantiles")
		sdp := mSum.SetEmptySummary().DataPoints().AppendEmpty()
		sdp.SetTimestamp(ts)
		sdp.SetCount(1)
		for i := 0; i < maxColl+1; i++ {
			qv := sdp.QuantileValues().AppendEmpty()
			qv.SetQuantile(float64(i) * 0.25)
			qv.SetValue(float64(i))
		}

		lim := transform.DefaultLimits()
		lim.MaxValueBytes = maxVal
		lim.MaxCollectionSize = maxColl
		opts := transform.Options{
			Limits:   lim,
			Now:      func() time.Time { return fixed },
			Contract: schema.ContractV1Candidate,
		}
		rows, rowRej := transform.MetricRows(md, opts)
		enc, kept, streamRej, drops := transform.StreamMetricRows(md, opts, maxRowBytes, metEnc)
		if len(drops) != 0 {
			t.Fatalf("unexpected drops: %+v", drops)
		}
		if len(rows) != 1 || len(enc) != 1 || !slices.Equal(kept, []int{0}) {
			t.Fatalf("kept mismatch: rows=%d enc=%d kept=%v, want 1 row at index 0", len(rows), len(enc), kept)
		}
		wantRej := []transform.Rejection{
			{Index: 1, Reason: transform.ReasonValueSize, FieldPath: "metric_name", Limit: maxVal, Actual: maxVal + 1},
			{Index: 2, Reason: transform.ReasonValueSize, FieldPath: "metric_description", Limit: maxVal, Actual: maxVal + 1},
			{Index: 3, Reason: transform.ReasonValueSize, FieldPath: "metric_unit", Limit: maxVal, Actual: maxVal + 1},
			{Index: 4, Reason: transform.ReasonCollectionSize, FieldPath: "explicit_bounds", Limit: maxColl, Actual: maxColl + 1},
			{Index: 5, Reason: transform.ReasonCollectionSize, FieldPath: "bucket_counts", Limit: maxColl, Actual: maxColl + 1},
			{Index: 6, Reason: transform.ReasonCollectionSize, FieldPath: "exp_positive.bucket_counts", Limit: maxColl, Actual: maxColl + 1},
			{Index: 7, Reason: transform.ReasonCollectionSize, FieldPath: "exp_negative.bucket_counts", Limit: maxColl, Actual: maxColl + 1},
			{Index: 8, Reason: transform.ReasonCollectionSize, FieldPath: "summary_quantiles", Limit: maxColl, Actual: maxColl + 1},
		}
		if !slices.Equal(rowRej, wantRej) {
			t.Fatalf("MetricRows rejections =\n  %+v\nwant:\n  %+v", rowRej, wantRej)
		}
		if !slices.Equal(streamRej, wantRej) {
			t.Fatalf("StreamMetricRows rejections =\n  %+v\nwant:\n  %+v", streamRej, wantRej)
		}

		// Zero and negative limits reject strictly on both paths.
		for _, badLim := range []int{0, -1} {
			opts.Limits.MaxValueBytes = badLim
			opts.Limits.MaxCollectionSize = badLim
			rows0, rowRej0 := transform.MetricRows(md, opts)
			enc0, kept0, streamRej0, drops0 := transform.StreamMetricRows(md, opts, maxRowBytes, metEnc)
			if len(rows0) != 0 || len(enc0) != 0 || len(drops0) != 0 || len(kept0) != 0 || !slices.Equal(rowRej0, streamRej0) || len(rowRej0) != 9 {
				t.Fatalf("strict limits=%d mismatch: rows=%d rowRej=%+v enc=%d streamRej=%+v drops=%+v", badLim, len(rows0), rowRej0, len(enc0), streamRej0, drops0)
			}
		}

		// MaxCollectionSize <= 0 with positive MaxValueBytes rejects
		// all 5 collection-bearing points identically on both paths.
		for _, badLim := range []int{0, -1} {
			opts.Limits.MaxValueBytes = maxVal
			opts.Limits.MaxCollectionSize = badLim
			rowsC, rowRejC := transform.MetricRows(md, opts)
			encC, keptC, streamRejC, dropsC := transform.StreamMetricRows(md, opts, maxRowBytes, metEnc)
			if len(rowsC) != 1 || len(encC) != 1 || len(dropsC) != 0 || !slices.Equal(keptC, []int{0}) || !slices.Equal(rowRejC, streamRejC) || len(rowRejC) != 8 {
				t.Fatalf("MaxCollectionSize=%d mismatch: rows=%d rowRej=%+v enc=%d streamRej=%+v drops=%+v", badLim, len(rowsC), rowRejC, len(encC), streamRejC, dropsC)
			}
		}
	})

	t.Run("metric_top_strings_all_types_and_no_recorded_value", func(t *testing.T) {
		const maxVal = 16
		at := strings.Repeat("m", maxVal)
		over := strings.Repeat("m", maxVal+1)
		ts := pcommon.Timestamp(1_700_000_000_000_000_000)

		addPoint := func(ms pmetric.MetricSlice, kind string, noVal bool, name, desc, unit string) {
			m := ms.AppendEmpty()
			m.SetName(name)
			m.SetDescription(desc)
			m.SetUnit(unit)
			var flags pmetric.DataPointFlags
			if noVal {
				flags = pmetric.DefaultDataPointFlags.WithNoRecordedValue(true)
			}
			switch kind {
			case "gauge":
				dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
				dp.SetTimestamp(ts)
				dp.SetFlags(flags)
				dp.SetDoubleValue(1.5)
			case "sum":
				dp := m.SetEmptySum().DataPoints().AppendEmpty()
				dp.SetTimestamp(ts)
				dp.SetFlags(flags)
				dp.SetIntValue(1)
			case "histogram":
				dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
				dp.SetTimestamp(ts)
				dp.SetFlags(flags)
				dp.SetCount(1)
				dp.BucketCounts().FromRaw([]uint64{1})
			case "exponential_histogram":
				dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
				dp.SetTimestamp(ts)
				dp.SetFlags(flags)
				dp.SetCount(1)
				dp.Positive().BucketCounts().FromRaw([]uint64{1})
			case "summary":
				dp := m.SetEmptySummary().DataPoints().AppendEmpty()
				dp.SetTimestamp(ts)
				dp.SetFlags(flags)
				dp.SetCount(1)
				qv := dp.QuantileValues().AppendEmpty()
				qv.SetQuantile(0.5)
				qv.SetValue(1.0)
			}
		}

		md := pmetric.NewMetrics()
		ms := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics()
		var wantKept []int
		var wantRej []transform.Rejection
		idx := 0
		for _, kind := range []string{"gauge", "sum", "histogram", "exponential_histogram", "summary"} {
			for _, noVal := range []bool{false, true} {
				addPoint(ms, kind, noVal, at, at, at)
				wantKept = append(wantKept, idx)
				idx++
				addPoint(ms, kind, noVal, over, at, at)
				wantRej = append(wantRej, transform.Rejection{Index: idx, Reason: transform.ReasonValueSize, FieldPath: "metric_name", Limit: maxVal, Actual: maxVal + 1})
				idx++
				addPoint(ms, kind, noVal, at, over, at)
				wantRej = append(wantRej, transform.Rejection{Index: idx, Reason: transform.ReasonValueSize, FieldPath: "metric_description", Limit: maxVal, Actual: maxVal + 1})
				idx++
				addPoint(ms, kind, noVal, at, at, over)
				wantRej = append(wantRej, transform.Rejection{Index: idx, Reason: transform.ReasonValueSize, FieldPath: "metric_unit", Limit: maxVal, Actual: maxVal + 1})
				idx++
			}
		}

		lim := transform.DefaultLimits()
		lim.MaxValueBytes = maxVal
		opts := transform.Options{
			Limits:   lim,
			Now:      func() time.Time { return fixed },
			Contract: schema.ContractV1Candidate,
		}
		rows, rowRej := transform.MetricRows(md, opts)
		enc, kept, streamRej, drops := transform.StreamMetricRows(md, opts, maxRowBytes, metEnc)
		if len(drops) != 0 {
			t.Fatalf("unexpected drops: %+v", drops)
		}
		if len(rows) != len(wantKept) || len(enc) != len(wantKept) || !slices.Equal(kept, wantKept) {
			t.Fatalf("kept mismatch: rows=%d enc=%d kept=%v want=%v", len(rows), len(enc), kept, wantKept)
		}
		if !slices.Equal(rowRej, wantRej) || !slices.Equal(streamRej, wantRej) {
			t.Fatalf("rejections mismatch:\nMetricRows:       %+v\nStreamMetricRows: %+v\nwant:             %+v", rowRej, streamRej, wantRej)
		}
	})
}

func TestStreamSpanRowsScrubsSpanFieldsBeforeWireEncoding(t *testing.T) {
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(SpansTableSchema): %v", err)
	}
	spanMD := buildTestMessageDescriptor(t, "span_redact_wire_test", spanEnc.Descriptor())

	redactor, err := redact.New(redact.Config{
		BlockedKeys:          redact.DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	const secret = "sk-live-0123456789abcdef"
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4}))
	sp.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4}))
	sp.SetStartTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000000, 0)))
	sp.SetEndTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000001, 0)))
	sp.SetName("GET /pay/" + secret)
	sp.Status().SetCode(ptrace.StatusCodeError)
	sp.Status().SetMessage("bad token " + secret)
	sp.Events().AppendEmpty().SetName("ev_" + secret)

	opts := transform.Options{
		Limits:   transform.DefaultLimits(),
		Contract: schema.DefaultContract,
		Redactor: redactor,
		Now:      func() time.Time { return time.Unix(1700000002, 0) },
	}
	encoded, keptIndex, rejects, drops := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
	if len(rejects) != 0 || len(drops) != 0 || len(encoded) != 1 || !slices.Equal(keptIndex, []int{0}) {
		t.Fatalf("StreamSpanRows unexpected result: len(encoded)=%d kept=%v rejects=%+v drops=%+v", len(encoded), keptIndex, rejects, drops)
	}

	gotMsg := dynamicpb.NewMessage(spanMD)
	if err := proto.Unmarshal(encoded[0], gotMsg); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	if strings.Contains(string(encoded[0]), secret) {
		t.Fatalf("raw encoded wire bytes still contain secret %q", secret)
	}
	gotName := gotMsg.Get(spanMD.Fields().ByName("name")).String()
	if gotName != "GET /pay/"+redact.DefaultMaskReplacement {
		t.Errorf("wire span.name = %q", gotName)
	}
	statusMsg := gotMsg.Get(spanMD.Fields().ByName("status")).Message()
	gotStatusMsg := statusMsg.Get(statusMsg.Descriptor().Fields().ByName("message")).String()
	if gotStatusMsg != "bad token "+redact.DefaultMaskReplacement {
		t.Errorf("wire status.message = %q", gotStatusMsg)
	}
	eventsList := gotMsg.Get(spanMD.Fields().ByName("events")).List()
	if eventsList.Len() != 1 {
		t.Fatalf("wire events len = %d, want 1", eventsList.Len())
	}
	evMsg := eventsList.Get(0).Message()
	gotEvName := evMsg.Get(evMsg.Descriptor().Fields().ByName("name")).String()
	if gotEvName != "ev_"+redact.DefaultMaskReplacement {
		t.Errorf("wire events[0].name = %q", gotEvName)
	}

	// Verify caller input remained unmutated.
	origSpan := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	if origSpan.Name() != "GET /pay/"+secret ||
		origSpan.Status().Message() != "bad token "+secret ||
		origSpan.Events().At(0).Name() != "ev_"+secret {
		t.Fatal("StreamSpanRows mutated caller's input ptrace.Traces")
	}
}

func TestStreamRowsDeepSharedAttributesRejectedBeforeEncodingWithRedactionDisabled(t *testing.T) {
	const (
		deepDepth  = 5000
		stackLimit = 512 * 1024
	)

	buildDeep := func(dst pcommon.Value) {
		cur := dst
		for level := 1; level < deepDepth; level++ {
			if level%2 == 0 {
				cur = cur.SetEmptySlice().AppendEmpty()
			} else {
				cur = cur.SetEmptyMap().PutEmpty("k")
			}
		}
		cur.SetStr("leaf")
	}

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	metricEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}

	opts := transform.Options{
		Limits:   transform.DefaultLimits(),
		Contract: schema.DefaultContract,
		Now:      func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
		// Redactor intentionally nil (redaction disabled).
	}

	makeSpan := func(target string) ptrace.Traces {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc")
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName("scope")
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1}))
		sp.SetName("op")
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		if target == "resource" {
			buildDeep(rs.Resource().Attributes().PutEmpty("deep"))
		} else {
			buildDeep(ss.Scope().Attributes().PutEmpty("deep"))
		}
		return td
	}

	makeLog := func(target string) plog.Logs {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName("scope")
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("ok")
		if target == "resource" {
			buildDeep(rl.Resource().Attributes().PutEmpty("deep"))
		} else {
			buildDeep(sl.Scope().Attributes().PutEmpty("deep"))
		}
		return ld
	}

	makeMetric := func(target string) pmetric.Metrics {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc")
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName("scope")
		m := sm.Metrics().AppendEmpty()
		m.SetName("deep_metric")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(1)
		switch target {
		case "resource":
			buildDeep(rm.Resource().Attributes().PutEmpty("deep"))
		case "scope":
			buildDeep(sm.Scope().Attributes().PutEmpty("deep"))
		case "metadata":
			buildDeep(m.Metadata().PutEmpty("deep"))
		}
		return md
	}

	tdRes, tdScope := makeSpan("resource"), makeSpan("scope")
	ldRes, ldScope := makeLog("resource"), makeLog("scope")
	mdRes, mdScope, mdMeta := makeMetric("resource"), makeMetric("scope"), makeMetric("metadata")

	type streamRes struct {
		encoded int
		rejects []transform.Rejection
		drops   []transform.QuarantineEntry
	}
	type allStreamRes struct {
		spanRes    streamRes
		spanScope  streamRes
		logRes     streamRes
		logScope   streamRes
		metricRes  streamRes
		metricScp  streamRes
		metricMeta streamRes
	}

	prev := debug.SetMaxStack(stackLimit)
	defer debug.SetMaxStack(prev)

	resCh := make(chan allStreamRes, 1)
	go func() {
		var out allStreamRes
		enc, _, rej, drp := transform.StreamSpanRows(tdRes, opts, 1<<20, spanEnc)
		out.spanRes = streamRes{len(enc), rej, drp}
		enc, _, rej, drp = transform.StreamSpanRows(tdScope, opts, 1<<20, spanEnc)
		out.spanScope = streamRes{len(enc), rej, drp}
		enc, _, rej, drp = transform.StreamLogRows(ldRes, opts, 1<<20, logEnc)
		out.logRes = streamRes{len(enc), rej, drp}
		enc, _, rej, drp = transform.StreamLogRows(ldScope, opts, 1<<20, logEnc)
		out.logScope = streamRes{len(enc), rej, drp}
		enc, _, rej, drp = transform.StreamMetricRows(mdRes, opts, 1<<20, metricEnc)
		out.metricRes = streamRes{len(enc), rej, drp}
		enc, _, rej, drp = transform.StreamMetricRows(mdScope, opts, 1<<20, metricEnc)
		out.metricScp = streamRes{len(enc), rej, drp}
		enc, _, rej, drp = transform.StreamMetricRows(mdMeta, opts, 1<<20, metricEnc)
		out.metricMeta = streamRes{len(enc), rej, drp}
		resCh <- out
	}()
	out := awaitStreamResult(t, resCh, "small-stack stream result")
	debug.SetMaxStack(prev)

	for _, tc := range []struct {
		name      string
		got       streamRes
		wantField string
	}{
		{"StreamSpanRows/resource", out.spanRes, "resource.attributes"},
		{"StreamSpanRows/scope", out.spanScope, "instrumentation_scope.attributes"},
		{"StreamLogRows/resource", out.logRes, "resource.attributes"},
		{"StreamLogRows/scope", out.logScope, "instrumentation_scope.attributes"},
		{"StreamMetricRows/resource", out.metricRes, "resource.attributes"},
		{"StreamMetricRows/scope", out.metricScp, "instrumentation_scope.attributes"},
		{"StreamMetricRows/metadata", out.metricMeta, "metric_metadata"},
	} {
		if tc.got.encoded != 0 || len(tc.got.drops) != 0 || len(tc.got.rejects) != 1 {
			t.Errorf("%s: encoded=%d drops=%d rejects=%+v, want 0/0/1", tc.name, tc.got.encoded, len(tc.got.drops), tc.got.rejects)
			continue
		}
		if tc.got.rejects[0].Reason != transform.ReasonNestingDepth || tc.got.rejects[0].FieldPath != tc.wantField {
			t.Errorf("%s: rejection = %+v, want Reason=%q FieldPath=%q", tc.name, tc.got.rejects[0], transform.ReasonNestingDepth, tc.wantField)
		}
	}
}

func TestStreamRowsSharedAttributesExactMaxDepthBoundaryEmittedIntact(t *testing.T) {
	const (
		maxDepth = 5
		leaf     = "stream-exact-max-depth-leaf"
	)

	buildAtDepth := func(dst pcommon.Value, depth int) {
		cur := dst
		for level := 1; level < depth; level++ {
			if level%2 == 0 {
				cur = cur.SetEmptySlice().AppendEmpty()
			} else {
				cur = cur.SetEmptyMap().PutEmpty("k")
			}
		}
		cur.SetStr(leaf)
	}

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	metricEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}

	opts := transform.Options{
		Limits:   transform.DefaultLimits(),
		Contract: schema.DefaultContract,
		Now:      func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}
	opts.Limits.MaxNestingDepth = maxDepth

	t.Run("StreamSpanRows", func(t *testing.T) {
		for _, target := range []string{"resource.attributes", "instrumentation_scope.attributes"} {
			t.Run(target, func(t *testing.T) {
				build := func(depth int) ptrace.Traces {
					td := ptrace.NewTraces()
					rs := td.ResourceSpans().AppendEmpty()
					rs.Resource().Attributes().PutStr("service.name", "svc")
					ss := rs.ScopeSpans().AppendEmpty()
					ss.Scope().SetName("scope")
					sp := ss.Spans().AppendEmpty()
					sp.SetTraceID(pcommon.TraceID([16]byte{1}))
					sp.SetSpanID(pcommon.SpanID([8]byte{1}))
					sp.SetName("op")
					sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
					if target == "resource.attributes" {
						buildAtDepth(rs.Resource().Attributes().PutEmpty("nested"), depth)
					} else {
						buildAtDepth(ss.Scope().Attributes().PutEmpty("nested"), depth)
					}
					return td
				}

				enc, _, rej, drp := transform.StreamSpanRows(build(maxDepth), opts, 1<<20, spanEnc)
				if len(enc) != 1 || len(rej) != 0 || len(drp) != 0 {
					t.Fatalf("depth=%d StreamSpanRows = (enc=%d, rej=%+v, drp=%+v), want 1/0/0", maxDepth, len(enc), rej, drp)
				}
				if !strings.Contains(string(enc[0]), leaf) {
					t.Fatalf("depth=%d StreamSpanRows dropped %s wire payload", maxDepth, target)
				}

				overEnc, _, overRej, _ := transform.StreamSpanRows(build(maxDepth+1), opts, 1<<20, spanEnc)
				if len(overEnc) != 0 || len(overRej) != 1 || overRej[0].Reason != transform.ReasonNestingDepth || overRej[0].FieldPath != target {
					t.Fatalf("depth=%d StreamSpanRows = (enc=%d, rej=%+v), want ReasonNestingDepth on %s", maxDepth+1, len(overEnc), overRej, target)
				}
			})
		}
	})

	t.Run("StreamLogRows", func(t *testing.T) {
		for _, target := range []string{"resource.attributes", "instrumentation_scope.attributes"} {
			t.Run(target, func(t *testing.T) {
				build := func(depth int) plog.Logs {
					ld := plog.NewLogs()
					rl := ld.ResourceLogs().AppendEmpty()
					rl.Resource().Attributes().PutStr("service.name", "svc")
					sl := rl.ScopeLogs().AppendEmpty()
					sl.Scope().SetName("scope")
					lr := sl.LogRecords().AppendEmpty()
					lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					lr.Body().SetStr("ok")
					if target == "resource.attributes" {
						buildAtDepth(rl.Resource().Attributes().PutEmpty("nested"), depth)
					} else {
						buildAtDepth(sl.Scope().Attributes().PutEmpty("nested"), depth)
					}
					return ld
				}

				enc, _, rej, drp := transform.StreamLogRows(build(maxDepth), opts, 1<<20, logEnc)
				if len(enc) != 1 || len(rej) != 0 || len(drp) != 0 {
					t.Fatalf("depth=%d StreamLogRows = (enc=%d, rej=%+v, drp=%+v), want 1/0/0", maxDepth, len(enc), rej, drp)
				}
				if !strings.Contains(string(enc[0]), leaf) {
					t.Fatalf("depth=%d StreamLogRows dropped %s wire payload", maxDepth, target)
				}

				overEnc, _, overRej, _ := transform.StreamLogRows(build(maxDepth+1), opts, 1<<20, logEnc)
				if len(overEnc) != 0 || len(overRej) != 1 || overRej[0].Reason != transform.ReasonNestingDepth || overRej[0].FieldPath != target {
					t.Fatalf("depth=%d StreamLogRows = (enc=%d, rej=%+v), want ReasonNestingDepth on %s", maxDepth+1, len(overEnc), overRej, target)
				}
			})
		}
	})

	t.Run("StreamMetricRows", func(t *testing.T) {
		metricMD := buildTestMessageDescriptor(t, "stream_boundary_metrics", metricEnc.Descriptor())
		for _, target := range []string{"resource.attributes", "instrumentation_scope.attributes", "metric_metadata"} {
			t.Run(target, func(t *testing.T) {
				build := func(depth int) pmetric.Metrics {
					md := pmetric.NewMetrics()
					rm := md.ResourceMetrics().AppendEmpty()
					rm.Resource().Attributes().PutStr("service.name", "svc")
					sm := rm.ScopeMetrics().AppendEmpty()
					sm.Scope().SetName("scope")
					m := sm.Metrics().AppendEmpty()
					m.SetName("boundary_metric")
					dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
					dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					dp.SetIntValue(1)
					switch target {
					case "resource.attributes":
						buildAtDepth(rm.Resource().Attributes().PutEmpty("nested"), depth)
					case "instrumentation_scope.attributes":
						buildAtDepth(sm.Scope().Attributes().PutEmpty("nested"), depth)
					case "metric_metadata":
						buildAtDepth(m.Metadata().PutEmpty("nested"), depth)
					}
					return md
				}

				mdExact := build(maxDepth)
				enc, _, rej, drp := transform.StreamMetricRows(mdExact, opts, 1<<20, metricEnc)
				if len(enc) != 1 || len(rej) != 0 || len(drp) != 0 {
					t.Fatalf("depth=%d StreamMetricRows = (enc=%d, rej=%+v, drp=%+v), want 1/0/0", maxDepth, len(enc), rej, drp)
				}
				if !strings.Contains(string(enc[0]), leaf) {
					t.Fatalf("depth=%d StreamMetricRows dropped %s wire payload", maxDepth, target)
				}
				msg := dynamicpb.NewMessage(metricMD)
				if err := proto.Unmarshal(enc[0], msg); err != nil {
					t.Fatalf("proto.Unmarshal: %v", err)
				}
				wantFPs := transform.ResolveMetricPointFingerprints(mdExact, opts)
				gotFP := msg.Get(metricMD.Fields().ByName("point_fingerprint")).String()
				if len(wantFPs) != 1 || gotFP != wantFPs[0] {
					t.Fatalf("depth=%d StreamMetricRows point_fingerprint = %q, want %v", maxDepth, gotFP, wantFPs)
				}

				overEnc, _, overRej, _ := transform.StreamMetricRows(build(maxDepth+1), opts, 1<<20, metricEnc)
				if len(overEnc) != 0 || len(overRej) != 1 || overRej[0].Reason != transform.ReasonNestingDepth || overRej[0].FieldPath != target {
					t.Fatalf("depth=%d StreamMetricRows = (enc=%d, rej=%+v), want ReasonNestingDepth on %s", maxDepth+1, len(overEnc), overRej, target)
				}
			})
		}
	})
}

// decodeFlatStringObjectJSON decodes a JSON object whose values are all
// strings into its ordered key/value pairs. Unlike json.Unmarshal into a map,
// it keeps duplicate keys so callers can reject them.
func decodeFlatStringObjectJSON(raw string) ([][2]string, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("reading opening token: %w", err)
	}
	if tok != json.Delim('{') {
		return nil, fmt.Errorf("opening token = %v, want a JSON object", tok)
	}
	var pairs [][2]string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("reading key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("key token = %v, want a string", keyTok)
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("reading value of %q: %w", key, err)
		}
		val, ok := valTok.(string)
		if !ok {
			return nil, fmt.Errorf("value of %q = %v, want a string", key, valTok)
		}
		pairs = append(pairs, [2]string{key, val})
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("reading closing token: %w", err)
	}
	if extraTok, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("trailing data after the JSON object (unexpected token %v)", extraTok)
		}
		return nil, fmt.Errorf("trailing data after the JSON object: %w", err)
	}
	return pairs, nil
}

// checkOffloadedMapJSON verifies that gotJSON is exactly the two-field object
// {payloadKey: "<offloaded:wantURI>", "password": mask}: the payload key holds
// the offload placeholder, the blocked key holds the mask, and no duplicate
// or extra field (such as an inline payload copy) remains.
func checkOffloadedMapJSON(gotJSON, payloadKey, wantURI string) error {
	pairs, err := decodeFlatStringObjectJSON(gotJSON)
	if err != nil {
		return fmt.Errorf("got %s: %w", gotJSON, err)
	}
	want := map[string]string{
		payloadKey: "<offloaded:" + wantURI + ">",
		"password": redact.DefaultMaskReplacement,
	}
	seen := map[string]bool{}
	for _, kv := range pairs {
		key, val := kv[0], kv[1]
		if seen[key] {
			return fmt.Errorf("got %s, want key %q exactly once", gotJSON, key)
		}
		seen[key] = true
		wantVal, ok := want[key]
		if !ok {
			return fmt.Errorf("got %s, want no field %q", gotJSON, key)
		}
		if val != wantVal {
			return fmt.Errorf("got %s, want %q = %q", gotJSON, key, wantVal)
		}
	}
	for _, key := range []string{payloadKey, "password"} {
		if !seen[key] {
			return fmt.Errorf("got %s, want %q = %q", gotJSON, key, want[key])
		}
	}
	return nil
}

func TestCheckOffloadedMapJSONChecksExactKeyValuePairs(t *testing.T) {
	const (
		uri         = "gs://bucket/otel/logs/2026-12-13/abc"
		placeholder = "<offloaded:" + uri + ">"
		mask        = redact.DefaultMaskReplacement
	)
	obj := func(kv ...string) string {
		parts := make([]string, 0, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			parts = append(parts, fmt.Sprintf("%q:%q", kv[i], kv[i+1]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	for _, tc := range []struct {
		name    string
		gotJSON string
		wantErr string
	}{
		{name: "exact_pairs", gotJSON: obj("body_dup", placeholder, "password", mask)},
		{name: "exact_pairs_any_order", gotJSON: obj("password", mask, "body_dup", placeholder)},
		{
			name:    "swapped_values",
			gotJSON: obj("body_dup", mask, "password", placeholder),
			wantErr: `want "body_dup" = "` + placeholder + `"`,
		},
		{
			name:    "placeholder_under_other_key",
			gotJSON: obj("other", placeholder, "password", mask),
			wantErr: `want no field "other"`,
		},
		{
			name:    "placeholder_for_other_object",
			gotJSON: obj("body_dup", "<offloaded:"+uri+"-other>", "password", mask),
			wantErr: `want "body_dup" = "` + placeholder + `"`,
		},
		{
			name:    "password_not_masked",
			gotJSON: obj("body_dup", placeholder, "password", "super-secret-value"),
			wantErr: `want "password" = "` + mask + `"`,
		},
		{
			name:    "missing_password",
			gotJSON: obj("body_dup", placeholder),
			wantErr: `want "password" = "` + mask + `"`,
		},
		{
			name:    "missing_payload_key",
			gotJSON: obj("password", mask),
			wantErr: `want "body_dup" = "` + placeholder + `"`,
		},
		{
			name:    "duplicate_payload_key_kept_inline",
			gotJSON: obj("body_dup", placeholder, "body_dup", "BBBB", "password", mask),
			wantErr: `want key "body_dup" exactly once`,
		},
		{
			name:    "extra_field",
			gotJSON: obj("body_dup", placeholder, "password", mask, "extra", "x"),
			wantErr: `want no field "extra"`,
		},
		{
			name:    "non_string_value",
			gotJSON: `{"body_dup":{"nested":"` + placeholder + `"},"password":"` + mask + `"}`,
			wantErr: "want a string",
		},
		{
			name:    "not_an_object",
			gotJSON: `["` + placeholder + `","` + mask + `"]`,
			wantErr: "want a JSON object",
		},
		{name: "empty", gotJSON: "", wantErr: "reading opening token"},
		{
			name:    "trailing_data",
			gotJSON: obj("body_dup", placeholder, "password", mask) + `{"x":"y"}`,
			wantErr: "trailing data after the JSON object (unexpected token {)",
		},
		{
			name:    "trailing_syntax_error",
			gotJSON: obj("body_dup", placeholder, "password", mask) + `garbage`,
			wantErr: "trailing data after the JSON object:",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkOffloadedMapJSON(tc.gotJSON, "body_dup", uri)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("checkOffloadedMapJSON(%s) = %v, want nil", tc.gotJSON, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkOffloadedMapJSON(%s) = %v, want error containing %q", tc.gotJSON, err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "%!") {
				t.Fatalf("checkOffloadedMapJSON(%s) formatted invalid verb: %v", tc.gotJSON, err)
			}
			if tc.name == "trailing_syntax_error" {
				var syntaxErr *json.SyntaxError
				if !errors.As(err, &syntaxErr) {
					t.Fatalf("checkOffloadedMapJSON(%s) = %v, want wrapped *json.SyntaxError", tc.gotJSON, err)
				}
			}
		})
	}
}

func TestOffloadDuplicateKeysEmitSingleObjectRefAfterRedaction(t *testing.T) {
	red, err := redact.New(redact.Config{
		BlockedKeys:     []string{"password"},
		MaxNestingDepth: 16,
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	store := offload.NewMemoryBlobStore()
	off, err := offload.New(store, offload.Options{
		Bucket:         "dedup-refs-bucket",
		Prefix:         "otel",
		MinBytes:       32,
		MaxObjectBytes: 4096,
		Now:            func() time.Time { return time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("offload.New: %v", err)
	}

	opts := transform.Options{
		Limits:           transform.DefaultLimits(),
		Now:              func() time.Time { return time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC) },
		Redactor:         red,
		PayloadOffloader: off,
		Contract:         schema.ContractV1Candidate,
	}

	firstPrompt := strings.Repeat("A", 64)
	secondPrompt := strings.Repeat("B", 64)
	firstSum := sha256.Sum256([]byte(firstPrompt))
	firstDigestHex := hex.EncodeToString(firstSum[:])
	wantLogURI := "gs://dedup-refs-bucket/otel/logs/2026-12-13/" + firstDigestHex
	wantSpanURI := "gs://dedup-refs-bucket/otel/spans/2026-12-13/" + firstDigestHex

	newIsolatedOpts := func(t *testing.T, redactLogBody bool) transform.Options {
		t.Helper()
		subRed, err := redact.New(redact.Config{
			BlockedKeys:     []string{"password"},
			MaxNestingDepth: 16,
			RedactLogBody:   redactLogBody,
		})
		if err != nil {
			t.Fatalf("redact.New(RedactLogBody=%v): %v", redactLogBody, err)
		}
		subOff, err := offload.New(offload.NewMemoryBlobStore(), offload.Options{
			Bucket:         "dedup-refs-bucket",
			Prefix:         "otel",
			MinBytes:       32,
			MaxObjectBytes: 4096,
			Now:            func() time.Time { return time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return transform.Options{
			Limits:           transform.DefaultLimits(),
			Now:              func() time.Time { return time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC) },
			Redactor:         subRed,
			PayloadOffloader: subOff,
			Contract:         schema.ContractV1Candidate,
		}
	}

	t.Run("logs_duplicate_prompt_plus_blocked_password", func(t *testing.T) {
		raw := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","attributes":[`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"password","value":{"stringValue":"super-secret-value"}}`+
			`]}]}]}]}`, firstPrompt, secondPrompt)
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalLogs: %v", err)
		}

		rows, rejects := transform.LogRows(ld, opts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want (rows=1, rejects=[])", len(rows), rejects)
		}
		rowRefs, ok := rows[0]["object_refs"].([]transform.Row)
		if !ok || len(rowRefs) != 1 {
			t.Fatalf("LogRows object_refs = %#v, want 1 entry", rows[0]["object_refs"])
		}
		if rowRefs[0]["uri"] != wantLogURI {
			t.Errorf("LogRows object_refs[0].uri = %q, want %q", rowRefs[0]["uri"], wantLogURI)
		}
		rowAttrs, _ := rows[0]["attributes"].(string)
		if err := checkOffloadedMapJSON(rowAttrs, "prompt", wantLogURI); err != nil {
			t.Errorf("LogRows attributes: %v", err)
		}

		logEnc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(logs): %v", err)
		}
		logMD := buildTestMessageDescriptor(t, "dup_offload_logs", logEnc.Descriptor())

		enc, kept, sRej, drops := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
		if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
			t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rejects=%+v, drops=%+v), want (enc=1, kept=[0], rejects=[], drops=[])", len(enc), kept, sRej, drops)
		}
		msg := dynamicpb.NewMessage(logMD)
		if err := proto.Unmarshal(enc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		refsList := msg.Get(logMD.Fields().ByName("object_refs")).List()
		if refsList.Len() != 1 {
			t.Fatalf("decoded StreamLogRows object_refs len = %d, want 1", refsList.Len())
		}
		refMsg := refsList.Get(0).Message()
		gotURI := refMsg.Get(refMsg.Descriptor().Fields().ByName("uri")).String()
		if gotURI != wantLogURI {
			t.Errorf("decoded StreamLogRows object_refs[0].uri = %q, want %q", gotURI, wantLogURI)
		}
		streamAttrs := msg.Get(logMD.Fields().ByName("attributes")).String()
		if err := checkOffloadedMapJSON(streamAttrs, "prompt", wantLogURI); err != nil {
			t.Errorf("decoded StreamLogRows attributes: %v", err)
		}
	})

	t.Run("logs_kvlist_body_duplicate_keys_plus_blocked_password", func(t *testing.T) {
		bodyOpts := newIsolatedOpts(t, true)
		raw := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"kvlistValue":{"values":[`+
			`{"key":"body_dup","value":{"stringValue":%q}},`+
			`{"key":"body_dup","value":{"stringValue":%q}},`+
			`{"key":"password","value":{"stringValue":"super-secret-value"}}`+
			`]}}}]}]}]}`, firstPrompt, secondPrompt)
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalLogs: %v", err)
		}

		rows, rejects := transform.LogRows(ld, bodyOpts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want (rows=1, rejects=[])", len(rows), rejects)
		}
		rowRefs, ok := rows[0]["object_refs"].([]transform.Row)
		if !ok || len(rowRefs) != 1 {
			t.Fatalf("LogRows object_refs = %#v, want 1 entry", rows[0]["object_refs"])
		}
		if rowRefs[0]["uri"] != wantLogURI {
			t.Errorf("LogRows object_refs[0].uri = %q, want %q", rowRefs[0]["uri"], wantLogURI)
		}
		rowBody, _ := rows[0]["body"].(string)
		if err := checkOffloadedMapJSON(rowBody, "body_dup", wantLogURI); err != nil {
			t.Errorf("LogRows body: %v", err)
		}

		logEnc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(logs): %v", err)
		}
		logMD := buildTestMessageDescriptor(t, "dup_offload_kvlist_body_logs", logEnc.Descriptor())

		enc, kept, sRej, drops := transform.StreamLogRows(ld, bodyOpts, 1<<20, logEnc)
		if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
			t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rejects=%+v, drops=%+v), want (enc=1, kept=[0], rejects=[], drops=[])", len(enc), kept, sRej, drops)
		}
		msg := dynamicpb.NewMessage(logMD)
		if err := proto.Unmarshal(enc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		refsList := msg.Get(logMD.Fields().ByName("object_refs")).List()
		if refsList.Len() != 1 {
			t.Fatalf("decoded StreamLogRows object_refs len = %d, want 1", refsList.Len())
		}
		refMsg := refsList.Get(0).Message()
		gotURI := refMsg.Get(refMsg.Descriptor().Fields().ByName("uri")).String()
		if gotURI != wantLogURI {
			t.Errorf("decoded StreamLogRows object_refs[0].uri = %q, want %q", gotURI, wantLogURI)
		}
		streamBody := msg.Get(logMD.Fields().ByName("body")).String()
		if err := checkOffloadedMapJSON(streamBody, "body_dup", wantLogURI); err != nil {
			t.Errorf("decoded StreamLogRows body: %v", err)
		}
	})

	t.Run("logs_distinct_keys_identical_content_keep_two_refs", func(t *testing.T) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Attributes().PutStr("prompt_a", firstPrompt)
		lr.Attributes().PutStr("prompt_b", firstPrompt)
		lr.Attributes().PutStr("password", "super-secret-value")

		rows, rejects := transform.LogRows(ld, opts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want (rows=1, rejects=[])", len(rows), rejects)
		}
		rowRefs, ok := rows[0]["object_refs"].([]transform.Row)
		if !ok || len(rowRefs) != 2 {
			t.Fatalf("LogRows object_refs = %#v, want 2 entries for distinct keys", rows[0]["object_refs"])
		}

		logEnc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(logs): %v", err)
		}
		logMD := buildTestMessageDescriptor(t, "distinct_offload_logs", logEnc.Descriptor())
		enc, kept, sRej, drops := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
		if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
			t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rejects=%+v, drops=%+v), want (enc=1, kept=[0], rejects=[], drops=[])", len(enc), kept, sRej, drops)
		}
		msg := dynamicpb.NewMessage(logMD)
		if err := proto.Unmarshal(enc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		if got := msg.Get(logMD.Fields().ByName("object_refs")).List().Len(); got != 2 {
			t.Fatalf("decoded StreamLogRows object_refs len = %d, want 2", got)
		}
	})

	t.Run("spans_duplicate_prompt_plus_blocked_password", func(t *testing.T) {
		raw := fmt.Sprintf(`{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000","attributes":[`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"password","value":{"stringValue":"super-secret-value"}}`+
			`]}]}]}]}`, firstPrompt, secondPrompt)
		td, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalTraces: %v", err)
		}

		rows, rejects := transform.SpanRows(td, opts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want (rows=1, rejects=[])", len(rows), rejects)
		}
		rowRefs, ok := rows[0]["object_refs"].([]transform.Row)
		if !ok || len(rowRefs) != 1 {
			t.Fatalf("SpanRows object_refs = %#v, want 1 entry", rows[0]["object_refs"])
		}
		if rowRefs[0]["uri"] != wantSpanURI {
			t.Errorf("SpanRows object_refs[0].uri = %q, want %q", rowRefs[0]["uri"], wantSpanURI)
		}
		rowAttrs, _ := rows[0]["attributes"].(string)
		if err := checkOffloadedMapJSON(rowAttrs, "prompt", wantSpanURI); err != nil {
			t.Errorf("SpanRows attributes: %v", err)
		}

		spanEnc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(spans): %v", err)
		}
		spanMD := buildTestMessageDescriptor(t, "dup_offload_spans", spanEnc.Descriptor())
		enc, kept, sRej, drops := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
		if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
			t.Fatalf("StreamSpanRows = (enc=%d, kept=%v, rejects=%+v, drops=%+v), want (enc=1, kept=[0], rejects=[], drops=[])", len(enc), kept, sRej, drops)
		}
		msg := dynamicpb.NewMessage(spanMD)
		if err := proto.Unmarshal(enc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		refsList := msg.Get(spanMD.Fields().ByName("object_refs")).List()
		if refsList.Len() != 1 {
			t.Fatalf("decoded StreamSpanRows object_refs len = %d, want 1", refsList.Len())
		}
		refMsg := refsList.Get(0).Message()
		gotURI := refMsg.Get(refMsg.Descriptor().Fields().ByName("uri")).String()
		if gotURI != wantSpanURI {
			t.Errorf("decoded StreamSpanRows object_refs[0].uri = %q, want %q", gotURI, wantSpanURI)
		}
		streamAttrs := msg.Get(spanMD.Fields().ByName("attributes")).String()
		if err := checkOffloadedMapJSON(streamAttrs, "prompt", wantSpanURI); err != nil {
			t.Errorf("decoded StreamSpanRows attributes: %v", err)
		}
	})

	t.Run("spans_event_attributes_duplicate_keys_plus_blocked_password", func(t *testing.T) {
		spanOpts := newIsolatedOpts(t, false)
		raw := fmt.Sprintf(`{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000","events":[{"timeUnixNano":"1700000000500000000","name":"ev","attributes":[`+
			`{"key":"ev_payload","value":{"stringValue":%q}},`+
			`{"key":"ev_payload","value":{"stringValue":%q}},`+
			`{"key":"password","value":{"stringValue":"super-secret-value"}}`+
			`]}]}]}]}]}`, firstPrompt, secondPrompt)
		td, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalTraces: %v", err)
		}

		rows, rejects := transform.SpanRows(td, spanOpts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want (rows=1, rejects=[])", len(rows), rejects)
		}
		rowRefs, ok := rows[0]["object_refs"].([]transform.Row)
		if !ok || len(rowRefs) != 1 {
			t.Fatalf("SpanRows object_refs = %#v, want 1 entry", rows[0]["object_refs"])
		}
		if rowRefs[0]["uri"] != wantSpanURI {
			t.Errorf("SpanRows object_refs[0].uri = %q, want %q", rowRefs[0]["uri"], wantSpanURI)
		}
		rowEvents, ok := rows[0]["events"].([]transform.Row)
		if !ok || len(rowEvents) != 1 {
			t.Fatalf("SpanRows events = %#v, want 1 event", rows[0]["events"])
		}
		rowEvAttrs, _ := rowEvents[0]["attributes"].(string)
		if err := checkOffloadedMapJSON(rowEvAttrs, "ev_payload", wantSpanURI); err != nil {
			t.Errorf("SpanRows events[0].attributes: %v", err)
		}

		spanEnc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(spans): %v", err)
		}
		spanMD := buildTestMessageDescriptor(t, "dup_offload_span_events", spanEnc.Descriptor())
		enc, kept, sRej, drops := transform.StreamSpanRows(td, spanOpts, 1<<20, spanEnc)
		if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
			t.Fatalf("StreamSpanRows = (enc=%d, kept=%v, rejects=%+v, drops=%+v), want (enc=1, kept=[0], rejects=[], drops=[])", len(enc), kept, sRej, drops)
		}
		msg := dynamicpb.NewMessage(spanMD)
		if err := proto.Unmarshal(enc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		refsList := msg.Get(spanMD.Fields().ByName("object_refs")).List()
		if refsList.Len() != 1 {
			t.Fatalf("decoded StreamSpanRows object_refs len = %d, want 1", refsList.Len())
		}
		refMsg := refsList.Get(0).Message()
		gotURI := refMsg.Get(refMsg.Descriptor().Fields().ByName("uri")).String()
		if gotURI != wantSpanURI {
			t.Errorf("decoded StreamSpanRows object_refs[0].uri = %q, want %q", gotURI, wantSpanURI)
		}
		eventsList := msg.Get(spanMD.Fields().ByName("events")).List()
		if eventsList.Len() != 1 {
			t.Fatalf("decoded StreamSpanRows events len = %d, want 1", eventsList.Len())
		}
		evMsg := eventsList.Get(0).Message()
		streamEvAttrs := evMsg.Get(evMsg.Descriptor().Fields().ByName("attributes")).String()
		if err := checkOffloadedMapJSON(streamEvAttrs, "ev_payload", wantSpanURI); err != nil {
			t.Errorf("decoded StreamSpanRows events[0].attributes: %v", err)
		}
	})

	t.Run("spans_link_attributes_duplicate_keys_plus_blocked_password", func(t *testing.T) {
		spanOpts := newIsolatedOpts(t, false)
		raw := fmt.Sprintf(`{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000","links":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060709","attributes":[`+
			`{"key":"link_payload","value":{"stringValue":%q}},`+
			`{"key":"link_payload","value":{"stringValue":%q}},`+
			`{"key":"password","value":{"stringValue":"super-secret-value"}}`+
			`]}]}]}]}]}`, firstPrompt, secondPrompt)
		td, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalTraces: %v", err)
		}

		rows, rejects := transform.SpanRows(td, spanOpts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want (rows=1, rejects=[])", len(rows), rejects)
		}
		rowRefs, ok := rows[0]["object_refs"].([]transform.Row)
		if !ok || len(rowRefs) != 1 {
			t.Fatalf("SpanRows object_refs = %#v, want 1 entry", rows[0]["object_refs"])
		}
		if rowRefs[0]["uri"] != wantSpanURI {
			t.Errorf("SpanRows object_refs[0].uri = %q, want %q", rowRefs[0]["uri"], wantSpanURI)
		}
		rowLinks, ok := rows[0]["links"].([]transform.Row)
		if !ok || len(rowLinks) != 1 {
			t.Fatalf("SpanRows links = %#v, want 1 link", rows[0]["links"])
		}
		rowLinkAttrs, _ := rowLinks[0]["attributes"].(string)
		if err := checkOffloadedMapJSON(rowLinkAttrs, "link_payload", wantSpanURI); err != nil {
			t.Errorf("SpanRows links[0].attributes: %v", err)
		}

		spanEnc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(spans): %v", err)
		}
		spanMD := buildTestMessageDescriptor(t, "dup_offload_span_links", spanEnc.Descriptor())
		enc, kept, sRej, drops := transform.StreamSpanRows(td, spanOpts, 1<<20, spanEnc)
		if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
			t.Fatalf("StreamSpanRows = (enc=%d, kept=%v, rejects=%+v, drops=%+v), want (enc=1, kept=[0], rejects=[], drops=[])", len(enc), kept, sRej, drops)
		}
		msg := dynamicpb.NewMessage(spanMD)
		if err := proto.Unmarshal(enc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		refsList := msg.Get(spanMD.Fields().ByName("object_refs")).List()
		if refsList.Len() != 1 {
			t.Fatalf("decoded StreamSpanRows object_refs len = %d, want 1", refsList.Len())
		}
		refMsg := refsList.Get(0).Message()
		gotURI := refMsg.Get(refMsg.Descriptor().Fields().ByName("uri")).String()
		if gotURI != wantSpanURI {
			t.Errorf("decoded StreamSpanRows object_refs[0].uri = %q, want %q", gotURI, wantSpanURI)
		}
		linksList := msg.Get(spanMD.Fields().ByName("links")).List()
		if linksList.Len() != 1 {
			t.Fatalf("decoded StreamSpanRows links len = %d, want 1", linksList.Len())
		}
		lkMsg := linksList.Get(0).Message()
		streamLinkAttrs := lkMsg.Get(lkMsg.Descriptor().Fields().ByName("attributes")).String()
		if err := checkOffloadedMapJSON(streamLinkAttrs, "link_payload", wantSpanURI); err != nil {
			t.Errorf("decoded StreamSpanRows links[0].attributes: %v", err)
		}
	})
}

type countingEnvelopeOffloader struct {
	inner             transform.EnvelopePayloadOffloader
	conc              int
	offloadResCalls   atomic.Int64
	offloadScopeCalls atomic.Int64
	offloadSpanCalls  atomic.Int64
	offloadLogCalls   atomic.Int64
	resErr            error
	scopeErr          error
}

func (c *countingEnvelopeOffloader) OffloadSpan(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return c.inner.OffloadSpan(ctx, span, res, scope)
}

func (c *countingEnvelopeOffloader) OffloadLog(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return c.inner.OffloadLog(ctx, lr, res, scope)
}

type envCountingBlobStore struct {
	*offload.MemoryBlobStore
	writes atomic.Int64
}

func newEnvCountingBlobStore() *envCountingBlobStore {
	return &envCountingBlobStore{MemoryBlobStore: offload.NewMemoryBlobStore()}
}

func (s *envCountingBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	s.writes.Add(1)
	return s.MemoryBlobStore.WriteObject(ctx, bucket, object, contentType, data)
}

func (s *envCountingBlobStore) WriteCount() int {
	return int(s.writes.Load())
}

func (c *countingEnvelopeOffloader) MaxConcurrency() int {
	if c.conc > 0 {
		return c.conc
	}
	if cp, ok := c.inner.(transform.ConcurrentPayloadOffloader); ok {
		return cp.MaxConcurrency()
	}
	return 1
}

func (c *countingEnvelopeOffloader) HasEligibleResource(res pcommon.Resource) bool {
	return c.inner.HasEligibleResource(res)
}

func (c *countingEnvelopeOffloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	return c.inner.HasEligibleScope(scope)
}

func (c *countingEnvelopeOffloader) HasEligibleSpanRecord(span ptrace.Span) bool {
	return c.inner.HasEligibleSpanRecord(span)
}

func (c *countingEnvelopeOffloader) HasEligibleLogRecord(lr plog.LogRecord) bool {
	return c.inner.HasEligibleLogRecord(lr)
}

func (c *countingEnvelopeOffloader) OffloadResource(ctx context.Context, signal string, res pcommon.Resource) ([]transform.PayloadRef, bool, error) {
	c.offloadResCalls.Add(1)
	if c.resErr != nil {
		return nil, false, c.resErr
	}
	return c.inner.OffloadResource(ctx, signal, res)
}

func (c *countingEnvelopeOffloader) OffloadScope(ctx context.Context, signal string, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, bool, error) {
	c.offloadScopeCalls.Add(1)
	if c.scopeErr != nil {
		return nil, false, c.scopeErr
	}
	return c.inner.OffloadScope(ctx, signal, scope)
}

func (c *countingEnvelopeOffloader) OffloadSpanRecordTracked(ctx context.Context, span ptrace.Span) (transform.OffloadReport, error) {
	c.offloadSpanCalls.Add(1)
	return c.inner.OffloadSpanRecordTracked(ctx, span)
}

func (c *countingEnvelopeOffloader) OffloadLogRecordTracked(ctx context.Context, lr plog.LogRecord) (transform.OffloadReport, error) {
	c.offloadLogCalls.Add(1)
	return c.inner.OffloadLogRecordTracked(ctx, lr)
}

func decodeObjectRefURIsAndInsertID(t *testing.T, raw []byte, md protoreflect.MessageDescriptor) ([]string, string) {
	t.Helper()
	msg := dynamicpb.NewMessage(md)
	if err := proto.Unmarshal(raw, msg); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	list := msg.Get(md.Fields().ByName("object_refs")).List()
	out := make([]string, list.Len())
	for i := 0; i < list.Len(); i++ {
		rm := list.Get(i).Message()
		d := rm.Descriptor().Fields()
		out[i] = rm.Get(d.ByName("uri")).String()
	}
	var insertID string
	if f := md.Fields().ByName("insert_id"); f != nil && msg.Has(f) {
		insertID = msg.Get(f).String()
	}
	return out, insertID
}

func TestEnvelopeOffloadLogObjectRefsOrderMatchesTracked(t *testing.T) {
	fixedTime := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	newOff := func(t *testing.T) *offload.Offloader {
		t.Helper()
		off, err := offload.New(offload.NewMemoryBlobStore(), offload.Options{
			Bucket:         "order-bucket",
			Prefix:         "otel",
			MinBytes:       32,
			MaxObjectBytes: 4096,
			MaxConcurrency: 4,
			Now:            func() time.Time { return fixedTime },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return off
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "order-svc")
	rl.Resource().Attributes().PutStr("res.blob", strings.Repeat("R", 64))
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("order-scope")
	sl.Scope().Attributes().PutStr("scope.blob", strings.Repeat("S", 64))
	lr := sl.LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	bodyMap := lr.Body().SetEmptyMap()
	bodyMap.PutStr("b_first", strings.Repeat("1", 64))
	bodyMap.PutStr("b_second", strings.Repeat("2", 64))
	lr.Attributes().PutStr("attr.blob", strings.Repeat("A", 64))

	// Compute reference ordering from OffloadLogTracked on cloned inputs.
	refLR := plog.NewLogRecord()
	lr.CopyTo(refLR)
	refRes := pcommon.NewResource()
	rl.Resource().CopyTo(refRes)
	refScope := pcommon.NewInstrumentationScope()
	sl.Scope().CopyTo(refScope)
	wantReport, err := newOff(t).OffloadLogTracked(context.Background(), refLR, refRes, refScope)
	if err != nil {
		t.Fatalf("OffloadLogTracked: %v", err)
	}
	wantURIs := make([]string, len(wantReport.Refs))
	for i, r := range wantReport.Refs {
		wantURIs[i] = r.ObjectRef.URI
	}
	if len(wantURIs) != 5 {
		t.Fatalf("wantURIs len = %d, want 5 (%v)", len(wantURIs), wantURIs)
	}

	spy := &countingEnvelopeOffloader{inner: newOff(t), conc: 4}
	opts := transform.Options{
		Limits:           transform.DefaultLimits(),
		Now:              func() time.Time { return fixedTime },
		PayloadOffloader: spy,
		Contract:         schema.ContractV1Candidate,
	}
	rows, rejects := transform.LogRows(ld, opts)
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("LogRows = (%d, %+v), want (1, [])", len(rows), rejects)
	}
	if spy.offloadResCalls.Load() != 1 || spy.offloadScopeCalls.Load() != 1 || spy.offloadLogCalls.Load() != 1 {
		t.Fatalf("LogRows envelope calls = (res=%d, scope=%d, rec=%d), want (1, 1, 1)",
			spy.offloadResCalls.Load(), spy.offloadScopeCalls.Load(), spy.offloadLogCalls.Load())
	}
	gotRowRefs := rows[0]["object_refs"].([]transform.Row)
	gotRowURIs := make([]string, len(gotRowRefs))
	for i, r := range gotRowRefs {
		gotRowURIs[i] = r["uri"].(string)
	}
	if !slices.Equal(gotRowURIs, wantURIs) {
		t.Fatalf("LogRows object_refs URIs = %v, want %v", gotRowURIs, wantURIs)
	}

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := buildTestMessageDescriptor(t, "env_order_logs", logEnc.Descriptor())
	streamSpy := &countingEnvelopeOffloader{inner: newOff(t), conc: 4}
	opts.PayloadOffloader = streamSpy
	enc, kept, sRej, drops := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
	if len(enc) != 1 || !slices.Equal(kept, []int{0}) || len(sRej) != 0 || len(drops) != 0 {
		t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rej=%+v, drops=%+v)", len(enc), kept, sRej, drops)
	}
	gotStreamURIs, _ := decodeObjectRefURIsAndInsertID(t, enc[0], logMD)
	if !slices.Equal(gotStreamURIs, wantURIs) {
		t.Fatalf("StreamLogRows object_refs URIs = %v, want %v", gotStreamURIs, wantURIs)
	}
}

func TestEnvelopeOffloadThreeStepLifecycleConcurrentRace(t *testing.T) {
	const batchSize = 100
	fixedTime := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 140 // inline ceiling 140B (> 120B <offloaded:...> URI); offload threshold 200B -> [141..199] is ineligible oversized!

	newSpy := func(t *testing.T) (*countingEnvelopeOffloader, *envCountingBlobStore) {
		t.Helper()
		store := newEnvCountingBlobStore()
		off, err := offload.New(store, offload.Options{
			Bucket:         "lifecycle-bucket",
			Prefix:         "otel",
			MinBytes:       200,
			MaxObjectBytes: 4096,
			MaxConcurrency: 4,
			Now:            func() time.Time { return fixedTime },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return &countingEnvelopeOffloader{inner: off, conc: 4}, store
	}

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}

	t.Run("ineligible_170B_resource_rejected_with_zero_resource_encodes", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("ineligible.res", strings.Repeat("x", 170))
		ss := rs.ScopeSpans().AppendEmpty()
		for i := range batchSize {
			sp := ss.Spans().AppendEmpty()
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
			sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		}

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("ineligible.res", strings.Repeat("x", 170))
		sl := rl.ScopeLogs().AppendEmpty()
		for i := range batchSize {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			lr.Body().SetStr("small")
		}

		for _, mode := range []string{"span_rows", "span_stream", "log_rows", "log_stream"} {
			spy, store := newSpy(t)
			var resEnc, scopeEnc, recEnc, shaCalls, envChecks atomic.Int64
			opts := transform.WithTestHooks(transform.Options{
				Limits:             lim,
				Now:                func() time.Time { return fixedTime },
				PayloadOffloader:   spy,
				Contract:           schema.ContractV1Candidate,
				SynthesizeInsertID: true,
			},
				func() { resEnc.Add(1) },
				func() { scopeEnc.Add(1) },
				func() { recEnc.Add(1) },
				func() { shaCalls.Add(1) },
				func() { envChecks.Add(1) },
			)

			var rej []transform.Rejection
			switch mode {
			case "span_rows":
				rows, r := transform.SpanRows(td, opts)
				if len(rows) != 0 {
					t.Fatalf("%s rows = %d, want 0", mode, len(rows))
				}
				rej = r
			case "span_stream":
				enc, _, r, _ := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
				if len(enc) != 0 {
					t.Fatalf("%s enc = %d, want 0", mode, len(enc))
				}
				rej = r
			case "log_rows":
				rows, r := transform.LogRows(ld, opts)
				if len(rows) != 0 {
					t.Fatalf("%s rows = %d, want 0", mode, len(rows))
				}
				rej = r
			case "log_stream":
				enc, _, r, _ := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
				if len(enc) != 0 {
					t.Fatalf("%s enc = %d, want 0", mode, len(enc))
				}
				rej = r
			}
			if len(rej) != batchSize || rej[0].Reason != transform.ReasonValueSize || rej[0].FieldPath != "resource.attributes" {
				t.Fatalf("%s rejects = (len=%d, first=%+v), want %d ReasonValueSize(resource.attributes)", mode, len(rej), rej, batchSize)
			}
			if resEnc.Load() != 0 || scopeEnc.Load() != 0 || recEnc.Load() != 0 || shaCalls.Load() != 0 {
				t.Fatalf("%s hooks = (res=%d, scope=%d, rec=%d, sha=%d), want all 0",
					mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), shaCalls.Load())
			}
			if store.WriteCount() != 0 {
				t.Fatalf("%s store writes = %d, want 0", mode, store.WriteCount())
			}
		}
	})

	t.Run("eligible_300B_resource_offloaded_once_and_encoded_once_across_100_children", func(t *testing.T) {
		wantResVal := strings.Repeat("R", 300)
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "conc-svc")
		rs.Resource().Attributes().PutStr("big.res", wantResVal)
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName("conc-scope")
		for i := range batchSize {
			sp := ss.Spans().AppendEmpty()
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
			sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
			if i%10 == 0 {
				sp.Attributes().PutStr("child.big", fmt.Sprintf("%s-%03d", strings.Repeat("C", 296), i))
			} else {
				sp.Attributes().PutStr("child.small", "ok")
			}
		}

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "conc-svc")
		rl.Resource().Attributes().PutStr("big.res", wantResVal)
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName("conc-scope")
		for i := range batchSize {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			if i%10 == 0 {
				lr.Body().SetStr(fmt.Sprintf("%s-%03d", strings.Repeat("B", 296), i))
			} else {
				lr.Body().SetStr("small")
			}
		}

		for _, mode := range []string{"span_rows", "span_stream", "log_rows", "log_stream"} {
			spy, store := newSpy(t)
			var resEnc, scopeEnc, recEnc, envChecks atomic.Int64
			opts := transform.WithTestHooks(transform.Options{
				Limits:             lim,
				Now:                func() time.Time { return fixedTime },
				PayloadOffloader:   spy,
				Contract:           schema.ContractV1Candidate,
				SynthesizeInsertID: true,
			},
				func() { resEnc.Add(1) },
				func() { scopeEnc.Add(1) },
				func() { recEnc.Add(1) },
				nil,
				func() { envChecks.Add(1) },
			)

			switch mode {
			case "span_rows":
				rows, rej := transform.SpanRows(td, opts)
				if len(rej) != 0 || len(rows) != batchSize {
					t.Fatalf("%s = (%d, %+v), want (%d, [])", mode, len(rows), rej, batchSize)
				}
			case "span_stream":
				enc, kept, rej, drops := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
				if len(rej) != 0 || len(drops) != 0 || len(enc) != batchSize || len(kept) != batchSize {
					t.Fatalf("%s = (%d, %d, %+v, %+v)", mode, len(enc), len(kept), rej, drops)
				}
			case "log_rows":
				rows, rej := transform.LogRows(ld, opts)
				if len(rej) != 0 || len(rows) != batchSize {
					t.Fatalf("%s = (%d, %+v), want (%d, [])", mode, len(rows), rej, batchSize)
				}
			case "log_stream":
				enc, kept, rej, drops := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
				if len(rej) != 0 || len(drops) != 0 || len(enc) != batchSize || len(kept) != batchSize {
					t.Fatalf("%s = (%d, %d, %+v, %+v)", mode, len(enc), len(kept), rej, drops)
				}
			}

			if spy.offloadResCalls.Load() != 1 {
				t.Fatalf("%s OffloadResource calls = %d, want 1", mode, spy.offloadResCalls.Load())
			}
			if resEnc.Load() != 1 || scopeEnc.Load() != 1 || recEnc.Load() != batchSize {
				t.Fatalf("%s encode hooks = (res=%d, scope=%d, rec=%d), want (1, 1, %d)",
					mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), batchSize)
			}
			// 1 shared resource blob + 10 distinct child blobs = 11 writes.
			if store.WriteCount() != 11 {
				t.Fatalf("%s store WriteCount = %d, want 11", mode, store.WriteCount())
			}
		}

		// Caller's input resource must remain unmutated.
		if got, _ := rs.Resource().Attributes().Get("big.res"); got.Str() != wantResVal {
			t.Fatalf("caller span resource mutated: got len=%d", len(got.Str()))
		}
		if got, _ := rl.Resource().Attributes().Get("big.res"); got.Str() != wantResVal {
			t.Fatalf("caller log resource mutated: got len=%d", len(got.Str()))
		}
	})
}

func TestEnvelopeOffload1000RecordsDedupAndInsertIDFidelity(t *testing.T) {
	const batchSize = 1000
	fixedTime := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	bigServiceName := "checkout-service-" + strings.Repeat("n", 260)
	bigResAttr := strings.Repeat("R", 300)
	bigScopeAttr := strings.Repeat("S", 300)

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
	rl.Resource().Attributes().PutStr("service.name", bigServiceName)
	rl.Resource().Attributes().PutStr("res.prompt_template", bigResAttr)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
	sl.Scope().SetName("genai.logger")
	sl.Scope().Attributes().PutStr("scope.system_instruction", bigScopeAttr)
	for i := range batchSize {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
		lr.Body().SetStr(fmt.Sprintf("msg-%d", i))
	}

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", bigServiceName)
	rs.Resource().Attributes().PutStr("res.prompt_template", bigResAttr)
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("genai.tracer")
	ss.Scope().Attributes().PutStr("scope.system_instruction", bigScopeAttr)
	for i := range batchSize {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, byte(i >> 8), byte(i), 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, byte(i >> 8), byte(i + 1)})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}

	// Compute reference pre-offload insert_ids without any PayloadOffloader.
	baseOpts := transform.Options{
		Limits:             transform.DefaultLimits(),
		Now:                func() time.Time { return fixedTime },
		Contract:           schema.ContractV1Candidate,
		SynthesizeInsertID: true,
	}
	wantLogRows, wantRej := transform.LogRows(ld, baseOpts)
	if len(wantRej) != 0 || len(wantLogRows) != batchSize {
		t.Fatalf("reference LogRows = (%d, %+v)", len(wantLogRows), wantRej)
	}

	newSpy := func(t *testing.T) (*countingEnvelopeOffloader, *envCountingBlobStore) {
		t.Helper()
		store := newEnvCountingBlobStore()
		off, err := offload.New(store, offload.Options{
			Bucket:         "dedup1000-bucket",
			Prefix:         "otel",
			MinBytes:       200,
			MaxObjectBytes: 4096,
			MaxConcurrency: 4,
			Now:            func() time.Time { return fixedTime },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return &countingEnvelopeOffloader{inner: off, conc: 4}, store
	}

	// Keep MaxValueBytes between len(bigServiceName) (277) and len(bigResAttr) /
	// len(bigScopeAttr) (300) with MinBytes=200: resource.attributes["service.name"]
	// is still offloaded while inline service_name satisfies MaxValueBytes, and
	// bigResAttr/bigScopeAttr still require offload to pass post-offload limits.
	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 280

	// 1. LogRows 1,000-record verification.
	spyLogs, storeLogs := newSpy(t)
	var resEnc, scopeEnc, recEnc, shaCalls, envChecks atomic.Int64
	logOpts := transform.WithTestHooks(transform.Options{
		Limits:             lim,
		Now:                func() time.Time { return fixedTime },
		PayloadOffloader:   spyLogs,
		Contract:           schema.ContractV1Candidate,
		SynthesizeInsertID: true,
	},
		func() { resEnc.Add(1) },
		func() { scopeEnc.Add(1) },
		func() { recEnc.Add(1) },
		func() { shaCalls.Add(1) },
		func() { envChecks.Add(1) },
	)
	gotLogRows, gotLogRej := transform.LogRows(ld, logOpts)
	if len(gotLogRej) != 0 || len(gotLogRows) != batchSize {
		t.Fatalf("LogRows = (%d, %+v), want (%d, [])", len(gotLogRows), gotLogRej, batchSize)
	}
	if resEnc.Load() != 1 || scopeEnc.Load() != 1 || recEnc.Load() != batchSize || envChecks.Load() != 2 {
		t.Fatalf("LogRows hooks = (res=%d, scope=%d, rec=%d, envChecks=%d), want (1, 1, %d, 2)",
			resEnc.Load(), scopeEnc.Load(), recEnc.Load(), envChecks.Load(), batchSize)
	}
	if spyLogs.offloadResCalls.Load() != 1 || spyLogs.offloadScopeCalls.Load() != 1 || spyLogs.offloadLogCalls.Load() != 0 {
		t.Fatalf("LogRows offload calls = (res=%d, scope=%d, rec=%d), want (1, 1, 0)",
			spyLogs.offloadResCalls.Load(), spyLogs.offloadScopeCalls.Load(), spyLogs.offloadLogCalls.Load())
	}
	// 2 resource blobs (service.name + res.prompt_template) + 1 scope blob = 3 writes.
	if storeLogs.WriteCount() != 3 {
		t.Fatalf("LogRows store WriteCount = %d, want 3", storeLogs.WriteCount())
	}
	for i := range batchSize {
		if gotLogRows[i]["insert_id"] != wantLogRows[i]["insert_id"] {
			t.Fatalf("LogRows[%d] insert_id = %v, want %v (must match pre-offload origin)",
				i, gotLogRows[i]["insert_id"], wantLogRows[i]["insert_id"])
		}
		if gotLogRows[i]["service_name"] != bigServiceName {
			t.Fatalf("LogRows[%d] service_name = %v, want pre-offload %q",
				i, gotLogRows[i]["service_name"], bigServiceName)
		}
	}

	// 2. StreamLogRows 1,000-record verification.
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := buildTestMessageDescriptor(t, "dedup1000_logs", logEnc.Descriptor())
	spyStreamLogs, storeStreamLogs := newSpy(t)
	resEnc.Store(0)
	scopeEnc.Store(0)
	recEnc.Store(0)
	envChecks.Store(0)
	logOpts.PayloadOffloader = spyStreamLogs
	encLogs, keptLogs, sLogRej, lDrops := transform.StreamLogRows(ld, logOpts, 1<<20, logEnc)
	if len(sLogRej) != 0 || len(lDrops) != 0 || len(encLogs) != batchSize || len(keptLogs) != batchSize {
		t.Fatalf("StreamLogRows = (%d, %d, %+v, %+v)", len(encLogs), len(keptLogs), sLogRej, lDrops)
	}
	if resEnc.Load() != 1 || scopeEnc.Load() != 1 || recEnc.Load() != batchSize || envChecks.Load() != 2 {
		t.Fatalf("StreamLogRows hooks = (res=%d, scope=%d, rec=%d, envChecks=%d), want (1, 1, %d, 2)",
			resEnc.Load(), scopeEnc.Load(), recEnc.Load(), envChecks.Load(), batchSize)
	}
	if spyStreamLogs.offloadResCalls.Load() != 1 || spyStreamLogs.offloadScopeCalls.Load() != 1 || storeStreamLogs.WriteCount() != 3 {
		t.Fatalf("StreamLogRows offload = (res=%d, scope=%d, writes=%d), want (1, 1, 3)",
			spyStreamLogs.offloadResCalls.Load(), spyStreamLogs.offloadScopeCalls.Load(), storeStreamLogs.WriteCount())
	}
	for i := range batchSize {
		_, gotInsertID := decodeObjectRefURIsAndInsertID(t, encLogs[i], logMD)
		if gotInsertID != wantLogRows[i]["insert_id"] {
			t.Fatalf("StreamLogRows[%d] insert_id = %q, want %v", i, gotInsertID, wantLogRows[i]["insert_id"])
		}
	}

	// 3. SpanRows + StreamSpanRows 1,000-record verification.
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	for _, mode := range []string{"rows", "stream"} {
		spySpans, storeSpans := newSpy(t)
		resEnc.Store(0)
		scopeEnc.Store(0)
		recEnc.Store(0)
		envChecks.Store(0)
		spanOpts := transform.WithTestHooks(transform.Options{
			Limits:           lim,
			Now:              func() time.Time { return fixedTime },
			PayloadOffloader: spySpans,
			Contract:         schema.ContractV1Candidate,
		},
			func() { resEnc.Add(1) },
			func() { scopeEnc.Add(1) },
			func() { recEnc.Add(1) },
			nil,
			func() { envChecks.Add(1) },
		)
		if mode == "rows" {
			sRows, sRej := transform.SpanRows(td, spanOpts)
			if len(sRej) != 0 || len(sRows) != batchSize {
				t.Fatalf("SpanRows = (%d, %+v)", len(sRows), sRej)
			}
			if sRows[0]["service_name"] != bigServiceName {
				t.Fatalf("SpanRows service_name = %v, want pre-offload %q", sRows[0]["service_name"], bigServiceName)
			}
		} else {
			sEnc, sKept, sRej, sDrops := transform.StreamSpanRows(td, spanOpts, 1<<20, spanEnc)
			if len(sRej) != 0 || len(sDrops) != 0 || len(sEnc) != batchSize || len(sKept) != batchSize {
				t.Fatalf("StreamSpanRows = (%d, %d, %+v, %+v)", len(sEnc), len(sKept), sRej, sDrops)
			}
		}
		if resEnc.Load() != 1 || scopeEnc.Load() != 1 || recEnc.Load() != batchSize || envChecks.Load() != 2 {
			t.Fatalf("spans(%s) hooks = (res=%d, scope=%d, rec=%d, envChecks=%d), want (1, 1, %d, 2)",
				mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), envChecks.Load(), batchSize)
		}
		if spySpans.offloadResCalls.Load() != 1 || spySpans.offloadScopeCalls.Load() != 1 || storeSpans.WriteCount() != 3 {
			t.Fatalf("spans(%s) offload = (res=%d, scope=%d, writes=%d), want (1, 1, 3)",
				mode, spySpans.offloadResCalls.Load(), spySpans.offloadScopeCalls.Load(), storeSpans.WriteCount())
		}
	}
}

func TestEnvelopeOffloadSkipsUploadsWhenAllChildrenStructurallyInvalid(t *testing.T) {
	fixedTime := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	store := newEnvCountingBlobStore()
	off, err := offload.New(store, offload.Options{
		Bucket:         "invalid-children-bucket",
		Prefix:         "otel",
		MinBytes:       100,
		MaxObjectBytes: 4096,
		MaxConcurrency: 4,
		Now:            func() time.Time { return fixedTime },
	})
	if err != nil {
		t.Fatalf("offload.New: %v", err)
	}
	spy := &countingEnvelopeOffloader{inner: off, conc: 4}
	lim := transform.DefaultLimits()
	lim.MaxAttributeCount = 2

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("big.res", strings.Repeat("R", 256))
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().Attributes().PutStr("big.scope", strings.Repeat("S", 256))
	for i := range 20 {
		sp := ss.Spans().AppendEmpty()
		if i%2 == 0 {
			// Contract error: empty trace_id.
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
			sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		} else {
			// Pre-offload structural limit error: child attribute count > 2.
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
			sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
			sp.Attributes().PutInt("a", 1)
			sp.Attributes().PutInt("b", 2)
			sp.Attributes().PutInt("c", 3)
		}
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("big.res", strings.Repeat("R", 256))
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().Attributes().PutStr("big.scope", strings.Repeat("S", 256))
	for i := range 20 {
		lr := sl.LogRecords().AppendEmpty()
		if i%2 == 0 {
			lr.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))
		} else {
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Attributes().PutInt("a", 1)
			lr.Attributes().PutInt("b", 2)
			lr.Attributes().PutInt("c", 3)
		}
	}

	var resEnc, scopeEnc atomic.Int64
	opts := transform.WithTestHooks(transform.Options{
		Limits:           lim,
		Now:              func() time.Time { return fixedTime },
		PayloadOffloader: spy,
	},
		func() { resEnc.Add(1) },
		func() { scopeEnc.Add(1) },
		nil, nil, nil,
	)

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	if rows, rej := transform.SpanRows(td, opts); len(rows) != 0 || len(rej) != 20 {
		t.Fatalf("SpanRows = (%d, %d), want (0, 20)", len(rows), len(rej))
	}
	if enc, _, rej, _ := transform.StreamSpanRows(td, opts, 1<<20, spanEnc); len(enc) != 0 || len(rej) != 20 {
		t.Fatalf("StreamSpanRows = (%d, %d), want (0, 20)", len(enc), len(rej))
	}
	if rows, rej := transform.LogRows(ld, opts); len(rows) != 0 || len(rej) != 20 {
		t.Fatalf("LogRows = (%d, %d), want (0, 20)", len(rows), len(rej))
	}
	if enc, _, rej, _ := transform.StreamLogRows(ld, opts, 1<<20, logEnc); len(enc) != 0 || len(rej) != 20 {
		t.Fatalf("StreamLogRows = (%d, %d), want (0, 20)", len(enc), len(rej))
	}
	if store.WriteCount() != 0 || spy.offloadResCalls.Load() != 0 || spy.offloadScopeCalls.Load() != 0 {
		t.Fatalf("uploads = (writes=%d, resCalls=%d, scopeCalls=%d), want all 0",
			store.WriteCount(), spy.offloadResCalls.Load(), spy.offloadScopeCalls.Load())
	}
	if resEnc.Load() != 0 || scopeEnc.Load() != 0 {
		t.Fatalf("encode hooks = (res=%d, scope=%d), want (0, 0)", resEnc.Load(), scopeEnc.Load())
	}
}

func TestEnvelopeOffloadErrorInjectionSkipsValidChildrenOnly(t *testing.T) {
	fixedTime := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	lim := transform.DefaultLimits()
	lim.MaxAttributeCount = 2

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("big.res", strings.Repeat("R", 256))
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().Attributes().PutStr("big.scope", strings.Repeat("S", 256))
	for i := range 5 {
		sp := ss.Spans().AppendEmpty()
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		switch i {
		case 1:
			// Missing trace_id -> rejected structurally.
		case 3:
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
			sp.Attributes().PutInt("a", 1)
			sp.Attributes().PutInt("b", 2)
			sp.Attributes().PutInt("c", 3) // Over attribute count -> rejected structurally.
		default:
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
		}
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("big.res", strings.Repeat("R", 256))
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().Attributes().PutStr("big.scope", strings.Repeat("S", 256))
	for i := range 5 {
		lr := sl.LogRecords().AppendEmpty()
		switch i {
		case 1:
			lr.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))
		case 3:
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Attributes().PutInt("a", 1)
			lr.Attributes().PutInt("b", 2)
			lr.Attributes().PutInt("c", 3)
		default:
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			lr.Body().SetStr("ok")
		}
	}

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	boom := errors.New("transient gcs failure")

	for _, failAt := range []string{"resource", "scope"} {
		for _, conc := range []int{1, 4} {
			for _, mode := range []string{"span_rows", "span_stream", "log_rows", "log_stream"} {
				t.Run(fmt.Sprintf("%s_conc%d_%s", failAt, conc, mode), func(t *testing.T) {
					off, err := offload.New(offload.NewMemoryBlobStore(), offload.Options{
						Bucket:         "err-bucket",
						Prefix:         "otel",
						MinBytes:       100,
						MaxObjectBytes: 4096,
						MaxConcurrency: conc,
						Now:            func() time.Time { return fixedTime },
					})
					if err != nil {
						t.Fatalf("offload.New: %v", err)
					}
					spy := &countingEnvelopeOffloader{inner: off, conc: conc}
					if failAt == "resource" {
						spy.resErr = boom
					} else {
						spy.scopeErr = boom
					}

					var errIdx []int
					var mu sync.Mutex
					opts := transform.Options{
						Limits:           lim,
						Now:              func() time.Time { return fixedTime },
						PayloadOffloader: spy,
						OnOffloadError: func(index int, gotErr error) {
							if !errors.Is(gotErr, boom) {
								t.Errorf("OnOffloadError(%d) err = %v, want %v", index, gotErr, boom)
							}
							mu.Lock()
							errIdx = append(errIdx, index)
							mu.Unlock()
						},
					}

					var rej []transform.Rejection
					switch mode {
					case "span_rows":
						rows, r := transform.SpanRows(td, opts)
						if len(rows) != 0 {
							t.Fatalf("rows = %d, want 0", len(rows))
						}
						rej = r
					case "span_stream":
						enc, _, r, _ := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
						if len(enc) != 0 {
							t.Fatalf("enc = %d, want 0", len(enc))
						}
						rej = r
					case "log_rows":
						rows, r := transform.LogRows(ld, opts)
						if len(rows) != 0 {
							t.Fatalf("rows = %d, want 0", len(rows))
						}
						rej = r
					case "log_stream":
						enc, _, r, _ := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
						if len(enc) != 0 {
							t.Fatalf("enc = %d, want 0", len(enc))
						}
						rej = r
					}

					sort.Ints(errIdx)
					if !slices.Equal(errIdx, []int{0, 2, 4}) {
						t.Fatalf("OnOffloadError indices = %v, want [0 2 4]", errIdx)
					}
					if len(rej) != 2 || rej[0].Index != 1 || rej[1].Index != 3 {
						t.Fatalf("rejects = %+v, want indices [1 3]", rej)
					}
				})
			}
		}
	}
}

type legacyOnlyMockOffloader struct {
	conc  int
	calls atomic.Int64
}

func (m *legacyOnlyMockOffloader) MaxConcurrency() int { return m.conc }

func (m *legacyOnlyMockOffloader) OffloadSpan(_ context.Context, span ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	m.calls.Add(1)
	if v, ok := span.Attributes().Get("big"); ok && len(v.Str()) > 32 {
		v.SetStr("<offloaded:gs://legacy/s>")
		return []transform.PayloadRef{{AttributePath: "attributes.big", ObjectRef: transform.ObjectRef{URI: "gs://legacy/s"}}}, nil
	}
	return nil, nil
}

func (m *legacyOnlyMockOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	m.calls.Add(1)
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) > 32 {
		lr.Body().SetStr("<offloaded:gs://legacy/l>")
		return []transform.PayloadRef{{AttributePath: "body", ObjectRef: transform.ObjectRef{URI: "gs://legacy/l"}}}, nil
	}
	return nil, nil
}

func TestLegacyPayloadOffloaderFallbackWithoutEnvelopeInterface(t *testing.T) {
	fixedTime := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}

	td := ptrace.NewTraces()
	ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
	for i := range 4 {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		sp.Attributes().PutStr("big", strings.Repeat("x", 64))
	}

	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	for i := range 4 {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
		lr.Body().SetStr(strings.Repeat("y", 64))
	}

	for _, conc := range []int{1, 4} {
		mock := &legacyOnlyMockOffloader{conc: conc}
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 40
		opts := transform.Options{
			Limits:           lim,
			Now:              func() time.Time { return fixedTime },
			PayloadOffloader: mock,
		}
		if rows, rej := transform.SpanRows(td, opts); len(rej) != 0 || len(rows) != 4 {
			t.Fatalf("conc=%d SpanRows = (%d, %+v)", conc, len(rows), rej)
		}
		if enc, _, rej, _ := transform.StreamSpanRows(td, opts, 1<<20, spanEnc); len(rej) != 0 || len(enc) != 4 {
			t.Fatalf("conc=%d StreamSpanRows = (%d, %+v)", conc, len(enc), rej)
		}
		if rows, rej := transform.LogRows(ld, opts); len(rej) != 0 || len(rows) != 4 {
			t.Fatalf("conc=%d LogRows = (%d, %+v)", conc, len(rows), rej)
		}
		if enc, _, rej, _ := transform.StreamLogRows(ld, opts, 1<<20, logEnc); len(rej) != 0 || len(enc) != 4 {
			t.Fatalf("conc=%d StreamLogRows = (%d, %+v)", conc, len(enc), rej)
		}
		if mock.calls.Load() != 16 {
			t.Fatalf("conc=%d legacy mock calls = %d, want 16", conc, mock.calls.Load())
		}
	}
}
