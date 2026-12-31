// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type barrierEnvelopeOffloader struct {
	inner transform.EnvelopePayloadOffloader
	conc  int

	resInFlight    atomic.Int32
	resMaxInFlight atomic.Int32
	resGateOnce    sync.Once
	resGate        chan struct{}

	scopeInFlight    atomic.Int32
	scopeMaxInFlight atomic.Int32
	scopeGateOnce    sync.Once
	scopeGate        chan struct{}
}

func newBarrierEnvelopeOffloader(inner transform.EnvelopePayloadOffloader, conc int) *barrierEnvelopeOffloader {
	return &barrierEnvelopeOffloader{
		inner:     inner,
		conc:      conc,
		resGate:   make(chan struct{}),
		scopeGate: make(chan struct{}),
	}
}

func (b *barrierEnvelopeOffloader) MaxConcurrency() int { return b.conc }

func (b *barrierEnvelopeOffloader) OffloadSpan(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return b.inner.OffloadSpan(ctx, span, res, scope)
}

func (b *barrierEnvelopeOffloader) OffloadLog(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return b.inner.OffloadLog(ctx, lr, res, scope)
}

func (b *barrierEnvelopeOffloader) HasEligibleResource(res pcommon.Resource) bool {
	return b.inner.HasEligibleResource(res)
}

func (b *barrierEnvelopeOffloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	return b.inner.HasEligibleScope(scope)
}

func (b *barrierEnvelopeOffloader) HasEligibleSpanRecord(span ptrace.Span) bool {
	return b.inner.HasEligibleSpanRecord(span)
}

func (b *barrierEnvelopeOffloader) HasEligibleLogRecord(lr plog.LogRecord) bool {
	return b.inner.HasEligibleLogRecord(lr)
}

func recordMaxInFlight(cur *atomic.Int32, peak *atomic.Int32) int32 {
	n := cur.Add(1)
	for {
		prev := peak.Load()
		if n <= prev || peak.CompareAndSwap(prev, n) {
			break
		}
	}
	return n
}

func (b *barrierEnvelopeOffloader) OffloadResource(ctx context.Context, signal string, res pcommon.Resource) ([]transform.PayloadRef, bool, error) {
	n := recordMaxInFlight(&b.resInFlight, &b.resMaxInFlight)
	defer b.resInFlight.Add(-1)
	if n >= 2 {
		b.resGateOnce.Do(func() { close(b.resGate) })
	} else {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-b.resGate:
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return b.inner.OffloadResource(ctx, signal, res)
}

func (b *barrierEnvelopeOffloader) OffloadScope(ctx context.Context, signal string, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, bool, error) {
	n := recordMaxInFlight(&b.scopeInFlight, &b.scopeMaxInFlight)
	defer b.scopeInFlight.Add(-1)
	if n >= 2 {
		b.scopeGateOnce.Do(func() { close(b.scopeGate) })
	} else {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-b.scopeGate:
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return b.inner.OffloadScope(ctx, signal, scope)
}

func (b *barrierEnvelopeOffloader) OffloadSpanRecordTracked(ctx context.Context, span ptrace.Span) (transform.OffloadReport, error) {
	return b.inner.OffloadSpanRecordTracked(ctx, span)
}

func (b *barrierEnvelopeOffloader) OffloadLogRecordTracked(ctx context.Context, lr plog.LogRecord) (transform.OffloadReport, error) {
	return b.inner.OffloadLogRecordTracked(ctx, lr)
}

func (b *barrierEnvelopeOffloader) PredictOffloadedValueLen(signal string, v pcommon.Value) (int, bool) {
	if p, ok := b.inner.(transform.PostOffloadValueSizePredictor); ok {
		return p.PredictOffloadedValueLen(signal, v)
	}
	return 0, false
}

func TestEnvelopeOffloadConcurrentResourcesAndScopes(t *testing.T) {
	fixedTime := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	const numEnvelopes = 4

	td := ptrace.NewTraces()
	for r := range numEnvelopes {
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", fmt.Sprintf("svc-%d", r))
		rs.Resource().Attributes().PutStr("res.big", fmt.Sprintf("res-%d-%s", r, strings.Repeat("R", 256)))
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName(fmt.Sprintf("scope-%d", r))
		ss.Scope().Attributes().PutStr("scope.big", fmt.Sprintf("scope-%d-%s", r, strings.Repeat("S", 256)))
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(r + 1)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(r + 1)})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}

	ld := plog.NewLogs()
	for r := range numEnvelopes {
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", fmt.Sprintf("svc-%d", r))
		rl.Resource().Attributes().PutStr("res.big", fmt.Sprintf("res-%d-%s", r, strings.Repeat("R", 256)))
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName(fmt.Sprintf("scope-%d", r))
		sl.Scope().Attributes().PutStr("scope.big", fmt.Sprintf("scope-%d-%s", r, strings.Repeat("S", 256)))
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(r)))
		lr.Body().SetStr("ok")
	}

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}

	for _, mode := range []string{"span_rows", "span_stream", "log_rows", "log_stream"} {
		t.Run(mode, func(t *testing.T) {
			off, err := offload.New(offload.NewMemoryBlobStore(), offload.Options{
				Bucket:         "conc-env-bucket",
				Prefix:         "otel",
				MinBytes:       128,
				MaxObjectBytes: 4096,
				MaxConcurrency: 4,
				Now:            func() time.Time { return fixedTime },
			})
			if err != nil {
				t.Fatalf("offload.New: %v", err)
			}
			barrier := newBarrierEnvelopeOffloader(off, 4)
			lim := transform.DefaultLimits()
			lim.MaxValueBytes = 140
			opts := transform.Options{
				Limits:           lim,
				Now:              func() time.Time { return fixedTime },
				PayloadOffloader: barrier,
				Contract:         schema.ContractV1Candidate,
			}

			switch mode {
			case "span_rows":
				rows, rej := transform.SpanRows(td, opts)
				if len(rej) != 0 || len(rows) != numEnvelopes {
					t.Fatalf("SpanRows = (%d, %+v), want (%d, [])", len(rows), rej, numEnvelopes)
				}
			case "span_stream":
				enc, kept, rej, drops := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
				if len(rej) != 0 || len(drops) != 0 || len(enc) != numEnvelopes || len(kept) != numEnvelopes {
					t.Fatalf("StreamSpanRows = (%d, %d, %+v, %+v)", len(enc), len(kept), rej, drops)
				}
			case "log_rows":
				rows, rej := transform.LogRows(ld, opts)
				if len(rej) != 0 || len(rows) != numEnvelopes {
					t.Fatalf("LogRows = (%d, %+v), want (%d, [])", len(rows), rej, numEnvelopes)
				}
			case "log_stream":
				enc, kept, rej, drops := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
				if len(rej) != 0 || len(drops) != 0 || len(enc) != numEnvelopes || len(kept) != numEnvelopes {
					t.Fatalf("StreamLogRows = (%d, %d, %+v, %+v)", len(enc), len(kept), rej, drops)
				}
			}

			if got := barrier.resMaxInFlight.Load(); got < 2 || got > 4 {
				t.Errorf("%s OffloadResource max in-flight = %d, want in [2, 4]", mode, got)
			}
			if got := barrier.scopeMaxInFlight.Load(); got < 2 || got > 4 {
				t.Errorf("%s OffloadScope max in-flight = %d, want in [2, 4]", mode, got)
			}
		})
	}
}

func TestEnvelopeOffloadPreservesPreOffloadServiceNameAndDedupIdentity(t *testing.T) {
	fixedTime := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	bigServiceName := "oversized-service-" + strings.Repeat("s", 260)

	// Build a traces batch with 2 scopes under the same resource:
	// scope 0 has only an invalid span (missing trace_id), scope 1 has 2 valid spans.
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", bigServiceName)
	ss0 := rs.ScopeSpans().AppendEmpty()
	ss0.Scope().SetName("rejected-scope")
	badSp := ss0.Spans().AppendEmpty()
	badSp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 1})
	badSp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	badSp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))

	ss1 := rs.ScopeSpans().AppendEmpty()
	ss1.Scope().SetName("valid-scope")
	for i := range 2 {
		sp := ss1.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 2)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 2)})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}

	// Build a logs batch with 2 scopes under the same resource:
	// scope 0 has 1 valid log, scope 1 has 1 valid log.
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", bigServiceName)
	sl0 := rl.ScopeLogs().AppendEmpty()
	sl0.Scope().SetName("scope-0")
	lr0 := sl0.LogRecords().AppendEmpty()
	lr0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr0.Body().SetStr("log-0")
	sl1 := rl.ScopeLogs().AppendEmpty()
	sl1.Scope().SetName("scope-1")
	lr1 := sl1.LogRecords().AppendEmpty()
	lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_001))
	lr1.Body().SetStr("log-1")

	baseLogRows, baseRej := transform.LogRows(ld, transform.Options{
		Limits:             transform.DefaultLimits(),
		Now:                func() time.Time { return fixedTime },
		Contract:           schema.ContractV1Candidate,
		SynthesizeInsertID: true,
	})
	if len(baseRej) != 0 || len(baseLogRows) != 2 {
		t.Fatalf("reference LogRows = (%d, %+v)", len(baseLogRows), baseRej)
	}

	newOff := func(t *testing.T) *offload.Offloader {
		t.Helper()
		off, err := offload.New(offload.NewMemoryBlobStore(), offload.Options{
			Bucket:         "svc-offload-bucket",
			Prefix:         "otel",
			MinBytes:       200,
			MaxObjectBytes: 4096,
			MaxConcurrency: 4,
			Now:            func() time.Time { return fixedTime },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return off
	}

	// Keep MaxValueBytes >= len(bigServiceName) (278) while MinBytes (200) <
	// len(bigServiceName) so resource.attributes["service.name"] is offloaded
	// while the inline pre-offload service_name column stays within MaxValueBytes.
	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 280

	extractResSvcFromJSON := func(t *testing.T, rawJSON string) string {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(rawJSON), &m); err != nil {
			t.Fatalf("json.Unmarshal(%q): %v", rawJSON, err)
		}
		s, _ := m["service.name"].(string)
		return s
	}

	t.Run("SpanRows", func(t *testing.T) {
		opts := transform.Options{
			Limits:           lim,
			Now:              func() time.Time { return fixedTime },
			PayloadOffloader: newOff(t),
			Contract:         schema.ContractV1Candidate,
		}
		rows, rej := transform.SpanRows(td, opts)
		if len(rej) != 1 || len(rows) != 2 {
			t.Fatalf("SpanRows = (%d, %+v), want (2, 1 reject)", len(rows), rej)
		}
		for i, row := range rows {
			gotSvc, _ := row["service_name"].(string)
			resRow := row["resource"].(transform.Row)
			wantPlaceholder := extractResSvcFromJSON(t, resRow["attributes"].(string))
			if !strings.HasPrefix(wantPlaceholder, "<offloaded:gs://svc-offload-bucket/otel/spans/") {
				t.Fatalf("row[%d] resource.attributes[service.name] = %q, want <offloaded:...>", i, wantPlaceholder)
			}
			if gotSvc != bigServiceName {
				t.Fatalf("SpanRows[%d] service_name = %q, want pre-offload %q", i, gotSvc, bigServiceName)
			}
		}
	})

	t.Run("StreamSpanRows", func(t *testing.T) {
		spanEnc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(spans): %v", err)
		}
		spanMD := buildTestMessageDescriptor(t, "svc_offload_spans", spanEnc.Descriptor())
		opts := transform.Options{
			Limits:           lim,
			Now:              func() time.Time { return fixedTime },
			PayloadOffloader: newOff(t),
			Contract:         schema.ContractV1Candidate,
		}
		enc, kept, rej, drops := transform.StreamSpanRows(td, opts, 1<<20, spanEnc)
		if len(rej) != 1 || len(drops) != 0 || len(enc) != 2 || !slices.Equal(kept, []int{1, 2}) {
			t.Fatalf("StreamSpanRows = (enc=%d, kept=%v, rej=%+v, drops=%+v)", len(enc), kept, rej, drops)
		}
		for i, raw := range enc {
			msg := dynamicpb.NewMessage(spanMD)
			if err := proto.Unmarshal(raw, msg); err != nil {
				t.Fatalf("proto.Unmarshal: %v", err)
			}
			gotSvc := msg.Get(spanMD.Fields().ByName("service_name")).String()
			resMsg := msg.Get(spanMD.Fields().ByName("resource")).Message()
			resAttrsJSON := resMsg.Get(resMsg.Descriptor().Fields().ByName("attributes")).String()
			wantPlaceholder := extractResSvcFromJSON(t, resAttrsJSON)
			if !strings.HasPrefix(wantPlaceholder, "<offloaded:gs://svc-offload-bucket/otel/spans/") {
				t.Fatalf("wire span[%d] resource.attributes[service.name] = %q, want <offloaded:...>", i, wantPlaceholder)
			}
			if gotSvc != bigServiceName {
				t.Fatalf("StreamSpanRows[%d] service_name = %q, want pre-offload %q", i, gotSvc, bigServiceName)
			}
		}
	})

	t.Run("LogRows", func(t *testing.T) {
		opts := transform.Options{
			Limits:             lim,
			Now:                func() time.Time { return fixedTime },
			PayloadOffloader:   newOff(t),
			Contract:           schema.ContractV1Candidate,
			SynthesizeInsertID: true,
		}
		rows, rej := transform.LogRows(ld, opts)
		if len(rej) != 0 || len(rows) != 2 {
			t.Fatalf("LogRows = (%d, %+v), want (2, [])", len(rows), rej)
		}
		for i, row := range rows {
			gotSvc, _ := row["service_name"].(string)
			resRow := row["resource"].(transform.Row)
			wantPlaceholder := extractResSvcFromJSON(t, resRow["attributes"].(string))
			if !strings.HasPrefix(wantPlaceholder, "<offloaded:gs://svc-offload-bucket/otel/logs/") {
				t.Fatalf("row[%d] resource.attributes[service.name] = %q, want <offloaded:...>", i, wantPlaceholder)
			}
			if gotSvc != bigServiceName {
				t.Fatalf("LogRows[%d] service_name = %q, want pre-offload %q", i, gotSvc, bigServiceName)
			}
			if gotLN, _ := row["log_name"].(string); gotLN != bigServiceName {
				t.Fatalf("LogRows[%d] fallback log_name = %q, want pre-offload %q", i, gotLN, bigServiceName)
			}
			if row["insert_id"] != baseLogRows[i]["insert_id"] {
				t.Fatalf("LogRows[%d] insert_id = %v, want pre-offload %v", i, row["insert_id"], baseLogRows[i]["insert_id"])
			}
		}
	})

	t.Run("StreamLogRows", func(t *testing.T) {
		logEnc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(logs): %v", err)
		}
		logMD := buildTestMessageDescriptor(t, "svc_offload_logs", logEnc.Descriptor())
		opts := transform.Options{
			Limits:             lim,
			Now:                func() time.Time { return fixedTime },
			PayloadOffloader:   newOff(t),
			Contract:           schema.ContractV1Candidate,
			SynthesizeInsertID: true,
		}
		enc, kept, rej, drops := transform.StreamLogRows(ld, opts, 1<<20, logEnc)
		if len(rej) != 0 || len(drops) != 0 || len(enc) != 2 || !slices.Equal(kept, []int{0, 1}) {
			t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rej=%+v, drops=%+v)", len(enc), kept, rej, drops)
		}
		for i, raw := range enc {
			msg := dynamicpb.NewMessage(logMD)
			if err := proto.Unmarshal(raw, msg); err != nil {
				t.Fatalf("proto.Unmarshal: %v", err)
			}
			gotSvc := msg.Get(logMD.Fields().ByName("service_name")).String()
			resMsg := msg.Get(logMD.Fields().ByName("resource")).Message()
			resAttrsJSON := resMsg.Get(resMsg.Descriptor().Fields().ByName("attributes")).String()
			wantPlaceholder := extractResSvcFromJSON(t, resAttrsJSON)
			if !strings.HasPrefix(wantPlaceholder, "<offloaded:gs://svc-offload-bucket/otel/logs/") {
				t.Fatalf("wire log[%d] resource.attributes[service.name] = %q, want <offloaded:...>", i, wantPlaceholder)
			}
			if gotSvc != bigServiceName {
				t.Fatalf("StreamLogRows[%d] service_name = %q, want pre-offload %q", i, gotSvc, bigServiceName)
			}
			if gotLN := msg.Get(logMD.Fields().ByName("log_name")).String(); gotLN != bigServiceName {
				t.Fatalf("StreamLogRows[%d] fallback log_name = %q, want pre-offload %q", i, gotLN, bigServiceName)
			}
			gotInsertID := msg.Get(logMD.Fields().ByName("insert_id")).String()
			if gotInsertID != baseLogRows[i]["insert_id"] {
				t.Fatalf("StreamLogRows[%d] insert_id = %q, want pre-offload %v", i, gotInsertID, baseLogRows[i]["insert_id"])
			}
		}
	})
}

type spareCapEnvelopeOffloader struct {
	offloadRes   bool
	offloadScope bool
}

func (s *spareCapEnvelopeOffloader) OffloadSpan(context.Context, ptrace.Span, pcommon.Resource, pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}

func (s *spareCapEnvelopeOffloader) OffloadLog(context.Context, plog.LogRecord, pcommon.Resource, pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}

func (s *spareCapEnvelopeOffloader) HasEligibleResource(pcommon.Resource) bool { return s.offloadRes }
func (s *spareCapEnvelopeOffloader) HasEligibleScope(pcommon.InstrumentationScope) bool {
	return s.offloadScope
}
func (s *spareCapEnvelopeOffloader) HasEligibleSpanRecord(ptrace.Span) bool   { return false }
func (s *spareCapEnvelopeOffloader) HasEligibleLogRecord(plog.LogRecord) bool { return false }

func (s *spareCapEnvelopeOffloader) OffloadResource(_ context.Context, _ string, res pcommon.Resource) ([]transform.PayloadRef, bool, error) {
	if !s.offloadRes {
		return nil, false, nil
	}
	refs := make([]transform.PayloadRef, 1, 4)
	refs[0] = transform.PayloadRef{
		AttributePath: "resource.attributes.big",
		ObjectRef:     transform.ObjectRef{URI: "gs://clip-bucket/res"},
	}
	res.Attributes().PutStr("big", "<offloaded:gs://clip-bucket/res>")
	return refs, true, nil
}

func (s *spareCapEnvelopeOffloader) OffloadScope(_ context.Context, _ string, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, bool, error) {
	if !s.offloadScope {
		return nil, false, nil
	}
	refs := make([]transform.PayloadRef, 1, 4)
	refs[0] = transform.PayloadRef{
		AttributePath: "instrumentation_scope.attributes.big",
		ObjectRef:     transform.ObjectRef{URI: "gs://clip-bucket/scope"},
	}
	scope.Attributes().PutStr("big", "<offloaded:gs://clip-bucket/scope>")
	return refs, true, nil
}

func (s *spareCapEnvelopeOffloader) OffloadSpanRecordTracked(context.Context, ptrace.Span) (transform.OffloadReport, error) {
	return transform.OffloadReport{}, nil
}

func (s *spareCapEnvelopeOffloader) OffloadLogRecordTracked(context.Context, plog.LogRecord) (transform.OffloadReport, error) {
	return transform.OffloadReport{}, nil
}

type capturingSpanSink struct {
	refs [][]transform.PayloadRef
}

func (c *capturingSpanSink) EncodeSpanResource(pcommon.Map, uint32) []byte { return nil }
func (c *capturingSpanSink) EncodeSpanScope(string, string, pcommon.Map, uint32) []byte {
	return nil
}
func (c *capturingSpanSink) EncodeSpanWire(in *transform.SpanWireInput, _ int) ([]byte, int, bool) {
	c.refs = append(c.refs, in.Refs)
	return []byte{1}, 1, false
}

type capturingLogSink struct {
	refs [][]transform.PayloadRef
}

func (c *capturingLogSink) EncodeLogResource(pcommon.Map, uint32) []byte { return nil }
func (c *capturingLogSink) EncodeLogScope(string, string, pcommon.Map, uint32) []byte {
	return nil
}
func (c *capturingLogSink) EncodeLogWire(in *transform.LogWireInput, _ int) ([]byte, int, bool) {
	c.refs = append(c.refs, in.Refs)
	return []byte{1}, 1, false
}

func TestEnvelopeOffloadSharedRefsClippedCapacity(t *testing.T) {
	fixedTime := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "clip-svc")
	ss := rs.ScopeSpans().AppendEmpty()
	for i := range 2 {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "clip-svc")
	sl := rl.ScopeLogs().AppendEmpty()
	for i := range 2 {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
		lr.Body().SetStr("ok")
	}

	verifyClipped := func(t *testing.T, label string, got [][]transform.PayloadRef) {
		t.Helper()
		if len(got) != 2 {
			t.Fatalf("%s captured %d rows, want 2", label, len(got))
		}
		for i, refs := range got {
			if len(refs) != 1 {
				t.Fatalf("%s row %d len(Refs) = %d, want 1", label, i, len(refs))
			}
			if cap(refs) != len(refs) {
				t.Errorf("%s row %d cap(Refs) = %d != len(Refs) = %d (unclipped shared slice)", label, i, cap(refs), len(refs))
			}
		}
		extra0 := transform.PayloadRef{AttributePath: "row0.extra", ObjectRef: transform.ObjectRef{URI: "gs://extra/0"}}
		extra1 := transform.PayloadRef{AttributePath: "row1.extra", ObjectRef: transform.ObjectRef{URI: "gs://extra/1"}}
		got[0] = append(got[0], extra0)
		got[1] = append(got[1], extra1)
		if got[0][len(got[0])-1].AttributePath != "row0.extra" {
			t.Errorf("%s appending to row 1 corrupted row 0's PayloadRefs: got %q, want row0.extra", label, got[0][len(got[0])-1].AttributePath)
		}
		if got[1][len(got[1])-1].AttributePath != "row1.extra" {
			t.Errorf("%s row 1 extra = %q, want row1.extra", label, got[1][len(got[1])-1].AttributePath)
		}
	}

	for _, tc := range []struct {
		name         string
		offloadRes   bool
		offloadScope bool
	}{
		{"resource_only", true, false},
		{"scope_only", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			off := &spareCapEnvelopeOffloader{offloadRes: tc.offloadRes, offloadScope: tc.offloadScope}
			opts := transform.Options{
				Limits:           transform.DefaultLimits(),
				Now:              func() time.Time { return fixedTime },
				PayloadOffloader: off,
			}

			spanSink := &capturingSpanSink{}
			enc, _, rej, drops := transform.StreamSpanRows(td, opts, 1<<20, spanSink)
			if len(rej) != 0 || len(drops) != 0 || len(enc) != 2 {
				t.Fatalf("StreamSpanRows = (%d, %+v, %+v)", len(enc), rej, drops)
			}
			verifyClipped(t, "StreamSpanRows/"+tc.name, spanSink.refs)

			logSink := &capturingLogSink{}
			enc, _, rej, drops = transform.StreamLogRows(ld, opts, 1<<20, logSink)
			if len(rej) != 0 || len(drops) != 0 || len(enc) != 2 {
				t.Fatalf("StreamLogRows = (%d, %+v, %+v)", len(enc), rej, drops)
			}
			verifyClipped(t, "StreamLogRows/"+tc.name, logSink.refs)
		})
	}
}

// legacyAdapter wraps *offload.Offloader without exposing EnvelopePayloadOffloader
// so transform takes the legacy per-record offload path for differential parity checks.
type legacyAdapter struct {
	off  *offload.Offloader
	conc int
}

func (a *legacyAdapter) MaxConcurrency() int { return a.conc }

func (a *legacyAdapter) HasEligibleSpan(span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	return a.off.HasEligibleSpan(span, res, scope)
}

func (a *legacyAdapter) HasEligibleLog(lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	return a.off.HasEligibleLog(lr, res, scope)
}

func (a *legacyAdapter) OffloadSpan(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return a.off.OffloadSpan(ctx, span, res, scope)
}

func (a *legacyAdapter) OffloadLog(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return a.off.OffloadLog(ctx, lr, res, scope)
}

func (a *legacyAdapter) OffloadSpanTracked(ctx context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) (transform.OffloadReport, error) {
	return a.off.OffloadSpanTracked(ctx, span, res, scope)
}

func (a *legacyAdapter) OffloadLogTracked(ctx context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) (transform.OffloadReport, error) {
	return a.off.OffloadLogTracked(ctx, lr, res, scope)
}

func (a *legacyAdapter) PredictOffloadedValueLen(signal string, v pcommon.Value) (int, bool) {
	return a.off.PredictOffloadedValueLen(signal, v)
}

type deterministicVersionStore struct {
	inner *offload.MemoryBlobStore
}

func (s *deterministicVersionStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	if _, err := s.inner.WriteObject(ctx, bucket, object, contentType, data); err != nil {
		return "", err
	}
	return "1", nil
}

func TestEnvelopeVsLegacyDifferentialParity(t *testing.T) {
	fixedTime := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 140
	lim.MaxAttributeCount = 4

	// Build multi-resource, multi-scope traces covering:
	// - R0: eligible resource attr + eligible scope attr + valid/offloadable/invalid spans
	// - R1: ineligible oversized resource attr (170B > 140B, < 200B offload threshold)
	// - R2: pre-offload structural limit violation (attribute count > 4) + contract-invalid span
	// - R3: clean resource/scope with event & link offloadable attributes
	td := ptrace.NewTraces()
	{
		rs := td.ResourceSpans().AppendEmpty()
		rs.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
		rs.Resource().Attributes().PutStr("service.name", "parity-svc-0-"+strings.Repeat("n", 220))
		rs.Resource().Attributes().PutStr("res.big", strings.Repeat("R", 256))
		ss := rs.ScopeSpans().AppendEmpty()
		ss.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
		ss.Scope().SetName("scope-0")
		ss.Scope().Attributes().PutStr("scope.big", strings.Repeat("S", 256))

		// Valid span with child offloadable attribute.
		sp0 := ss.Spans().AppendEmpty()
		sp0.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1})
		sp0.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 1})
		sp0.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp0.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		sp0.Attributes().PutStr("child.big", strings.Repeat("C", 256))

		// Valid span with small attributes only (uses shared sp.envRefs).
		sp1 := ss.Spans().AppendEmpty()
		sp1.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 2})
		sp1.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 2})
		sp1.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp1.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		sp1.Attributes().PutStr("child.small", "ok")

		// Contract-invalid span (missing trace_id).
		spBad := ss.Spans().AppendEmpty()
		spBad.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 3})
		spBad.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		spBad.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}
	{
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "parity-svc-1")
		rs.Resource().Attributes().PutStr("res.ineligible", strings.Repeat("I", 170))
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 4})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 4})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}
	{
		rs := td.ResourceSpans().AppendEmpty()
		for k := range 5 {
			rs.Resource().Attributes().PutInt(fmt.Sprintf("k%d", k), int64(k))
		}
		ss := rs.ScopeSpans().AppendEmpty()
		// Child contract error must take precedence over resource structural error.
		sp0 := ss.Spans().AppendEmpty()
		sp0.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 5})
		sp0.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp0.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		// Valid child hits resource structural limit.
		sp1 := ss.Spans().AppendEmpty()
		sp1.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 6})
		sp1.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 6})
		sp1.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp1.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}
	{
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "parity-svc-3")
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName("scope-3")
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 7})
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
		sp.Events().AppendEmpty().SetName("empty-attrs-event")
		ev := sp.Events().AppendEmpty()
		ev.SetName("big-event")
		ev.Attributes().PutStr("ev.big", strings.Repeat("E", 256))
		sp.Links().AppendEmpty()
		lk := sp.Links().AppendEmpty()
		lk.Attributes().PutStr("lk.big", strings.Repeat("L", 256))
	}

	// Build parallel multi-resource, multi-scope logs batch.
	ld := plog.NewLogs()
	{
		rl := ld.ResourceLogs().AppendEmpty()
		rl.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
		rl.Resource().Attributes().PutStr("service.name", "parity-log-0-"+strings.Repeat("n", 220))
		rl.Resource().Attributes().PutStr("res.big", strings.Repeat("R", 256))
		sl := rl.ScopeLogs().AppendEmpty()
		sl.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
		sl.Scope().SetName("log-scope-0")
		sl.Scope().Attributes().PutStr("scope.big", strings.Repeat("S", 256))

		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_001))
		bodyMap := lr0.Body().SetEmptyMap()
		bodyMap.PutStr("b1", strings.Repeat("B", 256))
		lr0.Attributes().PutStr("a1", strings.Repeat("A", 256))

		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_002))
		lr1.Body().SetStr("small-body")

		lrBad := sl.LogRecords().AppendEmpty()
		lrBad.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))
	}
	{
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "parity-log-1")
		rl.Resource().Attributes().PutStr("res.ineligible", strings.Repeat("I", 170))
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_003))
		lr.Body().SetStr("ok")
	}
	{
		rl := ld.ResourceLogs().AppendEmpty()
		for k := range 5 {
			rl.Resource().Attributes().PutInt(fmt.Sprintf("k%d", k), int64(k))
		}
		sl := rl.ScopeLogs().AppendEmpty()
		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))
		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_004))
		lr1.Body().SetStr("ok")
	}

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}

	newOff := func(t *testing.T, conc int) *offload.Offloader {
		t.Helper()
		off, err := offload.New(&deterministicVersionStore{inner: offload.NewMemoryBlobStore()}, offload.Options{
			Bucket:         "parity-bucket",
			Prefix:         "otel",
			MinBytes:       200,
			MaxObjectBytes: 4096,
			MaxConcurrency: conc,
			Now:            func() time.Time { return fixedTime },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return off
	}

	for _, conc := range []int{1, 4} {
		t.Run(fmt.Sprintf("conc_%d", conc), func(t *testing.T) {
			envOpts := transform.Options{
				Limits:             lim,
				Now:                func() time.Time { return fixedTime },
				PayloadOffloader:   newOff(t, conc),
				Contract:           schema.ContractV1Candidate,
				SynthesizeInsertID: true,
			}
			legOpts := transform.Options{
				Limits:             lim,
				Now:                func() time.Time { return fixedTime },
				PayloadOffloader:   &legacyAdapter{off: newOff(t, conc), conc: conc},
				Contract:           schema.ContractV1Candidate,
				SynthesizeInsertID: true,
			}

			// 1. SpanRows parity.
			envSpanRows, envSpanRej := transform.SpanRows(td, envOpts)
			legSpanRows, legSpanRej := transform.SpanRows(td, legOpts)
			if !reflect.DeepEqual(envSpanRows, legSpanRows) {
				t.Fatalf("SpanRows mismatch:\nenv=%+v\nleg=%+v", envSpanRows, legSpanRows)
			}
			if !slices.Equal(envSpanRej, legSpanRej) {
				t.Fatalf("SpanRows rejects mismatch:\nenv=%+v\nleg=%+v", envSpanRej, legSpanRej)
			}

			// 2. StreamSpanRows parity.
			envOpts.PayloadOffloader = newOff(t, conc)
			legOpts.PayloadOffloader = &legacyAdapter{off: newOff(t, conc), conc: conc}
			envSEnc, envSKept, envSRej, envSDrops := transform.StreamSpanRows(td, envOpts, 1<<20, spanEnc)
			legSEnc, legSKept, legSRej, legSDrops := transform.StreamSpanRows(td, legOpts, 1<<20, spanEnc)
			if !slices.EqualFunc(envSEnc, legSEnc, bytes.Equal) {
				t.Fatalf("StreamSpanRows wire bytes mismatch (env=%d leg=%d)", len(envSEnc), len(legSEnc))
			}
			if !slices.Equal(envSKept, legSKept) || !slices.Equal(envSRej, legSRej) || !slices.Equal(envSDrops, legSDrops) {
				t.Fatalf("StreamSpanRows meta mismatch: kept=(%v vs %v) rej=(%+v vs %+v) drops=(%+v vs %+v)",
					envSKept, legSKept, envSRej, legSRej, envSDrops, legSDrops)
			}

			// 3. LogRows parity.
			envOpts.PayloadOffloader = newOff(t, conc)
			legOpts.PayloadOffloader = &legacyAdapter{off: newOff(t, conc), conc: conc}
			envLogRows, envLogRej := transform.LogRows(ld, envOpts)
			legLogRows, legLogRej := transform.LogRows(ld, legOpts)
			if !reflect.DeepEqual(envLogRows, legLogRows) {
				t.Fatalf("LogRows mismatch:\nenv=%+v\nleg=%+v", envLogRows, legLogRows)
			}
			if !slices.Equal(envLogRej, legLogRej) {
				t.Fatalf("LogRows rejects mismatch:\nenv=%+v\nleg=%+v", envLogRej, legLogRej)
			}

			// 4. StreamLogRows parity.
			envOpts.PayloadOffloader = newOff(t, conc)
			legOpts.PayloadOffloader = &legacyAdapter{off: newOff(t, conc), conc: conc}
			envLEnc, envLKept, envLRej, envLDrops := transform.StreamLogRows(ld, envOpts, 1<<20, logEnc)
			legLEnc, legLKept, legLRej, legLDrops := transform.StreamLogRows(ld, legOpts, 1<<20, logEnc)
			if !slices.EqualFunc(envLEnc, legLEnc, bytes.Equal) {
				t.Fatalf("StreamLogRows wire bytes mismatch (env=%d leg=%d)", len(envLEnc), len(legLEnc))
			}
			if !slices.Equal(envLKept, legLKept) || !slices.Equal(envLRej, legLRej) || !slices.Equal(envLDrops, legLDrops) {
				t.Fatalf("StreamLogRows meta mismatch: kept=(%v vs %v) rej=(%+v vs %+v) drops=(%+v vs %+v)",
					envLKept, legLKept, envLRej, legLRej, envLDrops, legLDrops)
			}
		})
	}
}

func TestOffloadServiceNameTwoUTCDatesInsertIDInvariantAndPathParity(t *testing.T) {
	day1 := time.Date(2026, 12, 17, 23, 59, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 18, 0, 1, 0, 0, time.UTC)
	bigSvc := "midnight-svc-" + strings.Repeat("m", 220)

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", bigSvc)
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 9})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 9})
	sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", bigSvc)
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr.Body().SetStr("midnight-log")

	baseLogs, baseRej := transform.LogRows(ld, transform.Options{
		Limits:             transform.DefaultLimits(),
		Now:                func() time.Time { return day1 },
		Contract:           schema.ContractV1Candidate,
		SynthesizeInsertID: true,
	})
	if len(baseRej) != 0 || len(baseLogs) != 1 {
		t.Fatalf("reference LogRows = (%d, %+v)", len(baseLogs), baseRej)
	}
	wantInsertID := baseLogs[0]["insert_id"].(string)

	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(spans): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := buildTestMessageDescriptor(t, "two_dates_logs", logEnc.Descriptor())

	// Keep MaxValueBytes >= len(bigSvc) (233) while MinBytes (200) < len(bigSvc)
	// so resource.attributes["service.name"] is offloaded on both UTC dates while
	// the inline pre-offload service_name column stays within MaxValueBytes.
	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 256

	newOff := func(t *testing.T, ts time.Time) *offload.Offloader {
		t.Helper()
		off, err := offload.New(&deterministicVersionStore{inner: offload.NewMemoryBlobStore()}, offload.Options{
			Bucket:         "midnight-bucket",
			Prefix:         "otel",
			MinBytes:       200,
			MaxObjectBytes: 4096,
			MaxConcurrency: 2,
			Now:            func() time.Time { return ts },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return off
	}

	extractResSvc := func(t *testing.T, rawJSON string) string {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(rawJSON), &m); err != nil {
			t.Fatalf("json.Unmarshal(%q): %v", rawJSON, err)
		}
		s, _ := m["service.name"].(string)
		return s
	}

	type dayOutcome struct {
		logResSvc  string
		spanResSvc string
	}
	outcomes := make([]dayOutcome, 2)

	for dIdx, tc := range []struct {
		ts         time.Time
		wantSubstr string
	}{
		{day1, "/2026-12-17/"},
		{day2, "/2026-12-18/"},
	} {
		envOpts := transform.Options{
			Limits:             lim,
			Now:                func() time.Time { return day1 },
			PayloadOffloader:   newOff(t, tc.ts),
			Contract:           schema.ContractV1Candidate,
			SynthesizeInsertID: true,
		}
		legOpts := transform.Options{
			Limits:             lim,
			Now:                func() time.Time { return day1 },
			PayloadOffloader:   &legacyAdapter{off: newOff(t, tc.ts), conc: 2},
			Contract:           schema.ContractV1Candidate,
			SynthesizeInsertID: true,
		}

		// SpanRows & StreamSpanRows parity + pre-offload service_name invariance.
		envSpanRows, envSpanRej := transform.SpanRows(td, envOpts)
		legSpanRows, legSpanRej := transform.SpanRows(td, legOpts)
		if len(envSpanRej) != 0 || len(envSpanRows) != 1 || !reflect.DeepEqual(envSpanRows, legSpanRows) || !slices.Equal(envSpanRej, legSpanRej) {
			t.Fatalf("day %s SpanRows mismatch: env=(%d,%+v) leg=(%d,%+v)", tc.wantSubstr, len(envSpanRows), envSpanRej, len(legSpanRows), legSpanRej)
		}
		spanSvc := envSpanRows[0]["service_name"].(string)
		spanResSvc := extractResSvc(t, envSpanRows[0]["resource"].(transform.Row)["attributes"].(string))
		if spanSvc != bigSvc {
			t.Fatalf("day %s SpanRows service_name = %q, want invariant pre-offload %q", tc.wantSubstr, spanSvc, bigSvc)
		}
		if !strings.HasPrefix(spanResSvc, "<offloaded:gs://midnight-bucket/otel/spans") || !strings.Contains(spanResSvc, tc.wantSubstr) {
			t.Fatalf("day %s SpanRows resource.attributes[service.name] = %q, want URI with %q", tc.wantSubstr, spanResSvc, tc.wantSubstr)
		}

		envOpts.PayloadOffloader = newOff(t, tc.ts)
		legOpts.PayloadOffloader = &legacyAdapter{off: newOff(t, tc.ts), conc: 2}
		envSEnc, _, envSRej, envSDrops := transform.StreamSpanRows(td, envOpts, 1<<20, spanEnc)
		legSEnc, _, legSRej, legSDrops := transform.StreamSpanRows(td, legOpts, 1<<20, spanEnc)
		if len(envSRej) != 0 || len(envSDrops) != 0 || !slices.EqualFunc(envSEnc, legSEnc, bytes.Equal) || !slices.Equal(envSRej, legSRej) || !slices.Equal(envSDrops, legSDrops) {
			t.Fatalf("day %s StreamSpanRows parity mismatch", tc.wantSubstr)
		}

		// LogRows & StreamLogRows parity + full dedup-identity invariance across UTC dates.
		envOpts.PayloadOffloader = newOff(t, tc.ts)
		legOpts.PayloadOffloader = &legacyAdapter{off: newOff(t, tc.ts), conc: 2}
		envLogRows, envLogRej := transform.LogRows(ld, envOpts)
		legLogRows, legLogRej := transform.LogRows(ld, legOpts)
		if len(envLogRej) != 0 || len(envLogRows) != 1 || !reflect.DeepEqual(envLogRows, legLogRows) || !slices.Equal(envLogRej, legLogRej) {
			t.Fatalf("day %s LogRows mismatch: env=(%d,%+v) leg=(%d,%+v)", tc.wantSubstr, len(envLogRows), envLogRej, len(legLogRows), legLogRej)
		}
		logSvc := envLogRows[0]["service_name"].(string)
		logName := envLogRows[0]["log_name"].(string)
		logResSvc := extractResSvc(t, envLogRows[0]["resource"].(transform.Row)["attributes"].(string))
		if logSvc != bigSvc || logName != bigSvc {
			t.Fatalf("day %s LogRows (service_name=%q, log_name=%q), want invariant pre-offload %q", tc.wantSubstr, logSvc, logName, bigSvc)
		}
		if !strings.HasPrefix(logResSvc, "<offloaded:gs://midnight-bucket/otel/logs") || !strings.Contains(logResSvc, tc.wantSubstr) {
			t.Fatalf("day %s LogRows resource.attributes[service.name] = %q, want URI with %q", tc.wantSubstr, logResSvc, tc.wantSubstr)
		}
		if gotID := envLogRows[0]["insert_id"].(string); gotID != wantInsertID {
			t.Fatalf("day %s LogRows insert_id = %q, want invariant %q", tc.wantSubstr, gotID, wantInsertID)
		}

		envOpts.PayloadOffloader = newOff(t, tc.ts)
		legOpts.PayloadOffloader = &legacyAdapter{off: newOff(t, tc.ts), conc: 2}
		envLEnc, _, envLRej, envLDrops := transform.StreamLogRows(ld, envOpts, 1<<20, logEnc)
		legLEnc, _, legLRej, legLDrops := transform.StreamLogRows(ld, legOpts, 1<<20, logEnc)
		if len(envLRej) != 0 || len(envLDrops) != 0 || !slices.EqualFunc(envLEnc, legLEnc, bytes.Equal) || !slices.Equal(envLRej, legLRej) || !slices.Equal(envLDrops, legLDrops) {
			t.Fatalf("day %s StreamLogRows parity mismatch", tc.wantSubstr)
		}
		msg := dynamicpb.NewMessage(logMD)
		if err := proto.Unmarshal(envLEnc[0], msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		if gotID := msg.Get(logMD.Fields().ByName("insert_id")).String(); gotID != wantInsertID {
			t.Fatalf("day %s StreamLogRows insert_id = %q, want invariant %q", tc.wantSubstr, gotID, wantInsertID)
		}
		if gotSvc := msg.Get(logMD.Fields().ByName("service_name")).String(); gotSvc != bigSvc {
			t.Fatalf("day %s StreamLogRows service_name = %q, want invariant pre-offload %q", tc.wantSubstr, gotSvc, bigSvc)
		}
		if gotLN := msg.Get(logMD.Fields().ByName("log_name")).String(); gotLN != bigSvc {
			t.Fatalf("day %s StreamLogRows log_name = %q, want invariant pre-offload %q", tc.wantSubstr, gotLN, bigSvc)
		}

		outcomes[dIdx] = dayOutcome{logResSvc: logResSvc, spanResSvc: spanResSvc}
	}

	if outcomes[0].logResSvc == outcomes[1].logResSvc {
		t.Fatalf("expected distinct UTC-dated log resource.attributes[service.name] placeholders across midnight, both got %q", outcomes[0].logResSvc)
	}
	if outcomes[0].spanResSvc == outcomes[1].spanResSvc {
		t.Fatalf("expected distinct UTC-dated span resource.attributes[service.name] placeholders across midnight, both got %q", outcomes[0].spanResSvc)
	}
}

type mutatedNoRefsEnvelopeOffloader struct {
	mu               sync.Mutex
	recordedRes      pcommon.Resource
	recordedScope    pcommon.InstrumentationScope
	hasRecordedRes   bool
	hasRecordedScope bool
}

var _ transform.EnvelopePayloadOffloader = (*mutatedNoRefsEnvelopeOffloader)(nil)

func (*mutatedNoRefsEnvelopeOffloader) OffloadSpan(context.Context, ptrace.Span, pcommon.Resource, pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}
func (*mutatedNoRefsEnvelopeOffloader) OffloadLog(context.Context, plog.LogRecord, pcommon.Resource, pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}
func (*mutatedNoRefsEnvelopeOffloader) HasEligibleResource(res pcommon.Resource) bool {
	_, ok := res.Attributes().Get("res_mark")
	return ok
}
func (*mutatedNoRefsEnvelopeOffloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	_, ok := scope.Attributes().Get("scope_mark")
	return ok
}
func (*mutatedNoRefsEnvelopeOffloader) HasEligibleSpanRecord(ptrace.Span) bool   { return false }
func (*mutatedNoRefsEnvelopeOffloader) HasEligibleLogRecord(plog.LogRecord) bool { return false }
func (o *mutatedNoRefsEnvelopeOffloader) OffloadResource(_ context.Context, _ string, res pcommon.Resource) ([]transform.PayloadRef, bool, error) {
	res.Attributes().PutStr("res_mark", "rewritten")
	o.mu.Lock()
	o.recordedRes = res
	o.hasRecordedRes = true
	o.mu.Unlock()
	return nil, true, nil
}
func (o *mutatedNoRefsEnvelopeOffloader) OffloadScope(_ context.Context, _ string, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, bool, error) {
	scope.Attributes().PutStr("scope_mark", "rewritten")
	o.mu.Lock()
	o.recordedScope = scope
	o.hasRecordedScope = true
	o.mu.Unlock()
	return nil, true, nil
}
func (*mutatedNoRefsEnvelopeOffloader) OffloadSpanRecordTracked(context.Context, ptrace.Span) (transform.OffloadReport, error) {
	return transform.OffloadReport{}, nil
}
func (*mutatedNoRefsEnvelopeOffloader) OffloadLogRecordTracked(context.Context, plog.LogRecord) (transform.OffloadReport, error) {
	return transform.OffloadReport{}, nil
}

func TestEnvelopeOffloadMutatedWithoutRefsUnderTruncate(t *testing.T) {
	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 16
	lim.OnOversize = transform.OnOversizeTruncate

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("res_mark", "orig")
	rs.Resource().Attributes().PutStr("res_long", strings.Repeat("r", 40))
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().Attributes().PutStr("scope_mark", "orig")
	ss.Scope().Attributes().PutStr("scope_long", strings.Repeat("s", 40))
	sp := ss.Spans().AppendEmpty()
	sp.SetTraceID([16]byte{1})
	sp.SetSpanID([8]byte{2})
	sp.SetName("op")
	sp.SetStartTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
	sp.SetEndTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_001, 0)))

	off := &mutatedNoRefsEnvelopeOffloader{}
	opts := transform.Options{
		Limits:           lim,
		PayloadOffloader: off,
		Contract:         schema.ContractV1_1,
	}
	rows, rej := transform.SpanRows(td, opts)
	if len(rej) != 0 || len(rows) != 1 {
		t.Fatalf("SpanRows: len(rows)=%d len(rej)=%d (%+v), want 1 and 0", len(rows), len(rej), rej)
	}
	if trunc, _ := rows[0]["is_truncated"].(bool); !trunc {
		t.Fatalf("SpanRows is_truncated = %v, want true", rows[0]["is_truncated"])
	}
	resJSON, _ := rows[0]["resource"].(transform.Row)["attributes"].(string)
	scopeJSON, _ := rows[0]["instrumentation_scope"].(transform.Row)["attributes"].(string)
	if !strings.Contains(resJSON, `"res_mark":"rewritten"`) || strings.Contains(resJSON, strings.Repeat("r", 40)) {
		t.Fatalf("unexpected resource.attributes = %s", resJSON)
	}
	if !strings.Contains(scopeJSON, `"scope_mark":"rewritten"`) || strings.Contains(scopeJSON, strings.Repeat("s", 40)) {
		t.Fatalf("unexpected instrumentation_scope.attributes = %s", scopeJSON)
	}
	// Verify truncateResource/truncateScope reused the offload-owned clones in
	// place rather than allocating a second clone because len(refs) == 0.
	off.mu.Lock()
	hasRes, recRes := off.hasRecordedRes, off.recordedRes
	hasScope, recScope := off.hasRecordedScope, off.recordedScope
	off.mu.Unlock()
	if !hasRes || !hasScope {
		t.Fatalf("expected OffloadResource and OffloadScope to run (hasRes=%v, hasScope=%v)", hasRes, hasScope)
	}
	if v, ok := recRes.Attributes().Get("res_long"); !ok || len(v.Str()) >= 40 {
		t.Fatalf("offload-owned resource was not truncated in place: ok=%v len(res_long)=%d (want < 40)", ok, len(v.Str()))
	}
	if v, ok := recScope.Attributes().Get("scope_long"); !ok || len(v.Str()) >= 40 {
		t.Fatalf("offload-owned scope was not truncated in place: ok=%v len(scope_long)=%d (want < 40)", ok, len(v.Str()))
	}
	// Original caller-owned batch must remain untouched.
	if v, _ := rs.Resource().Attributes().Get("res_mark"); v.Str() != "orig" {
		t.Fatalf("original resource mutated: res_mark = %q", v.Str())
	}
	if v, _ := rs.Resource().Attributes().Get("res_long"); v.Str() != strings.Repeat("r", 40) {
		t.Fatalf("original resource truncated in place: len(res_long) = %d", len(v.Str()))
	}
	if v, _ := ss.Scope().Attributes().Get("scope_mark"); v.Str() != "orig" {
		t.Fatalf("original scope mutated: scope_mark = %q", v.Str())
	}
	if v, _ := ss.Scope().Attributes().Get("scope_long"); v.Str() != strings.Repeat("s", 40) {
		t.Fatalf("original scope truncated in place: len(scope_long) = %d", len(v.Str()))
	}
}

type unmutatedEnvelopeOffloader struct {
	mu         sync.Mutex
	resCalls   int
	scopeCalls int
}

var _ transform.EnvelopePayloadOffloader = (*unmutatedEnvelopeOffloader)(nil)

func (*unmutatedEnvelopeOffloader) OffloadSpan(context.Context, ptrace.Span, pcommon.Resource, pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}
func (*unmutatedEnvelopeOffloader) OffloadLog(context.Context, plog.LogRecord, pcommon.Resource, pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}
func (*unmutatedEnvelopeOffloader) HasEligibleResource(res pcommon.Resource) bool {
	_, ok := res.Attributes().Get("res_long")
	return ok
}
func (*unmutatedEnvelopeOffloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	_, ok := scope.Attributes().Get("scope_long")
	return ok
}
func (*unmutatedEnvelopeOffloader) HasEligibleSpanRecord(ptrace.Span) bool   { return false }
func (*unmutatedEnvelopeOffloader) HasEligibleLogRecord(plog.LogRecord) bool { return false }
func (o *unmutatedEnvelopeOffloader) OffloadResource(context.Context, string, pcommon.Resource) ([]transform.PayloadRef, bool, error) {
	o.mu.Lock()
	o.resCalls++
	o.mu.Unlock()
	return nil, false, nil
}
func (o *unmutatedEnvelopeOffloader) OffloadScope(context.Context, string, pcommon.InstrumentationScope) ([]transform.PayloadRef, bool, error) {
	o.mu.Lock()
	o.scopeCalls++
	o.mu.Unlock()
	return nil, false, nil
}
func (*unmutatedEnvelopeOffloader) OffloadSpanRecordTracked(context.Context, ptrace.Span) (transform.OffloadReport, error) {
	return transform.OffloadReport{}, nil
}
func (*unmutatedEnvelopeOffloader) OffloadLogRecordTracked(context.Context, plog.LogRecord) (transform.OffloadReport, error) {
	return transform.OffloadReport{}, nil
}

func TestEnvelopeOffloadUnmutatedClonesUnderTruncate(t *testing.T) {
	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 16
	lim.OnOversize = transform.OnOversizeTruncate

	wantResLong := "resource-" + strings.Repeat("r", 23) + "-res-end"
	wantScopeLong := "scope-" + strings.Repeat("s", 24) + "-scope-end"

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("res_long", wantResLong)
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().Attributes().PutStr("scope_long", wantScopeLong)
	sp := ss.Spans().AppendEmpty()
	sp.SetTraceID([16]byte{1})
	sp.SetSpanID([8]byte{2})
	sp.SetName("op")
	sp.SetStartTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
	sp.SetEndTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_001, 0)))

	off := &unmutatedEnvelopeOffloader{}
	opts := transform.Options{
		Limits:           lim,
		PayloadOffloader: off,
		Contract:         schema.ContractV1_1,
	}
	rows, rej := transform.SpanRows(td, opts)
	if len(rej) != 0 || len(rows) != 1 {
		t.Fatalf("SpanRows: len(rows)=%d len(rej)=%d (%+v), want 1 and 0", len(rows), len(rej), rej)
	}
	if trunc, _ := rows[0]["is_truncated"].(bool); !trunc {
		t.Fatalf("SpanRows is_truncated = %v, want true", rows[0]["is_truncated"])
	}
	off.mu.Lock()
	resCalls, scopeCalls := off.resCalls, off.scopeCalls
	off.mu.Unlock()
	if resCalls != 1 || scopeCalls != 1 {
		t.Fatalf("expected OffloadResource and OffloadScope to run once each (res=%d, scope=%d)", resCalls, scopeCalls)
	}
	assertTruncatedSingleAttr := func(field, key, want string) {
		t.Helper()
		sub, ok := rows[0][field].(transform.Row)
		if !ok {
			t.Fatalf("rows[0][%q] has type %T, want transform.Row", field, rows[0][field])
		}
		raw, ok := sub["attributes"].(string)
		if !ok {
			t.Fatalf("%s.attributes has type %T, want string", field, sub["attributes"])
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(raw), &attrs); err != nil {
			t.Fatalf("json.Unmarshal(%s.attributes=%q): %v", field, raw, err)
		}
		if len(attrs) != 1 {
			t.Fatalf("%s.attributes decoded %d keys (%v), want 1 (%q)", field, len(attrs), attrs, key)
		}
		got, ok := attrs[key].(string)
		if !ok || got != want {
			t.Fatalf("%s.attributes[%q] = %#v (ok=%v, len=%d), want %q (len=%d)", field, key, attrs[key], ok, len(got), want, lim.MaxValueBytes)
		}
	}
	assertTruncatedSingleAttr("resource", "res_long", wantResLong[:lim.MaxValueBytes])
	assertTruncatedSingleAttr("instrumentation_scope", "scope_long", wantScopeLong[:lim.MaxValueBytes])
	// When OffloadResource/OffloadScope report mutated=false, effRes/effScope
	// still alias the caller's batch, so truncateResource/truncateScope must
	// clone before truncating and leave the caller's input intact.
	if v, ok := rs.Resource().Attributes().Get("res_long"); !ok || v.Str() != wantResLong {
		t.Fatalf("caller resource mutated in place: ok=%v len(res_long)=%d (want %d)", ok, len(v.Str()), len(wantResLong))
	}
	if v, ok := ss.Scope().Attributes().Get("scope_long"); !ok || v.Str() != wantScopeLong {
		t.Fatalf("caller scope mutated in place: ok=%v len(scope_long)=%d (want %d)", ok, len(v.Str()), len(wantScopeLong))
	}
}

func TestResolveLogInsertIDsOffloadParityMixedAndPlaceholderBounds(t *testing.T) {
	fixedTime := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	const maxRowBytes = 1 << 20

	newOffloader := func(t *testing.T, bucket, prefix string, minBytes, maxObjBytes int) (*offload.Offloader, *offload.MemoryBlobStore) {
		t.Helper()
		store := offload.NewMemoryBlobStore()
		off, err := offload.New(store, offload.Options{
			Bucket:         bucket,
			Prefix:         prefix,
			MinBytes:       minBytes,
			MaxObjectBytes: maxObjBytes,
			Now:            func() time.Time { return fixedTime },
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		return off, store
	}

	assertFullParity := func(t *testing.T, ld plog.Logs, lim transform.Limits, mkOff func() (transform.PayloadOffloader, *offload.MemoryBlobStore), wantIDCount int, wantEmptyAt []int) {
		t.Helper()
		offRows, _ := mkOff()
		rowsOpts := transform.Options{
			Limits:             lim,
			PayloadOffloader:   offRows,
			SynthesizeInsertID: true,
		}
		rows, rejects := transform.LogRows(ld, rowsOpts)

		offStream, _ := mkOff()
		streamOpts := transform.Options{
			Limits:             lim,
			PayloadOffloader:   offStream,
			SynthesizeInsertID: true,
		}
		enc, kept, streamRej, streamDrops := transform.StreamLogRows(ld, streamOpts, maxRowBytes, logEnc)
		if len(streamDrops) != 0 {
			t.Fatalf("unexpected StreamLogRows drops: %+v", streamDrops)
		}
		if len(enc) != len(rows) || len(streamRej) != len(rejects) {
			t.Fatalf("LogRows vs StreamLogRows mismatch: rows=%d enc=%d rej=%+v streamRej=%+v", len(rows), len(enc), rejects, streamRej)
		}

		// Build expected ID slice indexed by flattened record ordinal.
		wantIDs := make([]string, ld.LogRecordCount())
		rowIdx := 0
		for _, k := range kept {
			wantIDs[k] = rows[rowIdx]["insert_id"].(string)
			rowIdx++
		}
		if len(wantIDs) != wantIDCount {
			t.Fatalf("wantIDs len = %d, want %d", len(wantIDs), wantIDCount)
		}
		for _, idx := range wantEmptyAt {
			if wantIDs[idx] != "" {
				t.Fatalf("expected LogRows/StreamLogRows to reject index %d, got insert_id=%q", idx, wantIDs[idx])
			}
		}

		offResolve, resolveStore := mkOff()
		resolveOpts := transform.Options{
			Limits:             lim,
			PayloadOffloader:   offResolve,
			SynthesizeInsertID: true,
		}
		gotIDs := transform.ResolveLogInsertIDs(ld, resolveOpts)
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("ResolveLogInsertIDs = %q, want %q (LogRows rejects=%+v)", gotIDs, wantIDs, rejects)
		}
		if n := resolveStore.Count(); n != 0 {
			t.Fatalf("ResolveLogInsertIDs wrote %d objects, want 0", n)
		}

		// Also verify ResolveLogInsertIDsForIndices on all indices and on non-empty subset.
		allIdx := make([]int, len(wantIDs))
		for i := range allIdx {
			allIdx[i] = i
		}
		gotForAll := transform.ResolveLogInsertIDsForIndices(ld, allIdx, resolveOpts)
		if !slices.Equal(gotForAll, wantIDs) {
			t.Fatalf("ResolveLogInsertIDsForIndices(all) = %q, want %q", gotForAll, wantIDs)
		}
		if n := resolveStore.Count(); n != 0 {
			t.Fatalf("ResolveLogInsertIDsForIndices wrote %d objects, want 0", n)
		}
	}

	t.Run("subcase_A_min_bytes_gt_max_value_bytes_mixed_record", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 256
		lim.OnOversize = transform.OnOversizeReject

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(1_000_000_000)
		lr0.Body().SetStr("same")
		lr0.Attributes().PutStr("eligible_big", strings.Repeat("E", 1500))
		lr0.Attributes().PutStr("inline_oversize", strings.Repeat("O", 500))

		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(1_000_000_000)
		lr1.Body().SetStr("same")

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 1000, 4096)
		}, 2, []int{0})
	})

	t.Run("subcase_B_over_max_object_bytes_alongside_eligible_attr", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 256
		lim.OnOversize = transform.OnOversizeReject

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_000_000_000)
		lr.Body().SetStr("ok")
		lr.Attributes().PutStr("eligible", strings.Repeat("E", 512))
		lr.Attributes().PutStr("too_large_for_offload", strings.Repeat("X", 2000))

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 128, 1024)
		}, 1, []int{0})
	})

	t.Run("subcase_C1_mixed_resource_bag_envelope", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 256
		lim.OnOversize = transform.OnOversizeReject

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("res_eligible", strings.Repeat("E", 1500))
		rl.Resource().Attributes().PutStr("res_inline_oversize", strings.Repeat("O", 500))
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_000_000_000)
		lr.Body().SetStr("ok")

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 1000, 4096)
		}, 1, []int{0})
	})

	t.Run("subcase_C2_legacy_eligible_offloader_cross_bag_bleed", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 256
		lim.OnOversize = transform.OnOversizeReject

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("res_eligible", strings.Repeat("E", 1500))
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_000_000_000)
		lr.Body().SetStr("ok")
		lr.Attributes().PutStr("lr_inline_oversize", strings.Repeat("O", 500))

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			off, store := newOffloader(t, "test-bucket", "otel-offload", 1000, 4096)
			return &legacyAdapter{off: off, conc: 1}, store
		}, 1, []int{0})
	})

	t.Run("subcase_D_placeholder_uri_exceeds_max_value_bytes", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 80
		lim.OnOversize = transform.OnOversizeReject

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_000_000_000)
		lr.Body().SetStr(strings.Repeat("B", 200))

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 64, 4096)
		}, 1, []int{0})
	})

	t.Run("subcase_E_bytes_bin_extension_nested_and_invalid_utf8_parity", func(t *testing.T) {
		// Exact string placeholder length for bucket="test-bucket", prefix="otel-offload",
		// signal="logs", date="2026-10-11", 64-hex sha256:
		// "<offloaded:gs://test-bucket/otel-offload/logs/2026-10-11/" (57) + 64 + ">" (1) = 122 bytes.
		// Bytes adds ".bin" (+4) = 126 bytes.
		const strPlaceholderLen = 122
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = strPlaceholderLen
		lim.OnOversize = transform.OnOversizeReject

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()

		// Record 0: eligible string body (placeholder 122 <= 122) -> ACCEPTED.
		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(1_000_000_000)
		lr0.Body().SetStr(strings.Repeat("S", 300))

		// Record 1: eligible bytes body (placeholder with .bin = 126 > 122) -> REJECTED.
		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(1_000_000_000)
		lr1.Body().SetEmptyBytes().FromRaw(bytes.Repeat([]byte{'b'}, 300))

		// Record 2: nested map mixing eligible string with ineligible oversize string -> REJECTED.
		lr2 := sl.LogRecords().AppendEmpty()
		lr2.SetTimestamp(1_000_000_000)
		lr2.Body().SetStr("ok")
		nested := lr2.Attributes().PutEmptyMap("nested")
		nested.PutStr("eligible", strings.Repeat("E", 300))
		nested.PutStr("inline_over", strings.Repeat("O", 180))

		// Record 3: invalid UTF-8 string whose raw len (100 < 250 MinBytes) is below
		// MaxValueBytes (122) but expands past 122 after U+FFFD replacement -> REJECTED.
		lr3 := sl.LogRecords().AppendEmpty()
		lr3.SetTimestamp(1_000_000_000)
		lr3.Body().SetStr("ok")
		lr3.Attributes().PutStr("eligible", strings.Repeat("E", 300))
		lr3.Attributes().PutStr("bad_utf8", strings.Repeat("\xffa", 50))

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 250, 4096)
		}, 4, []int{1, 2, 3})
	})

	t.Run("subcase_F_truncate_mode_keeps_mixed_record", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 80
		lim.OnOversize = transform.OnOversizeTruncate

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_000_000_000)
		lr.Body().SetStr(strings.Repeat("B", 200))
		lr.Attributes().PutStr("inline_oversize", strings.Repeat("O", 120))

		assertFullParity(t, ld, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 180, 4096)
		}, 1, nil)
	})

	t.Run("subcase_G_derived_inline_columns_rejected_even_when_offloaded", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 200
		lim.OnOversize = transform.OnOversizeReject

		oversize := strings.Repeat("d", 500)
		// Batch 1: offloaded resource service.name (placeholder 122 <= 200, inline service_name 500 > 200).
		ldSvc := plog.NewLogs()
		rlSvc := ldSvc.ResourceLogs().AppendEmpty()
		rlSvc.Resource().Attributes().PutStr("service.name", oversize)
		lrSvc := rlSvc.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lrSvc.SetTimestamp(1_000_000_000)
		lrSvc.Body().SetStr("ok")
		assertFullParity(t, ldSvc, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 256, 4096)
		}, 1, []int{0})

		// Batch 2: offloaded gcp.insert.id, gcp.log_name, and fallback event.name
		// alongside one healthy record.
		ldCols := plog.NewLogs()
		slCols := ldCols.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		lr0 := slCols.LogRecords().AppendEmpty()
		lr0.SetTimestamp(1_000_000_000)
		lr0.Body().SetStr("ok")
		lr0.Attributes().PutStr("gcp.insert.id", oversize)

		lr1 := slCols.LogRecords().AppendEmpty()
		lr1.SetTimestamp(1_000_000_000)
		lr1.Body().SetStr("ok")
		lr1.Attributes().PutStr("gcp.log_name", oversize)

		lr2 := slCols.LogRecords().AppendEmpty()
		lr2.SetTimestamp(1_000_000_000)
		lr2.Body().SetStr("ok")
		lr2.Attributes().PutStr("event.name", oversize)

		lr3 := slCols.LogRecords().AppendEmpty()
		lr3.SetTimestamp(1_000_000_000)
		lr3.Body().SetStr("ok")
		lr3.Attributes().PutStr("payload", oversize)

		assertFullParity(t, ldCols, lim, func() (transform.PayloadOffloader, *offload.MemoryBlobStore) {
			return newOffloader(t, "test-bucket", "otel-offload", 256, 4096)
		}, 4, []int{0, 1, 2})
	})
}
