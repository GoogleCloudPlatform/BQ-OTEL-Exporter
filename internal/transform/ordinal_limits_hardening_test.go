// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
)

const countingOffloadPlaceholder = "<offloaded:gs://bucket/obj>"

type countingInlineOffloader struct {
	minBytes int
	calls    atomic.Int32
}

func (o *countingInlineOffloader) PredictOffloadedValueLen(_ string, v pcommon.Value) (int, bool) {
	if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.minBytes {
		return len(countingOffloadPlaceholder), true
	}
	return 0, false
}

func (o *countingInlineOffloader) offloadMap(m pcommon.Map) bool {
	mutated := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.minBytes {
			v.SetStr(countingOffloadPlaceholder)
			mutated = true
		}
		return true
	})
	return mutated
}

func (o *countingInlineOffloader) OffloadSpan(_ context.Context, span ptrace.Span, resource pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	o.calls.Add(1)
	m1 := o.offloadMap(resource.Attributes())
	m2 := o.offloadMap(scope.Attributes())
	m3 := o.offloadMap(span.Attributes())
	if m1 || m2 || m3 {
		return []PayloadRef{{AttributePath: "attributes", ObjectRef: ObjectRef{URI: "gs://bucket/obj"}}}, nil
	}
	return nil, nil
}

func (o *countingInlineOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, resource pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	o.calls.Add(1)
	m0 := false
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes {
		lr.Body().SetStr(countingOffloadPlaceholder)
		m0 = true
	}
	m1 := o.offloadMap(resource.Attributes())
	m2 := o.offloadMap(scope.Attributes())
	m3 := o.offloadMap(lr.Attributes())
	if m0 || m1 || m2 || m3 {
		return []PayloadRef{{AttributePath: "attributes", ObjectRef: ObjectRef{URI: "gs://bucket/obj"}}}, nil
	}
	return nil, nil
}

type countingEnvelopeOffloader struct {
	countingInlineOffloader
}

func (o *countingEnvelopeOffloader) hasEligibleMap(m pcommon.Map) bool {
	found := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.minBytes {
			found = true
			return false
		}
		return true
	})
	return found
}

func (o *countingEnvelopeOffloader) HasEligibleResource(res pcommon.Resource) bool {
	return o.hasEligibleMap(res.Attributes())
}

func (o *countingEnvelopeOffloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	return o.hasEligibleMap(scope.Attributes())
}

func (o *countingEnvelopeOffloader) HasEligibleSpanRecord(span ptrace.Span) bool {
	return o.hasEligibleMap(span.Attributes())
}

func (o *countingEnvelopeOffloader) HasEligibleLogRecord(lr plog.LogRecord) bool {
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes {
		return true
	}
	return o.hasEligibleMap(lr.Attributes())
}

func (o *countingEnvelopeOffloader) OffloadResource(_ context.Context, _ string, res pcommon.Resource) ([]PayloadRef, bool, error) {
	o.calls.Add(1)
	if o.offloadMap(res.Attributes()) {
		return []PayloadRef{{AttributePath: "resource.attributes", ObjectRef: ObjectRef{URI: "gs://bucket/res"}}}, true, nil
	}
	return nil, false, nil
}

func (o *countingEnvelopeOffloader) OffloadScope(_ context.Context, _ string, scope pcommon.InstrumentationScope) ([]PayloadRef, bool, error) {
	o.calls.Add(1)
	if o.offloadMap(scope.Attributes()) {
		return []PayloadRef{{AttributePath: "instrumentation_scope.attributes", ObjectRef: ObjectRef{URI: "gs://bucket/scope"}}}, true, nil
	}
	return nil, false, nil
}

func (o *countingEnvelopeOffloader) OffloadSpanRecordTracked(_ context.Context, span ptrace.Span) (OffloadReport, error) {
	o.calls.Add(1)
	if o.offloadMap(span.Attributes()) {
		return OffloadReport{
			Refs:    []PayloadRef{{AttributePath: "attributes", ObjectRef: ObjectRef{URI: "gs://bucket/span"}}},
			Mutated: true,
		}, nil
	}
	return OffloadReport{}, nil
}

func (o *countingEnvelopeOffloader) OffloadLogRecordTracked(_ context.Context, lr plog.LogRecord) (OffloadReport, error) {
	o.calls.Add(1)
	bodyRef := 0
	var refs []PayloadRef
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes {
		lr.Body().SetStr(countingOffloadPlaceholder)
		refs = append(refs, PayloadRef{AttributePath: "body", ObjectRef: ObjectRef{URI: "gs://bucket/obj"}})
		bodyRef = 1
	}
	if o.offloadMap(lr.Attributes()) {
		refs = append(refs, PayloadRef{AttributePath: "attributes", ObjectRef: ObjectRef{URI: "gs://bucket/log"}})
	}
	if len(refs) > 0 {
		return OffloadReport{Refs: refs, BodyRefCount: bodyRef, Mutated: true}, nil
	}
	return OffloadReport{}, nil
}

type eligibleOnlyOffloader struct {
	countingInlineOffloader
}

func (o *eligibleOnlyOffloader) hasEligibleMap(m pcommon.Map) bool {
	found := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.minBytes {
			found = true
			return false
		}
		return true
	})
	return found
}

func (o *eligibleOnlyOffloader) HasEligibleSpan(span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	return o.hasEligibleMap(res.Attributes()) || o.hasEligibleMap(scope.Attributes()) || o.hasEligibleMap(span.Attributes())
}

func (o *eligibleOnlyOffloader) HasEligibleLog(lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) bool {
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes {
		return true
	}
	return o.hasEligibleMap(res.Attributes()) || o.hasEligibleMap(scope.Attributes()) || o.hasEligibleMap(lr.Attributes())
}

type nopSpanWireSink struct{}

func (nopSpanWireSink) EncodeSpanResource(pcommon.Map, uint32) []byte { return []byte("r") }
func (nopSpanWireSink) EncodeSpanScope(string, string, pcommon.Map, uint32) []byte {
	return []byte("s")
}
func (nopSpanWireSink) EncodeSpanWire(*SpanWireInput, int) ([]byte, int, bool) {
	return []byte("span"), 4, false
}

type captureLogWireSink struct {
	last LogWireInput
}

func (*captureLogWireSink) EncodeLogResource(pcommon.Map, uint32) []byte { return []byte("r") }
func (*captureLogWireSink) EncodeLogScope(string, string, pcommon.Map, uint32) []byte {
	return []byte("s")
}
func (s *captureLogWireSink) EncodeLogWire(in *LogWireInput, _ int) ([]byte, int, bool) {
	s.last = *in
	return []byte("log"), 3, false
}

func TestPreserveOrdinalPeersAppliesRedactorAndDefaultsMaxValueBytes(t *testing.T) {
	t.Run("logs_applies_redactor_without_mutating_input", func(t *testing.T) {
		rd, err := redact.New(redact.Config{
			BlockedKeys:      []string{"secret"},
			PseudonymizeKeys: []string{"user.id"},
			HMACKey:          "0123456789abcdef0123456789abcdef",
		})
		if err != nil {
			t.Fatalf("redact.New: %v", err)
		}

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for _, tc := range []struct {
			secret string
			userID string
		}{
			{"secret-a", "alice"},
			{"secret-b", "alice"},
			{"secret-c", "bob"},
		} {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(1_000_000_000)
			lr.Body().SetStr("auth event")
			lr.Attributes().PutStr("secret", tc.secret)
			lr.Attributes().PutStr("user.id", tc.userID)
		}
		before := marshalLogsJSON(t, ld)

		opts := Options{
			Limits:             DefaultLimits(),
			Redactor:           rd,
			SynthesizeInsertID: true,
		}
		rows, rejects := LogRows(ld, opts)
		if len(rejects) != 0 || len(rows) != 3 {
			t.Fatalf("LogRows = (%d rows, %d rejects), want (3, 0)", len(rows), len(rejects))
		}
		id0, _ := rows[0]["insert_id"].(string)
		id1, _ := rows[1]["insert_id"].(string)
		if id0 == "" || id1 == "" || id0 == id1 {
			t.Fatalf("expected distinct ordinal insert_ids for redacted peers, got %q and %q", id0, id1)
		}

		preserved := PreserveLogOrdinalPeersForContract(ld, []int{0, 1, 2}, []int{1}, opts)
		if !slices.Equal(preserved, []int{0, 1}) {
			t.Fatalf("PreserveLogOrdinalPeersForContract = %v, want [0 1]", preserved)
		}
		if marshalLogsJSON(t, ld) != before {
			t.Fatal("PreserveLogOrdinalPeersForContract mutated caller plog.Logs")
		}
	})

	t.Run("metrics_applies_redactor_without_mutating_input", func(t *testing.T) {
		rd, err := redact.New(redact.Config{
			BlockedKeys:      []string{"secret"},
			PseudonymizeKeys: []string{"user.id"},
			HMACKey:          "0123456789abcdef0123456789abcdef",
		})
		if err != nil {
			t.Fatalf("redact.New: %v", err)
		}

		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("auth.attempts")
		dps := m.SetEmptyGauge().DataPoints()
		for _, tc := range []struct {
			secret string
			userID string
		}{
			{"secret-a", "alice"},
			{"secret-b", "alice"},
			{"secret-c", "bob"},
		} {
			dp := dps.AppendEmpty()
			dp.SetTimestamp(1_000_000_000)
			dp.SetIntValue(1)
			dp.Attributes().PutStr("secret", tc.secret)
			dp.Attributes().PutStr("user.id", tc.userID)
		}

		opts := Options{
			Limits:   DefaultLimits(),
			Redactor: rd,
		}
		rows, rejects := MetricRows(md, opts)
		if len(rejects) != 0 || len(rows) != 3 {
			t.Fatalf("MetricRows = (%d rows, %d rejects), want (3, 0)", len(rows), len(rejects))
		}
		fp0, _ := rows[0]["point_fingerprint"].(string)
		fp1, _ := rows[1]["point_fingerprint"].(string)
		if fp0 == "" || fp1 == "" || fp0 == fp1 {
			t.Fatalf("expected distinct ordinal point_fingerprints for redacted peers, got %q and %q", fp0, fp1)
		}

		preserved := PreserveMetricOrdinalPeersForContract(md, []int{0, 1, 2}, []int{1}, opts)
		if !slices.Equal(preserved, []int{0, 1}) {
			t.Fatalf("PreserveMetricOrdinalPeersForContract = %v, want [0 1]", preserved)
		}
		if got := dps.At(0).Attributes().AsRaw()["secret"]; got != "secret-a" {
			t.Fatalf("PreserveMetricOrdinalPeersForContract mutated caller pmetric.Metrics: secret=%v", got)
		}
	})

	t.Run("unset_max_value_bytes_with_on_oversize_truncate_uses_default", func(t *testing.T) {
		opts := Options{
			SynthesizeInsertID: true,
			Limits:             Limits{OnOversize: OnOversizeTruncate},
		}

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for _, id := range []string{"explicit-0", "explicit-1"} {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(1_000_000_000)
			lr.Attributes().PutStr("gcp.insert.id", id)
		}
		if !AllLogsHaveExplicitInsertIDWithLimits(ld, []int{0, 1}, "", opts.Limits) {
			t.Fatal("AllLogsHaveExplicitInsertIDWithLimits = false, want true when MaxValueBytes is unset under OnOversizeTruncate")
		}
		if got := PreserveLogOrdinalPeersForContract(ld, []int{0, 1}, []int{1}, opts); !slices.Equal(got, []int{1}) {
			t.Fatalf("PreserveLogOrdinalPeersForContract(explicit IDs) = %v, want [1]", got)
		}

		md := pmetric.NewMetrics()
		sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
		for _, name := range []string{"cpu.usage", "mem.rss"} {
			m := sm.Metrics().AppendEmpty()
			m.SetName(name)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(1_000_000_000)
			dp.SetIntValue(7)
		}
		if got := PreserveMetricOrdinalPeersForContract(md, []int{0, 1}, []int{1}, opts); !slices.Equal(got, []int{1}) {
			t.Fatalf("PreserveMetricOrdinalPeersForContract(distinct metrics) = %v, want [1]", got)
		}
	})
}

func TestOffloaderEnforcesMaxValueBytesOnDerivedTopLevelColumns(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxValueBytes = 64
	lim.OnOversize = OnOversizeReject

	oversize := strings.Repeat("v", 200)

	newOffloaders := func() []struct {
		name string
		mk   func() (PayloadOffloader, *atomic.Int32)
	} {
		return []struct {
			name string
			mk   func() (PayloadOffloader, *atomic.Int32)
		}{
			{
				name: "legacy",
				mk: func() (PayloadOffloader, *atomic.Int32) {
					o := &countingInlineOffloader{minBytes: 64}
					return o, &o.calls
				},
			},
			{
				name: "envelope",
				mk: func() (PayloadOffloader, *atomic.Int32) {
					o := &countingEnvelopeOffloader{countingInlineOffloader: countingInlineOffloader{minBytes: 64}}
					return o, &o.calls
				},
			},
		}
	}

	makeSpanBatch := func(svc string) ptrace.Traces {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", svc)
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		sp.SetName("op")
		sp.SetStartTimestamp(1_000_000_000)
		sp.SetEndTimestamp(2_000_000_000)
		return td
	}

	for _, offKind := range newOffloaders() {
		t.Run("spans_service_name_reject_"+offKind.name, func(t *testing.T) {
			off, calls := offKind.mk()
			opts := Options{Limits: lim, PayloadOffloader: off}
			rows, rejects := SpanRows(makeSpanBatch(oversize), opts)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize || rejects[0].FieldPath != "service_name" {
				t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want 0 rows and ReasonValueSize on service_name", len(rows), rejects)
			}
			if got := calls.Load(); got != 0 {
				t.Fatalf("SpanRows invoked offloader %d times for doomed oversize service_name, want 0", got)
			}

			offStream, callsStream := offKind.mk()
			optsStream := Options{Limits: lim, PayloadOffloader: offStream}
			enc, kept, sRej, _ := StreamSpanRows(makeSpanBatch(oversize), optsStream, 1<<20, nopSpanWireSink{})
			if len(enc) != 0 || len(kept) != 0 || len(sRej) != 1 || sRej[0].Reason != ReasonValueSize || sRej[0].FieldPath != "service_name" {
				t.Fatalf("StreamSpanRows = (enc=%d, kept=%v, rejects=%+v), want 0 rows and ReasonValueSize on service_name", len(enc), kept, sRej)
			}
			if got := callsStream.Load(); got != 0 {
				t.Fatalf("StreamSpanRows invoked offloader %d times for doomed oversize service_name, want 0", got)
			}
		})

		t.Run("spans_service_name_truncate_"+offKind.name, func(t *testing.T) {
			truncLim := lim
			truncLim.OnOversize = OnOversizeTruncate
			off, _ := offKind.mk()
			rows, rejects := SpanRows(makeSpanBatch(oversize), Options{Limits: truncLim, PayloadOffloader: off})
			if len(rejects) != 0 || len(rows) != 1 {
				t.Fatalf("SpanRows(truncate) = (rows=%d, rejects=%+v), want 1 row", len(rows), rejects)
			}
			if got, _ := rows[0]["service_name"].(string); len(got) != truncLim.MaxValueBytes {
				t.Fatalf("truncated service_name len = %d, want %d", len(got), truncLim.MaxValueBytes)
			}
			if trunc, _ := rows[0]["is_truncated"].(bool); !trunc {
				t.Fatal("is_truncated = false, want true")
			}
		})

		logCases := []struct {
			name      string
			wantField string
			build     func() plog.Logs
		}{
			{
				name:      "service_name",
				wantField: "service_name",
				build: func() plog.Logs {
					ld := plog.NewLogs()
					rl := ld.ResourceLogs().AppendEmpty()
					rl.Resource().Attributes().PutStr("service.name", oversize)
					lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
					lr.SetTimestamp(1_000_000_000)
					lr.Body().SetStr("ok")
					return ld
				},
			},
			{
				name:      "log_name",
				wantField: "log_name",
				build: func() plog.Logs {
					ld := plog.NewLogs()
					lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
					lr.SetTimestamp(1_000_000_000)
					lr.Body().SetStr("ok")
					lr.Attributes().PutStr("gcp.log_name", oversize)
					return ld
				},
			},
			{
				name:      "insert_id",
				wantField: "insert_id",
				build: func() plog.Logs {
					ld := plog.NewLogs()
					lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
					lr.SetTimestamp(1_000_000_000)
					lr.Body().SetStr("ok")
					lr.Attributes().PutStr("gcp.insert.id", oversize)
					return ld
				},
			},
			{
				name:      "fallback_event_name",
				wantField: "event_name",
				build: func() plog.Logs {
					ld := plog.NewLogs()
					lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
					lr.SetTimestamp(1_000_000_000)
					lr.Body().SetStr("ok")
					lr.Attributes().PutStr("event.name", oversize)
					return ld
				},
			},
		}

		for _, tc := range logCases {
			t.Run("logs_"+tc.name+"_"+offKind.name, func(t *testing.T) {
				off, calls := offKind.mk()
				opts := Options{Limits: lim, PayloadOffloader: off, SynthesizeInsertID: true}
				rows, rejects := LogRows(tc.build(), opts)
				if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize || rejects[0].FieldPath != tc.wantField {
					t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 0 rows and ReasonValueSize on %s", len(rows), rejects, tc.wantField)
				}
				if got := calls.Load(); got != 0 {
					t.Fatalf("LogRows invoked offloader %d times for doomed oversize %s, want 0", got, tc.wantField)
				}

				offStream, callsStream := offKind.mk()
				optsStream := Options{Limits: lim, PayloadOffloader: offStream, SynthesizeInsertID: true}
				sink := &captureLogWireSink{}
				enc, kept, sRej, _ := StreamLogRows(tc.build(), optsStream, 1<<20, sink)
				if len(enc) != 0 || len(kept) != 0 || len(sRej) != 1 || sRej[0].Reason != ReasonValueSize || sRej[0].FieldPath != tc.wantField {
					t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rejects=%+v), want 0 rows and ReasonValueSize on %s", len(enc), kept, sRej, tc.wantField)
				}
				if got := callsStream.Load(); got != 0 {
					t.Fatalf("StreamLogRows invoked offloader %d times for doomed oversize %s, want 0", got, tc.wantField)
				}

				offRes, callsRes := offKind.mk()
				ids := ResolveLogInsertIDs(tc.build(), Options{Limits: lim, PayloadOffloader: offRes, SynthesizeInsertID: true})
				if !slices.Equal(ids, []string{""}) {
					t.Fatalf("ResolveLogInsertIDs = %v, want [\"\"]", ids)
				}
				if got := callsRes.Load(); got != 0 {
					t.Fatalf("ResolveLogInsertIDs invoked offloader %d times, want 0", got)
				}
			})
		}

		t.Run("logs_top_level_event_name_overrides_offloaded_attr_"+offKind.name, func(t *testing.T) {
			ld := plog.NewLogs()
			lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(1_000_000_000)
			lr.SetEventName("short.event")
			lr.Body().SetStr("ok")
			lr.Attributes().PutStr("event.name", oversize)

			off, _ := offKind.mk()
			rows, rejects := LogRows(ld, Options{Limits: lim, PayloadOffloader: off, SynthesizeInsertID: true})
			if len(rejects) != 0 || len(rows) != 1 {
				t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 1 row when top-level event_name is short and attr event.name is offloaded", len(rows), rejects)
			}
			if got, _ := rows[0]["event_name"].(string); got != "short.event" {
				t.Fatalf("event_name = %q, want short.event", got)
			}
		})
	}
}

func TestResolveLogInsertIDsOffloaderParityWithoutSideEffects(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxValueBytes = 64
	lim.OnOversize = OnOversizeReject

	// Build two records:
	// - record 0 has a 200-byte attribute below the offloader threshold (1000),
	//   so LogRows leaves it inline and rejects it with ReasonValueSize.
	// - record 1 is healthy and should receive ordinal 0 (NOT shifted by record 0).
	makeBatch := func() plog.Logs {
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()

		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(1_000_000_000)
		lr0.Body().SetStr("same")
		lr0.Attributes().PutStr("non_offloaded", strings.Repeat("x", 200))

		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(1_000_000_000)
		lr1.Body().SetStr("same")
		return ld
	}

	t.Run("envelope_offloader_ineligible_record_matches_log_rows_zero_uploads", func(t *testing.T) {
		offForRows := &countingEnvelopeOffloader{countingInlineOffloader: countingInlineOffloader{minBytes: 1000}}
		rows, rejects := LogRows(makeBatch(), Options{Limits: lim, PayloadOffloader: offForRows, SynthesizeInsertID: true})
		if len(rows) != 1 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 1 row + 1 ReasonValueSize", len(rows), rejects)
		}
		wantID := rows[0]["insert_id"].(string)

		offForResolve := &countingEnvelopeOffloader{countingInlineOffloader: countingInlineOffloader{minBytes: 1000}}
		ids := ResolveLogInsertIDs(makeBatch(), Options{Limits: lim, PayloadOffloader: offForResolve, SynthesizeInsertID: true})
		if !slices.Equal(ids, []string{"", wantID}) {
			t.Fatalf("ResolveLogInsertIDs = %v, want [\"\" %q]", ids, wantID)
		}
		if got := offForResolve.calls.Load(); got != 0 {
			t.Fatalf("ResolveLogInsertIDs invoked offloader %d times, want 0", got)
		}
	})

	t.Run("eligible_only_offloader_ineligible_record_matches_log_rows_zero_uploads", func(t *testing.T) {
		offForRows := &eligibleOnlyOffloader{countingInlineOffloader: countingInlineOffloader{minBytes: 1000}}
		rows, rejects := LogRows(makeBatch(), Options{Limits: lim, PayloadOffloader: offForRows, SynthesizeInsertID: true})
		if len(rows) != 1 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 1 row + 1 ReasonValueSize", len(rows), rejects)
		}
		wantID := rows[0]["insert_id"].(string)

		offForResolve := &eligibleOnlyOffloader{countingInlineOffloader: countingInlineOffloader{minBytes: 1000}}
		ids := ResolveLogInsertIDs(makeBatch(), Options{Limits: lim, PayloadOffloader: offForResolve, SynthesizeInsertID: true})
		if !slices.Equal(ids, []string{"", wantID}) {
			t.Fatalf("ResolveLogInsertIDs = %v, want [\"\" %q]", ids, wantID)
		}
		if got := offForResolve.calls.Load(); got != 0 {
			t.Fatalf("ResolveLogInsertIDs invoked offloader %d times, want 0", got)
		}
	})
}

func TestLogRecordEventNameEnforcesMaxValueBytesUnderReject(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxValueBytes = 64
	lim.OnOversize = OnOversizeReject

	makeBatch := func() plog.Logs {
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_000_000_000)
		lr.SetEventName(strings.Repeat("e", 200))
		lr.Body().SetStr("ok")
		return ld
	}

	rows, rejects := LogRows(makeBatch(), Options{Limits: lim, SynthesizeInsertID: true})
	if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize || rejects[0].FieldPath != "event_name" {
		t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 0 rows and ReasonValueSize on event_name", len(rows), rejects)
	}

	sink := &captureLogWireSink{}
	enc, kept, sRej, _ := StreamLogRows(makeBatch(), Options{Limits: lim, SynthesizeInsertID: true}, 1<<20, sink)
	if len(enc) != 0 || len(kept) != 0 || len(sRej) != 1 || sRej[0].Reason != ReasonValueSize || sRej[0].FieldPath != "event_name" {
		t.Fatalf("StreamLogRows = (enc=%d, kept=%v, rejects=%+v), want 0 rows and ReasonValueSize on event_name", len(enc), kept, sRej)
	}

	ids := ResolveLogInsertIDs(makeBatch(), Options{Limits: lim, SynthesizeInsertID: true})
	if !slices.Equal(ids, []string{""}) {
		t.Fatalf("ResolveLogInsertIDs = %v, want [\"\"]", ids)
	}

	off := &countingEnvelopeOffloader{countingInlineOffloader: countingInlineOffloader{minBytes: 1}}
	offRows, offRej := LogRows(makeBatch(), Options{Limits: lim, PayloadOffloader: off, SynthesizeInsertID: true})
	if len(offRows) != 0 || len(offRej) != 1 || offRej[0].Reason != ReasonValueSize || offRej[0].FieldPath != "event_name" {
		t.Fatalf("LogRows(offloader) = (rows=%d, rejects=%+v), want 0 rows and ReasonValueSize on event_name", len(offRows), offRej)
	}
	if got := off.calls.Load(); got != 0 {
		t.Fatalf("LogRows(offloader) called offloader %d times for oversize event_name, want 0", got)
	}

	truncLim := lim
	truncLim.OnOversize = OnOversizeTruncate
	tRows, tRej := LogRows(makeBatch(), Options{Limits: truncLim, SynthesizeInsertID: true})
	if len(tRej) != 0 || len(tRows) != 1 {
		t.Fatalf("LogRows(truncate) = (rows=%d, rejects=%+v), want 1 row", len(tRows), tRej)
	}
	if got, _ := tRows[0]["event_name"].(string); len(got) != truncLim.MaxValueBytes {
		t.Fatalf("truncated event_name len = %d, want %d", len(got), truncLim.MaxValueBytes)
	}
	if trunc, _ := tRows[0]["is_truncated"].(bool); !trunc {
		t.Fatal("is_truncated = false, want true")
	}
}

func TestPreserveOrdinalPeersUsesCloneAndReusesRememberingMemo(t *testing.T) {
	t.Run("logs_remembering_memo_and_standalone_zero_extra_on_redact", func(t *testing.T) {
		var redactCalls atomic.Int32
		baseRed, err := redact.New(redact.Config{
			HMACKey:          "0123456789abcdef0123456789abcdef",
			HMACKeyID:        "k1",
			PseudonymizeKeys: []string{"secret"},
			OnRedact: func(_ string, count int) {
				redactCalls.Add(int32(count))
			},
		})
		if err != nil {
			t.Fatalf("redact.New: %v", err)
		}

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for range 2 {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(1_000_000_000)
			lr.Body().SetStr("same")
			lr.Attributes().PutStr("secret", "same-secret")
		}

		opts := Options{
			Limits:             DefaultLimits(),
			Redactor:           baseRed.Remembering(),
			SynthesizeInsertID: true,
		}
		rows, rejects := LogRows(ld, opts)
		if len(rows) != 2 || len(rejects) != 0 {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 2 and 0", len(rows), rejects)
		}
		if got := redactCalls.Load(); got != 2 {
			t.Fatalf("OnRedact after LogRows = %d, want 2", got)
		}

		peers := PreserveLogOrdinalPeersForContract(ld, []int{0, 1}, []int{1}, opts)
		if !slices.Equal(peers, []int{0, 1}) {
			t.Fatalf("PreserveLogOrdinalPeersForContract = %v, want [0 1]", peers)
		}
		if got := redactCalls.Load(); got != 2 {
			t.Fatalf("OnRedact after PreserveLogOrdinalPeersForContract = %d, want 2 (no duplicate callback)", got)
		}

		// Standalone call without Remembering also avoids firing OnRedact and leaves caller ld intact.
		standalonePeers := PreserveLogOrdinalPeersForContract(ld, []int{0, 1}, []int{1}, Options{
			Limits:             DefaultLimits(),
			Redactor:           baseRed,
			SynthesizeInsertID: true,
		})
		if !slices.Equal(standalonePeers, []int{0, 1}) {
			t.Fatalf("standalone PreserveLogOrdinalPeersForContract = %v, want [0 1]", standalonePeers)
		}
		if got := redactCalls.Load(); got != 2 {
			t.Fatalf("OnRedact after standalone PreserveLogOrdinalPeersForContract = %d, want 2", got)
		}
		if got, _ := sl.LogRecords().At(0).Attributes().Get("secret"); got.Str() != "same-secret" {
			t.Fatalf("caller ld mutated: secret = %q, want same-secret", got.Str())
		}
	})

	t.Run("metrics_remembering_memo_and_standalone_zero_extra_on_redact", func(t *testing.T) {
		var redactCalls atomic.Int32
		baseRed, err := redact.New(redact.Config{
			HMACKey:          "0123456789abcdef0123456789abcdef",
			HMACKeyID:        "k1",
			PseudonymizeKeys: []string{"secret"},
			OnRedact: func(_ string, count int) {
				redactCalls.Add(int32(count))
			},
		})
		if err != nil {
			t.Fatalf("redact.New: %v", err)
		}

		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m")
		dps := m.SetEmptyGauge().DataPoints()
		for range 2 {
			dp := dps.AppendEmpty()
			dp.SetTimestamp(1_000_000_000)
			dp.SetIntValue(1)
			dp.Attributes().PutStr("secret", "same-secret")
		}

		opts := Options{
			Limits:   DefaultLimits(),
			Redactor: baseRed.Remembering(),
		}
		rows, rejects := MetricRows(md, opts)
		if len(rows) != 2 || len(rejects) != 0 {
			t.Fatalf("MetricRows = (rows=%d, rejects=%+v), want 2 and 0", len(rows), rejects)
		}
		if got := redactCalls.Load(); got != 2 {
			t.Fatalf("OnRedact after MetricRows = %d, want 2", got)
		}

		peers := PreserveMetricOrdinalPeersForContract(md, []int{0, 1}, []int{1}, opts)
		if !slices.Equal(peers, []int{0, 1}) {
			t.Fatalf("PreserveMetricOrdinalPeersForContract = %v, want [0 1]", peers)
		}
		if got := redactCalls.Load(); got != 2 {
			t.Fatalf("OnRedact after PreserveMetricOrdinalPeersForContract = %d, want 2 (no duplicate callback)", got)
		}

		standalonePeers := PreserveMetricOrdinalPeersForContract(md, []int{0, 1}, []int{1}, Options{
			Limits:   DefaultLimits(),
			Redactor: baseRed,
		})
		if !slices.Equal(standalonePeers, []int{0, 1}) {
			t.Fatalf("standalone PreserveMetricOrdinalPeersForContract = %v, want [0 1]", standalonePeers)
		}
		if got := redactCalls.Load(); got != 2 {
			t.Fatalf("OnRedact after standalone PreserveMetricOrdinalPeersForContract = %d, want 2", got)
		}
		if got, _ := dps.At(0).Attributes().Get("secret"); got.Str() != "same-secret" {
			t.Fatalf("caller md mutated: secret = %q, want same-secret", got.Str())
		}
	})
}
