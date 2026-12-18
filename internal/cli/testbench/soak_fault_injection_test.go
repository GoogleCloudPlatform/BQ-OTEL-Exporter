// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func TestParseFaultScheduleValidation(t *testing.T) {
	t.Parallel()

	t.Run("empty_disabled", func(t *testing.T) {
		sched, err := ParseFaultSchedule("")
		if err != nil {
			t.Fatalf("ParseFaultSchedule(\"\") error = %v", err)
		}
		if sched != nil {
			t.Fatalf("ParseFaultSchedule(\"\") = %+v, want nil", sched)
		}
	})

	t.Run("presets", func(t *testing.T) {
		for preset := range FaultSchedulePresets() {
			sched, err := ParseFaultSchedule(preset)
			if err != nil {
				t.Fatalf("ParseFaultSchedule(%q) error = %v", preset, err)
			}
			if sched == nil || len(sched.Rules) == 0 {
				t.Fatalf("ParseFaultSchedule(%q) returned empty schedule", preset)
			}
		}
	})

	t.Run("explicit_all_kinds_with_optional_duration", func(t *testing.T) {
		spec := "write_429@30s:5s, write_503@1m:10s, gcs_429@45s:5s, gcs_503@2m, stream_drop@20s, cred_refresh@50s, collector_restart@5m"
		sched, err := ParseFaultSchedule(spec)
		if err != nil {
			t.Fatalf("ParseFaultSchedule() error = %v", err)
		}
		if len(sched.Rules) != 7 {
			t.Fatalf("len(Rules) = %d, want 7", len(sched.Rules))
		}
		if sched.Rules[0].Kind != FaultKindWrite429 || sched.Rules[0].Interval != 30*time.Second || sched.Rules[0].Duration != 5*time.Second {
			t.Fatalf("rule[0] = %+v, want write_429@30s:5s", sched.Rules[0])
		}
		if sched.Rules[6].Kind != FaultKindCollectorRestart || sched.Rules[6].Interval != 5*time.Minute || sched.Rules[6].Duration != 0 {
			t.Fatalf("rule[6] = %+v, want collector_restart@5m", sched.Rules[6])
		}
	})

	invalidCases := []struct {
		name string
		spec string
	}{
		{name: "unknown_kind", spec: "disk_full@10s"},
		{name: "missing_interval", spec: "write_429"},
		{name: "empty_entry", spec: "write_429@10s,"},
		{name: "zero_interval", spec: "write_429@0s"},
		{name: "negative_interval", spec: "write_429@-5s"},
		{name: "negative_duration", spec: "write_429@10s:-1s"},
		{name: "duration_ge_interval", spec: "write_429@10s:10s"},
		{name: "duration_gt_interval", spec: "write_429@10s:15s"},
		{name: "duplicate_kind", spec: "write_429@10s,write_429@20s"},
		{name: "extra_colon", spec: "write_429@10s:2s:1s"},
		{name: "discrete_duration_restart", spec: "collector_restart@1m:10s"},
		{name: "discrete_duration_cred_refresh", spec: "cred_refresh@1m:10s"},
		{name: "discrete_duration_stream_drop", spec: "stream_drop@1m:10s"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseFaultSchedule(tc.spec); err == nil {
				t.Fatalf("ParseFaultSchedule(%q) succeeded, want error", tc.spec)
			}
		})
	}
}

func TestFaultScheduleNormalizeModeValidation(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(cfgPath, []byte("receivers: {}\nexporters: {}\nservice: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	bqFakeRestart := RunnerConfig{
		Mode:          ModeBQFake,
		FaultSchedule: "collector_restart@1s",
	}
	if err := bqFakeRestart.Normalize(); err == nil || !strings.Contains(err.Error(), "collector_restart") {
		t.Fatalf("ModeBQFake with collector_restart Normalize() err = %v, want collector_restart mode error", err)
	}

	bqFakeGCSNoOffload := RunnerConfig{
		Mode:          ModeBQFake,
		FaultSchedule: "gcs_429@1s",
	}
	if err := bqFakeGCSNoOffload.Normalize(); err == nil || !strings.Contains(err.Error(), "offload-dir") {
		t.Fatalf("ModeBQFake with gcs_429 and empty OffloadDir Normalize() err = %v, want offload-dir error", err)
	}

	bqFakeGCSWithOffload := RunnerConfig{
		Mode:          ModeBQFake,
		OffloadDir:    t.TempDir(),
		FaultSchedule: "smoke",
	}
	if err := bqFakeGCSWithOffload.Normalize(); err != nil {
		t.Fatalf("ModeBQFake with OffloadDir and smoke preset Normalize() err = %v", err)
	}

	bqFake72hGA := RunnerConfig{
		Mode:          ModeBQFake,
		OffloadDir:    t.TempDir(),
		FaultSchedule: "72h-ga",
	}
	if err := bqFake72hGA.Normalize(); err != nil {
		t.Fatalf("ModeBQFake with OffloadDir and 72h-ga preset Normalize() err = %v", err)
	}

	collectorGCS := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		FaultSchedule:   "gcs_503@1s",
	}
	if err := collectorGCS.Normalize(); err == nil || !strings.Contains(err.Error(), "gcs_429 and gcs_503") {
		t.Fatalf("ModeCollector with gcs_503 Normalize() err = %v, want gcs error", err)
	}

	// cred_refresh is supported only in ModeBQFake (not ModeCollector or ModeLive).
	collectorCredRefresh := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		FaultSchedule:   "cred_refresh@1s",
	}
	if err := collectorCredRefresh.Normalize(); err == nil || !strings.Contains(err.Error(), "cred_refresh") {
		t.Fatalf("ModeCollector with cred_refresh Normalize() err = %v, want cred_refresh error", err)
	}
	liveDirectCredRefresh := RunnerConfig{
		Mode:          ModeLive,
		ProjectID:     "my-proj",
		DatasetID:     "my_ds",
		FaultSchedule: "cred_refresh@1s",
	}
	if err := liveDirectCredRefresh.Normalize(); err == nil || !strings.Contains(err.Error(), "cred_refresh") {
		t.Fatalf("ModeLive with cred_refresh Normalize() err = %v, want cred_refresh error", err)
	}

	for _, kind := range []string{"write_429@1s", "write_503@1s", "stream_drop@1s", "gcs_429@1s", "gcs_503@1s", "cred_refresh@1s", "72h-ga"} {
		liveCfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       os.Args[0],
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			ProjectID:          "my-proj",
			DatasetID:          "my_ds",
			FaultSchedule:      kind,
		}
		if err := liveCfg.Normalize(); err == nil {
			t.Fatalf("live collector with %q Normalize() = nil, want error", kind)
		}
	}

	// Estimated steady-state volume crossing warmupSeqOffset (2.8e9) must fail closed when ReconcileBQ is enabled.
	overflowSeqCfg := RunnerConfig{
		Mode:        ModeBQFake,
		TargetRate:  11000,
		Duration:    72 * time.Hour,
		ReconcileBQ: true,
	}
	if err := overflowSeqCfg.Normalize(); err == nil || !strings.Contains(err.Error(), "warmup sequence boundary") {
		t.Fatalf("ReconcileBQ exceeding warmupSeqOffset Normalize() err = %v, want warmup sequence boundary error", err)
	}

	liveMissingReconcile := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		CollectorAllowLive: true,
		ProjectID:          "my-proj",
		DatasetID:          "my_ds",
		FaultSchedule:      "72h-ga-live",
		ReconcileBQ:        false,
	}
	if err := liveMissingReconcile.Normalize(); err == nil || !strings.Contains(err.Error(), "requires -reconcile-bq") {
		t.Fatalf("live collector with collector_restart and ReconcileBQ=false Normalize() err = %v, want requires -reconcile-bq", err)
	}

	liveValid := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		CollectorAllowLive: true,
		ProjectID:          "my-proj",
		DatasetID:          "my_ds",
		FaultSchedule:      "72h-ga-live",
		ReconcileBQ:        true,
	}
	if err := liveValid.Normalize(); err != nil {
		t.Fatalf("live collector with 72h-ga-live Normalize() err = %v", err)
	}

	badSched := RunnerConfig{
		Mode:          ModeBQFake,
		FaultSchedule: "bogus_fault@1s",
	}
	if err := badSched.Normalize(); err == nil {
		t.Fatal("invalid FaultSchedule Normalize() = nil, want error")
	}

	validCollector := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		FaultSchedule:   "collector-smoke",
		ReconcileBQ:     true,
	}
	if err := validCollector.Normalize(); err != nil {
		t.Fatalf("valid collector config Normalize() error = %v", err)
	}
}

func TestFaultSchedulerDeterministicVirtualClock(t *testing.T) {
	t.Parallel()

	t.Run("exact_per_tick_schedule_and_applied_gating", func(t *testing.T) {
		sched, err := ParseFaultSchedule("write_429@100ms,write_503@150ms,gcs_429@200ms,gcs_503@250ms,stream_drop@120ms,cred_refresh@180ms,collector_restart@300ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}

		var (
			mu         sync.Mutex
			events     []FaultEventKind
			skipFirstW atomic.Bool
		)
		skipFirstW.Store(true)
		record := func(kind FaultEventKind) faultHandler {
			return func(context.Context) (bool, error) {
				if kind == FaultKindWrite429 && skipFirstW.Swap(false) {
					return false, nil // unapplied tick must not increment counters
				}
				mu.Lock()
				events = append(events, kind)
				mu.Unlock()
				return true, nil
			}
		}

		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onWrite429:         record(FaultKindWrite429),
			onWrite503:         record(FaultKindWrite503),
			onGCS429:           record(FaultKindGCS429),
			onGCS503:           record(FaultKindGCS503),
			onStreamDrop:       record(FaultKindStreamDrop),
			onCredRefresh:      record(FaultKindCredRefresh),
			onCollectorRestart: record(FaultKindCollectorRestart),
		})

		start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		// Advance in fine 10ms steps so every scheduled interval fires distinctly.
		for ms := 10; ms <= 350; ms += 10 {
			runner.AdvanceTo(t.Context(), start, start.Add(time.Duration(ms)*time.Millisecond))
		}

		summary := runner.Summary()
		if summary == nil {
			t.Fatal("runner.Summary() = nil, want populated summary")
		}
		wantCounts := map[FaultEventKind]int64{
			FaultKindWrite429:         2, // 100ms skipped (applied=false), 200ms & 300ms applied
			FaultKindWrite503:         2, // 150ms, 300ms
			FaultKindGCS429:           1, // 200ms
			FaultKindGCS503:           1, // 250ms
			FaultKindStreamDrop:       2, // 120ms, 240ms
			FaultKindCredRefresh:      1, // 180ms
			FaultKindCollectorRestart: 1, // 300ms
		}
		for kind, want := range wantCounts {
			if got := summary.InjectedByKind[string(kind)]; got != want {
				t.Errorf("InjectedByKind[%q] = %d, want %d (all=%+v)", kind, got, want, summary.InjectedByKind)
			}
		}
		if summary.RestartsCompleted != 1 || summary.CredentialRefreshes != 1 || summary.TotalInjected != 10 {
			t.Errorf("summary = %+v, want restarts=1 cred=1 total=10", summary)
		}
	})

	t.Run("missed_intervals_coalesce_on_long_pause", func(t *testing.T) {
		sched, err := ParseFaultSchedule("write_429@100ms,collector_restart@200ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		var wCount, rCount atomic.Int64
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onWrite429: func(context.Context) (bool, error) {
				wCount.Add(1)
				return true, nil
			},
			onCollectorRestart: func(context.Context) (bool, error) {
				rCount.Add(1)
				return true, nil
			},
		})
		start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		// Single 1s jump across 10 write_429 and 5 restart intervals must coalesce to 1 each.
		runner.AdvanceTo(t.Context(), start, start.Add(time.Second))
		if wCount.Load() != 1 || rCount.Load() != 1 {
			t.Fatalf("coalesced counts write_429=%d restart=%d, want 1/1", wCount.Load(), rCount.Load())
		}
	})

	t.Run("duration_window_stays_active_and_fires_continuation", func(t *testing.T) {
		sched, err := ParseFaultSchedule("write_429@100ms:40ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		var wCount atomic.Int64
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onWrite429: func(context.Context) (bool, error) {
				wCount.Add(1)
				return true, nil
			},
		})
		start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		runner.AdvanceTo(t.Context(), start, start.Add(100*time.Millisecond))
		if !runner.IsActive(FaultKindWrite429, start.Add(120*time.Millisecond)) {
			t.Fatal("expected write_429 window to be active at +120ms")
		}
		if runner.IsActive(FaultKindWrite429, start.Add(145*time.Millisecond)) {
			t.Fatal("expected write_429 window to have ended by +145ms")
		}
		// Continuation tick inside the open window re-arms the hook but counts
		// the sustained window activation ONCE in scheduled/injected summaries.
		runner.AdvanceTo(t.Context(), start, start.Add(120*time.Millisecond))
		if wCount.Load() < 2 {
			t.Fatalf("expected >= 2 ticks inside active Duration window, got %d", wCount.Load())
		}
		if len(runner.ActiveKinds(start.Add(120*time.Millisecond))) != 1 {
			t.Fatalf("ActiveKinds at +120ms = %v, want [write_429]", runner.ActiveKinds(start.Add(120*time.Millisecond)))
		}
		sum := runner.Summary()
		if sum.ScheduledByKind["write_429"] != 1 || sum.InjectedByKind["write_429"] != 1 {
			t.Fatalf("sustained Duration window counted %d scheduled / %d injected, want 1 / 1",
				sum.ScheduledByKind["write_429"], sum.InjectedByKind["write_429"])
		}
	})
}

func TestBQFakeFaultScheduleAndOffloadRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces", "logs", "metrics"},
		Duration:              500 * time.Millisecond,
		BatchSize:             16,
		Workers:               2,
		StreamPoolSize:        1,
		ConnectionPoolSize:    1,
		PayloadBytes:          512,
		UniquePayloads:        true,
		OffloadDir:            t.TempDir(),
		OffloadThresholdBytes: 128,
		FaultSchedule:         "write_429@80ms,write_503@130ms,gcs_429@35ms,gcs_503@65ms,stream_drop@110ms,cred_refresh@50ms",
		ReconcileBQ:           true,
		CallTimeout:           10 * time.Second,
	}

	report, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(report.Results) != 3 {
		t.Fatalf("len(report.Results) = %d, want 3", len(report.Results))
	}
	for _, res := range report.Results {
		if res.DeliveredRows != res.RecordsSubmitted || res.MissingRows != 0 {
			t.Errorf("signal %s lossless mismatch: submitted=%d delivered=%d missing=%d",
				res.Signal, res.RecordsSubmitted, res.DeliveredRows, res.MissingRows)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.TotalInjected == 0 {
			t.Errorf("signal %s expected non-zero FaultScheduleSummary, got %+v", res.Signal, res.FaultScheduleSummary)
		}
		if res.FaultScheduleSummary != nil && res.FaultScheduleSummary.CredentialRefreshes == 0 {
			t.Errorf("signal %s expected CredentialRefreshes > 0, got %+v", res.Signal, res.FaultScheduleSummary)
		}
		if res.Signal == "traces" || res.Signal == "logs" {
			if res.Telemetry.OffloadedPayloads == 0 {
				t.Errorf("signal %s expected OffloadedPayloads > 0 when PayloadBytes=512 > OffloadThresholdBytes=128", res.Signal)
			}
			gcsConsumed := res.FaultScheduleSummary.InjectedByKind[string(FaultKindGCS429)] +
				res.FaultScheduleSummary.InjectedByKind[string(FaultKindGCS503)]
			if gcsConsumed == 0 {
				t.Errorf("signal %s expected real consumed gcs_429/gcs_503 faults > 0, got %+v", res.Signal, res.FaultScheduleSummary.InjectedByKind)
			}
		} else if res.FaultScheduleSummary.InjectedByKind[string(FaultKindGCS429)] != 0 ||
			res.FaultScheduleSummary.InjectedByKind[string(FaultKindGCS503)] != 0 {
			// Metrics do not offload locally, so queued GCS faults are never consumed
			// and must be reported as 0 (never fabricated from enqueued ticks).
			t.Errorf("signal %s reported unconsumed GCS faults: %+v", res.Signal, res.FaultScheduleSummary.InjectedByKind)
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Errorf("signal %s expected passed BQReconciliation, got %+v", res.Signal, res.BQReconciliation)
		}
		if res.BQReconciliation != nil && (res.BQReconciliation.SampledChecksumCount == 0 ||
			res.BQReconciliation.MatchedChecksumCount != res.BQReconciliation.SampledChecksumCount) {
			t.Errorf("signal %s checksums = %d/%d, want >0 and equal",
				res.Signal, res.BQReconciliation.MatchedChecksumCount, res.BQReconciliation.SampledChecksumCount)
		}
	}
	if report.BQReconciliation == nil || !report.BQReconciliation.Passed {
		t.Fatalf("aggregate report.BQReconciliation = %+v, want Passed=true", report.BQReconciliation)
	}
	wantTables := map[string]bool{
		"otel_spans_dedup":   false,
		"otel_logs_dedup":    false,
		"otel_metrics_dedup": false,
		"otel_quarantine":    false,
	}
	for _, tbl := range report.BQReconciliation.Tables {
		if _, ok := wantTables[tbl.Table]; ok {
			wantTables[tbl.Table] = true
		}
	}
	for name, seen := range wantTables {
		if !seen {
			t.Errorf("aggregate BQReconciliation missing table %q (tables=%+v)", name, report.BQReconciliation.Tables)
		}
	}
}

func TestBQFakeReconciliationDetectsCorruptedPayloadAndTracksAuthRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New(): %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()
	fakeSrv.SetDiscardRows(true)

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	var serviceNameFieldNum protowire.Number
	for _, f := range logEnc.Descriptor().GetField() {
		if f.GetName() == "service_name" {
			serviceNameFieldNum = protowire.Number(f.GetNumber())
			break
		}
	}
	if serviceNameFieldNum == 0 {
		t.Fatal("LogsTableSchema descriptor missing service_name field")
	}

	// Mutate service_name on every committed row in bqfake so the real committed
	// payload checksum diverges from the pre-commit expected sample checksum while
	// keeping insert_id intact.
	var mutated atomic.Int64
	fakeSrv.SetBeforeCommitHook(func(_ string, serialized [][]byte) [][]byte {
		out := make([][]byte, len(serialized))
		for i, raw := range serialized {
			tampered := make([]byte, len(raw), len(raw)+32)
			copy(tampered, raw)
			tampered = protowire.AppendTag(tampered, serviceNameFieldNum, protowire.BytesType)
			tampered = protowire.AppendString(tampered, "tampered-service-name")
			out[i] = tampered
			mutated.Add(1)
		}
		return out
	})

	cfg := RunnerConfig{
		Mode:               ModeBQFake,
		Signals:            []string{"logs"},
		Duration:           250 * time.Millisecond,
		BatchSize:          8,
		Workers:            1,
		StreamPoolSize:     1,
		ConnectionPoolSize: 1,
		Redaction:          true,
		FaultSchedule:      "cred_refresh@50ms",
		ReconcileBQ:        true,
		CallTimeout:        10 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}

	res, _, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runSingleSignalWithFake hardErr = %v", hardErr)
	}
	if mutated.Load() == 0 {
		t.Fatal("expected SetBeforeCommitHook to mutate at least one row")
	}
	if res.BQReconciliation == nil {
		t.Fatal("expected non-nil BQReconciliation")
	}
	if res.BQReconciliation.Passed {
		t.Fatalf("expected BQReconciliation to FAIL on corrupted committed payload, got %+v", res.BQReconciliation)
	}
	if res.BQReconciliation.SampledChecksumCount == 0 || res.BQReconciliation.MatchedChecksumCount >= res.BQReconciliation.SampledChecksumCount {
		t.Fatalf("expected matched < sampled on tampered rows, got %d/%d",
			res.BQReconciliation.MatchedChecksumCount, res.BQReconciliation.SampledChecksumCount)
	}

	// Verify real gRPC incoming authorization metadata delivered >= 2 distinct
	// rotated bearer tokens on AppendRows RPCs (no in-process RecordAuthToken cheat).
	tokens := fakeSrv.ObservedAuthTokens()
	if len(tokens) < 2 {
		t.Fatalf("ObservedAuthTokens() = %v, want >= 2 distinct rotated tokens received over gRPC metadata", tokens)
	}
	for _, tok := range tokens {
		if !strings.HasPrefix(tok, "Bearer soak-token-gen-") {
			t.Fatalf("unexpected gRPC authorization metadata token %q, want prefix %q", tok, "Bearer soak-token-gen-")
		}
	}
}

func TestReconcileSampleTrackerReservoirAndPostRedaction(t *testing.T) {
	t.Parallel()

	t.Run("algorithm_r_samples_across_later_batches", func(t *testing.T) {
		tracker := newReconcileSampleTrackerForSignal("traces", "", 8)
		for b := range 40 {
			for j := range 10 {
				tracker.Add(reconcileSample{
					Signal:   "traces",
					Key:      fmt.Sprintf("b%02d-item%02d", b, j),
					Checksum: sha256HexForTest(fmt.Sprintf("b%02d-item%02d", b, j)),
				})
			}
		}
		samples := tracker.Samples()
		if len(samples) != 8 {
			t.Fatalf("len(samples) = %d, want 8", len(samples))
		}
		fromLaterBatch := 0
		for _, s := range samples {
			if !strings.HasPrefix(s.Key, "b00-") {
				fromLaterBatch++
			}
		}
		if fromLaterBatch == 0 {
			t.Fatalf("expected Algorithm R reservoir to retain samples past batch 0, got %+v", samples)
		}
	})

	t.Run("post_redaction_and_attr_ops_checksum_matches", func(t *testing.T) {
		red, err := redact.New(redact.Config{
			BlockedKeys:          redact.DefaultBlockedKeys(),
			BlockedValuePatterns: blockedSecretPatterns,
			MaskReplacement:      redact.DefaultMaskReplacement,
			RedactLogBody:        true,
		})
		if err != nil {
			t.Fatalf("redact.New: %v", err)
		}
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "orig-svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)))
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.Attributes().PutStr("gcp.log_name", "projects/p/logs/app")
		lr.Attributes().PutStr("logging.googleapis.com/insertId", "ins-1")
		lr.Body().SetStr("secret token sk-1234567890abcdefghijklmnop")

		opts := logKeyRecordOptions{
			synthesizeInsertID: true,
			redactor:           red,
			attrOps: []collectorAttrOp{
				{scope: "resource", kind: "upsert_literal", key: "service.name", value: "rewritten-svc"},
			},
		}
		tracker := newReconcileSampleTrackerForSignal("logs", "", 4)
		pending := prepareReconcileLogSamples(tracker, ld, opts)
		tracker.CommitPending(pending)
		samples := tracker.Samples()
		if len(samples) != 1 {
			t.Fatalf("len(samples) = %d, want 1", len(samples))
		}
		want := logPayloadChecksum("projects/p/logs/app", "ins-1", "rewritten-svc", int64(plog.SeverityNumberInfo))
		if samples[0].Checksum != want {
			t.Fatalf("post-attrOps/redaction checksum = %q, want %q", samples[0].Checksum, want)
		}
	})

	t.Run("sql_checksum_and_warmup_filter_formula_parity", func(t *testing.T) {
		for _, tc := range []struct {
			signal   string
			table    string
			wantPart string
			wantKey  string
		}{
			{"traces", "otel_spans_dedup", "MOD(UNIX_MICROS(start_time), 100) = 0", "CONCAT(trace_id, '|', span_id, '|', name, '|', COALESCE(service_name, ''))"},
			{"logs", "otel_logs_dedup", "MOD(UNIX_MICROS(timestamp), 100) = 0", "CONCAT(COALESCE(log_name, ''), '|', COALESCE(insert_id, ''), '|', COALESCE(service_name, ''), '|', CAST(COALESCE(severity_number, 0) AS STRING))"},
			{"metrics", "otel_metrics_dedup", "MOD(UNIX_MICROS(timestamp), 100) = 0", "CONCAT(metric_name, '|', metric_type, '|', COALESCE(service_name, ''), '|', point_fingerprint)"},
		} {
			countSQL := buildDedupRowCountSQL("p", "d", tc.table, tc.signal)
			if !strings.Contains(countSQL, tc.wantPart) {
				t.Errorf("%s count SQL missing warmup exclusion %q:\n%s", tc.signal, tc.wantPart, countSQL)
			}
			chkSQL := buildDedupSampleChecksumsSQL("p", "d", tc.table, tc.signal)
			if !strings.Contains(chkSQL, tc.wantPart) || !strings.Contains(chkSQL, tc.wantKey) {
				t.Errorf("%s checksum SQL missing expected formula %q / %q:\n%s", tc.signal, tc.wantPart, tc.wantKey, chkSQL)
			}
			if tc.signal == "logs" && !strings.Contains(chkSQL, "COALESCE(time_unix_nano, 0)") {
				t.Errorf("logs checksum SQL missing COALESCE(time_unix_nano, 0):\n%s", chkSQL)
			}
		}
		qSQL := buildQuarantineRowCountSQL("p", "d", "otel_quarantine")
		if !strings.Contains(qSQL, "AND signal = @signal") {
			t.Errorf("quarantine SQL missing signal filter:\n%s", qSQL)
		}
	})

	t.Run("golden_vector_go_sql_sha256_parity", func(t *testing.T) {
		// Verify Go payload checksum helpers produce the exact precomputed SHA-256
		// hex of the SQL CONCAT(...) expressions, including empty strings and UTF-8.
		const (
			wantSpanHex   = "acec9d683e9599a9a0ca0465a3153d3fd2c7285c453cf240c48ea8e49c9a0434"
			wantLogHex    = "eb0e367b85ce4b2649233772234b0f47762756b744c3e291336972d29c05c120"
			wantMetricHex = "91c36ba1cb3883a2e11c2ec25da32ead33b506ec7d2c5a38b53b7466860235ae"
		)
		if got := tracePayloadChecksum("0102030405060708090a0b0c0d0e0f10", "0102030405060708", "chat.completion/α", ""); got != wantSpanHex {
			t.Errorf("tracePayloadChecksum = %q, want %q", got, wantSpanHex)
		}
		if got := logPayloadChecksum("", "ins-42", "svc-β", 17); got != wantLogHex {
			t.Errorf("logPayloadChecksum = %q, want %q", got, wantLogHex)
		}
		if got := metricPayloadChecksum("gen_ai.tokens", "HISTOGRAM", "svc-γ", "fp1:abc"); got != wantMetricHex {
			t.Errorf("metricPayloadChecksum = %q, want %q", got, wantMetricHex)
		}
	})
}

func TestCollectorRestartPreflightRequiresFileStorage(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "collector-no-filestorage.yaml")
	noStorageYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    logs:
      table: otel_logs
    sending_queue:
      enabled: true
service:
  extensions: [health_check]
  telemetry:
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(noStorageYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		FaultSchedule:   "collector_restart@200ms",
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}
	_, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
	if err == nil || !strings.Contains(err.Error(), "sending_queue.storage") {
		t.Fatalf("expected preflight failure requiring sending_queue.storage, got err=%v", err)
	}
}

func TestCollectorRuntimeHandleRestartFailureUnblocksUnexpectedExitCh(t *testing.T) {
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "restart_storage_replay")
	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	origQueueDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "collector-restart-fail.yaml")
	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
  file_storage:
    directory: ` + origQueueDir + `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    logs:
      table: otel_logs
    sending_queue:
      enabled: true
      storage: file_storage
service:
  extensions: [health_check, file_storage]
  telemetry:
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fakeSrv.Close() }()

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		ProjectID:       "bench-project",
		DatasetID:       "otel_bench",
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	spec := collectorLaunchSpec{
		collectorBin:    binPath,
		collectorBinArg: binPath,
		rawYAML:         []byte(collectorYAML),
		cfg:             cfg,
		signal:          "logs",
		useBQFake:       true,
		fakeSrv:         fakeSrv,
		reuseStorageDir: origQueueDir,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	started, err := startCollectorWithLoopbackRetry(ctx, spec)
	if err != nil {
		t.Fatalf("initial collector start failed: %v", err)
	}
	conn, err := dialCollectorOTLPClient(started.otlpAddr)
	if err != nil {
		started.cleanup()
		t.Fatalf("dialCollectorOTLPClient: %v", err)
	}
	metricsHTTP := &http.Client{Timeout: 2 * time.Second}
	defer metricsHTTP.CloseIdleConnections()
	baseMetrics, err := scrapeCollectorMetrics(ctx, metricsHTTP, started.metricsAddr, "logs", started.meta.activeExporterID)
	if err != nil {
		_ = conn.Close()
		started.cleanup()
		t.Fatalf("scrapeCollectorMetrics: %v", err)
	}

	// Corrupt the launchSpec binary so the replacement collector fails to start
	// after oldProc.terminate().
	brokenSpec := spec
	brokenSpec.collectorBin = filepath.Join(t.TempDir(), "nonexistent-collector-bin")
	brokenSpec.collectorBinArg = brokenSpec.collectorBin
	handle := newCollectorRuntimeHandle(ctx, started, conn, baseMetrics, brokenSpec, metricsHTTP, "logs", started.meta.activeExporterID)
	defer handle.Close()

	if err := handle.Restart(ctx); err == nil {
		t.Fatal("expected Restart() with missing CollectorBin to fail")
	}
	select {
	case <-handle.UnexpectedExitCh():
	case <-time.After(2 * time.Second):
		t.Fatal("UnexpectedExitCh() did not close after failed Restart() — workers would hang")
	}
	if handle.CurrentConn() != nil {
		t.Fatal("expected CurrentConn() == nil after failed Restart()")
	}
}

func TestCollectorRollingRestartReplaysSendingQueueStorage(t *testing.T) {
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "restart_storage_replay")
	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	origQueueDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "collector-restart.yaml")
	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
  file_storage:
    directory: ` + origQueueDir + `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    logs:
      table: otel_logs
    sending_queue:
      enabled: true
      storage: file_storage
service:
  extensions: [health_check, file_storage]
  telemetry:
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var rssTick atomic.Int64
	baseTime := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	probes := collectorProcessSampler{
		now: func() time.Time {
			return baseTime.Add(time.Duration(rssTick.Load()) * 10 * time.Minute)
		},
		readMemMB: func(int) (float64, float64, bool) {
			rssTick.Add(1)
			return 128.0, 128.0, true
		},
		readFDs: func(int) (int, bool) { return 20, true },
	}

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       8,
		Duration:        600 * time.Millisecond,
		CallTimeout:     10 * time.Second,
		FaultSchedule:   "write_429@120ms,stream_drop@160ms,collector_restart@220ms",
		ReconcileBQ:     true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	res, softErr, hardErr := runCollectorSingleSignalWithProbes(ctx, cfg, "logs", nil, probes)
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v (soft=%v)", hardErr, softErr)
	}
	if sigErr := checkSignalResultLossless(cfg, "logs", res, softErr); sigErr != nil {
		t.Fatalf("checkSignalResultLossless failed: %v (res=%+v)", sigErr, res)
	}
	if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 {
		t.Fatalf("expected RestartsCompleted >= 1, got %+v", res.FaultScheduleSummary)
	}
	if res.DeliveredRows != res.RecordsSubmitted || res.MissingRows != 0 {
		t.Fatalf("lossless mismatch after rolling restart: submitted=%d delivered=%d missing=%d",
			res.RecordsSubmitted, res.DeliveredRows, res.MissingRows)
	}
	if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
		t.Fatalf("expected passed BQReconciliation after rolling restart, got %+v", res.BQReconciliation)
	}
	if res.BQReconciliation.SampledChecksumCount == 0 ||
		res.BQReconciliation.MatchedChecksumCount != res.BQReconciliation.SampledChecksumCount {
		t.Fatalf("expected real checksum matches after restart, got %d/%d",
			res.BQReconciliation.MatchedChecksumCount, res.BQReconciliation.SampledChecksumCount)
	}
}

func sha256HexForTest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestReconcileBQEndToEndMockREST(t *testing.T) {
	t.Parallel()

	spanSample := reconcileSample{
		Signal:   "traces",
		Key:      "trace-1|span-1",
		Checksum: sha256HexForTest("trace-1|span-1|chat.completion|svc-a"),
	}
	logSample := reconcileSample{
		Signal:   "logs",
		Key:      "insert-log-1",
		Checksum: sha256HexForTest("projects/p/logs/app|insert-log-1|svc-a|9"),
	}
	metricSample := reconcileSample{
		Signal:   "metrics",
		Key:      "fp-metric-1",
		Checksum: sha256HexForTest("gen_ai.client.token.usage|SUM|svc-a|fp-metric-1"),
	}

	type capturedQuery struct {
		SQL    string
		Params map[string]string
	}
	type mockState struct {
		counts           map[string]int64
		quarantineBySig  map[string]int64
		quarantineNotFnd bool
		checksums        map[string]map[string]string // table -> key -> checksum
		blockWait        bool
		cancelCalled     *atomic.Bool
		captured         *[]capturedQuery
		mu               *sync.Mutex
	}

	newMockBQServer := func(t *testing.T, state mockState) *httptest.Server {
		t.Helper()
		var (
			jobsMu sync.Mutex
			jobs   = make(map[string]capturedQuery)
			seq    atomic.Int64
		)
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel") {
				if state.cancelCalled != nil {
					state.cancelCalled.Store(true)
				}
				_ = json.NewEncoder(w).Encode(bigqueryapi.JobCancelResponse{
					Job: &bigqueryapi.Job{
						JobReference: &bigqueryapi.JobReference{ProjectId: "my-proj", JobId: "reconcile-job-1", Location: "US"},
						Status:       &bigqueryapi.JobStatus{State: "DONE"},
					},
				})
				return
			}
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/jobs") {
				var job bigqueryapi.Job
				if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				cq := capturedQuery{Params: make(map[string]string)}
				if job.Configuration != nil && job.Configuration.Query != nil {
					cq.SQL = job.Configuration.Query.Query
					for _, p := range job.Configuration.Query.QueryParameters {
						if p != nil && p.ParameterValue != nil {
							cq.Params[p.Name] = p.ParameterValue.Value
						}
					}
				}
				if state.captured != nil && state.mu != nil {
					state.mu.Lock()
					*state.captured = append(*state.captured, cq)
					state.mu.Unlock()
				}
				if state.quarantineNotFnd && strings.Contains(cq.SQL, "otel_quarantine") {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{
							"code":    404,
							"message": "Not found: Table my-proj:my_ds.otel_quarantine",
						},
					})
					return
				}
				jobID := fmt.Sprintf("reconcile-job-%d", seq.Add(1))
				jobsMu.Lock()
				jobs[jobID] = cq
				jobsMu.Unlock()
				jobState := "DONE"
				if state.blockWait {
					jobState = "RUNNING"
				}
				_ = json.NewEncoder(w).Encode(bigqueryapi.Job{
					JobReference:  &bigqueryapi.JobReference{ProjectId: "my-proj", JobId: jobID, Location: "US"},
					Status:        &bigqueryapi.JobStatus{State: jobState},
					Configuration: &bigqueryapi.JobConfiguration{Query: &bigqueryapi.JobConfigurationQuery{Query: cq.SQL}},
				})
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/jobs/") {
				parts := strings.Split(r.URL.Path, "/")
				jobID := parts[len(parts)-1]
				jobState := "DONE"
				if state.blockWait {
					jobState = "RUNNING"
				}
				_ = json.NewEncoder(w).Encode(bigqueryapi.Job{
					JobReference: &bigqueryapi.JobReference{ProjectId: "my-proj", JobId: jobID, Location: "US"},
					Status:       &bigqueryapi.JobStatus{State: jobState},
				})
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/queries/") {
				if state.blockWait {
					_ = json.NewEncoder(w).Encode(bigqueryapi.GetQueryResultsResponse{
						JobComplete: false,
					})
					return
				}
				parts := strings.Split(r.URL.Path, "/")
				jobID := parts[len(parts)-1]
				jobsMu.Lock()
				cq := jobs[jobID]
				jobsMu.Unlock()
				schema, rows := evalMockReconcileSQL(cq.SQL, cq.Params, state.counts, state.quarantineBySig, state.checksums)
				_ = json.NewEncoder(w).Encode(bigqueryapi.GetQueryResultsResponse{
					JobComplete: true,
					TotalRows:   uint64(len(rows)),
					Schema:      schema,
					Rows:        rows,
				})
				return
			}
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}))
	}

	baseState := func() mockState {
		return mockState{
			counts: map[string]int64{
				"otel_spans_dedup":   100,
				"otel_logs_dedup":    198, // 200 admitted - 2 quarantined
				"otel_metrics_dedup": 300,
			},
			quarantineBySig: map[string]int64{
				"spans":   0,
				"logs":    2,
				"metrics": 0,
			},
			checksums: map[string]map[string]string{
				"otel_spans_dedup":   {spanSample.Key: spanSample.Checksum},
				"otel_logs_dedup":    {logSample.Key: logSample.Checksum},
				"otel_metrics_dedup": {metricSample.Key: metricSample.Checksum},
			},
		}
	}

	windowStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	windowEnd := windowStart.Add(2 * time.Hour) // intentionally outruns wall clock for high-rate test

	baseInputs := func() []bqReconcileSignalInput {
		drift := 1.25
		zero := int64(0)
		return []bqReconcileSignalInput{
			{
				Signal:                  "traces",
				Table:                   "otel_spans",
				QuarantineEnabled:       true,
				ExpectedAdmittedRows:    100,
				ExpectedQuarantinedRows: 0,
				Samples:                 []reconcileSample{spanSample},
				WindowStart:             windowStart,
				WindowEnd:               windowEnd,
				RSSDriftPct:             &drift,
				UnresolvedResults:       &zero,
			},
			{
				Signal:                  "logs",
				Table:                   "otel_logs",
				QuarantineEnabled:       true,
				ExpectedAdmittedRows:    200,
				ExpectedQuarantinedRows: 2,
				Samples:                 []reconcileSample{logSample},
				WindowStart:             windowStart,
				WindowEnd:               windowEnd,
				RSSDriftPct:             &drift,
				UnresolvedResults:       &zero,
			},
			{
				Signal:                  "metrics",
				Table:                   "otel_metrics",
				QuarantineEnabled:       true,
				ExpectedAdmittedRows:    300,
				ExpectedQuarantinedRows: 0,
				Samples:                 []reconcileSample{metricSample},
				WindowStart:             windowStart,
				WindowEnd:               windowEnd,
				RSSDriftPct:             &drift,
				UnresolvedResults:       &zero,
			},
		}
	}

	t.Run("all_tables_and_checksums_pass_with_sql_assertions", func(t *testing.T) {
		var (
			captured []capturedQuery
			mu       sync.Mutex
		)
		st := baseState()
		st.captured = &captured
		st.mu = &mu
		srv := newMockBQServer(t, st)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		summary, err := reconcileBigQueryREST(t.Context(), cfg, baseInputs(), windowStart, windowEnd)
		if err != nil {
			t.Fatalf("reconcileBigQueryREST() error = %v", err)
		}
		if !summary.Passed || len(summary.Failures) != 0 {
			t.Fatalf("summary = %+v, want Passed=true with 0 failures", summary)
		}
		if summary.Source != "bigquery" {
			t.Fatalf("summary.Source = %q, want \"bigquery\"", summary.Source)
		}
		if summary.ObservedDedupRows != 598 || summary.ObservedQuarantinedRows != 2 {
			t.Fatalf("counts dedup=%d quarantine=%d, want 598/2 (sum=600)", summary.ObservedDedupRows, summary.ObservedQuarantinedRows)
		}
		if summary.SampledChecksumCount != 3 || summary.MatchedChecksumCount != 3 {
			t.Fatalf("checksums %d/%d, want 3/3", summary.MatchedChecksumCount, summary.SampledChecksumCount)
		}
		if summary.UnresolvedResults == nil || *summary.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %v, want *0", summary.UnresolvedResults)
		}
		// Assert SQL parameters and filters (warmup exclusion + signal filter on quarantine).
		var sawWarmupFilter, sawQuarantineSignal int
		for _, cq := range captured {
			if strings.Contains(cq.SQL, "_dedup`") {
				if !strings.Contains(cq.SQL, "MOD(UNIX_MICROS(") {
					t.Errorf("dedup SQL missing warmup exclusion:\n%s", cq.SQL)
				} else {
					sawWarmupFilter++
				}
				if cq.Params["window_start"] == "" || cq.Params["window_end"] == "" {
					t.Errorf("dedup SQL missing @window_start/@window_end params: %+v", cq.Params)
				}
			}
			if strings.Contains(cq.SQL, "otel_quarantine") {
				if !strings.Contains(cq.SQL, "AND signal = @signal") || cq.Params["signal"] == "" {
					t.Errorf("quarantine SQL missing signal filter/param: sql=%s params=%+v", cq.SQL, cq.Params)
				} else {
					sawQuarantineSignal++
				}
			}
		}
		if sawWarmupFilter < 6 || sawQuarantineSignal != 3 {
			t.Fatalf("SQL assertion counts: dedupWarmup=%d (want >=6), quarantineSignal=%d (want 3)", sawWarmupFilter, sawQuarantineSignal)
		}
	})

	t.Run("quarantine_disabled_tolerates_404_while_enabled_fails_closed", func(t *testing.T) {
		st := baseState()
		st.counts["otel_logs_dedup"] = 200
		st.quarantineNotFnd = true
		srv := newMockBQServer(t, st)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		inputs := baseInputs()
		inputs[1].ExpectedQuarantinedRows = 0
		for i := range inputs {
			inputs[i].QuarantineEnabled = false
		}
		summary, err := reconcileBigQueryREST(t.Context(), cfg, inputs, windowStart, windowEnd)
		if err != nil {
			t.Fatalf("quarantine disabled 404 returned err = %v", err)
		}
		if !summary.Passed {
			t.Fatalf("quarantine disabled 404 summary.Passed = false: %+v", summary)
		}

		// When QuarantineEnabled is true, 404 must fail closed.
		inputs[0].QuarantineEnabled = true
		if _, err := reconcileBigQueryREST(t.Context(), cfg, inputs, windowStart, windowEnd); err == nil {
			t.Fatal("expected error when QuarantineEnabled=true and otel_quarantine returns 404")
		}
	})

	t.Run("row_count_mismatch_fails", func(t *testing.T) {
		st := baseState()
		st.counts["otel_spans_dedup"] = 99
		srv := newMockBQServer(t, st)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		summary, err := reconcileBigQueryREST(t.Context(), cfg, baseInputs(), windowStart, windowEnd)
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if summary.Passed || len(summary.Failures) == 0 {
			t.Fatalf("expected failure on row count mismatch, got %+v", summary)
		}
	})

	t.Run("checksum_mismatch_fails", func(t *testing.T) {
		st := baseState()
		st.checksums["otel_logs_dedup"][logSample.Key] = sha256HexForTest("corrupted-payload")
		srv := newMockBQServer(t, st)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		summary, err := reconcileBigQueryREST(t.Context(), cfg, baseInputs(), windowStart, windowEnd)
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if summary.Passed || summary.MatchedChecksumCount != 2 {
			t.Fatalf("expected checksum mismatch failure, got %+v", summary)
		}
	})

	t.Run("quarantine_count_mismatch_fails", func(t *testing.T) {
		st := baseState()
		st.quarantineBySig["logs"] = 1
		srv := newMockBQServer(t, st)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		summary, err := reconcileBigQueryREST(t.Context(), cfg, baseInputs(), windowStart, windowEnd)
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if summary.Passed {
			t.Fatalf("expected failure on quarantine mismatch, got %+v", summary)
		}
	})

	t.Run("rss_drift_and_unresolved_results_fail", func(t *testing.T) {
		srv := newMockBQServer(t, baseState())
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		inputs := baseInputs()
		highDrift := 5.25
		unresolved := int64(2)
		inputs[0].RSSDriftPct = &highDrift
		inputs[1].UnresolvedResults = &unresolved

		summary, err := reconcileBigQueryREST(t.Context(), cfg, inputs, windowStart, windowEnd)
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if summary.Passed {
			t.Fatalf("expected failure on rss_drift >= 5%% and unresolved_results > 0, got %+v", summary)
		}
		joined := strings.Join(summary.Failures, "; ")
		if !strings.Contains(joined, "rss_drift_pct") || !strings.Contains(joined, "unresolved_results") {
			t.Fatalf("failures = %q, want rss_drift_pct and unresolved_results", joined)
		}
	})

	t.Run("nil_unresolved_results_preserved_as_nil", func(t *testing.T) {
		srv := newMockBQServer(t, baseState())
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		inputs := baseInputs()
		for i := range inputs {
			inputs[i].UnresolvedResults = nil
		}
		summary, err := reconcileBigQueryREST(t.Context(), cfg, inputs, windowStart, windowEnd)
		if err != nil {
			t.Fatalf("reconcileBigQueryREST: %v", err)
		}
		if summary.UnresolvedResults != nil {
			t.Fatalf("UnresolvedResults = %v, want nil when unchecked", *summary.UnresolvedResults)
		}
	})

	t.Run("context_cancel_invokes_bigquery_job_cancel", func(t *testing.T) {
		var cancelCalled atomic.Bool
		st := baseState()
		st.blockWait = true
		st.cancelCalled = &cancelCalled
		srv := newMockBQServer(t, st)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		qCtx, qCancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer qCancel()
		_, err := reconcileBigQueryREST(qCtx, cfg, baseInputs()[:1], windowStart, windowEnd)
		if err == nil {
			t.Fatal("expected context deadline error when query stays RUNNING")
		}
		if !cancelCalled.Load() {
			t.Fatal("expected BigQuery job.Cancel endpoint to be invoked on context cancellation")
		}
	})

	t.Run("unsafe_sql_identifier_rejected", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "proj`; DROP TABLE x; --",
			DatasetID: "my_ds",
			Location:  "US",
		}
		if _, err := reconcileBigQueryREST(t.Context(), cfg, baseInputs(), windowStart, windowEnd); err == nil {
			t.Fatal("expected error for unsafe SQL project identifier")
		}
	})

	t.Run("zero_samples_with_positive_expected_fails_closed", func(t *testing.T) {
		srv := newMockBQServer(t, baseState())
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:      ModeLive,
			ProjectID: "my-proj",
			DatasetID: "my_ds",
			Location:  "US",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(srv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		}
		inputs := baseInputs()[:1]
		inputs[0].Samples = nil
		summary, err := reconcileBigQueryREST(t.Context(), cfg, inputs, windowStart, windowEnd)
		if err != nil {
			t.Fatalf("reconcileBigQueryREST unexpected error: %v", err)
		}
		if summary.Passed {
			t.Fatalf("expected Passed=false when expectedDedup > 0 and Samples is empty, got %+v", summary)
		}
		if !strings.Contains(strings.Join(summary.Failures, "; "), "sampled payload checksums missing") {
			t.Fatalf("failures = %v, want sampled payload checksums missing", summary.Failures)
		}
	})
}

func TestCollectorReconcileBQFailsClosedWhenPipelineUnreconcilable(t *testing.T) {
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "restart_storage_replay")
	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "collector-unreconcilable.yaml")
	// An attributes processor mutating the identity key logging.googleapis.com/insertId
	// marks pipelineAltersIdentityKeys=true, so canReconcile=false.
	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
processors:
  attributes/mutate_id:
    actions:
      - key: logging.googleapis.com/insertId
        action: upsert
        value: overwritten-id
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    logs:
      table: otel_logs
service:
  extensions: [health_check]
  telemetry:
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/mutate_id]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		Duration:        200 * time.Millisecond,
		WarmupDuration:  500 * time.Millisecond,
		ReconcileBQ:     true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
	if hardErr == nil || !strings.Contains(hardErr.Error(), "-reconcile-bq requires deterministic") {
		t.Fatalf("expected fail-closed -reconcile-bq error before warmup, got %v", hardErr)
	}
}

func TestCollectorDrainAfterRestartDuplicateCarriedAcksAndSIGTERMFlush(t *testing.T) {
	t.Parallel()

	makeMetricsServer := func(t *testing.T, fn func() (acked, queueSize, inflight int64)) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			acked, qSize, inflight := fn()
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} %d\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\",data_type=\"logs\"} %d\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\"} %d\n",
				acked, qSize, inflight,
			)
		}))
	}

	t.Run("duplicate_pre_restart_acks_do_not_exit_drain_before_post_restart_batch", func(t *testing.T) {
		var scrapeCount atomic.Int64
		// Simulate new Collector acknowledging its post-restart batch (100 rows)
		// only after 4 scrapes (200ms). Because preRestartSubmitted=500 and
		// carriedTelem.AcknowledgedRows=650 (150 duplicate replays), production
		// buildCollectorDrainPlan caps carriedUniqueBound at 500 -> drainExpected=100,
		// so drain MUST wait for all 100 post-restart rows instead of exiting at 0.
		srv := makeMetricsServer(t, func() (int64, int64, int64) {
			n := scrapeCount.Add(1)
			if n < 4 {
				return 0, 0, 0 // sitting in batch processor
			}
			return 100, 0, 0
		})
		defer srv.Close()

		drainSnap := collectorDrainSnapshot{
			restartsCompleted:   1,
			preRestartSubmitted: 500,
			carriedTelem:        TelemetrySnapshot{AcknowledgedRows: 650},
			carriedUniqueBound:  500,
			postRestartBatches:  1,
		}
		drainExpected, _, drainOpts := buildCollectorDrainPlan(
			drainSnap, false, 600, 0,
			collectorBatchWaitConfig{batchProcTimeout: 100 * time.Millisecond},
			false,
		)
		if drainExpected != 100 {
			t.Fatalf("buildCollectorDrainPlan drainExpected = %d, want 100", drainExpected)
		}
		if drainOpts.minQuiesce < 100*time.Millisecond {
			t.Fatalf("buildCollectorDrainPlan minQuiesce = %s, want >= 100ms", drainOpts.minQuiesce)
		}

		sample, _, err := drainCollectorPipelineWithOptions(
			t.Context(), srv.Client(), strings.TrimPrefix(srv.URL, "http://"), "logs", "bigquery",
			collectorMetricsSample{}, drainExpected, 5*time.Second, nil, nil, nil, 0, nil,
			collectorBatchWaitConfig{batchProcTimeout: 100 * time.Millisecond},
			drainOpts,
		)
		if err != nil {
			t.Fatalf("drainCollectorPipelineWithOptions error = %v", err)
		}
		if sample.Telemetry.AcknowledgedRows != 100 {
			t.Fatalf("drained AcknowledgedRows = %d, want 100 (exited prematurely before post-restart batch)", sample.Telemetry.AcknowledgedRows)
		}
	})

	t.Run("multi_restart_per_restart_clamped_bound_prevents_replay_masking", func(t *testing.T) {
		// Restart #1 had 100 submitted and 150 acked (clamped to 100).
		// Restart #2 had 200 total submitted and 50 delta acked (clamped to min(100+50, 200)=150, NOT min(150+50, 200)=200).
		// Total steadySubmitted=250 -> postRestartSubmitted=50, drainExpected=max(50, 250-150)=100.
		drainSnap := collectorDrainSnapshot{
			restartsCompleted:   2,
			preRestartSubmitted: 200,
			carriedTelem:        TelemetrySnapshot{AcknowledgedRows: 200},
			carriedUniqueBound:  150,
			postRestartBatches:  1,
		}
		drainExpected, _, _ := buildCollectorDrainPlan(drainSnap, false, 250, 0, collectorBatchWaitConfig{}, false)
		if drainExpected != 100 {
			t.Fatalf("multi-restart drainExpected = %d, want 100", drainExpected)
		}
	})

	t.Run("live_sigterm_flush_after_presample_drains_cleanly_for_bq_reconcile", func(t *testing.T) {
		// Simulate old Collector flushing 50 rows during SIGTERM after preSample
		// (so carriedAcked=450, preRestartSubmitted=500, postRestartSubmitted=100,
		// drainExpected=150). Production buildCollectorDrainPlan sets
		// allowIdleAfterMinAccounted=true and minIdleAccounted=100 so drain
		// completes cleanly after idleQuiesce instead of timing out.
		srv := makeMetricsServer(t, func() (int64, int64, int64) {
			return 100, 0, 0
		})
		defer srv.Close()

		drainSnap := collectorDrainSnapshot{
			restartsCompleted:   1,
			preRestartSubmitted: 500,
			carriedTelem:        TelemetrySnapshot{AcknowledgedRows: 450},
			carriedUniqueBound:  450,
			postRestartBatches:  1,
		}
		drainExpected, _, drainOpts := buildCollectorDrainPlan(
			drainSnap, false, 600, 0,
			collectorBatchWaitConfig{},
			true,
		)
		if drainExpected != 150 {
			t.Fatalf("buildCollectorDrainPlan drainExpected = %d, want 150", drainExpected)
		}
		if !drainOpts.allowIdleAfterMinAccounted || drainOpts.minIdleAccounted != 100 || drainOpts.idleQuiesce < 2*time.Second {
			t.Fatalf("unexpected live -reconcile-bq drainOpts = %+v", drainOpts)
		}
		// Shorten idleQuiesce only after asserting production helper configured it >= 2s.
		drainOpts.idleQuiesce = 150 * time.Millisecond

		sample, _, err := drainCollectorPipelineWithOptions(
			t.Context(), srv.Client(), strings.TrimPrefix(srv.URL, "http://"), "logs", "bigquery",
			collectorMetricsSample{}, drainExpected, 5*time.Second, nil, nil, nil, 0, nil,
			collectorBatchWaitConfig{},
			drainOpts,
		)
		if err != nil {
			t.Fatalf("expected live SIGTERM-flush idle drain to succeed, got %v", err)
		}
		if sample.Telemetry.AcknowledgedRows != 100 {
			t.Fatalf("sample.Telemetry.AcknowledgedRows = %d, want 100", sample.Telemetry.AcknowledgedRows)
		}

		// Exercise production applyCollectorLiveReconcileRUA: passing live
		// reconciliation credits RestartUnobservedAcks=50 and deliveredRows=600,
		// whereas a failed reconciliation (e.g., warmup collision) refuses credit.
		passedRec := &BQReconciliationSummary{Enabled: true, Passed: true, Source: "bigquery"}
		rua, delivered, rps, cpuPer10k := applyCollectorLiveReconcileRUA(1, 600, 550, passedRec, 550, 2.0, 0.3, false)
		if rua != 50 || delivered != 600 || rps != 300.0 || cpuPer10k <= 0 {
			t.Fatalf("applyCollectorLiveReconcileRUA(passed) = (rua=%d, delivered=%d, rps=%.2f, cpu=%.4f), want (50, 600, 300.0, >0)",
				rua, delivered, rps, cpuPer10k)
		}
		failedRec := &BQReconciliationSummary{Enabled: true, Passed: false, Source: "bigquery", Failures: []string{"warmup collision"}}
		ruaFail, deliveredFail, rpsFail, _ := applyCollectorLiveReconcileRUA(1, 600, 550, failedRec, 550, 2.0, 0.3, false)
		if ruaFail != 0 || deliveredFail != 550 || rpsFail != 275.0 {
			t.Fatalf("applyCollectorLiveReconcileRUA(failed) = (rua=%d, delivered=%d, rps=%.2f), want (0, 550, 275.0)",
				ruaFail, deliveredFail, rpsFail)
		}
	})
}

func TestFaultingBlobStoreClassifiesOffloadErrors(t *testing.T) {
	t.Parallel()

	base := &localDirBlobStore{rootDir: t.TempDir()}
	store := newFaultingBlobStore(base)
	store.EnqueueHTTPFault(http.StatusTooManyRequests)
	store.EnqueueHTTPFault(http.StatusServiceUnavailable)

	_, err429 := store.WriteObject(t.Context(), "b", "obj1", "text/plain", []byte("payload"))
	if err429 == nil {
		t.Fatal("expected HTTP 429 error from WriteObject")
	}
	if cls, perm := offload.ClassifyOffloadError(err429); cls != "http_429" || perm {
		t.Fatalf("ClassifyOffloadError(429) = (%q, %v), want (\"http_429\", false)", cls, perm)
	}
	_, err503 := store.WriteObject(t.Context(), "b", "obj2", "text/plain", []byte("payload"))
	if err503 == nil {
		t.Fatal("expected HTTP 503 error from WriteObject")
	}
	if cls, perm := offload.ClassifyOffloadError(err503); cls != "http_5xx" || perm {
		t.Fatalf("ClassifyOffloadError(503) = (%q, %v), want (\"http_5xx\", false)", cls, perm)
	}
	if _, errOK := store.WriteObject(t.Context(), "b", "obj3", "text/plain", []byte("payload")); errOK != nil {
		t.Fatalf("WriteObject after faults drained failed: %v", errOK)
	}
	c429, c503 := store.ConsumedCounts()
	if c429 != 1 || c503 != 1 {
		t.Fatalf("ConsumedCounts() = (%d, %d), want (1, 1)", c429, c503)
	}
}

func TestCollectorConfigRewriteResolvesQuarantineEnvVars(t *testing.T) {
	t.Setenv("TEST_Q_ENABLED", "true")
	t.Setenv("TEST_Q_TABLE", "custom_quarantine_tbl")

	rawYAML := []byte(`extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: proj
    dataset: ds
    quarantine:
      enabled: ${env:TEST_Q_ENABLED}
      table: ${env:TEST_Q_TABLE}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
	cfg := RunnerConfig{
		Mode:      ModeCollector,
		ProjectID: "bench-project",
		DatasetID: "otel_bench",
	}
	_, meta, err := rewriteCollectorLoopbackConfig(
		rawYAML, cfg, "logs",
		collectorEndpointOverride{
			otlpAddr:    "127.0.0.1:14317",
			healthAddr:  "127.0.0.1:13133",
			metricsHost: "127.0.0.1",
			metricsPort: 18888,
			useBQFake:   true,
			fakeGRPCURL: "127.0.0.1:19000",
			fakeRESTURL: "http://127.0.0.1:19001",
		},
	)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig() err = %v", err)
	}
	if !meta.effectiveQuarantineEnabled {
		t.Fatal("effectiveQuarantineEnabled = false, want true")
	}
	if meta.effectiveQuarantineTable != "custom_quarantine_tbl" {
		t.Fatalf("effectiveQuarantineTable = %q, want custom_quarantine_tbl", meta.effectiveQuarantineTable)
	}
}

func TestCollectorRuntimeHandleWatchSurvivesRestartAndDetectsSubsequentCrash(t *testing.T) {
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "normal")

	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	queueDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "collector-watch-restart.yaml")
	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
  file_storage:
    directory: ` + queueDir + `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    logs:
      table: otel_logs
    sending_queue:
      enabled: true
      storage: file_storage
service:
  extensions: [health_check, file_storage]
  telemetry:
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	rawYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		ProjectID:       "bench-project",
		DatasetID:       "otel_bench",
	}
	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fakeSrv.Close() }()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	spec := collectorLaunchSpec{
		collectorBin:    binPath,
		collectorBinArg: binPath,
		rawYAML:         rawYAML,
		cfg:             cfg,
		signal:          "logs",
		useBQFake:       true,
		fakeSrv:         fakeSrv,
		reuseStorageDir: queueDir,
	}
	started, err := startCollectorWithLoopbackRetry(ctx, spec)
	if err != nil {
		t.Fatalf("startCollectorWithLoopbackRetry() err = %v", err)
	}
	conn, err := dialCollectorOTLPClient(started.otlpAddr)
	if err != nil {
		started.cleanup()
		t.Fatalf("dialCollectorOTLPClient() err = %v", err)
	}
	metricsHTTP := &http.Client{Timeout: 2 * time.Second}
	handle := newCollectorRuntimeHandle(ctx, started, conn, collectorMetricsSample{}, spec, metricsHTTP, "logs", started.meta.activeExporterID)
	defer handle.Close()

	// Restart 3 times back-to-back to exercise any race between oldProc.doneCh,
	// swapCh, and restarting.Store(false).
	for i := range 3 {
		if err := handle.Restart(ctx); err != nil {
			t.Fatalf("Restart #%d err = %v", i+1, err)
		}
		select {
		case <-handle.UnexpectedExitCh():
			t.Fatalf("UnexpectedExitCh closed spuriously after Restart #%d", i+1)
		case <-time.After(30 * time.Millisecond):
		}
	}

	// Now kill the replacement Collector unexpectedly and confirm watchChildExits
	// is still alive and detects the unexpected crash promptly.
	handle.mu.RLock()
	activeProc := handle.proc
	handle.mu.RUnlock()
	if activeProc == nil || activeProc.cmd == nil || activeProc.cmd.Process == nil {
		t.Fatal("expected live replacement collector process after Restart")
	}
	if err := activeProc.cmd.Process.Kill(); err != nil {
		t.Fatalf("killing replacement collector: %v", err)
	}
	select {
	case <-handle.UnexpectedExitCh():
	case <-time.After(5 * time.Second):
		t.Fatal("UnexpectedExitCh did not close after replacement collector crashed")
	}
}

func TestCollectorRollingRestartSIGTERMFlushCreditsUnobservedAcks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM graceful shutdown")
	}
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "restart_sigterm_flush")

	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	queueDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "collector-sigterm-flush.yaml")
	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
  file_storage:
    directory: ` + queueDir + `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    logs:
      table: otel_logs
    sending_queue:
      enabled: true
      storage: file_storage
service:
  extensions: [health_check, file_storage]
  telemetry:
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var rssTick atomic.Int64
	baseTime := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	probes := collectorProcessSampler{
		now: func() time.Time {
			return baseTime.Add(time.Duration(rssTick.Load()) * 10 * time.Minute)
		},
		readMemMB: func(int) (float64, float64, bool) {
			rssTick.Add(1)
			return 128.0, 128.0, true
		},
		readFDs: func(int) (int, bool) { return 20, true },
	}

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       8,
		Duration:        600 * time.Millisecond,
		CallTimeout:     10 * time.Second,
		FaultSchedule:   "collector_restart@220ms",
		ReconcileBQ:     true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	res, softErr, hardErr := runCollectorSingleSignalWithProbes(ctx, cfg, "logs", nil, probes)
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v (soft=%v)", hardErr, softErr)
	}
	if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 {
		t.Fatalf("expected RestartsCompleted >= 1, got %+v", res.FaultScheduleSummary)
	}
	if !res.UniqueDeliveryVerified || res.DeliveredRows != res.RecordsSubmitted || res.MissingRows != 0 {
		t.Fatalf("expected unique verified lossless delivery, got verified=%v delivered=%d submitted=%d missing=%d",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.RecordsSubmitted, res.MissingRows)
	}
	if res.Telemetry.AcknowledgedRows >= res.RecordsSubmitted {
		t.Fatalf("expected SIGTERM-flushed rows to be unobserved in pre-terminate scrape (acked=%d, submitted=%d)",
			res.Telemetry.AcknowledgedRows, res.RecordsSubmitted)
	}
	wantUnobs := res.RecordsSubmitted - res.Telemetry.AcknowledgedRows
	if res.RestartUnobservedAcks != wantUnobs || res.RestartUnobservedAcks <= 0 {
		t.Fatalf("RestartUnobservedAcks = %d, want %d (> 0)", res.RestartUnobservedAcks, wantUnobs)
	}
	if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
		t.Fatalf("expected passed BQReconciliation, got %+v", res.BQReconciliation)
	}
	if sigErr := checkSignalResultLossless(cfg, "logs", res, softErr); sigErr != nil {
		t.Fatalf("checkSignalResultLossless failed for SIGTERM-flushed rows: %v (res=%+v)", sigErr, res)
	}
}

func TestCollectorWorkerRestartRetryNeverCreditsUnexportedBatch(t *testing.T) {
	t.Parallel()

	// Construct a runtime handle whose OTLP connection is nil (unavailable after
	// failed restart) and verify the worker retry loop never exits with
	// rpcErr == nil / credits an unexported batch as succeeded.
	handle := &collectorRuntimeHandle{
		unexpectedExitCh: make(chan struct{}),
		swapCh:           make(chan struct{}, 1),
		stopWatchCh:      make(chan struct{}),
	}
	handle.inflightCond = sync.NewCond(&handle.inflightMu)

	cfg := RunnerConfig{
		Mode:        ModeCollector,
		Signals:     []string{"logs"},
		Workers:     1,
		BatchSize:   4,
		Duration:    50 * time.Millisecond,
		CallTimeout: time.Second,
		maxBatches:  1,
	}
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "svc-retry-test")
	lrs := rl.ScopeLogs().AppendEmpty().LogRecords()
	for i := range cfg.BatchSize {
		lr := lrs.AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(DefaultBaseTime.Add(time.Duration(i) * 100 * time.Microsecond)))
		lr.Body().SetStr("retry-guard-record")
		lr.Attributes().PutStr("logging.googleapis.com/insertId", fmt.Sprintf("retry-ins-%d", i))
	}
	slot := collectorPreparedBatch{
		logsReq:     plogotlp.NewExportRequestFromLogs(ld),
		sourceBytes: logsSourceContentBytes(ld),
		otlpBytes:   128,
		recordCount: int64(cfg.BatchSize),
	}
	samples := newReconcileSampleTrackerForSignal("logs", "", 8)
	submitted := bqfake.NewSubmittedKeySet()

	stats := runCollectorWorkerPhasePreparedWithOptions(
		t.Context(),
		cfg,
		"logs",
		cfg.Duration,
		1,
		nil,
		1,
		0,
		func(int) (collectorPreparedBatch, error) { return slot, nil },
		nil, nil, nil,
		nil,
		nil,
		submitted,
		traceKeyRecordOptions{},
		logKeyRecordOptions{synthesizeInsertID: true},
		metricKeyRecordOptions{},
		handle,
		samples,
		nil,
		"",
	)
	if stats.batchesSucceeded != 0 || stats.recordsSubmitted != 0 {
		t.Fatalf("unexported batch was credited: batchesSucceeded=%d recordsSubmitted=%d", stats.batchesSucceeded, stats.recordsSubmitted)
	}
	if stats.batchesFailed == 0 || stats.firstErr == nil {
		t.Fatalf("expected non-zero batchesFailed and non-nil firstErr when conn is nil, got failed=%d err=%v", stats.batchesFailed, stats.firstErr)
	}
	if got := samples.Samples(); len(got) != 0 {
		t.Fatalf("unexported batch committed %d samples, want 0", len(got))
	}
}

func TestCheckSignalResultLosslessLiveVerifiedReplay(t *testing.T) {
	t.Parallel()

	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		ReconcileBQ:        true,
		FaultSchedule:      "72h-ga-live",
	}
	res := SignalResult{
		Signal:           "logs",
		Mode:             ModeCollector,
		BatchSize:        500,
		Workers:          2,
		BatchesAttempted: 10,
		BatchesSucceeded: 10,
		RecordsSubmitted: 5000,
		DeliveredRows:    5000,
		Latency:          LatencySummary{Samples: 10},
		Telemetry: TelemetrySnapshot{
			AcknowledgedRows: 5500,
			ReplayedRows:     500,
			Retries:          2,
		},
		BQReconciliation: &BQReconciliationSummary{
			Enabled:              true,
			Passed:               true,
			Source:               "bigquery",
			SampledChecksumCount: 32,
			MatchedChecksumCount: 32,
			Tables: []BQTableReconciliation{
				{
					Signal:           "logs",
					Table:            "otel_logs_dedup",
					ExpectedRows:     5000,
					ObservedRows:     5000,
					SampledChecksums: 32,
					MatchedChecksums: 32,
					Passed:           true,
				},
			},
		},
	}
	if err := checkSignalResultLossless(cfg, "logs", res, nil); err != nil {
		t.Fatalf("verified live replay failed lossless check: %v", err)
	}

	// Without passing BQReconciliation, live replay must still fail closed.
	resNoRec := res
	resNoRec.BQReconciliation = nil
	if err := checkSignalResultLossless(cfg, "logs", resNoRec, nil); err == nil {
		t.Fatal("expected unverified live replay without BQReconciliation to fail lossless check")
	}

	// Verified SIGTERM flush unobserved acks pass when restarts > 0, live
	// BQReconciliation proves 100% completeness, and acked + unobserved == submitted.
	resRestartUnobs := res
	resRestartUnobs.Telemetry.AcknowledgedRows = 4750
	resRestartUnobs.Telemetry.ReplayedRows = 0
	resRestartUnobs.RestartUnobservedAcks = 250
	resRestartUnobs.FaultScheduleSummary = &FaultScheduleSummary{
		Schedule:          "72h-ga-live",
		RestartsCompleted: 1,
		TotalInjected:     1,
	}
	if err := checkSignalResultLossless(cfg, "logs", resRestartUnobs, nil); err != nil {
		t.Fatalf("verified restart_unobserved_acks failed lossless check: %v", err)
	}

	// Unverified restart_unobserved_acks (no restarts or missing BQReconciliation) must fail closed.
	resNoRestart := resRestartUnobs
	resNoRestart.FaultScheduleSummary = nil
	if err := checkSignalResultLossless(cfg, "logs", resNoRestart, nil); err == nil {
		t.Fatal("expected restart_unobserved_acks without RestartsCompleted to fail closed")
	}
	resBadSum := resRestartUnobs
	resBadSum.RestartUnobservedAcks = 249
	if err := checkSignalResultLossless(cfg, "logs", resBadSum, nil); err == nil {
		t.Fatal("expected mismatched acked + restart_unobserved_acks != submitted to fail closed")
	}
}

func evalMockReconcileSQL(q string, params map[string]string, counts, quarantineBySig map[string]int64, checksums map[string]map[string]string) (*bigqueryapi.TableSchema, []*bigqueryapi.TableRow) {
	if strings.Contains(q, "otel_quarantine") {
		schema := &bigqueryapi.TableSchema{
			Fields: []*bigqueryapi.TableFieldSchema{{Name: "row_count", Type: "INTEGER"}},
		}
		cnt := quarantineBySig[params["signal"]]
		rows := []*bigqueryapi.TableRow{{F: []*bigqueryapi.TableCell{{V: fmt.Sprintf("%d", cnt)}}}}
		return schema, rows
	}
	var target string
	for tbl := range counts {
		if strings.Contains(q, "."+tbl+"`") {
			target = tbl
			break
		}
	}
	if strings.Contains(q, "AS row_count") {
		schema := &bigqueryapi.TableSchema{
			Fields: []*bigqueryapi.TableFieldSchema{{Name: "row_count", Type: "INTEGER"}},
		}
		rows := []*bigqueryapi.TableRow{{F: []*bigqueryapi.TableCell{{V: fmt.Sprintf("%d", counts[target])}}}}
		return schema, rows
	}
	schema := &bigqueryapi.TableSchema{
		Fields: []*bigqueryapi.TableFieldSchema{
			{Name: "sample_key", Type: "STRING"},
			{Name: "payload_checksum", Type: "STRING"},
		},
	}
	var rows []*bigqueryapi.TableRow
	for k, v := range checksums[target] {
		rows = append(rows, &bigqueryapi.TableRow{
			F: []*bigqueryapi.TableCell{{V: k}, {V: v}},
		})
	}
	return schema, rows
}
