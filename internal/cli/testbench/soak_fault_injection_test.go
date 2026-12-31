// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter/adapt"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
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
		lr.Body().SetStr("secret token Bearer sk-1234567890abcdefghijklmnop")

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
		redactedBodyJSON, err := json.Marshal("secret token " + redact.DefaultMaskReplacement)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		unredactedBodyJSON, err := json.Marshal("secret token Bearer sk-1234567890abcdefghijklmnop")
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		want := logPayloadChecksum(
			"projects/p/logs/app", "ins-1", "rewritten-svc",
			int64(plog.SeverityNumberInfo), "", "", "", "",
			time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC).UnixNano(),
			canonicalLogBodyDigest(string(redactedBodyJSON)),
		)
		unredactedWant := logPayloadChecksum(
			"projects/p/logs/app", "ins-1", "rewritten-svc",
			int64(plog.SeverityNumberInfo), "", "", "", "",
			time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC).UnixNano(),
			canonicalLogBodyDigest(string(unredactedBodyJSON)),
		)
		if samples[0].Checksum == unredactedWant {
			t.Fatalf("checksum matched unredacted secret body; redaction did not run before checksumming")
		}
		if samples[0].Checksum != want {
			t.Fatalf("post-attrOps/redaction checksum = %q, want %q", samples[0].Checksum, want)
		}
	})

	t.Run("sql_checksum_and_warmup_filter_formula_parity", func(t *testing.T) {
		for _, tc := range []struct {
			signal    string
			table     string
			wantPart  string
			wantSnips []string
		}{
			{
				signal:   "traces",
				table:    "otel_spans_dedup",
				wantPart: "MOD(UNIX_MICROS(start_time), 100) = 0",
				wantSnips: []string{
					"COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', COALESCE(parent_span_id, ''), '|'",
					"COALESCE(status.message, '')",
					"CAST(COALESCE(duration_nano, 0) AS STRING)",
				},
			},
			{
				signal:   "logs",
				table:    "otel_logs_dedup",
				wantPart: "MOD(UNIX_MICROS(timestamp), 100) = 0",
				wantSnips: []string{
					"COALESCE(severity_text, ''), '|', COALESCE(event_name, ''), '|'",
					"COALESCE(time_unix_nano, 0)",
					"WHEN JSON_TYPE(body) = 'string' THEN CONCAT('str:',",
					"WHEN JSON_TYPE(body) = 'object' AND JSON_TYPE(body.content) = 'string' THEN CONCAT('obj:',",
					"ELSE CONCAT('json:', TO_HEX(SHA256(TO_JSON_STRING(body))))",
					"r'" + offloadedBodyDigestPattern.String() + "'",
				},
			},
			{
				signal:   "metrics",
				table:    "otel_metrics_dedup",
				wantPart: "MOD(UNIX_MICROS(timestamp), 100) = 0",
				wantSnips: []string{
					"COALESCE(metric_name, ''), '|', COALESCE(metric_type, ''), '|', COALESCE(service_name, ''), '|', COALESCE(point_fingerprint, ''), '|'",
					"CAST(COALESCE(value_int64, 0) AS STRING)",
					"FORMAT('%.6f', IF(value_double = 0, 0.0, value_double))",
					"FORMAT('%.6f', IF(sum = 0, 0.0, sum))",
				},
			},
		} {
			countSQL := buildDedupRowCountSQL("p", "d", tc.table, tc.signal)
			if !strings.Contains(countSQL, tc.wantPart) {
				t.Errorf("%s count SQL missing warmup exclusion %q:\n%s", tc.signal, tc.wantPart, countSQL)
			}
			chkSQL := buildDedupSampleChecksumsSQL("p", "d", tc.table, tc.signal)
			if !strings.Contains(chkSQL, tc.wantPart) {
				t.Errorf("%s checksum SQL missing warmup exclusion %q:\n%s", tc.signal, tc.wantPart, chkSQL)
			}
			for _, snip := range tc.wantSnips {
				if !strings.Contains(chkSQL, snip) {
					t.Errorf("%s checksum SQL missing expected formula snippet %q:\n%s", tc.signal, snip, chkSQL)
				}
			}
		}
		qSQL := buildQuarantineRowCountSQL("p", "d", "otel_quarantine")
		if !strings.Contains(qSQL, "AND signal = @signal") {
			t.Errorf("quarantine SQL missing signal filter:\n%s", qSQL)
		}
	})

	t.Run("golden_vector_go_sql_sha256_parity", func(t *testing.T) {
		// Verify Go payload checksum helpers produce the exact SHA-256 hex of
		// the SQL CONCAT(...) expressions across all identity and non-identity
		// payload fields, including empty strings, UTF-8, float64 canonicalization,
		// and inline vs offloaded log bodies.
		wantSpan := sha256HexForTest(
			"0102030405060708090a0b0c0d0e0f10|0102030405060708|a1a2a3a4a5a6a7a8|chat.completion/α||2|2|rate-limited|1000|1500|500",
		)
		if got := tracePayloadChecksum(
			"0102030405060708090a0b0c0d0e0f10", "0102030405060708", "a1a2a3a4a5a6a7a8",
			"chat.completion/α", "", 2, 2, "rate-limited", 1000, 1500, 500,
		); got != wantSpan {
			t.Errorf("tracePayloadChecksum = %q, want %q", got, wantSpan)
		}

		// Verify literal preimage parity for string, GenAI object, and fallback JSON
		// log body digests (without calling canonicalLogBodyDigest on both sides).
		wantStrDigest := "str:" + sha256HexForTest("hello-β")
		if got := canonicalLogBodyDigest(`"hello-β"`); got != wantStrDigest {
			t.Errorf("canonicalLogBodyDigest(string) = %q, want %q", got, wantStrDigest)
		}
		wantObjDigest := "obj:" + sha256HexForTest("assistant|gemini-2.5|"+sha256HexForTest("hello-β"))
		if got := canonicalLogBodyDigest(`{"role":"assistant","model":"gemini-2.5","content":"hello-β"}`); got != wantObjDigest {
			t.Errorf("canonicalLogBodyDigest(object) = %q, want %q", got, wantObjDigest)
		}
		wantJSONDigest := "json:" + sha256HexForTest(`[1,2,3]`)
		if got := canonicalLogBodyDigest(`[1,2,3]`); got != wantJSONDigest {
			t.Errorf("canonicalLogBodyDigest(array) = %q, want %q", got, wantJSONDigest)
		}

		wantLog := sha256HexForTest(
			"|ins-42|svc-β|17|ERROR|gen_ai.choice|0102030405060708090a0b0c0d0e0f10|0102030405060708|1700000000000000000|" + wantStrDigest,
		)
		if got := logPayloadChecksum(
			"", "ins-42", "svc-β", 17, "ERROR", "gen_ai.choice",
			"0102030405060708090a0b0c0d0e0f10", "0102030405060708",
			1700000000000000000, canonicalLogBodyDigest(`"hello-β"`),
		); got != wantLog {
			t.Errorf("logPayloadChecksum = %q, want %q", got, wantLog)
		}

		wantMetric := sha256HexForTest(
			"gen_ai.tokens|HISTOGRAM|svc-γ|fp1:abc|1700000000000000000|1699999999000000000|DOUBLE|0|0.000000|42|123.456789",
		)
		if got := metricPayloadChecksum(
			"gen_ai.tokens", "HISTOGRAM", "svc-γ", "fp1:abc",
			1700000000000000000, 1699999999000000000,
			"DOUBLE", 0, formatCanonicalFloat64(math.Copysign(0, -1), true),
			42, formatCanonicalFloat64(123.456789, true),
		); got != wantMetric {
			t.Errorf("metricPayloadChecksum = %q, want %q", got, wantMetric)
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
	verifyGoRace := enableFakeCollectorFastRaceExit(t)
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
	awaitTestbenchSignal(t, handle.UnexpectedExitCh(), 2*time.Second, "UnexpectedExitCh() to close after failed Restart() — workers would hang")
	if handle.CurrentConn() != nil {
		t.Fatal("expected CurrentConn() == nil after failed Restart()")
	}
	verifyGoRace(1)
}

func TestCollectorRollingRestartReplaysSendingQueueStorage(t *testing.T) {
	verifyGoRace := enableFakeCollectorFastRaceExit(t)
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
	verifyGoRace(1 + int(res.FaultScheduleSummary.RestartsCompleted))
}

func sha256HexForTest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// triggeredContext ends with a chosen error when fire is called. It lets a test
// end a query with DeadlineExceeded at an exact point instead of after a timer.
type triggeredContext struct {
	context.Context
	done chan struct{}
	once sync.Once
	err  error
}

func (c *triggeredContext) Done() <-chan struct{} { return c.done }

func (c *triggeredContext) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

func (c *triggeredContext) fire() { c.once.Do(func() { close(c.done) }) }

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
		onBlockWait      func()
		cancelCalled     *atomic.Bool
		captured         *[]capturedQuery
		mu               *sync.Mutex
	}

	newMockBQServer := func(t *testing.T, state mockState) *httptest.Server {
		t.Helper()
		var (
			jobsMu   sync.Mutex
			jobs     = make(map[string]capturedQuery)
			seq      atomic.Int64
			waitOnce sync.Once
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
					if state.onBlockWait != nil {
						waitOnce.Do(state.onBlockWait)
					}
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

	for _, tc := range []struct {
		name    string
		wantErr error
	}{
		{name: "context_cancel_invokes_bigquery_job_cancel", wantErr: context.Canceled},
		// reconcileQueryTimeout ends the query with DeadlineExceeded, not Canceled.
		{name: "context_deadline_invokes_bigquery_job_cancel", wantErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				cancelCalled atomic.Bool
				waitEntered  atomic.Bool
			)
			// End the context from the polling handler, so a slow jobs.insert under
			// CPU contention can never use up the time before a job ID exists.
			qCtx := &triggeredContext{Context: t.Context(), done: make(chan struct{}), err: tc.wantErr}
			safety := time.AfterFunc(15*time.Second, qCtx.fire)
			defer safety.Stop()
			defer qCtx.fire()

			st := baseState()
			st.blockWait = true
			st.cancelCalled = &cancelCalled
			st.onBlockWait = func() {
				waitEntered.Store(true)
				qCtx.fire()
			}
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
			_, err := reconcileBigQueryREST(qCtx, cfg, baseInputs()[:1], windowStart, windowEnd)
			if !waitEntered.Load() {
				t.Fatal("expected reconcileBigQueryREST to enter BigQuery job wait polling before the context ended")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("reconcileBigQueryREST err = %v, want %v", err, tc.wantErr)
			}
			if !cancelCalled.Load() {
				t.Fatalf("expected BigQuery job.Cancel endpoint to be invoked after %v", tc.wantErr)
			}
		})
	}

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
	verifyGoRace := enableFakeCollectorFastRaceExit(t)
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
	verifyGoRace(1)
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
	verifyGoRace := enableFakeCollectorFastRaceExit(t)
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
		assertTestbenchSignalStaysOpen(t, handle.UnexpectedExitCh(), 30*time.Millisecond, fmt.Sprintf("UnexpectedExitCh closed spuriously after Restart #%d", i+1))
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
	awaitTestbenchSignal(t, handle.UnexpectedExitCh(), 5*time.Second, "UnexpectedExitCh to close after replacement collector crashed")
	verifyGoRace(4)
}

func TestCollectorRollingRestartSIGTERMFlushCreditsUnobservedAcks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM graceful shutdown")
	}
	verifyGoRace := enableFakeCollectorFastRaceExit(t)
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
	verifyGoRace(1 + int(res.FaultScheduleSummary.RestartsCompleted))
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

func TestAddTelemetrySnapshotDoesNotAliasMaps(t *testing.T) {
	t.Parallel()

	unresA := int64(2)
	carried := TelemetrySnapshot{
		AcknowledgedRows:    100,
		RedactedByMatchType: map[string]int64{"api_key": 3},
		BackpressureEvents:  map[string]int64{"throttle": 1},
		UnresolvedResults:   &unresA,
	}
	unresB := int64(4)
	cur := TelemetrySnapshot{
		AcknowledgedRows:    50,
		RedactedByMatchType: map[string]int64{"api_key": 2, "email": 5},
		BackpressureEvents:  map[string]int64{"throttle": 2, "shed": 1},
		UnresolvedResults:   &unresB,
	}

	first := addTelemetrySnapshot(carried, cur)
	second := addTelemetrySnapshot(carried, cur)

	if carried.RedactedByMatchType["api_key"] != 3 || len(carried.RedactedByMatchType) != 1 {
		t.Fatalf("carried.RedactedByMatchType mutated in place: %v", carried.RedactedByMatchType)
	}
	if carried.BackpressureEvents["throttle"] != 1 || len(carried.BackpressureEvents) != 1 {
		t.Fatalf("carried.BackpressureEvents mutated in place: %v", carried.BackpressureEvents)
	}
	if first.RedactedByMatchType["api_key"] != 5 || first.RedactedByMatchType["email"] != 5 {
		t.Fatalf("first.RedactedByMatchType = %v, want api_key=5 email=5", first.RedactedByMatchType)
	}
	if second.RedactedByMatchType["api_key"] != 5 || second.BackpressureEvents["throttle"] != 3 {
		t.Fatalf("repeated addTelemetrySnapshot double-counted carried maps: %+v", second)
	}
	*first.UnresolvedResults = 99
	if *carried.UnresolvedResults != 2 {
		t.Fatalf("mutating output UnresolvedResults mutated carried: got %d, want 2", *carried.UnresolvedResults)
	}
	if *cur.UnresolvedResults != 4 {
		t.Fatalf("mutating output UnresolvedResults mutated cur: got %d, want 4", *cur.UnresolvedResults)
	}

	// Positive pre-restart UnresolvedResults leak (> 0) must be preserved across
	// a missing post-restart scrape (b.UnresolvedResults == nil) without aliasing,
	// whereas a healthy pre-restart 0 must stay nil so active-post-restart missing
	// scrapes fail closed.
	curMissingUnres := cur
	curMissingUnres.UnresolvedResults = nil
	afterMissingScrape := addTelemetrySnapshot(carried, curMissingUnres)
	if afterMissingScrape.UnresolvedResults == nil || *afterMissingScrape.UnresolvedResults != 2 {
		t.Fatalf("addTelemetrySnapshot dropped positive pre-restart UnresolvedResults: got %v, want 2", afterMissingScrape.UnresolvedResults)
	}
	*afterMissingScrape.UnresolvedResults = 77
	if *carried.UnresolvedResults != 2 {
		t.Fatalf("mutating preserved positive UnresolvedResults mutated carried: got %d, want 2", *carried.UnresolvedResults)
	}
	carriedZero := carried
	carriedZero.UnresolvedResults = int64Ptr(0)
	afterZeroMissingScrape := addTelemetrySnapshot(carriedZero, curMissingUnres)
	if afterZeroMissingScrape.UnresolvedResults != nil {
		t.Fatalf("addTelemetrySnapshot inherited stale pre-restart 0 UnresolvedResults = %d, want nil", *afterZeroMissingScrape.UnresolvedResults)
	}
	curZero := cur
	curZero.UnresolvedResults = int64Ptr(0)
	afterLeakThenZero := addTelemetrySnapshot(carried, curZero)
	if afterLeakThenZero.UnresolvedResults == nil || *afterLeakThenZero.UnresolvedResults != 2 {
		t.Fatalf("addTelemetrySnapshot(2, 0) UnresolvedResults = %v, want 2", afterLeakThenZero.UnresolvedResults)
	}

	// Negative UpDownCounter underflow anomalies (< 0) must be preserved across
	// zero or nil sibling scrapes, while any positive leak (> 0) takes precedence.
	carriedNeg := carried
	carriedNeg.UnresolvedResults = int64Ptr(-2)
	afterNegThenZero := addTelemetrySnapshot(carriedNeg, curZero)
	if afterNegThenZero.UnresolvedResults == nil || *afterNegThenZero.UnresolvedResults != -2 {
		t.Fatalf("addTelemetrySnapshot(-2, 0) UnresolvedResults = %v, want -2", afterNegThenZero.UnresolvedResults)
	}
	curNeg := cur
	curNeg.UnresolvedResults = int64Ptr(-3)
	afterZeroThenNeg := addTelemetrySnapshot(carriedZero, curNeg)
	if afterZeroThenNeg.UnresolvedResults == nil || *afterZeroThenNeg.UnresolvedResults != -3 {
		t.Fatalf("addTelemetrySnapshot(0, -3) UnresolvedResults = %v, want -3", afterZeroThenNeg.UnresolvedResults)
	}
	afterNegThenNeg := addTelemetrySnapshot(carriedNeg, curNeg)
	if afterNegThenNeg.UnresolvedResults == nil || *afterNegThenNeg.UnresolvedResults != -3 {
		t.Fatalf("addTelemetrySnapshot(-2, -3) UnresolvedResults = %v, want -3 (most negative)", afterNegThenNeg.UnresolvedResults)
	}
	afterNegThenPos := addTelemetrySnapshot(carriedNeg, cur)
	if afterNegThenPos.UnresolvedResults == nil || *afterNegThenPos.UnresolvedResults != 4 {
		t.Fatalf("addTelemetrySnapshot(-2, 4) UnresolvedResults = %v, want 4 (positive leak takes precedence)", afterNegThenPos.UnresolvedResults)
	}
	afterNegThenNil := addTelemetrySnapshot(carriedNeg, curMissingUnres)
	if afterNegThenNil.UnresolvedResults == nil || *afterNegThenNil.UnresolvedResults != -2 {
		t.Fatalf("addTelemetrySnapshot(-2, nil) UnresolvedResults = %v, want -2", afterNegThenNil.UnresolvedResults)
	}

	// Verify concurrent readers of carried alongside addTelemetrySnapshot are race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				snap := addTelemetrySnapshot(carried, cur)
				_ = snap.RedactedByMatchType["api_key"]
				_ = carried.RedactedByMatchType["api_key"]
				_ = carried.BackpressureEvents["throttle"]
			}
		}()
	}
	awaitTestbenchWaitGroup(t, &wg, 5*time.Second, "addTelemetrySnapshot concurrent readers")
}

func TestWaitInflightRPCsTimeoutAndDrainWakeup(t *testing.T) {
	t.Parallel()

	dummyConn, err := grpc.NewClient("passthrough:///127.0.0.1:0", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = dummyConn.Close() })

	h := &collectorRuntimeHandle{conn: dummyConn}
	h.inflightCond = sync.NewCond(&h.inflightMu)
	if _, conn, _, _, _ := h.beginRPC(); conn == nil {
		t.Fatal("beginRPC() returned nil conn")
	}

	// Non-positive timeout must return immediately without blocking.
	startZero := time.Now()
	h.waitInflightRPCs(t.Context(), 0)
	h.waitInflightRPCs(t.Context(), -time.Millisecond)
	if elapsed := time.Since(startZero); elapsed > time.Second {
		t.Fatalf("waitInflightRPCs(<=0) blocked for %v", elapsed)
	}

	// Tiny (1ns) and short (100us) timeouts repeated 20x with an inflight RPC
	// must never deadlock even when AfterFunc fires before Cond.Wait is entered.
	for _, timeout := range []time.Duration{time.Nanosecond, 100 * time.Microsecond} {
		for i := range 20 {
			start := time.Now()
			h.waitInflightRPCs(t.Context(), timeout)
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("timeout=%v iter %d: waitInflightRPCs blocked for %v (possible timer race)", timeout, i, elapsed)
			}
		}
	}

	// Completing the inflight RPC wakes waitInflightRPCs promptly well before the timeout.
	// Intentional brief delay lets waitInflightRPCs enter Cond.Wait before endRPC fires.
	var endWg sync.WaitGroup
	endWg.Add(1)
	t.Cleanup(func() {
		drainTestbenchWaitGroup(t, &endWg, 5*time.Second, "delayed endRPC wakeup goroutine")
	})
	go func() {
		defer endWg.Done()
		if !waitTestbenchDelay(t.Context(), 10*time.Millisecond) {
			return
		}
		h.endRPC()
	}()
	startDrain := time.Now()
	h.waitInflightRPCs(t.Context(), 5*time.Second)
	if elapsed := time.Since(startDrain); elapsed > 2*time.Second {
		t.Fatalf("waitInflightRPCs did not wake promptly after endRPC (elapsed %v)", elapsed)
	}
	awaitTestbenchWaitGroup(t, &endWg, 5*time.Second, "delayed endRPC wakeup goroutine")
	h.inflightMu.Lock()
	rem := h.inflightRPCs
	h.inflightMu.Unlock()
	if rem != 0 {
		t.Fatalf("inflightRPCs = %d after endRPC, want 0", rem)
	}
}

func TestReconcileChecksumsDetectNonIdentityPayloadTamperingAndOffloadParity(t *testing.T) {
	t.Parallel()

	encodeDynamicRow := func(t *testing.T, ts *storagepb.TableSchema, row transform.Row) protoreflect.Message {
		t.Helper()
		enc, err := protoenc.New(ts)
		if err != nil {
			t.Fatalf("protoenc.New: %v", err)
		}
		raw, err := enc.Encode(row)
		if err != nil {
			t.Fatalf("enc.Encode: %v", err)
		}
		md, err := adapt.StorageSchemaToProto2Descriptor(ts, "root")
		if err != nil {
			t.Fatalf("StorageSchemaToProto2Descriptor: %v", err)
		}
		msg := dynamicpb.NewMessage(md.(protoreflect.MessageDescriptor))
		if err := proto.Unmarshal(raw, msg); err != nil {
			t.Fatalf("proto.Unmarshal: %v", err)
		}
		return msg
	}

	t.Run("traces_detects_status_and_timestamp_tampering", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc-t")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		traceID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		spanID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
		parentID := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
		startT := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
		endT := startT.Add(25 * time.Millisecond)
		sp.SetTraceID(pcommon.TraceID(traceID))
		sp.SetSpanID(pcommon.SpanID(spanID))
		sp.SetParentSpanID(pcommon.SpanID(parentID))
		sp.SetName("llm.invoke")
		sp.SetKind(ptrace.SpanKindClient)
		sp.Status().SetCode(ptrace.StatusCodeError)
		sp.Status().SetMessage("upstream 503")
		sp.SetStartTimestamp(pcommon.NewTimestampFromTime(startT))
		sp.SetEndTimestamp(pcommon.NewTimestampFromTime(endT))

		tracker := newReconcileSampleTrackerForSignal("traces", "", 4)
		pending := prepareReconcileTraceSamples(tracker, td, traceKeyRecordOptions{})
		tracker.CommitPending(pending)

		baseRow := transform.Row{
			"trace_id":               traceIDToHex(sp.TraceID()),
			"span_id":                spanIDToHex(sp.SpanID()),
			"parent_span_id":         spanIDToHex(sp.ParentSpanID()),
			"name":                   "llm.invoke",
			"service_name":           "svc-t",
			"kind":                   int64(ptrace.SpanKindClient),
			"status":                 transform.Row{"code": int64(ptrace.StatusCodeError), "message": "upstream 503"},
			"start_time":             startT.UnixMicro(),
			"start_time_unix_nano":   startT.UnixNano(),
			"end_time":               endT.UnixMicro(),
			"end_time_unix_nano":     endT.UnixNano(),
			"receive_time":           endT.UnixMicro(),
			"receive_time_unix_nano": endT.UnixNano(),
			"duration_nano":          int64(25 * time.Millisecond),
		}
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.SpansTableSchema(), baseRow))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 1 {
			t.Fatalf("untampered span matched = %d, want 1", matched)
		}

		tamperedStatus := transform.Row{}
		for k, v := range baseRow {
			tamperedStatus[k] = v
		}
		tamperedStatus["status"] = transform.Row{"code": int64(ptrace.StatusCodeError), "message": "tampered-msg"}
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.SpansTableSchema(), tamperedStatus))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 0 {
			t.Fatalf("tampered status.message was NOT caught (matched=%d)", matched)
		}

		tamperedEnd := transform.Row{}
		for k, v := range baseRow {
			tamperedEnd[k] = v
		}
		tamperedEnd["end_time_unix_nano"] = endT.Add(time.Millisecond).UnixNano()
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.SpansTableSchema(), tamperedEnd))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 0 {
			t.Fatalf("tampered end_time_unix_nano was NOT caught (matched=%d)", matched)
		}
	})

	t.Run("logs_detects_body_and_severity_tampering_and_matches_offloaded_uri", func(t *testing.T) {
		ts := time.Date(2026, 12, 18, 2, 5, 0, 0, time.UTC)
		largeContent := strings.Repeat("prompt-token-", 64)
		contentSHA := sha256HexForTest(largeContent)
		offloadedURI := fmt.Sprintf("<offloaded:gs://bench-bucket/otel/logs/2026-12-18/%s.txt>", contentSHA)

		// Plain string body inline vs offloaded parity.
		if inline, off := canonicalLogBodyDigest(fmt.Sprintf("%q", largeContent)), canonicalLogBodyDigest(fmt.Sprintf("%q", offloadedURI)); inline != off {
			t.Fatalf("plain string body digest mismatch inline=%q offloaded=%q", inline, off)
		}

		// GenAI map body inline vs offloaded content parity.
		inlineMapJSON, _ := json.Marshal(map[string]any{"role": "assistant", "model": "gemini-2.5-pro", "content": largeContent})
		offloadedMapJSON, _ := json.Marshal(map[string]any{"role": "assistant", "model": "gemini-2.5-pro", "content": offloadedURI})
		if inline, off := canonicalLogBodyDigest(string(inlineMapJSON)), canonicalLogBodyDigest(string(offloadedMapJSON)); inline != off {
			t.Fatalf("GenAI map body digest mismatch inline=%q offloaded=%q", inline, off)
		}

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc-l")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
		lr.SetSeverityNumber(plog.SeverityNumberWarn)
		lr.SetSeverityText("WARN")
		lr.SetEventName("gen_ai.choice")
		lr.Attributes().PutStr("gcp.log_name", "projects/p/logs/genai")
		lr.Attributes().PutStr("logging.googleapis.com/insertId", "ins-offload-1")
		bm := lr.Body().SetEmptyMap()
		bm.PutStr("role", "assistant")
		bm.PutStr("model", "gemini-2.5-pro")
		bm.PutStr("content", largeContent)

		tracker := newReconcileSampleTrackerForSignal("logs", "", 4)
		pending := prepareReconcileLogSamples(tracker, ld, logKeyRecordOptions{synthesizeInsertID: true})
		tracker.CommitPending(pending)

		// Offloaded committed row must match the pre-export inline sample checksum.
		offloadedRow := transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "time_unix_nano",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts.UnixMicro(),
			"receive_time_unix_nano":  ts.UnixNano(),
			"log_name":                "projects/p/logs/genai",
			"insert_id":               "ins-offload-1",
			"service_name":            "svc-l",
			"severity_number":         int64(plog.SeverityNumberWarn),
			"severity_text":           "WARN",
			"event_name":              "gen_ai.choice",
			"body":                    string(offloadedMapJSON),
		}
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.LogsTableSchema(), offloadedRow))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 1 {
			t.Fatalf("offloaded GenAI log body matched = %d, want 1", matched)
		}

		// Tampering body.content must be caught even with identical identity keys.
		tamperedMapJSON, _ := json.Marshal(map[string]any{"role": "assistant", "model": "gemini-2.5-pro", "content": largeContent + "X"})
		tamperedBody := transform.Row{}
		for k, v := range offloadedRow {
			tamperedBody[k] = v
		}
		tamperedBody["body"] = string(tamperedMapJSON)
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.LogsTableSchema(), tamperedBody))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 0 {
			t.Fatalf("tampered log body.content was NOT caught (matched=%d)", matched)
		}

		// Tampering severity_text must be caught.
		tamperedSev := transform.Row{}
		for k, v := range offloadedRow {
			tamperedSev[k] = v
		}
		tamperedSev["severity_text"] = "INFO"
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.LogsTableSchema(), tamperedSev))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 0 {
			t.Fatalf("tampered severity_text was NOT caught (matched=%d)", matched)
		}
	})

	t.Run("metrics_detects_value_double_count_and_sum_tampering", func(t *testing.T) {
		ts := time.Date(2026, 12, 18, 2, 10, 0, 0, time.UTC)
		startTS := ts.Add(-time.Minute)
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc-m")
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("gen_ai.latency_ms")
		hdp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
		hdp.SetStartTimestamp(pcommon.NewTimestampFromTime(startTS))
		hdp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
		hdp.SetCount(10)
		hdp.SetSum(42.5)
		hdp.Attributes().PutStr("model", "gemini")

		tracker := newReconcileSampleTrackerForSignal("metrics", "", 4)
		pending := prepareReconcileMetricSamples(tracker, md, metricKeyRecordOptions{})
		tracker.CommitPending(pending)
		samples := tracker.Samples()
		if len(samples) != 1 {
			t.Fatalf("len(samples) = %d, want 1", len(samples))
		}

		baseRow := transform.Row{
			"timestamp":              ts.UnixMicro(),
			"time_unix_nano":         ts.UnixNano(),
			"start_time_unix_nano":   startTS.UnixNano(),
			"receive_time":           ts.UnixMicro(),
			"receive_time_unix_nano": ts.UnixNano(),
			"metric_name":            "gen_ai.latency_ms",
			"metric_type":            "HISTOGRAM",
			"service_name":           "svc-m",
			"point_fingerprint":      samples[0].Key,
			"count":                  int64(10),
			"sum":                    42.5,
		}
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.MetricsTableSchema(), baseRow))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 1 {
			t.Fatalf("untampered metric matched = %d, want 1", matched)
		}

		tamperedSum := transform.Row{}
		for k, v := range baseRow {
			tamperedSum[k] = v
		}
		tamperedSum["sum"] = 99.25
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.MetricsTableSchema(), tamperedSum))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 0 {
			t.Fatalf("tampered metric sum was NOT caught (matched=%d)", matched)
		}

		tamperedCount := transform.Row{}
		for k, v := range baseRow {
			tamperedCount[k] = v
		}
		tamperedCount["count"] = int64(11)
		tracker.ObserveCommittedRow("", encodeDynamicRow(t, schema.MetricsTableSchema(), tamperedCount))
		if _, matched := tracker.VerifyObservedChecksums(); matched != 0 {
			t.Fatalf("tampered metric count was NOT caught (matched=%d)", matched)
		}
	})
}

func TestPreflightQuarantineDefaultAndInvalidFaultSchedule(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "collector-quarantine-default.yaml")
	yamlBody := `extensions:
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
    quarantine:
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
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}
	meta, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
	if err != nil {
		t.Fatalf("validateCollectorPreflightConfigWithMeta valid config error = %v", err)
	}
	if !meta.effectiveQuarantineEnabled || meta.effectiveQuarantineTable != "otel_quarantine" {
		t.Fatalf("meta quarantine = (enabled=%v, table=%q), want (true, %q)",
			meta.effectiveQuarantineEnabled, meta.effectiveQuarantineTable, "otel_quarantine")
	}

	badCfg := cfg
	badCfg.FaultSchedule = "bogus_fault@10s"
	if _, err := validateCollectorPreflightConfigWithMeta(badCfg, "logs"); err == nil || !strings.Contains(err.Error(), "invalid fault_schedule") {
		t.Fatalf("expected invalid fault_schedule error, got %v", err)
	}
}

func TestRecordTracesEventBoundsIgnoresZeroTimestamp(t *testing.T) {
	t.Parallel()

	td := ptrace.NewTraces()
	ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
	spZero := ss.Spans().AppendEmpty()
	spZero.SetStartTimestamp(0)

	validTS := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	spValid := ss.Spans().AppendEmpty()
	spValid.SetStartTimestamp(pcommon.NewTimestampFromTime(validTS))

	tracker := newReconcileSampleTrackerForSignal("traces", "", 4)
	recordTracesEventBounds(tracker, td)
	minT, maxT, ok := tracker.EventTimeBounds()
	if !ok {
		t.Fatal("EventTimeBounds() ok = false, want true")
	}
	if !minT.Equal(validTS) || !maxT.Equal(validTS) {
		t.Fatalf("EventTimeBounds() = [%v, %v], want [%v, %v] (zero timestamp must not poison min)",
			minT, maxT, validTS, validTS)
	}
}

func TestFaultScheduleRunnerAdvanceToRespectsCancellation(t *testing.T) {
	t.Parallel()

	sched, err := ParseFaultSchedule("write_429@1s:500ms, write_503@1s:500ms")
	if err != nil {
		t.Fatalf("ParseFaultSchedule: %v", err)
	}
	start := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)

	// 1. Pre-canceled context must fire zero rules and record zero scheduled counts.
	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	var preFired atomic.Int64
	rPre := newFaultScheduleRunner(sched, faultScheduleCallbacks{
		onWrite429: func(context.Context) (bool, error) { preFired.Add(1); return true, nil },
		onWrite503: func(context.Context) (bool, error) { preFired.Add(1); return true, nil },
	})
	rPre.AdvanceTo(canceledCtx, start, start.Add(2*time.Second))
	if preFired.Load() != 0 {
		t.Fatalf("pre-canceled AdvanceTo fired %d callbacks, want 0", preFired.Load())
	}
	if sum := rPre.Summary(); len(sum.ScheduledByKind) != 0 {
		t.Fatalf("pre-canceled AdvanceTo recorded ScheduledByKind = %v, want empty", sum.ScheduledByKind)
	}

	// 2. Canceling ctx inside the first due rule must prevent the second due rule
	// from advancing nextFire/activeUntil or inflating ScheduledByKind.
	midCtx, cancelMid := context.WithCancel(t.Context())
	var fired429, fired503 atomic.Int64
	rMid := newFaultScheduleRunner(sched, faultScheduleCallbacks{
		onWrite429: func(context.Context) (bool, error) {
			fired429.Add(1)
			cancelMid()
			return true, nil
		},
		onWrite503: func(context.Context) (bool, error) {
			fired503.Add(1)
			return true, nil
		},
	})
	rMid.AdvanceTo(midCtx, start, start.Add(2*time.Second))
	if fired429.Load() != 1 || fired503.Load() != 0 {
		t.Fatalf("mid-cancel fired (429=%d, 503=%d), want (1, 0)", fired429.Load(), fired503.Load())
	}
	sum := rMid.Summary()
	if sum.ScheduledByKind[string(FaultKindWrite429)] != 1 {
		t.Fatalf("ScheduledByKind[write_429] = %d, want 1", sum.ScheduledByKind[string(FaultKindWrite429)])
	}
	if sum.ScheduledByKind[string(FaultKindWrite503)] != 0 {
		t.Fatalf("ScheduledByKind[write_503] = %d, want 0 (unfired rule must not be counted)", sum.ScheduledByKind[string(FaultKindWrite503)])
	}
	rMid.mu.Lock()
	active503 := rMid.activeUntil[1]
	rMid.mu.Unlock()
	if !active503.IsZero() {
		t.Fatalf("unfired write_503 activeUntil = %v, want zero", active503)
	}
}

type cleanEOFWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer
}

func (*cleanEOFWriteServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	if _, err := srv.Recv(); err != nil {
		return err
	}
	// Close the stream cleanly with status OK without an error.
	return nil
}

func TestBQFakeAuthProxyCleanUpstreamEOFReturnsOKNotUnknown(t *testing.T) {
	t.Parallel()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	upSrv := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(upSrv, &cleanEOFWriteServer{})
	go func() { _ = upSrv.Serve(lis) }()
	defer func() {
		upSrv.Stop()
		_ = lis.Close()
	}()

	proxy, err := startBQFakeAuthProxy(lis.Addr().String(), newRotatingOAuthTokenSource(nil))
	if err != nil {
		t.Fatalf("startBQFakeAuthProxy: %v", err)
	}
	defer proxy.Close()

	conn, err := grpc.NewClient(proxy.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := storagepb.NewBigQueryWriteClient(conn)
	stream, err := client.AppendRows(t.Context())
	if err != nil {
		t.Fatalf("AppendRows: %v", err)
	}
	if err := stream.Send(&storagepb.AppendRowsRequest{WriteStream: "projects/p/datasets/d/tables/t/_default"}); err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	_, recvErr := stream.Recv()
	if !errors.Is(recvErr, io.EOF) {
		t.Fatalf("stream.Recv() err = %v (code=%v), want io.EOF (clean OK)", recvErr, status.Code(recvErr))
	}
	if st, isStatus := status.FromError(recvErr); isStatus && st.Code() != codes.OK {
		t.Fatalf("stream.Recv() returned gRPC status error %v, want clean io.EOF", st)
	}
}

func TestPrepareReconcileSamplesMixedValidAndQuarantinedBatches(t *testing.T) {
	t.Parallel()

	baseTS := time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC)

	t.Run("traces_excludes_quarantined_spans_and_samples_valid_spans", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc-mixed-t")
		ss := rs.ScopeSpans().AppendEmpty()

		// Span 0: invalid (empty TraceID + zero StartTimestamp) -> quarantined.
		badSpan := ss.Spans().AppendEmpty()
		badSpan.SetName("bad-span")

		// Span 1: valid -> admitted.
		goodSpan := ss.Spans().AppendEmpty()
		goodSpan.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		goodSpan.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}))
		goodSpan.SetName("good-span")
		goodSpan.SetKind(ptrace.SpanKindServer)
		goodSpan.SetStartTimestamp(pcommon.NewTimestampFromTime(baseTS))
		goodSpan.SetEndTimestamp(pcommon.NewTimestampFromTime(baseTS.Add(10 * time.Millisecond)))

		tracker := newReconcileSampleTrackerForSignal("traces", "", 8)
		pending := prepareReconcileTraceSamples(tracker, td, traceKeyRecordOptions{})
		tracker.CommitPending(pending)
		samples := tracker.Samples()
		if len(samples) != 1 {
			t.Fatalf("len(samples) = %d, want 1 (only valid span)", len(samples))
		}
		if tracker.seenCount != 1 {
			t.Fatalf("tracker.seenCount = %d, want 1 (quarantined span must not advance seenCount)", tracker.seenCount)
		}
		wantKey := traceIDToHex(goodSpan.TraceID()) + "|" + spanIDToHex(goodSpan.SpanID())
		if samples[0].Key != wantKey {
			t.Fatalf("sampled trace key = %q, want %q", samples[0].Key, wantKey)
		}
	})

	t.Run("logs_retains_valid_records_when_batch_contains_quarantined_record", func(t *testing.T) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc-mixed-l")
		sl := rl.ScopeLogs().AppendEmpty()

		// Record 0: oversized body (> 256 KiB without offload) -> rejected/quarantined.
		badLog := sl.LogRecords().AppendEmpty()
		badLog.SetTimestamp(pcommon.NewTimestampFromTime(baseTS))
		badLog.Attributes().PutStr("gcp.log_name", "projects/p/logs/mixed")
		badLog.Attributes().PutStr("logging.googleapis.com/insertId", "bad-ins")
		badLog.Body().SetStr(strings.Repeat("x", 300*1024))

		// Record 1: valid -> admitted.
		goodLog := sl.LogRecords().AppendEmpty()
		goodLog.SetTimestamp(pcommon.NewTimestampFromTime(baseTS.Add(100 * time.Microsecond)))
		goodLog.SetSeverityNumber(plog.SeverityNumberInfo)
		goodLog.SetSeverityText("INFO")
		goodLog.Attributes().PutStr("gcp.log_name", "projects/p/logs/mixed")
		goodLog.Attributes().PutStr("logging.googleapis.com/insertId", "good-ins")
		goodLog.Body().SetStr("admitted-body")

		tracker := newReconcileSampleTrackerForSignal("logs", "", 8)
		pending := prepareReconcileLogSamples(tracker, ld, logKeyRecordOptions{synthesizeInsertID: true})
		tracker.CommitPending(pending)
		samples := tracker.Samples()
		if len(samples) != 1 {
			t.Fatalf("len(samples) = %d, want 1 (valid log must not be dropped when sibling is quarantined)", len(samples))
		}
		if tracker.seenCount != 1 {
			t.Fatalf("tracker.seenCount = %d, want 1 (quarantined log must not advance seenCount)", tracker.seenCount)
		}
		if samples[0].Key != "good-ins" {
			t.Fatalf("sampled log key = %q, want %q", samples[0].Key, "good-ins")
		}
	})

	t.Run("metrics_retains_valid_datapoints_when_batch_contains_quarantined_datapoint", func(t *testing.T) {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc-mixed-m")
		sm := rm.ScopeMetrics().AppendEmpty()

		// Metric 0: invalid empty name -> rejected/quarantined.
		badM := sm.Metrics().AppendEmpty()
		badM.SetName("")
		badDP := badM.SetEmptyGauge().DataPoints().AppendEmpty()
		badDP.SetTimestamp(pcommon.NewTimestampFromTime(baseTS))
		badDP.SetDoubleValue(1.0)

		// Metric 1: valid -> admitted.
		goodM := sm.Metrics().AppendEmpty()
		goodM.SetName("valid.gauge")
		goodDP := goodM.SetEmptyGauge().DataPoints().AppendEmpty()
		goodDP.SetTimestamp(pcommon.NewTimestampFromTime(baseTS.Add(100 * time.Microsecond)))
		goodDP.SetDoubleValue(7.25)

		tracker := newReconcileSampleTrackerForSignal("metrics", "", 8)
		pending := prepareReconcileMetricSamples(tracker, md, metricKeyRecordOptions{})
		tracker.CommitPending(pending)
		samples := tracker.Samples()
		if len(samples) != 1 {
			t.Fatalf("len(samples) = %d, want 1 (valid metric must not be dropped when sibling is quarantined)", len(samples))
		}
		if tracker.seenCount != 1 {
			t.Fatalf("tracker.seenCount = %d, want 1 (quarantined metric must not advance seenCount)", tracker.seenCount)
		}
		if samples[0].Key == "" {
			t.Fatal("sampled metric key is empty")
		}
	})
}

func TestPrepareReconcileSamplesCollectorModeLargePayloadOffload(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 18, 5, 30, 0, 0, time.UTC)
	largeBody := strings.Repeat("large-genai-prompt-", 20000) // ~380 KiB > 256 KiB DefaultLimits.MaxValueBytes
	if len(largeBody) <= 256*1024 {
		t.Fatalf("largeBody len = %d, want > 256 KiB", len(largeBody))
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "svc-offload-collector")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
	lr.SetSeverityNumber(plog.SeverityNumberInfo)
	lr.SetSeverityText("INFO")
	lr.Attributes().PutStr("gcp.log_name", "projects/p/logs/offload")
	lr.Attributes().PutStr("logging.googleapis.com/insertId", "ins-large-1")
	bm := lr.Body().SetEmptyMap()
	bm.PutStr("role", "assistant")
	bm.PutStr("model", "gemini-2.5-pro")
	bm.PutStr("content", largeBody)

	offCfg := bigqueryexporter.OffloadConfig{
		Enabled:        true,
		Bucket:         "soak-offload-bucket",
		Prefix:         "otel-offload",
		MinBytes:       4096,
		MaxObjectBytes: 64 * 1024 * 1024,
	}
	digestOff := newDigestOnlyPayloadOffloader(offCfg)
	if digestOff == nil {
		t.Fatal("newDigestOnlyPayloadOffloader returned nil for enabled offload config")
	}

	tracker := newReconcileSampleTrackerForSignal("logs", "", 4)
	pending := prepareReconcileLogSamples(tracker, ld, logKeyRecordOptions{
		synthesizeInsertID: true,
		limits:             transformLimitsFromExporterConfig(bigqueryexporter.LimitsConfig{}),
		payloadOffloader:   digestOff,
	})
	tracker.CommitPending(pending)
	samples := tracker.Samples()
	if len(samples) != 1 {
		t.Fatalf("len(samples) = %d, want 1 (>256 KiB body must be admitted via digest-only offloader)", len(samples))
	}

	// Verify caller's OTLP batch was NOT mutated by digest-only offload prediction.
	if gotContent, ok := lr.Body().Map().Get("content"); !ok || gotContent.Str() != largeBody {
		t.Fatalf("prepareReconcileLogSamples mutated caller's plog.Logs body content")
	}

	// Verify checksum matches the exact offloaded SHA-256 digest that BigQuery SQL computes.
	wantDigest := "obj:" + sha256HexForTest("assistant|gemini-2.5-pro|"+sha256HexForTest(largeBody))
	wantChecksum := logPayloadChecksum(
		"projects/p/logs/offload", "ins-large-1", "svc-offload-collector",
		int64(plog.SeverityNumberInfo), "INFO", "", "", "",
		ts.UnixNano(), wantDigest,
	)
	if samples[0].Checksum != wantChecksum {
		t.Fatalf("offloaded large log checksum = %q, want %q", samples[0].Checksum, wantChecksum)
	}
}

func TestCanonicalLogBodyDigestNullAndNonStringContentMatchesGoogleSQL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
	}{
		{name: "null_content", body: `{"role":"assistant","content":null}`},
		{name: "numeric_content", body: `{"role":"assistant","content":42}`},
		{name: "bool_content", body: `{"role":"assistant","content":true}`},
		{name: "array_content", body: `{"role":"assistant","content":["a","b"]}`},
		{name: "object_content", body: `{"role":"assistant","content":{"nested":"x"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := canonicalLogBodyDigest(tc.body)
			want := "json:" + sha256HexForTest(tc.body)
			if got != want {
				t.Fatalf("canonicalLogBodyDigest(%s) = %q, want %q (must take fallback json: branch matching GoogleSQL JSON_TYPE(body.content) = 'string')", tc.body, got, want)
			}
		})
	}
}

func TestFaultScheduleRunnerConcurrentAdvanceToSerializesCallbacks(t *testing.T) {
	t.Parallel()

	sched, err := ParseFaultSchedule("write_429@1s")
	if err != nil {
		t.Fatalf("ParseFaultSchedule: %v", err)
	}
	start := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	var fired atomic.Int64
	r := newFaultScheduleRunner(sched, faultScheduleCallbacks{
		onWrite429: func(ctx context.Context) (bool, error) {
			// Intentional contention hold so concurrent AdvanceTo callers overlap on the lock.
			if !waitTestbenchDelay(ctx, 5*time.Millisecond) {
				return false, ctx.Err()
			}
			fired.Add(1)
			return true, nil
		},
	})

	startCh := make(chan struct{})
	releaseStart := sync.OnceFunc(func() { close(startCh) })
	var ready sync.WaitGroup
	var wg sync.WaitGroup
	t.Cleanup(func() {
		releaseStart()
		drainTestbenchWaitGroup(t, &wg, 5*time.Second, "concurrent AdvanceTo workers")
	})
	const workers = 8
	ready.Add(workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready.Done()
			select {
			case <-startCh:
			case <-t.Context().Done():
				return
			}
			r.AdvanceTo(t.Context(), start, start.Add(1500*time.Millisecond))
		}()
	}
	awaitTestbenchWaitGroup(t, &ready, 5*time.Second, "concurrent AdvanceTo workers ready")
	releaseStart()
	awaitTestbenchWaitGroup(t, &wg, 5*time.Second, "concurrent AdvanceTo workers")

	if got := fired.Load(); got != 1 {
		t.Fatalf("concurrent AdvanceTo fired write_429 %d times, want exactly 1", got)
	}
	if sum := r.Summary(); sum.ScheduledByKind[string(FaultKindWrite429)] != 1 {
		t.Fatalf("ScheduledByKind[write_429] = %d, want 1", sum.ScheduledByKind[string(FaultKindWrite429)])
	}
}

func TestRewriteCollectorLoopbackConfigPopulatesEffectiveLimitsAndOffload(t *testing.T) {
	baseYAML := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      exporters: [bigquery]
`)

	t.Run("live_cli_offload_override_enables_digest_offloader_for_logs_and_traces", func(t *testing.T) {
		cfg := RunnerConfig{
			ProjectID:             "bench-project",
			DatasetID:             "otel_bench",
			Location:              "US",
			CollectorAllowLive:    true,
			OffloadGCSBucket:      "soak-bucket",
			OffloadThresholdBytes: 4096,
		}
		ep := collectorEndpointOverride{
			otlpAddr:    "127.0.0.1:4317",
			healthAddr:  "127.0.0.1:13133",
			storageRoot: t.TempDir(),
			useBQFake:   false,
		}
		_, meta, err := rewriteCollectorLoopbackConfig(baseYAML, cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		if !meta.effectiveOffloadConfig.Enabled {
			t.Fatalf("meta.effectiveOffloadConfig.Enabled = false, want true")
		}
		if meta.effectiveOffloadConfig.Bucket != "soak-bucket" {
			t.Fatalf("meta.effectiveOffloadConfig.Bucket = %q, want %q", meta.effectiveOffloadConfig.Bucket, "soak-bucket")
		}
		if meta.effectiveOffloadConfig.MinBytes != 4096 {
			t.Fatalf("meta.effectiveOffloadConfig.MinBytes = %d, want 4096", meta.effectiveOffloadConfig.MinBytes)
		}
		digestOff := newDigestOnlyPayloadOffloader(meta.effectiveOffloadConfig)
		if digestOff == nil {
			t.Fatal("newDigestOnlyPayloadOffloader returned nil for CLI-enabled offload config")
		}
		limits := transformLimitsFromExporterConfig(meta.effectiveLimits)

		ts := time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC)
		largePayload := strings.Repeat("large-genai-payload-", 20000) // ~400 KiB > 256 KiB MaxValueBytes

		// Verify large log body checksum parity via meta's digest offloader.
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc-cli-offload")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Attributes().PutStr("gcp.log_name", "projects/bench-project/logs/soak")
		lr.Attributes().PutStr("logging.googleapis.com/insertId", "ins-cli-1")
		lr.Body().SetStr(largePayload)

		logTracker := newReconcileSampleTrackerForSignal("logs", "", 4)
		logPending := prepareReconcileLogSamples(logTracker, ld, logKeyRecordOptions{
			synthesizeInsertID: true,
			limits:             limits,
			payloadOffloader:   digestOff,
		})
		logTracker.CommitPending(logPending)
		logSamples := logTracker.Samples()
		if len(logSamples) != 1 {
			t.Fatalf("len(logSamples) = %d, want 1", len(logSamples))
		}
		wantLogChecksum := logPayloadChecksum(
			"projects/bench-project/logs/soak", "ins-cli-1", "svc-cli-offload",
			int64(plog.SeverityNumberInfo), "INFO", "", "", "",
			ts.UnixNano(), "str:"+sha256HexForTest(largePayload),
		)
		if logSamples[0].Checksum != wantLogChecksum {
			t.Fatalf("large log checksum = %q, want %q", logSamples[0].Checksum, wantLogChecksum)
		}

		// Verify large trace span attribute is admitted and checksummed via meta's digest offloader.
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc-cli-offload")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		traceID := pcommon.TraceID([16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 2, 3, 4, 5, 6, 7, 8})
		spanID := pcommon.SpanID([8]byte{8, 7, 6, 5, 4, 3, 2, 1})
		sp.SetTraceID(traceID)
		sp.SetSpanID(spanID)
		sp.SetName("large-genai-span")
		sp.SetKind(ptrace.SpanKindServer)
		sp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts))
		sp.SetEndTimestamp(pcommon.NewTimestampFromTime(ts.Add(25 * time.Millisecond)))
		sp.Attributes().PutStr("gen_ai.prompt", largePayload)

		// Without digestOff, the >256 KiB attribute would cause the span to be quarantined.
		noOffTracker := newReconcileSampleTrackerForSignal("traces", "", 4)
		noOffPending := prepareReconcileTraceSamples(noOffTracker, td, traceKeyRecordOptions{limits: limits})
		noOffTracker.CommitPending(noOffPending)
		if got := len(noOffTracker.Samples()); got != 0 {
			t.Fatalf("without digestOff, oversized trace samples = %d, want 0 (quarantined)", got)
		}

		traceTracker := newReconcileSampleTrackerForSignal("traces", "", 4)
		tracePending := prepareReconcileTraceSamples(traceTracker, td, traceKeyRecordOptions{
			limits:           limits,
			payloadOffloader: digestOff,
		})
		traceTracker.CommitPending(tracePending)
		traceSamples := traceTracker.Samples()
		if len(traceSamples) != 1 {
			t.Fatalf("len(traceSamples) = %d, want 1 (oversized trace span admitted via digest offloader)", len(traceSamples))
		}
		wantTraceChecksum := tracePayloadChecksum(
			traceIDToHex(traceID), spanIDToHex(spanID), "", "large-genai-span", "svc-cli-offload",
			int64(ptrace.SpanKindServer), 0, "",
			ts.UnixNano(), ts.Add(25*time.Millisecond).UnixNano(), int64(25*time.Millisecond),
		)
		if traceSamples[0].Checksum != wantTraceChecksum {
			t.Fatalf("large trace checksum = %q, want %q", traceSamples[0].Checksum, wantTraceChecksum)
		}
	})

	t.Run("live_yaml_env_offload_and_limits_resolved_into_meta", func(t *testing.T) {
		t.Setenv("SOAK_BUCKET", "env-resolved-soak-bucket")
		yamlWithEnv := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_value_bytes: 128
    offload:
      enabled: true
      bucket: "${SOAK_BUCKET}"
      prefix: "custom/pfx"
      min_bytes: 2048
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		cfg := RunnerConfig{
			ProjectID:          "bench-project",
			DatasetID:          "otel_bench",
			Location:           "US",
			CollectorAllowLive: true,
		}
		ep := collectorEndpointOverride{
			otlpAddr:    "127.0.0.1:4317",
			healthAddr:  "127.0.0.1:13133",
			storageRoot: t.TempDir(),
			useBQFake:   false,
		}
		_, meta, err := rewriteCollectorLoopbackConfig(yamlWithEnv, cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		if !meta.effectiveOffloadConfig.Enabled {
			t.Fatalf("meta.effectiveOffloadConfig.Enabled = false, want true")
		}
		if meta.effectiveOffloadConfig.Bucket != "env-resolved-soak-bucket" {
			t.Fatalf("meta.effectiveOffloadConfig.Bucket = %q, want %q", meta.effectiveOffloadConfig.Bucket, "env-resolved-soak-bucket")
		}
		if meta.effectiveOffloadConfig.Prefix != "custom/pfx" {
			t.Fatalf("meta.effectiveOffloadConfig.Prefix = %q, want %q", meta.effectiveOffloadConfig.Prefix, "custom/pfx")
		}
		if meta.effectiveOffloadConfig.MinBytes != 2048 {
			t.Fatalf("meta.effectiveOffloadConfig.MinBytes = %d, want 2048", meta.effectiveOffloadConfig.MinBytes)
		}
		if meta.effectiveLimits.MaxValueBytes != 128 {
			t.Fatalf("meta.effectiveLimits.MaxValueBytes = %d, want 128", meta.effectiveLimits.MaxValueBytes)
		}
		if newDigestOnlyPayloadOffloader(meta.effectiveOffloadConfig) == nil {
			t.Fatal("newDigestOnlyPayloadOffloader returned nil for YAML env-resolved offload config")
		}
	})

	t.Run("bqfake_mode_disables_effective_offload", func(t *testing.T) {
		cfg := RunnerConfig{
			ProjectID: "bench-project",
			DatasetID: "otel_bench",
			Location:  "US",
		}
		ep := collectorEndpointOverride{
			otlpAddr:    "127.0.0.1:4317",
			healthAddr:  "127.0.0.1:13133",
			storageRoot: t.TempDir(),
			useBQFake:   true,
			fakeGRPCURL: "127.0.0.1:50051",
			fakeRESTURL: "http://127.0.0.1:8080",
		}
		_, meta, err := rewriteCollectorLoopbackConfig(baseYAML, cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		if meta.effectiveOffloadConfig.Enabled {
			t.Fatalf("meta.effectiveOffloadConfig.Enabled = true in bqfake mode, want false")
		}
		if newDigestOnlyPayloadOffloader(meta.effectiveOffloadConfig) != nil {
			t.Fatal("newDigestOnlyPayloadOffloader returned non-nil in bqfake mode, want nil")
		}
	})
}

type fakeLogsOTLPClient struct {
	plogotlp.GRPCClient
	exportFn func(ctx context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error)
}

func (f fakeLogsOTLPClient) Export(ctx context.Context, req plogotlp.ExportRequest, _ ...grpc.CallOption) (plogotlp.ExportResponse, error) {
	return f.exportFn(ctx, req)
}

func TestCollectorWorkerPhaseRecordsFailureAfterDurationBoundaryAndChildExit(t *testing.T) {
	t.Parallel()

	makeBatch := func(n int) (collectorPreparedBatch, error) {
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for range n {
			lr := sl.LogRecords().AppendEmpty()
			lr.Body().SetStr("duration-boundary-test")
		}
		return collectorPreparedBatch{
			logsReq:     plogotlp.NewExportRequestFromLogs(ld),
			recordCount: int64(n),
		}, nil
	}

	t.Run("inflight_rpc_failure_after_duration_boundary_recorded", func(t *testing.T) {
		t.Parallel()
		const phaseDur = 40 * time.Millisecond
		var calls atomic.Int64
		wantErr := status.Error(codes.Internal, "injected post-deadline OTLP failure")
		logsCli := fakeLogsOTLPClient{
			exportFn: func(ctx context.Context, _ plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
				calls.Add(1)
				// Hold the RPC open past the phase deadline so phaseCtx expires while outer ctx stays live.
				timer := time.NewTimer(phaseDur + 40*time.Millisecond)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return plogotlp.NewExportResponse(), ctx.Err()
				case <-timer.C:
					return plogotlp.NewExportResponse(), wantErr
				}
			},
		}
		cfg := RunnerConfig{
			Workers:     1,
			BatchSize:   4,
			CallTimeout: 5 * time.Second,
		}
		var seq atomic.Uint64
		stats := runCollectorWorkerPhasePreparedWithOptions(
			t.Context(), cfg, "logs", phaseDur, 0,
			nil, 0, 0,
			makeBatch, nil, logsCli, nil, nil, &seq,
			nil, traceKeyRecordOptions{}, logKeyRecordOptions{}, metricKeyRecordOptions{},
			nil, nil, nil, "",
		)
		if calls.Load() != 1 {
			t.Fatalf("OTLP Export calls = %d, want 1", calls.Load())
		}
		if stats.batchesFailed < 1 {
			t.Fatalf("batchesFailed = %d, want >= 1 for in-flight RPC error after phase deadline", stats.batchesFailed)
		}
		if stats.firstErr == nil || !strings.Contains(stats.firstErr.Error(), "injected post-deadline OTLP failure") {
			t.Fatalf("firstErr = %v, want injected post-deadline OTLP failure", stats.firstErr)
		}
	})

	t.Run("unexpected_child_exit_records_failure_and_exits_worker", func(t *testing.T) {
		t.Parallel()
		childDoneCh := make(chan struct{})
		var (
			calls     atomic.Int64
			closeOnce sync.Once
			gotCtxMu  sync.Mutex
			gotCtxErr error
		)
		logsCli := fakeLogsOTLPClient{
			exportFn: func(ctx context.Context, _ plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
				calls.Add(1)
				// Simulate unexpected Collector crash mid-RPC: childDoneCh closes, which
				// cancels both phaseCtx and rpcParentCtx.
				closeOnce.Do(func() { close(childDoneCh) })
				waitTimer := time.NewTimer(2 * time.Second)
				defer waitTimer.Stop()
				select {
				case <-ctx.Done():
				case <-waitTimer.C:
				}
				gotCtxMu.Lock()
				gotCtxErr = ctx.Err()
				gotCtxMu.Unlock()
				return plogotlp.NewExportResponse(), status.Error(codes.Unavailable, "collector exited unexpectedly")
			},
		}
		cfg := RunnerConfig{
			Workers:     1,
			BatchSize:   4,
			CallTimeout: 5 * time.Second,
		}
		var seq atomic.Uint64
		start := time.Now()
		stats := runCollectorWorkerPhasePreparedWithOptions(
			t.Context(), cfg, "logs", 5*time.Second, 0,
			nil, 0, 0,
			makeBatch, nil, logsCli, nil, childDoneCh, &seq,
			nil, traceKeyRecordOptions{}, logKeyRecordOptions{}, metricKeyRecordOptions{},
			nil, nil, nil, "",
		)
		elapsed := time.Since(start)
		if elapsed >= time.Second {
			t.Fatalf("worker phase elapsed = %v, want prompt exit < 1s on unexpected child exit", elapsed)
		}
		gotCtxMu.Lock()
		ctxErr := gotCtxErr
		gotCtxMu.Unlock()
		if !errors.Is(ctxErr, context.Canceled) {
			t.Fatalf("export RPC ctx.Err() = %v, want context.Canceled", ctxErr)
		}
		if calls.Load() != 1 {
			t.Fatalf("OTLP Export calls = %d, want 1 (worker must exit on childDoneCh)", calls.Load())
		}
		if stats.batchesFailed != 1 {
			t.Fatalf("batchesFailed = %d, want 1 after unexpected child exit", stats.batchesFailed)
		}
		if stats.firstErr == nil || !strings.Contains(stats.firstErr.Error(), "collector exited unexpectedly") {
			t.Fatalf("firstErr = %v, want collector exited unexpectedly", stats.firstErr)
		}
	})
}

func TestMergeRollingRestartTelemetryUnresolvedResultsBranches(t *testing.T) {
	t.Parallel()

	t.Run("positive_pre_restart_leak_survives_zero_post_restart_scrape", func(t *testing.T) {
		a := TelemetrySnapshot{UnresolvedResults: int64Ptr(2)}
		b := TelemetrySnapshot{UnresolvedResults: int64Ptr(0)}
		got, unavail := mergeRollingRestartTelemetry(a, b, true, false, false)
		if unavail {
			t.Fatalf("unavail = true, want false")
		}
		if got.UnresolvedResults == nil || *got.UnresolvedResults != 2 {
			t.Fatalf("UnresolvedResults = %v, want 2", got.UnresolvedResults)
		}
	})

	t.Run("positive_pre_restart_leak_survives_nil_post_restart_scrape", func(t *testing.T) {
		a := TelemetrySnapshot{UnresolvedResults: int64Ptr(2)}
		b := TelemetrySnapshot{UnresolvedResults: nil}
		got, unavail := mergeRollingRestartTelemetry(a, b, true, false, false)
		if !unavail {
			t.Fatalf("unavail = false, want true when non-idle generation omits metric")
		}
		if got.UnresolvedResults == nil || *got.UnresolvedResults != 2 {
			t.Fatalf("UnresolvedResults = %v, want 2", got.UnresolvedResults)
		}
	})

	t.Run("zero_pre_restart_carries_forward_on_idle_final_restart", func(t *testing.T) {
		a := TelemetrySnapshot{UnresolvedResults: int64Ptr(0)}
		b := TelemetrySnapshot{UnresolvedResults: nil}
		got, unavail := mergeRollingRestartTelemetry(a, b, true, true, false)
		if unavail {
			t.Fatalf("unavail = true, want false for idle final restart")
		}
		if got.UnresolvedResults == nil || *got.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %v, want 0 for idle final restart", got.UnresolvedResults)
		}
	})

	t.Run("zero_pre_restart_with_missing_active_post_restart_scrape_stays_nil", func(t *testing.T) {
		a := TelemetrySnapshot{UnresolvedResults: int64Ptr(0)}
		b := TelemetrySnapshot{UnresolvedResults: nil, AcknowledgedRows: 10}
		got, unavail := mergeRollingRestartTelemetry(a, b, true, false, false)
		if !unavail {
			t.Fatalf("unavail = false, want true")
		}
		if got.UnresolvedResults != nil {
			t.Fatalf("UnresolvedResults = %d, want nil when active post-restart Collector omits metric", *got.UnresolvedResults)
		}
	})

	t.Run("single_restart_active_omit_then_zero_fails_closed_nil", func(t *testing.T) {
		// Gen 0 active & omits UnresolvedResults -> Restart #1 latches unavail=true.
		carried, unavail := mergeRollingRestartTelemetry(
			TelemetrySnapshot{}, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: nil},
			false, false, false,
		)
		if !unavail || carried.UnresolvedResults != nil {
			t.Fatalf("after Restart #1: unavail=%v unresolved=%v, want true/nil", unavail, carried.UnresolvedResults)
		}
		// Gen 1 active & reports 0 -> sticky unavail forces nil (never heals back to 0).
		final, finalUnavail := mergeRollingRestartTelemetry(
			carried, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			true, false, unavail,
		)
		if !finalUnavail || final.UnresolvedResults != nil {
			t.Fatalf("after Gen 1: unavail=%v unresolved=%v, want true/nil", finalUnavail, final.UnresolvedResults)
		}
	})

	t.Run("two_restarts_zero_then_active_omit_then_zero_fails_closed_nil", func(t *testing.T) {
		// Gen 0 reports 0.
		c1, u1 := mergeRollingRestartTelemetry(
			TelemetrySnapshot{}, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			false, false, false,
		)
		if u1 || c1.UnresolvedResults == nil || *c1.UnresolvedResults != 0 {
			t.Fatalf("step 1: u1=%v val=%v, want false/0", u1, c1.UnresolvedResults)
		}
		// Gen 1 active & omits UnresolvedResults -> latches unavail=true, drops 0 to nil.
		c2, u2 := mergeRollingRestartTelemetry(
			c1, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: nil},
			true, false, u1,
		)
		if !u2 || c2.UnresolvedResults != nil {
			t.Fatalf("step 2: u2=%v val=%v, want true/nil", u2, c2.UnresolvedResults)
		}
		// Gen 2 active & reports 0 -> sticky unavail keeps nil!
		c3, u3 := mergeRollingRestartTelemetry(
			c2, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			true, false, u2,
		)
		if !u3 || c3.UnresolvedResults != nil {
			t.Fatalf("step 3: u3=%v val=%v, want true/nil", u3, c3.UnresolvedResults)
		}
	})

	t.Run("two_restarts_positive_leak_never_masked_by_omit_or_zero", func(t *testing.T) {
		// omit -> 5 -> 0 must preserve 5.
		c1, u1 := mergeRollingRestartTelemetry(TelemetrySnapshot{}, TelemetrySnapshot{AcknowledgedRows: 4}, false, false, false)
		c2, u2 := mergeRollingRestartTelemetry(c1, TelemetrySnapshot{AcknowledgedRows: 4, UnresolvedResults: int64Ptr(5)}, true, false, u1)
		c3, u3 := mergeRollingRestartTelemetry(c2, TelemetrySnapshot{AcknowledgedRows: 4, UnresolvedResults: int64Ptr(0)}, true, false, u2)
		if !u3 || c3.UnresolvedResults == nil || *c3.UnresolvedResults != 5 {
			t.Fatalf("omit->5->0: u3=%v val=%v, want true/5", u3, c3.UnresolvedResults)
		}
		// 5 -> omit -> 0 must also preserve 5.
		d1, du1 := mergeRollingRestartTelemetry(TelemetrySnapshot{}, TelemetrySnapshot{AcknowledgedRows: 4, UnresolvedResults: int64Ptr(5)}, false, false, false)
		d2, du2 := mergeRollingRestartTelemetry(d1, TelemetrySnapshot{AcknowledgedRows: 4}, true, false, du1)
		d3, du3 := mergeRollingRestartTelemetry(d2, TelemetrySnapshot{AcknowledgedRows: 4, UnresolvedResults: int64Ptr(0)}, true, false, du2)
		if !du3 || d3.UnresolvedResults == nil || *d3.UnresolvedResults != 5 {
			t.Fatalf("5->omit->0: du3=%v val=%v, want true/5", du3, d3.UnresolvedResults)
		}
	})

	t.Run("gen0_genuinely_idle_before_first_restart_does_not_latch_unavail", func(t *testing.T) {
		c1, u1 := mergeRollingRestartTelemetry(TelemetrySnapshot{}, TelemetrySnapshot{}, false, true, false)
		if u1 || c1.UnresolvedResults != nil {
			t.Fatalf("gen0 idle: u1=%v val=%v, want false/nil", u1, c1.UnresolvedResults)
		}
		c2, u2 := mergeRollingRestartTelemetry(c1, TelemetrySnapshot{AcknowledgedRows: 4, UnresolvedResults: int64Ptr(0)}, true, false, u1)
		if u2 || c2.UnresolvedResults == nil || *c2.UnresolvedResults != 0 {
			t.Fatalf("gen0 idle -> gen1 0: u2=%v val=%v, want false/0", u2, c2.UnresolvedResults)
		}
	})

	t.Run("batch_buffered_no_exporter_dispatch", func(t *testing.T) {
		// Gen 0 active & reports 0 -> Gen 1 accepted OTLP batches buffered in
		// the batch processor with zero exporter dispatch (scrapeOK=true,
		// isCollectorGenerationIdle=true, UnresolvedResults=nil) -> Gen 2 active
		// & reports 0: must preserve 0 (never latch unavailable).
		c1, u1 := mergeRollingRestartTelemetry(
			TelemetrySnapshot{}, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			false, false, false,
		)
		bufGenIdle := isCollectorGenerationIdle(true, TelemetrySnapshot{}, 0, 0, collectorMetricsSample{})
		if !bufGenIdle {
			t.Fatal("expected valid scrape with zero exporter dispatch to be treated as exporter-idle")
		}
		c2, u2 := mergeRollingRestartTelemetry(c1, TelemetrySnapshot{}, true, bufGenIdle, u1)
		if u2 || c2.UnresolvedResults == nil || *c2.UnresolvedResults != 0 {
			t.Fatalf("after buffered Gen 1: u2=%v val=%v, want false/0", u2, c2.UnresolvedResults)
		}
		c3, u3 := mergeRollingRestartTelemetry(
			c2, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			true, false, u2,
		)
		if u3 || c3.UnresolvedResults == nil || *c3.UnresolvedResults != 0 {
			t.Fatalf("after Gen 2: u3=%v val=%v, want false/0", u3, c3.UnresolvedResults)
		}

		// Fail-closed invariant: when NO generation in the run ever exposes
		// unresolved_results (even if every generation had zero exporter dispatch),
		// final UnresolvedResults stays nil.
		n1, nu1 := mergeRollingRestartTelemetry(TelemetrySnapshot{}, TelemetrySnapshot{}, false, true, false)
		n2, nu2 := mergeRollingRestartTelemetry(n1, TelemetrySnapshot{}, true, true, nu1)
		if nu2 || n2.UnresolvedResults != nil {
			t.Fatalf("all-nil run: nu2=%v val=%v, want false/nil", nu2, n2.UnresolvedResults)
		}
	})

	t.Run("negative_underflow_survives_zero_and_nil_scrapes", func(t *testing.T) {
		a := TelemetrySnapshot{UnresolvedResults: int64Ptr(-2)}
		b := TelemetrySnapshot{UnresolvedResults: int64Ptr(0)}
		got, unavail := mergeRollingRestartTelemetry(a, b, true, false, false)
		if unavail {
			t.Fatalf("unavail = true, want false")
		}
		if got.UnresolvedResults == nil || *got.UnresolvedResults != -2 {
			t.Fatalf("(-2, 0): UnresolvedResults = %v, want -2", got.UnresolvedResults)
		}
		gotNil, unavailNil := mergeRollingRestartTelemetry(a, TelemetrySnapshot{AcknowledgedRows: 4}, true, false, false)
		if !unavailNil {
			t.Fatalf("(-2, nil): unavail = false, want true")
		}
		if gotNil.UnresolvedResults == nil || *gotNil.UnresolvedResults != -2 {
			t.Fatalf("(-2, nil): UnresolvedResults = %v, want -2", gotNil.UnresolvedResults)
		}
		gotPos, _ := mergeRollingRestartTelemetry(a, TelemetrySnapshot{UnresolvedResults: int64Ptr(3)}, true, false, false)
		if gotPos.UnresolvedResults == nil || *gotPos.UnresolvedResults != 3 {
			t.Fatalf("(-2, 3): UnresolvedResults = %v, want 3", gotPos.UnresolvedResults)
		}
	})

	t.Run("idle_intermediate_generation", func(t *testing.T) {
		// Gen 0 active 0 -> Gen 1 idle nil -> Gen 2 active 0 -> final 0.
		c1, u1 := mergeRollingRestartTelemetry(
			TelemetrySnapshot{}, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			false, false, false,
		)
		c2, u2 := mergeRollingRestartTelemetry(c1, TelemetrySnapshot{}, true, true, u1)
		if u2 || c2.UnresolvedResults == nil || *c2.UnresolvedResults != 0 {
			t.Fatalf("after idle Gen 1: u2=%v val=%v, want false/0", u2, c2.UnresolvedResults)
		}
		c3, u3 := mergeRollingRestartTelemetry(
			c2, TelemetrySnapshot{AcknowledgedRows: 8, UnresolvedResults: int64Ptr(0)},
			true, false, u2,
		)
		if u3 || c3.UnresolvedResults == nil || *c3.UnresolvedResults != 0 {
			t.Fatalf("after Gen 2: u3=%v val=%v, want false/0", u3, c3.UnresolvedResults)
		}
	})
}

func TestIsCollectorGenerationIdlePredicate(t *testing.T) {
	t.Parallel()

	if !isCollectorGenerationIdle(true, TelemetrySnapshot{}, 0, 0, collectorMetricsSample{}) {
		t.Fatal("expected completely idle generation with valid scrape to return true")
	}
	if hasCollectorExporterActivity(collectorMetricsSample{}) {
		t.Fatal("expected empty collectorMetricsSample to have no exporter activity")
	}
	for _, sample := range []collectorMetricsSample{
		{QueueSize: 1},
		{InflightRequests: 1},
		{SendFailed: 1},
		{EnqueueFailed: 1},
		{Telemetry: TelemetrySnapshot{BackpressureEvents: map[string]int64{"throttle": 1}}},
		{Telemetry: TelemetrySnapshot{BackpressureLevel: 0.5}},
		{Telemetry: TelemetrySnapshot{AppendWaitCount: 1}},
		{Telemetry: TelemetrySnapshot{RedactedValuesTotal: 1}},
		{Telemetry: TelemetrySnapshot{OffloadedPayloads: 1}},
		{Telemetry: TelemetrySnapshot{OffloadedBytes: 64}},
		{Telemetry: TelemetrySnapshot{OffloadDedupHits: 1}},
	} {
		if !hasCollectorExporterActivity(sample) {
			t.Fatalf("hasCollectorExporterActivity(%+v) = false, want true", sample)
		}
	}
	nonIdleCases := []struct {
		name          string
		scrapeOK      bool
		telem         TelemetrySnapshot
		sendFailed    int64
		enqueueFailed int64
		sample        collectorMetricsSample
	}{
		{name: "failed_scrape", scrapeOK: false},
		{name: "acknowledged_rows", scrapeOK: true, telem: TelemetrySnapshot{AcknowledgedRows: 1}},
		{name: "rejected_rows", scrapeOK: true, telem: TelemetrySnapshot{RejectedRows: 1}},
		{name: "quarantined_rows", scrapeOK: true, telem: TelemetrySnapshot{QuarantinedRows: 1}},
		{name: "replayed_rows", scrapeOK: true, telem: TelemetrySnapshot{ReplayedRows: 1}},
		{name: "retries", scrapeOK: true, telem: TelemetrySnapshot{Retries: 1}},
		{name: "append_bytes", scrapeOK: true, telem: TelemetrySnapshot{AppendBytesTotal: 128}},
		{name: "send_failed", scrapeOK: true, sendFailed: 1},
		{name: "enqueue_failed", scrapeOK: true, enqueueFailed: 1},
		{name: "queue_size", scrapeOK: true, sample: collectorMetricsSample{QueueSize: 1}},
		{name: "inflight_requests", scrapeOK: true, sample: collectorMetricsSample{InflightRequests: 1}},
		{name: "backpressure_events", scrapeOK: true, telem: TelemetrySnapshot{BackpressureEvents: map[string]int64{"throttle": 1}}},
		{name: "backpressure_level", scrapeOK: true, telem: TelemetrySnapshot{BackpressureLevel: 0.25}},
		{name: "append_wait_count", scrapeOK: true, telem: TelemetrySnapshot{AppendWaitCount: 1}},
		{name: "redacted_values_total", scrapeOK: true, telem: TelemetrySnapshot{RedactedValuesTotal: 1}},
		{name: "redacted_by_match_type", scrapeOK: true, telem: TelemetrySnapshot{RedactedByMatchType: map[string]int64{"api_key": 1}}},
		{name: "offloaded_payloads", scrapeOK: true, telem: TelemetrySnapshot{OffloadedPayloads: 1}},
		{name: "offloaded_bytes", scrapeOK: true, telem: TelemetrySnapshot{OffloadedBytes: 256}},
		{name: "offload_dedup_hits", scrapeOK: true, telem: TelemetrySnapshot{OffloadDedupHits: 1}},
	}
	for _, tc := range nonIdleCases {
		t.Run(tc.name, func(t *testing.T) {
			if isCollectorGenerationIdle(tc.scrapeOK, tc.telem, tc.sendFailed, tc.enqueueFailed, tc.sample) {
				t.Fatalf("isCollectorGenerationIdle(%s) = true, want false", tc.name)
			}
			// Verify non-idle generation omitting UnresolvedResults fails closed to nil.
			got, unavail := mergeRollingRestartTelemetry(
				TelemetrySnapshot{UnresolvedResults: int64Ptr(0)},
				tc.telem,
				true,
				false,
				false,
			)
			if !unavail || got.UnresolvedResults != nil {
				t.Fatalf("non-idle %s omitting metric: unavail=%v unresolved=%v, want true/nil", tc.name, unavail, got.UnresolvedResults)
			}
		})
	}
}

func TestCollectorRuntimeHandlePerPIDAccountingGuards(t *testing.T) {
	t.Parallel()

	t.Run("positive_carried_delta_not_masked_by_negative_current_pid_delta", func(t *testing.T) {
		h := &collectorRuntimeHandle{
			carriedFDDelta:        6,
			fdBefore:              30,
			fdBeforeOK:            true,
			carriedGoroutineDelta: 8,
			goroutinesBefore:      50,
			goroutinesBeforeOK:    true,
		}
		if d, ok := h.ComputeFDDelta(20, true); !ok || d != 6 {
			t.Fatalf("ComputeFDDelta(20) = (%d, %v), want (6, true)", d, ok)
		}
		if d, ok := h.ComputeGoroutineDelta(35, true); !ok || d != 8 {
			t.Fatalf("ComputeGoroutineDelta(35) = (%d, %v), want (8, true)", d, ok)
		}
	})

	t.Run("unavailable_latches_force_fail_closed_even_when_current_probe_succeeds", func(t *testing.T) {
		h := &collectorRuntimeHandle{
			fdBefore:              20,
			fdBeforeOK:            true,
			fdUnavailable:         true,
			goroutinesBefore:      40,
			goroutinesBeforeOK:    true,
			goroutinesUnavailable: true,
		}
		if d, ok := h.ComputeFDDelta(20, true); ok {
			t.Fatalf("ComputeFDDelta with fdUnavailable=true returned (%d, true), want (0, false)", d)
		}
		if d, ok := h.ComputeGoroutineDelta(40, true); ok {
			t.Fatalf("ComputeGoroutineDelta with goroutinesUnavailable=true returned (%d, true), want (0, false)", d)
		}
	})

	t.Run("zero_carried_delta_preserves_negative_current_pid_delta", func(t *testing.T) {
		h := &collectorRuntimeHandle{
			fdBefore:           30,
			fdBeforeOK:         true,
			goroutinesBefore:   50,
			goroutinesBeforeOK: true,
		}
		if d, ok := h.ComputeFDDelta(24, true); !ok || d != -6 {
			t.Fatalf("ComputeFDDelta(24) = (%d, %v), want (-6, true)", d, ok)
		}
		if d, ok := h.ComputeGoroutineDelta(45, true); !ok || d != -5 {
			t.Fatalf("ComputeGoroutineDelta(45) = (%d, %v), want (-5, true)", d, ok)
		}
	})
}

// isGoraceSep reports whether b is one of the six ASCII delimiters recognized
// by Go's ThreadSanitizer FlagParser::is_space.
func isGoraceSep(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ',', ':':
		return true
	default:
		return false
	}
}

const fakeCollectorRecordGoRaceEnv = "GO_WANT_FAKE_COLLECTOR_RECORD_GORACE_FILE"

func init() {
	if os.Getenv("GO_WANT_FAKE_COLLECTOR") == "" {
		return
	}
	recordPath := strings.TrimSpace(os.Getenv(fakeCollectorRecordGoRaceEnv))
	if recordPath == "" {
		return
	}
	f, err := os.OpenFile(recordPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "open fake collector GORACE record file: %v\n", err)
		os.Exit(2)
	}
	_, wErr := fmt.Fprintf(f, "%s\n", strconv.Quote(os.Getenv("GORACE")))
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_, _ = fmt.Fprintf(os.Stderr, "write fake collector GORACE record file: write=%v close=%v\n", wErr, cErr)
		os.Exit(2)
	}
}

// enableFakeCollectorFastRaceExit sets GORACE with atexit_sleep_ms=0 so
// short-lived fake-collector subprocesses avoid the race runtime's default 1s
// exit sleep, and returns a verifier asserting that at least minChildren
// spawned fake-collector children actually received that GORACE value.
func enableFakeCollectorFastRaceExit(t *testing.T) func(minChildren int) {
	t.Helper()
	wantGoRace := goRaceWithAtexitSleepZero(os.Getenv("GORACE"))
	t.Setenv("GORACE", wantGoRace)
	recordFile := filepath.Join(t.TempDir(), "fake_collector_gorace.log")
	t.Setenv(fakeCollectorRecordGoRaceEnv, recordFile)
	return func(minChildren int) {
		t.Helper()
		assertRecordedFakeCollectorGoRace(t, recordFile, wantGoRace, minChildren)
	}
}

func decodeRecordedFakeCollectorGoRace(raw []byte) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	content = strings.TrimSuffix(content, "\n")
	rawLines := strings.Split(content, "\n")
	entries := make([]string, len(rawLines))
	for i, rawLine := range rawLines {
		val, err := strconv.Unquote(rawLine)
		if err != nil {
			return nil, fmt.Errorf("malformed recorded fake-collector GORACE line #%d (%q): %w", i+1, rawLine, err)
		}
		entries[i] = val
	}
	return entries, nil
}

func assertRecordedFakeCollectorGoRace(t *testing.T, recordFile, wantGoRace string, minChildren int) {
	t.Helper()
	if minChildren < 1 {
		t.Fatalf("minChildren = %d, want >= 1", minChildren)
	}
	raw, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatalf("read recorded fake-collector GORACE file %q: %v", recordFile, err)
	}
	entries, err := decodeRecordedFakeCollectorGoRace(raw)
	if err != nil {
		t.Fatalf("decode recorded fake-collector GORACE file %q: %v", recordFile, err)
	}
	if len(entries) < minChildren {
		t.Fatalf("recorded fake-collector GORACE entries = %d, want >= %d (entries=%q)", len(entries), minChildren, entries)
	}
	for i, got := range entries {
		if got != wantGoRace {
			t.Fatalf("fake collector child #%d received GORACE=%q, want %q", i+1, got, wantGoRace)
		}
		if !strings.HasSuffix(got, "atexit_sleep_ms=0") {
			t.Fatalf("fake collector child #%d GORACE=%q missing trailing atexit_sleep_ms=0", i+1, got)
		}
	}
}

// goRaceWithAtexitSleepZero returns a GORACE value that preserves existing
// options across TSAN separators (whitespace, commas, colons) and quoted values
// while replacing any prior atexit_sleep_ms setting with atexit_sleep_ms=0 so
// short-lived fake-collector subprocesses do not incur the race runtime's
// default 1s exit sleep on every restart.
func goRaceWithAtexitSleepZero(existing string) string {
	var tokens []string
	for i := 0; i < len(existing); {
		for i < len(existing) && isGoraceSep(existing[i]) {
			i++
		}
		if i >= len(existing) {
			break
		}
		tokStart := i
		for i < len(existing) && existing[i] != '=' && !isGoraceSep(existing[i]) {
			i++
		}
		key := existing[tokStart:i]
		hasEq := i < len(existing) && existing[i] == '='
		unclosedQuote := false
		if hasEq {
			i++ // consume '='
			if i < len(existing) && (existing[i] == '\'' || existing[i] == '"') {
				q := existing[i]
				i++
				for i < len(existing) && existing[i] != q {
					i++
				}
				if i < len(existing) {
					i++ // consume closing quote; TSAN ends the token here
				} else {
					unclosedQuote = true
				}
			} else {
				for i < len(existing) && !isGoraceSep(existing[i]) {
					i++
				}
			}
		}
		if hasEq && !unclosedQuote && key == "atexit_sleep_ms" {
			continue
		}
		tokens = append(tokens, existing[tokStart:i])
	}
	tokens = append(tokens, "atexit_sleep_ms=0")
	return strings.Join(tokens, " ")
}

// formatGenRunway formats per-generation traffic runway durations in ascending
// generation order with millisecond rounding for deterministic retry logs.
func formatGenRunway(genRunway map[int]time.Duration) string {
	if len(genRunway) == 0 {
		return "map[]"
	}
	var b strings.Builder
	b.WriteString("map[")
	for i, g := range slices.Sorted(maps.Keys(genRunway)) {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d:%s", g, genRunway[g].Round(time.Millisecond))
	}
	b.WriteByte(']')
	return b.String()
}

func TestGoRaceWithAtexitSleepZero(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		existing      string
		want          string
		unclosedQuote bool
	}{
		{
			name:     "empty",
			existing: "",
			want:     "atexit_sleep_ms=0",
		},
		{
			name:     "separators_only",
			existing: " \t\n\r,: ",
			want:     "atexit_sleep_ms=0",
		},
		{
			name:     "single_unrelated_flag",
			existing: "halt_on_error=1",
			want:     "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:     "multiple_unrelated_flags",
			existing: "halt_on_error=1 log_path=/tmp/race.log history_size=2",
			want:     "halt_on_error=1 log_path=/tmp/race.log history_size=2 atexit_sleep_ms=0",
		},
		{
			name:     "replaces_existing_atexit_sleep_ms",
			existing: "halt_on_error=1 atexit_sleep_ms=1000 log_path=/tmp/race.log",
			want:     "halt_on_error=1 log_path=/tmp/race.log atexit_sleep_ms=0",
		},
		{
			name:     "repeated_and_whitespace_padded",
			existing: "  atexit_sleep_ms=500\t history_size=2  atexit_sleep_ms=1000  ",
			want:     "history_size=2 atexit_sleep_ms=0",
		},
		{
			name:     "already_zero",
			existing: "atexit_sleep_ms=0",
			want:     "atexit_sleep_ms=0",
		},
		{
			name:     "preserves_similar_prefix_flag",
			existing: "my_atexit_sleep_ms=1 atexit_sleep_ms=",
			want:     "my_atexit_sleep_ms=1 atexit_sleep_ms=0",
		},
		{
			name:     "colon_delimited_leading_atexit",
			existing: "atexit_sleep_ms=500:halt_on_error=1:log_path=/tmp/race.log",
			want:     "halt_on_error=1 log_path=/tmp/race.log atexit_sleep_ms=0",
		},
		{
			name:     "colon_delimited_trailing_atexit",
			existing: "halt_on_error=1:atexit_sleep_ms=1000",
			want:     "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:     "comma_delimited_leading_atexit",
			existing: "atexit_sleep_ms=500,halt_on_error=1",
			want:     "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:     "comma_delimited_trailing_atexit",
			existing: "halt_on_error=1,atexit_sleep_ms=1000",
			want:     "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:     "quoted_double_spaces_and_embedded_atexit",
			existing: `log_path='/tmp/a  b/race.log' strip_path_prefix="/tmp/x atexit_sleep_ms=1/"`,
			want:     `log_path='/tmp/a  b/race.log' strip_path_prefix="/tmp/x atexit_sleep_ms=1/" atexit_sleep_ms=0`,
		},
		{
			name:     "single_quoted_embedded_atexit_and_separators",
			existing: "strip_path_prefix='/tmp/dir:a,b atexit_sleep_ms=1/'",
			want:     "strip_path_prefix='/tmp/dir:a,b atexit_sleep_ms=1/' atexit_sleep_ms=0",
		},
		{
			name:     "quoted_atexit_single_and_double_stripped",
			existing: `atexit_sleep_ms='1000 ' halt_on_error=1 atexit_sleep_ms="1000"`,
			want:     "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:     "quoted_atexit_immediately_followed_by_next_flag",
			existing: "atexit_sleep_ms='500'halt_on_error=1",
			want:     "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:     "mid_value_quote_treated_as_literal",
			existing: "log_path=/tmp/a'b atexit_sleep_ms=500",
			want:     "log_path=/tmp/a'b atexit_sleep_ms=0",
		},
		{
			name:     "non_ascii_whitespace_preserved_as_single_token",
			existing: "log_path=/tmp/a\u00a0b/race.log",
			want:     "log_path=/tmp/a\u00a0b/race.log atexit_sleep_ms=0",
		},
		{
			name:     "bare_malformed_atexit_without_equals_preserved",
			existing: "atexit_sleep_ms",
			want:     "atexit_sleep_ms atexit_sleep_ms=0",
		},
		{
			name:          "unclosed_single_quote_non_atexit_fail_closed",
			existing:      "strip_path_prefix='/tmp/unterminated",
			want:          "strip_path_prefix='/tmp/unterminated atexit_sleep_ms=0",
			unclosedQuote: true,
		},
		{
			name:          "unclosed_single_quote_atexit_fail_closed",
			existing:      "atexit_sleep_ms='1000",
			want:          "atexit_sleep_ms='1000 atexit_sleep_ms=0",
			unclosedQuote: true,
		},
		{
			name:          "unclosed_double_quote_atexit_fail_closed",
			existing:      `atexit_sleep_ms="1000`,
			want:          `atexit_sleep_ms="1000 atexit_sleep_ms=0`,
			unclosedQuote: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := goRaceWithAtexitSleepZero(tc.existing)
			if got != tc.want {
				t.Fatalf("goRaceWithAtexitSleepZero(%q) = %q, want %q", tc.existing, got, tc.want)
			}
			if !tc.unclosedQuote {
				if second := goRaceWithAtexitSleepZero(got); second != got {
					t.Fatalf("goRaceWithAtexitSleepZero not idempotent on %q: first=%q second=%q", tc.existing, got, second)
				}
			}
		})
	}
}

func TestEnableFakeCollectorFastRaceExitPropagatesToChild(t *testing.T) {
	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		ambient     string
		wantLiteral string
	}{
		{
			name:        "empty_ambient",
			ambient:     "",
			wantLiteral: "atexit_sleep_ms=0",
		},
		{
			name:        "replaces_ambient_atexit_sleep_ms",
			ambient:     "halt_on_error=1 atexit_sleep_ms=1000",
			wantLiteral: "halt_on_error=1 atexit_sleep_ms=0",
		},
		{
			name:        "quoted_newline_log_path",
			ambient:     "log_path=\"a\nb\" atexit_sleep_ms=1000",
			wantLiteral: "log_path=\"a\nb\" atexit_sleep_ms=0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GORACE", tc.ambient)
			verifyGoRace := enableFakeCollectorFastRaceExit(t)
			t.Setenv("GO_WANT_FAKE_COLLECTOR", "exit_immediately_code3")

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binPath)
			cmd.Env = buildCollectorEnv(0)
			runErr := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 3 {
				t.Fatalf("fake collector exit_immediately_code3 err = %v, want exit code 3", runErr)
			}

			verifyGoRace(1)

			// Assert the recorded child GORACE directly against the literal
			// expected option string rather than only the helper's computed value.
			recordFile := os.Getenv(fakeCollectorRecordGoRaceEnv)
			raw, readErr := os.ReadFile(recordFile)
			if readErr != nil {
				t.Fatalf("read recorded GORACE file %q: %v", recordFile, readErr)
			}
			entries, decErr := decodeRecordedFakeCollectorGoRace(raw)
			if decErr != nil {
				t.Fatalf("decode recorded GORACE file %q: %v", recordFile, decErr)
			}
			if len(entries) != 1 || entries[0] != tc.wantLiteral {
				t.Fatalf("recorded child GORACE entries = %q, want [%q]", entries, tc.wantLiteral)
			}
		})
	}

	t.Run("decode_rejects_malformed_record_lines", func(t *testing.T) {
		for _, badRaw := range [][]byte{
			[]byte("atexit_sleep_ms=0\n"),
			[]byte("\"unterminated\n"),
			[]byte("\n"),
		} {
			if got, decErr := decodeRecordedFakeCollectorGoRace(badRaw); decErr == nil {
				t.Fatalf("decodeRecordedFakeCollectorGoRace(%q) = (%q, nil), want error", badRaw, got)
			}
		}
	})
}

func TestFormatGenRunway(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input map[int]time.Duration
		want  string
	}{
		{
			name:  "nil_map",
			input: nil,
			want:  "map[]",
		},
		{
			name:  "empty_map",
			input: map[int]time.Duration{},
			want:  "map[]",
		},
		{
			name:  "single_generation",
			input: map[int]time.Duration{0: 1250400 * time.Microsecond},
			want:  "map[0:1.25s]",
		},
		{
			name: "sorted_multi_generation_with_rounding",
			input: map[int]time.Duration{
				2: 345600 * time.Microsecond,
				0: 1200400 * time.Microsecond,
				1: 0,
			},
			want: "map[0:1.2s 1:0s 2:346ms]",
		},
		{
			name: "sub_millisecond_rounding",
			input: map[int]time.Duration{
				2: 500 * time.Microsecond,
				1: 499 * time.Microsecond,
			},
			want: "map[1:0s 2:1ms]",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := formatGenRunway(tc.input); got != tc.want {
				t.Fatalf("formatGenRunway(%v) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestCollectorRollingRestartPerPIDFDGoroutineAndUnresolvedAccounting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM graceful shutdown")
	}

	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	var (
		observedRestartMu  sync.Mutex
		observedRestartDur time.Duration
	)
	recordObservedRestartDur := func(d time.Duration) {
		if d <= 0 {
			return
		}
		observedRestartMu.Lock()
		if d > observedRestartDur {
			observedRestartDur = d
		}
		observedRestartMu.Unlock()
	}
	getObservedRestartDur := func() time.Duration {
		observedRestartMu.Lock()
		defer observedRestartMu.Unlock()
		return observedRestartDur
	}

	type restartCaseOpts struct {
		minRestarts        int
		requiredActiveGens []int
	}

	runRestartAttempt := func(
		t *testing.T,
		fdByGen [][2]int,
		goroutinesSpec string,
		unresolvedSpec string,
		targetRate int,
		duration time.Duration,
		faultSchedule string,
	) (SignalResult, time.Duration, map[int]int, map[int]time.Duration, error, error) {
		t.Helper()
		// Disable the race runtime's default 1s atexit sleep in short-lived
		// fake-collector children so -race restarts reflect real restart
		// latency rather than inflated ~1s exit sleeps, and pin child GORACE reception.
		verifyGoRace := enableFakeCollectorFastRaceExit(t)
		t.Setenv("GO_WANT_FAKE_COLLECTOR", "normal")
		genFile := filepath.Join(t.TempDir(), "gen.txt")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_GENERATION_FILE", genFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_GOROUTINES_BY_GEN", goroutinesSpec)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_UNRESOLVED_BY_GEN", unresolvedSpec)

		queueDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "collector-restart-probes.yaml")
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

		var (
			probeMu        sync.Mutex
			pidToGen       = make(map[int]int)
			pidCallCnt     = make(map[int]int)
			nextGen        int
			activeGen      = -1
			inRestart      bool
			restartStartAt time.Time
			maxRestartDur  time.Duration
			hooksInGen     = make(map[int]int)
			genStart       = make(map[int]time.Time)
			genEnd         = make(map[int]time.Time)
			rssTick        atomic.Int64
			baseTime       = time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
		)
		probes := collectorProcessSampler{
			now: func() time.Time {
				return baseTime.Add(time.Duration(rssTick.Load()) * 10 * time.Minute)
			},
			readMemMB: func(int) (float64, float64, bool) {
				rssTick.Add(1)
				return 128.0, 128.0, true
			},
			readFDs: func(pid int) (int, bool) {
				probeMu.Lock()
				defer probeMu.Unlock()
				gen, ok := pidToGen[pid]
				if !ok {
					gen = nextGen
					nextGen++
					pidToGen[pid] = gen
				}
				callIdx := pidCallCnt[pid]
				pidCallCnt[pid] = callIdx + 1
				if callIdx == 0 {
					if gen > 0 && !restartStartAt.IsZero() {
						if d := time.Since(restartStartAt); d > maxRestartDur {
							maxRestartDur = d
						}
						restartStartAt = time.Time{}
					}
					activeGen = gen
					inRestart = false
					genStart[gen] = time.Now()
				} else if callIdx == 1 && gen == activeGen {
					inRestart = true
					restartStartAt = time.Now()
					genEnd[gen] = restartStartAt
				}
				specIdx := min(gen, len(fdByGen)-1)
				val := fdByGen[specIdx][1]
				if callIdx == 0 {
					val = fdByGen[specIdx][0]
				}
				if val < 0 {
					return 0, false
				}
				return val, true
			},
		}

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    binPath,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			TargetRate:      targetRate,
			Duration:        duration,
			CallTimeout:     10 * time.Second,
			FaultSchedule:   faultSchedule,
			ReconcileBQ:     true,
			workerHook: func(int, int) {
				probeMu.Lock()
				if !inRestart && activeGen >= 0 {
					hooksInGen[activeGen]++
				}
				probeMu.Unlock()
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}
		ctxTimeout := max(30*time.Second, duration+25*time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), ctxTimeout)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithProbes(ctx, cfg, "logs", nil, probes)
		minChildren := 1
		if res.FaultScheduleSummary != nil && res.FaultScheduleSummary.RestartsCompleted > 0 {
			minChildren = 1 + int(res.FaultScheduleSummary.RestartsCompleted)
		}
		if hardErr == nil {
			verifyGoRace(minChildren)
		}

		probeMu.Lock()
		measuredRestart := maxRestartDur
		genHooks := make(map[int]int, len(hooksInGen))
		maps.Copy(genHooks, hooksInGen)
		// Time each started generation had for traffic: from its first probe to
		// its last, but not past the end of the load phase.
		genRunway := make(map[int]time.Duration, len(genStart))
		if start0, ok := genStart[0]; ok {
			phaseEnd := start0.Add(duration)
			for g, start := range genStart {
				end := phaseEnd
				if e, ok := genEnd[g]; ok && e.Before(end) {
					end = e
				}
				genRunway[g] = max(time.Duration(0), end.Sub(start))
			}
		}
		probeMu.Unlock()
		recordObservedRestartDur(measuredRestart)
		return res, measuredRestart, genHooks, genRunway, softErr, hardErr
	}

	runRestartCase := func(
		t *testing.T,
		fdByGen [][2]int,
		goroutinesSpec string,
		unresolvedSpec string,
		targetRate int,
		duration time.Duration,
		faultSchedule string,
	) (SignalResult, error) {
		t.Helper()
		res, _, _, _, softErr, hardErr := runRestartAttempt(t, fdByGen, goroutinesSpec, unresolvedSpec, targetRate, duration, faultSchedule)
		if hardErr == nil && (softErr != nil || res.BatchesFailed != 0) {
			t.Fatalf("unexpected collector export failure (batches_failed=%d soft_err=%v)", res.BatchesFailed, softErr)
		}
		return res, hardErr
	}

	// runAdaptiveRestartCase sizes the restart interval and total phase
	// duration from live subprocess restart latency so every required Collector
	// generation completes at least one OTLP batch before its pre-restart or
	// final scrape even under severe 1-CPU race-detector contention. With
	// Workers=1, observing >= 2 workerHook invocations between a generation's
	// startup probe and its pre-restart/final probe (with BatchesFailed == 0)
	// proves at least one batch succeeded on that generation. Retries occur
	// only when a real restart ran (measuredRestart > 0), no export or hard
	// error occurred, and wall-clock contention starved a required generation's
	// traffic or restart count precondition -- never on metric/accounting
	// assertion failures. Any failed batch, a restart count that differs from
	// the probes, a required generation that had a full second for traffic but
	// sent none, or a missing restart when restarts ran fast (<500ms) fails the
	// test immediately; if none of the three attempts meets the traffic and
	// restart-count preconditions, the test fails once attempts are exhausted.
	runAdaptiveRestartCase := func(
		t *testing.T,
		fdByGen [][2]int,
		goroutinesSpec string,
		unresolvedSpec string,
		targetRate int,
		baseInterval time.Duration,
		baseTail time.Duration,
		opts restartCaseOpts,
	) (SignalResult, error) {
		t.Helper()
		needsPostRestartTraffic := false
		for _, g := range opts.requiredActiveGens {
			if g > 0 {
				needsPostRestartTraffic = true
				break
			}
		}
		computeWindow := func(restartEst time.Duration, attempt int) (time.Duration, time.Duration) {
			interval := baseInterval
			tail := baseTail
			if needsPostRestartTraffic || opts.minRestarts >= 2 {
				// Leave >= 1400ms of generation traffic runway past the restart
				// duration so Restart #(k+1) never fires immediately back-to-back.
				scaledRestart := restartEst
				if attempt > 0 {
					scaledRestart = restartEst*time.Duration(2+attempt)/2 + time.Duration(attempt)*500*time.Millisecond
				}
				if scaledRestart > 0 {
					interval = max(interval, scaledRestart+1400*time.Millisecond)
					tail = max(tail, scaledRestart+1000*time.Millisecond)
				}
				// Keep total duration strictly below (minRestarts+1)*interval so
				// extra trailing restarts do not starve the final generation.
				if maxTail := interval - 250*time.Millisecond; maxTail > 0 && tail > maxTail {
					tail = maxTail
				}
			} else if attempt > 0 {
				interval = max(interval<<attempt, time.Duration(attempt)*600*time.Millisecond)
			}
			duration := time.Duration(opts.minRestarts)*interval + tail
			return interval, duration
		}

		const maxAttempts = 3
		restartEst := getObservedRestartDur()
		initialEstZero := restartEst == 0
		var (
			res     SignalResult
			softErr error
			hardErr error
		)
		for attempt := range maxAttempts {
			interval, duration := computeWindow(restartEst, attempt)
			sched := fmt.Sprintf("collector_restart@%dms", interval.Milliseconds())
			var (
				measuredRestart time.Duration
				genHooks        map[int]int
				genRunway       map[int]time.Duration
			)
			res, measuredRestart, genHooks, genRunway, softErr, hardErr = runRestartAttempt(
				t, fdByGen, goroutinesSpec, unresolvedSpec, targetRate, duration, sched,
			)
			if hardErr != nil {
				return res, hardErr
			}
			if softErr != nil || res.BatchesFailed != 0 {
				t.Fatalf("unexpected collector export failure (batches_failed=%d soft_err=%v)", res.BatchesFailed, softErr)
			}
			seen := len(genRunway) - 1
			if res.FaultScheduleSummary == nil || seen < 0 || res.FaultScheduleSummary.RestartsCompleted != int64(seen) {
				t.Fatalf("restart count does not match the %d restarts seen by the probes, summary = %+v", seen, res.FaultScheduleSummary)
			}
			restartsOK := res.FaultScheduleSummary.RestartsCompleted >= int64(opts.minRestarts)
			gensActiveOK := true
			for _, g := range opts.requiredActiveGens {
				if genHooks[g] >= 2 {
					continue
				}
				gensActiveOK = false
				if genRunway[g] >= time.Second {
					t.Fatalf("Collector generation %d got no completed batch in %s (measured_restart=%s gen_hooks=%v)",
						g, genRunway[g].Round(time.Millisecond), measuredRestart.Round(time.Millisecond), genHooks)
				}
			}
			if restartsOK && gensActiveOK {
				return res, nil
			}
			// Do not mask broken restart scheduling if no restart executed at all.
			if measuredRestart <= 0 {
				return res, nil
			}
			// A fast restart shows that the CPU was not starved, so a missing
			// restart is a scheduling fault and not a timing problem.
			if !restartsOK && measuredRestart < 500*time.Millisecond {
				t.Fatalf("only %d of %d restarts ran although a restart took %s, summary = %+v",
					seen, opts.minRestarts, measuredRestart.Round(time.Millisecond), res.FaultScheduleSummary)
			}
			reason := "CPU-contention starvation"
			if attempt == 0 && initialEstZero {
				reason = "initial restart-latency calibration"
			}
			if measuredRestart > restartEst {
				restartEst = measuredRestart
			}
			if attempt+1 < maxAttempts {
				t.Logf(
					"retrying rolling-restart timing window after %s (attempt=%d/%d interval=%s duration=%s measured_restart=%s restarts_ok=%v gen_hooks=%v gen_runway=%s)",
					reason, attempt+1, maxAttempts, interval, duration, measuredRestart.Round(time.Millisecond), restartsOK, genHooks, formatGenRunway(genRunway),
				)
			}
		}
		t.Fatalf("no attempt gave every required Collector generation traffic, summary = %+v", res.FaultScheduleSummary)
		return res, hardErr
	}

	fmtIntPtr := func(p *int) string {
		if p == nil {
			return "<nil>"
		}
		return fmt.Sprintf("%d", *p)
	}
	fmtInt64Ptr := func(p *int64) string {
		if p == nil {
			return "<nil>"
		}
		return fmt.Sprintf("%d", *p)
	}

	t.Run("healthy_pid_shift_reports_zero_fd_and_goroutine_deltas", func(t *testing.T) {
		res, err := runRestartCase(
			t,
			[][2]int{{20, 20}, {35, 35}},
			"40:40,75:75",
			"0,0",
			40,
			1500*time.Millisecond,
			"collector_restart@220ms",
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 {
			t.Fatalf("expected collector_restart to fire, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta != 0 {
			t.Fatalf("Memory.FDDelta = %s, want 0 across healthy PID baseline shift (20->20, 35->35)", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta != 0 {
			t.Fatalf("Memory.GoroutineDelta = %s, want 0 across healthy PID baseline shift (40->40, 75->75)", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		if res.Telemetry.UnresolvedResults == nil || *res.Telemetry.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %s, want 0", fmtInt64Ptr(res.Telemetry.UnresolvedResults))
		}
	})

	t.Run("pre_restart_fd_goroutine_and_unresolved_leaks_preserved_across_healthy_replacement", func(t *testing.T) {
		res, err := runAdaptiveRestartCase(
			t,
			[][2]int{{20, 30}, {18, 18}},
			"40:50,25:25",
			"2,0",
			40,
			220*time.Millisecond,
			1280*time.Millisecond,
			restartCaseOpts{minRestarts: 1, requiredActiveGens: []int{0}},
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 {
			t.Fatalf("expected collector_restart to fire, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta != 10 {
			t.Fatalf("Memory.FDDelta = %s, want +10 (pre-restart PID 1 leak must not be masked by lower PID 2 count)", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta != 10 {
			t.Fatalf("Memory.GoroutineDelta = %s, want +10 (pre-restart PID 1 leak must not be masked by lower PID 2 count)", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		if res.Telemetry.UnresolvedResults == nil || *res.Telemetry.UnresolvedResults != 2 {
			t.Fatalf("UnresolvedResults = %s, want 2 (pre-restart leak must not be overwritten by replacement 0)", fmtInt64Ptr(res.Telemetry.UnresolvedResults))
		}
		if res.BQReconciliation == nil || res.BQReconciliation.Passed {
			t.Fatalf("BQReconciliation.Passed = %v, want false when UnresolvedResults == 2", res.BQReconciliation)
		}
	})

	t.Run("post_restart_fd_and_goroutine_leaks_detected_on_replacement_pid", func(t *testing.T) {
		res, err := runAdaptiveRestartCase(
			t,
			[][2]int{{20, 20}, {15, 25}},
			"40:40,30:40",
			"0,0",
			200,
			1800*time.Millisecond,
			1550*time.Millisecond,
			restartCaseOpts{minRestarts: 1, requiredActiveGens: []int{1}},
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 {
			t.Fatalf("expected collector_restart to fire, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta != 10 {
			t.Fatalf("Memory.FDDelta = %s, want +10 (post-restart PID 2 leak must be detected; restarts=%d submitted=%d acked=%d goroutines=%d)",
				fmtIntPtr(res.Memory.FDDelta), res.FaultScheduleSummary.RestartsCompleted, res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.Memory.Goroutines)
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta != 10 {
			t.Fatalf("Memory.GoroutineDelta = %s, want +10 (post-restart PID 2 leak must be detected; restarts=%d submitted=%d acked=%d goroutines=%d)",
				fmtIntPtr(res.Memory.GoroutineDelta), res.FaultScheduleSummary.RestartsCompleted, res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.Memory.Goroutines)
		}
	})

	t.Run("idle_final_restart_omitting_exporter_series_carries_forward_zero_unresolved", func(t *testing.T) {
		// TargetRate=1 over 1400ms yields a total budget of 1 row (one 1-row
		// batch at t=0ms). The worker exhausts its budget immediately and waits
		// on phaseCtx.Done() well before collector_restart@800ms fires, leaving
		// 800ms for the initial batch and 600ms before phase end for the
		// restart to start so PID 2 receives 0 post-restart batches and omits
		// exporter metric series while pre-restart UnresolvedResults==0 is
		// preserved.
		res, _, genHooks, genRunway, softErr, err := runRestartAttempt(
			t,
			[][2]int{{20, 20}, {30, 30}},
			"40:40,55:55",
			"0,no_exporter_series",
			1,
			1400*time.Millisecond,
			"collector_restart@800ms",
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if softErr != nil || res.BatchesFailed != 0 {
			t.Fatalf("unexpected collector export failure (batches_failed=%d soft_err=%v)", res.BatchesFailed, softErr)
		}
		if seen := len(genRunway) - 1; res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 || res.FaultScheduleSummary.RestartsCompleted != int64(seen) {
			t.Fatalf("expected collector_restart to fire (probe_restarts=%d), summary = %+v", seen, res.FaultScheduleSummary)
		}
		if res.RecordsSubmitted == 0 || genHooks[1] != 0 {
			t.Fatalf("expected pre-restart traffic and an idle replacement generation (submitted=%d gen_hooks=%v)", res.RecordsSubmitted, genHooks)
		}
		if res.Telemetry.UnresolvedResults == nil || *res.Telemetry.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %s, want 0 carried forward across idle final restart", fmtInt64Ptr(res.Telemetry.UnresolvedResults))
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Fatalf("BQReconciliation = %+v, want Passed=true on idle final restart", res.BQReconciliation)
		}
	})

	t.Run("missing_probe_on_replacement_pid_leaves_deltas_nil", func(t *testing.T) {
		res, err := runRestartCase(
			t,
			[][2]int{{20, 20}, {-1, -1}},
			"40:40,omit",
			"0,0",
			40,
			1500*time.Millisecond,
			"collector_restart@220ms",
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.Memory.FDDelta != nil {
			t.Fatalf("Memory.FDDelta = %s, want <nil> when replacement PID FD probe fails", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta != nil {
			t.Fatalf("Memory.GoroutineDelta = %s, want <nil> when replacement PID omits go_goroutines", fmtIntPtr(res.Memory.GoroutineDelta))
		}
	})

	t.Run("failed_old_pid_fd_and_goroutine_probes_at_restart_latch_nil", func(t *testing.T) {
		// Run at least two restarts so a subsequent healthy restart (gen 1 ->
		// gen 2) exercises that fdUnavailable and goroutinesUnavailable stay
		// latched nil once gen 0's pre-restart probes fail.
		res, err := runAdaptiveRestartCase(
			t,
			[][2]int{{20, -1}, {18, 18}},
			"omit,40:40",
			"0,0",
			40,
			1800*time.Millisecond,
			1350*time.Millisecond,
			restartCaseOpts{minRestarts: 2, requiredActiveGens: []int{0, 1, 2}},
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts so a healthy restart follows the failed probe, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta != nil {
			t.Fatalf("Memory.FDDelta = %s, want <nil> when old PID FD probe fails at restart boundary", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta != nil {
			t.Fatalf("Memory.GoroutineDelta = %s, want <nil> when old PID goroutine probe is omitted", fmtIntPtr(res.Memory.GoroutineDelta))
		}
	})

	t.Run("negative_deltas_on_other_pids_never_cancel_positive_leak_across_two_restarts", func(t *testing.T) {
		// Gen 0: 20->14 (-6, not carried); Gen 1: 18->28 (+10, carried); Gen 2: 30->22 (-8, clamped to 0).
		res, err := runAdaptiveRestartCase(
			t,
			[][2]int{{20, 14}, {18, 28}, {30, 22}},
			"40:34,40:50,50:42",
			"0,0,0",
			200,
			1800*time.Millisecond,
			1350*time.Millisecond,
			restartCaseOpts{minRestarts: 2, requiredActiveGens: []int{0, 1, 2}},
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta != 10 {
			t.Fatalf("Memory.FDDelta = %s, want +10 (negative PID deltas must neither offset carried nor future leaks)", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta != 10 {
			t.Fatalf("Memory.GoroutineDelta = %s, want +10 (negative PID deltas must neither offset carried nor future leaks)", fmtIntPtr(res.Memory.GoroutineDelta))
		}
	})

	t.Run("two_restarts_active_intermediate_omission_fails_closed_even_when_final_reports_zero", func(t *testing.T) {
		// Gen 0 reports 0; Gen 1 shows exporter dispatch evidence (append_bytes > 0)
		// yet omits unresolved_results (nil); Gen 2 reports 0. Sticky
		// unresolvedUnavailable must keep UnresolvedResults == nil.
		res, err := runAdaptiveRestartCase(
			t,
			[][2]int{{20, 20}, {20, 20}, {20, 20}},
			"40:40,40:40,40:40",
			"0,dispatch_without_unresolved,0",
			200,
			1800*time.Millisecond,
			1350*time.Millisecond,
			restartCaseOpts{minRestarts: 2, requiredActiveGens: []int{0, 1, 2}},
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Telemetry.UnresolvedResults != nil {
			t.Fatalf("UnresolvedResults = %d, want <nil> when intermediate dispatching generation omitted unresolved_results", *res.Telemetry.UnresolvedResults)
		}
		if res.BQReconciliation == nil || res.BQReconciliation.UnresolvedResults != nil {
			t.Fatalf("BQReconciliation = %+v, want non-nil summary with UnresolvedResults=<nil> so strict threshold gates fail closed", res.BQReconciliation)
		}
	})

	t.Run("two_restarts_zero_dispatch_intermediate_omission_preserves_zero", func(t *testing.T) {
		// Gen 0 reports 0; Gen 1 has a valid scrape with zero exporter dispatch
		// series (modeling a generation whose batch processor had not dispatched
		// before restart, or an idle intermediate generation); Gen 2 reports 0.
		// Final UnresolvedResults must remain 0 rather than latching nil.
		res, err := runAdaptiveRestartCase(
			t,
			[][2]int{{20, 20}, {20, 20}, {20, 20}},
			"40:40,40:40,40:40",
			"0,no_exporter_series,0",
			200,
			1800*time.Millisecond,
			1350*time.Millisecond,
			restartCaseOpts{minRestarts: 2, requiredActiveGens: []int{0, 2}},
		)
		if err != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Telemetry.UnresolvedResults == nil || *res.Telemetry.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %s, want 0 when intermediate generation had zero exporter dispatch", fmtInt64Ptr(res.Telemetry.UnresolvedResults))
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed || res.BQReconciliation.UnresolvedResults == nil || *res.BQReconciliation.UnresolvedResults != 0 {
			t.Fatalf("BQReconciliation = %+v, want Passed=true with UnresolvedResults=0", res.BQReconciliation)
		}
	})
}

func TestCollectorRollingRestartRealProcFDAndGoroutineBaseline(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real /proc/<pid>/fd rolling-restart baseline probe requires Linux")
	}

	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Persistent TCP backend listener simulating a lazily initialized BigQuery
	// Write API / GCS offload connection pool inside each Collector process.
	var lc net.ListenConfig
	backendLis, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen lazy backend: %v", err)
	}
	var (
		backendConnsMu sync.Mutex
		backendConns   []net.Conn
		backendWg      sync.WaitGroup
	)
	backendWg.Add(1)
	go func() {
		defer backendWg.Done()
		for {
			c, aErr := backendLis.Accept()
			if aErr != nil {
				return
			}
			backendConnsMu.Lock()
			backendConns = append(backendConns, c)
			backendConnsMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = backendLis.Close()
		backendConnsMu.Lock()
		for _, c := range backendConns {
			_ = c.Close()
		}
		backendConnsMu.Unlock()
		drainTestbenchWaitGroup(t, &backendWg, 5*time.Second, "lazy backend accept loop")
	})

	type realProcTimingStats struct {
		genStartAt     map[int]time.Time
		genWarmFDAt    map[int]time.Time
		genPrevBatchAt map[int]time.Time
		genBatches     map[int]int
		genFDReads     map[int]int
	}

	runRealProcCaseWithStats := func(
		t *testing.T,
		warmup time.Duration,
		warmSettle time.Duration,
		duration time.Duration,
		targetRate int,
		faultSchedule string,
		leakSpec string,
	) (SignalResult, realProcTimingStats, error, error) {
		t.Helper()
		verifyGoRace := enableFakeCollectorFastRaceExit(t)
		t.Setenv("GO_WANT_FAKE_COLLECTOR", "normal")
		genFile := filepath.Join(t.TempDir(), "gen.txt")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_GENERATION_FILE", genFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_REAL_GOROUTINES", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_LAZY_BACKEND_ADDR", backendLis.Addr().String())
		t.Setenv("GO_WANT_FAKE_COLLECTOR_LEAK_FD_ON_GEN", leakSpec)

		queueDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "collector-real-proc.yaml")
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

		var (
			probeMu        sync.Mutex
			pidToGen       = make(map[int]int)
			nextGen        int
			activeGen      = -1
			inRestart      bool
			genStartAt     = make(map[int]time.Time)
			genWarmFDAt    = make(map[int]time.Time)
			genPrevBatchAt = make(map[int]time.Time)
			genLastBatchAt = make(map[int]time.Time)
			genBatches     = make(map[int]int)
			genFDReads     = make(map[int]int)
			rssTick        atomic.Int64
			baseTime       = time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
		)

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    binPath,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			TargetRate:      targetRate,
			WarmupDuration:  warmup,
			Duration:        duration,
			CallTimeout:     10 * time.Second,
			FaultSchedule:   faultSchedule,
			ReconcileBQ:     true,
			workerHook: func(int, int) {
				now := time.Now()
				probeMu.Lock()
				if !inRestart && activeGen >= 0 {
					if !genLastBatchAt[activeGen].IsZero() {
						genPrevBatchAt[activeGen] = genLastBatchAt[activeGen]
					}
					genLastBatchAt[activeGen] = now
					genBatches[activeGen]++
				}
				probeMu.Unlock()
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}
		probes := collectorProcessSampler{
			now: func() time.Time {
				return baseTime.Add(time.Duration(rssTick.Load()) * 10 * time.Minute)
			},
			// Keep RSS steady to isolate real Linux /proc/<pid>/fd and real
			// runtime.NumGoroutine() from -race test-binary RSS jitter over short runs.
			readMemMB: func(int) (float64, float64, bool) {
				rssTick.Add(1)
				return 128.0, 128.0, true
			},
			readFDs: func(pid int) (int, bool) {
				before := time.Now()
				fds, ok := readPIDOpenFDs(pid)
				after := time.Now()
				probeMu.Lock()
				gen, seen := pidToGen[pid]
				if !seen {
					gen = nextGen
					nextGen++
					pidToGen[pid] = gen
				}
				callIdx := genFDReads[gen]
				genFDReads[gen] = callIdx + 1
				switch {
				case callIdx == 0:
					activeGen = gen
					inRestart = false
					genStartAt[gen] = before
				case gen == 0 && callIdx == 1:
					inRestart = true
				case gen > 0 && (warmSettle > 0 || warmup > 0) && callIdx == 1:
					genWarmFDAt[gen] = after
				case gen > 0 && callIdx >= 2:
					inRestart = true
				}
				probeMu.Unlock()
				return fds, ok
			},
			postRestartWarmSettle: warmSettle,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithProbes(ctx, cfg, "logs", nil, probes)
		minChildren := 1
		if res.FaultScheduleSummary != nil && res.FaultScheduleSummary.RestartsCompleted > 0 {
			minChildren = 1 + int(res.FaultScheduleSummary.RestartsCompleted)
		}
		if hardErr == nil {
			verifyGoRace(minChildren)
		}

		probeMu.Lock()
		stats := realProcTimingStats{
			genStartAt:     maps.Clone(genStartAt),
			genWarmFDAt:    maps.Clone(genWarmFDAt),
			genPrevBatchAt: maps.Clone(genPrevBatchAt),
			genBatches:     maps.Clone(genBatches),
			genFDReads:     maps.Clone(genFDReads),
		}
		probeMu.Unlock()
		return res, stats, softErr, hardErr
	}

	runRealProcCase := func(
		t *testing.T,
		warmup time.Duration,
		warmSettle time.Duration,
		duration time.Duration,
		targetRate int,
		faultSchedule string,
		leakSpec string,
	) (SignalResult, error) {
		t.Helper()
		res, _, _, err := runRealProcCaseWithStats(t, warmup, warmSettle, duration, targetRate, faultSchedule, leakSpec)
		return res, err
	}

	fmtIntPtr := func(p *int) string {
		if p == nil {
			return "<nil>"
		}
		return fmt.Sprintf("%d", *p)
	}

	t.Run("no_restart_control", func(t *testing.T) {
		res, err := runRealProcCase(t, 200*time.Millisecond, 0, 500*time.Millisecond, 80, "", "")
		if err != nil {
			t.Fatalf("hardErr = %v", err)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta > 0 {
			t.Fatalf("control Memory.FDDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta > 0 {
			t.Fatalf("control Memory.GoroutineDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		t.Logf("control: fd_delta=%d goroutine_delta=%d", *res.Memory.FDDelta, *res.Memory.GoroutineDelta)
	})

	t.Run("three_healthy_rolling_restarts_with_lazy_backend_sockets", func(t *testing.T) {
		// 1800ms interval across 7100ms triggers 3 restarts with >= 400ms of active
		// traffic on every generation (including Gen 3) even under -race, allowing
		// the 100ms post-restart warm re-baseline to absorb lazy backend sockets.
		res, err := runRealProcCase(t, 250*time.Millisecond, 100*time.Millisecond, 7100*time.Millisecond, 160, "collector_restart@1800ms", "")
		if err != nil {
			t.Fatalf("hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 3 {
			t.Fatalf("expected >= 3 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta > 0 {
			t.Fatalf("3-restart Memory.FDDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta > 0 {
			t.Fatalf("3-restart Memory.GoroutineDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Fatalf("BQReconciliation = %+v, want Passed=true", res.BQReconciliation)
		}
		t.Logf("3-restart: restarts=%d fd_delta=%d goroutine_delta=%d bq_passed=%v",
			res.FaultScheduleSummary.RestartsCompleted, *res.Memory.FDDelta, *res.Memory.GoroutineDelta, res.BQReconciliation.Passed)
	})

	t.Run("idle_replacement_after_restart_reports_non_positive_deltas", func(t *testing.T) {
		// Budget of 8 rows (2 batches at t=0ms and t=100ms) exhausts before
		// collector_restart@180ms fires, leaving PID 2 idle; eager Connect +
		// metrics scrape before FD read must keep fd_delta <= 0 and goroutine_delta <= 0.
		res, err := runRealProcCase(t, 200*time.Millisecond, 100*time.Millisecond, 200*time.Millisecond, 40, "collector_restart@180ms", "")
		if err != nil {
			t.Fatalf("hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 1 {
			t.Fatalf("expected >= 1 restart, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta > 0 {
			t.Fatalf("idle replacement Memory.FDDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta > 0 {
			t.Fatalf("idle replacement Memory.GoroutineDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		t.Logf("idle replacement: restarts=%d fd_delta=%d goroutine_delta=%d",
			res.FaultScheduleSummary.RestartsCompleted, *res.Memory.FDDelta, *res.Memory.GoroutineDelta)
	})

	t.Run("rapid_220ms_rolling_restarts_with_lazy_backend_sockets", func(t *testing.T) {
		// Exercises collector-smoke's rapid @220ms restart cadence with the
		// production formula settle (55ms) so Restart() and SnapshotForDrain()
		// must gracefully finish active warm re-baselines rather than canceling
		// them mid-settle after lazy backend sockets open.
		res, err := runRealProcCase(t, 300*time.Millisecond, 0, 3*time.Second, 200, "collector_restart@220ms", "")
		if err != nil {
			t.Fatalf("hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta > 0 {
			t.Fatalf("rapid @220ms Memory.FDDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta > 0 {
			t.Fatalf("rapid @220ms Memory.GoroutineDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Fatalf("BQReconciliation = %+v, want Passed=true", res.BQReconciliation)
		}
		t.Logf("rapid @220ms: restarts=%d fd_delta=%d goroutine_delta=%d bq_passed=%v",
			res.FaultScheduleSummary.RestartsCompleted, *res.Memory.FDDelta, *res.Memory.GoroutineDelta, res.BQReconciliation.Passed)
	})

	t.Run("late_final_restart_near_duration_boundary", func(t *testing.T) {
		// collector_restart@2400ms across 5s lands the 2nd restart at 4.8s
		// (inside the 300ms warm settle window before Duration ends), proving
		// SnapshotForDrain() completes the active replacement's warm baseline.
		res, err := runRealProcCase(t, 300*time.Millisecond, 0, 5*time.Second, 160, "collector_restart@2400ms", "")
		if err != nil {
			t.Fatalf("hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta > 0 {
			t.Fatalf("late final restart Memory.FDDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta > 0 {
			t.Fatalf("late final restart Memory.GoroutineDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Fatalf("BQReconciliation = %+v, want Passed=true", res.BQReconciliation)
		}
		t.Logf("late final restart: restarts=%d fd_delta=%d goroutine_delta=%d bq_passed=%v",
			res.FaultScheduleSummary.RestartsCompleted, *res.Memory.FDDelta, *res.Memory.GoroutineDelta, res.BQReconciliation.Passed)
	})

	t.Run("genuine_post_warmup_fd_leak_on_restarted_pid_still_caught", func(t *testing.T) {
		// Keep warm re-baseline (80ms settle) well ahead of Gen 1's post-warmup
		// leak (3 leaked pipe pairs = 6 FDs opened after leakAfter) and keep
		// duration at least 400ms below 2*interval so exactly 1 restart runs
		// with ample post-leak Gen 1 traffic. Keep leakAfter fixed at 700ms
		// across all attempts and widen only interval and duration on retry so
		// transient host stalls still get wider windows for 1 restart and
		// post-leak traffic, while a persistent slow warm baseline fails all
		// attempts instead of being masked by a later leak threshold. Never
		// retry when preconditions held and FDDelta < 6.
		type leakWindow struct {
			interval  time.Duration
			duration  time.Duration
			leakAfter time.Duration
		}
		windows := []leakWindow{
			{interval: 2500 * time.Millisecond, duration: 4600 * time.Millisecond, leakAfter: 700 * time.Millisecond},
			{interval: 4200 * time.Millisecond, duration: 7800 * time.Millisecond, leakAfter: 700 * time.Millisecond},
			{interval: 6000 * time.Millisecond, duration: 11200 * time.Millisecond, leakAfter: 700 * time.Millisecond},
		}
		var (
			res              SignalResult
			timing           realProcTimingStats
			preconditionsMet bool
			lastReason       string
		)
		for attempt, w := range windows {
			sched := fmt.Sprintf("collector_restart@%dms", w.interval.Milliseconds())
			leakSpec := fmt.Sprintf("1:%d:3", w.leakAfter.Milliseconds())
			var softErr, err error
			res, timing, softErr, err = runRealProcCaseWithStats(
				t, 200*time.Millisecond, 80*time.Millisecond, w.duration, 160, sched, leakSpec,
			)
			if err != nil {
				t.Fatalf("hardErr = %v (softErr=%v)", err, softErr)
			}
			if softErr != nil || res.BatchesFailed != 0 {
				t.Fatalf("unexpected collector export failure (batches_failed=%d soft_err=%v)", res.BatchesFailed, softErr)
			}
			restarts := int64(0)
			if res.FaultScheduleSummary != nil {
				restarts = res.FaultScheduleSummary.RestartsCompleted
			}
			warmElapsed := timing.genWarmFDAt[1].Sub(timing.genStartAt[1])
			postWarmSpan := timing.genPrevBatchAt[1].Sub(timing.genWarmFDAt[1])
			switch {
			case restarts != 1:
				lastReason = fmt.Sprintf("restarts=%d want 1", restarts)
			case timing.genFDReads[1] != 3 || timing.genStartAt[1].IsZero() || timing.genWarmFDAt[1].IsZero():
				lastReason = fmt.Sprintf("gen1 warm rebaseline missing (fd_reads=%d)", timing.genFDReads[1])
			case warmElapsed >= w.leakAfter:
				lastReason = fmt.Sprintf("gen1 warm baseline finished at or after leak threshold (warm_elapsed=%s >= leak_after=%s)",
					warmElapsed.Round(time.Millisecond), w.leakAfter)
			case timing.genBatches[1] < 2 || timing.genPrevBatchAt[1].IsZero() || postWarmSpan < w.leakAfter:
				lastReason = fmt.Sprintf("gen1 lacked completed post-leak batch (batches=%d post_warm_span=%s < leak_after=%s)",
					timing.genBatches[1], postWarmSpan.Round(time.Millisecond), w.leakAfter)
			default:
				preconditionsMet = true
			}
			if preconditionsMet {
				break
			}
			if attempt+1 < len(windows) {
				t.Logf("retrying post-warmup FD leak timing window (attempt=%d/%d interval=%s duration=%s leak_after=%s reason=%s)",
					attempt+1, len(windows), w.interval, w.duration, w.leakAfter, lastReason)
			}
		}
		if !preconditionsMet {
			t.Fatalf("post-warmup FD leak timing preconditions not met across %d attempts (%s)", len(windows), lastReason)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta < 6 {
			t.Fatalf("leaking replacement Memory.FDDelta = %s, want >= 6 (3 leaked pipe pairs)", fmtIntPtr(res.Memory.FDDelta))
		}
		t.Logf("post-warmup leak caught: restarts=%d fd_delta=%d", res.FaultScheduleSummary.RestartsCompleted, *res.Memory.FDDelta)
	})

	t.Run("restart_meets_inflight_warm_after_first_export", func(t *testing.T) {
		// 2500ms warmSettle exceeds the 2000ms collector_restart cadence so the
		// second restart arrives while Gen 1's warm re-baseline is still in its
		// settle window after first export; finishWarmRebaseline() must let the
		// active warm baseline complete before sampling Gen 1's pre-restart FDs.
		res, err := runRealProcCase(t, 300*time.Millisecond, 2500*time.Millisecond, 7*time.Second, 160, "collector_restart@2000ms", "")
		if err != nil {
			t.Fatalf("hardErr = %v", err)
		}
		if res.FaultScheduleSummary == nil || res.FaultScheduleSummary.RestartsCompleted < 2 {
			t.Fatalf("expected >= 2 restarts, summary = %+v", res.FaultScheduleSummary)
		}
		if res.Memory.FDDelta == nil || *res.Memory.FDDelta > 0 {
			t.Fatalf("restart-vs-warm Memory.FDDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.FDDelta))
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta > 0 {
			t.Fatalf("restart-vs-warm Memory.GoroutineDelta = %s, want non-nil <= 0", fmtIntPtr(res.Memory.GoroutineDelta))
		}
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Fatalf("BQReconciliation = %+v, want Passed=true", res.BQReconciliation)
		}
		t.Logf("restart-vs-warm: restarts=%d fd_delta=%d goroutine_delta=%d bq_passed=%v",
			res.FaultScheduleSummary.RestartsCompleted, *res.Memory.FDDelta, *res.Memory.GoroutineDelta, res.BQReconciliation.Passed)
	})
}

func TestRunCollectorSoak_FailedFinalScrapeFailsClosedMemoryAndGoroutines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM graceful shutdown")
	}

	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	verifyGoRace := enableFakeCollectorFastRaceExit(t)
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "metrics_rss_and_goroutines")
	genFile := filepath.Join(t.TempDir(), "gen.txt")
	t.Setenv("GO_WANT_FAKE_COLLECTOR_GENERATION_FILE", genFile)
	t.Setenv("GO_WANT_FAKE_COLLECTOR_FAIL_ON_GEN", "1")

	queueDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "collector-failed-final-scrape.yaml")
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

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		TargetRate:      40,
		Duration:        1500 * time.Millisecond,
		CallTimeout:     5 * time.Second,
		FaultSchedule:   "collector_restart@200ms",
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}

	// Return ok=false from readMemMB so the only RSS source would be the
	// afterMetrics.MemoryRSSBytes fallback; with activeProc == nil after the
	// failed rolling restart (finalScrapeOK == false), fallback RSS, peak RSS,
	// collectorGoroutines, and goroutineDelta must all fail closed.
	probes := collectorProcessSampler{
		now: time.Now,
		readMemMB: func(int) (float64, float64, bool) {
			return 0, 0, false
		},
		readFDs: func(int) (int, bool) {
			return 0, false
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithProbes(ctx, cfg, "logs", nil, probes)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "simulated startup failure on generation 1") {
		t.Fatalf("hardErr = %v (softErr=%v), want simulated startup failure on generation 1", hardErr, softErr)
	}
	if !res.IncompleteDrain {
		t.Fatalf("IncompleteDrain = false, want true after failed rolling restart (softErr=%v hardErr=%v)", softErr, hardErr)
	}
	if !strings.Contains(res.DrainWarning, "simulated startup failure on generation 1") {
		t.Fatalf("DrainWarning = %q, want simulated startup failure on generation 1", res.DrainWarning)
	}
	if res.Memory.Goroutines != 0 {
		t.Fatalf("Memory.Goroutines = %d, want 0 when finalScrapeOK is false", res.Memory.Goroutines)
	}
	if res.Memory.GoroutineDelta != nil {
		t.Fatalf("Memory.GoroutineDelta = %d, want <nil> when finalScrapeOK is false", *res.Memory.GoroutineDelta)
	}
	if res.Memory.RSSStartMB != nil || res.Memory.RSSEndMB != nil || res.Memory.RSSSlopeMBPerHr != nil || res.Memory.RSSDriftPct != nil {
		t.Fatalf("fallback RSS trend fabricated on failed final scrape: start=%v end=%v slope=%v drift=%v",
			res.Memory.RSSStartMB, res.Memory.RSSEndMB, res.Memory.RSSSlopeMBPerHr, res.Memory.RSSDriftPct)
	}
	if !res.Memory.PeakRSSUnavailable || res.Memory.PeakRSSMB != 0 {
		t.Fatalf("fallback peak RSS fabricated on failed final scrape: peak=%.2f unavail=%v, want 0 / true",
			res.Memory.PeakRSSMB, res.Memory.PeakRSSUnavailable)
	}
	verifyGoRace(2)
}

// deterministicDeadlineContext wraps a cancelable context whose Err() reports
// context.DeadlineExceeded once the returned expire function is called,
// avoiding wall-clock sleep timers in unit tests.
type deterministicDeadlineContext struct {
	context.Context
	values context.Context
}

func newDeterministicDeadlineContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, expire := context.WithCancel(parent)
	return &deterministicDeadlineContext{
		Context: ctx,
		values:  context.WithoutCancel(ctx),
	}, expire
}

func (c *deterministicDeadlineContext) Err() error {
	if c.Context.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

func (c *deterministicDeadlineContext) Value(key any) any {
	return c.values.Value(key)
}

func TestFaultScheduleRunnerPreservesNonContextErrorOnCancel(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)

	t.Run("preserves_non_context_error_when_ctx_canceled_during_handler", func(t *testing.T) {
		t.Parallel()
		sched, err := ParseFaultSchedule("collector_restart@10ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sentinelErr := errors.New("simulated startup failure on generation 1")
		var called bool
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onCollectorRestart: func(context.Context) (bool, error) {
				called = true
				cancel()
				return false, sentinelErr
			},
		})
		runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
		if !called {
			t.Fatal("expected onCollectorRestart handler to be called")
		}
		got := runner.FirstError()
		if got == nil || !errors.Is(got, sentinelErr) {
			t.Fatalf("FirstError() = %v, want wrapped %q", got, sentinelErr)
		}
	})

	t.Run("preserves_deadline_exceeded_when_ctx_canceled", func(t *testing.T) {
		t.Parallel()
		sched, err := ParseFaultSchedule("collector_restart@10ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var called bool
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onCollectorRestart: func(context.Context) (bool, error) {
				called = true
				cancel()
				return false, fmt.Errorf("replacement startup timed out: %w", context.DeadlineExceeded)
			},
		})
		runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
		if !called {
			t.Fatal("expected onCollectorRestart handler to be called")
		}
		got := runner.FirstError()
		if got == nil || !errors.Is(got, context.DeadlineExceeded) {
			t.Fatalf("FirstError() = %v, want wrapped context.DeadlineExceeded", got)
		}
	})

	t.Run("suppresses_error_matching_canceled_ctx", func(t *testing.T) {
		t.Parallel()
		sched, err := ParseFaultSchedule("collector_restart@10ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var called, sawCanceled bool
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onCollectorRestart: func(rCtx context.Context) (bool, error) {
				called = true
				cancel()
				<-rCtx.Done()
				sawCanceled = errors.Is(rCtx.Err(), context.Canceled)
				return false, fmt.Errorf("phase shutdown: %w", rCtx.Err())
			},
		})
		runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
		if !called {
			t.Fatal("expected onCollectorRestart handler to be called")
		}
		if !sawCanceled {
			t.Fatal("expected handler context Err() to unwrap to context.Canceled")
		}
		if got := runner.FirstError(); got != nil {
			t.Fatalf("FirstError() = %v, want nil when error matches canceled ctx.Err()", got)
		}
	})

	t.Run("suppresses_error_matching_expired_ctx_deadline", func(t *testing.T) {
		t.Parallel()
		sched, err := ParseFaultSchedule("collector_restart@10ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		ctx, expire := newDeterministicDeadlineContext(t.Context())
		defer expire()
		var called, sawDeadline bool
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onCollectorRestart: func(rCtx context.Context) (bool, error) {
				called = true
				expire()
				<-rCtx.Done()
				sawDeadline = errors.Is(rCtx.Err(), context.DeadlineExceeded)
				return false, fmt.Errorf("phase deadline reached: %w", rCtx.Err())
			},
		})
		runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
		if !called {
			t.Fatal("expected onCollectorRestart handler to be called")
		}
		if !sawDeadline {
			t.Fatal("expected handler context Err() to unwrap to context.DeadlineExceeded")
		}
		if got := runner.FirstError(); got != nil {
			t.Fatalf("FirstError() = %v, want nil when error matches expired ctx.Err()", got)
		}
	})

	t.Run("preserves_independent_deadline_exceeded_when_phase_ctx_times_out", func(t *testing.T) {
		t.Parallel()
		sched, err := ParseFaultSchedule("collector_restart@10ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		ctx, expire := newDeterministicDeadlineContext(t.Context())
		defer expire()
		var called bool
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onCollectorRestart: func(rCtx context.Context) (bool, error) {
				called = true
				expire()
				<-rCtx.Done()
				indCtx, indExpire := newDeterministicDeadlineContext(context.Background())
				indExpire()
				<-indCtx.Done()
				return false, fmt.Errorf("metrics scrape: %w", indCtx.Err())
			},
		})
		runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
		if !called {
			t.Fatal("expected onCollectorRestart handler to be called")
		}
		got := runner.FirstError()
		if got == nil || !errors.Is(got, context.DeadlineExceeded) || !strings.Contains(got.Error(), "metrics scrape") {
			t.Fatalf("FirstError() = %v, want wrapped independent metrics scrape context.DeadlineExceeded", got)
		}
	})

	t.Run("suppresses_derived_child_ctx_deadline_exceeded_on_phase_timeout", func(t *testing.T) {
		t.Parallel()
		sched, err := ParseFaultSchedule("collector_restart@10ms")
		if err != nil {
			t.Fatalf("ParseFaultSchedule: %v", err)
		}
		ctx, expire := newDeterministicDeadlineContext(t.Context())
		defer expire()
		var called, childMatchedDeadline bool
		runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
			onCollectorRestart: func(rCtx context.Context) (bool, error) {
				called = true
				childCtx, childCancel := context.WithTimeout(rCtx, time.Hour)
				defer childCancel()
				expire()
				<-childCtx.Done()
				childMatchedDeadline = errors.Is(childCtx.Err(), context.DeadlineExceeded)
				return false, fmt.Errorf("wrapped: %w", childCtx.Err())
			},
		})
		runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
		if !called {
			t.Fatal("expected onCollectorRestart handler to be called")
		}
		if !childMatchedDeadline {
			t.Fatal("expected derived child context Err() to unwrap to context.DeadlineExceeded")
		}
		if got := runner.FirstError(); got != nil {
			t.Fatalf("FirstError() = %v, want nil when derived child context error came from phase timeout", got)
		}
	})
}

func TestFaultHandlerContext(t *testing.T) {
	t.Parallel()

	t.Run("cause_returns_phase_sentinel_and_preserves_user_values", func(t *testing.T) {
		t.Parallel()
		type ctxKey struct{}
		parent, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "trace-42"))
		defer cancel()

		hCtx, stop := newFaultHandlerContext(parent)
		defer stop()

		if got := hCtx.Value(ctxKey{}); got != "trace-42" {
			t.Fatalf("Value(ctxKey{}) = %v, want %q", got, "trace-42")
		}
		childCtx, childCancel := context.WithTimeout(hCtx, time.Hour)
		defer childCancel()

		cancel()
		<-hCtx.Done()
		<-childCtx.Done()

		phaseErr := hCtx.phaseErr()
		if phaseErr == nil {
			t.Fatal("phaseErr() = nil after parent cancel")
		}
		if got := context.Cause(hCtx); !errors.Is(got, phaseErr) || !errors.Is(got, context.Canceled) {
			t.Fatalf("context.Cause(hCtx) = %T(%v), want *faultPhaseContextError wrapping context.Canceled", got, got)
		}
		if got := context.Cause(childCtx); !errors.Is(got, phaseErr) || !errors.Is(got, context.Canceled) {
			t.Fatalf("context.Cause(childCtx) = %T(%v), want *faultPhaseContextError wrapping context.Canceled", got, got)
		}
	})

	t.Run("http_request_phase_cancel_suppressed_and_independent_timeout_preserved", func(t *testing.T) {
		t.Parallel()
		start := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)

		t.Run("phase_cancel_via_http_transport_suppressed", func(t *testing.T) {
			t.Parallel()
			reqStarted := make(chan struct{})
			var startedOnce sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				startedOnce.Do(func() { close(reqStarted) })
				<-r.Context().Done()
			}))
			defer srv.Close()

			sched, err := ParseFaultSchedule("collector_restart@10ms")
			if err != nil {
				t.Fatalf("ParseFaultSchedule: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var called bool
			runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
				onCollectorRestart: func(rCtx context.Context) (bool, error) {
					called = true
					var cancelWg sync.WaitGroup
					cancelWg.Add(1)
					defer cancelWg.Wait()
					defer cancel()
					go func() {
						defer cancelWg.Done()
						select {
						case <-reqStarted:
							cancel()
						case <-rCtx.Done():
						}
					}()
					req, reqErr := http.NewRequestWithContext(rCtx, http.MethodGet, srv.URL, nil)
					if reqErr != nil {
						return false, reqErr
					}
					resp, doErr := srv.Client().Do(req)
					if resp != nil {
						_ = resp.Body.Close()
					}
					if doErr == nil {
						return false, errors.New("expected http.Client.Do error on phase cancel")
					}
					return false, doErr
				},
			})
			runner.AdvanceTo(ctx, start, start.Add(10*time.Millisecond))
			if !called {
				t.Fatal("expected onCollectorRestart handler to be called")
			}
			if got := runner.FirstError(); got != nil {
				t.Fatalf("FirstError() = %v, want nil when http.Transport cancels due to phase shutdown", got)
			}
		})

		t.Run("independent_http_timeout_preserved_on_phase_timeout", func(t *testing.T) {
			t.Parallel()
			reqStarted := make(chan struct{})
			var startedOnce sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				startedOnce.Do(func() { close(reqStarted) })
				<-r.Context().Done()
			}))
			defer srv.Close()

			sched, err := ParseFaultSchedule("collector_restart@10ms")
			if err != nil {
				t.Fatalf("ParseFaultSchedule: %v", err)
			}
			phaseCtx, expirePhase := newDeterministicDeadlineContext(t.Context())
			defer expirePhase()

			var called bool
			runner := newFaultScheduleRunner(sched, faultScheduleCallbacks{
				onCollectorRestart: func(rCtx context.Context) (bool, error) {
					called = true
					indCtx, expireInd := newDeterministicDeadlineContext(context.Background())
					var cancelWg sync.WaitGroup
					cancelWg.Add(1)
					defer cancelWg.Wait()
					defer expireInd()
					go func() {
						defer cancelWg.Done()
						select {
						case <-reqStarted:
							expirePhase()
							<-rCtx.Done()
							expireInd()
						case <-indCtx.Done():
						}
					}()
					req, reqErr := http.NewRequestWithContext(indCtx, http.MethodGet, srv.URL, nil)
					if reqErr != nil {
						return false, reqErr
					}
					resp, doErr := srv.Client().Do(req)
					if resp != nil {
						_ = resp.Body.Close()
					}
					return false, doErr
				},
			})
			runner.AdvanceTo(phaseCtx, start, start.Add(10*time.Millisecond))
			if !called {
				t.Fatal("expected onCollectorRestart handler to be called")
			}
			if err := phaseCtx.Err(); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("phaseCtx.Err() = %v, want context.DeadlineExceeded before independent HTTP timeout", err)
			}
			got := runner.FirstError()
			if got == nil || !errors.Is(got, context.DeadlineExceeded) {
				t.Fatalf("FirstError() = %v, want wrapped independent HTTP context.DeadlineExceeded", got)
			}
		})
	})

	t.Run("done_and_err_contract_already_canceled_parent", func(t *testing.T) {
		t.Parallel()
		parent, cancel := context.WithCancel(t.Context())
		cancel()

		hCtx, stop := newFaultHandlerContext(parent)
		defer stop()

		select {
		case <-hCtx.Done():
		default:
			t.Fatal("Done() must already be closed for an already-canceled parent")
		}
		if err := hCtx.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("Err() = %v, want wrapped context.Canceled", err)
		}
		if cause := context.Cause(hCtx); !errors.Is(cause, hCtx.phaseErr()) {
			t.Fatalf("context.Cause(hCtx) = %T(%v), want *faultPhaseContextError", cause, cause)
		}
	})

	t.Run("done_and_err_contract_concurrent_cancel_storm", func(t *testing.T) {
		t.Parallel()
		const iterations = 256
		for i := range iterations {
			parent, cancel := context.WithCancel(t.Context())
			hCtx, stop := newFaultHandlerContext(parent)

			var (
				wg        sync.WaitGroup
				violation atomic.Bool
			)
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 64 {
						if hCtx.Err() != nil {
							select {
							case <-hCtx.Done():
							default:
								violation.Store(true)
							}
							return
						}
					}
				}()
			}
			cancel()
			<-hCtx.Done()
			wg.Wait()
			if violation.Load() {
				stop()
				t.Fatalf("iter %d: observed hCtx.Err() != nil while hCtx.Done() was still open", i)
			}
			if err := hCtx.Err(); err == nil || !errors.Is(err, hCtx.phaseErr()) {
				stop()
				t.Fatalf("iter %d: hCtx.Err() = %v after Done() closed, want phaseErr", i, err)
			}
			stop()
		}
	})

	t.Run("non_cancelable_parent_preserves_values", func(t *testing.T) {
		t.Parallel()
		type ctxKey struct{}
		parent := context.WithValue(context.Background(), ctxKey{}, "bg-trace")
		if parent.Done() != nil {
			t.Fatal("expected non-cancelable parent to have nil Done()")
		}

		hCtx, stop := newFaultHandlerContext(parent)
		defer stop()

		if got := hCtx.Value(ctxKey{}); got != "bg-trace" {
			t.Fatalf("Value(ctxKey{}) = %v, want %q", got, "bg-trace")
		}
		if hCtx.Done() != nil {
			t.Fatal("Done() != nil for non-cancelable parent, want nil")
		}
		if err := hCtx.Err(); err != nil {
			t.Fatalf("Err() = %v, want nil", err)
		}
		if phaseErr := hCtx.phaseErr(); phaseErr != nil {
			t.Fatalf("phaseErr() = %v, want nil", phaseErr)
		}
		if _, hasDeadline := hCtx.Deadline(); hasDeadline {
			t.Fatal("Deadline() reported ok=true for non-cancelable background parent")
		}
		if cause := context.Cause(hCtx); cause != nil {
			t.Fatalf("context.Cause(hCtx) = %v, want nil", cause)
		}

		stop()
		stop()
		if got := hCtx.Value(ctxKey{}); got != "bg-trace" {
			t.Fatalf("Value(ctxKey{}) after stop() = %v, want %q", got, "bg-trace")
		}
		if hCtx.Done() != nil {
			t.Fatal("Done() != nil after stop() for non-cancelable parent")
		}
		if err := hCtx.Err(); err != nil {
			t.Fatalf("Err() after stop() = %v, want nil", err)
		}
	})

	t.Run("synchronous_err_after_cancel_closes_done", func(t *testing.T) {
		t.Parallel()
		const iterations = 32
		for i := range iterations {
			parent, cancel := context.WithCancel(t.Context())
			hCtx, stop := newFaultHandlerContext(parent)

			if err := hCtx.Err(); err != nil {
				stop()
				cancel()
				t.Fatalf("iter %d: Err() before cancel = %v, want nil", i, err)
			}
			select {
			case <-hCtx.Done():
				stop()
				cancel()
				t.Fatalf("iter %d: Done() closed before cancel", i)
			default:
			}

			cancel()
			// Call Err() synchronously without waiting on <-hCtx.Done() first
			// so phaseErr() exercises its cancelIfParentDone() fallback and
			// closes Done() before returning a non-nil error.
			err := hCtx.Err()
			if err == nil || !errors.Is(err, context.Canceled) {
				stop()
				t.Fatalf("iter %d: synchronous Err() after cancel = %v, want wrapped context.Canceled", i, err)
			}
			select {
			case <-hCtx.Done():
			default:
				stop()
				t.Fatalf("iter %d: Done() still open after synchronous Err() returned %v", i, err)
			}
			phaseErr := hCtx.phaseErr()
			if phaseErr == nil || !errors.Is(err, phaseErr) {
				stop()
				t.Fatalf("iter %d: Err() = %v does not match phaseErr() = %v", i, err, phaseErr)
			}
			if cause := context.Cause(hCtx); !errors.Is(cause, phaseErr) {
				stop()
				t.Fatalf("iter %d: context.Cause(hCtx) = %T(%v), want %v", i, cause, cause, phaseErr)
			}
			stop()
		}
	})

	t.Run("stop_prevents_post_stop_cancellation", func(t *testing.T) {
		t.Parallel()
		parent, cancel := context.WithCancel(t.Context())
		hCtx, stop := newFaultHandlerContext(parent)

		stop()
		cancel()

		if err := hCtx.Err(); err != nil {
			t.Fatalf("Err() = %v after stop(), want nil", err)
		}
		select {
		case <-hCtx.Done():
			t.Fatal("Done() closed after stop() was called before parent cancel")
		default:
		}
	})
}

func TestCollectorRuntimeHandleFailedRestartRetainsDrainCause(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w,
			"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 0\n"+
				"otelcol_exporter_queue_size{exporter=\"bigquery\",data_type=\"logs\"} 0\n"+
				"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\"} 0\n",
		)
	}))
	defer srv.Close()

	sentinelErr := errors.New("simulated startup failure on generation 1")
	const minimalYAML = `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
  file_storage:
    directory: /tmp/unused
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project_id: test-project
    dataset_id: test_dataset
    logs_table: otel_logs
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
	cfg := RunnerConfig{Mode: ModeCollector}
	h := &collectorRuntimeHandle{
		procCtx:          t.Context(),
		proc:             &startedCollectorProcess{metricsAddr: strings.TrimPrefix(srv.URL, "http://")},
		metricsHTTP:      srv.Client(),
		signal:           "logs",
		exporterID:       "bigquery",
		readFDs:          func(int) (int, bool) { return 0, false },
		unexpectedExitCh: make(chan struct{}),
		swapCh:           make(chan struct{}, 1),
		stopWatchCh:      make(chan struct{}),
		trafficCh:        make(chan struct{}, 1),
		launchSpec: collectorLaunchSpec{
			rawYAML:         []byte(minimalYAML),
			cfg:             cfg,
			signal:          "logs",
			reuseStorageDir: t.TempDir(),
			beforeStart: func(collectorRewriteMeta) error {
				return sentinelErr
			},
		},
	}
	h.inflightCond = sync.NewCond(&h.inflightMu)

	err := h.Restart(t.Context())
	if err == nil || !errors.Is(err, sentinelErr) {
		t.Fatalf("Restart() = %v, want wrapped %q", err, sentinelErr)
	}
	snap := h.SnapshotForDrain()
	if snap.proc != nil {
		t.Fatalf("SnapshotForDrain().proc = %v, want nil after failed rolling restart", snap.proc)
	}
	if snap.lastRestartErr == nil || !errors.Is(snap.lastRestartErr, sentinelErr) {
		t.Fatalf("SnapshotForDrain().lastRestartErr = %v, want wrapped %q", snap.lastRestartErr, sentinelErr)
	}
	drainErr := collectorUnavailableDrainError(snap.lastRestartErr)
	if !errors.Is(drainErr, sentinelErr) || !strings.Contains(drainErr.Error(), "collector process unavailable after failed rolling restart") {
		t.Fatalf("collectorUnavailableDrainError(snap.lastRestartErr) = %v, want wrapped %q", drainErr, sentinelErr)
	}
	if bare := collectorUnavailableDrainError(nil); bare == nil || bare.Error() != "collector process unavailable after failed rolling restart" {
		t.Fatalf("collectorUnavailableDrainError(nil) = %v, want bare unavailable message", bare)
	}
}

type rpcBeginNotifyStatsHandler struct {
	once sync.Once
	done chan struct{}
}

func (h *rpcBeginNotifyStatsHandler) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	h.once.Do(func() { close(h.done) })
	return ctx
}

func (*rpcBeginNotifyStatsHandler) HandleRPC(context.Context, stats.RPCStats) {}

func (*rpcBeginNotifyStatsHandler) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (*rpcBeginNotifyStatsHandler) HandleConn(context.Context, stats.ConnStats) {}

func TestRunCollectorSoak_ConnectCollectorOTLPClientRecoversFromIdle(t *testing.T) {
	t.Parallel()

	// Bind a single loopback gRPC server for the lifetime of the test so
	// neither sub-check closes and re-binds an ephemeral port. The blocking
	// UnknownServiceHandler keeps the idleness-pin stream open in the second
	// subtest until pinCancel cancels it during cleanup.
	var lc net.ListenConfig
	srvLis, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback gRPC server: %v", err)
	}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-t.Context().Done():
			return t.Context().Err()
		}
	}))
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(srvLis)
	}()
	defer func() {
		srv.Stop()
		_ = srvLis.Close()
		drainTestbenchSignal(t, serveDone, 2*time.Second, "test gRPC server Serve loop to exit")
	}()
	addr := srvLis.Addr().String()
	var dialer net.Dialer

	t.Run("reset_backoff_from_transient_failure", func(t *testing.T) {
		// Gate the dialer so the initial connect attempt fails deterministically
		// into TransientFailure with a 30s backoff while the server stays bound.
		var allowDial atomic.Bool
		conn, err := grpc.NewClient(
			addr,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithNoProxy(),
			grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
				if !allowDial.Load() {
					return nil, errors.New("injected dial refusal")
				}
				return dialer.DialContext(ctx, "tcp", target)
			}),
			grpc.WithConnectParams(grpc.ConnectParams{
				Backoff: backoff.Config{
					BaseDelay:  30 * time.Second,
					Multiplier: 1.0,
					Jitter:     0,
					MaxDelay:   30 * time.Second,
				},
				MinConnectTimeout: 2 * time.Second,
			}),
		)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer func() { _ = conn.Close() }()

		// Drive the channel into TransientFailure (with the 30s backoff active)
		// before opening the dial gate and calling connectCollectorOTLPClient.
		conn.Connect()
		tfCtx, tfCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer tfCancel()
		for state := conn.GetState(); state != connectivity.TransientFailure; state = conn.GetState() {
			if !conn.WaitForStateChange(tfCtx, state) {
				t.Fatalf("channel never entered TransientFailure (state=%s)", conn.GetState())
			}
		}

		// Open the dial gate and call connectCollectorOTLPClient with a 5s
		// budget: without ResetConnectBackoff(), the channel stays in
		// TransientFailure for the 30s backoff and never reaches Ready.
		allowDial.Store(true)
		connectCollectorOTLPClient(t.Context(), conn, 5*time.Second)
		if got := conn.GetState(); got != connectivity.Ready {
			t.Fatalf("conn.GetState() = %s, want Ready within 5s after ResetConnectBackoff", got)
		}
	})

	t.Run("reconnect_on_transient_failure_to_idle", func(t *testing.T) {
		// Fail only the initial dial attempt with a 30s connect backoff and a
		// 200ms idle timeout so the ClientConn transitions
		// TransientFailure -> Idle while connectCollectorOTLPClient is waiting
		// (long before the 30s SubConn backoff could auto-retry). Once
		// connectCollectorOTLPClient re-issues Connect() on Idle and enters
		// dial attempt >= 2, start an active RPC stream before dialing so
		// gRPC's idle manager cannot tear down a slow reconnect handshake or
		// transition Ready back to Idle before the Ready assertion runs.
		var (
			dialAttempts atomic.Int32
			connPtr      atomic.Pointer[grpc.ClientConn]
			pinOnce      sync.Once
			pinMu        sync.Mutex
			pinClosed    bool
			pinStarted   bool
		)
		pinCtx, pinCancel := context.WithCancel(t.Context())
		rpcPinned := make(chan struct{})
		streamDone := make(chan struct{})
		statsHandler := &rpcBeginNotifyStatsHandler{done: rpcPinned}

		conn, err := grpc.NewClient(
			addr,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithNoProxy(),
			grpc.WithIdleTimeout(200*time.Millisecond),
			grpc.WithStatsHandler(statsHandler),
			grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
				if dialAttempts.Add(1) == 1 {
					return nil, errors.New("injected initial dial failure")
				}
				pinOnce.Do(func() {
					pinMu.Lock()
					if pinClosed {
						pinMu.Unlock()
						return
					}
					c := connPtr.Load()
					if c == nil {
						pinMu.Unlock()
						return
					}
					pinStarted = true
					pinMu.Unlock()
					go func() {
						defer close(streamDone)
						stream, sErr := c.NewStream(pinCtx, &grpc.StreamDesc{ServerStreams: true}, "/testbench.Pin/Hold", grpc.WaitForReady(true))
						if sErr != nil {
							return
						}
						var dummy struct{}
						_ = stream.RecvMsg(&dummy)
					}()
				})
				select {
				case <-rpcPinned:
				case <-pinCtx.Done():
					return nil, pinCtx.Err()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return dialer.DialContext(ctx, "tcp", target)
			}),
			grpc.WithConnectParams(grpc.ConnectParams{
				Backoff: backoff.Config{
					BaseDelay:  30 * time.Second,
					Multiplier: 1.0,
					Jitter:     0,
					MaxDelay:   30 * time.Second,
				},
				MinConnectTimeout: 2 * time.Second,
			}),
		)
		if err != nil {
			pinCancel()
			t.Fatalf("grpc.NewClient: %v", err)
		}
		connPtr.Store(conn)
		defer func() {
			pinCancel()
			pinMu.Lock()
			pinClosed = true
			started := pinStarted
			pinMu.Unlock()
			if started {
				drainTestbenchSignal(t, streamDone, 2*time.Second, "idleness-pin RPC stream to exit")
			}
			_ = conn.Close()
		}()

		connectCollectorOTLPClient(t.Context(), conn, 5*time.Second)
		if got := conn.GetState(); got != connectivity.Ready {
			t.Fatalf("conn.GetState() = %s, want Ready after TransientFailure -> Idle reconnect", got)
		}
		if attempts := dialAttempts.Load(); attempts < 2 {
			t.Fatalf("dial attempts = %d, want >= 2 (initial failure + Idle reconnect)", attempts)
		}
	})
}

func TestFakeCollectorHelperLeakedFilesConcurrentExportAndClose(t *testing.T) {
	t.Parallel()

	for range 16 {
		helper := &fakeCollectorHelperServer{
			mode:              "normal",
			leakFDCount:       2,
			leakFDTargetAfter: 0,
		}
		ld := plog.NewLogs()
		ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("race-check")
		req := plogotlp.NewExportRequestFromLogs(ld)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = helper.Export(t.Context(), req)
		}()
		go func() {
			defer wg.Done()
			helper.closeLeakedFiles()
		}()
		awaitTestbenchWaitGroup(t, &wg, 5*time.Second, "concurrent fake collector export and close")
		helper.closeLeakedFiles()
	}
}

func TestRunCollectorSoak_WarmRebaselineGuards(t *testing.T) {
	t.Parallel()

	newTestHandle := func(t *testing.T, metricsURL string, readFDs func(int) (int, bool)) (*collectorRuntimeHandle, string, chan struct{}) {
		t.Helper()
		metricsAddr := strings.TrimPrefix(metricsURL, "http://")
		doneCh := make(chan struct{})
		h := &collectorRuntimeHandle{
			procCtx:            t.Context(),
			metricsHTTP:        &http.Client{Timeout: 2 * time.Second},
			signal:             "logs",
			exporterID:         "bigquery",
			generation:         1,
			pendingWarmGen:     1,
			fdBefore:           20,
			fdBeforeOK:         true,
			goroutinesBefore:   40,
			goroutinesBeforeOK: true,
			trafficCh:          make(chan struct{}, 1),
			readFDs:            readFDs,
		}
		return h, metricsAddr, doneCh
	}

	startWarmRebaseline := func(t *testing.T, h *collectorRuntimeHandle, metricsAddr string, doneCh <-chan struct{}, settle time.Duration) {
		t.Helper()
		warmCtx, warmCancel := context.WithCancel(t.Context())
		stopIdleCh := make(chan struct{})
		h.warmCancel = warmCancel
		h.stopIdleCh = stopIdleCh
		h.warmWg.Add(1)
		t.Cleanup(func() {
			warmCancel()
			drainTestbenchWaitGroup(t, &h.warmWg, 5*time.Second, "warm rebaseline goroutine")
		})
		go h.runWarmRebaseline(
			warmCtx, warmCancel, stopIdleCh, 1, 12345, metricsAddr, doneCh,
			settle, collectorBatchWaitConfig{}, h.readFDs,
		)
	}

	t.Run("export_wait_budget_expires_without_activity_retains_eager_baseline", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = io.WriteString(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 0\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n"+
					"go_goroutines 95\n",
			)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 80, true })
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
		awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

		h.mu.RLock()
		gotFD, gotG := h.fdBefore, h.goroutinesBefore
		h.mu.RUnlock()
		if gotFD != 20 || gotG != 40 {
			t.Fatalf("baselines overwritten without exporter activity: fdBefore=%d goroutinesBefore=%d, want 20 / 40", gotFD, gotG)
		}
	})

	t.Run("waits_for_quiesced_inflight_and_queue_before_sampling", func(t *testing.T) {
		t.Parallel()
		var scrapes atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := scrapes.Add(1)
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			if n <= 3 {
				_, _ = io.WriteString(w,
					"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
						"otelcol_exporter_queue_size{exporter=\"bigquery\"} 2\n"+
						"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 3\n"+
						"go_goroutines 95\n",
				)
				return
			}
			_, _ = io.WriteString(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n"+
					"go_goroutines 50\n",
			)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) {
			if scrapes.Load() <= 3 {
				return 80, true
			}
			return 25, true
		})
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
		awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

		h.mu.RLock()
		gotFD, gotG := h.fdBefore, h.goroutinesBefore
		h.mu.RUnlock()
		if gotFD != 25 || gotG != 50 {
			t.Fatalf("warm re-baseline sampled under load: fdBefore=%d goroutinesBefore=%d, want quiesced 25 / 50", gotFD, gotG)
		}
	})

	for _, tc := range []struct {
		name     string
		queue    int
		inflight int
	}{
		{name: "never_quiescing_queue_only_loaded_pipeline_retains_eager_baseline", queue: 2, inflight: 0},
		{name: "never_quiescing_inflight_only_loaded_pipeline_retains_eager_baseline", queue: 0, inflight: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain; version=0.0.4")
				_, _ = fmt.Fprintf(w,
					"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
						"otelcol_exporter_queue_size{exporter=\"bigquery\"} %d\n"+
						"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} %d\n"+
						"go_goroutines 95\n",
					tc.queue, tc.inflight,
				)
			}))
			t.Cleanup(srv.Close)

			h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 80, true })
			h.postRestartBatches.Store(1)
			startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
			awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

			h.mu.RLock()
			gotFD, gotG := h.fdBefore, h.goroutinesBefore
			h.mu.RUnlock()
			if gotFD != 20 || gotG != 40 {
				t.Fatalf("permanently loaded pipeline overwrote eager baseline: fdBefore=%d goroutinesBefore=%d, want 20 / 40", gotFD, gotG)
			}
		})
	}

	t.Run("failed_warm_fd_probe_fails_closed", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = io.WriteString(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n"+
					"go_goroutines 48\n",
			)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 0, false })
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
		awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

		if d, ok := h.ComputeFDDelta(25, true); ok {
			t.Fatalf("ComputeFDDelta() = (%d, true) after failed warm FD probe, want (0, false) fail-closed", d)
		}
		if d, ok := h.ComputeGoroutineDelta(48, true); !ok || d != 0 {
			t.Fatalf("ComputeGoroutineDelta(48) = (%d, %v), want (0, true) when warm metrics succeeded", d, ok)
		}
	})

	t.Run("failed_warm_metrics_scrape_fails_closed", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 25, true })
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
		awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

		if d, ok := h.ComputeFDDelta(25, true); ok {
			t.Fatalf("ComputeFDDelta() = (%d, true) after failed warm /metrics scrape, want (0, false) fail-closed", d)
		}
		if d, ok := h.ComputeGoroutineDelta(45, true); ok {
			t.Fatalf("ComputeGoroutineDelta() = (%d, true) after failed warm /metrics scrape, want (0, false) fail-closed", d)
		}
	})

	t.Run("warm_metrics_missing_goroutines_after_startup_fails_closed", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = io.WriteString(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n",
			)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 25, true })
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
		awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

		if d, ok := h.ComputeGoroutineDelta(45, true); ok {
			t.Fatalf("ComputeGoroutineDelta() = (%d, true) when warm scrape omitted go_goroutines after startup exposed it, want (0, false)", d)
		}
		if d, ok := h.ComputeFDDelta(25, true); !ok || d != 0 {
			t.Fatalf("ComputeFDDelta(25) = (%d, %v), want (0, true) when warm FD probe succeeded", d, ok)
		}
	})

	t.Run("stop_idle_metrics_scrape_error_fails_closed", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 25, true })
		startWarmRebaseline(t, h, metricsAddr, doneCh, 50*time.Millisecond)
		h.finishWarmRebaseline()

		if d, ok := h.ComputeFDDelta(25, true); ok {
			t.Fatalf("ComputeFDDelta() = (%d, true) after failed stopIdleCh /metrics scrape, want (0, false) fail-closed", d)
		}
		if d, ok := h.ComputeGoroutineDelta(45, true); ok {
			t.Fatalf("ComputeGoroutineDelta() = (%d, true) after failed stopIdleCh /metrics scrape, want (0, false) fail-closed", d)
		}
	})

	t.Run("warm_metrics_without_goroutines_when_startup_lacked_goroutines_keeps_fd_ok", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = io.WriteString(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n",
			)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 25, true })
		h.goroutinesBefore = 0
		h.goroutinesBeforeOK = false
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 10*time.Millisecond)
		awaitTestbenchWaitGroup(t, &h.warmWg, 10*time.Second, "warm rebaseline goroutine")

		if d, ok := h.ComputeFDDelta(25, true); !ok || d != 0 {
			t.Fatalf("ComputeFDDelta(25) = (%d, %v), want (0, true)", d, ok)
		}
		if d, ok := h.ComputeGoroutineDelta(45, true); ok {
			t.Fatalf("ComputeGoroutineDelta(45) = (%d, true), want (0, false) when startup lacked goroutines", d)
		}
	})

	t.Run("restart_meets_inflight_warm_after_first_export", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = io.WriteString(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
					"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n"+
					"go_goroutines 48\n",
			)
		}))
		t.Cleanup(srv.Close)

		h, metricsAddr, doneCh := newTestHandle(t, srv.URL, func(int) (int, bool) { return 24, true })
		h.postRestartBatches.Store(1)
		startWarmRebaseline(t, h, metricsAddr, doneCh, 60*time.Millisecond)
		// Simulate Restart() beginning while runWarmRebaseline is mid-settle:
		// restarting=true and finishWarmRebaseline() must let the active
		// replacement's warm baseline finish instead of discarding it.
		// Intentional delay interleaves restarting=true inside the 60ms settle window.
		if !waitTestbenchDelay(t.Context(), 15*time.Millisecond) {
			t.Fatalf("test context cancelled during mid-settle delay: %v", t.Context().Err())
		}
		h.restarting.Store(true)
		h.finishWarmRebaseline()

		h.mu.RLock()
		gotFD, gotG, gotPending := h.fdBefore, h.goroutinesBefore, h.pendingWarmGen
		h.mu.RUnlock()
		if gotFD != 24 || gotG != 48 || gotPending != 0 {
			t.Fatalf("restart meeting in-flight warm: fdBefore=%d goroutinesBefore=%d pendingWarmGen=%d, want 24 / 48 / 0", gotFD, gotG, gotPending)
		}
	})
}

func TestRecordAcceptedGenerationGuard(t *testing.T) {
	t.Parallel()

	dummyConn, err := grpc.NewClient("passthrough:///127.0.0.1:0", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = dummyConn.Close() }()

	h := &collectorRuntimeHandle{
		conn:       dummyConn,
		generation: 1,
		trafficCh:  make(chan struct{}, 1),
	}
	h.inflightCond = sync.NewCond(&h.inflightMu)

	oldGen, conn, _, _, _ := h.beginRPC()
	if conn == nil || oldGen != 1 {
		t.Fatalf("beginRPC() = (gen=%d, conn=%v), want (1, non-nil)", oldGen, conn)
	}

	// Simulate Restart() advancing the active generation and resetting
	// postRestartBatches before the old-generation RPC completes.
	h.mu.Lock()
	h.generation = 2
	h.postRestartBatches.Store(0)
	h.mu.Unlock()

	h.RecordAccepted(oldGen, 4)
	h.endRPC()

	if got := h.totalSubmitted.Load(); got != 4 {
		t.Fatalf("totalSubmitted = %d, want 4", got)
	}
	if got := h.postRestartBatches.Load(); got != 0 {
		t.Fatalf("postRestartBatches = %d after stale pre-restart RecordAccepted(gen=%d), want 0", got, oldGen)
	}
	select {
	case <-h.trafficCh:
		t.Fatal("stale pre-restart RecordAccepted unexpectedly notified trafficCh for replacement generation")
	default:
	}

	// A new-generation RPC must credit postRestartBatches and notify trafficCh.
	curGen, conn2, _, _, _ := h.beginRPC()
	if conn2 == nil || curGen != 2 {
		t.Fatalf("second beginRPC() = (gen=%d, conn=%v), want (2, non-nil)", curGen, conn2)
	}
	h.RecordAccepted(curGen, 6)
	h.endRPC()

	if got := h.totalSubmitted.Load(); got != 10 {
		t.Fatalf("totalSubmitted = %d, want 10", got)
	}
	if got := h.postRestartBatches.Load(); got != 1 {
		t.Fatalf("postRestartBatches = %d after current-generation RecordAccepted(gen=%d), want 1", got, curGen)
	}
	select {
	case <-h.trafficCh:
	default:
		t.Fatal("current-generation RecordAccepted did not notify trafficCh")
	}
}

func TestBQReconciliationUnresolvedResultsPreservesNegativeAnomalies(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		values []*int64
		want   *int64
	}{
		{name: "zero_and_negative", values: []*int64{int64Ptr(0), int64Ptr(-2)}, want: int64Ptr(-2)},
		{name: "multiple_negatives_picks_most_negative", values: []*int64{int64Ptr(-1), int64Ptr(-3)}, want: int64Ptr(-3)},
		{name: "nil_and_negative", values: []*int64{nil, int64Ptr(-2)}, want: int64Ptr(-2)},
		{name: "negative_and_positive_prefers_positive_leak", values: []*int64{int64Ptr(-2), int64Ptr(4)}, want: int64Ptr(4)},
		{name: "all_zero", values: []*int64{int64Ptr(0), int64Ptr(0)}, want: int64Ptr(0)},
		{name: "nil_and_zero_stays_nil", values: []*int64{nil, int64Ptr(0)}, want: nil},
	}

	for _, tc := range cases {
		t.Run("apply/"+tc.name, func(t *testing.T) {
			inputs := make([]bqReconcileSignalInput, len(tc.values))
			for i, v := range tc.values {
				inputs[i] = bqReconcileSignalInput{
					Signal:            fmt.Sprintf("sig%d", i),
					UnresolvedResults: v,
				}
			}
			summary := &BQReconciliationSummary{Enabled: true}
			applyReconcileStabilityAssertions(summary, inputs)
			if tc.want == nil {
				if summary.UnresolvedResults != nil {
					t.Fatalf("UnresolvedResults = %d, want nil", *summary.UnresolvedResults)
				}
				return
			}
			if summary.UnresolvedResults == nil {
				t.Fatalf("UnresolvedResults = nil, want %d", *tc.want)
			}
			if *summary.UnresolvedResults != *tc.want {
				t.Fatalf("UnresolvedResults = %d, want %d", *summary.UnresolvedResults, *tc.want)
			}
		})

		t.Run("aggregate/"+tc.name, func(t *testing.T) {
			results := make([]SignalResult, len(tc.values))
			for i, v := range tc.values {
				results[i] = SignalResult{
					Signal: fmt.Sprintf("sig%d", i),
					BQReconciliation: &BQReconciliationSummary{
						Enabled:           true,
						Source:            "bigquery",
						UnresolvedResults: v,
					},
				}
			}
			agg := aggregateBQReconciliations(RunnerConfig{ProjectID: "p", DatasetID: "d"}, results)
			if tc.want == nil {
				if agg.UnresolvedResults != nil {
					t.Fatalf("UnresolvedResults = %d, want nil", *agg.UnresolvedResults)
				}
				return
			}
			if agg.UnresolvedResults == nil {
				t.Fatalf("UnresolvedResults = nil, want %d", *tc.want)
			}
			if *agg.UnresolvedResults != *tc.want {
				t.Fatalf("UnresolvedResults = %d, want %d", *agg.UnresolvedResults, *tc.want)
			}
		})
	}
}

func TestCollectorSoakForwardsMaxNestingDepthToBenchRedactor(t *testing.T) {
	verifyGoRace := enableFakeCollectorFastRaceExit(t)
	t.Setenv("GO_WANT_FAKE_COLLECTOR", "normal")
	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	const wantDepth = 5
	cfgPath := filepath.Join(t.TempDir(), "collector-redaction-max-nesting.yaml")
	collectorYAML := fmt.Sprintf(`extensions:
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
    limits:
      max_nesting_depth: %d
    redaction:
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
`, wantDepth)
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu          sync.Mutex
		calls       int
		gotDepth    int
		gotOK       bool
		gotRedactor *redact.Redactor
	)
	hook := func(_ bigqueryexporter.RedactionConfig, maxNestingDepth int, rd *redact.Redactor, ok bool) {
		mu.Lock()
		calls++
		gotDepth = maxNestingDepth
		gotOK = ok
		gotRedactor = rd
		mu.Unlock()
	}
	buildBenchRedactorHook.Store(&hook)
	t.Cleanup(func() { buildBenchRedactorHook.Store(nil) })

	probes := collectorProcessSampler{
		readMemMB: func(int) (float64, float64, bool) { return 64.0, 64.0, true },
		readFDs:   func(int) (int, bool) { return 16, true },
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Redaction:       true,
		Workers:         1,
		BatchSize:       2,
		maxBatches:      1,
		Duration:        2 * time.Second,
		CallTimeout:     5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	_, softErr, hardErr := runCollectorSingleSignalWithProbes(ctx, cfg, "logs", nil, probes)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithProbes hardErr=%v softErr=%v", hardErr, softErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("buildBenchRedactor calls = %d, want 1", calls)
	}
	if !gotOK || gotRedactor == nil {
		t.Fatalf("buildBenchRedactor returned (%v, %v), want non-nil, true", gotRedactor, gotOK)
	}
	if gotDepth != wantDepth {
		t.Fatalf("collector_soak passed maxNestingDepth = %d to buildBenchRedactor, want %d", gotDepth, wantDepth)
	}
	if gotRedactor.MaxNestingDepth() != wantDepth {
		t.Fatalf("redactor.MaxNestingDepth() = %d, want %d", gotRedactor.MaxNestingDepth(), wantDepth)
	}
	verifyGoRace(1)
}
