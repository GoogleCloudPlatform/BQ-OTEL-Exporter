// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestExtendedSoakMetricsJSONPointerEncoding(t *testing.T) {
	t.Parallel()

	t.Run("explicit_zero_values_are_serialized", func(t *testing.T) {
		t.Parallel()
		start := 120.0
		end := 120.0
		slope := 0.0
		drift := 0.0
		gDelta := 0
		fdDelta := 0
		unresolved := int64(0)

		res := SignalResult{
			Signal: "logs",
			Mode:   ModeCollector,
			Memory: MemorySummary{
				SysMB:           120.0,
				PeakRSSMB:       125.0,
				RSSStartMB:      &start,
				RSSEndMB:        &end,
				RSSSlopeMBPerHr: &slope,
				RSSDriftPct:     &drift,
				GoroutineDelta:  &gDelta,
				FDDelta:         &fdDelta,
			},
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows:  1000,
				UnresolvedResults: &unresolved,
			},
		}

		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("json.Marshal(SignalResult): %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		mem, ok := doc["memory"].(map[string]any)
		if !ok {
			t.Fatalf("missing memory object in %s", string(raw))
		}
		for key, want := range map[string]float64{
			"rss_start_mb":        120.0,
			"rss_end_mb":          120.0,
			"rss_slope_mb_per_hr": 0.0,
			"rss_drift_pct":       0.0,
			"goroutine_delta":     0.0,
			"fd_delta":            0.0,
		} {
			got, exists := mem[key]
			if !exists {
				t.Errorf("memory.%s omitted for explicit zero/non-zero pointer in %s", key, string(raw))
				continue
			}
			gotNum, ok := got.(float64)
			if !ok || gotNum != want {
				t.Errorf("memory.%s = %v (%T), want %v", key, got, got, want)
			}
		}

		telem, ok := doc["telemetry"].(map[string]any)
		if !ok {
			t.Fatalf("missing telemetry object in %s", string(raw))
		}
		gotUnres, exists := telem["unresolved_results"]
		if !exists {
			t.Fatalf("telemetry.unresolved_results omitted for explicit zero pointer in %s", string(raw))
		}
		if gotNum, ok := gotUnres.(float64); !ok || gotNum != 0 {
			t.Errorf("telemetry.unresolved_results = %v (%T), want 0", gotUnres, gotUnres)
		}
	})

	t.Run("nil_pointers_are_omitted", func(t *testing.T) {
		t.Parallel()
		res := SignalResult{
			Signal: "logs",
			Mode:   ModeBQFake,
			Memory: MemorySummary{
				SysMB:     64.0,
				PeakRSSMB: 80.0,
			},
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 100,
			},
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("json.Marshal(SignalResult): %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		mem := doc["memory"].(map[string]any)
		for _, key := range []string{
			"rss_start_mb",
			"rss_end_mb",
			"rss_slope_mb_per_hr",
			"rss_drift_pct",
			"goroutine_delta",
			"fd_delta",
		} {
			if _, exists := mem[key]; exists {
				t.Errorf("memory.%s unexpectedly present for nil pointer in %s", key, string(raw))
			}
		}
		telem := doc["telemetry"].(map[string]any)
		if _, exists := telem["unresolved_results"]; exists {
			t.Errorf("telemetry.unresolved_results unexpectedly present for nil pointer in %s", string(raw))
		}
	})
}

func TestRSSTrackerOLSSlopeAndDrift(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	t.Run("zero_slope_and_drift", func(t *testing.T) {
		t.Parallel()
		var tr rssTracker
		tr.Add(t0, 150.0)
		tr.Add(t0.Add(15*time.Minute), 150.0)
		tr.Add(t0.Add(30*time.Minute), 150.0)
		tr.Add(t0.Add(60*time.Minute), 150.0)
		start, end, slope, drift := tr.Summary()
		if start == nil || *start != 150.0 {
			t.Fatalf("start = %v, want 150.0", start)
		}
		if end == nil || *end != 150.0 {
			t.Fatalf("end = %v, want 150.0", end)
		}
		if slope == nil || *slope != 0.0 || math.Signbit(*slope) {
			t.Fatalf("slope = %v, want +0.0", slope)
		}
		if drift == nil || *drift != 0.0 || math.Signbit(*drift) {
			t.Fatalf("drift = %v, want +0.0", drift)
		}
	})

	t.Run("positive_leak_slope_and_drift", func(t *testing.T) {
		t.Parallel()
		var tr rssTracker
		// Linear 10 MiB/hr growth starting from 100 MiB over 1 hour.
		tr.Add(t0, 100.0)
		tr.Add(t0.Add(20*time.Minute), 103.333333)
		tr.Add(t0.Add(40*time.Minute), 106.666667)
		tr.Add(t0.Add(60*time.Minute), 110.0)
		start, end, slope, drift := tr.Summary()
		if start == nil || *start != 100.0 || end == nil || *end != 110.0 {
			t.Fatalf("start/end = (%v, %v), want (100, 110)", start, end)
		}
		if slope == nil || math.Abs(*slope-10.0) > 0.02 {
			t.Fatalf("slope = %v, want ~10.0", slope)
		}
		if drift == nil || math.Abs(*drift-10.0) > 0.02 {
			t.Fatalf("drift = %v, want ~10.0", drift)
		}
	})

	t.Run("negative_gc_drop", func(t *testing.T) {
		t.Parallel()
		var tr rssTracker
		tr.Add(t0, 200.0)
		tr.Add(t0.Add(30*time.Minute), 196.0)
		tr.Add(t0.Add(60*time.Minute), 192.0)
		start, end, slope, drift := tr.Summary()
		if start == nil || *start != 200.0 || end == nil || *end != 192.0 {
			t.Fatalf("start/end = (%v, %v), want (200, 192)", start, end)
		}
		if slope == nil || math.Abs(*slope-(-8.0)) > 0.02 {
			t.Fatalf("slope = %v, want -8.0", slope)
		}
		if drift == nil || math.Abs(*drift-(-4.0)) > 0.02 {
			t.Fatalf("drift = %v, want -4.0", drift)
		}
	})

	t.Run("single_sample_omits_derived_metrics", func(t *testing.T) {
		t.Parallel()
		var tr rssTracker
		tr.Add(t0, 128.0)
		start, end, slope, drift := tr.Summary()
		if start != nil || end != nil || slope != nil || drift != nil {
			t.Fatalf("single sample Summary() = (%v, %v, %v, %v), want all nil", start, end, slope, drift)
		}
	})

	t.Run("identical_timestamps_omits_slope_without_nan_or_inf", func(t *testing.T) {
		t.Parallel()
		var tr rssTracker
		tr.Add(t0, 100.0)
		tr.Add(t0, 101.0)
		start, end, slope, drift := tr.Summary()
		if start == nil || *start != 100.0 || end == nil || *end != 101.0 {
			t.Fatalf("start/end = (%v, %v), want (100, 101)", start, end)
		}
		if slope != nil {
			t.Fatalf("slope = %v, want nil on identical timestamps", *slope)
		}
		if drift == nil || math.Abs(*drift-1.0) > 0.02 {
			t.Fatalf("drift = %v, want 1.0", drift)
		}
	})

	t.Run("non_positive_and_non_finite_samples_ignored", func(t *testing.T) {
		t.Parallel()
		var tr rssTracker
		tr.Add(t0, 0)
		tr.Add(t0.Add(time.Minute), -5)
		tr.Add(t0.Add(2*time.Minute), math.NaN())
		tr.Add(t0.Add(3*time.Minute), math.Inf(1))
		tr.Add(t0.Add(4*time.Minute), 100.0)
		tr.Add(t0.Add(64*time.Minute), 102.0)
		start, end, slope, drift := tr.Summary()
		if start == nil || *start != 100.0 || end == nil || *end != 102.0 {
			t.Fatalf("start/end = (%v, %v), want (100, 102)", start, end)
		}
		if slope == nil || math.Abs(*slope-2.0) > 0.02 {
			t.Fatalf("slope = %v, want 2.0", slope)
		}
		if drift == nil || math.Abs(*drift-2.0) > 0.02 {
			t.Fatalf("drift = %v, want 2.0", drift)
		}
	})
}

func TestReadPIDOpenFDsFromProcRoot(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	fdDir := filepath.Join(procRoot, "4242", "fd")
	if err := os.MkdirAll(fdDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0", "1", "2", "3", "4"} {
		if err := os.WriteFile(filepath.Join(fdDir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, ok := readPIDOpenFDsFromProcRoot(procRoot, 4242)
	if !ok || got != 5 {
		t.Fatalf("readPIDOpenFDsFromProcRoot(4242) = (%d, %v), want (5, true)", got, ok)
	}
	if got, ok := readPIDOpenFDsFromProcRoot(procRoot, 0); ok || got != 0 {
		t.Fatalf("readPIDOpenFDsFromProcRoot(0) = (%d, %v), want (0, false)", got, ok)
	}
	if got, ok := readPIDOpenFDsFromProcRoot(procRoot, 99999); ok || got != 0 {
		t.Fatalf("readPIDOpenFDsFromProcRoot(missing) = (%d, %v), want (0, false)", got, ok)
	}
}

func TestParseCollectorPrometheusExtendedMetrics(t *testing.T) {
	t.Parallel()

	t.Run("healthy_scrape_sets_explicit_zero_unresolved_and_parses_goroutines_and_rss", func(t *testing.T) {
		t.Parallel()
		body := strings.Join([]string{
			`otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery",signal="logs"} 500`,
			`otelcol_exporter_bigquery_inflight_requests{exporter="bigquery",signal="logs"} 0`,
			`otelcol_process_memory_rss 157286400`,
			`go_goroutines 42`,
		}, "\n")
		sample := parseCollectorPrometheusMetrics(body, "logs", "bigquery")
		if sample.Telemetry.UnresolvedResults == nil || *sample.Telemetry.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %v, want explicit 0", sample.Telemetry.UnresolvedResults)
		}
		if !sample.HasGoroutines || sample.Goroutines != 42 {
			t.Fatalf("Goroutines = (%d, %v), want (42, true)", sample.Goroutines, sample.HasGoroutines)
		}
		if sample.MemoryRSSBytes != 157286400 {
			t.Fatalf("MemoryRSSBytes = %d, want 157286400", sample.MemoryRSSBytes)
		}
	})

	t.Run("nonzero_unresolved_results_sums_stream_roles_and_preserves_end_level", func(t *testing.T) {
		t.Parallel()
		beforeBody := strings.Join([]string{
			`otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery",signal="spans"} 100`,
			`otelcol_exporter_bigquery_unresolved_results{exporter="bigquery",signal="spans",stream_role="primary"} 1`,
			`process_runtime_go_goroutines 30`,
		}, "\n")
		afterBody := strings.Join([]string{
			`otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery",signal="spans"} 600`,
			`otelcol_exporter_bigquery_unresolved_results{exporter="bigquery",signal="spans",stream_role="primary"} 2`,
			`otelcol_exporter_bigquery_unresolved_results{exporter="bigquery",signal="spans",stream_role="quarantine"} 1`,
			`otelcol_exporter_bigquery_unresolved_results{exporter="bigquery",signal="logs",stream_role="primary"} 9`,
			`process_runtime_go_goroutines 35`,
		}, "\n")
		before := parseCollectorPrometheusMetrics(beforeBody, "traces", "bigquery")
		after := parseCollectorPrometheusMetrics(afterBody, "traces", "bigquery")
		delta, _ := diffCollectorTelemetry(before, after)
		// UnresolvedResults is an UpDownCounter (current level), not subtracted.
		if delta.UnresolvedResults == nil || *delta.UnresolvedResults != 3 {
			t.Fatalf("diffCollectorTelemetry UnresolvedResults = %v, want 3", delta.UnresolvedResults)
		}
		if !before.HasGoroutines || before.Goroutines != 30 || !after.HasGoroutines || after.Goroutines != 35 {
			t.Fatalf("goroutines before=(%d,%v) after=(%d,%v), want (30,true)/(35,true)", before.Goroutines, before.HasGoroutines, after.Goroutines, after.HasGoroutines)
		}
	})

	t.Run("scrape_without_goroutines_leaves_has_goroutines_false", func(t *testing.T) {
		t.Parallel()
		body := `otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery",signal="logs"} 50` + "\n"
		sample := parseCollectorPrometheusMetrics(body, "logs", "bigquery")
		if sample.HasGoroutines {
			t.Fatalf("HasGoroutines = true, want false when no goroutine metric is present")
		}
		if sample.Telemetry.UnresolvedResults == nil || *sample.Telemetry.UnresolvedResults != 0 {
			t.Fatalf("UnresolvedResults = %v, want explicit 0", sample.Telemetry.UnresolvedResults)
		}
	})

	t.Run("unrelated_scrape_leaves_unresolved_results_nil", func(t *testing.T) {
		t.Parallel()
		body := "go_goroutines 12\n"
		sample := parseCollectorPrometheusMetrics(body, "logs", "bigquery")
		if sample.Telemetry.UnresolvedResults != nil {
			t.Fatalf("UnresolvedResults = %v, want nil on scrape lacking exporter series", *sample.Telemetry.UnresolvedResults)
		}
	})
}

func TestExtractTelemetrySnapshotUnresolvedResults(t *testing.T) {
	t.Parallel()
	rm := metricdata.ResourceMetrics{
		ScopeMetrics: []metricdata.ScopeMetrics{{
			Metrics: []metricdata.Metrics{
				{
					Name: "otelcol_exporter_bigquery_acknowledged_rows",
					Data: metricdata.Sum[int64]{
						DataPoints: []metricdata.DataPoint[int64]{{Value: 50}},
					},
				},
				{
					Name: "otelcol_exporter_bigquery_unresolved_results",
					Data: metricdata.Sum[int64]{
						DataPoints: []metricdata.DataPoint[int64]{{Value: 2}},
					},
				},
			},
		}},
	}
	snap := extractTelemetrySnapshot(rm)
	if snap.UnresolvedResults == nil || *snap.UnresolvedResults != 2 {
		t.Fatalf("extractTelemetrySnapshot UnresolvedResults = %v, want 2", snap.UnresolvedResults)
	}
	before := TelemetrySnapshot{AcknowledgedRows: 10, UnresolvedResults: int64Ptr(1)}
	diff := subtractTelemetrySnapshot(snap, before)
	if diff.UnresolvedResults == nil || *diff.UnresolvedResults != 2 {
		t.Fatalf("subtractTelemetrySnapshot UnresolvedResults = %v, want end-level 2", diff.UnresolvedResults)
	}
}

func TestCollectorSoakProbesAndThresholdScriptEndToEnd(t *testing.T) {
	binPath := configureCollectorHelperEnv(t, "ok")
	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	const collectorYAML = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
exporters:
  bigquery:
    project: test-proj
    dataset: test_ds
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
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	runWithProbes := func(t *testing.T, rssFn func(step int) float64, fdBefore, fdAfter int) SignalResult {
		t.Helper()
		var rssIdx atomic.Int64
		var fdIdx atomic.Int64
		baseTime := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		probes := collectorProcessSampler{
			now: func() time.Time {
				step := rssIdx.Load()
				return baseTime.Add(time.Duration(step) * 15 * time.Minute)
			},
			readMemMB: func(int) (float64, float64, bool) {
				i := int(rssIdx.Add(1) - 1)
				v := rssFn(i)
				return v, v, true
			},
			readFDs: func(int) (int, bool) {
				if fdIdx.Add(1) == 1 {
					return fdBefore, true
				}
				return fdAfter, true
			},
		}

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    binPath,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       10,
			Duration:        250 * time.Millisecond,
			WarmupDuration:  0,
			CallTimeout:     5 * time.Second,
			Soak:            false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}
		res, softErr, hardErr := runCollectorSingleSignalWithProbes(t.Context(), cfg, "logs", nil, probes)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr = %v (soft=%v)", hardErr, softErr)
		}
		if softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes softErr = %v", softErr)
		}
		return res
	}

	zeroLeakRes := runWithProbes(t, func(int) float64 { return 128.0 }, 24, 24)
	if zeroLeakRes.Memory.RSSStartMB == nil || *zeroLeakRes.Memory.RSSStartMB != 128.0 {
		t.Fatalf("zeroLeak RSSStartMB = %v, want 128.0", zeroLeakRes.Memory.RSSStartMB)
	}
	if zeroLeakRes.Memory.RSSEndMB == nil || *zeroLeakRes.Memory.RSSEndMB != 128.0 {
		t.Fatalf("zeroLeak RSSEndMB = %v, want 128.0", zeroLeakRes.Memory.RSSEndMB)
	}
	if zeroLeakRes.Memory.RSSSlopeMBPerHr == nil || *zeroLeakRes.Memory.RSSSlopeMBPerHr != 0.0 {
		t.Fatalf("zeroLeak RSSSlopeMBPerHr = %v, want 0.0", zeroLeakRes.Memory.RSSSlopeMBPerHr)
	}
	if zeroLeakRes.Memory.RSSDriftPct == nil || *zeroLeakRes.Memory.RSSDriftPct != 0.0 {
		t.Fatalf("zeroLeak RSSDriftPct = %v, want 0.0", zeroLeakRes.Memory.RSSDriftPct)
	}
	if zeroLeakRes.Memory.FDDelta == nil || *zeroLeakRes.Memory.FDDelta != 0 {
		t.Fatalf("zeroLeak FDDelta = %v, want 0", zeroLeakRes.Memory.FDDelta)
	}
	if zeroLeakRes.Memory.GoroutineDelta != nil {
		t.Fatalf("zeroLeak GoroutineDelta = %v, want nil when collector omits goroutine gauge", *zeroLeakRes.Memory.GoroutineDelta)
	}
	if zeroLeakRes.Telemetry.UnresolvedResults == nil || *zeroLeakRes.Telemetry.UnresolvedResults != 0 {
		t.Fatalf("zeroLeak UnresolvedResults = %v, want 0", zeroLeakRes.Telemetry.UnresolvedResults)
	}

	leakingRes := runWithProbes(t, func(i int) float64 { return 100.0 + 5.0*float64(i) }, 24, 27)
	if leakingRes.Memory.RSSSlopeMBPerHr == nil || *leakingRes.Memory.RSSSlopeMBPerHr <= 5.0 {
		t.Fatalf("leaking RSSSlopeMBPerHr = %v, want > 5.0", leakingRes.Memory.RSSSlopeMBPerHr)
	}
	if leakingRes.Memory.RSSDriftPct == nil || *leakingRes.Memory.RSSDriftPct <= 5.0 {
		t.Fatalf("leaking RSSDriftPct = %v, want > 5.0", leakingRes.Memory.RSSDriftPct)
	}
	if leakingRes.Memory.FDDelta == nil || *leakingRes.Memory.FDDelta != 3 {
		t.Fatalf("leaking FDDelta = %v, want 3", leakingRes.Memory.FDDelta)
	}

	if runtime.GOOS == "windows" {
		t.Skip("check_soak_thresholds.sh end-to-end execution requires POSIX bash and python3")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash not found: %v", err)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not found: %v", err)
	}

	checker := filepath.Join(testsupport.RepoRoot(t), "scripts", "check_soak_thresholds.sh")
	runChecker := func(t *testing.T, sr SignalResult, extraEnv ...string) (string, error) {
		t.Helper()
		// Scale duration/elapsed to the 60s soak floor so the real threshold script
		// exercises all extended-metric checks directly on marshaled testbench JSON.
		sr.ElapsedSeconds = 65.0
		rep := BenchmarkReport{
			Config: RunnerConfig{
				Mode:     ModeCollector,
				Soak:     true,
				Duration: 65 * time.Second,
				Signals:  []string{"logs"},
			},
			Results: []SignalResult{sr},
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		reportPath := filepath.Join(t.TempDir(), "soak-report.json")
		if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", checker, reportPath)
		cmd.Env = append([]string{
			"PATH=" + os.Getenv("PATH"),
			"SOAK_TARGET=bqfake",
			"SOAK_REQUIRE_EXTENDED_METRICS=1",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR=5.0",
			"SOAK_MAX_RSS_DRIFT_PCT=5.0",
		}, extraEnv...)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	// Zero-leak collector report without go_goroutines passes when SOAK_REQUIRE_GOROUTINE_DELTA=0.
	if out, err := runChecker(t, zeroLeakRes, "SOAK_REQUIRE_GOROUTINE_DELTA=0"); err != nil {
		t.Fatalf("check_soak_thresholds.sh failed on zero-leak collector report: %v\n%s", err, out)
	}
	// With explicit GoroutineDelta=0 it also passes strict SOAK_REQUIRE_EXTENDED_METRICS=1 default.
	zeroWithGoroutine := zeroLeakRes
	zeroG := 0
	zeroWithGoroutine.Memory.GoroutineDelta = &zeroG
	if out, err := runChecker(t, zeroWithGoroutine); err != nil {
		t.Fatalf("check_soak_thresholds.sh failed on zero-leak report with goroutine_delta=0: %v\n%s", err, out)
	}
	// Negative FD and goroutine deltas (e.g. idle connection reclamation) pass.
	reclaimedRes := zeroWithGoroutine
	negFD := -2
	negG := -4
	reclaimedRes.Memory.FDDelta = &negFD
	reclaimedRes.Memory.GoroutineDelta = &negG
	if out, err := runChecker(t, reclaimedRes); err != nil {
		t.Fatalf("check_soak_thresholds.sh failed on negative reclaimed fd/goroutine deltas: %v\n%s", err, out)
	}
	// Leaking report fails closed on slope, drift, and fd_delta.
	if out, err := runChecker(t, leakingRes, "SOAK_REQUIRE_GOROUTINE_DELTA=0"); err == nil {
		t.Fatalf("check_soak_thresholds.sh unexpectedly passed on leaking report:\n%s", out)
	} else {
		for _, want := range []string{"rss_slope_mb_per_hr", "rss_drift_pct", "fd_delta=3, want <= 0"} {
			if !strings.Contains(out, want) {
				t.Errorf("leaking report failure output missing %q:\n%s", want, out)
			}
		}
	}
	// Non-zero unresolved_results fails closed.
	unresRes := zeroWithGoroutine
	u := int64(2)
	unresRes.Telemetry.UnresolvedResults = &u
	if out, err := runChecker(t, unresRes); err == nil || !strings.Contains(out, "telemetry.unresolved_results=2") {
		t.Fatalf("expected unresolved_results=2 failure, got err=%v out=%s", err, out)
	}

	// Non-soak (WarmupDuration == 0) collector run without injected probes omits cold-start extended memory metrics.
	coldCfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    binPath,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       10,
		Duration:        150 * time.Millisecond,
		WarmupDuration:  0,
		CallTimeout:     5 * time.Second,
	}
	if err := coldCfg.Normalize(); err != nil {
		t.Fatalf("coldCfg.Normalize(): %v", err)
	}
	coldRes, softErr, hardErr := runCollectorSingleSignalWithFake(t.Context(), coldCfg, "logs", nil)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake cold run err: hard=%v soft=%v", hardErr, softErr)
	}
	if coldRes.Memory.RSSStartMB != nil || coldRes.Memory.RSSEndMB != nil ||
		coldRes.Memory.RSSSlopeMBPerHr != nil || coldRes.Memory.RSSDriftPct != nil ||
		coldRes.Memory.GoroutineDelta != nil || coldRes.Memory.FDDelta != nil {
		t.Fatalf("cold non-soak collector run unexpectedly populated extended memory pointers: %+v", coldRes.Memory)
	}
	if coldRes.Telemetry.UnresolvedResults == nil || *coldRes.Telemetry.UnresolvedResults != 0 {
		t.Fatalf("cold collector run UnresolvedResults = %v, want explicit 0", coldRes.Telemetry.UnresolvedResults)
	}
}

func TestSingleProcessBQFakeOmitsCollectorExtendedMemoryAndPassesThresholds(t *testing.T) {
	t.Parallel()
	cfg := RunnerConfig{
		Mode:           ModeBQFake,
		ProjectID:      "test-proj",
		DatasetID:      "test_ds",
		Location:       "US",
		Signals:        []string{"logs"},
		Workers:        1,
		BatchSize:      10,
		Duration:       150 * time.Millisecond,
		WarmupDuration: 50 * time.Millisecond,
		CallTimeout:    5 * time.Second,
	}
	rep, err := Run(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Run(ModeBQFake): %v", err)
	}
	if len(rep.Results) != 1 {
		t.Fatalf("len(rep.Results) = %d, want 1", len(rep.Results))
	}
	res := rep.Results[0]
	if res.Memory.RSSStartMB != nil || res.Memory.RSSEndMB != nil ||
		res.Memory.RSSSlopeMBPerHr != nil || res.Memory.RSSDriftPct != nil ||
		res.Memory.GoroutineDelta != nil || res.Memory.FDDelta != nil {
		t.Fatalf("single-process ModeBQFake must leave extended memory pointers nil, got %+v", res.Memory)
	}
	if res.Telemetry.UnresolvedResults == nil || *res.Telemetry.UnresolvedResults != 0 {
		t.Errorf("single-process ModeBQFake Telemetry.UnresolvedResults = %v, want explicit 0", res.Telemetry.UnresolvedResults)
	}

	t.Run("passes_check_soak_thresholds", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("check_soak_thresholds.sh end-to-end execution requires POSIX bash and python3")
		}
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skipf("bash not found: %v", err)
		}
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skipf("python3 not found: %v", err)
		}
		// Real check_soak_thresholds.sh must pass on single-process ModeBQFake reports
		// without failing on cold-start in-process RSS/goroutine noise.
		rep.Config.Soak = true
		rep.Config.Duration = 65 * time.Second
		rep.Results[0].ElapsedSeconds = 65.0
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		reportPath := filepath.Join(t.TempDir(), "single-process-soak.json")
		if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		checker := filepath.Join(testsupport.RepoRoot(t), "scripts", "check_soak_thresholds.sh")
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		// Under `go test -race`, RUSAGE_SELF.Maxrss reflects the entire test binary
		// (including race shadow memory and sibling parallel tests), so raise only
		// the peak-RSS cap above the host test process's observed PeakRSSMB while
		// keeping all delivery, drain, and extended-metric checks active.
		peakCap := max(512.0, rep.Results[0].Memory.PeakRSSMB+64.0)
		cmd := exec.CommandContext(ctx, "bash", checker, reportPath)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"SOAK_TARGET=bqfake",
			fmt.Sprintf("SOAK_MAX_PEAK_RSS_MIB=%.2f", peakCap),
		}
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			t.Fatalf("check_soak_thresholds.sh failed on single-process ModeBQFake report: %v\n%s", runErr, string(out))
		}
	})
}

func TestLiveCollectorEndpointStorageURLAllowedAndRedacted(t *testing.T) {
	t.Parallel()

	const storageURL = "https://storage-user:super-secret-pass@storage.example.test/upload?token=storage-query-secret-999"
	const liveYAML = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: live-proj
    dataset: live_ds
    endpoint:
      url: https://bigquerystorage.googleapis.com:443
      admin_url: https://bigquery.googleapis.com/bigquery/v2/
      storage_url: https://storage.example.test/
    logs:
      table: otel_logs
service:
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
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		ProjectID:          "live-proj",
		DatasetID:          "live_ds",
		Location:           "US",
		Signals:            []string{"logs"},
	}
	override := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:14317",
		healthAddr:  "127.0.0.1:13133",
		metricsHost: "127.0.0.1",
		metricsPort: 18888,
		storageRoot: t.TempDir(),
		useBQFake:   false,
	}
	_, meta, err := rewriteCollectorLoopbackConfig([]byte(liveYAML), cfg, "logs", override)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig with endpoint.storage_url failed: %v", err)
	}
	if meta.effectiveEndpoint.StorageURL != "https://storage.example.test/" {
		t.Fatalf("effectiveEndpoint.StorageURL = %q, want %q", meta.effectiveEndpoint.StorageURL, "https://storage.example.test/")
	}

	// Non-string storage_url fails closed.
	badYAML := strings.Replace(liveYAML, "storage_url: https://storage.example.test/", "storage_url: 12345", 1)
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(badYAML), cfg, "logs", override); err == nil || !strings.Contains(err.Error(), "endpoint.storage_url must be a string") {
		t.Fatalf("non-string storage_url err = %v, want endpoint.storage_url must be a string", err)
	}

	// ${env:...} interpolation on endpoint.storage_url preserves string typing
	// (preventing YAML scalar coercion on numeric/boolean-like values).
	if !preserveResolvedCollectorStringPath("exporters.bigquery.endpoint.storage_url") {
		t.Fatal("preserveResolvedCollectorStringPath(exporters.bigquery.endpoint.storage_url) = false, want true")
	}
	envLookup := func(k string) (string, bool) {
		switch k {
		case "TEST_STORAGE_URL":
			return "https://storage-env.example.test/", true
		case "TEST_STORAGE_COERCE":
			return "12345", true
		default:
			return "", false
		}
	}
	resolvedURL, err := resolveCollectorEnvYAMLValueWithOptions("${env:TEST_STORAGE_URL}", "exporters.bigquery.endpoint.storage_url", envLookup, true)
	if err != nil {
		t.Fatalf("resolveCollectorEnvYAMLValueWithOptions(TEST_STORAGE_URL): %v", err)
	}
	if got, ok := resolvedURL.(string); !ok || got != "https://storage-env.example.test/" {
		t.Fatalf("resolved storage_url = %v (%T), want string %q", resolvedURL, resolvedURL, "https://storage-env.example.test/")
	}
	resolvedNumeric, err := resolveCollectorEnvYAMLValueWithOptions("${env:TEST_STORAGE_COERCE}", "exporters.bigquery.endpoint.storage_url", envLookup, true)
	if err != nil {
		t.Fatalf("resolveCollectorEnvYAMLValueWithOptions(TEST_STORAGE_COERCE): %v", err)
	}
	if got, ok := resolvedNumeric.(string); !ok || got != "12345" {
		t.Fatalf("resolved numeric storage_url = %v (%T), want preserved string \"12345\"", resolvedNumeric, resolvedNumeric)
	}

	// Credentialed storage_url in YAML flows end-to-end into meta.rawCredentialSecrets.
	credYAML := strings.Replace(liveYAML, "storage_url: https://storage.example.test/", "storage_url: "+storageURL, 1)
	_, credMeta, err := rewriteCollectorLoopbackConfig([]byte(credYAML), cfg, "logs", override)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig with credentialed endpoint.storage_url failed: %v", err)
	}
	for _, want := range []string{storageURL, "storage-user", "super-secret-pass", "storage-query-secret-999"} {
		found := false
		for _, s := range credMeta.rawCredentialSecrets {
			if s == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("meta.rawCredentialSecrets missing %q in %v", want, credMeta.rawCredentialSecrets)
		}
	}

	// CollectEndpointURLSecrets extracts raw storage_url credentials and query values.
	secrets := diagredact.CollectEndpointURLSecrets(bigqueryexporter.EndpointConfig{
		StorageURL: storageURL,
	})
	for _, want := range []string{storageURL, "storage-user", "super-secret-pass", "storage-query-secret-999"} {
		found := false
		for _, s := range secrets {
			if s == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("CollectEndpointURLSecrets missing %q in %v", want, secrets)
		}
	}
}

func TestCollectorSoakExtendedProbeEdgeCases(t *testing.T) {
	binPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	const collectorYAML = `extensions:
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
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("otelcol_process_memory_rss_fallback_and_goroutine_delta", func(t *testing.T) {
		t.Setenv("GO_WANT_FAKE_COLLECTOR", "metrics_rss_and_goroutines")
		var nowStep atomic.Int64
		baseTime := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		probes := collectorProcessSampler{
			now: func() time.Time {
				return baseTime.Add(time.Duration(nowStep.Add(1)) * 30 * time.Minute)
			},
			readMemMB: func(int) (float64, float64, bool) {
				// Simulate /proc/<pid>/status unavailable so Prometheus
				// otelcol_process_memory_rss fallback is exercised end-to-end.
				return 0, 0, false
			},
			readFDs: func(int) (int, bool) { return 0, false },
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    binPath,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       8,
			Duration:        150 * time.Millisecond,
			CallTimeout:     5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}
		res, softErr, hardErr := runCollectorSingleSignalWithProbes(t.Context(), cfg, "logs", nil, probes)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithProbes hardErr=%v softErr=%v", hardErr, softErr)
		}
		if res.Memory.RSSStartMB == nil || *res.Memory.RSSStartMB != 100.0 {
			t.Fatalf("fallback RSSStartMB = %v, want 100.0", res.Memory.RSSStartMB)
		}
		if res.Memory.RSSEndMB == nil || *res.Memory.RSSEndMB != 102.0 {
			t.Fatalf("fallback RSSEndMB = %v, want 102.0", res.Memory.RSSEndMB)
		}
		if res.Memory.RSSDriftPct == nil || *res.Memory.RSSDriftPct != 2.0 {
			t.Fatalf("fallback RSSDriftPct = %v, want 2.0", res.Memory.RSSDriftPct)
		}
		if res.Memory.PeakRSSUnavailable || res.Memory.PeakRSSMB != 102.0 {
			t.Fatalf("fallback PeakRSSMB=%v unavailable=%v, want 102.0/false", res.Memory.PeakRSSMB, res.Memory.PeakRSSUnavailable)
		}
		if res.Memory.Goroutines <= 0 {
			t.Fatalf("Goroutines = %d, want > 0", res.Memory.Goroutines)
		}
		if res.Memory.GoroutineDelta == nil || *res.Memory.GoroutineDelta != 3 {
			t.Fatalf("GoroutineDelta = %v, want 3", res.Memory.GoroutineDelta)
		}
	})

	t.Run("warmup_duration_emits_extended_metrics_with_default_probes", func(t *testing.T) {
		t.Setenv("GO_WANT_FAKE_COLLECTOR", "metrics_rss_and_goroutines")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    binPath,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       8,
			WarmupDuration:  120 * time.Millisecond,
			Duration:        260 * time.Millisecond,
			CallTimeout:     5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}
		res, softErr, hardErr := runCollectorSingleSignalWithFake(t.Context(), cfg, "logs", nil)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
		}
		if res.Memory.RSSStartMB == nil || res.Memory.RSSEndMB == nil || res.Memory.RSSDriftPct == nil {
			t.Fatalf("WarmupDuration>0 default probes missing RSS metrics: %+v", res.Memory)
		}
		if res.Memory.GoroutineDelta == nil {
			t.Fatalf("WarmupDuration>0 default probes missing GoroutineDelta: %+v", res.Memory)
		}
		if runtime.GOOS == "linux" && res.Memory.FDDelta == nil {
			t.Fatalf("WarmupDuration>0 default probes on linux missing FDDelta: %+v", res.Memory)
		}
	})
}

func TestReadBoundedRegularFileDeduplication(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	okPath := filepath.Join(dir, "small.json")
	payload := []byte(`{"type":"service_account"}`)
	if err := os.WriteFile(okPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := diagredact.ReadBoundedRegularFile(okPath, 64)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ReadBoundedRegularFile(ok) = (%q, %v), want (%q, nil)", got, err, payload)
	}
	gotRunner, err := readBoundedLiveRESTRegularFile(okPath, 64)
	if err != nil || !bytes.Equal(gotRunner, payload) {
		t.Fatalf("readBoundedLiveRESTRegularFile(ok) = (%q, %v), want (%q, nil)", gotRunner, err, payload)
	}

	if _, err := diagredact.ReadBoundedRegularFile(dir, 64); !errors.Is(err, diagredact.ErrNotRegularFile) {
		t.Fatalf("ReadBoundedRegularFile(dir) err = %v, want ErrNotRegularFile", err)
	}
	if _, err := readBoundedLiveRESTRegularFile(dir, 64); !errors.Is(err, errLiveRESTNotRegularFile) || !errors.Is(err, diagredact.ErrNotRegularFile) {
		t.Fatalf("readBoundedLiveRESTRegularFile(dir) err = %v, want shared ErrNotRegularFile", err)
	}

	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("a"), 65), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := diagredact.ReadBoundedRegularFile(bigPath, 64); !errors.Is(err, diagredact.ErrFileTooLarge) {
		t.Fatalf("ReadBoundedRegularFile(big) err = %v, want ErrFileTooLarge", err)
	}
	if _, err := readBoundedLiveRESTRegularFile(bigPath, 64); !errors.Is(err, errLiveRESTFileTooLarge) || !errors.Is(err, diagredact.ErrFileTooLarge) {
		t.Fatalf("readBoundedLiveRESTRegularFile(big) err = %v, want shared ErrFileTooLarge", err)
	}
}
