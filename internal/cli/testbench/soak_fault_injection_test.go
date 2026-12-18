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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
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
		for _, preset := range []string{"72h-ga", "smoke", "collector-smoke"} {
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

	sched, err := ParseFaultSchedule("write_429@100ms,write_503@150ms,gcs_429@200ms,gcs_503@250ms,stream_drop@120ms,cred_refresh@180ms,collector_restart@300ms")
	if err != nil {
		t.Fatalf("ParseFaultSchedule: %v", err)
	}

	var (
		mu     sync.Mutex
		events []FaultEventKind
	)
	record := func(kind FaultEventKind) func(context.Context) error {
		return func(context.Context) error {
			mu.Lock()
			events = append(events, kind)
			mu.Unlock()
			return nil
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
	runner.AdvanceTo(t.Context(), start, start.Add(350*time.Millisecond))

	summary := runner.Summary()
	if summary == nil {
		t.Fatal("runner.Summary() = nil, want populated summary")
	}
	wantCounts := map[FaultEventKind]int64{
		FaultKindWrite429:         3, // 100ms, 200ms, 300ms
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
	if summary.RestartsCompleted != 1 {
		t.Errorf("RestartsCompleted = %d, want 1", summary.RestartsCompleted)
	}
	if summary.CredentialRefreshes != 1 {
		t.Errorf("CredentialRefreshes = %d, want 1", summary.CredentialRefreshes)
	}
	if summary.TotalInjected != 11 {
		t.Errorf("TotalInjected = %d, want 11", summary.TotalInjected)
	}
}

func TestBQFakeFaultScheduleAndOffloadRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces", "logs", "metrics"},
		Duration:              350 * time.Millisecond,
		BatchSize:             16,
		Workers:               1,
		StreamPoolSize:        1,
		ConnectionPoolSize:    1,
		PayloadBytes:          512,
		OffloadDir:            t.TempDir(),
		OffloadThresholdBytes: 128,
		FaultSchedule:         "write_429@60ms,write_503@90ms,gcs_429@70ms,gcs_503@110ms,stream_drop@80ms,cred_refresh@50ms",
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
		if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
			t.Errorf("signal %s expected passed BQReconciliation, got %+v", res.Signal, res.BQReconciliation)
		}
		if res.BQReconciliation != nil && res.BQReconciliation.SampledChecksumCount == 0 {
			t.Errorf("signal %s expected SampledChecksumCount > 0", res.Signal)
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
		FaultSchedule:   "write_429@120ms,stream_drop@160ms,cred_refresh@140ms,collector_restart@220ms",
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
	if res.FaultScheduleSummary.CredentialRefreshes < 1 {
		t.Fatalf("expected CredentialRefreshes >= 1, got %+v", res.FaultScheduleSummary)
	}
	if res.DeliveredRows != res.RecordsSubmitted || res.MissingRows != 0 {
		t.Fatalf("lossless mismatch after rolling restart: submitted=%d delivered=%d missing=%d",
			res.RecordsSubmitted, res.DeliveredRows, res.MissingRows)
	}
	if res.BQReconciliation == nil || !res.BQReconciliation.Passed {
		t.Fatalf("expected passed BQReconciliation after rolling restart, got %+v", res.BQReconciliation)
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

	type mockState struct {
		counts    map[string]int64
		checksums map[string]map[string]string // table -> key -> checksum
	}

	newMockBQServer := func(t *testing.T, state mockState) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			var q string
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries") {
				var req bigqueryapi.QueryRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				q = req.Query
				schema, rows := evalMockReconcileSQL(q, state.counts, state.checksums)
				_ = json.NewEncoder(w).Encode(bigqueryapi.QueryResponse{
					JobReference: &bigqueryapi.JobReference{ProjectId: "my-proj", JobId: "reconcile-job", Location: "US"},
					JobComplete:  true,
					TotalRows:    uint64(len(rows)),
					Schema:       schema,
					Rows:         rows,
				})
				return
			}
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/jobs") {
				var job bigqueryapi.Job
				if err := json.NewDecoder(r.Body).Decode(&job); err == nil && job.Configuration != nil && job.Configuration.Query != nil {
					q = job.Configuration.Query.Query
				}
				_ = json.NewEncoder(w).Encode(bigqueryapi.Job{
					JobReference:  &bigqueryapi.JobReference{ProjectId: "my-proj", JobId: "reconcile-job", Location: "US"},
					Status:        &bigqueryapi.JobStatus{State: "DONE"},
					Configuration: &bigqueryapi.JobConfiguration{Query: &bigqueryapi.JobConfigurationQuery{Query: q}},
				})
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/queries/") {
				schema, rows := evalMockReconcileSQL(q, state.counts, state.checksums)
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
				"otel_logs_dedup":    200,
				"otel_metrics_dedup": 300,
				"otel_quarantine":    2,
			},
			checksums: map[string]map[string]string{
				"otel_spans_dedup":   {spanSample.Key: spanSample.Checksum},
				"otel_logs_dedup":    {logSample.Key: logSample.Checksum},
				"otel_metrics_dedup": {metricSample.Key: metricSample.Checksum},
			},
		}
	}

	baseInputs := func() []bqReconcileSignalInput {
		drift := 1.25
		zero := int64(0)
		return []bqReconcileSignalInput{
			{
				Signal:                  "traces",
				Table:                   "otel_spans",
				ExpectedAdmittedRows:    100,
				ExpectedQuarantinedRows: 0,
				Samples:                 []reconcileSample{spanSample},
				RSSDriftPct:             &drift,
				UnresolvedResults:       &zero,
			},
			{
				Signal:                  "logs",
				Table:                   "otel_logs",
				ExpectedAdmittedRows:    200,
				ExpectedQuarantinedRows: 2,
				Samples:                 []reconcileSample{logSample},
				RSSDriftPct:             &drift,
				UnresolvedResults:       &zero,
			},
			{
				Signal:                  "metrics",
				Table:                   "otel_metrics",
				ExpectedAdmittedRows:    300,
				ExpectedQuarantinedRows: 0,
				Samples:                 []reconcileSample{metricSample},
				RSSDriftPct:             &drift,
				UnresolvedResults:       &zero,
			},
		}
	}

	windowStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	windowEnd := windowStart.Add(time.Hour)

	t.Run("all_tables_and_checksums_pass", func(t *testing.T) {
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
		summary, err := reconcileBigQueryREST(t.Context(), cfg, baseInputs(), windowStart, windowEnd)
		if err != nil {
			t.Fatalf("reconcileBigQueryREST() error = %v", err)
		}
		if !summary.Passed || len(summary.Failures) != 0 {
			t.Fatalf("summary = %+v, want Passed=true with 0 failures", summary)
		}
		if summary.ObservedDedupRows != 600 || summary.ObservedQuarantinedRows != 2 {
			t.Fatalf("counts dedup=%d quarantine=%d, want 600/2", summary.ObservedDedupRows, summary.ObservedQuarantinedRows)
		}
		if summary.SampledChecksumCount != 3 || summary.MatchedChecksumCount != 3 {
			t.Fatalf("checksums %d/%d, want 3/3", summary.MatchedChecksumCount, summary.SampledChecksumCount)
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
		st.counts["otel_quarantine"] = 1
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
}

func evalMockReconcileSQL(q string, counts map[string]int64, checksums map[string]map[string]string) (*bigqueryapi.TableSchema, []*bigqueryapi.TableRow) {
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
	for k, csum := range checksums[target] {
		rows = append(rows, &bigqueryapi.TableRow{
			F: []*bigqueryapi.TableCell{{V: k}, {V: csum}},
		})
	}
	return schema, rows
}
