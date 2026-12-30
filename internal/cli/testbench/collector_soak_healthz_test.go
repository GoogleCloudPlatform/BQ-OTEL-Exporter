// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
)

func TestHealthCheckDiagSecretsSkipsCommonComponentWords(t *testing.T) {
	t.Run("common_component_segments_not_registered_standalone", func(t *testing.T) {
		for _, tc := range []struct {
			rawPath string
			want    []string
			forbid  []string
		}{
			{
				rawPath: "/collector/health",
				want:    []string{"/collector/health", "collector/health"},
				forbid:  []string{"collector", "health"},
			},
			{
				rawPath: "/service/health",
				want:    []string{"/service/health", "service/health"},
				forbid:  []string{"service", "health"},
			},
			{
				rawPath: "/internal/exporter/ready",
				want:    []string{"/internal/exporter/ready", "internal/exporter/ready"},
				forbid:  []string{"internal", "exporter", "ready"},
			},
			{
				rawPath: "/system/admin/bigquery/status",
				want:    []string{"/system/admin/bigquery/status", "system/admin/bigquery/status"},
				forbid:  []string{"system", "admin", "bigquery", "status"},
			},
			{
				rawPath: "/otelcol/pipeline/probe",
				want:    []string{"/otelcol/pipeline/probe", "otelcol/pipeline/probe"},
				forbid:  []string{"otelcol", "pipeline", "probe"},
			},
			{
				rawPath: "/server/monitor/healthz",
				want:    []string{"/server/monitor/healthz", "server/monitor/healthz"},
				forbid:  []string{"server", "monitor", "healthz"},
			},
			{
				rawPath: "/Collector/Internal/Health",
				want:    []string{"/Collector/Internal/Health", "Collector/Internal/Health"},
				forbid:  []string{"Collector", "Internal", "Health"},
			},
		} {
			got := healthCheckDiagSecrets(tc.rawPath)
			for _, w := range tc.want {
				if !slices.Contains(got, w) {
					t.Errorf("healthCheckDiagSecrets(%q) = %v, want %q", tc.rawPath, got, w)
				}
			}
			for _, f := range tc.forbid {
				if slices.Contains(got, f) {
					t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register common word %q", tc.rawPath, got, f)
				}
			}
		}

		// Verify every added component/OTel word is skipped standalone while its
		// full path form remains registered.
		for _, word := range []string{
			"collector", "otelcol", "service", "server", "client",
			"internal", "public", "private", "local", "system", "admin",
			"exporter", "receiver", "processor", "extension", "pipeline",
			"telemetry", "traces", "logs", "spans", "batch", "queue",
			"probe", "monitor", "bigquery", "http", "grpc",
			"endpoint", "version", "config",
		} {
			rawPath := "/" + word + "/health"
			got := healthCheckDiagSecrets(rawPath)
			if !slices.Contains(got, rawPath) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, want full path %q", rawPath, got, rawPath)
			}
			if slices.Contains(got, word) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register common word %q", rawPath, got, word)
			}
		}
	})

	t.Run("ordinary_logs_preserved_while_full_path_and_secret_segments_redacted", func(t *testing.T) {
		const ordinaryLog = "collector internal error: service.name=bigquery exporter pipeline monitor server status ok"
		for _, healthPath := range []string{"/collector/health", "/service/health"} {
			_, diagBuf := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(diagBuf, collectorRewriteMeta{healthCheckPath: healthPath}, false)
			_, _ = io.WriteString(diagBuf, ordinaryLog+"\n")
			_, _ = io.WriteString(diagBuf, "probe path="+healthPath+"\n")
			got := diagBuf.String()
			if !strings.Contains(got, ordinaryLog) {
				t.Errorf("healthPath=%q corrupted ordinary log line: got %q", healthPath, got)
			}
			if strings.Contains(got, healthPath) {
				t.Errorf("healthPath=%q leaked full custom path in diag: got %q", healthPath, got)
			}
		}

		const (
			secretSeg = "secret-tok-9911"
			secretVal = "secret-val-8822"
			mixedPath = "/collector/" + secretSeg + "/health?token=" + secretVal
		)
		secrets := healthCheckDiagSecrets(mixedPath)
		for _, want := range []string{mixedPath, "/collector/" + secretSeg + "/health", secretSeg, secretVal} {
			if !slices.Contains(secrets, want) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, want %q", mixedPath, secrets, want)
			}
		}
		if slices.Contains(secrets, "collector") {
			t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register bare %q", mixedPath, secrets, "collector")
		}

		_, mixedBuf := diagredact.NewCollectorDiagBuffers()
		configureCollectorDiagRedactions(mixedBuf, collectorRewriteMeta{healthCheckPath: mixedPath}, false)
		_, _ = io.WriteString(mixedBuf, "collector internal error seg="+secretSeg+" tok="+secretVal+"\n")
		gotMixed := mixedBuf.String()
		if !strings.Contains(gotMixed, "collector internal error") {
			t.Errorf("mixed path corrupted ordinary collector log text: %q", gotMixed)
		}
		for _, forbidden := range []string{secretSeg, secretVal} {
			if strings.Contains(gotMixed, forbidden) {
				t.Errorf("mixed path leaked %q in diag: %q", forbidden, gotMixed)
			}
		}
	})

	t.Run("composite_tokens_containing_common_words_remain_redacted", func(t *testing.T) {
		const (
			adminTok      = "admin-tok-9911"
			xcollectorSeg = "xcollector"
			privateVal    = "private-val-8822"
			pathOnly      = "/collector/" + adminTok + "/" + xcollectorSeg + "/health"
			compositePath = pathOnly + "?token=" + privateVal
			ordinaryLog   = "collector admin private health token status ok"
		)
		secrets := healthCheckDiagSecrets(compositePath)
		for _, want := range []string{compositePath, pathOnly, adminTok, xcollectorSeg, privateVal, "token=" + privateVal} {
			if !slices.Contains(secrets, want) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, want %q", compositePath, secrets, want)
			}
		}
		for _, forbid := range []string{"collector", "health", "admin", "private", "token"} {
			if slices.Contains(secrets, forbid) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register bare common word %q", compositePath, secrets, forbid)
			}
		}

		_, diagBuf := diagredact.NewCollectorDiagBuffers()
		configureCollectorDiagRedactions(diagBuf, collectorRewriteMeta{healthCheckPath: compositePath}, false)
		_, _ = io.WriteString(diagBuf, ordinaryLog+"\n")
		_, _ = io.WriteString(diagBuf, "seg="+adminTok+" alt="+xcollectorSeg+" val="+privateVal+" path="+compositePath+"\n")
		got := diagBuf.String()
		if !strings.Contains(got, ordinaryLog) {
			t.Errorf("composite path corrupted ordinary log text: %q", got)
		}
		for _, leak := range []string{compositePath, pathOnly, adminTok, xcollectorSeg, privateVal} {
			if strings.Contains(got, leak) {
				t.Errorf("composite path leaked %q in diag: %q", leak, got)
			}
		}
	})

	t.Run("query_and_fragment_common_words_skipped_while_full_pairs_and_secrets_redacted", func(t *testing.T) {
		const (
			commonQFPath = "/healthz?mode=internal#admin"
			secretQFPath = "/healthz?mode=tenant-xyz#frag-secret-42"
			bareQPairF   = "/healthz?internal#secret=frag-val-77&probe=admin"
		)
		commonSecrets := healthCheckDiagSecrets(commonQFPath)
		for _, want := range []string{commonQFPath, "mode=internal"} {
			if !slices.Contains(commonSecrets, want) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, want %q", commonQFPath, commonSecrets, want)
			}
		}
		for _, forbid := range []string{"internal", "admin", "mode", "/healthz", "healthz"} {
			if slices.Contains(commonSecrets, forbid) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register %q", commonQFPath, commonSecrets, forbid)
			}
		}

		_, commonBuf := diagredact.NewCollectorDiagBuffers()
		configureCollectorDiagRedactions(commonBuf, collectorRewriteMeta{healthCheckPath: commonQFPath}, false)
		const ordinaryLog = "internal admin mode collector ok"
		_, _ = io.WriteString(commonBuf, ordinaryLog+"\n")
		_, _ = io.WriteString(commonBuf, "probe="+commonQFPath+" pair=mode=internal\n")
		gotCommon := commonBuf.String()
		if !strings.Contains(gotCommon, ordinaryLog) {
			t.Errorf("common query/fragment path corrupted ordinary log text: %q", gotCommon)
		}
		for _, leak := range []string{commonQFPath, "mode=internal"} {
			if strings.Contains(gotCommon, leak) {
				t.Errorf("common query/fragment path leaked %q in diag: %q", leak, gotCommon)
			}
		}

		secretSecrets := healthCheckDiagSecrets(secretQFPath)
		for _, want := range []string{secretQFPath, "mode=tenant-xyz", "tenant-xyz", "frag-secret-42"} {
			if !slices.Contains(secretSecrets, want) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, want %q", secretQFPath, secretSecrets, want)
			}
		}
		for _, forbid := range []string{"mode", "/healthz", "healthz"} {
			if slices.Contains(secretSecrets, forbid) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register %q", secretQFPath, secretSecrets, forbid)
			}
		}

		_, secretBuf := diagredact.NewCollectorDiagBuffers()
		configureCollectorDiagRedactions(secretBuf, collectorRewriteMeta{healthCheckPath: secretQFPath}, false)
		_, _ = io.WriteString(secretBuf, "val=tenant-xyz frag=frag-secret-42 pair=mode=tenant-xyz url="+secretQFPath+"\n")
		gotSecret := secretBuf.String()
		for _, leak := range []string{secretQFPath, "mode=tenant-xyz", "tenant-xyz", "frag-secret-42"} {
			if strings.Contains(gotSecret, leak) {
				t.Errorf("secret query/fragment path leaked %q in diag: %q", leak, gotSecret)
			}
		}

		bareSecrets := healthCheckDiagSecrets(bareQPairF)
		for _, want := range []string{bareQPairF, "secret=frag-val-77", "frag-val-77", "probe=admin"} {
			if !slices.Contains(bareSecrets, want) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, want %q", bareQPairF, bareSecrets, want)
			}
		}
		for _, forbid := range []string{"internal", "admin"} {
			if slices.Contains(bareSecrets, forbid) {
				t.Errorf("healthCheckDiagSecrets(%q) = %v, must not register bare common word %q", bareQPairF, bareSecrets, forbid)
			}
		}
	})
}

func TestDrainCollectorPipelinePreservesParentContextOnDeadlineRace(t *testing.T) {
	t.Run("parent_canceled_as_drain_deadline_passes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		const drainTimeout = 5 * time.Millisecond
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				timer := time.NewTimer(3 * drainTimeout)
				defer timer.Stop()
				<-timer.C
				cancel()
				return nil, context.Canceled
			}),
		}
		doneCh := make(chan struct{})
		var waitErr error
		var diag diagredact.DiagSource

		_, _, err := drainCollectorPipelineWithOptions(
			ctx, client, "127.0.0.1:8888",
			"logs", "bigquery", collectorMetricsSample{}, 10, drainTimeout,
			doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("drain(parent canceled at deadline) = %v, want errors.Is(err, context.Canceled)", err)
		}
	})

	t.Run("parent_deadline_exceeded_as_drain_deadline_passes", func(t *testing.T) {
		const drainTimeout = 5 * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()

		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				<-ctx.Done()
				timer := time.NewTimer(2 * drainTimeout)
				defer timer.Stop()
				<-timer.C
				return nil, ctx.Err()
			}),
		}
		doneCh := make(chan struct{})
		var waitErr error
		var diag diagredact.DiagSource

		_, _, err := drainCollectorPipelineWithOptions(
			ctx, client, "127.0.0.1:8888",
			"logs", "bigquery", collectorMetricsSample{}, 10, drainTimeout,
			doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
		)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("drain(parent deadline at drain deadline) = %v, want errors.Is(err, context.DeadlineExceeded)", err)
		}
	})

	t.Run("parent_canceled_after_incomplete_scrape_at_drain_deadline", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		const (
			drainTimeout   = 5 * time.Millisecond
			partialMetrics = "" +
				"otelcol_exporter_bigquery_acknowledged_rows_total{signal=\"logs\",exporter=\"bigquery\"} 4\n" +
				"otelcol_exporter_sent_log_records_total{exporter=\"bigquery\"} 4\n" +
				"otelcol_exporter_queue_size{exporter=\"bigquery\"} 6\n"
		)
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				timer := time.NewTimer(3 * drainTimeout)
				defer timer.Stop()
				<-timer.C
				cancel()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(partialMetrics)),
				}, nil
			}),
		}
		doneCh := make(chan struct{})
		var waitErr error
		var diag diagredact.DiagSource

		sample, _, err := drainCollectorPipelineWithOptions(
			ctx, client, "127.0.0.1:8888",
			"logs", "bigquery", collectorMetricsSample{}, 10, drainTimeout,
			doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("drain(parent canceled after incomplete scrape) = %v, want errors.Is(err, context.Canceled)", err)
		}
		if sample.Telemetry.AcknowledgedRows != 4 || sample.Sent != 4 || !sample.HasSentMetric || sample.QueueSize != 6 {
			t.Fatalf(
				"drain(parent canceled after incomplete scrape) sample = {Acked:%d Sent:%d HasSent:%v Queue:%d}, want {Acked:4 Sent:4 HasSent:true Queue:6}",
				sample.Telemetry.AcknowledgedRows, sample.Sent, sample.HasSentMetric, sample.QueueSize,
			)
		}
	})

	t.Run("parent_canceled_while_waiting_between_scrapes_preserves_last_sample", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		const (
			drainTimeout   = 5 * time.Second
			partialMetrics = "" +
				"otelcol_exporter_bigquery_acknowledged_rows_total{signal=\"logs\",exporter=\"bigquery\"} 5\n" +
				"otelcol_exporter_sent_log_records_total{exporter=\"bigquery\"} 5\n" +
				"otelcol_exporter_queue_size{exporter=\"bigquery\"} 6\n"
		)
		baseline := collectorMetricsSample{
			Telemetry:     TelemetrySnapshot{AcknowledgedRows: 1},
			Sent:          1,
			HasSentMetric: true,
		}
		var scrapes atomic.Int32
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if err := req.Context().Err(); err != nil {
					return nil, err
				}
				scrapes.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(partialMetrics)),
				}, nil
			}),
		}

		scrape1Accounted := make(chan struct{})
		var signalOnce sync.Once
		uniqueAckedFn := func() int64 {
			signalOnce.Do(func() { close(scrape1Accounted) })
			return 4
		}

		var cancelWg sync.WaitGroup
		cancelWg.Add(1)
		go func() {
			defer cancelWg.Done()
			select {
			case <-scrape1Accounted:
			case <-ctx.Done():
				return
			}
			// Wait past the post-scrape ctx.Err() check so drain is parked in the
			// 50ms inter-scrape select, well before the next ticker fire.
			timer := time.NewTimer(10 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				cancel()
			case <-ctx.Done():
			}
		}()

		doneCh := make(chan struct{})
		var waitErr error
		var diag diagredact.DiagSource

		sample, _, err := drainCollectorPipelineWithOptions(
			ctx, client, "127.0.0.1:8888",
			"logs", "bigquery", baseline, 10, drainTimeout,
			doneCh, &waitErr, diag, 0, uniqueAckedFn, collectorBatchWaitConfig{}, collectorDrainOptions{},
		)
		cancel()
		cancelWg.Wait()

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("drain(parent canceled between scrapes) = %v, want errors.Is(err, context.Canceled)", err)
		}
		if scrapes.Load() < 1 {
			t.Fatalf("scrape count = %d, want >= 1 before inter-scrape cancel", scrapes.Load())
		}
		if sample.Telemetry.AcknowledgedRows != 5 || sample.Sent != 5 || !sample.HasSentMetric || sample.QueueSize != 6 {
			t.Fatalf(
				"drain(parent canceled between scrapes) sample = {Acked:%d Sent:%d HasSent:%v Queue:%d}, want {Acked:5 Sent:5 HasSent:true Queue:6}",
				sample.Telemetry.AcknowledgedRows, sample.Sent, sample.HasSentMetric, sample.QueueSize,
			)
		}
	})

	t.Run("parent_canceled_wins_deterministically_over_closed_done_channel", func(t *testing.T) {
		const iterations = 64
		for i := range iterations {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			doneCh := make(chan struct{})
			close(doneCh)
			waitErr := errors.New("exit status 1")
			var diag diagredact.DiagSource
			client := &http.Client{
				Transport: testbenchRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					return nil, req.Context().Err()
				}),
			}

			_, _, err := drainCollectorPipelineWithOptions(
				ctx, client, "127.0.0.1:8888",
				"logs", "bigquery", collectorMetricsSample{}, 10, time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("iter %d: drain(canceled parent + closed doneCh) = %v, want errors.Is(err, context.Canceled)", i, err)
			}
			if strings.Contains(err.Error(), "collector exited during pipeline drain") {
				t.Fatalf("iter %d: drain(canceled parent + closed doneCh) = %v, must not report collector exit", i, err)
			}
		}
	})

	t.Run("live_parent_with_closed_done_channel_reports_collector_exit", func(t *testing.T) {
		doneCh := make(chan struct{})
		close(doneCh)
		waitErr := errors.New("exit status 1")
		var diag diagredact.DiagSource
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("connection refused")
			}),
		}

		_, _, err := drainCollectorPipelineWithOptions(
			context.Background(), client, "127.0.0.1:8888",
			"logs", "bigquery", collectorMetricsSample{}, 10, time.Second,
			doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
		)
		if err == nil ||
			!strings.Contains(err.Error(), "collector exited during pipeline drain") ||
			!strings.Contains(err.Error(), "exit status 1") {
			t.Fatalf("drain(live parent + closed doneCh) = %v, want collector exit error with exit status 1", err)
		}
		if errors.Is(err, context.Canceled) {
			t.Fatalf("drain(live parent + closed doneCh) = %v, must not wrap context.Canceled", err)
		}
	})

	t.Run("live_parent_ctx_still_does_not_wrap_internal_scrape_deadline", func(t *testing.T) {
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			}),
		}
		doneCh := make(chan struct{})
		var waitErr error
		var diag diagredact.DiagSource

		_, _, err := drainCollectorPipelineWithOptions(
			context.Background(), client, "127.0.0.1:8888",
			"logs", "bigquery", collectorMetricsSample{}, 10, 10*time.Millisecond,
			doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
		)
		if err == nil ||
			!strings.Contains(err.Error(), "timed out after 10ms") ||
			!strings.Contains(err.Error(), "last_scrape_err=") {
			t.Fatalf("drain(live parent ctx) = %v, want drain timeout with last_scrape_err", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("drain(live parent ctx) = %v, must not wrap context.DeadlineExceeded", err)
		}
	})
}
