// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package testbench

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/bigquery"
	"google.golang.org/api/iterator"
)

// liveParityBatchSize is a whole number of generator cycles: the framework
// rotation repeats every 28 records and the payload corpus every 16, so every
// prebuilt batch carries the same mix of records and the mean row size does
// not depend on which batches a worker happens to send.
const liveParityBatchSize = 112

// liveParityMaxBatches bounds each signal of each run to the same workload,
// so the two runs append the same number of rows instead of whatever fits in
// a time window.
const liveParityMaxBatches = 8

// TestLiveRunMultiWorkerBytesPerRowParity runs the load testbench in live
// mode against a real BigQuery dataset, once with one worker and once with
// two, for traces, logs, and metrics. Both runs are bounded to the same
// number of batches. Each run must have every batch acknowledged with no
// rejected rows, BigQuery must hold exactly the acknowledged rows, and the
// retry-uninflated BytesPerRow of the two runs must agree, which is the
// property the bounded hermetic check protects.
//
// It creates billable resources: one ephemeral dataset, deleted on cleanup.
func TestLiveRunMultiWorkerBytesPerRowParity(t *testing.T) {
	project := os.Getenv("BQ_PROJECT")
	if project == "" {
		if os.Getenv("REQUIRE_LIVE_BQ") == "1" {
			t.Fatal("REQUIRE_LIVE_BQ=1 is set but BQ_PROJECT is empty")
		}
		t.Skip("BQ_PROJECT is unset; skipping the live testbench parity run")
	}
	location := os.Getenv("BQ_LOCATION")
	if location == "" {
		location = "US"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	base := RunnerConfig{
		Mode:               ModeLive,
		ProjectID:          project,
		Location:           location,
		EphemeralDataset:   true,
		Signals:            []string{"traces", "logs", "metrics"},
		BatchSize:          liveParityBatchSize,
		StreamPoolSize:     2,
		ConnectionPoolSize: 2,
		Duration:           3 * time.Minute,
		maxBatches:         liveParityMaxBatches,
	}
	if err := base.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	// The test owns the dataset across both runs, the way
	// RunStreamPoolSweep owns one across its steps, so it can count the rows
	// after each run.
	if err := createEphemeralDataset(ctx, project, base.DatasetID, location); err != nil {
		t.Fatalf("create ephemeral dataset: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cleanupCancel()
		if err := DeleteDatasetWithContents(cleanupCtx, project, base.DatasetID); err != nil {
			t.Errorf("delete ephemeral dataset %s: %v", base.DatasetID, err)
		}
	})
	base.KeepEphemeralDataset = true

	client, closeClient, err := newBigQueryClient(ctx, project)
	if err != nil {
		t.Fatalf("create BigQuery client: %v", err)
	}
	t.Cleanup(closeClient)
	client.Location = location

	tables := map[string]string{"traces": "otel_spans", "logs": "otel_logs", "metrics": "otel_metrics"}
	wantRows := int64(liveParityBatchSize * liveParityMaxBatches)
	stored := map[string]int64{}
	hadRetries := map[string]bool{}
	bytesPerRow := map[int]map[string]float64{}
	for _, workers := range []int{1, 2} {
		cfg := base
		cfg.Workers = workers
		report, err := Run(ctx, cfg)
		if err != nil {
			t.Fatalf("live Run with %d worker(s): %v", workers, err)
		}
		if len(report.Results) != len(base.Signals) {
			t.Fatalf("live Run with %d worker(s) returned %d results, want %d", workers, len(report.Results), len(base.Signals))
		}
		bytesPerRow[workers] = map[string]float64{}
		for _, res := range report.Results {
			tel := res.Telemetry
			t.Logf("workers=%d signal=%s acked=%d rejected=%d retries=%d batches=%d/%d rows/s=%.0f wire_MB/s=%.2f bytes/row=%.2f attempted_bytes/acked_row=%.2f latency_ms p50=%.1f p95=%.1f max=%.1f",
				workers, res.Signal, tel.AcknowledgedRows, tel.RejectedRows, tel.Retries,
				res.BatchesSucceeded, res.BatchesAttempted, res.AchievedRowsPerSec, res.WireMBPerSec,
				res.BytesPerRow, res.AttemptedBytesPerAckedRow, res.Latency.P50Ms, res.Latency.P95Ms, res.Latency.MaxMs)
			if res.BatchesSucceeded != liveParityMaxBatches || res.BatchesFailed != 0 {
				t.Errorf("workers=%d %s: batches succeeded=%d failed=%d, want %d and 0", workers, res.Signal, res.BatchesSucceeded, res.BatchesFailed, liveParityMaxBatches)
			}
			if tel.RejectedRows != 0 {
				t.Errorf("workers=%d %s: rejected rows = %d, want 0", workers, res.Signal, tel.RejectedRows)
			}
			if tel.AcknowledgedRows != wantRows {
				t.Errorf("workers=%d %s: acknowledged rows = %d, want %d", workers, res.Signal, tel.AcknowledgedRows, wantRows)
			}
			if res.BytesPerRow <= 0 {
				t.Errorf("workers=%d %s: BytesPerRow = %.2f, want > 0", workers, res.Signal, res.BytesPerRow)
			}
			bytesPerRow[workers][res.Signal] = res.BytesPerRow

			table := tables[res.Signal]
			wantTotal := stored[table] + tel.AcknowledgedRows
			hadRetries[table] = hadRetries[table] || tel.Retries > 0
			got, err := liveCountRows(ctx, client, project, base.DatasetID, table, wantTotal, !hadRetries[table])
			if err != nil {
				t.Errorf("workers=%d %s: %v", workers, res.Signal, err)
				stored[table] = wantTotal
				continue
			}
			stored[table] = got
			t.Logf("workers=%d %s: SELECT COUNT(*) FROM %s = %d after this run", workers, res.Signal, table, got)
		}
	}
	for _, signal := range base.Signals {
		one, two := bytesPerRow[1][signal], bytesPerRow[2][signal]
		if math.Abs(one-two) > 1.0 {
			t.Errorf("%s BytesPerRow with 1 worker = %.2f, with 2 workers = %.2f; want the same bounded workload to agree within 1 B", signal, one, two)
		}
	}
}

const liveCountPollTimeout = 2 * time.Minute

// liveCountRows waits until the table holds want rows. When exact is false a
// retry may have stored an extra copy, so any count at or above want passes.
func liveCountRows(ctx context.Context, client *bigquery.Client, project, dataset, table string, want int64, exact bool) (int64, error) {
	query := client.Query(fmt.Sprintf("SELECT COUNT(*) FROM `%s.%s.%s`", project, dataset, table))
	return pollLiveCountRows(
		ctx, liveCountPollTimeout, time.Second, table, want, exact,
		func(qCtx context.Context) (int64, error) {
			it, err := query.Read(qCtx)
			if err != nil {
				return 0, fmt.Errorf("count %s: %w", table, err)
			}
			var row []bigquery.Value
			if err := it.Next(&row); err != nil && !errors.Is(err, iterator.Done) {
				return 0, fmt.Errorf("read count of %s: %w", table, err)
			}
			if len(row) == 1 {
				got, _ := row[0].(int64)
				return got, nil
			}
			return 0, nil
		},
	)
}

// pollLiveCountRows bounds both inter-poll waits and each readCount attempt
// with a child context capped to maxWait, so a final query near the deadline
// cannot outlast the polling budget.
func pollLiveCountRows(
	ctx context.Context,
	maxWait, interval time.Duration,
	table string,
	want int64,
	exact bool,
	readCount func(context.Context) (int64, error),
) (int64, error) {
	pollCtx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	deadline, _ := pollCtx.Deadline()
	var got int64
	for {
		if err := pollCtx.Err(); err != nil {
			return got, fmt.Errorf("SELECT COUNT(*) FROM %s = %d, want %d acknowledged rows: %w", table, got, want, err)
		}
		n, err := readCount(pollCtx)
		if err != nil {
			if pollCtx.Err() != nil {
				return got, fmt.Errorf(
					"SELECT COUNT(*) FROM %s = %d, want %d acknowledged rows: %w",
					table, got, want, err,
				)
			}
			return got, err
		}
		got = n
		switch {
		case got == want, !exact && got > want:
			return got, nil
		case exact && got > want:
			return got, fmt.Errorf("SELECT COUNT(*) FROM %s = %d, want exactly the %d acknowledged rows", table, got, want)
		}
		if err := waitLiveCountPoll(pollCtx, interval, deadline); err != nil {
			return got, fmt.Errorf("SELECT COUNT(*) FROM %s = %d, want %d acknowledged rows: %w", table, got, want, err)
		}
	}
}

func waitLiveCountPoll(ctx context.Context, interval time.Duration, deadline time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	if interval > remaining {
		interval = remaining
	}
	if interval <= 0 {
		return nil
	}
	timer := time.NewTimer(interval)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func TestWaitLiveCountPollBounded(t *testing.T) {
	t.Run("pre-canceled context returns immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		err := waitLiveCountPoll(ctx, 5*time.Second, start.Add(time.Minute))
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitLiveCountPoll error = %v, want context.Canceled", err)
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("waitLiveCountPoll took %v on canceled context, want < 200ms", elapsed)
		}
	})

	t.Run("mid-wait cancellation aborts promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			timer := time.NewTimer(15 * time.Millisecond)
			defer timer.Stop()
			<-timer.C
			cancel()
		}()
		defer func() {
			cancel()
			<-done
		}()

		start := time.Now()
		err := waitLiveCountPoll(ctx, 5*time.Second, start.Add(time.Minute))
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitLiveCountPoll error = %v, want context.Canceled", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("waitLiveCountPoll took %v after cancel, want < 500ms", elapsed)
		}
	})

	t.Run("remaining deadline clamps poll interval", func(t *testing.T) {
		start := time.Now()
		err := waitLiveCountPoll(context.Background(), 5*time.Second, start.Add(25*time.Millisecond))
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("waitLiveCountPoll error = %v, want nil", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("waitLiveCountPoll took %v with 25ms deadline, want < 500ms", elapsed)
		}
	})

	t.Run("expired deadline returns immediately", func(t *testing.T) {
		start := time.Now()
		err := waitLiveCountPoll(context.Background(), 5*time.Second, start.Add(-time.Millisecond))
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waitLiveCountPoll error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("waitLiveCountPoll took %v past deadline, want < 200ms", elapsed)
		}
	})
}

func TestPollLiveCountRowsCapsContextDeadline(t *testing.T) {
	t.Run("caps query context deadline to polling budget", func(t *testing.T) {
		outerCtx, outerCancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer outerCancel()
		outerDeadline, _ := outerCtx.Deadline()

		const pollBudget = 120 * time.Millisecond
		attempts := 0
		var observedDeadline time.Time
		got, err := pollLiveCountRows(
			outerCtx, pollBudget, 5*time.Millisecond, "otel_spans", 10, true,
			func(qCtx context.Context) (int64, error) {
				attempts++
				dl, ok := qCtx.Deadline()
				if !ok {
					return 0, errors.New("query context missing deadline")
				}
				observedDeadline = dl
				if attempts == 1 {
					return 4, nil
				}
				return 10, nil
			},
		)
		if err != nil {
			t.Fatalf("pollLiveCountRows error = %v, want nil", err)
		}
		if got != 10 || attempts != 2 {
			t.Fatalf("got=%d attempts=%d, want got=10 attempts=2", got, attempts)
		}
		if !observedDeadline.Before(outerDeadline) {
			t.Fatalf("observed deadline %v not capped before outer deadline %v", observedDeadline, outerDeadline)
		}
		if limit := time.Now().Add(pollBudget); observedDeadline.After(limit) {
			t.Fatalf("observed deadline %v exceeds %v (capped to %v budget)", observedDeadline, limit, pollBudget)
		}
	})

	t.Run("in-flight query at budget boundary aborts when polling budget elapses", func(t *testing.T) {
		outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
		defer outerCancel()

		attempts := 0
		start := time.Now()
		got, err := pollLiveCountRows(
			outerCtx, 40*time.Millisecond, 5*time.Millisecond, "otel_spans", 10, true,
			func(qCtx context.Context) (int64, error) {
				attempts++
				if attempts == 1 {
					return 4, nil
				}
				<-qCtx.Done()
				return 4, qCtx.Err()
			},
		)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("pollLiveCountRows error = %v, want context.DeadlineExceeded", err)
		}
		wantPrefix := "SELECT COUNT(*) FROM otel_spans = 4, want 10 acknowledged rows"
		if got != 4 || !strings.Contains(err.Error(), wantPrefix) {
			t.Fatalf("got=%d err=%q, want got=4 and substring %q", got, err.Error(), wantPrefix)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("pollLiveCountRows took %v with 40ms budget, want < 500ms", elapsed)
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	t.Run("wait expires when query returns below-want count at deadline", func(t *testing.T) {
		outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
		defer outerCancel()

		attempts := 0
		start := time.Now()
		got, err := pollLiveCountRows(
			outerCtx, 40*time.Millisecond, 5*time.Millisecond, "otel_spans", 10, true,
			func(qCtx context.Context) (int64, error) {
				attempts++
				<-qCtx.Done()
				return 4, nil
			},
		)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("pollLiveCountRows error = %v, want context.DeadlineExceeded", err)
		}
		wantPrefix := "SELECT COUNT(*) FROM otel_spans = 4, want 10 acknowledged rows"
		if got != 4 || attempts != 1 || !strings.Contains(err.Error(), wantPrefix) {
			t.Fatalf("got=%d attempts=%d err=%q, want got=4 attempts=1 and %q",
				got, attempts, err.Error(), wantPrefix)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("pollLiveCountRows took %v with 40ms budget, want < 500ms", elapsed)
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	t.Run("parent context canceled while waiting aborts poll", func(t *testing.T) {
		outerCtx, outerCancel := context.WithCancel(context.Background())
		defer outerCancel()

		attempts := 0
		start := time.Now()
		got, err := pollLiveCountRows(
			outerCtx, time.Minute, 5*time.Second, "otel_spans", 10, true,
			func(context.Context) (int64, error) {
				attempts++
				outerCancel()
				return 4, nil
			},
		)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("pollLiveCountRows error = %v, want context.Canceled", err)
		}
		if got != 4 || attempts != 1 {
			t.Fatalf("got=%d attempts=%d, want got=4 attempts=1", got, attempts)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("pollLiveCountRows took %v after cancel, want < 500ms", elapsed)
		}
	})

	t.Run("preserves shorter outer context deadline", func(t *testing.T) {
		outerCtx, outerCancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer outerCancel()
		outerDeadline, _ := outerCtx.Deadline()

		var observedDeadline time.Time
		start := time.Now()
		_, err := pollLiveCountRows(
			outerCtx, 2*time.Minute, 5*time.Second, "otel_spans", 10, true,
			func(qCtx context.Context) (int64, error) {
				dl, ok := qCtx.Deadline()
				if !ok {
					return 0, errors.New("query context missing deadline")
				}
				observedDeadline = dl
				<-qCtx.Done()
				return 0, qCtx.Err()
			},
		)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("pollLiveCountRows error = %v, want context.DeadlineExceeded", err)
		}
		if !observedDeadline.Equal(outerDeadline) {
			t.Fatalf("observed deadline = %v, want outer deadline %v", observedDeadline, outerDeadline)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("pollLiveCountRows took %v with 25ms outer deadline, want < 500ms", elapsed)
		}
	})

	t.Run("exact mode rejects overshoot and non-exact accepts overshoot", func(t *testing.T) {
		got, err := pollLiveCountRows(
			context.Background(), time.Second, time.Second, "otel_spans", 10, true,
			func(context.Context) (int64, error) {
				return 11, nil
			},
		)
		if err == nil || got != 11 {
			t.Fatalf("exact overshoot: got=%d err=%v, want got=11 non-nil err", got, err)
		}

		got, err = pollLiveCountRows(
			context.Background(), time.Second, time.Second, "otel_spans", 10, false,
			func(context.Context) (int64, error) {
				return 11, nil
			},
		)
		if err != nil || got != 11 {
			t.Fatalf("non-exact overshoot: got=%d err=%v, want got=11 nil err", got, err)
		}
	})

	t.Run("propagates read error immediately", func(t *testing.T) {
		sentinel := errors.New("query failed")
		attempts := 0
		_, err := pollLiveCountRows(
			context.Background(), time.Second, time.Second, "otel_spans", 10, true,
			func(context.Context) (int64, error) {
				attempts++
				return 0, sentinel
			},
		)
		if !errors.Is(err, sentinel) || attempts != 1 {
			t.Fatalf("attempts=%d err=%v, want attempts=1 sentinel", attempts, err)
		}
	})
}
