// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const analyticsLiveCountPollTimeout = 2 * time.Minute

func waitAnalyticsLivePollUntil(ctx context.Context, interval time.Duration, deadline time.Time) error {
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

// pollAnalyticsLiveMinCount polls query until it returns at least want. A
// child context capped to maxWait bounds every query attempt as well as the
// waits between attempts, and pollCtx.Err() is rechecked before accepting a
// count so a read finishing right at cancellation does not succeed.
func pollAnalyticsLiveMinCount(
	ctx context.Context,
	maxWait, interval time.Duration,
	want int64,
	query func(context.Context) (int64, error),
) (int64, bool, error) {
	pollCtx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	deadline, _ := pollCtx.Deadline()
	var (
		got      int64
		observed bool
	)
	for {
		if err := pollCtx.Err(); err != nil {
			return got, observed, fmt.Errorf("after waiting (%w)", err)
		}
		n, err := query(pollCtx)
		if err != nil {
			return got, observed, err
		}
		got = n
		observed = true
		if err := pollCtx.Err(); err != nil {
			return got, observed, fmt.Errorf("after waiting (%w)", err)
		}
		if got >= want {
			return got, observed, nil
		}
		if err := waitAnalyticsLivePollUntil(pollCtx, interval, deadline); err != nil {
			return got, observed, fmt.Errorf("after waiting (%w)", err)
		}
	}
}

func formatAnalyticsLiveCountError(label string, want, got int64, observed bool, err error) string {
	if !observed {
		return fmt.Sprintf("%s (want >= %d, no count observed): %v", label, want, err)
	}
	return fmt.Sprintf("%s count = %d (want >= %d): %v", label, got, want, err)
}

func TestPollAnalyticsLiveMinCountCapsContextDeadline(t *testing.T) {
	t.Run("default analytics poll timeout is strictly bounded", func(t *testing.T) {
		if analyticsLiveCountPollTimeout <= 0 || analyticsLiveCountPollTimeout > 5*time.Minute {
			t.Fatalf(
				"analyticsLiveCountPollTimeout = %v, want in (0, 5m]",
				analyticsLiveCountPollTimeout,
			)
		}
	})

	t.Run("caps query context deadline to polling budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			const pollBudget = 120 * time.Millisecond
			start := time.Now()
			attempts := 0
			var observedDeadline time.Time
			got, observed, err := pollAnalyticsLiveMinCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					attempts++
					dl, ok := qCtx.Deadline()
					if !ok {
						return 0, errors.New("query context missing deadline")
					}
					observedDeadline = dl
					if attempts == 1 {
						return 1, nil
					}
					return 5, nil
				},
			)
			if err != nil {
				t.Fatalf("pollAnalyticsLiveMinCount error = %v, want nil", err)
			}
			if got != 5 || !observed || attempts != 2 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=5 observed=true attempts=2",
					got, observed, attempts)
			}
			if !observedDeadline.Before(outerDeadline) {
				t.Fatalf("observed deadline %v not capped before outer deadline %v", observedDeadline, outerDeadline)
			}
			if wantDeadline := start.Add(pollBudget); !observedDeadline.Equal(wantDeadline) {
				t.Fatalf("observed deadline %v != %v (capped to %v budget)", observedDeadline, wantDeadline, pollBudget)
			}
		})
	})

	t.Run("in-flight query at budget boundary aborts when polling budget elapses", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			const pollBudget = 40 * time.Millisecond
			attempts := 0
			start := time.Now()
			got, observed, err := pollAnalyticsLiveMinCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					attempts++
					if attempts == 1 {
						return 1, nil
					}
					<-qCtx.Done()
					return 0, qCtx.Err()
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollAnalyticsLiveMinCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 1 || !observed || attempts != 2 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=1 observed=true attempts=2",
					got, observed, attempts)
			}
			if elapsed != pollBudget {
				t.Fatalf("pollAnalyticsLiveMinCount took %v, want %v budget", elapsed, pollBudget)
			}
			if outerCtx.Err() != nil {
				t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
			}
		})
	})

	t.Run("matching count after context cancellation is rejected", func(t *testing.T) {
		outerCtx, outerCancel := context.WithCancel(context.Background())
		defer outerCancel()

		got, observed, err := pollAnalyticsLiveMinCount(
			outerCtx, time.Minute, 5*time.Millisecond, 3,
			func(context.Context) (int64, error) {
				outerCancel()
				return 3, nil
			},
		)
		if !errors.Is(err, context.Canceled) || got != 3 || !observed {
			t.Fatalf("got=%d observed=%v err=%v, want got=3 observed=true context.Canceled",
				got, observed, err)
		}
	})

	t.Run("matching count after deadline expiry is rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			const pollBudget = 25 * time.Millisecond
			start := time.Now()
			got, observed, err := pollAnalyticsLiveMinCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					<-qCtx.Done()
					return 3, nil
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) || got != 3 || !observed {
				t.Fatalf("got=%d observed=%v err=%v, want got=3 observed=true context.DeadlineExceeded",
					got, observed, err)
			}
			if elapsed != pollBudget {
				t.Fatalf("pollAnalyticsLiveMinCount took %v, want %v budget", elapsed, pollBudget)
			}
		})
	})

	t.Run("preserves shorter outer context deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const outerBudget = 25 * time.Millisecond
			outerCtx, outerCancel := context.WithTimeout(context.Background(), outerBudget)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			var observedDeadline time.Time
			start := time.Now()
			got, observed, err := pollAnalyticsLiveMinCount(
				outerCtx, 2*time.Minute, 5*time.Second, 3,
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
				t.Fatalf("pollAnalyticsLiveMinCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 0 || observed {
				t.Fatalf("got=%d observed=%v, want got=0 observed=false", got, observed)
			}
			if !observedDeadline.Equal(outerDeadline) {
				t.Fatalf("observed deadline = %v, want outer deadline %v", observedDeadline, outerDeadline)
			}
			if elapsed != outerBudget {
				t.Fatalf("pollAnalyticsLiveMinCount took %v, want %v outer deadline", elapsed, outerBudget)
			}
		})
	})

	t.Run("propagates first query error without misleading zero", func(t *testing.T) {
		sentinel := errors.New("query failed")
		got, observed, err := pollAnalyticsLiveMinCount(
			context.Background(), time.Second, 5*time.Millisecond, 2,
			func(context.Context) (int64, error) {
				return 0, sentinel
			},
		)
		if !errors.Is(err, sentinel) || got != 0 || observed {
			t.Fatalf("got=%d observed=%v err=%v, want got=0 observed=false sentinel", got, observed, err)
		}
		msg := formatAnalyticsLiveCountError("otel_spans_dedup count", 2, got, observed, err)
		if strings.Contains(msg, "= 0") || !strings.Contains(msg, "no count observed") {
			t.Fatalf("message = %q, want 'no count observed' without '= 0'", msg)
		}
		obsMsg := formatAnalyticsLiveCountError("otel_spans_dedup count", 2, 0, true, context.DeadlineExceeded)
		if !strings.Contains(obsMsg, "count = 0 (want >= 2)") {
			t.Fatalf("observed-zero message = %q, want 'count = 0 (want >= 2)'", obsMsg)
		}
	})

	t.Run("non-positive poll intervals do not block and honor cancel and deadline", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			interval time.Duration
		}{
			{name: "zero", interval: 0},
			{name: "negative", interval: -10 * time.Millisecond},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now()
					if err := waitAnalyticsLivePollUntil(
						context.Background(), tc.interval, start.Add(time.Minute),
					); err != nil {
						t.Fatalf("waitAnalyticsLivePollUntil(%v) = %v, want nil", tc.interval, err)
					}
					if elapsed := time.Since(start); elapsed != 0 {
						t.Fatalf("waitAnalyticsLivePollUntil(%v) took %v, want 0", tc.interval, elapsed)
					}

					canceledCtx, cancel := context.WithCancel(context.Background())
					cancel()
					if err := waitAnalyticsLivePollUntil(
						canceledCtx, tc.interval, start.Add(time.Minute),
					); !errors.Is(err, context.Canceled) {
						t.Fatalf(
							"waitAnalyticsLivePollUntil(canceled, %v) = %v, want context.Canceled",
							tc.interval, err,
						)
					}

					if err := waitAnalyticsLivePollUntil(
						context.Background(), tc.interval, start.Add(-time.Millisecond),
					); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf(
							"waitAnalyticsLivePollUntil(expired, %v) = %v, want context.DeadlineExceeded",
							tc.interval, err,
						)
					}

					attempts := 0
					got, observed, err := pollAnalyticsLiveMinCount(
						context.Background(), time.Minute, tc.interval, 3,
						func(context.Context) (int64, error) {
							attempts++
							if attempts == 1 {
								return 1, nil
							}
							if attempts > 2 {
								return 0, fmt.Errorf("unexpected poll attempt %d", attempts)
							}
							return 4, nil
						},
					)
					if err != nil || got != 4 || !observed || attempts != 2 {
						t.Fatalf(
							"pollAnalyticsLiveMinCount(%v) = (%d, %v, %v) attempts=%d, want (4, true, nil) attempts=2",
							tc.interval, got, observed, err, attempts,
						)
					}
					if elapsed := time.Since(start); elapsed != 0 {
						t.Fatalf("pollAnalyticsLiveMinCount(%v) took %v, want 0", tc.interval, elapsed)
					}

					const pollBudget = 25 * time.Millisecond
					budgetStart := time.Now()
					budgetAttempts := 0
					got, observed, err = pollAnalyticsLiveMinCount(
						context.Background(), pollBudget, tc.interval, 3,
						func(qCtx context.Context) (int64, error) {
							budgetAttempts++
							if budgetAttempts == 1 {
								return 1, nil
							}
							<-qCtx.Done()
							return 0, qCtx.Err()
						},
					)
					if !errors.Is(err, context.DeadlineExceeded) || got != 1 || !observed || budgetAttempts != 2 {
						t.Fatalf(
							"budget poll(%v) = (%d, %v, %v) attempts=%d, want (1, true, DeadlineExceeded) attempts=2",
							tc.interval, got, observed, err, budgetAttempts,
						)
					}
					if elapsed := time.Since(budgetStart); elapsed != pollBudget {
						t.Fatalf("budget poll(%v) took %v, want %v", tc.interval, elapsed, pollBudget)
					}
				})
			})
		}
	})
}
