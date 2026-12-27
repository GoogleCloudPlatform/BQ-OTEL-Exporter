// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const liveCountPollTimeout = 2 * time.Minute

// pollLiveCountRows bounds both inter-poll waits and each readCount attempt
// with a child context capped to maxWait, so a final query near the deadline
// cannot outlast the polling budget. It rechecks pollCtx.Err() before
// accepting a count so a read finishing right at cancellation does not succeed.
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
	var (
		got      int64
		observed bool
	)
	formatErr := func(err error) error {
		if !observed {
			return fmt.Errorf(
				"SELECT COUNT(*) FROM %s (want %d acknowledged rows, no count observed): %w",
				table, want, err,
			)
		}
		return fmt.Errorf(
			"SELECT COUNT(*) FROM %s = %d, want %d acknowledged rows: %w",
			table, got, want, err,
		)
	}
	for {
		if err := pollCtx.Err(); err != nil {
			return got, formatErr(err)
		}
		n, err := readCount(pollCtx)
		if err != nil {
			if pollCtx.Err() != nil {
				return got, formatErr(err)
			}
			return got, err
		}
		got = n
		observed = true
		if err := pollCtx.Err(); err != nil {
			return got, formatErr(err)
		}
		switch {
		case got == want, !exact && got > want:
			return got, nil
		case exact && got > want:
			return got, fmt.Errorf(
				"SELECT COUNT(*) FROM %s = %d, want exactly the %d acknowledged rows",
				table, got, want,
			)
		}
		if err := waitLiveCountPoll(pollCtx, interval, deadline); err != nil {
			return got, formatErr(err)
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
	t.Run("default live count poll timeout is strictly bounded", func(t *testing.T) {
		if liveCountPollTimeout <= 0 || liveCountPollTimeout > 5*time.Minute {
			t.Fatalf("liveCountPollTimeout = %v, want in (0, 5m]", liveCountPollTimeout)
		}
	})

	t.Run("pre-canceled context returns immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			start := time.Now()
			err := waitLiveCountPoll(ctx, 5*time.Second, start.Add(time.Minute))
			elapsed := time.Since(start)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waitLiveCountPoll error = %v, want context.Canceled", err)
			}
			if elapsed != 0 {
				t.Fatalf("waitLiveCountPoll took %v on canceled context, want 0", elapsed)
			}
		})
	})

	t.Run("mid-wait cancellation aborts promptly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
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
			if elapsed != 15*time.Millisecond {
				t.Fatalf("waitLiveCountPoll took %v after cancel, want 15ms", elapsed)
			}
		})
	})

	t.Run("remaining deadline clamps poll interval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			err := waitLiveCountPoll(context.Background(), 5*time.Second, start.Add(25*time.Millisecond))
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("waitLiveCountPoll error = %v, want nil", err)
			}
			if elapsed != 25*time.Millisecond {
				t.Fatalf("waitLiveCountPoll took %v with 25ms deadline, want 25ms", elapsed)
			}
		})
	})

	t.Run("expired deadline returns immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			err := waitLiveCountPoll(context.Background(), 5*time.Second, start.Add(-time.Millisecond))
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waitLiveCountPoll error = %v, want context.DeadlineExceeded", err)
			}
			if elapsed != 0 {
				t.Fatalf("waitLiveCountPoll took %v past deadline, want 0", elapsed)
			}
		})
	})
}

func TestPollLiveCountRowsCapsContextDeadline(t *testing.T) {
	t.Run("caps query context deadline to polling budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			const pollBudget = 120 * time.Millisecond
			start := time.Now()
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
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("pollLiveCountRows error = %v, want nil", err)
			}
			if got != 10 || attempts != 2 {
				t.Fatalf("got=%d attempts=%d, want got=10 attempts=2", got, attempts)
			}
			if !observedDeadline.Before(outerDeadline) {
				t.Fatalf(
					"observed deadline %v not capped before outer deadline %v",
					observedDeadline, outerDeadline,
				)
			}
			wantDeadline := start.Add(pollBudget)
			if !observedDeadline.Equal(wantDeadline) {
				t.Fatalf(
					"observed deadline %v != %v (capped to %v budget)",
					observedDeadline, wantDeadline, pollBudget,
				)
			}
			if elapsed != 5*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v across 2 attempts, want 5ms", elapsed)
			}
		})
	})

	t.Run("in-flight query at budget boundary aborts when polling budget elapses", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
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
					return 0, qCtx.Err()
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveCountRows error = %v, want context.DeadlineExceeded", err)
			}
			wantPrefix := "SELECT COUNT(*) FROM otel_spans = 4, want 10 acknowledged rows"
			if got != 4 || attempts != 2 || !strings.Contains(err.Error(), wantPrefix) {
				t.Fatalf("got=%d attempts=%d err=%q, want got=4 attempts=2 and substring %q",
					got, attempts, err.Error(), wantPrefix)
			}
			if elapsed != 40*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v with 40ms budget, want 40ms", elapsed)
			}
			if outerCtx.Err() != nil {
				t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
			}
		})
	})

	t.Run("wait expires when query returns below-want count at deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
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
			if elapsed != 40*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v with 40ms budget, want 40ms", elapsed)
			}
			if outerCtx.Err() != nil {
				t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
			}
		})
	})

	t.Run("matching count after context cancellation is rejected", func(t *testing.T) {
		outerCtx, outerCancel := context.WithCancel(context.Background())
		defer outerCancel()

		got, err := pollLiveCountRows(
			outerCtx, time.Minute, 5*time.Millisecond, "otel_spans", 10, true,
			func(context.Context) (int64, error) {
				outerCancel()
				return 10, nil
			},
		)
		if !errors.Is(err, context.Canceled) || got != 10 {
			t.Fatalf("got=%d err=%v, want got=10 context.Canceled", got, err)
		}
	})

	t.Run("matching count after deadline expiry is rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			start := time.Now()
			got, err := pollLiveCountRows(
				outerCtx, 25*time.Millisecond, 5*time.Millisecond, "otel_spans", 10, false,
				func(qCtx context.Context) (int64, error) {
					<-qCtx.Done()
					return 12, nil
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) || got != 12 {
				t.Fatalf("got=%d err=%v, want got=12 context.DeadlineExceeded", got, err)
			}
			if elapsed != 25*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v with 25ms budget, want 25ms", elapsed)
			}
		})
	})

	t.Run("parent context canceled while waiting aborts poll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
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
			if elapsed != 0 {
				t.Fatalf("pollLiveCountRows took %v after cancel, want 0", elapsed)
			}
		})
	})

	t.Run("parent context canceled mid-wait between polls aborts poll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				timer := time.NewTimer(10 * time.Millisecond)
				defer timer.Stop()
				<-timer.C
				outerCancel()
			}()
			defer func() {
				outerCancel()
				<-done
			}()

			attempts := 0
			start := time.Now()
			got, err := pollLiveCountRows(
				outerCtx, time.Minute, 5*time.Second, "otel_spans", 10, true,
				func(context.Context) (int64, error) {
					attempts++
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
			if elapsed != 10*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v after mid-wait cancel, want 10ms", elapsed)
			}
		})
	})

	t.Run("preserves shorter outer context deadline without misleading zero", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			var observedDeadline time.Time
			start := time.Now()
			got, err := pollLiveCountRows(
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
			if got != 0 || strings.Contains(err.Error(), "= 0") ||
				!strings.Contains(err.Error(), "no count observed") {
				t.Fatalf(
					"got=%d err=%q, want got=0 with 'no count observed' and no '= 0'",
					got, err.Error(),
				)
			}
			if !observedDeadline.Equal(outerDeadline) {
				t.Fatalf("observed deadline = %v, want outer deadline %v", observedDeadline, outerDeadline)
			}
			if elapsed != 25*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v with 25ms outer deadline, want 25ms", elapsed)
			}
		})
	})

	t.Run("observed zero count before timeout reports = 0 instead of no count observed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			start := time.Now()
			got, err := pollLiveCountRows(
				outerCtx, 25*time.Millisecond, 5*time.Millisecond, "otel_spans", 10, true,
				func(context.Context) (int64, error) {
					return 0, nil
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveCountRows error = %v, want context.DeadlineExceeded", err)
			}
			if got != 0 || !strings.Contains(err.Error(), "= 0") ||
				strings.Contains(err.Error(), "no count observed") {
				t.Fatalf(
					"got=%d err=%q, want got=0 with '= 0' and without 'no count observed'",
					got, err.Error(),
				)
			}
			if elapsed != 25*time.Millisecond {
				t.Fatalf("pollLiveCountRows took %v with 25ms budget, want 25ms", elapsed)
			}
		})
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
		got, err := pollLiveCountRows(
			context.Background(), time.Second, time.Second, "otel_spans", 10, true,
			func(context.Context) (int64, error) {
				attempts++
				return 0, sentinel
			},
		)
		if !errors.Is(err, sentinel) || got != 0 || attempts != 1 {
			t.Fatalf("got=%d attempts=%d err=%v, want got=0 attempts=1 sentinel", got, attempts, err)
		}
	})
}
