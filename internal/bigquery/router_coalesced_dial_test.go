// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func waitForRouterEntryInFlight(t *testing.T, r *Router, dest DestinationKey, want int) {
	t.Helper()
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		e := r.entries[dest]
		return e != nil && e.inFlight == want
	}, 2*time.Second, time.Millisecond, "waiting for entry %v inFlight=%d", dest, want)
}

// Canceling or timing out the opener of a cold destination must not abort the
// shared client dial or poison coalesced healthy waiters: the opener returns
// its own context error promptly while the in-progress dial completes in a
// single attempt for the remaining healthy waiter.
func TestRouterAcquireOpenerCancelDoesNotPoisonCoalescedWaiter(t *testing.T) {
	for _, tc := range []struct {
		name       string
		useTimeout bool
		wantCtxErr error
		wantLabel  string
	}{
		{
			name:       "opener_deadline_exceeded",
			useTimeout: true,
			wantCtxErr: context.DeadlineExceeded,
			wantLabel:  LabelUnavailable,
		},
		{
			name:       "opener_explicit_cancel",
			useTimeout: false,
			wantCtxErr: context.Canceled,
			wantLabel:  LabelCanceled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

			dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
			dialStarted := make(chan struct{})
			dialStartedOnce := sync.OnceFunc(func() { close(dialStarted) })
			releaseDial := make(chan struct{})
			releaseDialOnce := sync.OnceFunc(func() { close(releaseDial) })
			var attempts atomic.Int32
			var dialCanceled atomic.Bool

			r := NewRouter(context.Background(), nil, RouterOptions{
				Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
				MaxDestinations: 1,
				NewClient: func(wCtx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
					attempts.Add(1)
					dialStartedOnce()
					select {
					case <-releaseDial:
						return nil, nil
					case <-wCtx.Done():
						dialCanceled.Store(true)
						return nil, fmt.Errorf("creating BigQuery Storage Write client: %w", wCtx.Err())
					}
				},
				NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
					return &fakeRoutedWriter{
						key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
					}
				},
			})
			defer func() {
				releaseDialOnce()
				closeRouterBounded(t, r)
			}()

			var ctxA context.Context
			var cancelA context.CancelFunc
			if tc.useTimeout {
				ctxA, cancelA = context.WithTimeout(context.Background(), 60*time.Millisecond)
			} else {
				ctxA, cancelA = context.WithCancel(context.Background())
			}
			defer cancelA()

			outACh := make(chan AppendOutcome, 1)
			go func() {
				outACh <- r.Append(ctxA, dest, [][]byte{{1}})
			}()
			var outADrained bool
			defer func() {
				cancelA()
				releaseDialOnce()
				if !outADrained {
					_, _ = drainRouterValue(t, outACh, "opener Append")
				}
			}()

			awaitRouterSignal(t, dialStarted, "cold dial start")

			ctxB, cancelB := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelB()
			outBCh := make(chan AppendOutcome, 1)
			go func() {
				outBCh <- r.Append(ctxB, dest, [][]byte{{2}})
			}()
			var outBDrained bool
			defer func() {
				cancelB()
				releaseDialOnce()
				if !outBDrained {
					_, _ = drainRouterValue(t, outBCh, "coalesced waiter Append")
				}
			}()

			waitForRouterEntryInFlight(t, r, dest, 2)
			if !tc.useTimeout {
				cancelA()
			}

			outA := awaitRouterValue(t, outACh, "opener Append result")
			outADrained = true
			require.Error(t, outA.Err)
			assert.ErrorIs(t, outA.Err, ErrAttemptEndedBeforeSend)
			assert.ErrorIs(t, outA.Err, tc.wantCtxErr)
			assert.Equal(t, Retryable, outA.Verdict.Class)
			assert.Equal(t, OwnerExporterHelper, outA.Verdict.Owner)
			assert.Equal(t, tc.wantLabel, outA.Verdict.Label)

			assert.False(t, dialCanceled.Load(), "shared cold dial must not cancel while healthy waiter remains")
			waitForRouterEntryInFlight(t, r, dest, 1)

			releaseDialOnce()
			outB := awaitRouterValue(t, outBCh, "coalesced waiter Append result")
			outBDrained = true
			require.NoError(t, outB.Err, "healthy coalesced waiter must succeed")
			assert.Equal(t, 1, outB.AcknowledgedRows)
			assert.Equal(t, int32(1), attempts.Load(), "cold dial must complete in a single attempt")

			r.mu.Lock()
			assert.Equal(t, 1, len(r.entries))
			assert.Equal(t, 1, r.liveWriters)
			assert.Zero(t, r.inFlightEvictions)
			assert.Empty(t, r.closingCount)
			r.mu.Unlock()
		})
	}
}

// When all coalesced waiters leave while a cold dial is still in progress, the
// last leaving waiter must cancel the dial context, wait for teardown, and
// leave the router pool completely clean for subsequent Acquire calls.
func TestRouterAcquireAllCoalescedWaitersCancelAbortsDial(t *testing.T) {
	t.Run("last_waiter_cancels_dial_and_rolls_back_pool", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		dialStarted := make(chan struct{})
		dialStartedOnce := sync.OnceFunc(func() { close(dialStarted) })
		dialCanceled := make(chan struct{})
		dialCanceledOnce := sync.OnceFunc(func() { close(dialCanceled) })
		unblockFallback := make(chan struct{})
		unblockFallbackOnce := sync.OnceFunc(func() { close(unblockFallback) })
		var attempts atomic.Int32

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 1,
			NewClient: func(wCtx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
				if attempts.Add(1) == 1 {
					dialStartedOnce()
					select {
					case <-wCtx.Done():
						dialCanceledOnce()
						return nil, fmt.Errorf("creating BigQuery Storage Write client: %w", wCtx.Err())
					case <-unblockFallback:
						return nil, errors.New("fallback unblock")
					}
				}
				return nil, nil
			},
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				return &fakeRoutedWriter{
					key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				}
			},
		})
		defer func() {
			unblockFallbackOnce()
			closeRouterBounded(t, r)
		}()

		ctxA, cancelA := context.WithCancel(context.Background())
		defer cancelA()
		outACh := make(chan AppendOutcome, 1)
		go func() {
			outACh <- r.Append(ctxA, dest, [][]byte{{1}})
		}()
		var outADrained bool
		defer func() {
			cancelA()
			unblockFallbackOnce()
			if !outADrained {
				_, _ = drainRouterValue(t, outACh, "opener Append")
			}
		}()
		awaitRouterSignal(t, dialStarted, "cold dial start")

		ctxB, cancelB := context.WithCancel(context.Background())
		defer cancelB()
		outBCh := make(chan AppendOutcome, 1)
		go func() {
			outBCh <- r.Append(ctxB, dest, [][]byte{{2}})
		}()
		var outBDrained bool
		defer func() {
			cancelB()
			unblockFallbackOnce()
			if !outBDrained {
				_, _ = drainRouterValue(t, outBCh, "waiter Append")
			}
		}()
		waitForRouterEntryInFlight(t, r, dest, 2)

		// First waiter (opener) cancels: dial must remain active for waiter B.
		cancelA()
		outA := awaitRouterValue(t, outACh, "opener Append")
		outADrained = true
		require.ErrorIs(t, outA.Err, context.Canceled)
		assert.ErrorIs(t, outA.Err, ErrAttemptEndedBeforeSend)
		select {
		case <-dialCanceled:
			t.Fatal("NewClient context canceled before last waiter left")
		default:
		}
		waitForRouterEntryInFlight(t, r, dest, 1)

		// Last waiter cancels: dial must cancel and roll back before Append returns.
		cancelB()
		outB := awaitRouterValue(t, outBCh, "last waiter Append")
		outBDrained = true
		require.ErrorIs(t, outB.Err, context.Canceled)
		assert.ErrorIs(t, outB.Err, ErrAttemptEndedBeforeSend)
		assert.Equal(t, LabelCanceled, outB.Verdict.Label)
		select {
		case <-dialCanceled:
		default:
			t.Fatal("NewClient context was not canceled when last waiter left")
		}

		r.mu.Lock()
		assert.Empty(t, r.entries)
		assert.Empty(t, r.opening)
		assert.Empty(t, r.closingCount)
		assert.Zero(t, r.liveWriters)
		assert.Zero(t, r.inFlightEvictions)
		r.mu.Unlock()

		// Subsequent Append succeeds on attempt 2.
		outC := r.Append(context.Background(), dest, [][]byte{{3}})
		require.NoError(t, outC.Err)
		assert.Equal(t, 1, outC.AcknowledgedRows)
		assert.Equal(t, int32(2), attempts.Load())
	})

	t.Run("last_waiter_preserves_permission_denied_from_aborted_dial", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		dialStarted := make(chan struct{})
		dialStartedOnce := sync.OnceFunc(func() { close(dialStarted) })

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 1,
			NewClient: func(wCtx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
				dialStartedOnce()
				<-wCtx.Done()
				return nil, status.Error(codes.PermissionDenied, "denied")
			},
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				return &fakeRoutedWriter{
					key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				}
			},
		})
		defer closeRouterBounded(t, r)

		ctxA, cancelA := context.WithCancel(context.Background())
		defer cancelA()
		outACh := make(chan AppendOutcome, 1)
		go func() {
			outACh <- r.Append(ctxA, dest, [][]byte{{1}})
		}()
		awaitRouterSignal(t, dialStarted, "cold dial start")

		ctxB, cancelB := context.WithCancel(context.Background())
		defer cancelB()
		outBCh := make(chan AppendOutcome, 1)
		go func() {
			outBCh <- r.Append(ctxB, dest, [][]byte{{2}})
		}()
		waitForRouterEntryInFlight(t, r, dest, 2)

		cancelA()
		outA := awaitRouterValue(t, outACh, "opener Append")
		require.ErrorIs(t, outA.Err, context.Canceled)

		cancelB()
		outB := awaitRouterValue(t, outBCh, "last waiter Append")
		require.Error(t, outB.Err)
		assert.False(t, errors.Is(outB.Err, ErrAttemptEndedBeforeSend))
		assert.Equal(t, Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission}, outB.Verdict)
	})
}

// If the opener leaves early while a coalesced waiter remains and NewClient
// subsequently panics in the background dial goroutine, Router must recover
// cleanly, report an init error to the remaining waiter without crashing, and
// restore all pool counters.
func TestRouterAcquireOpenerCancelBeforeNewClientPanicDoesNotCrashWaiter(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	dialStarted := make(chan struct{})
	dialStartedOnce := sync.OnceFunc(func() { close(dialStarted) })
	triggerPanic := make(chan struct{})
	triggerPanicOnce := sync.OnceFunc(func() { close(triggerPanic) })
	var attempts atomic.Int32

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 1,
		NewClient: func(_ context.Context, _ DestinationKey) (*managedwriter.Client, error) {
			if attempts.Add(1) == 1 {
				dialStartedOnce()
				<-triggerPanic
				panic("simulated panic after opener left")
			}
			return nil, nil
		},
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{
				key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
			}
		},
	})
	defer func() {
		triggerPanicOnce()
		closeRouterBounded(t, r)
	}()

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	errACh := make(chan error, 1)
	go func() {
		l, err := r.Acquire(ctxA, dest)
		if l != nil {
			l.Release()
		}
		errACh <- err
	}()
	awaitRouterSignal(t, dialStarted, "cold dial start")

	errBCh := make(chan error, 1)
	go func() {
		l, err := r.Acquire(context.Background(), dest)
		if l != nil {
			l.Release()
		}
		errBCh <- err
	}()
	waitForRouterEntryInFlight(t, r, dest, 2)

	cancelA()
	require.ErrorIs(t, awaitRouterValue(t, errACh, "opener Acquire"), context.Canceled)
	waitForRouterEntryInFlight(t, r, dest, 1)

	triggerPanicOnce()
	errB := awaitRouterValue(t, errBCh, "waiter Acquire after panic")
	require.Error(t, errB)
	assert.Contains(t, errB.Error(), "panicked")

	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.liveWriters == 0 && r.inFlightEvictions == 0 && len(r.closingCount) == 0 && len(r.entries) == 0
	}, 2*time.Second, time.Millisecond)

	lease, err := r.Acquire(context.Background(), dest)
	require.NoError(t, err)
	require.NotNil(t, lease)
	lease.Release()
	assert.Equal(t, int32(2), attempts.Load())
}

// CloseContext must cancel in-flight cold dials, wake all waiting callers with
// errRouterClosed, close any late-constructed writer, and drain without leaks.
func TestRouterCloseContextCancelsInFlightColdDialAndDrainsCleanly(t *testing.T) {
	t.Run("cancels_blocked_newClient_and_wakes_waiters", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		dialStarted := make(chan struct{})
		dialStartedOnce := sync.OnceFunc(func() { close(dialStarted) })

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 1,
			NewClient: func(wCtx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
				dialStartedOnce()
				<-wCtx.Done()
				return nil, wCtx.Err()
			},
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				return &fakeRoutedWriter{
					key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				}
			},
		})

		outACh := make(chan AppendOutcome, 1)
		go func() {
			outACh <- r.Append(context.Background(), dest, [][]byte{{1}})
		}()
		awaitRouterSignal(t, dialStarted, "cold dial start")

		outBCh := make(chan AppendOutcome, 1)
		go func() {
			outBCh <- r.Append(context.Background(), dest, [][]byte{{2}})
		}()
		waitForRouterEntryInFlight(t, r, dest, 2)

		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		require.NoError(t, r.CloseContext(closeCtx))

		outA := awaitRouterValue(t, outACh, "opener Append on shutdown")
		outB := awaitRouterValue(t, outBCh, "waiter Append on shutdown")
		assert.ErrorIs(t, outA.Err, errRouterClosed)
		assert.Equal(t, LabelShutdown, outA.Verdict.Label)
		assert.ErrorIs(t, outB.Err, errRouterClosed)
		assert.Equal(t, LabelShutdown, outB.Verdict.Label)
	})

	t.Run("closes_late_writer_created_during_shutdown_and_surfaces_error", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		writerEntered := make(chan struct{})
		writerEnteredOnce := sync.OnceFunc(func() { close(writerEntered) })
		releaseWriter := make(chan struct{})
		releaseWriterOnce := sync.OnceFunc(func() { close(releaseWriter) })
		closeErr := errors.New("shutdown writer close boom")
		var writerClosed atomic.Bool

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 1,
			NewClient: func(_ context.Context, _ DestinationKey) (*managedwriter.Client, error) {
				return nil, nil
			},
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				writerEnteredOnce()
				<-releaseWriter
				return &fakeRoutedWriter{
					key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
					onCloseCt: func(_ context.Context) error {
						writerClosed.Store(true)
						return closeErr
					},
				}
			},
		})
		defer releaseWriterOnce()

		outACh := make(chan AppendOutcome, 1)
		go func() {
			outACh <- r.Append(context.Background(), dest, [][]byte{{1}})
		}()
		awaitRouterSignal(t, writerEntered, "NewWriter entered")

		closeErrCh := make(chan error, 1)
		go func() {
			cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cCancel()
			closeErrCh <- r.CloseContext(cCtx)
		}()
		require.Eventually(t, func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.closed
		}, 2*time.Second, time.Millisecond)

		releaseWriterOnce()
		outA := awaitRouterValue(t, outACh, "opener Append on shutdown")
		assert.ErrorIs(t, outA.Err, errRouterClosed)
		assert.Equal(t, LabelShutdown, outA.Verdict.Label)

		gotCloseErr := awaitRouterValue(t, closeErrCh, "CloseContext result")
		require.ErrorIs(t, gotCloseErr, closeErr)
		assert.True(t, writerClosed.Load())
	})
}
