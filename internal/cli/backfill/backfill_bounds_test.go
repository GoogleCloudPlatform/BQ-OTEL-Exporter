// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/api/option"
	"google.golang.org/grpc"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type boundsRoundTripFunc func(*http.Request) (*http.Response, error)

func (f boundsRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type boundsStallingCloseSendStream struct {
	grpc.ClientStream
	lifetimeCtx  func() context.Context
	closeEntered func()
	release      chan struct{}
}

func (s *boundsStallingCloseSendStream) CloseSend() error {
	s.closeEntered()
	lctx := s.lifetimeCtx()
	select {
	case <-lctx.Done():
		return s.ClientStream.CloseSend()
	case <-s.release:
		return s.ClientStream.CloseSend()
	}
}

type boundsStubSinkCloser struct {
	fn func(context.Context) error
}

func (s boundsStubSinkCloser) CloseContext(ctx context.Context) error {
	return s.fn(ctx)
}

func TestOpenSinksCloseAllBoundedOnStalledStream(t *testing.T) {
	// Not parallel: overrides package-level sinkCloseTimeout and newWriteClient.
	origTimeout := sinkCloseTimeout
	sinkCloseTimeout = 80 * time.Millisecond
	t.Cleanup(func() { sinkCloseTimeout = origTimeout })

	bq := bqfake.NewServer(t)
	entered := make(chan struct{})
	closeEntered := sync.OnceFunc(func() { close(entered) })
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	var (
		lctxMu sync.Mutex
		lctx   context.Context
	)
	origNewClient := newWriteClient
	t.Cleanup(func() { newWriteClient = origNewClient })
	newWriteClient = func(ctx context.Context, project string, opts ...option.ClientOption) (*managedwriter.Client, error) {
		lctxMu.Lock()
		lctx = ctx
		lctxMu.Unlock()
		return origNewClient(ctx, project, opts...)
	}

	interceptor := func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		cs, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			return nil, err
		}
		return &boundsStallingCloseSendStream{
			ClientStream: cs,
			lifetimeCtx: func() context.Context {
				lctxMu.Lock()
				defer lctxMu.Unlock()
				return lctx
			},
			closeEntered: closeEntered,
			release:      release,
		}, nil
	}

	opts := append(bq.WriteClientOptions(), option.WithGRPCDialOption(grpc.WithStreamInterceptor(interceptor)))
	cfg := Config{
		Project:            "p",
		Dataset:            "d",
		Signal:             SignalAuto,
		TracesTable:        DefaultTracesTable,
		LogsTable:          DefaultLogsTable,
		MetricsTable:       DefaultMetricsTable,
		StreamPoolSize:     1,
		WriteClientOptions: opts,
	}
	sinks, closeAll, err := openSinks(cfg)
	if err != nil {
		t.Fatalf("openSinks: %v", err)
	}
	var closeOnce sync.Once
	runCloseAll := func() { closeOnce.Do(closeAll) }
	t.Cleanup(func() {
		unblock()
		runCloseAll()
	})
	td, _ := newSpans(1, "stalled-close", spanStart)
	rows, rejects := transform.SpanRows(td, transform.Options{
		Limits:      transform.DefaultLimits(),
		MaxRowBytes: maxRowBytes,
	})
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("SpanRows: got %d rows, %d rejects; want 1 row, 0 rejects", len(rows), len(rejects))
	}
	encodedSpan, err := sinks[SignalTraces].enc.Encode(rows[0])
	if err != nil {
		t.Fatalf("Encode span: %v", err)
	}
	out := sinks[SignalTraces].writer.Append(context.Background(), [][]byte{encodedSpan})
	if out.Err != nil {
		t.Fatalf("Append: %v", out.Err)
	}
	if len(out.RowErrors) != 0 {
		t.Fatalf("Append RowErrors = %+v, want none", out.RowErrors)
	}
	if !out.IsAcked(0) {
		t.Fatalf("Append did not acknowledge row 0 before CloseSend")
	}
	stored := bq.Rows(DefaultTracesTable)
	if len(stored) != 1 {
		t.Fatalf("bq rows = %d, want 1 acknowledged span before CloseSend", len(stored))
	}
	if gotNano, ok := stored[0]["start_time_unix_nano"].(int64); !ok || gotNano != spanStart.UnixNano() {
		t.Fatalf("stored start_time_unix_nano = %#v, want %d", stored[0]["start_time_unix_nano"], spanStart.UnixNano())
	}

	start := time.Now()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		runCloseAll()
	}()

	enterTimer := time.NewTimer(2 * time.Second)
	defer enterTimer.Stop()
	select {
	case <-entered:
	case <-enterTimer.C:
		unblock()
		<-closed
		t.Fatal("CloseSend interceptor was never entered")
	}

	closeTimer := time.NewTimer(2 * time.Second)
	defer closeTimer.Stop()
	select {
	case <-closed:
	case <-closeTimer.C:
		unblock()
		<-closed
		t.Fatalf("closeAll stalled past bounded teardown timeout (%v)", sinkCloseTimeout)
	}
	if elapsed := time.Since(start); elapsed < 40*time.Millisecond {
		t.Fatalf("closeAll returned too early (%v), expected teardown wait near %v", elapsed, sinkCloseTimeout)
	}

	lctxMu.Lock()
	gotLctx := lctx
	lctxMu.Unlock()
	if gotLctx == nil || gotLctx.Err() == nil {
		t.Fatalf("expected lifetimeCtx to be canceled after closeAll timeout")
	}

	// Ensure background writer teardown finishes cleanly before goleak checks.
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer drainCancel()
	for _, s := range sinks {
		if err := s.writer.CloseContext(drainCtx); err != nil {
			t.Fatalf("post-abort writer drain: %v", err)
		}
	}
}

func TestCloseSinksWithTimeoutConcurrentAndOrdering(t *testing.T) {
	t.Parallel()

	t.Run("graceful_order_client_before_cancel_before_creds", func(t *testing.T) {
		t.Parallel()
		var (
			mu         sync.Mutex
			events     []string
			closedCnt  atomic.Int32
			sawDeadlin atomic.Int32
		)
		record := func(ev string) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		mkCloser := func() sinkCloser {
			return boundsStubSinkCloser{fn: func(ctx context.Context) error {
				if _, ok := ctx.Deadline(); ok {
					sawDeadlin.Add(1)
				}
				closedCnt.Add(1)
				return nil
			}}
		}
		closeSinksWithTimeout(
			[]sinkCloser{mkCloser(), mkCloser(), mkCloser()},
			func() error { record("clientClose"); return nil },
			func() { record("cancel") },
			func() { record("closeCreds") },
			time.Second,
		)
		if closedCnt.Load() != 3 || sawDeadlin.Load() != 3 {
			t.Fatalf("closed=%d sawDeadline=%d, want 3/3", closedCnt.Load(), sawDeadlin.Load())
		}
		want := []string{"clientClose", "cancel", "closeCreds"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})

	t.Run("timeout_cancels_before_client_and_does_not_starve_healthy_sinks", func(t *testing.T) {
		t.Parallel()
		var (
			mu            sync.Mutex
			events        []string
			healthyClosed atomic.Int32
			hungEntered   = make(chan struct{})
			abort         = make(chan struct{})
			abortOnce     sync.Once
		)
		release := func() { abortOnce.Do(func() { close(abort) }) }
		t.Cleanup(release)
		record := func(ev string) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		hung := boundsStubSinkCloser{fn: func(ctx context.Context) error {
			close(hungEntered)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-abort:
				return errors.New("aborted by test watchdog")
			}
		}}
		healthy := func() sinkCloser {
			return boundsStubSinkCloser{fn: func(ctx context.Context) error {
				select {
				case <-hungEntered:
				case <-abort:
					return errors.New("aborted by test watchdog")
				}
				// Count only closes that execute before the shared deadline
				// expires so sequential closes behind a hung sink fail.
				if ctx.Err() == nil {
					healthyClosed.Add(1)
				}
				return nil
			}}
		}

		start := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			closeSinksWithTimeout(
				[]sinkCloser{hung, healthy(), healthy()},
				func() error { record("clientClose"); return nil },
				func() { record("cancel") },
				func() { record("closeCreds") },
				60*time.Millisecond,
			)
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		select {
		case <-done:
		case <-watchdog.C:
			release()
			<-done
			t.Fatal("closeSinksWithTimeout stalled past 2s watchdog")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("closeSinksWithTimeout took %v, want bounded near 60ms", elapsed)
		}
		if healthyClosed.Load() != 2 {
			t.Fatalf("healthyClosed = %d, want 2 (concurrent close must not be starved by hung sink)", healthyClosed.Load())
		}
		want := []string{"cancel", "clientClose", "closeCreds"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})

	t.Run("timeout_cancels_lifetime_while_closer_ignores_ctx", func(t *testing.T) {
		t.Parallel()
		var (
			mu               sync.Mutex
			events           []string
			lifetimeCanceled = make(chan struct{})
			cancelOnce       sync.Once
			abort            = make(chan struct{})
			abortOnce        sync.Once
		)
		release := func() { abortOnce.Do(func() { close(abort) }) }
		t.Cleanup(release)
		record := func(ev string) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		// Simulate a closer stuck before it can observe closeCtx (e.g. waiting
		// on a lifetimeCtx-bound stream operation or lock). Only AfterFunc's
		// lifetimeCtx cancel can unblock it at the teardown deadline.
		ignoresCloseCtx := boundsStubSinkCloser{fn: func(context.Context) error {
			select {
			case <-lifetimeCanceled:
				return context.Canceled
			case <-abort:
				return errors.New("aborted by test watchdog")
			}
		}}

		start := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			closeSinksWithTimeout(
				[]sinkCloser{ignoresCloseCtx},
				func() error { record("clientClose"); return nil },
				func() {
					record("cancel")
					cancelOnce.Do(func() { close(lifetimeCanceled) })
				},
				func() { record("closeCreds") },
				60*time.Millisecond,
			)
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		select {
		case <-done:
		case <-watchdog.C:
			release()
			<-done
			t.Fatal("closeSinksWithTimeout stalled: lifetimeCtx was not canceled while closer ignored closeCtx")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("closeSinksWithTimeout took %v, want bounded near 60ms", elapsed)
		}
		want := []string{"cancel", "clientClose", "closeCreds"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})

	t.Run("empty_closers_runs_cleanup", func(t *testing.T) {
		t.Parallel()
		var events []string
		closeSinksWithTimeout(
			nil,
			func() error { events = append(events, "clientClose"); return nil },
			func() { events = append(events, "cancel") },
			func() { events = append(events, "closeCreds") },
			0,
		)
		want := []string{"clientClose", "cancel", "closeCreds"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})
}

func TestGCSStoreListResponseSizeBounds(t *testing.T) {
	// Not parallel at top level: default_limit_rejects_over_16mib transfers >16 MiB
	// over loopback and can starve timing-sensitive sibling tests under -race -cpu=1.

	t.Run("exact_max_bytes_succeeds", func(t *testing.T) {
		t.Parallel()
		payload := `{"items":[{"name":"a.jsonl","generation":"1","size":"42"}]}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(srv.Close)

		store := &gcsStore{
			client:               srv.Client(),
			baseURL:              srv.URL,
			cleanup:              func() {},
			attempts:             1,
			backoff:              time.Millisecond,
			maxBackoff:           time.Millisecond,
			listMaxResponseBytes: int64(len(payload)),
			listPageTimeout:      2 * time.Second,
		}
		var got []Object
		err := store.List(context.Background(), "b", "p/", func(o Object) error {
			got = append(got, o)
			return nil
		})
		if err != nil {
			t.Fatalf("exact boundary List failed: %v", err)
		}
		if len(got) != 1 || got[0].Name != "a.jsonl" || got[0].Size != 42 {
			t.Fatalf("got objects %+v, want single a.jsonl size 42", got)
		}
	})

	t.Run("one_byte_over_max_bytes_rejected", func(t *testing.T) {
		t.Parallel()
		payload := `{"items":[{"name":"a.jsonl","generation":"1","size":"42"}]}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(srv.Close)

		limit := int64(len(payload) - 1)
		store := &gcsStore{
			client:               srv.Client(),
			baseURL:              srv.URL,
			cleanup:              func() {},
			attempts:             1,
			backoff:              time.Millisecond,
			maxBackoff:           time.Millisecond,
			listMaxResponseBytes: limit,
			listPageTimeout:      2 * time.Second,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		if err == nil {
			t.Fatalf("List accepted %d-byte response with limit %d", len(payload), limit)
		}
		if !strings.Contains(err.Error(), "exceeds maximum response size") {
			t.Fatalf("err = %q, want explicit oversize error", err.Error())
		}
	})

	t.Run("default_limit_rejects_over_16mib", func(t *testing.T) {
		t.Parallel()
		payload := strings.Repeat(" ", defaultGCSListMaxResponseBytes+1024) + `{"items":[]}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, payload)
		}))
		t.Cleanup(srv.Close)

		store := &gcsStore{
			client:     srv.Client(),
			baseURL:    srv.URL,
			cleanup:    func() {},
			attempts:   1,
			backoff:    time.Millisecond,
			maxBackoff: time.Millisecond,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		if err == nil {
			t.Fatalf("List accepted >16 MiB response under default cap")
		}
		if !strings.Contains(err.Error(), "exceeds maximum response size") {
			t.Fatalf("err = %q, want explicit oversize error", err.Error())
		}
	})
}

func TestGCSStoreListPerPageTimeout(t *testing.T) {
	t.Parallel()

	t.Run("default_deadline_attached_to_request", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[]}`)
		}))
		t.Cleanup(srv.Close)

		var (
			sawDeadline bool
			remaining   time.Duration
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if dl, ok := req.Context().Deadline(); ok {
				sawDeadline = true
				remaining = time.Until(dl)
			}
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:     c,
			baseURL:    srv.URL,
			cleanup:    func() {},
			attempts:   1,
			backoff:    time.Millisecond,
			maxBackoff: time.Millisecond,
		}
		if err := store.List(context.Background(), "b", "p/", func(Object) error { return nil }); err != nil {
			t.Fatalf("List: %v", err)
		}
		if !sawDeadline {
			t.Fatal("List issued HTTP request without a per-page context deadline")
		}
		if remaining <= 0 || remaining > defaultGCSListPageTimeout+time.Second {
			t.Fatalf("per-page deadline remaining = %v, want within (0, %v]", remaining, defaultGCSListPageTimeout)
		}
	})

	t.Run("slow_headers_times_out_promptly_per_attempt", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var (
			clientAttempts atomic.Int32
			dlMu           sync.Mutex
			deadlines      []time.Time
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			if dl, ok := req.Context().Deadline(); ok {
				dlMu.Lock()
				deadlines = append(deadlines, dl)
				dlMu.Unlock()
			}
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         15 * time.Millisecond,
			maxBackoff:      30 * time.Millisecond,
			listPageTimeout: 60 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("slow header List stalled past 2s watchdog (listPageTimeout=%v, abortErr=%v)", store.listPageTimeout, drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "attempt 3/3") || !strings.Contains(err.Error(), "60ms") {
			t.Fatalf("err = %q, want attempt count 3/3 and timeout 60ms", err.Error())
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("slow header List took %v, want bounded retries near 3x60ms", elapsed)
		}
		if got := clientAttempts.Load(); got != 3 {
			t.Fatalf("client attempts = %d, want 3 (each stalled attempt must time out and retry up to maxAttempts)", got)
		}
		dlMu.Lock()
		gotDeadlines := slices.Clone(deadlines)
		dlMu.Unlock()
		if len(gotDeadlines) != 3 || !gotDeadlines[1].After(gotDeadlines[0]) || !gotDeadlines[2].After(gotDeadlines[1]) {
			t.Fatalf("attempt deadlines did not advance per attempt: %v", gotDeadlines)
		}
	})

	t.Run("stalled_attempt_retries_and_recovers_on_next_attempt", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[{"name":"recovered.jsonl","generation":"1","size":"9"}]}`)
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         10 * time.Millisecond,
			maxBackoff:      10 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		var got []Object
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(o Object) error {
				got = append(got, o)
				return nil
			})
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("stalled-attempt recovery List stalled past 2s watchdog (listPageTimeout=%v, abortErr=%v)", store.listPageTimeout, drainErr)
		}
		if err != nil {
			t.Fatalf("List failed after single stalled attempt: %v", err)
		}
		if clientAttempts.Load() != 2 {
			t.Fatalf("client attempts = %d, want 2", clientAttempts.Load())
		}
		if len(got) != 1 || got[0].Name != "recovered.jsonl" || got[0].Size != 9 {
			t.Fatalf("got objects %+v, want single recovered.jsonl size 9", got)
		}
	})

	t.Run("slow_body_times_out_promptly", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"items":[`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		store := &gcsStore{
			client:          srv.Client(),
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        1,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf(
				"slow body List stalled past 3s watchdog (listPageTimeout=%v, abortErr=%v)",
				store.listPageTimeout, drainErr,
			)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "timed out after 300ms") {
			t.Fatalf("err = %q, want timed out after 300ms", err.Error())
		}
		if strings.Contains(err.Error(), "last HTTP error") {
			t.Fatalf("err = %q, single-attempt 2xx body stall must not include last HTTP error", err.Error())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("slow body List took %v, want prompt timeout near 300ms", elapsed)
		}
	})

	t.Run("non_2xx_error_body_cut_by_page_deadline_reports_deadline", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		store := &gcsStore{
			client:          srv.Client(),
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        1,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf(
				"non-2xx stalled error body List stalled past 3s watchdog (listPageTimeout=%v, abortErr=%v)",
				store.listPageTimeout, drainErr,
			)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded when page deadline cuts non-2xx body read", err)
		}
		if !strings.Contains(err.Error(), "HTTP 404") ||
			!strings.Contains(err.Error(), "attempt 1/1") ||
			!strings.Contains(err.Error(), "300ms") {
			t.Fatalf("err = %q, want HTTP 404, attempt 1/1, and timeout 300ms preserved", err.Error())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("non-2xx stalled error body List took %v, want prompt timeout near 300ms", elapsed)
		}
	})

	t.Run("non_retryable_4xx_stalled_error_body_fails_without_retry", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         10 * time.Millisecond,
			maxBackoff:      10 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf(
				"non-retryable 403 stalled error body List stalled past 3s watchdog (listPageTimeout=%v, abortErr=%v)",
				store.listPageTimeout, drainErr,
			)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "HTTP 403") ||
			!strings.Contains(err.Error(), "attempt 1/3") ||
			!strings.Contains(err.Error(), "300ms") {
			t.Fatalf("err = %q, want HTTP 403, attempt 1/3, and timeout 300ms", err.Error())
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1 (definite 4xx must not retry even when error body stalls)", got)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("non-retryable 403 stalled error body List took %v, want prompt failure near 300ms", elapsed)
		}
	})

	t.Run("peer_truncated_404_error_body_fails_without_retry_or_deadline", func(t *testing.T) {
		t.Parallel()
		var clientAttempts atomic.Int32
		c := &http.Client{
			Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				clientAttempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(io.MultiReader(strings.NewReader(`{"error":`), &boundsErrReader{err: io.ErrUnexpectedEOF})),
				}, nil
			}),
		}

		store := &gcsStore{
			client:          c,
			baseURL:         "http://127.0.0.1:1",
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		if err == nil {
			t.Fatal("expected HTTP 404 error for peer-truncated error body, got nil")
		}
		if !strings.Contains(err.Error(), "HTTP 404") {
			t.Fatalf("err = %q, want HTTP 404", err.Error())
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, peer-truncated 404 body must not report context deadline or cancellation", err)
		}
		if strings.Contains(strings.ToLower(err.Error()), "timed out") {
			t.Fatalf("err = %q, peer-truncated 404 body must not report a timeout", err.Error())
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("caller_cancellation_during_retry_backoff_exits_promptly", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"message":"unavailable"}}`)
		}))
		t.Cleanup(srv.Close)

		var (
			clientAttempts  atomic.Int32
			firstBodyClosed = make(chan struct{})
			firstOnce       sync.Once
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			resp, err := origRT.RoundTrip(req)
			if err == nil && resp != nil && resp.Body != nil {
				resp.Body = &boundsCloseNotifyReadCloser{
					ReadCloser: resp.Body,
					onClose:    func() { firstOnce.Do(func() { close(firstBodyClosed) }) },
				}
			}
			return resp, err
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         5 * time.Second,
			maxBackoff:      5 * time.Second,
			listPageTimeout: 5 * time.Second,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()

		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()

		firstTimer := time.NewTimer(2 * time.Second)
		defer firstTimer.Stop()
		select {
		case <-firstBodyClosed:
		case <-firstTimer.C:
			callerCancel()
			t.Fatal("first attempt did not finish reading error body within 2s")
		}
		// Give the retry loop a moment to enter the 5s backoff sleep before cancelling.
		backoffEnter := time.NewTimer(15 * time.Millisecond)
		defer backoffEnter.Stop()
		select {
		case <-backoffEnter.C:
		case err := <-errCh:
			t.Fatalf("List exited unexpectedly before caller cancellation during backoff: %v", err)
		}
		callerCancel()

		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			t.Fatal("List did not exit promptly after caller cancellation during backoff")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, must not report context.DeadlineExceeded on caller cancellation", err)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("cancelled backoff List took %v, want prompt exit < 1s", elapsed)
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("zero_attempts_clamped_to_one_in_timeout_message", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        0,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 40 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("zero-attempts List stalled past 2s watchdog (listPageTimeout=%v, abortErr=%v)", store.listPageTimeout, drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "attempt 1/1") || !strings.Contains(err.Error(), "40ms") {
			t.Fatalf("err = %q, want attempt 1/1 and timeout 40ms", err.Error())
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("caller_cancellation_during_2xx_body_read_reports_canceled", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"items":[`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var (
			clientAttempts atomic.Int32
			firstByteRead  = make(chan struct{})
			firstOnce      sync.Once
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			resp, err := origRT.RoundTrip(req)
			if err == nil && resp != nil && resp.Body != nil {
				resp.Body = &boundsFirstReadNotifyReadCloser{
					ReadCloser:  resp.Body,
					onFirstRead: func() { firstOnce.Do(func() { close(firstByteRead) }) },
				}
			}
			return resp, err
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()

		readTimer := time.NewTimer(2 * time.Second)
		defer readTimer.Stop()
		select {
		case <-firstByteRead:
		case <-readTimer.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("2xx body read did not start within 2s (abortErr=%v)", drainErr)
		}
		callerCancel()

		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			unblock()
			drainErr := <-errCh
			t.Fatalf("2xx body cancel List stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, must not report context.DeadlineExceeded on caller cancel", err)
		}
		if strings.Contains(err.Error(), "timed out after") {
			t.Fatalf("err = %q, caller cancellation during 2xx body read must not report attempt timeout", err.Error())
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("cancelled 2xx body List took %v, want prompt exit < 1s", elapsed)
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("caller_cancellation_during_non_2xx_error_body_read_reports_canceled", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var (
			clientAttempts atomic.Int32
			firstByteRead  = make(chan struct{})
			firstOnce      sync.Once
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			resp, err := origRT.RoundTrip(req)
			if err == nil && resp != nil && resp.Body != nil {
				resp.Body = &boundsFirstReadNotifyReadCloser{
					ReadCloser:  resp.Body,
					onFirstRead: func() { firstOnce.Do(func() { close(firstByteRead) }) },
				}
			}
			return resp, err
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()

		readTimer := time.NewTimer(2 * time.Second)
		defer readTimer.Stop()
		select {
		case <-firstByteRead:
		case <-readTimer.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("non-2xx error body read did not start within 2s (abortErr=%v)", drainErr)
		}
		callerCancel()

		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			unblock()
			drainErr := <-errCh
			t.Fatalf("non-2xx error body cancel List stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, must not report context.DeadlineExceeded on caller cancel", err)
		}
		if strings.Contains(err.Error(), "timed out after") || strings.Contains(err.Error(), "HTTP ") {
			t.Fatalf("err = %q, caller cancellation during non-2xx body read must return caller cancel without HTTP/timeout wording", err.Error())
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("cancelled non-2xx body List took %v, want prompt exit < 1s", elapsed)
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("retryable_503_stalled_error_body_exhausts_attempts_with_final_attempt_count", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         10 * time.Millisecond,
			maxBackoff:      10 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("503 stalled error body exhaustion List stalled past 3s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "HTTP 503") ||
			!strings.Contains(err.Error(), "attempt 2/2") ||
			!strings.Contains(err.Error(), "300ms") {
			t.Fatalf("err = %q, want HTTP 503, attempt 2/2, and timeout 300ms", err.Error())
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
	})

	t.Run("retryable_429_stalled_error_body_retries_and_recovers", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":`)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[{"name":"after-429-stall.jsonl","generation":"1","size":"6"}]}`)
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         10 * time.Millisecond,
			maxBackoff:      10 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		var got []Object
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(o Object) error {
				got = append(got, o)
				return nil
			})
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("429 stalled error body recovery List stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		if err != nil {
			t.Fatalf("List failed after stalled 429 error body: %v", err)
		}
		if clientAttempts.Load() != 2 {
			t.Fatalf("client attempts = %d, want 2", clientAttempts.Load())
		}
		if len(got) != 1 || got[0].Name != "after-429-stall.jsonl" || got[0].Size != 6 {
			t.Fatalf("got objects %+v, want single after-429-stall.jsonl size 6", got)
		}
	})

	t.Run("non_2xx_stalled_error_body_retries_and_recovers", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":`)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[{"name":"after-stalled-err.jsonl","generation":"1","size":"5"}]}`)
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         10 * time.Millisecond,
			maxBackoff:      10 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		var got []Object
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(o Object) error {
				got = append(got, o)
				return nil
			})
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("non-2xx stalled error body recovery List stalled past 2s watchdog (listPageTimeout=%v, abortErr=%v)", store.listPageTimeout, drainErr)
		}
		if err != nil {
			t.Fatalf("List failed after stalled error body: %v", err)
		}
		if clientAttempts.Load() != 2 {
			t.Fatalf("client attempts = %d, want 2", clientAttempts.Load())
		}
		if len(got) != 1 || got[0].Name != "after-stalled-err.jsonl" || got[0].Size != 5 {
			t.Fatalf("got objects %+v, want single after-stalled-err.jsonl size 5", got)
		}
	})

	t.Run("non_timeout_transport_error_preserved_across_retries", func(t *testing.T) {
		t.Parallel()
		errSyntheticDial := errors.New("synthetic dial refused")
		var clientAttempts atomic.Int32
		c := &http.Client{
			Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				clientAttempts.Add(1)
				return nil, errSyntheticDial
			}),
		}

		store := &gcsStore{
			client:          c,
			baseURL:         "http://127.0.0.1:1",
			cleanup:         func() {},
			attempts:        2,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		if !errors.Is(err, errSyntheticDial) {
			t.Fatalf("err = %v, want wrapped %v", err, errSyntheticDial)
		}
		if errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, must not replace transport error with context.Canceled", err)
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
	})

	t.Run("shorter_caller_deadline_wins", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := store.List(ctx, "b", "p/", func(Object) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if strings.Contains(err.Error(), "timed out after") || strings.Contains(err.Error(), "5s") {
			t.Fatalf("err = %q, caller deadline must not report per-attempt 5s timeout", err.Error())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("caller-bounded List took %v, want prompt timeout near 50ms", elapsed)
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1 (caller deadline must stop retries immediately)", got)
		}
	})

	t.Run("shorter_caller_deadline_single_attempt_omits_attempt_timeout", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			return origRT.RoundTrip(req)
		})

		// With attempts == 1 there is no retry backoff sleep to mask a missing
		// caller-context check on the client.Do error path.
		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        1,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := store.List(ctx, "b", "p/", func(Object) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if strings.Contains(err.Error(), "timed out after") || strings.Contains(err.Error(), "5s") {
			t.Fatalf("err = %q, single-attempt caller deadline must not report per-attempt 5s timeout", err.Error())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("single-attempt caller-bounded List took %v, want prompt timeout near 50ms", elapsed)
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("retryable_503_exhausts_all_attempts_beyond_attempt_timeout", func(t *testing.T) {
		t.Parallel()
		var (
			clientAttempts atomic.Int32
			dlMu           sync.Mutex
			deadlines      []time.Time
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"unavailable-attempt-%s"}}`, r.Header.Get("X-Test-Attempt"))
		}))
		t.Cleanup(srv.Close)

		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempt := clientAttempts.Add(1)
			if dl, ok := req.Context().Deadline(); ok {
				dlMu.Lock()
				deadlines = append(deadlines, dl)
				dlMu.Unlock()
			}
			cloned := req.Clone(req.Context())
			cloned.Header.Set("X-Test-Attempt", strconv.Itoa(int(attempt)))
			return origRT.RoundTrip(cloned)
		})

		// 7 sleeps * 50ms = 350ms > 300ms attemptTimeout, so any shared
		// deadline across attempts or backoff fails this subtest.
		const attemptTimeout = 300 * time.Millisecond
		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        8,
			backoff:         50 * time.Millisecond,
			maxBackoff:      50 * time.Millisecond,
			listPageTimeout: attemptTimeout,
		}
		start := time.Now()
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected HTTP 503 error after exhausting attempts, got nil")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, must not hide last HTTP status error behind context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "HTTP 503: unavailable-attempt-8") {
			t.Fatalf("err = %q, want last HTTP 503: unavailable-attempt-8 status error", err.Error())
		}
		if got := clientAttempts.Load(); got != 8 {
			t.Fatalf("client attempts = %d, want all 8 attempts", got)
		}
		if elapsed <= attemptTimeout {
			t.Fatalf("elapsed = %v, want cumulative retry duration > single attempt timeout %v", elapsed, attemptTimeout)
		}
		dlMu.Lock()
		gotDeadlines := slices.Clone(deadlines)
		dlMu.Unlock()
		if len(gotDeadlines) != 8 {
			t.Fatalf("attempt deadlines = %d, want 8", len(gotDeadlines))
		}
		for i := 1; i < len(gotDeadlines); i++ {
			if !gotDeadlines[i].After(gotDeadlines[i-1]) {
				t.Fatalf("attempt deadline[%d]=%v did not advance past [%d]=%v", i, gotDeadlines[i], i-1, gotDeadlines[i-1])
			}
		}
	})

	t.Run("retryable_503_succeeds_after_cumulative_backoff_exceeds_attempt_timeout", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") != "8" {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"unavailable"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[{"name":"attempt8.jsonl","generation":"1","size":"7"}]}`)
		}))
		t.Cleanup(srv.Close)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempt := clientAttempts.Add(1)
			cloned := req.Clone(req.Context())
			cloned.Header.Set("X-Test-Attempt", strconv.Itoa(int(attempt)))
			return origRT.RoundTrip(cloned)
		})

		// 7 sleeps * 50ms = 350ms > 300ms attemptTimeout, so any shared
		// deadline across attempts or backoff fails this subtest.
		const attemptTimeout = 300 * time.Millisecond
		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        8,
			backoff:         50 * time.Millisecond,
			maxBackoff:      50 * time.Millisecond,
			listPageTimeout: attemptTimeout,
		}
		var got []Object
		start := time.Now()
		err := store.List(context.Background(), "b", "p/", func(o Object) error {
			got = append(got, o)
			return nil
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("List failed across retries exceeding single-attempt timeout: %v", err)
		}
		if gotAttempts := clientAttempts.Load(); gotAttempts != 8 {
			t.Fatalf("client attempts = %d, want 8", gotAttempts)
		}
		if len(got) != 1 || got[0].Name != "attempt8.jsonl" || got[0].Size != 7 {
			t.Fatalf("got objects %+v, want single attempt8.jsonl size 7", got)
		}
		if elapsed <= attemptTimeout {
			t.Fatalf("elapsed = %v, want cumulative retry duration > single attempt timeout %v", elapsed, attemptTimeout)
		}
	})

	t.Run("multi_page_gets_fresh_timeout_per_page", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := boundsPageFromToken(r)
			if !ok {
				http.Error(w, "bad page token", http.StatusBadRequest)
				return
			}
			timer := time.NewTimer(25 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			next := ""
			if p < 3 {
				next = fmt.Sprintf("tok-%d", p+1)
			}
			_, _ = fmt.Fprintf(w, `{"items":[{"name":"f%d.jsonl","generation":"1","size":"1"}],"nextPageToken":%q}`, p, next)
		}))
		t.Cleanup(srv.Close)

		// Record the outgoing request deadline on each page so the assertion is
		// immune to host CPU load while still deterministically catching a single
		// shared deadline across the pagination loop (d2.After(d1) && d3.After(d2)).
		var (
			dlMu      sync.Mutex
			deadlines []time.Time
			missingDL bool
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			dlMu.Lock()
			if dl, ok := req.Context().Deadline(); ok {
				deadlines = append(deadlines, dl)
			} else {
				missingDL = true
			}
			dlMu.Unlock()
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        1,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: time.Second,
		}
		var names []string
		err := store.List(context.Background(), "b", "p/", func(o Object) error {
			names = append(names, o.Name)
			return nil
		})
		if err != nil {
			t.Fatalf("multi-page List failed: %v", err)
		}
		want := []string{"f1.jsonl", "f2.jsonl", "f3.jsonl"}
		if !slices.Equal(names, want) {
			t.Fatalf("names = %v, want %v", names, want)
		}
		dlMu.Lock()
		gotDeadlines := slices.Clone(deadlines)
		sawMissing := missingDL
		dlMu.Unlock()
		if sawMissing || len(gotDeadlines) != 3 {
			t.Fatalf("page deadlines = %v (missing=%v), want 3 deadlines", gotDeadlines, sawMissing)
		}
		if !gotDeadlines[1].After(gotDeadlines[0]) || !gotDeadlines[2].After(gotDeadlines[1]) {
			t.Fatalf("page deadlines did not advance per page: %v", gotDeadlines)
		}
	})

	t.Run("multi_page_listing_exceeding_single_page_timeout_succeeds", func(t *testing.T) {
		t.Parallel()
		const (
			pageDelay   = 400 * time.Millisecond
			pageTimeout = time.Second
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := boundsPageFromToken(r)
			if !ok {
				http.Error(w, "bad page token", http.StatusBadRequest)
				return
			}
			timer := time.NewTimer(pageDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			next := ""
			if p < 3 {
				next = fmt.Sprintf("tok-%d", p+1)
			}
			_, _ = fmt.Fprintf(w, `{"items":[{"name":"f%d.jsonl","generation":"1","size":"1"}],"nextPageToken":%q}`, p, next)
		}))
		t.Cleanup(srv.Close)

		// Each of the 3 pages takes 400ms (600ms slack under the 1s per-page
		// cap), while total listing duration (~1.2s) exceeds one page timeout,
		// proving List imposes no single-page cap across the whole listing.
		store := &gcsStore{
			client:          srv.Client(),
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        1,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: pageTimeout,
		}
		var names []string
		start := time.Now()
		err := store.List(context.Background(), "b", "p/", func(o Object) error {
			names = append(names, o.Name)
			return nil
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("over-cap multi-page List failed after %v: %v", elapsed, err)
		}
		want := []string{"f1.jsonl", "f2.jsonl", "f3.jsonl"}
		if !slices.Equal(names, want) {
			t.Fatalf("names = %v, want %v", names, want)
		}
		if elapsed <= pageTimeout {
			t.Fatalf("elapsed = %v, want > single-page timeout %v", elapsed, pageTimeout)
		}
	})

	t.Run("stalled_2xx_body_after_retry_reports_attempt_count", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"unavailable"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"items":[`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("stalled 2xx body after retry stalled past 3s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "reading the object list") ||
			!strings.Contains(err.Error(), "attempt 2/3 timed out after 300ms") ||
			!strings.Contains(err.Error(), "last HTTP error: HTTP 503: unavailable") {
			t.Fatalf(
				"err = %q, want object list read with attempt 2/3 timed out after 300ms and last HTTP error: HTTP 503: unavailable",
				err.Error(),
			)
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled 2xx body after retry took %v, want prompt timeout", elapsed)
		}
	})

	t.Run("caller_cancel_during_2xx_body_after_retry_reports_canceled", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"unavailable"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"items":[`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var (
			clientAttempts atomic.Int32
			firstByteRead  = make(chan struct{})
			firstOnce      sync.Once
		)
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			resp, err := origRT.RoundTrip(r)
			if n == 2 && err == nil && resp != nil && resp.Body != nil {
				resp.Body = &boundsFirstReadNotifyReadCloser{
					ReadCloser:  resp.Body,
					onFirstRead: func() { firstOnce.Do(func() { close(firstByteRead) }) },
				}
			}
			return resp, err
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		readTimer := time.NewTimer(2 * time.Second)
		defer readTimer.Stop()
		select {
		case <-firstByteRead:
		case <-readTimer.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("attempt 2 2xx body read did not start within 2s (abortErr=%v)", drainErr)
		}
		callerCancel()

		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			unblock()
			drainErr := <-errCh
			t.Fatalf("caller cancel during retried 2xx body stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, must not report context.DeadlineExceeded on caller cancel", err)
		}
		if strings.Contains(strings.ToLower(err.Error()), "timed out") ||
			strings.Contains(err.Error(), "attempt ") ||
			strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf(
				"err = %q, caller cancel during retried 2xx read must not report timeout or prior status",
				err.Error(),
			)
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
	})

	t.Run("prior_503_then_final_header_stall_surfaces_prior_status", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"backend busy"}}`)
				return
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("prior 503 then header stall List stalled past 3s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "attempt 2/2 timed out after 300ms") ||
			!strings.Contains(err.Error(), "last HTTP error: HTTP 503: backend busy") {
			t.Fatalf(
				"err = %q, want attempt 2/2 timed out after 300ms and last HTTP error: HTTP 503: backend busy",
				err.Error(),
			)
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("prior 503 then header stall took %v, want prompt timeout", elapsed)
		}
	})

	t.Run("prior_503_then_caller_cancel_before_headers_preserves_cancel", func(t *testing.T) {
		t.Parallel()
		var (
			release        = make(chan struct{})
			releaseOnce    sync.Once
			attempt2Seen   = make(chan struct{})
			attempt2Once   sync.Once
			clientAttempts atomic.Int32
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Attempt") == "1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"backend busy"}}`)
				return
			}
			attempt2Once.Do(func() { close(attempt2Seen) })
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		enterTimer := time.NewTimer(2 * time.Second)
		defer enterTimer.Stop()
		select {
		case <-attempt2Seen:
		case <-enterTimer.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("attempt 2 did not reach handler within 2s (abortErr=%v)", drainErr)
		}
		callerCancel()

		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			unblock()
			drainErr := <-errCh
			t.Fatalf("caller cancel before attempt 2 headers stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, must not report context.DeadlineExceeded on caller cancel", err)
		}
		if strings.Contains(err.Error(), "HTTP 503") ||
			strings.Contains(strings.ToLower(err.Error()), "timed out") {
			t.Fatalf("err = %q, caller cancel must take precedence over prior 503/timeout", err.Error())
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
	})

	t.Run("header_stalls_without_prior_status_omit_last_http_error", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			clientAttempts.Add(1)
			return origRT.RoundTrip(req)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 40 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(2 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("repeated header stalls List stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "attempt 2/2 timed out after 40ms") {
			t.Fatalf("err = %q, want attempt 2/2 timed out after 40ms", err.Error())
		}
		if strings.Contains(err.Error(), "last HTTP error") || strings.Contains(err.Error(), "HTTP ") {
			t.Fatalf("err = %q, must not include prior HTTP error clause when no HTTP status was seen", err.Error())
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
	})

	t.Run("prior_503_then_429_stalled_body_then_header_stall_keeps_latest_raw_status", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Header.Get("X-Test-Attempt") {
			case "1":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"first-503"}}`)
				return
			case "2":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":`)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(3 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("503->429->stall List stalled past 3s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "attempt 3/3 timed out after 300ms") ||
			!strings.Contains(err.Error(), "last HTTP error: HTTP 429") {
			t.Fatalf(
				"err = %q, want attempt 3/3 timed out after 300ms and last HTTP error: HTTP 429",
				err.Error(),
			)
		}
		if strings.Contains(err.Error(), "HTTP 503") || strings.Contains(err.Error(), "first-503") {
			t.Fatalf("err = %q, superseded HTTP 503 status must not be reported", err.Error())
		}
		if strings.Contains(err.Error(), "error body read timed out") {
			t.Fatalf("err = %q, last HTTP error must retain raw status without nested body timeout text", err.Error())
		}
		if got := clientAttempts.Load(); got != 3 {
			t.Fatalf("client attempts = %d, want 3", got)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("503->429->stall List took %v, want prompt exhaustion", elapsed)
		}
	})

	t.Run("prior_503_then_429_stalled_body_then_200_stalled_body_keeps_latest_raw_status", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Header.Get("X-Test-Attempt") {
			case "1":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"first-503"}}`)
				return
			case "2":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":`)
			default:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"items":[`)
			}
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(4 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("503->429->200 body stall List stalled past 4s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "reading the object list") ||
			!strings.Contains(err.Error(), "attempt 3/3 timed out after 300ms") ||
			!strings.Contains(err.Error(), "last HTTP error: HTTP 429") {
			t.Fatalf(
				"err = %q, want object list read with attempt 3/3 timed out after 300ms and last HTTP error: HTTP 429",
				err.Error(),
			)
		}
		if strings.Contains(err.Error(), "HTTP 503") || strings.Contains(err.Error(), "first-503") {
			t.Fatalf("err = %q, superseded HTTP 503 status must not be reported", err.Error())
		}
		if strings.Contains(err.Error(), "error body read timed out") {
			t.Fatalf("err = %q, last HTTP error must retain raw status without nested body timeout text", err.Error())
		}
		if got := clientAttempts.Load(); got != 3 {
			t.Fatalf("client attempts = %d, want 3", got)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("503->429->200 body stall List took %v, want prompt timeout", elapsed)
		}
	})

	t.Run("prior_503_then_header_stall_then_200_stalled_body_preserves_prior_status", func(t *testing.T) {
		t.Parallel()
		var (
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Header.Get("X-Test-Attempt") {
			case "1":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"first-503"}}`)
				return
			case "2":
				// Stall before headers so attempt 2 times out without a new HTTP status.
			default:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"items":[`)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(unblock)

		var clientAttempts atomic.Int32
		c := srv.Client()
		origRT := c.Transport
		c.Transport = boundsRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := clientAttempts.Add(1)
			r := req.Clone(req.Context())
			r.Header.Set("X-Test-Attempt", strconv.Itoa(int(n)))
			return origRT.RoundTrip(r)
		})

		store := &gcsStore{
			client:          c,
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        3,
			backoff:         5 * time.Millisecond,
			maxBackoff:      5 * time.Millisecond,
			listPageTimeout: 300 * time.Millisecond,
		}
		callerCtx, callerCancel := context.WithCancel(context.Background())
		defer callerCancel()
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			errCh <- store.List(callerCtx, "b", "p/", func(Object) error { return nil })
		}()
		watchdog := time.NewTimer(4 * time.Second)
		defer watchdog.Stop()
		var err error
		select {
		case err = <-errCh:
		case <-watchdog.C:
			callerCancel()
			unblock()
			drainErr := <-errCh
			t.Fatalf("503->header stall->200 body stall List stalled past 4s watchdog (abortErr=%v)", drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "reading the object list") ||
			!strings.Contains(err.Error(), "attempt 3/3 timed out after 300ms") ||
			!strings.Contains(err.Error(), "last HTTP error: HTTP 503: first-503") {
			t.Fatalf(
				"err = %q, want object list read with attempt 3/3 timed out after 300ms and last HTTP error: HTTP 503: first-503",
				err.Error(),
			)
		}
		if got := clientAttempts.Load(); got != 3 {
			t.Fatalf("client attempts = %d, want 3", got)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("503->header stall->200 body stall List took %v, want prompt timeout", elapsed)
		}
	})

	t.Run("prior_503_then_truncated_200_body_surfaces_eof_and_prior_status", func(t *testing.T) {
		t.Parallel()

		t.Run("prior_503_then_truncated_200_body", func(t *testing.T) {
			t.Parallel()
			var clientAttempts atomic.Int32
			c := &http.Client{
				Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
					if clientAttempts.Add(1) == 1 {
						return &http.Response{
							StatusCode: http.StatusServiceUnavailable,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"unavailable"}}`)),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(io.MultiReader(
							strings.NewReader(`{"items":[`),
							&boundsErrReader{err: io.ErrUnexpectedEOF},
						)),
					}, nil
				}),
			}
			store := &gcsStore{
				client:          c,
				baseURL:         "http://127.0.0.1:1",
				cleanup:         func() {},
				attempts:        3,
				backoff:         time.Millisecond,
				maxBackoff:      time.Millisecond,
				listPageTimeout: 5 * time.Second,
			}
			err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, truncated 2xx body must not report deadline or cancel", err)
			}
			if !strings.Contains(err.Error(), "reading the object list: unexpected EOF") ||
				!strings.Contains(err.Error(), "(last HTTP error: HTTP 503: unavailable)") {
				t.Fatalf(
					"err = %q, want unexpected EOF with (last HTTP error: HTTP 503: unavailable)",
					err.Error(),
				)
			}
			if strings.Contains(strings.ToLower(err.Error()), "timed out") {
				t.Fatalf("err = %q, truncated 2xx body must not report a timeout", err.Error())
			}
			if got := clientAttempts.Load(); got != 2 {
				t.Fatalf("client attempts = %d, want 2", got)
			}
		})

		t.Run("single_attempt_truncated_200_body_omits_last_http_error", func(t *testing.T) {
			t.Parallel()
			var clientAttempts atomic.Int32
			c := &http.Client{
				Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
					clientAttempts.Add(1)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(io.MultiReader(
							strings.NewReader(`{"items":[`),
							&boundsErrReader{err: io.ErrUnexpectedEOF},
						)),
					}, nil
				}),
			}
			store := &gcsStore{
				client:          c,
				baseURL:         "http://127.0.0.1:1",
				cleanup:         func() {},
				attempts:        3,
				backoff:         time.Millisecond,
				maxBackoff:      time.Millisecond,
				listPageTimeout: 5 * time.Second,
			}
			err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, truncated 2xx body must not report deadline or cancel", err)
			}
			if !strings.Contains(err.Error(), "reading the object list: unexpected EOF") {
				t.Fatalf("err = %q, want reading the object list: unexpected EOF", err.Error())
			}
			if strings.Contains(err.Error(), "last HTTP error") || strings.Contains(err.Error(), "HTTP ") {
				t.Fatalf("err = %q, single-attempt truncated 2xx body must omit last HTTP error", err.Error())
			}
			if got := clientAttempts.Load(); got != 1 {
				t.Fatalf("client attempts = %d, want 1", got)
			}
		})

		t.Run("prior_503_then_caller_cancel_during_truncated_200_body_keeps_raw_cancel", func(t *testing.T) {
			t.Parallel()
			callerCtx, callerCancel := context.WithCancel(context.Background())
			defer callerCancel()
			var clientAttempts atomic.Int32
			c := &http.Client{
				Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
					if clientAttempts.Add(1) == 1 {
						return &http.Response{
							StatusCode: http.StatusServiceUnavailable,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"unavailable"}}`)),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(boundsReadFunc(func([]byte) (int, error) {
							callerCancel()
							return 0, io.ErrUnexpectedEOF
						})),
					}, nil
				}),
			}
			store := &gcsStore{
				client:          c,
				baseURL:         "http://127.0.0.1:1",
				cleanup:         func() {},
				attempts:        3,
				backoff:         time.Millisecond,
				maxBackoff:      time.Millisecond,
				listPageTimeout: 5 * time.Second,
			}
			err := store.List(callerCtx, "b", "p/", func(Object) error { return nil })
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, caller cancel must not report deadline or unexpected EOF", err)
			}
			if strings.Contains(err.Error(), "HTTP 503") ||
				strings.Contains(err.Error(), "last HTTP error") ||
				strings.Contains(strings.ToLower(err.Error()), "timed out") {
				t.Fatalf("err = %q, caller cancel must remain raw without prior status or timeout text", err.Error())
			}
			if got := clientAttempts.Load(); got != 2 {
				t.Fatalf("client attempts = %d, want 2", got)
			}
		})
	})

	t.Run("prior_503_then_short_200_clean_eof_surfaces_decode_error_and_prior_status", func(t *testing.T) {
		t.Parallel()
		var clientAttempts atomic.Int32
		c := &http.Client{
			Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				if clientAttempts.Add(1) == 1 {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"unavailable"}}`)),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"items":[{"name":"a"`)),
				}, nil
			}),
		}
		store := &gcsStore{
			client:          c,
			baseURL:         "http://127.0.0.1:1",
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		var syntaxErr *json.SyntaxError
		if !errors.As(err, &syntaxErr) {
			t.Fatalf("err = %v, want *json.SyntaxError", err)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, short clean-EOF 2xx JSON body must not report deadline or cancel", err)
		}
		if !strings.Contains(err.Error(), "decoding the object list:") ||
			!strings.Contains(err.Error(), "(last HTTP error: HTTP 503: unavailable)") {
			t.Fatalf(
				"err = %q, want decoding the object list with (last HTTP error: HTTP 503: unavailable)",
				err.Error(),
			)
		}
		if strings.Contains(strings.ToLower(err.Error()), "timed out") {
			t.Fatalf("err = %q, short clean-EOF 2xx JSON body must not report a timeout", err.Error())
		}
		if got := clientAttempts.Load(); got != 2 {
			t.Fatalf("client attempts = %d, want 2", got)
		}
	})

	t.Run("single_attempt_short_200_clean_eof_omits_last_http_error", func(t *testing.T) {
		t.Parallel()
		var clientAttempts atomic.Int32
		c := &http.Client{
			Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				clientAttempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"items":[{"name":"a"`)),
				}, nil
			}),
		}
		store := &gcsStore{
			client:          c,
			baseURL:         "http://127.0.0.1:1",
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		var syntaxErr *json.SyntaxError
		if !errors.As(err, &syntaxErr) {
			t.Fatalf("err = %v, want *json.SyntaxError", err)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, single-attempt short 2xx JSON body must not report deadline or cancel", err)
		}
		if !strings.Contains(err.Error(), "decoding the object list:") {
			t.Fatalf("err = %q, want decoding the object list", err.Error())
		}
		if strings.Contains(err.Error(), "last HTTP error") || strings.Contains(err.Error(), "HTTP ") {
			t.Fatalf("err = %q, single-attempt decode error must omit last HTTP error", err.Error())
		}
		if got := clientAttempts.Load(); got != 1 {
			t.Fatalf("client attempts = %d, want 1", got)
		}
	})

	t.Run("prior_503_then_429_then_short_200_clean_eof_keeps_latest_status", func(t *testing.T) {
		t.Parallel()
		var clientAttempts atomic.Int32
		c := &http.Client{
			Transport: boundsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				switch clientAttempts.Add(1) {
				case 1:
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"first-503"}}`)),
					}, nil
				case 2:
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"rate-limited"}}`)),
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"items":[{"name":"a"`)),
					}, nil
				}
			}),
		}
		store := &gcsStore{
			client:          c,
			baseURL:         "http://127.0.0.1:1",
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		var syntaxErr *json.SyntaxError
		if !errors.As(err, &syntaxErr) {
			t.Fatalf("err = %v, want *json.SyntaxError", err)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, short clean-EOF 2xx JSON body must not report deadline or cancel", err)
		}
		if !strings.Contains(err.Error(), "decoding the object list:") ||
			!strings.Contains(err.Error(), "(last HTTP error: HTTP 429: rate-limited)") {
			t.Fatalf(
				"err = %q, want decoding the object list with (last HTTP error: HTTP 429: rate-limited)",
				err.Error(),
			)
		}
		if strings.Contains(err.Error(), "HTTP 503") || strings.Contains(err.Error(), "first-503") {
			t.Fatalf("err = %q, superseded HTTP 503 must not appear", err.Error())
		}
		if got := clientAttempts.Load(); got != 3 {
			t.Fatalf("client attempts = %d, want 3", got)
		}
	})

	t.Run("prior_503_on_page_1_does_not_leak_into_page_2_decode_error", func(t *testing.T) {
		t.Parallel()
		var page1Attempts, page2Attempts atomic.Int32
		c := &http.Client{
			Transport: boundsRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				page, ok := boundsPageFromToken(r)
				if !ok {
					return nil, fmt.Errorf("unexpected pageToken %q", r.URL.Query().Get("pageToken"))
				}
				if page == 1 {
					if page1Attempts.Add(1) == 1 {
						return &http.Response{
							StatusCode: http.StatusServiceUnavailable,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"page1-503"}}`)),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(
							`{"items":[{"name":"a.jsonl","generation":"1","size":"10"}],"nextPageToken":"tok-2"}`,
						)),
					}, nil
				}
				page2Attempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"items":[{"name":"b"`)),
				}, nil
			}),
		}
		store := &gcsStore{
			client:          c,
			baseURL:         "http://127.0.0.1:1",
			cleanup:         func() {},
			attempts:        3,
			backoff:         time.Millisecond,
			maxBackoff:      time.Millisecond,
			listPageTimeout: 5 * time.Second,
		}
		var seen []string
		err := store.List(context.Background(), "b", "p/", func(o Object) error {
			seen = append(seen, o.Name)
			return nil
		})
		if !slices.Equal(seen, []string{"a.jsonl"}) {
			t.Fatalf("seen page 1 objects = %v, want [a.jsonl]", seen)
		}
		var syntaxErr *json.SyntaxError
		if !errors.As(err, &syntaxErr) {
			t.Fatalf("err = %v, want *json.SyntaxError", err)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, page 2 short JSON body must not report deadline or cancel", err)
		}
		if !strings.Contains(err.Error(), "decoding the object list:") {
			t.Fatalf("err = %q, want decoding the object list", err.Error())
		}
		if strings.Contains(err.Error(), "last HTTP error") ||
			strings.Contains(err.Error(), "HTTP 503") ||
			strings.Contains(err.Error(), "page1-503") {
			t.Fatalf("err = %q, page 1 HTTP 503 must not leak into page 2 decode error", err.Error())
		}
		if got1, got2 := page1Attempts.Load(), page2Attempts.Load(); got1 != 2 || got2 != 1 {
			t.Fatalf("attempts = (page1=%d, page2=%d), want (2, 1)", got1, got2)
		}
	})
}

type boundsReadFunc func([]byte) (int, error)

func (f boundsReadFunc) Read(p []byte) (int, error) {
	return f(p)
}

type boundsErrReader struct {
	err error
}

func (r *boundsErrReader) Read([]byte) (int, error) {
	return 0, r.err
}

type boundsCloseNotifyReadCloser struct {
	io.ReadCloser
	onClose func()
}

func (r *boundsCloseNotifyReadCloser) Close() error {
	err := r.ReadCloser.Close()
	if r.onClose != nil {
		r.onClose()
	}
	return err
}

type boundsFirstReadNotifyReadCloser struct {
	io.ReadCloser
	onFirstRead func()
}

func (r *boundsFirstReadNotifyReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && r.onFirstRead != nil {
		r.onFirstRead()
	}
	return n, err
}

// boundsPageFromToken selects a list page from the request's pageToken query
// parameter ("" is page 1, "tok-N" is page N), so a stray or replayed request
// cannot shift the pages a client sees.
func boundsPageFromToken(r *http.Request) (int, bool) {
	tok := r.URL.Query().Get("pageToken")
	if tok == "" {
		return 1, true
	}
	raw, ok := strings.CutPrefix(tok, "tok-")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n > 1
}

func TestGCSStoreOpenStreamingUnaffectedByListPageTimeout(t *testing.T) {
	t.Parallel()

	chunk := strings.Repeat("a", 64)
	const chunks = 4
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		for i := range chunks {
			if i > 0 {
				timer := time.NewTimer(35 * time.Millisecond)
				select {
				case <-timer.C:
				case <-r.Context().Done():
					timer.Stop()
					return
				}
				timer.Stop()
			}
			_, _ = io.WriteString(w, chunk)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}
	}))
	t.Cleanup(srv.Close)

	// Verify newGCSStore keeps client.Timeout == 0 so Open streams are governed
	// solely by caller context.
	gs, err := newGCSStore(
		context.Background(),
		Config{MaxAttempts: 1, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("newGCSStore: %v", err)
	}
	t.Cleanup(gs.close)
	if gs.client.Timeout != 0 {
		t.Fatalf("newGCSStore client.Timeout = %v, want 0 to preserve streaming Open downloads", gs.client.Timeout)
	}

	// Set tiny List bounds (40ms timeout, 64-byte cap) while Open streams 256
	// bytes over ~105ms: Open must complete unaffected.
	gs.listPageTimeout = 40 * time.Millisecond
	gs.listMaxResponseBytes = 64

	rc, err := gs.Open(context.Background(), "b", Object{Name: "stream.jsonl"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rc.Close() }()

	body, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("streaming Open read failed: %v", err)
	}
	want := strings.Repeat(chunk, chunks)
	if string(body) != want {
		t.Fatalf("streaming Open len = %d, want %d", len(body), len(want))
	}
}
