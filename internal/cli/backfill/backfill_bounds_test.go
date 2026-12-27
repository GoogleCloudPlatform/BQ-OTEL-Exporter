// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/api/option"
	"google.golang.org/grpc"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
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
	out := sinks[SignalTraces].writer.Append(context.Background(), [][]byte{{0x08, 0x01}})
	if out.Err != nil {
		t.Fatalf("Append: %v", out.Err)
	}

	start := time.Now()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		closeAll()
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

	t.Run("slow_headers_times_out_promptly", func(t *testing.T) {
		t.Parallel()
		var (
			hits        atomic.Int32
			release     = make(chan struct{})
			releaseOnce sync.Once
		)
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			hits.Add(1)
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
			attempts:        3,
			backoff:         20 * time.Millisecond,
			maxBackoff:      50 * time.Millisecond,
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
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("slow header List took %v, want prompt timeout near 60ms", elapsed)
		}
		if got := hits.Load(); got > 1 {
			t.Fatalf("hits = %d, want <= 1 (must not retry after per-page deadline expires)", got)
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
			t.Fatalf("slow body List stalled past 2s watchdog (listPageTimeout=%v, abortErr=%v)", store.listPageTimeout, drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("slow body List took %v, want prompt timeout near 60ms", elapsed)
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
			t.Fatalf("non-2xx stalled error body List stalled past 2s watchdog (listPageTimeout=%v, abortErr=%v)", store.listPageTimeout, drainErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded when page deadline cuts non-2xx body read", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("non-2xx stalled error body List took %v, want prompt timeout near 60ms", elapsed)
		}
	})

	t.Run("shorter_caller_deadline_wins", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)

		store := &gcsStore{
			client:          srv.Client(),
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        2,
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
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("caller-bounded List took %v, want prompt timeout near 50ms", elapsed)
		}
	})

	t.Run("retryable_503_bounded_by_page_timeout", func(t *testing.T) {
		t.Parallel()
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"message":"unavailable"}}`)
		}))
		t.Cleanup(srv.Close)

		store := &gcsStore{
			client:          srv.Client(),
			baseURL:         srv.URL,
			cleanup:         func() {},
			attempts:        10,
			backoff:         40 * time.Millisecond,
			maxBackoff:      40 * time.Millisecond,
			listPageTimeout: 90 * time.Millisecond,
		}
		start := time.Now()
		err := store.List(context.Background(), "b", "p/", func(Object) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("retrying 503 List took %v, want bounded near 90ms", elapsed)
		}
		if got := hits.Load(); got >= 10 {
			t.Fatalf("hits = %d, expected page timeout to stop retries before all 10 attempts", got)
		}
	})

	t.Run("multi_page_gets_fresh_timeout_per_page", func(t *testing.T) {
		t.Parallel()
		var pageNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := pageNum.Add(1)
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
			pageDelay   = 150 * time.Millisecond
			pageTimeout = 400 * time.Millisecond
		)
		var pageNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := pageNum.Add(1)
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

		// Each of the 3 pages takes 150ms (250ms slack under the 400ms per-page
		// cap), while total listing duration (~450ms) exceeds one page timeout,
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
