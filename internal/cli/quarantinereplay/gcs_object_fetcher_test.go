// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/api/option"
)

func waitForDone(t *testing.T, ch <-chan struct{}, timeout time.Duration, msg string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatal(msg)
	}
}

func TestNewGCSObjectFetcherDefaultSizeCapAndKeepAliveDrain(t *testing.T) {
	t.Run("rejects Content-Length above default 64 MiB cap without reading body", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.Header().Set("Content-Length", strconv.Itoa(defaultGCSObjectMaxBytes+1))
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			// Wait for the client to disconnect rather than streaming 64 MiB in
			// normal runs; if the client doesn't reject on Content-Length it will
			// block until the test context expires.
			<-r.Context().Done()
		}))
		defer srv.Close()

		fetcher, cleanup, err := NewGCSObjectFetcher(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcher() error = %v", err)
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = fetcher(ctx, "gs://bucket/oversize-header.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want oversize PermanentError")
		}
		if !isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want *PermanentError", err, err)
		}
		if !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Errorf("fetcher() error = %q, want message mentioning size limit", err.Error())
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after client rejected oversize Content-Length")
	})

	t.Run("drains non-2xx error body for HTTP/1.1 keep-alive reuse", func(t *testing.T) {
		var (
			newConns atomic.Int32
			reqNum   atomic.Int32
		)
		// Go's net/http transport auto-drains up to 256 KiB for up to 50 ms
		// after Body.Close(). Flushing the first chunk and delaying the tail
		// past 50 ms ensures net/http's post-close drain gives up if the
		// fetcher does not explicitly drain the error body before closing,
		// while still fitting within defaultGCSObjectErrorDrainBytes (64 KiB).
		firstChunk := bytes.Repeat([]byte("secret-error-detail-"), 1024)
		tailChunk := []byte("delayed-tail")
		totalLen := len(firstChunk) + len(tailChunk)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if reqNum.Add(1) == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(totalLen))
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(firstChunk)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				timer := time.NewTimer(120 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
				}
				_, _ = w.Write(tailChunk)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		srv.Start()
		defer srv.Close()

		fetcher, cleanup, err := NewGCSObjectFetcher(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcher() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/err.json")
		if err == nil {
			t.Fatal("first fetcher() error = nil, want HTTP 500 error")
		}
		if isPermanent(err) {
			t.Fatalf("HTTP 500 error = %v, want retryable (non-PermanentError)", err)
		}
		if strings.Contains(err.Error(), "secret-error-detail") {
			t.Errorf("HTTP 500 error leaked response body: %q", err.Error())
		}

		got, err := fetcher(context.Background(), "gs://bucket/ok.json")
		if err != nil {
			t.Fatalf("second fetcher() error = %v", err)
		}
		if string(got) != "ok" {
			t.Fatalf("second fetcher() = %q, want %q", string(got), "ok")
		}
		if conns := newConns.Load(); conns != 1 {
			t.Fatalf("new TCP connections = %d, want 1 (non-2xx body must be drained for keep-alive reuse)", conns)
		}
	})

	t.Run("closes body before canceling fetch context so transport returns idle connection", func(t *testing.T) {
		const (
			drainCap = 1024
			// Exceeds drainCap so the explicit drain is skipped, while staying
			// within net/http's post-close drain window so PutIdleConn(nil)
			// depends on Body.Close() executing before fetchCtx cancellation.
			bodySize = drainCap + 1
			attempts = 3
		)
		errBody := bytes.Repeat([]byte("e"), bodySize)
		var (
			newConns atomic.Int32
			reqNum   atomic.Int32
		)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if reqNum.Add(1)%2 == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(len(errBody)))
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(errBody)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		srv.Start()
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			5*time.Second,
			drainCap,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		for i := range attempts {
			putIdleCh := make(chan error, 1)
			tracedCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
				PutIdleConn: func(err error) {
					select {
					case putIdleCh <- err:
					default:
					}
				},
			})

			_, err = fetcher(tracedCtx, "gs://bucket/err-close-order.json")
			if err == nil {
				t.Fatalf("attempt %d: fetcher() error = nil, want HTTP 500 error", i)
			}

			waitTimer := time.NewTimer(500 * time.Millisecond)
			select {
			case idleErr := <-putIdleCh:
				waitTimer.Stop()
				if idleErr != nil {
					t.Fatalf("attempt %d: PutIdleConn error = %v, want nil (Body.Close must run before fetchCtx cancel)", i, idleErr)
				}
			case <-waitTimer.C:
				t.Fatalf("attempt %d: PutIdleConn not called within 500ms (Body.Close missing or fetchCtx canceled before Body.Close)", i)
			}

			got, err := fetcher(context.Background(), "gs://bucket/ok-after-idle.json")
			if err != nil {
				t.Fatalf("attempt %d: follow-up fetcher() error = %v", i, err)
			}
			if string(got) != "ok" {
				t.Fatalf("attempt %d: follow-up fetcher() = %q, want %q", i, string(got), "ok")
			}
		}

		if conns := newConns.Load(); conns != 1 {
			t.Fatalf("new TCP connections = %d, want 1 across %d error+ok pairs", conns, attempts)
		}
	})
}

func TestGCSObjectFetcherSizeBoundaries(t *testing.T) {
	const limit = 1024

	t.Run("exact boundary and under-limit payloads succeed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			size int
		}{
			{name: "empty", size: 0},
			{name: "limit_minus_1", size: limit - 1},
			{name: "exact_limit", size: limit},
		} {
			t.Run(tc.name, func(t *testing.T) {
				want := bytes.Repeat([]byte("x"), tc.size)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(want)
				}))
				defer srv.Close()

				fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
					context.Background(),
					limit,
					5*time.Second,
					defaultGCSObjectErrorDrainBytes,
					option.WithEndpoint(srv.URL),
					option.WithoutAuthentication(),
				)
				if err != nil {
					t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
				}
				defer cleanup()

				got, err := fetcher(context.Background(), "gs://bucket/item.json")
				if err != nil {
					t.Fatalf("fetcher() error = %v, want nil for size %d", err, tc.size)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("fetcher() returned %d bytes, want %d", len(got), len(want))
				}
			})
		}
	})

	t.Run("chunked oversize payload at limit+1 fails with PermanentError", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			// Flushing forces chunked transfer encoding (Content-Length == -1).
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write(bytes.Repeat([]byte("a"), limit))
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = w.Write([]byte("b"))
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			limit,
			5*time.Second,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/chunked-oversize.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want PermanentError for limit+1 bytes")
		}
		if !isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want *PermanentError", err, err)
		}
		if !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Errorf("fetcher() error = %q, want size-limit error", err.Error())
		}
	})

	t.Run("gzip-expanded oversize payload fails with PermanentError", func(t *testing.T) {
		var compressed bytes.Buffer
		gz := gzip.NewWriter(&compressed)
		if _, err := gz.Write(bytes.Repeat([]byte("z"), limit+1)); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		if compressed.Len() >= limit {
			t.Fatalf("test setup: compressed payload (%d) must be smaller than limit (%d)", compressed.Len(), limit)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(compressed.Len()))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(compressed.Bytes())
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			limit,
			5*time.Second,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/gzip-bomb.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want PermanentError for gzip-expanded oversize body")
		}
		if !isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want *PermanentError", err, err)
		}
	})

	t.Run("streaming multi-megabyte body aborts early without reading full stream", func(t *testing.T) {
		const streamTarget = 16 * 1024 * 1024
		var bytesWritten atomic.Int64
		chunk := bytes.Repeat([]byte("m"), 4*1024)
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for bytesWritten.Load() < streamTarget {
				if r.Context().Err() != nil {
					return
				}
				n, err := w.Write(chunk)
				bytesWritten.Add(int64(n))
				if flusher != nil {
					flusher.Flush()
				}
				if err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			limit,
			5*time.Second,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/huge-stream.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want PermanentError")
		}
		if !isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want *PermanentError", err, err)
		}

		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after client closed oversized stream")
		if wrote := bytesWritten.Load(); wrote >= streamTarget {
			t.Fatalf("server wrote entire %d-byte stream; client did not abort early", wrote)
		}
	})
}

func TestGCSObjectFetcherTimeoutsAndContextHandling(t *testing.T) {
	t.Run("stalled headers hit per-object fetch timeout as retryable error", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
			case <-timer.C:
				// Fallback ensures a missing per-object timeout fails fast
				// instead of hanging until the package test timeout.
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			120*time.Millisecond,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		start := time.Now()
		_, err = fetcher(context.Background(), "gs://bucket/stalled-headers.json")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("fetcher() error = %v, want context.DeadlineExceeded", err)
		}
		if isPermanent(err) {
			t.Fatalf("timeout error = %v, must be retryable (non-PermanentError)", err)
		}
		if elapsed > time.Second {
			t.Errorf("fetch took %v, want prompt timeout near 120ms", elapsed)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not observe request cancellation")
	})

	t.Run("stalled mid-body stream hits per-object fetch timeout as retryable error", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial-chunk"))
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
			case <-timer.C:
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			120*time.Millisecond,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/stalled-body.json")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("fetcher() error = %v, want context.DeadlineExceeded", err)
		}
		if isPermanent(err) {
			t.Fatalf("mid-body timeout error = %v, must be retryable (non-PermanentError)", err)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after mid-body timeout")
	})

	t.Run("shorter caller deadline overrides longer per-object timeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			<-r.Context().Done()
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			10*time.Second,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		callerCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err = fetcher(callerCtx, "gs://bucket/caller-deadline.json")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("fetcher() error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 3*time.Second {
			t.Errorf("fetch took %v, expected caller's 100ms deadline to fire before 10s per-object timeout", elapsed)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after caller deadline")
	})

	t.Run("nil request context returns error without panicking", func(t *testing.T) {
		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			5*time.Second,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint("http://127.0.0.1:1"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		var nilCtx context.Context
		_, err = fetcher(nilCtx, "gs://bucket/item.json")
		if err == nil {
			t.Fatal("fetcher(nil, ...) error = nil, want non-nil error")
		}
	})
}

func TestGCSObjectFetcherNon2xxClassificationAndBoundedDrain(t *testing.T) {
	t.Run("404 and 410 are permanent while 500 and 503 are retryable", func(t *testing.T) {
		for _, tc := range []struct {
			status        int
			wantPermanent bool
		}{
			{status: http.StatusNotFound, wantPermanent: true},
			{status: http.StatusGone, wantPermanent: true},
			{status: http.StatusInternalServerError, wantPermanent: false},
			{status: http.StatusServiceUnavailable, wantPermanent: false},
		} {
			t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte("do-not-leak-body"))
				}))
				defer srv.Close()

				fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
					context.Background(),
					defaultGCSObjectMaxBytes,
					5*time.Second,
					defaultGCSObjectErrorDrainBytes,
					option.WithEndpoint(srv.URL),
					option.WithoutAuthentication(),
				)
				if err != nil {
					t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
				}
				defer cleanup()

				_, err = fetcher(context.Background(), "gs://bucket/item.json")
				if err == nil {
					t.Fatalf("status %d: fetcher() error = nil, want error", tc.status)
				}
				if got := isPermanent(err); got != tc.wantPermanent {
					t.Fatalf("status %d: isPermanent(%v) = %v, want %v", tc.status, err, got, tc.wantPermanent)
				}
				if strings.Contains(err.Error(), "do-not-leak-body") {
					t.Errorf("status %d: error leaked response body: %q", tc.status, err.Error())
				}
			})
		}
	})

	t.Run("oversized streaming non-2xx error body stops draining at cap", func(t *testing.T) {
		const (
			drainCap     = 1024
			streamTarget = 16 * 1024 * 1024
		)
		var bytesWritten atomic.Int64
		chunk := bytes.Repeat([]byte("e"), 4*1024)
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusBadGateway)
			flusher, _ := w.(http.Flusher)
			for bytesWritten.Load() < streamTarget {
				if r.Context().Err() != nil {
					return
				}
				n, err := w.Write(chunk)
				bytesWritten.Add(int64(n))
				if flusher != nil {
					flusher.Flush()
				}
				if err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			5*time.Second,
			drainCap,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/huge-err.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want HTTP 502 error")
		}
		if isPermanent(err) {
			t.Fatalf("HTTP 502 error = %v, want retryable error", err)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after client stopped draining oversized error body")
		if wrote := bytesWritten.Load(); wrote >= streamTarget {
			t.Fatalf("server wrote entire %d-byte error stream; drain was not bounded", wrote)
		}
	})

	t.Run("stalled non-2xx error body unblocks on per-object timeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("partial-error"))
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
			case <-timer.C:
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			120*time.Millisecond,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		start := time.Now()
		_, err = fetcher(context.Background(), "gs://bucket/stalled-err.json")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("fetcher() error = nil, want HTTP 503 error")
		}
		if isPermanent(err) {
			t.Fatalf("HTTP 503 error = %v, want retryable error", err)
		}
		if !strings.Contains(err.Error(), "HTTP 503") {
			t.Errorf("fetcher() error = %q, want HTTP 503 status error", err.Error())
		}
		if elapsed > time.Second {
			t.Errorf("stalled error drain took %v, want prompt timeout near 120ms", elapsed)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after stalled error drain timeout")
	})

	t.Run("stalled 404 error body remains PermanentError after drain timeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("partial-404"))
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
			case <-timer.C:
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			defaultGCSObjectMaxBytes,
			120*time.Millisecond,
			defaultGCSObjectErrorDrainBytes,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		start := time.Now()
		_, err = fetcher(context.Background(), "gs://bucket/stalled-404.json")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("fetcher() error = nil, want HTTP 404 PermanentError")
		}
		if !isPermanent(err) {
			t.Fatalf("stalled HTTP 404 error = %v (%T), want *PermanentError", err, err)
		}
		if !strings.Contains(err.Error(), "HTTP 404") {
			t.Errorf("fetcher() error = %q, want HTTP 404 status error", err.Error())
		}
		if elapsed > time.Second {
			t.Errorf("stalled 404 drain took %v, want prompt timeout near 120ms", elapsed)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after stalled 404 drain timeout")
	})

	t.Run("non-positive limits fall back to defaults", func(t *testing.T) {
		var newConns atomic.Int32
		firstChunk := bytes.Repeat([]byte("e"), 2048)
		tailChunk := []byte("tail")
		errTotalLen := len(firstChunk) + len(tailChunk)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oversize.json"):
				w.Header().Set("Content-Length", strconv.Itoa(defaultGCSObjectMaxBytes+1))
				w.WriteHeader(http.StatusOK)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				<-r.Context().Done()
			case strings.HasSuffix(r.URL.Path, "/delayed-err.json"):
				w.Header().Set("Content-Length", strconv.Itoa(errTotalLen))
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(firstChunk)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				timer := time.NewTimer(120 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
				}
				_, _ = w.Write(tailChunk)
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		srv.Start()
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			0,
			0,
			0,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits(0, 0, 0) error = %v", err)
		}
		defer cleanup()

		// Exercise errorDrainBytes <= 0 fallback: explicit drain must read
		// the delayed tail so the subsequent 200 OK reuses the TCP connection.
		if _, err := fetcher(context.Background(), "gs://bucket/delayed-err.json"); err == nil {
			t.Fatal("delayed-err fetch error = nil, want HTTP 500 error")
		}
		got, err := fetcher(context.Background(), "gs://bucket/small.json")
		if err != nil {
			t.Fatalf("small fetch error = %v", err)
		}
		if string(got) != "ok" {
			t.Fatalf("small fetch = %q, want %q", string(got), "ok")
		}
		if conns := newConns.Load(); conns != 1 {
			t.Fatalf("new TCP connections = %d, want 1 (errorDrainBytes <= 0 must fall back to default cap)", conns)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = fetcher(ctx, "gs://bucket/oversize.json")
		if !isPermanent(err) {
			t.Fatalf("oversize fetch error = %v, want *PermanentError from default cap", err)
		}
	})

	t.Run("math.MaxInt64 limits fall back to defaults without overflow", func(t *testing.T) {
		var newConns atomic.Int32
		firstChunk := bytes.Repeat([]byte("e"), 2048)
		tailChunk := []byte("tail")
		errTotalLen := len(firstChunk) + len(tailChunk)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oversize.json"):
				w.Header().Set("Content-Length", strconv.Itoa(defaultGCSObjectMaxBytes+1))
				w.WriteHeader(http.StatusOK)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				<-r.Context().Done()
			case strings.HasSuffix(r.URL.Path, "/delayed-err.json"):
				w.Header().Set("Content-Length", strconv.Itoa(errTotalLen))
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(firstChunk)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				timer := time.NewTimer(120 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
				}
				_, _ = w.Write(tailChunk)
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		srv.Start()
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			math.MaxInt64,
			5*time.Second,
			math.MaxInt64,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits(MaxInt64, ...) error = %v", err)
		}
		defer cleanup()

		if _, err := fetcher(context.Background(), "gs://bucket/delayed-err.json"); err == nil {
			t.Fatal("delayed-err fetch error = nil, want HTTP 500 error")
		}
		got, err := fetcher(context.Background(), "gs://bucket/small.json")
		if err != nil {
			t.Fatalf("small fetch error = %v", err)
		}
		if string(got) != "ok" {
			t.Fatalf("small fetch = %q, want %q (maxBytes+1 must not overflow)", string(got), "ok")
		}
		if conns := newConns.Load(); conns != 1 {
			t.Fatalf("new TCP connections = %d, want 1 (errorDrainBytes+1 must not overflow)", conns)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = fetcher(ctx, "gs://bucket/oversize.json")
		if !isPermanent(err) {
			t.Fatalf("oversize fetch error = %v, want *PermanentError from default cap", err)
		}
	})
}

func TestReplayAdvancesCheckpointPastOversizeGCSObject(t *testing.T) {
	goodSpan := sampleSpanJSON(t, "after-oversize-span")
	const limit = 2048
	if len(goodSpan) > limit {
		t.Fatalf("test setup: sample span length %d exceeds limit %d", len(goodSpan), limit)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/storage/v1/b/q-bucket/o/oversize.json":
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write(bytes.Repeat([]byte("{"), limit+16))
			if flusher != nil {
				flusher.Flush()
			}
		case "/storage/v1/b/q-bucket/o/good.json":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, goodSpan)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
		context.Background(),
		limit,
		5*time.Second,
		defaultGCSObjectErrorDrainBytes,
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
	}
	defer cleanup()

	records := []Record{
		{
			IngestTime: "2026-10-11T12:00:00Z",
			Signal:     "spans",
			PayloadRef: &ObjectRef{URI: "gs://q-bucket/oversize.json"},
		},
		{
			IngestTime: "2026-10-11T12:00:01Z",
			Signal:     "spans",
			PayloadRef: &ObjectRef{URI: "gs://q-bucket/good.json"},
		},
	}
	input, err := json.Marshal(records)
	if err != nil {
		t.Fatalf("marshal records: %v", err)
	}

	ckptPath := filepath.Join(t.TempDir(), "replay.ckpt")
	sink := NewMemorySink()
	opts := Options{
		ObjectFetcher: fetcher,
		Checkpoint: &CheckpointConfig{
			Path:   ckptPath,
			Source: "test:oversize-gcs",
		},
	}

	sum, err := Replay(context.Background(), bytes.NewReader(input), sink, opts)
	if err == nil {
		t.Fatal("Replay() error = nil, want error recording oversize GCS object failure")
	}
	if !isPermanent(err) {
		t.Fatalf("Replay() error = %v, want joined *PermanentError", err)
	}
	if sum.FailedUnmarshal != 1 {
		t.Errorf("Summary.FailedUnmarshal = %d, want 1", sum.FailedUnmarshal)
	}
	if sum.ReplayedSpans != 1 {
		t.Errorf("Summary.ReplayedSpans = %d, want 1 (checkpoint must advance past oversize poison object)", sum.ReplayedSpans)
	}

	// Resuming with the same checkpoint must skip both handled records.
	sink2 := NewMemorySink()
	sum2, err2 := Replay(context.Background(), bytes.NewReader(input), sink2, opts)
	if err2 != nil {
		t.Fatalf("resumed Replay() error = %v, want nil", err2)
	}
	if sum2.SkippedCheckpointed != 2 {
		t.Errorf("resumed Summary.SkippedCheckpointed = %d, want 2", sum2.SkippedCheckpointed)
	}
	if sum2.ReplayedSpans != 0 || sum2.FailedUnmarshal != 0 {
		t.Errorf("resumed Summary = %+v, want 0 replayed and 0 failed", sum2)
	}
}
