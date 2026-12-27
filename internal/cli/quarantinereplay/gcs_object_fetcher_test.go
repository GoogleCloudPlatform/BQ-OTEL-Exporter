// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewGCSObjectFetcherDefaultSizeCapAndKeepAliveDrain(t *testing.T) {
	if DefaultGCSObjectMaxBytes != 64*1024*1024 {
		t.Fatalf("DefaultGCSObjectMaxBytes = %d, want %d (64 MiB)", DefaultGCSObjectMaxBytes, 64*1024*1024)
	}
	if DefaultGCSObjectFetchTimeout != 60*time.Second {
		t.Fatalf("DefaultGCSObjectFetchTimeout = %v, want %v", DefaultGCSObjectFetchTimeout, 60*time.Second)
	}
	if defaultGCSObjectErrorDrainBytes != 64*1024 {
		t.Fatalf("defaultGCSObjectErrorDrainBytes = %d, want %d (64 KiB)", defaultGCSObjectErrorDrainBytes, 64*1024)
	}
	if defaultGCSObjectErrorDrainTimeout != 5*time.Second {
		t.Fatalf("defaultGCSObjectErrorDrainTimeout = %v, want %v", defaultGCSObjectErrorDrainTimeout, 5*time.Second)
	}

	t.Run("rejects Content-Length above default 64 MiB cap without reading body", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.Header().Set("Content-Length", strconv.FormatInt(DefaultGCSObjectMaxBytes+1, 10))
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
			t.Fatal("fetcher() error = nil, want non-permanent oversize error")
		}
		if isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want non-permanent error so checkpoints do not skip recoverable records", err, err)
		}
		for _, want := range []string{
			"gs://bucket/oversize-header.json",
			"exceeds maximum size",
			strconv.FormatInt(DefaultGCSObjectMaxBytes, 10),
			strconv.FormatInt(DefaultGCSObjectMaxBytes+1, 10),
			"-gcs-max-object-bytes",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("fetcher() error = %q, want substring %q", err.Error(), want)
			}
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after client rejected oversize Content-Length")
	})

	t.Run("wires default 64 MiB boundary and 60s timeout into NewGCSObjectFetcher", func(t *testing.T) {
		var observedRemaining time.Duration
		var observedHasDeadline bool
		var nextContentLength atomic.Int64
		nextContentLength.Store(DefaultGCSObjectMaxBytes)

		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if dl, ok := r.Context().Deadline(); ok {
					observedHasDeadline = true
					observedRemaining = time.Until(dl)
				}
				cl := nextContentLength.Load()
				return &http.Response{
					StatusCode:    http.StatusOK,
					Status:        "200 OK",
					Header:        http.Header{"Content-Length": []string{strconv.FormatInt(cl, 10)}},
					ContentLength: cl,
					Body:          io.NopCloser(strings.NewReader("ok")),
					Request:       r,
				}, nil
			}),
		}

		fetcher, cleanup, err := NewGCSObjectFetcher(
			context.Background(),
			option.WithHTTPClient(hc),
			option.WithEndpoint("http://127.0.0.1:1"),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcher() error = %v", err)
		}
		defer cleanup()

		got, err := fetcher(context.Background(), "gs://bucket/exact-default-cap.json")
		if err != nil {
			t.Fatalf("fetcher() at Content-Length == DefaultGCSObjectMaxBytes error = %v, want nil", err)
		}
		if string(got) != "ok" {
			t.Fatalf("fetcher() = %q, want %q", string(got), "ok")
		}
		if !observedHasDeadline {
			t.Fatal("NewGCSObjectFetcher request context missing deadline")
		}
		if observedRemaining < DefaultGCSObjectFetchTimeout-5*time.Second || observedRemaining > DefaultGCSObjectFetchTimeout+time.Second {
			t.Fatalf("default request timeout remaining = %v, want near %v", observedRemaining, DefaultGCSObjectFetchTimeout)
		}

		nextContentLength.Store(DefaultGCSObjectMaxBytes + 1)
		_, err = fetcher(context.Background(), "gs://bucket/over-default-cap.json")
		if err == nil {
			t.Fatal("fetcher() at Content-Length == DefaultGCSObjectMaxBytes+1 error = nil, want oversize error")
		}
		if isPermanent(err) {
			t.Fatalf("fetcher() oversize error = %v, want non-permanent error", err)
		}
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
			DefaultGCSObjectMaxBytes,
			5*time.Second,
			drainCap,
			defaultGCSObjectErrorDrainTimeout,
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
					defaultGCSObjectErrorDrainTimeout,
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

	t.Run("chunked oversize payload at limit+1 fails with non-permanent error", func(t *testing.T) {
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
			defaultGCSObjectErrorDrainTimeout,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/chunked-oversize.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want non-permanent error for limit+1 bytes")
		}
		if isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want non-permanent error", err, err)
		}
		for _, want := range []string{"gs://bucket/chunked-oversize.json", "exceeds maximum size", strconv.Itoa(limit), "-gcs-max-object-bytes"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("fetcher() error = %q, want substring %q", err.Error(), want)
			}
		}
	})

	t.Run("gzip-expanded oversize payload fails with non-permanent error", func(t *testing.T) {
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
			defaultGCSObjectErrorDrainTimeout,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/gzip-bomb.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want non-permanent error for gzip-expanded oversize body")
		}
		if isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want non-permanent error", err, err)
		}
		if !strings.Contains(err.Error(), "gs://bucket/gzip-bomb.json") || !strings.Contains(err.Error(), "-gcs-max-object-bytes") {
			t.Errorf("fetcher() error = %q, want URI and -gcs-max-object-bytes hint", err.Error())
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
			defaultGCSObjectErrorDrainTimeout,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/huge-stream.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want non-permanent oversize error")
		}
		if isPermanent(err) {
			t.Fatalf("fetcher() error = %v (%T), want non-permanent error", err, err)
		}
		if !strings.Contains(err.Error(), "-gcs-max-object-bytes") {
			t.Errorf("fetcher() error = %q, want -gcs-max-object-bytes hint", err.Error())
		}

		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after client closed oversized stream")
		if wrote := bytesWritten.Load(); wrote >= streamTarget {
			t.Fatalf("server wrote entire %d-byte stream; client did not abort early", wrote)
		}
	})

	t.Run("truncated 200 body returns non-permanent io.ErrUnexpectedEOF wrapped with URI", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\npartial")
			_ = rw.Flush()
		}))
		defer srv.Close()

		fetcher, cleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{MaxObjectBytes: 4096, FetchTimeout: 5 * time.Second},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/truncated.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want io.ErrUnexpectedEOF")
		}
		if isPermanent(err) {
			t.Fatalf("truncated body error = %v, want non-permanent error", err)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated body error = %v, want errors.Is(_, io.ErrUnexpectedEOF)", err)
		}
		if !strings.Contains(err.Error(), "gs://bucket/truncated.json") {
			t.Errorf("truncated body error = %q, want URI context", err.Error())
		}
	})
}

func TestNewGCSObjectFetcherWithOptions(t *testing.T) {
	t.Run("rejects invalid options", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts GCSObjectFetcherOptions
			want string
		}{
			{
				name: "negative_max_bytes",
				opts: GCSObjectFetcherOptions{MaxObjectBytes: -1},
				want: "invalid GCS max object bytes",
			},
			{
				name: "min_int64_max_bytes",
				opts: GCSObjectFetcherOptions{MaxObjectBytes: math.MinInt64},
				want: "invalid GCS max object bytes",
			},
			{
				name: "max_int64_max_bytes",
				opts: GCSObjectFetcherOptions{MaxObjectBytes: math.MaxInt64},
				want: "invalid GCS max object bytes",
			},
			{
				name: "negative_timeout_ns",
				opts: GCSObjectFetcherOptions{FetchTimeout: -time.Nanosecond},
				want: "invalid GCS fetch timeout",
			},
			{
				name: "negative_timeout_sec",
				opts: GCSObjectFetcherOptions{FetchTimeout: -5 * time.Second},
				want: "invalid GCS fetch timeout",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, cleanup, err := NewGCSObjectFetcherWithOptions(
					context.Background(),
					tc.opts,
					option.WithEndpoint("http://127.0.0.1:1"),
					option.WithoutAuthentication(),
				)
				if cleanup != nil {
					cleanup()
				}
				if err == nil {
					t.Fatalf("NewGCSObjectFetcherWithOptions(%+v) error = nil, want %q", tc.opts, tc.want)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error = %q, want substring %q", err.Error(), tc.want)
				}
			})
		}
	})

	t.Run("configurable FetchTimeout fails below stream duration and succeeds when raised", func(t *testing.T) {
		const (
			firstPart  = `{"part":1,`
			secondPart = `"part":2}`
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, firstPart)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			timer := time.NewTimer(180 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
				return
			case <-timer.C:
			}
			_, _ = io.WriteString(w, secondPart)
		}))
		defer srv.Close()

		shortFetcher, shortCleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 70 * time.Millisecond},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("short NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer shortCleanup()

		_, err = shortFetcher(context.Background(), "gs://bucket/slow.json")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short timeout error = %v, want context.DeadlineExceeded", err)
		}
		if isPermanent(err) {
			t.Fatalf("short timeout error = %v, want non-permanent error", err)
		}
		for _, want := range []string{"gs://bucket/slow.json", "70ms", "-gcs-fetch-timeout"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("short timeout error = %q, want substring %q", err.Error(), want)
			}
		}

		longFetcher, longCleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 2 * time.Second},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("long NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer longCleanup()

		got, err := longFetcher(context.Background(), "gs://bucket/slow.json")
		if err != nil {
			t.Fatalf("raised timeout fetcher() error = %v, want nil", err)
		}
		if string(got) != firstPart+secondPart {
			t.Fatalf("raised timeout payload = %q, want %q", string(got), firstPart+secondPart)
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
			DefaultGCSObjectMaxBytes,
			120*time.Millisecond,
			defaultGCSObjectErrorDrainBytes,
			defaultGCSObjectErrorDrainTimeout,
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
		for _, want := range []string{"gs://bucket/stalled-headers.json", "120ms", "-gcs-fetch-timeout"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("timeout error = %q, want substring %q", err.Error(), want)
			}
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
			DefaultGCSObjectMaxBytes,
			120*time.Millisecond,
			defaultGCSObjectErrorDrainBytes,
			defaultGCSObjectErrorDrainTimeout,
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
		for _, want := range []string{"gs://bucket/stalled-body.json", "120ms", "-gcs-fetch-timeout"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("mid-body timeout error = %q, want substring %q", err.Error(), want)
			}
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
			DefaultGCSObjectMaxBytes,
			10*time.Second,
			defaultGCSObjectErrorDrainBytes,
			defaultGCSObjectErrorDrainTimeout,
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
		if !strings.Contains(err.Error(), "gs://bucket/caller-deadline.json") {
			t.Errorf("caller deadline error = %q, want URI context", err.Error())
		}
		if strings.Contains(err.Error(), "10s") || strings.Contains(err.Error(), "-gcs-fetch-timeout") {
			t.Errorf("caller deadline error = %q, must not attribute caller deadline to 10s per-object timeout", err.Error())
		}
		if elapsed > 3*time.Second {
			t.Errorf("fetch took %v, expected caller's 100ms deadline to fire before 10s per-object timeout", elapsed)
		}
		waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after caller deadline")
	})

	t.Run("canceled caller context wraps context.Canceled with URI", func(t *testing.T) {
		fetcher, cleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 5 * time.Second},
			option.WithEndpoint("http://127.0.0.1:1"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer cleanup()

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = fetcher(canceledCtx, "gs://bucket/canceled.json")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled context error = %v, want context.Canceled", err)
		}
		if isPermanent(err) {
			t.Fatalf("canceled context error = %v, want non-permanent error", err)
		}
		if !strings.Contains(err.Error(), "gs://bucket/canceled.json") {
			t.Errorf("canceled context error = %q, want URI context", err.Error())
		}
	})

	t.Run("transport DeadlineExceeded before fetchCtx expires is not attributed to fetchTimeout", func(t *testing.T) {
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if err := r.Context().Err(); err != nil {
					return nil, fmt.Errorf("unexpected fetchCtx expiration before transport deadline: %w", err)
				}
				return nil, fmt.Errorf("dial tcp 198.51.100.1:443: i/o timeout: %w", context.DeadlineExceeded)
			}),
		}

		fetcher, cleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 10 * time.Minute},
			option.WithHTTPClient(hc),
			option.WithEndpoint("http://127.0.0.1:1"),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/dial-timeout.json")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("transport deadline error = %v, want context.DeadlineExceeded", err)
		}
		if isPermanent(err) {
			t.Fatalf("transport deadline error = %v, want non-permanent error", err)
		}
		if !strings.Contains(err.Error(), "gs://bucket/dial-timeout.json") {
			t.Errorf("transport deadline error = %q, want URI context", err.Error())
		}
		for _, forbidden := range []string{"timed out after", "10m0s", "-gcs-fetch-timeout"} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("transport deadline error = %q, must not contain %q when fetchCtx has not expired", err.Error(), forbidden)
			}
		}
	})

	t.Run("non-DeadlineExceeded transport error after fetchCtx expires attributes to fetchTimeout", func(t *testing.T) {
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, io.ErrUnexpectedEOF
			}),
		}

		fetcher, cleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 50 * time.Millisecond},
			option.WithHTTPClient(hc),
			option.WithEndpoint("http://127.0.0.1:1"),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(context.Background(), "gs://bucket/eof-after-fetch-timeout.json")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("fetch timeout error = %v, want context.DeadlineExceeded", err)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("fetch timeout error = %v, want io.ErrUnexpectedEOF", err)
		}
		if isPermanent(err) {
			t.Fatalf("fetch timeout error = %v, want non-permanent error", err)
		}
		for _, want := range []string{"gs://bucket/eof-after-fetch-timeout.json", "timed out after 50ms", "-gcs-fetch-timeout"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("fetch timeout error = %q, want substring %q", err.Error(), want)
			}
		}
	})

	t.Run("non-DeadlineExceeded transport error after caller deadline omits fetchTimeout", func(t *testing.T) {
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, io.ErrUnexpectedEOF
			}),
		}

		fetcher, cleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 10 * time.Second},
			option.WithHTTPClient(hc),
			option.WithEndpoint("http://127.0.0.1:1"),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer cleanup()

		callerCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err = fetcher(callerCtx, "gs://bucket/eof-after-caller-deadline.json")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller deadline error = %v, want context.DeadlineExceeded", err)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("caller deadline error = %v, want io.ErrUnexpectedEOF", err)
		}
		if isPermanent(err) {
			t.Fatalf("caller deadline error = %v, want non-permanent error", err)
		}
		for _, want := range []string{"gs://bucket/eof-after-caller-deadline.json", "timed out:"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("caller deadline error = %q, want substring %q", err.Error(), want)
			}
		}
		for _, forbidden := range []string{"10s", "-gcs-fetch-timeout"} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("caller deadline error = %q, must not contain %q", err.Error(), forbidden)
			}
		}
	})

	t.Run("canceled caller context after fetchCtx expires omits fetchTimeout", func(t *testing.T) {
		reqCtx, cancelReq := context.WithCancel(context.Background())
		defer cancelReq()

		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				if !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
					return nil, fmt.Errorf("unexpected fetchCtx err before parent cancel: %w", r.Context().Err())
				}
				cancelReq()
				return nil, io.ErrUnexpectedEOF
			}),
		}

		fetcher, cleanup, err := NewGCSObjectFetcherWithOptions(
			context.Background(),
			GCSObjectFetcherOptions{FetchTimeout: 50 * time.Millisecond},
			option.WithHTTPClient(hc),
			option.WithEndpoint("http://127.0.0.1:1"),
		)
		if err != nil {
			t.Fatalf("NewGCSObjectFetcherWithOptions() error = %v", err)
		}
		defer cleanup()

		_, err = fetcher(reqCtx, "gs://bucket/eof-after-fetch-timeout-and-cancel.json")
		if err == nil {
			t.Fatal("fetcher() error = nil, want non-permanent download failure")
		}
		if isPermanent(err) {
			t.Fatalf("canceled-after-timeout error = %v, want non-permanent error", err)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("canceled-after-timeout error = %v, want io.ErrUnexpectedEOF", err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("canceled-after-timeout error = %v, must not wrap context.DeadlineExceeded when reqCtx is canceled", err)
		}
		for _, want := range []string{"gs://bucket/eof-after-fetch-timeout-and-cancel.json", "failed:"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("canceled-after-timeout error = %q, want substring %q", err.Error(), want)
			}
		}
		for _, forbidden := range []string{"timed out after", "50ms", "-gcs-fetch-timeout"} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("canceled-after-timeout error = %q, must not contain %q when reqCtx is canceled", err.Error(), forbidden)
			}
		}
	})

	t.Run("nil request context returns error without panicking", func(t *testing.T) {
		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			DefaultGCSObjectMaxBytes,
			5*time.Second,
			defaultGCSObjectErrorDrainBytes,
			defaultGCSObjectErrorDrainTimeout,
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
					DefaultGCSObjectMaxBytes,
					5*time.Second,
					defaultGCSObjectErrorDrainBytes,
					defaultGCSObjectErrorDrainTimeout,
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
			DefaultGCSObjectMaxBytes,
			5*time.Second,
			drainCap,
			defaultGCSObjectErrorDrainTimeout,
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

	t.Run("stalled non-2xx error body unblocks on short drain timeout well before fetch timeout", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			contentLength string
		}{
			{name: "chunked"},
			{name: "bounded_content_length", contentLength: "4096"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				handlerDone := make(chan struct{})
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(handlerDone)
					if tc.contentLength != "" {
						w.Header().Set("Content-Length", tc.contentLength)
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte("partial-error"))
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
					timer := time.NewTimer(4 * time.Second)
					defer timer.Stop()
					select {
					case <-r.Context().Done():
					case <-timer.C:
					}
				}))
				defer srv.Close()

				fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
					context.Background(),
					DefaultGCSObjectMaxBytes,
					5*time.Second,
					defaultGCSObjectErrorDrainBytes,
					80*time.Millisecond,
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
				if elapsed > 2*time.Second {
					t.Errorf("stalled error drain took %v, want short drain timeout (~80ms) well before 5s fetch timeout", elapsed)
				}
				waitForDone(t, handlerDone, 5*time.Second, "server handler did not exit after stalled error drain timeout")
			})
		}
	})

	t.Run("stalled 404 error body remains PermanentError after short drain timeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("partial-404"))
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			timer := time.NewTimer(4 * time.Second)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
			case <-timer.C:
			}
		}))
		defer srv.Close()

		fetcher, cleanup, err := newGCSObjectFetcherWithLimits(
			context.Background(),
			DefaultGCSObjectMaxBytes,
			5*time.Second,
			defaultGCSObjectErrorDrainBytes,
			80*time.Millisecond,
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
		if elapsed > 2*time.Second {
			t.Errorf("stalled 404 drain took %v, want short drain timeout (~80ms) well before 5s fetch timeout", elapsed)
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
				w.Header().Set("Content-Length", strconv.FormatInt(DefaultGCSObjectMaxBytes+1, 10))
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
			0,
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSObjectFetcherWithLimits(0, 0, 0, 0) error = %v", err)
		}
		defer cleanup()

		// Exercise errorDrainBytes <= 0 and errorDrainTimeout <= 0 fallbacks:
		// explicit drain must read the delayed tail so the subsequent 200 OK
		// reuses the TCP connection.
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
		if err == nil || isPermanent(err) || !strings.Contains(err.Error(), "-gcs-max-object-bytes") {
			t.Fatalf("oversize fetch error = %v, want non-permanent error from default cap", err)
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
				w.Header().Set("Content-Length", strconv.FormatInt(DefaultGCSObjectMaxBytes+1, 10))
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
			defaultGCSObjectErrorDrainTimeout,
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
		if err == nil || isPermanent(err) || !strings.Contains(err.Error(), "-gcs-max-object-bytes") {
			t.Fatalf("oversize fetch error = %v, want non-permanent error from default cap", err)
		}
	})
}

func TestReplayPreservesCheckpointOnOversizeGCSObjectAndRecovers(t *testing.T) {
	largeSpanName := "oversize-recoverable-" + strings.Repeat("x", 1024)
	largeSpan := sampleSpanJSON(t, largeSpanName)
	smallSpan := sampleSpanJSON(t, "small-after-large")
	smallCap := int64(len(smallSpan) + 64)
	if int64(len(largeSpan)) <= smallCap {
		t.Fatalf("test setup: largeSpan (%d) must exceed smallCap (%d)", len(largeSpan), smallCap)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/storage/v1/b/q-bucket/o/large.json":
			w.Header().Set("Content-Length", strconv.Itoa(len(largeSpan)))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, largeSpan)
		case "/storage/v1/b/q-bucket/o/small.json":
			w.Header().Set("Content-Length", strconv.Itoa(len(smallSpan)))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, smallSpan)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	records := []Record{
		{
			IngestTime: "2026-10-11T12:00:00Z",
			Signal:     "spans",
			PayloadRef: &ObjectRef{URI: "gs://q-bucket/large.json"},
		},
		{
			IngestTime: "2026-10-11T12:00:01Z",
			Signal:     "spans",
			PayloadRef: &ObjectRef{URI: "gs://q-bucket/small.json"},
		},
	}
	input, err := json.Marshal(records)
	if err != nil {
		t.Fatalf("marshal records: %v", err)
	}

	ckptPath := filepath.Join(t.TempDir(), "replay.ckpt")
	fetcherSmall, cleanupSmall, err := NewGCSObjectFetcherWithOptions(
		context.Background(),
		GCSObjectFetcherOptions{MaxObjectBytes: smallCap, FetchTimeout: 5 * time.Second},
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("small NewGCSObjectFetcherWithOptions() error = %v", err)
	}
	defer cleanupSmall()

	sink1 := NewMemorySink()
	sum1, err1 := Replay(context.Background(), bytes.NewReader(input), sink1, Options{
		ObjectFetcher: fetcherSmall,
		Checkpoint: &CheckpointConfig{
			Path:   ckptPath,
			Source: "test:oversize-gcs-recovery",
		},
	})
	if err1 == nil {
		t.Fatal("run 1 Replay() error = nil, want non-permanent oversize error")
	}
	if isPermanent(err1) {
		t.Fatalf("run 1 Replay() error = %v, must not be *PermanentError", err1)
	}
	for _, want := range []string{
		"gs://q-bucket/large.json",
		strconv.FormatInt(smallCap, 10),
		"-gcs-max-object-bytes",
		"replay stopped at a recoverable failure; rerun with checkpoint",
		strconv.Quote(ckptPath),
	} {
		if !strings.Contains(err1.Error(), want) {
			t.Errorf("run 1 Replay() error = %q, want substring %q", err1.Error(), want)
		}
	}
	if sum1.FailedUnmarshal != 1 {
		t.Errorf("run 1 Summary.FailedUnmarshal = %d, want 1", sum1.FailedUnmarshal)
	}
	if sum1.ReplayedSpans != 0 {
		t.Errorf("run 1 Summary.ReplayedSpans = %d, want 0 (must stop without advancing past oversize record)", sum1.ReplayedSpans)
	}

	// Resuming with the same checkpoint and a raised MaxObjectBytes must replay
	// both records with zero data loss.
	fetcherLarge, cleanupLarge, err := NewGCSObjectFetcherWithOptions(
		context.Background(),
		GCSObjectFetcherOptions{MaxObjectBytes: int64(len(largeSpan)), FetchTimeout: 5 * time.Second},
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("large NewGCSObjectFetcherWithOptions() error = %v", err)
	}
	defer cleanupLarge()

	sink2 := NewMemorySink()
	sum2, err2 := Replay(context.Background(), bytes.NewReader(input), sink2, Options{
		ObjectFetcher: fetcherLarge,
		Checkpoint: &CheckpointConfig{
			Path:   ckptPath,
			Source: "test:oversize-gcs-recovery",
		},
	})
	if err2 != nil {
		t.Fatalf("run 2 Replay() error = %v, want nil after raising MaxObjectBytes", err2)
	}
	if sum2.SkippedCheckpointed != 0 || sum2.FailedUnmarshal != 0 || sum2.ReplayedSpans != 2 {
		t.Errorf("run 2 Summary = %+v, want SkippedCheckpointed=0 FailedUnmarshal=0 ReplayedSpans=2", sum2)
	}
	var gotNames []string
	for _, tr := range sink2.Traces {
		for i := range tr.ResourceSpans().Len() {
			rs := tr.ResourceSpans().At(i)
			for j := range rs.ScopeSpans().Len() {
				ss := rs.ScopeSpans().At(j)
				for k := range ss.Spans().Len() {
					gotNames = append(gotNames, ss.Spans().At(k).Name())
				}
			}
		}
	}
	if len(gotNames) != 2 || gotNames[0] != largeSpanName || gotNames[1] != "small-after-large" {
		t.Fatalf("run 2 replayed span names = %v, want [%q %q]", gotNames, largeSpanName, "small-after-large")
	}

	// A third run with the same checkpoint must now skip both recovered records.
	sink3 := NewMemorySink()
	sum3, err3 := Replay(context.Background(), bytes.NewReader(input), sink3, Options{
		ObjectFetcher: fetcherLarge,
		Checkpoint: &CheckpointConfig{
			Path:   ckptPath,
			Source: "test:oversize-gcs-recovery",
		},
	})
	if err3 != nil {
		t.Fatalf("run 3 Replay() error = %v, want nil", err3)
	}
	if sum3.SkippedCheckpointed != 2 || sum3.ReplayedSpans != 0 || sum3.FailedUnmarshal != 0 {
		t.Errorf("run 3 Summary = %+v, want SkippedCheckpointed=2 ReplayedSpans=0 FailedUnmarshal=0", sum3)
	}
}
