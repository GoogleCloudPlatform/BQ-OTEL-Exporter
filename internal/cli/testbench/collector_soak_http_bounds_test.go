// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
)

type testbenchRoundTripFunc func(*http.Request) (*http.Response, error)

func (f testbenchRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type testbenchCountingBody struct {
	prefix    []byte
	remaining int64
	readBytes int64
	closed    bool
}

func (b *testbenchCountingBody) Read(p []byte) (int, error) {
	if len(b.prefix) > 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		b.readBytes += int64(n)
		return n, nil
	}
	if b.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > b.remaining {
		n = int(b.remaining)
	}
	for i := range n {
		p[i] = 'a'
	}
	b.remaining -= int64(n)
	b.readBytes += int64(n)
	return n, nil
}

func (b *testbenchCountingBody) Close() error {
	b.closed = true
	return nil
}

type testbenchErrReadCloser struct {
	err error
}

func (r *testbenchErrReadCloser) Read([]byte) (int, error) {
	return 0, r.err
}

func (r *testbenchErrReadCloser) Close() error {
	return nil
}

func TestCollectorHTTPBoundsAndRedirectRefusal(t *testing.T) {
	t.Run("default_limits_match_expected_bounds", func(t *testing.T) {
		if maxCollectorMetricsScrapeBytes != 16<<20 {
			t.Fatalf(
				"maxCollectorMetricsScrapeBytes = %d, want %d",
				maxCollectorMetricsScrapeBytes, 16<<20,
			)
		}
		if maxCollectorDiscardBytes != 64<<10 {
			t.Fatalf(
				"maxCollectorDiscardBytes = %d, want %d",
				maxCollectorDiscardBytes, 64<<10,
			)
		}
		if collectorMetricsScrapeLimit != maxCollectorMetricsScrapeBytes {
			t.Fatalf(
				"collectorMetricsScrapeLimit = %d, want %d",
				collectorMetricsScrapeLimit, maxCollectorMetricsScrapeBytes,
			)
		}
	})

	t.Run("probeHTTPOK_bounds_body_drain", func(t *testing.T) {
		body := &testbenchCountingBody{remaining: maxCollectorDiscardBytes * 4}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}

		if err := probeHTTPOK(context.Background(), client, "http://127.0.0.1/healthz"); err != nil {
			t.Fatalf("probeHTTPOK() error = %v, want nil for HTTP 200", err)
		}
		if body.readBytes != maxCollectorDiscardBytes {
			t.Fatalf(
				"probeHTTPOK() drained %d bytes, want %d",
				body.readBytes, maxCollectorDiscardBytes,
			)
		}
		if !body.closed {
			t.Fatal("probeHTTPOK() did not close response body")
		}

		for _, tc := range []struct {
			name    string
			status  int
			wantErr string
		}{
			{name: "redirect_302", status: http.StatusFound, wantErr: "refused redirect status 302"},
			{name: "status_503", status: http.StatusServiceUnavailable, wantErr: "unexpected status 503"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				nonOKBody := &testbenchCountingBody{remaining: maxCollectorDiscardBytes * 4}
				nonOKClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: tc.status,
							Header:     make(http.Header),
							Body:       nonOKBody,
						}, nil
					}),
				}
				err := probeHTTPOK(context.Background(), nonOKClient, "http://127.0.0.1/healthz")
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("probeHTTPOK(%d) error = %v, want %q", tc.status, err, tc.wantErr)
				}
				if nonOKBody.readBytes != maxCollectorDiscardBytes {
					t.Fatalf("probeHTTPOK(%d) drained %d bytes, want %d", tc.status, nonOKBody.readBytes, maxCollectorDiscardBytes)
				}
				if !nonOKBody.closed {
					t.Fatalf("probeHTTPOK(%d) did not close response body", tc.status)
				}
			})
		}
	})

	t.Run("scrapeCollectorMetrics_non_200_bounds_body_drain", func(t *testing.T) {
		body := &testbenchCountingBody{remaining: maxCollectorDiscardBytes * 4}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}

		_, err := scrapeCollectorMetrics(
			context.Background(), client, "127.0.0.1:8888", "logs", "bigquery",
		)
		if err == nil || !strings.Contains(err.Error(), "unexpected status 503") {
			t.Fatalf("scrapeCollectorMetrics(503) error = %v, want unexpected status 503", err)
		}
		if body.readBytes != maxCollectorDiscardBytes {
			t.Fatalf(
				"scrapeCollectorMetrics(503) drained %d bytes, want %d",
				body.readBytes, maxCollectorDiscardBytes,
			)
		}
		if !body.closed {
			t.Fatal("scrapeCollectorMetrics(503) did not close response body")
		}
	})

	t.Run("scrapeCollectorMetrics_rejects_oversized_200_body", func(t *testing.T) {
		prefix := []byte("# ")
		body := &testbenchCountingBody{
			prefix:    prefix,
			remaining: maxCollectorMetricsScrapeBytes + 64<<10 - int64(len(prefix)),
		}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}

		_, err := scrapeCollectorMetrics(
			context.Background(), client, "127.0.0.1:8888", "logs", "bigquery",
		)
		wantSize := fmt.Sprintf("%d bytes", maxCollectorMetricsScrapeBytes)
		if err == nil ||
			!strings.Contains(err.Error(), "exceeds maximum size") ||
			!strings.Contains(err.Error(), wantSize) {
			t.Fatalf(
				"scrapeCollectorMetrics(oversized) error = %v, want exceeds maximum size (%s)",
				err, wantSize,
			)
		}
		if body.readBytes != maxCollectorMetricsScrapeBytes+1 {
			t.Fatalf(
				"scrapeCollectorMetrics(oversized) read %d bytes, want %d",
				body.readBytes, maxCollectorMetricsScrapeBytes+1,
			)
		}
		if !body.closed {
			t.Fatal("scrapeCollectorMetrics(oversized) did not close response body")
		}
	})

	t.Run("scrapeCollectorMetrics_exact_limit_succeeds_and_limit_plus_one_fails", func(t *testing.T) {
		origLimit := collectorMetricsScrapeLimit
		const testLimit = int64(256)
		collectorMetricsScrapeLimit = testLimit
		t.Cleanup(func() {
			collectorMetricsScrapeLimit = origLimit
		})

		metricLine := []byte("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 42\n# ")
		exactBody := &testbenchCountingBody{
			prefix:    metricLine,
			remaining: testLimit - int64(len(metricLine)),
		}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       exactBody,
				}, nil
			}),
		}

		sample, err := scrapeCollectorMetrics(
			context.Background(), client, "127.0.0.1:8888", "logs", "bigquery",
		)
		if err != nil {
			t.Fatalf("scrapeCollectorMetrics(exact limit) unexpected error: %v", err)
		}
		if !sample.HasSentMetric || sample.Sent != 42 {
			t.Fatalf(
				"scrapeCollectorMetrics(exact limit) sample = (has=%v, sent=%d), want (true, 42)",
				sample.HasSentMetric, sample.Sent,
			)
		}
		if exactBody.readBytes != testLimit {
			t.Fatalf(
				"scrapeCollectorMetrics(exact limit) read %d bytes, want %d",
				exactBody.readBytes, testLimit,
			)
		}
		if !exactBody.closed {
			t.Fatal("scrapeCollectorMetrics(exact limit) did not close response body")
		}

		overBody := &testbenchCountingBody{
			prefix:    metricLine,
			remaining: testLimit + 1 - int64(len(metricLine)),
		}
		overClient := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       overBody,
				}, nil
			}),
		}

		_, err = scrapeCollectorMetrics(
			context.Background(), overClient, "127.0.0.1:8888", "logs", "bigquery",
		)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size of 256 bytes") {
			t.Fatalf(
				"scrapeCollectorMetrics(limit+1) error = %v, want exceeds maximum size of 256 bytes",
				err,
			)
		}
		if overBody.readBytes != testLimit+1 {
			t.Fatalf(
				"scrapeCollectorMetrics(limit+1) read %d bytes, want %d",
				overBody.readBytes, testLimit+1,
			)
		}
		if !overBody.closed {
			t.Fatal("scrapeCollectorMetrics(limit+1) did not close response body")
		}
	})

	for _, statusCode := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("waitCollectorReady_refuses_%d_redirect", statusCode), func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var healthHits atomic.Int32
			healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hit := healthHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, statusCode)
				if hit == 2 {
					cancel()
				}
			}))
			t.Cleanup(healthSrv.Close)

			otlpLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen otlpAddr: %v", err)
			}
			t.Cleanup(func() { _ = otlpLn.Close() })

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			readyErr := waitCollectorReady(
				ctx, doneCh, &waitErr, diag,
				healthSrv.Listener.Addr().String(), "/healthz", "", otlpLn.Addr().String(), true,
			)
			if !errors.Is(readyErr, context.Canceled) {
				t.Fatalf(
					"waitCollectorReady(%d redirect) = %v, want context.Canceled",
					statusCode, readyErr,
				)
			}
			wantRedirect := fmt.Sprintf("refused redirect status %d", statusCode)
			if !strings.Contains(readyErr.Error(), "healthz probe") || !strings.Contains(readyErr.Error(), wantRedirect) {
				t.Fatalf(
					"waitCollectorReady(%d redirect) = %v, want healthz probe and %q",
					statusCode, readyErr, wantRedirect,
				)
			}
			if healthHits.Load() < 2 {
				t.Fatalf("health redirect server received %d hit(s), want >= 2", healthHits.Load())
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf(
					"redirect target received %d hit(s), want 0 (redirect must be refused)",
					got,
				)
			}
		})

		t.Run(fmt.Sprintf("metrics_client_refuses_%d_redirect", statusCode), func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 9\n"))
			}))
			t.Cleanup(targetSrv.Close)

			var metricsHits atomic.Int32
			metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				metricsHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, statusCode)
			}))
			t.Cleanup(metricsSrv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)
			if client.Timeout != 2*time.Second {
				t.Fatalf("metrics client Timeout = %s, want 2s", client.Timeout)
			}
			if transport.MaxConnsPerHost != 1 || transport.MaxIdleConnsPerHost != 1 {
				t.Fatalf(
					"metrics transport limits = (maxConns=%d, maxIdle=%d), want (1, 1)",
					transport.MaxConnsPerHost, transport.MaxIdleConnsPerHost,
				)
			}

			_, err := scrapeCollectorMetrics(
				context.Background(), client, metricsSrv.Listener.Addr().String(), "logs", "bigquery",
			)
			wantStatus := fmt.Sprintf("unexpected status %d", statusCode)
			if err == nil || !strings.Contains(err.Error(), wantStatus) {
				t.Fatalf(
					"scrapeCollectorMetrics(%d redirect) error = %v, want %q",
					statusCode, err, wantStatus,
				)
			}
			if got := metricsHits.Load(); got != 1 {
				t.Fatalf("metrics redirect server received %d hit(s), want 1", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf(
					"redirect target received %d hit(s), want 0 (redirect must be refused)",
					got,
				)
			}
		})
	}

	t.Run("waitCollectorReady_timeout_reports_failing_probe_and_reason", func(t *testing.T) {
		okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(okSrv.Close)

		unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(unhealthySrv.Close)

		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, okSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirectSrv.Close)

		otlpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen otlpAddr: %v", err)
		}
		t.Cleanup(func() { _ = otlpLn.Close() })

		// Port 0 on loopback is never bound by a listener, avoiding ephemeral
		// port-reuse races with concurrent tests while failing dials deterministically.
		const closedAddr = "127.0.0.1:0"

		doneCh := make(chan struct{})
		var waitErr error
		var diagBuf strings.Builder
		diagBuf.WriteString("collector-diag-sentinel")
		var diag diagredact.DiagSource = &diagBuf

		if readyErr := waitCollectorReadyWithTimeout(
			context.Background(), doneCh, &waitErr, diag,
			okSrv.Listener.Addr().String(), "/healthz",
			okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
			true, time.Second,
		); readyErr != nil {
			t.Fatalf("waitCollectorReadyWithTimeout(all healthy) = %v, want nil", readyErr)
		}

		for _, tc := range []struct {
			name        string
			healthAddr  string
			metricsAddr string
			otlpAddr    string
			wantSubstrs []string
		}{
			{
				name:        "healthz_503",
				healthAddr:  unhealthySrv.Listener.Addr().String(),
				metricsAddr: okSrv.Listener.Addr().String(),
				otlpAddr:    otlpLn.Addr().String(),
				wantSubstrs: []string{"timed out after 10ms", "healthz probe", "unexpected status 503", "collector-diag-sentinel"},
			},
			{
				name:        "metrics_307_redirect",
				healthAddr:  okSrv.Listener.Addr().String(),
				metricsAddr: redirectSrv.Listener.Addr().String(),
				otlpAddr:    otlpLn.Addr().String(),
				wantSubstrs: []string{"timed out after 10ms", "metrics probe", "refused redirect status 307", "collector-diag-sentinel"},
			},
			{
				name:        "otlp_dial_error",
				healthAddr:  okSrv.Listener.Addr().String(),
				metricsAddr: okSrv.Listener.Addr().String(),
				otlpAddr:    closedAddr,
				wantSubstrs: []string{"timed out after 10ms", "otlp probe", closedAddr, "collector-diag-sentinel"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := waitCollectorReadyWithTimeout(
					context.Background(), doneCh, &waitErr, diag,
					tc.healthAddr, "/healthz", tc.metricsAddr, tc.otlpAddr,
					true, 10*time.Millisecond,
				)
				if err == nil {
					t.Fatal("waitCollectorReadyWithTimeout() = nil, want timeout error")
				}
				for _, want := range tc.wantSubstrs {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("waitCollectorReadyWithTimeout() error = %v, want substring %q", err, want)
					}
				}
			})
		}

		t.Run("pre_canceled_context_records_probe_error_without_panic", func(t *testing.T) {
			preCanceledCtx, cancel := context.WithCancel(context.Background())
			cancel()

			err := waitCollectorReadyWithTimeout(
				preCanceledCtx, doneCh, &waitErr, diag,
				okSrv.Listener.Addr().String(), "/healthz",
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, time.Second,
			)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, want context.Canceled", err)
			}
			if !strings.Contains(err.Error(), "last probe error:") || !strings.Contains(err.Error(), "healthz probe") {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, want last probe error and healthz probe", err)
			}
			if strings.Contains(err.Error(), "collector exited") {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, must not report collector exit", err)
			}
			if strings.Contains(err.Error(), "timed out after") {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, must not report startup timeout", err)
			}
		})

		t.Run("changing_failure_reports_latest_probe_error", func(t *testing.T) {
			var healthHits atomic.Int32
			flakyHealthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if healthHits.Add(1) <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(flakyHealthSrv.Close)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var metricsHits atomic.Int32
			metricsRedirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hit := metricsHits.Add(1)
				http.Redirect(w, r, okSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
				if hit == 2 {
					cancel()
				}
			}))
			t.Cleanup(metricsRedirectSrv.Close)

			err := waitCollectorReadyWithTimeout(
				ctx, doneCh, &waitErr, diag,
				flakyHealthSrv.Listener.Addr().String(), "/healthz",
				metricsRedirectSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, 5*time.Second,
			)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waitCollectorReadyWithTimeout(changing failure) = %v, want context.Canceled", err)
			}
			if !strings.Contains(err.Error(), "metrics probe") ||
				!strings.Contains(err.Error(), "refused redirect status 307") {
				t.Fatalf("waitCollectorReadyWithTimeout(changing failure) = %v, want metrics probe 307", err)
			}
			if strings.Contains(err.Error(), "unexpected status 503") {
				t.Fatalf("waitCollectorReadyWithTimeout(changing failure) = %v, must not report stale healthz 503", err)
			}
			if healthHits.Load() < 3 || metricsHits.Load() < 2 {
				t.Fatalf("hits = (health=%d, metrics=%d), want (>=3, >=2)", healthHits.Load(), metricsHits.Load())
			}
		})

		t.Run("healthz_probe_redacts_secret_path_and_query", func(t *testing.T) {
			const (
				secretPathSeg = "secret-healthz-path"
				secretToken   = "super-secret-token"
				secretPath    = "/" + secretPathSeg + "?token=" + secretToken
				invalidPath   = "/" + secretPathSeg + "?token=" + secretToken + "\x7fbad"
			)

			assertNoSecretLeak := func(t *testing.T, label string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s = nil, want error", label)
				}
				var uerr *url.Error
				if errors.As(err, &uerr) {
					t.Fatalf("%s = %v, must strip *url.Error wrapper", label, err)
				}
				msg := err.Error()
				for _, forbidden := range []string{secretPathSeg, secretToken, "http://"} {
					if strings.Contains(msg, forbidden) {
						t.Fatalf("%s = %q, must not leak %q", label, msg, forbidden)
					}
				}
			}

			probeClient := newCollectorHTTPClient(500*time.Millisecond, nil)
			t.Cleanup(probeClient.CloseIdleConnections)

			// 1. HTTP 503 status failure.
			err503 := probeCollectorReady(
				context.Background(), probeClient,
				unhealthySrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(503)", err503)
			wantHealthPrefix := fmt.Sprintf("healthz probe (%s):", unhealthySrv.Listener.Addr().String())
			if !strings.Contains(err503.Error(), wantHealthPrefix) || !strings.Contains(err503.Error(), "unexpected status 503") {
				t.Fatalf("probeCollectorReady(503) = %v, want %q and unexpected status 503", err503, wantHealthPrefix)
			}

			// 2. Refused 3xx redirect.
			err307 := probeCollectorReady(
				context.Background(), probeClient,
				redirectSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(307)", err307)
			if !strings.Contains(err307.Error(), "refused redirect status 307") {
				t.Fatalf("probeCollectorReady(307) = %v, want refused redirect status 307", err307)
			}

			// 3. Transport/dial error strips *url.Error while preserving *net.OpError
			// deterministically without relying on a closed ephemeral port.
			refusedDialErr := &net.OpError{
				Op:   "dial",
				Net:  "tcp",
				Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 13133},
				Err:  syscall.ECONNREFUSED,
			}
			refusedClient := newCollectorHTTPClient(500*time.Millisecond, &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, refusedDialErr
				},
			})
			t.Cleanup(refusedClient.CloseIdleConnections)
			errDial := probeCollectorReady(
				context.Background(), refusedClient,
				"127.0.0.1:13133", secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(dial)", errDial)
			var netOpErr *net.OpError
			if !errors.As(errDial, &netOpErr) || !errors.Is(errDial, syscall.ECONNREFUSED) {
				t.Fatalf("probeCollectorReady(dial) = %v, want wrapped *net.OpError (ECONNREFUSED)", errDial)
			}
			if !strings.Contains(errDial.Error(), netOpErr.Error()) ||
				!strings.Contains(strings.ToLower(errDial.Error()), "refused") {
				t.Fatalf(
					"probeCollectorReady(dial) = %q, want refused dial text (%q)",
					errDial.Error(), netOpErr.Error(),
				)
			}

			// 4. Context deadline exceeded preserves errors.Is while omitting URL.
			expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer cancelExpired()
			errDeadline := probeCollectorReady(
				expiredCtx, probeClient,
				okSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(deadline)", errDeadline)
			if !errors.Is(errDeadline, context.DeadlineExceeded) {
				t.Fatalf("probeCollectorReady(deadline) = %v, want context.DeadlineExceeded", errDeadline)
			}

			// 5. Invalid URL parse error in http.NewRequestWithContext returns a
			// fixed URL-free error without *url.Error.
			errParse := probeCollectorReady(
				context.Background(), probeClient,
				okSrv.Listener.Addr().String(), invalidPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(invalid URL)", errParse)
			if !strings.Contains(errParse.Error(), "parse: invalid probe URL") {
				t.Fatalf("probeCollectorReady(invalid URL) = %v, want 'parse: invalid probe URL'", errParse)
			}

			// 6. Canceled caller context preserves errors.Is while omitting URL.
			canceledCtx, cancelNow := context.WithCancel(context.Background())
			cancelNow()
			errCanceled := probeCollectorReady(
				canceledCtx, probeClient,
				okSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(canceled)", errCanceled)
			if !errors.Is(errCanceled, context.Canceled) {
				t.Fatalf("probeCollectorReady(canceled) = %v, want context.Canceled", errCanceled)
			}
			if !strings.Contains(errCanceled.Error(), context.Canceled.Error()) {
				t.Fatalf("probeCollectorReady(canceled) = %q, want %q", errCanceled.Error(), context.Canceled.Error())
			}

			// 7. Arbitrary transport error embedding rawURL emits fixed safe text
			// while keeping the underlying error chain via Unwrap.
			sentinelErr := errors.New("leaky transport sentinel")
			rawURL := "http://" + okSrv.Listener.Addr().String() + secretPath
			leakyClient := &http.Client{
				Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, fmt.Errorf("transport failed for %s: %w", rawURL, sentinelErr)
				}),
			}
			errLeaky := probeHTTPOK(context.Background(), leakyClient, rawURL)
			assertNoSecretLeak(t, "probeHTTPOK(leaky inner)", errLeaky)
			if errLeaky.Error() != "Get: request failed" {
				t.Fatalf("probeHTTPOK(leaky inner) = %q, want %q", errLeaky.Error(), "Get: request failed")
			}
			if !errors.Is(errLeaky, sentinelErr) {
				t.Fatalf("probeHTTPOK(leaky inner) = %v, must preserve Unwrap chain", errLeaky)
			}

			// 8. Malformed Location header echoing secret path/token (parsed by
			// net/http before CheckRedirect runs) never leaks in error text.
			badLocSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "https://localhost:badport"+secretPath)
				w.WriteHeader(http.StatusFound)
			}))
			t.Cleanup(badLocSrv.Close)

			errBadLoc := probeCollectorReady(
				context.Background(), probeClient,
				badLocSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(malformed Location)", errBadLoc)
			if !strings.Contains(errBadLoc.Error(), "Get: refused redirect with invalid Location header") {
				t.Fatalf("probeCollectorReady(malformed Location) = %v, want invalid Location header message", errBadLoc)
			}

			// 9. Raw TCP server echoing the request line inside an invalid HTTP
			// response never leaks the secret path/token.
			echoLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen echoLn: %v", err)
			}
			var echoWg sync.WaitGroup
			t.Cleanup(echoWg.Wait)
			t.Cleanup(func() { _ = echoLn.Close() })
			echoWg.Add(1)
			go func() {
				defer echoWg.Done()
				for {
					conn, acceptErr := echoLn.Accept()
					if acceptErr != nil {
						return
					}
					echoWg.Add(1)
					go func(c net.Conn) {
						defer echoWg.Done()
						defer func() { _ = c.Close() }()
						_ = c.SetDeadline(time.Now().Add(time.Second))
						buf := make([]byte, 512)
						n, _ := c.Read(buf)
						firstLine := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
						_, _ = io.WriteString(c, firstLine+" GARBAGE\r\n\r\n")
					}(conn)
				}
			}()

			errEcho := probeCollectorReady(
				context.Background(), probeClient,
				echoLn.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(malformed HTTP echo)", errEcho)
			if !strings.Contains(errEcho.Error(), "Get: malformed HTTP response") {
				t.Fatalf("probeCollectorReady(malformed HTTP echo) = %v, want 'Get: malformed HTTP response'", errEcho)
			}

			// 10. io.EOF, io.ErrUnexpectedEOF, and http.ErrSchemeMismatch preserve
			// cause text and errors.Is without leaking the secret path/token.
			for _, knownErr := range []error{io.EOF, io.ErrUnexpectedEOF, http.ErrSchemeMismatch} {
				knownClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return nil, knownErr
					}),
				}
				gotKnown := probeHTTPOK(context.Background(), knownClient, rawURL)
				assertNoSecretLeak(t, "probeHTTPOK("+knownErr.Error()+")", gotKnown)
				if !errors.Is(gotKnown, knownErr) || !strings.Contains(gotKnown.Error(), knownErr.Error()) {
					t.Fatalf("probeHTTPOK(%v) = %v, want wrapped %v", knownErr, gotKnown, knownErr)
				}
			}

			// 11. waitCollectorReadyWithTimeout startup timeout redacts secret path
			// across HTTP status, transport, parse, Location, and malformed echo errors.
			for _, tc := range []struct {
				name       string
				healthAddr string
				healthPath string
			}{
				{name: "timeout_503", healthAddr: unhealthySrv.Listener.Addr().String(), healthPath: secretPath},
				{name: "timeout_dial", healthAddr: closedAddr, healthPath: secretPath},
				{name: "timeout_invalid_url", healthAddr: okSrv.Listener.Addr().String(), healthPath: invalidPath},
				{name: "timeout_malformed_location", healthAddr: badLocSrv.Listener.Addr().String(), healthPath: secretPath},
				{name: "timeout_malformed_echo", healthAddr: echoLn.Addr().String(), healthPath: secretPath},
			} {
				err := waitCollectorReadyWithTimeout(
					context.Background(), doneCh, &waitErr, diag,
					tc.healthAddr, tc.healthPath,
					okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
					true, 10*time.Millisecond,
				)
				assertNoSecretLeak(t, "waitCollectorReadyWithTimeout("+tc.name+")", err)
			}

			// 12. Defensive unit checks for sanitizeHTTPProbeError(nil), nested
			// *url.Error stripping, non-*url.Error wrapping (empty op), and
			// nonRetryableScrapeError.Unwrap.
			if got := sanitizeHTTPProbeError(nil); got != nil {
				t.Fatalf("sanitizeHTTPProbeError(nil) = %v, want nil", got)
			}
			nestedURLErr := &url.Error{
				Op:  "Get",
				URL: rawURL,
				Err: fmt.Errorf("redirect hop: %w", &url.Error{
					Op:  "parse",
					URL: "https://user:pass@evil.example" + secretPath,
					Err: sentinelErr,
				}),
			}
			gotNested := sanitizeHTTPProbeError(nestedURLErr)
			assertNoSecretLeak(t, "sanitizeHTTPProbeError(nested *url.Error)", gotNested)
			if gotNested.Error() != "Get: request failed" || !errors.Is(gotNested, sentinelErr) {
				t.Fatalf("sanitizeHTTPProbeError(nested) = %v, want 'Get: request failed' wrapping sentinel", gotNested)
			}
			nonURLErr := errors.New("raw error leaking " + secretPath)
			gotNonURL := sanitizeHTTPProbeError(nonURLErr)
			assertNoSecretLeak(t, "sanitizeHTTPProbeError(non-url)", gotNonURL)
			if gotNonURL.Error() != "request failed" || !errors.Is(gotNonURL, nonURLErr) {
				t.Fatalf("sanitizeHTTPProbeError(non-url) = %v, want 'request failed' wrapping sentinel", gotNonURL)
			}
			gotBareCancel := sanitizeHTTPProbeError(context.Canceled)
			assertNoSecretLeak(t, "sanitizeHTTPProbeError(Canceled)", gotBareCancel)
			if gotBareCancel.Error() != context.Canceled.Error() ||
				!errors.Is(gotBareCancel, context.Canceled) {
				t.Fatalf("sanitizeHTTPProbeError(Canceled) = %v, want wrapped context.Canceled", gotBareCancel)
			}
			scrapeSentinel := errors.New("refused redirect sentinel")
			wrappedScrape := &nonRetryableScrapeError{err: scrapeSentinel}
			if unwrapped := errors.Unwrap(wrappedScrape); !errors.Is(unwrapped, scrapeSentinel) ||
				!errors.Is(wrappedScrape, scrapeSentinel) ||
				!isNonRetryableScrapeError(wrappedScrape) {
				t.Fatalf("nonRetryableScrapeError unwrap failed: unwrap=%v is=%v nonRetryable=%v",
					unwrapped, errors.Is(wrappedScrape, scrapeSentinel),
					isNonRetryableScrapeError(wrappedScrape))
			}
		})

		t.Run("diag_redactions_scrub_non_default_healthz_path_only", func(t *testing.T) {
			defaultPaths := []string{
				"", " ", "/", "/healthz", "healthz", "/HEALTHZ/",
				"/health", "/healthcheck", "healthcheck", "/HEALTHCHECK/",
				"/health_check", "health_check", "/healthy", "/alive",
				"readyz", "/livez", "/ready", "/live",
				"/status", "/STATUS/", "/ping", "/metrics",
			}
			for _, defPath := range defaultPaths {
				if got := healthCheckDiagSecrets(defPath); len(got) != 0 {
					t.Fatalf("healthCheckDiagSecrets(%q) = %v, want empty for default path", defPath, got)
				}
			}
			// Common health paths must not redact ordinary collector or log words.
			const ordinaryLog = "healthcheckextension.go otelcol.component.id=health_check healthy alive address already in use, status 403, dropping metrics, live probe"
			for _, defPath := range []string{"/healthcheck", "/health_check", "/healthy", "/alive", "/ready", "/live", "/status", "/ping", "/metrics"} {
				_, defStderr := diagredact.NewCollectorDiagBuffers()
				configureCollectorDiagRedactions(defStderr, collectorRewriteMeta{healthCheckPath: defPath}, false)
				_, _ = io.WriteString(defStderr, ordinaryLog+"\n")
				if got := defStderr.String(); got != ordinaryLog {
					t.Fatalf("default path %q corrupted log line: got %q, want %q", defPath, got, ordinaryLog)
				}
			}
			// Enforce minimum 4-byte literal threshold while still scrubbing
			// short custom paths such as /tok1.
			if got := healthCheckDiagSecrets("/ok"); len(got) != 0 {
				t.Fatalf("healthCheckDiagSecrets(%q) = %v, want empty below 4-byte threshold", "/ok", got)
			}
			if got := healthCheckDiagSecrets("/tok1"); !slices.Contains(got, "/tok1") || !slices.Contains(got, "tok1") {
				t.Fatalf("healthCheckDiagSecrets(%q) = %v, want /tok1 and tok1", "/tok1", got)
			}
			_, shortStderr := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(shortStderr, collectorRewriteMeta{healthCheckPath: "/tok1"}, false)
			_, _ = io.WriteString(shortStderr, "listening path=/tok1 id=tok1\n")
			if got := shortStderr.String(); strings.Contains(got, "tok1") {
				t.Fatalf("short custom path /tok1 leaked in diag: %q", got)
			}

			// Common query/fragment words (e.g. true, false, json) must not
			// mangle JSON/log fields while real tokens in paths, queries,
			// malformed partial queries, escaped paths, and fragments are scrubbed.
			verboseSecrets := healthCheckDiagSecrets("/healthz?verbose=true")
			if slices.Contains(verboseSecrets, "true") || !slices.Contains(verboseSecrets, "verbose=true") {
				t.Fatalf("healthCheckDiagSecrets(/healthz?verbose=true) = %v, want verbose=true without bare true", verboseSecrets)
			}
			_, verboseStderr := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(verboseStderr, collectorRewriteMeta{healthCheckPath: "/healthz?verbose=true"}, false)
			const jsonLogLine = `{"ok": true, "level": "info", "format": "json"}`
			_, _ = io.WriteString(verboseStderr, jsonLogLine+"\n")
			if got := verboseStderr.String(); got != jsonLogLine {
				t.Fatalf("/healthz?verbose=true corrupted JSON log: got %q, want %q", got, jsonLogLine)
			}

			// Bare common path word without leading slash must not register bare word.
			bareCommonSecrets := healthCheckDiagSecrets("true")
			if slices.Contains(bareCommonSecrets, "true") || !slices.Contains(bareCommonSecrets, "/true") {
				t.Fatalf("healthCheckDiagSecrets(true) = %v, want /true without bare true", bareCommonSecrets)
			}

			// Multi-segment path under default prefix scrubs non-default segment
			// without scrubbing default segment name.
			segSecrets := healthCheckDiagSecrets("/healthz/pathtok1")
			if !slices.Contains(segSecrets, "/healthz/pathtok1") ||
				!slices.Contains(segSecrets, "pathtok1") ||
				slices.Contains(segSecrets, "healthz") {
				t.Fatalf("healthCheckDiagSecrets(/healthz/pathtok1) = %v, want full path and pathtok1 without healthz", segSecrets)
			}

			// Percent-encoded and space-containing paths register both forms.
			encPathSecrets := healthCheckDiagSecrets("/healthz/sec%20seg1")
			if !slices.Contains(encPathSecrets, "sec%20seg1") || !slices.Contains(encPathSecrets, "sec seg1") {
				t.Fatalf("healthCheckDiagSecrets(/healthz/sec%%20seg1) = %v, want raw and unescaped segments", encPathSecrets)
			}
			spacePathSecrets := healthCheckDiagSecrets("/healthz/sec seg2")
			if !slices.Contains(spacePathSecrets, "sec seg2") || !slices.Contains(spacePathSecrets, "sec%20seg2") {
				t.Fatalf("healthCheckDiagSecrets(/healthz/sec seg2) = %v, want raw and escaped segments", spacePathSecrets)
			}

			// Valueless query token, encoded + literal + query values, partial
			// ParseQuery with malformed escape, and #key=value fragment tokens.
			for _, tc := range []struct {
				rawPath string
				want    []string
				forbid  []string
			}{
				{
					rawPath: "/healthz?baretok1",
					want:    []string{"/healthz?baretok1", "baretok1"},
				},
				{
					rawPath: "/healthz?verbose=true&baretok1",
					want:    []string{"verbose=true", "baretok1"},
					forbid:  []string{"true"},
				},
				{
					rawPath: "/healthz?k=a%2Btok1",
					want:    []string{"k=a%2Btok1", "a%2Btok1", "a+tok1"},
				},
				{
					rawPath: "/healthz?k=a+tok1",
					want:    []string{"k=a+tok1", "a+tok1", "a tok1"},
				},
				{
					rawPath: "/healthz?bad=%ZZ&token=real%2Btok1",
					want:    []string{"token=real%2Btok1", "real%2Btok1", "real+tok1"},
				},
				{
					rawPath: "/healthz#token=fragsecret",
					want:    []string{"/healthz#token=fragsecret", "token=fragsecret", "fragsecret"},
				},
				{
					rawPath: "/healthz#true",
					want:    []string{"/healthz#true"},
					forbid:  []string{"true"},
				},
			} {
				got := healthCheckDiagSecrets(tc.rawPath)
				for _, w := range tc.want {
					if !slices.Contains(got, w) {
						t.Fatalf("healthCheckDiagSecrets(%q) = %v, want %q", tc.rawPath, got, w)
					}
				}
				for _, f := range tc.forbid {
					if slices.Contains(got, f) {
						t.Fatalf("healthCheckDiagSecrets(%q) = %v, must not contain %q", tc.rawPath, got, f)
					}
				}
			}

			// A .json value in healthCheckPath must never trigger a local disk read
			// via configureCollectorDiagRedactions.
			const jsonFileSecret = "unintended-disk-read-secret-7788"
			diskCredBytes, marshalErr := json.Marshal(map[string]string{
				"type":          "authorized_user",
				"client_secret": jsonFileSecret,
			})
			if marshalErr != nil {
				t.Fatalf("json.Marshal: %v", marshalErr)
			}
			diskJSONPath := filepath.Join(t.TempDir(), "probe_target.json")
			if writeErr := os.WriteFile(diskJSONPath, diskCredBytes, 0o600); writeErr != nil {
				t.Fatalf("os.WriteFile: %v", writeErr)
			}
			_, jsonQueryStderr := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(jsonQueryStderr, collectorRewriteMeta{
				healthCheckPath: "/healthz?cfg=" + diskJSONPath,
			}, false)
			_, _ = io.WriteString(jsonQueryStderr, "path="+diskJSONPath+" other="+jsonFileSecret+"\n")
			gotJSONQuery := jsonQueryStderr.String()
			if strings.Contains(gotJSONQuery, diskJSONPath) {
				t.Fatalf("diag with .json query value = %q, want literal %q redacted", gotJSONQuery, diskJSONPath)
			}
			if !strings.Contains(gotJSONQuery, jsonFileSecret) {
				t.Fatalf("diag with .json query value = %q, must not read secrets from %q on disk", gotJSONQuery, diskJSONPath)
			}

			const (
				secretPathSeg = "secret-healthz-path"
				secretToken   = "super-secret-token"
				secretPath    = "/" + secretPathSeg + "?token=" + secretToken
			)
			stdoutDiag, stderrDiag := diagredact.NewCollectorDiagBuffers()
			meta := collectorRewriteMeta{healthCheckPath: secretPath}
			configureCollectorDiagRedactions(stdoutDiag, meta, false)
			configureCollectorDiagRedactions(stderrDiag, meta, false)
			_, _ = io.WriteString(stderrDiag, "health_check extension listening on 127.0.0.1:13133 path="+secretPath+"\n")
			_, _ = io.WriteString(stdoutDiag, "configured health probe token="+secretToken+" seg="+secretPathSeg+"\n")
			redactedDiag := &diagredact.CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

			timeoutErr := waitCollectorReadyWithTimeout(
				context.Background(), doneCh, &waitErr, redactedDiag,
				unhealthySrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, 10*time.Millisecond,
			)
			if timeoutErr == nil {
				t.Fatal("waitCollectorReadyWithTimeout(redacted diag) = nil, want error")
			}
			for _, forbidden := range []string{secretPathSeg, secretToken} {
				if strings.Contains(timeoutErr.Error(), forbidden) {
					t.Fatalf("waitCollectorReadyWithTimeout(redacted diag) = %q, must scrub %q", timeoutErr.Error(), forbidden)
				}
			}

			closedDoneCh := make(chan struct{})
			close(closedDoneCh)
			exitErr := waitCollectorReadyWithTimeout(
				context.Background(), closedDoneCh, &waitErr, redactedDiag,
				unhealthySrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, time.Second,
			)
			if exitErr == nil || !strings.Contains(exitErr.Error(), "collector exited before becoming ready") {
				t.Fatalf("waitCollectorReadyWithTimeout(early exit) = %v, want early exit error", exitErr)
			}
			for _, forbidden := range []string{secretPathSeg, secretToken} {
				if strings.Contains(exitErr.Error(), forbidden) {
					t.Fatalf("waitCollectorReadyWithTimeout(early exit) = %q, must scrub %q", exitErr.Error(), forbidden)
				}
			}

			// Default /healthz with a non-generic query parameter name or
			// fragment must scrub the value (including standalone occurrences)
			// without corrupting plain "healthz" log text or emitting <4B values.
			const (
				probeVal = "hchk-9f2a7c4e1b8d"
				fragVal  = "hchk-frag-3c8e5a1d"
			)
			shortQuerySecrets := healthCheckDiagSecrets("/healthz?k=ab&probe=" + probeVal)
			if slices.Contains(shortQuerySecrets, "ab") || !slices.Contains(shortQuerySecrets, probeVal) {
				t.Fatalf("healthCheckDiagSecrets(short+long query) = %v, want %q without %q",
					shortQuerySecrets, probeVal, "ab")
			}
			queryFragSecrets := healthCheckDiagSecrets("/healthz?probe=" + probeVal + "#" + fragVal)
			if !slices.Contains(queryFragSecrets, probeVal) || !slices.Contains(queryFragSecrets, fragVal) {
				t.Fatalf("healthCheckDiagSecrets(query+frag) = %v, want %q and %q",
					queryFragSecrets, probeVal, fragVal)
			}

			queryStdout, queryStderr := diagredact.NewCollectorDiagBuffers()
			queryMeta := collectorRewriteMeta{healthCheckPath: "/healthz?probe=" + probeVal}
			configureCollectorDiagRedactions(queryStdout, queryMeta, false)
			configureCollectorDiagRedactions(queryStderr, queryMeta, false)
			queryLine := "healthz extension ready path=/healthz?probe=" + probeVal + " val=" + probeVal + "\n"
			_, _ = io.WriteString(queryStderr, queryLine)
			gotQueryDiag := (&diagredact.CombinedCollectorDiag{Stdout: queryStdout, Stderr: queryStderr}).String()
			if strings.Contains(gotQueryDiag, probeVal) {
				t.Fatalf("diag with default path + query value = %q, must scrub %q", gotQueryDiag, probeVal)
			}
			if !strings.Contains(gotQueryDiag, "healthz extension ready") {
				t.Fatalf("diag with default path + query value = %q, must preserve plain healthz text", gotQueryDiag)
			}

			fragStdout, fragStderr := diagredact.NewCollectorDiagBuffers()
			fragMeta := collectorRewriteMeta{healthCheckPath: "/healthz#" + fragVal}
			configureCollectorDiagRedactions(fragStdout, fragMeta, false)
			configureCollectorDiagRedactions(fragStderr, fragMeta, false)
			_, _ = io.WriteString(fragStderr, "healthz extension ready path=/healthz#"+fragVal+" ref="+fragVal+"\n")
			gotFragDiag := (&diagredact.CombinedCollectorDiag{Stdout: fragStdout, Stderr: fragStderr}).String()
			if strings.Contains(gotFragDiag, fragVal) {
				t.Fatalf("diag with default path + fragment = %q, must scrub %q", gotFragDiag, fragVal)
			}
			if !strings.Contains(gotFragDiag, "healthz extension ready") {
				t.Fatalf("diag with default path + fragment = %q, must preserve plain healthz text", gotFragDiag)
			}
		})

		t.Run("canceled_ctx_beats_elapsed_startup_timeout_on_ticker_race", func(t *testing.T) {
			const (
				iterations        = 25
				concurrency       = 5
				maxFallbackRounds = 5
				totalSlots        = iterations + maxFallbackRounds
			)
			cancels := make([]context.CancelFunc, totalSlots)
			ctxs := make([]context.Context, totalSlots)
			for i := range totalSlots {
				ctxs[i], cancels[i] = context.WithCancel(context.Background())
				t.Cleanup(cancels[i])
			}

			raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idxStr := strings.TrimPrefix(r.URL.Path, "/race/")
				idx, convErr := strconv.Atoi(idxStr)
				// Exceed both the 10ms startup timeout and the 50ms ticker so
				// ctx.Done() and ticker.C are simultaneously ready in select.
				timer := time.NewTimer(65 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-r.Context().Done():
				}
				if convErr == nil && idx >= 0 && idx < len(cancels) {
					cancels[idx]()
				}
				// A round's canceled connection must not serve another round.
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(raceSrv.Close)

			runRound := func(idx int) error {
				return waitCollectorReadyWithTimeout(
					ctxs[idx], doneCh, &waitErr, diag,
					raceSrv.Listener.Addr().String(), fmt.Sprintf("/race/%d", idx),
					okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
					true, 10*time.Millisecond,
				)
			}
			checkRound := func(idx int, gotErr error) bool {
				// On a heavily loaded machine the probe can hit its own 500ms
				// limit before the handler cancels; such a round proves nothing
				// about ticker vs cancellation priority.
				if gotErr != nil &&
					!strings.Contains(gotErr.Error(), "unexpected status 503") &&
					!strings.Contains(gotErr.Error(), "Get: context canceled") {
					return false
				}
				if !errors.Is(gotErr, context.Canceled) {
					t.Fatalf("iteration %d: waitCollectorReadyWithTimeout = %v, want context.Canceled", idx, gotErr)
				}
				if strings.Contains(gotErr.Error(), "timed out after") {
					t.Fatalf(
						"iteration %d: waitCollectorReadyWithTimeout = %v, want ctx.Err() over timeout",
						idx, gotErr,
					)
				}
				return true
			}

			errs := make([]error, iterations)
			sem := make(chan struct{}, concurrency)
			var wg sync.WaitGroup
			for i := range iterations {
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int) {
					defer wg.Done()
					defer func() { <-sem }()
					errs[idx] = runRound(idx)
				}(i)
			}
			wg.Wait()

			checkedRounds := 0
			var lastErr error
			for i, gotErr := range errs {
				lastErr = gotErr
				if checkRound(i, gotErr) {
					checkedRounds++
				}
			}
			for extra := range maxFallbackRounds {
				if checkedRounds > 0 {
					break
				}
				idx := iterations + extra
				lastErr = runRound(idx)
				if checkRound(idx, lastErr) {
					checkedRounds++
				}
			}
			if checkedRounds == 0 {
				t.Fatalf("all %d rounds skipped without observing 503 or cancel (last err: %v)",
					totalSlots, lastErr)
			}
		})

		t.Run("startup_timeout_does_not_wrap_probe_deadline_exceeded", func(t *testing.T) {
			releaseCh := make(chan struct{})
			hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-releaseCh:
				case <-r.Context().Done():
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(hangSrv.Close)
			t.Cleanup(func() { close(releaseCh) })

			err := waitCollectorReadyWithTimeout(
				context.Background(), doneCh, &waitErr, diag,
				hangSrv.Listener.Addr().String(), "/healthz?token=super-secret-token",
				"", otlpLn.Addr().String(),
				true, 100*time.Millisecond,
			)
			if err == nil {
				t.Fatal("waitCollectorReadyWithTimeout(hanging probe) = nil, want timeout error")
			}
			if !strings.Contains(err.Error(), "timed out after 100ms") ||
				!strings.Contains(err.Error(), "healthz probe") ||
				!strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
				t.Fatalf("waitCollectorReadyWithTimeout(hanging probe) = %v, want startup timeout with probe deadline text", err)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waitCollectorReadyWithTimeout(hanging probe) = %v, must not match context.DeadlineExceeded while caller ctx is live", err)
			}
			if strings.Contains(err.Error(), "super-secret-token") {
				t.Fatalf("waitCollectorReadyWithTimeout(hanging probe) = %v, must not leak healthz query token", err)
			}
		})

		t.Run("early_exit_beats_elapsed_startup_timeout_on_ticker_race", func(t *testing.T) {
			const (
				iterations        = 25
				concurrency       = 5
				maxFallbackRounds = 5
				totalSlots        = iterations + maxFallbackRounds
			)
			doneChs := make([]chan struct{}, totalSlots)
			closeOnces := make([]sync.Once, totalSlots)
			for i := range totalSlots {
				doneChs[i] = make(chan struct{})
			}

			raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idxStr := strings.TrimPrefix(r.URL.Path, "/exitrace/")
				idx, convErr := strconv.Atoi(idxStr)
				// Exceed both the 10ms startup timeout and the 50ms ticker so
				// doneCh and ticker.C are simultaneously ready in select.
				timer := time.NewTimer(65 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-r.Context().Done():
				}
				if convErr == nil && idx >= 0 && idx < len(doneChs) {
					closeOnces[idx].Do(func() { close(doneChs[idx]) })
				}
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(raceSrv.Close)

			runRound := func(idx int) error {
				var localWaitErr error
				return waitCollectorReadyWithTimeout(
					context.Background(), doneChs[idx], &localWaitErr, diag,
					raceSrv.Listener.Addr().String(), fmt.Sprintf("/exitrace/%d", idx),
					okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
					true, 10*time.Millisecond,
				)
			}
			checkRound := func(idx int, gotErr error) bool {
				if gotErr == nil {
					t.Fatalf("iteration %d: waitCollectorReadyWithTimeout = nil, want early exit error", idx)
				}
				if strings.Contains(gotErr.Error(), "timed out after") {
					if strings.Contains(gotErr.Error(), context.DeadlineExceeded.Error()) {
						// Under heavy load the 500ms probe timed out before the
						// handler closed doneCh; retry via fallback rounds.
						return false
					}
					t.Fatalf(
						"iteration %d: waitCollectorReadyWithTimeout = %v, want early exit over startup timeout",
						idx, gotErr,
					)
				}
				if !strings.Contains(gotErr.Error(), "collector exited before becoming ready") {
					t.Fatalf("iteration %d: waitCollectorReadyWithTimeout = %v, want early exit error", idx, gotErr)
				}
				return true
			}

			errs := make([]error, iterations)
			sem := make(chan struct{}, concurrency)
			var wg sync.WaitGroup
			for i := range iterations {
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int) {
					defer wg.Done()
					defer func() { <-sem }()
					errs[idx] = runRound(idx)
				}(i)
			}
			wg.Wait()

			checkedRounds := 0
			var lastErr error
			for i, gotErr := range errs {
				lastErr = gotErr
				if checkRound(i, gotErr) {
					checkedRounds++
				}
			}
			for extra := range maxFallbackRounds {
				if checkedRounds > 0 {
					break
				}
				idx := iterations + extra
				lastErr = runRound(idx)
				if checkRound(idx, lastErr) {
					checkedRounds++
				}
			}
			if checkedRounds == 0 {
				t.Fatalf("all %d rounds hit probe deadline without observing early exit (last err: %v)",
					totalSlots, lastErr)
			}
		})

		t.Run("launcher_redacts_healthz_path_on_both_stdout_and_stderr", func(t *testing.T) {
			const baseYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: /launcher-hc-seg-817?token=launcher-hc-tok-918
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			cfg := RunnerConfig{
				Mode:      ModeCollector,
				ProjectID: "bench-project",
				DatasetID: "otel_bench",
				Location:  "US",
				Signals:   []string{"logs"},
				Workers:   1,
				BatchSize: 4,
				Duration:  5 * time.Second,
			}
			bin := configureCollectorHelperEnv(t, "exit1_echo_healthz_both_streams")
			launchCtx, launchCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer launchCancel()
			_, launchErr := startCollectorWithLoopbackRetryWithMaxAttempts(launchCtx, collectorLaunchSpec{
				collectorBin:    bin,
				collectorBinArg: bin,
				rawYAML:         []byte(baseYAML),
				cfg:             cfg,
				signal:          "logs",
			}, 1)
			if launchErr == nil {
				t.Fatal("startCollectorWithLoopbackRetryWithMaxAttempts() = nil, want non-nil error")
			}
			msg := launchErr.Error()
			for _, forbidden := range []string{"launcher-hc-seg-817", "launcher-hc-tok-918"} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("launcher error leaked %q across stdout/stderr: %v", forbidden, launchErr)
				}
			}
			for _, want := range []string{"stdout healthz path=[REDACTED]", "stderr healthz path=[REDACTED]", "Error: healthz startup failure"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("launcher error missing %q: %v", want, launchErr)
				}
			}
		})
	})

	t.Run("drainCollectorPipelineWithOptions_fails_fast_on_non_retryable_scrape_errors", func(t *testing.T) {
		t.Run("oversized_metrics_response", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(256)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			_, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			const wantZeroCounters = "(submitted=10, accounted=0, acked=0, rejected=0, quarantined=0, send_failed=0, queue_size=0, inflight=0)"
			if err == nil ||
				!strings.Contains(err.Error(), "non-retryable") ||
				!strings.Contains(err.Error(), wantZeroCounters) ||
				!strings.Contains(err.Error(), "exceeds maximum size of 256 bytes") {
				t.Fatalf("drain error = %v, want non-retryable %q and oversized metrics error", err, wantZeroCounters)
			}
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("oversized metrics scrape hits = %d, want 1 (must fail fast)", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("oversized metrics drain took %v, want fast fail < 1s", elapsed)
			}
		})

		for _, statusCode := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
			t.Run(fmt.Sprintf("refused_%d_redirect", statusCode), func(t *testing.T) {
				var targetHits atomic.Int32
				targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					targetHits.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(targetSrv.Close)

				var scrapeHits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					scrapeHits.Add(1)
					http.Redirect(w, r, targetSrv.URL+r.URL.Path, statusCode)
				}))
				t.Cleanup(srv.Close)

				client, transport := newCollectorMetricsHTTPClient()
				t.Cleanup(transport.CloseIdleConnections)

				doneCh := make(chan struct{})
				var waitErr error
				var diag diagredact.DiagSource

				start := time.Now()
				_, _, err := drainCollectorPipelineWithOptions(
					context.Background(), client, srv.Listener.Addr().String(),
					"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
					doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
				)
				elapsed := time.Since(start)
				wantStatus := fmt.Sprintf("unexpected status %d", statusCode)
				const wantZeroCounters = "(submitted=10, accounted=0, acked=0, rejected=0, quarantined=0, send_failed=0, queue_size=0, inflight=0)"
				if err == nil ||
					!strings.Contains(err.Error(), "non-retryable") ||
					!strings.Contains(err.Error(), wantZeroCounters) ||
					!strings.Contains(err.Error(), wantStatus) {
					t.Fatalf("drain(%d redirect) error = %v, want non-retryable %q and %q", statusCode, err, wantZeroCounters, wantStatus)
				}
				if got := scrapeHits.Load(); got != 1 {
					t.Fatalf("redirect metrics scrape hits = %d, want 1 (must fail fast)", got)
				}
				if got := targetHits.Load(); got != 0 {
					t.Fatalf("redirect target hits = %d, want 0", got)
				}
				if elapsed >= time.Second {
					t.Fatalf("redirect drain took %v, want fast fail < 1s", elapsed)
				}
			})
		}

		t.Run("transient_503_still_retries_until_drained", func(t *testing.T) {
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hit := scrapeHits.Add(1)
				if hit <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(
					"otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 10\n" +
						"otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 10\n" +
						"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n",
				))
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			sample, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			if err != nil {
				t.Fatalf("drain(transient 503) unexpected error: %v", err)
			}
			if sample.Telemetry.AcknowledgedRows != 10 {
				t.Fatalf("acknowledged rows = %d, want 10", sample.Telemetry.AcknowledgedRows)
			}
			if got := scrapeHits.Load(); got < 4 {
				t.Fatalf("transient 503 scrape hits = %d, want >= 4", got)
			}
		})

		const drainedMetricsBody = "otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 10\n" +
			"otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 10\n" +
			"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"

		for _, tc := range []struct {
			name string
			fail func() (*http.Response, error)
		}{
			{
				name: "transient_transport_error_still_retries_until_drained",
				fail: func() (*http.Response, error) {
					return nil, errors.New("transient dial error")
				},
			},
			{
				name: "transient_body_read_error_still_retries_until_drained",
				fail: func() (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       &testbenchErrReadCloser{err: errors.New("transient body read error")},
					}, nil
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var scrapeHits atomic.Int32
				client := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						if scrapeHits.Add(1) <= 2 {
							return tc.fail()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(drainedMetricsBody)),
						}, nil
					}),
				}

				doneCh := make(chan struct{})
				var waitErr error
				var diag diagredact.DiagSource

				sample, _, err := drainCollectorPipelineWithOptions(
					context.Background(), client, "127.0.0.1:8888",
					"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
					doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
				)
				if err != nil {
					t.Fatalf("drain(%s) unexpected error: %v", tc.name, err)
				}
				if sample.Telemetry.AcknowledgedRows != 10 {
					t.Fatalf("acknowledged rows = %d, want 10", sample.Telemetry.AcknowledgedRows)
				}
				if got := scrapeHits.Load(); got < 4 {
					t.Fatalf("%s scrape hits = %d, want >= 4", tc.name, got)
				}
			})
		}

		partialBaseline := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 10,
				RejectedRows:     2,
				QuarantinedRows:  5,
			},
			Sent:          12,
			HasSentMetric: true,
			SendFailed:    1,
		}
		const partialProgressMetricsBody = "otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 22\n" +
			"otelcol_exporter_bigquery_rejected_rows{signal=\"logs\",reason=\"row_error\"} 5\n" +
			"otelcol_exporter_bigquery_quarantined_rows{signal=\"logs\"} 12\n" +
			"otelcol_exporter_send_failed_log_records{exporter=\"bigquery\"} 3\n" +
			"otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 27\n" +
			"otelcol_exporter_queue_size{exporter=\"bigquery\"} 4\n" +
			"otelcol_exporter_bigquery_inflight_requests{signal=\"logs\"} 2\n"
		const wantPartialCounters = "(submitted=25, accounted=17, acked=12, rejected=3, quarantined=7, send_failed=2, queue_size=4, inflight=2)"

		t.Run("preserves_partial_progress_counters_on_refused_redirect", func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scrapeHits.Add(1) == 1 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(partialProgressMetricsBody))
					return
				}
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			sample, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", partialBaseline, 25, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			if err == nil ||
				!isNonRetryableScrapeError(err) ||
				!strings.Contains(err.Error(), wantPartialCounters) ||
				!strings.Contains(err.Error(), "unexpected status 307") {
				t.Fatalf("drain(partial->307) error = %v, want non-retryable %q and status 307", err, wantPartialCounters)
			}
			if sample.Telemetry.AcknowledgedRows != 22 || sample.QueueSize != 4 || sample.InflightRequests != 2 {
				t.Fatalf("drain(partial->307) sample = (acked=%d, queue=%d, inflight=%d), want (22, 4, 2)",
					sample.Telemetry.AcknowledgedRows, sample.QueueSize, sample.InflightRequests)
			}
			if got := scrapeHits.Load(); got != 2 {
				t.Fatalf("drain(partial->307) hits = %d, want 2 (1 valid + 1 fast-fail)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("drain(partial->307) redirect target hits = %d, want 0", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("drain(partial->307) took %v, want fast fail < 1s", elapsed)
			}
		})

		t.Run("preserves_partial_progress_counters_on_oversized_response", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(1024)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if scrapeHits.Add(1) == 1 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(partialProgressMetricsBody))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			sample, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", partialBaseline, 25, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			if err == nil ||
				!isNonRetryableScrapeError(err) ||
				!strings.Contains(err.Error(), wantPartialCounters) ||
				!strings.Contains(err.Error(), "exceeds maximum size of 1024 bytes") {
				t.Fatalf("drain(partial->oversized) error = %v, want non-retryable %q and oversized", err, wantPartialCounters)
			}
			if sample.Telemetry.AcknowledgedRows != 22 || sample.QueueSize != 4 || sample.InflightRequests != 2 {
				t.Fatalf("drain(partial->oversized) sample = (acked=%d, queue=%d, inflight=%d), want (22, 4, 2)",
					sample.Telemetry.AcknowledgedRows, sample.QueueSize, sample.InflightRequests)
			}
			if got := scrapeHits.Load(); got != 2 {
				t.Fatalf("drain(partial->oversized) hits = %d, want 2 (1 valid + 1 fast-fail)", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("drain(partial->oversized) took %v, want fast fail < 1s", elapsed)
			}
		})

		t.Run("malformed_redirect_location_fails_fast_without_leaking_credentials", func(t *testing.T) {
			const (
				locUser   = "loc-secret-user"
				locPass   = "loc-secret-pass"
				locSecret = "loc-secret-token-4455"
				badLoc    = "https://" + locUser + ":" + locPass + "@evil.example:badport/" + locSecret
			)
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.Header().Set("Location", badLoc)
				w.WriteHeader(http.StatusFound)
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			_, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			if err == nil ||
				!isNonRetryableScrapeError(err) ||
				!strings.Contains(err.Error(), "non-retryable") ||
				!strings.Contains(err.Error(), "refused redirect with invalid Location header") {
				t.Fatalf("drain(malformed Location) error = %v, want non-retryable invalid Location header", err)
			}
			var uerr *url.Error
			if errors.As(err, &uerr) {
				t.Fatalf("drain(malformed Location) = %v, must strip *url.Error", err)
			}
			for _, forbidden := range []string{locUser, locPass, locSecret, "evil.example", "https://"} {
				if strings.Contains(err.Error(), forbidden) {
					t.Fatalf("drain(malformed Location) leaked %q: %v", forbidden, err)
				}
			}
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("drain(malformed Location) scrape hits = %d, want 1 (must fail fast)", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("drain(malformed Location) took %v, want fast fail < 1s", elapsed)
			}

			// Invalid metrics URL build errors also strip *url.Error and omit the raw address.
			_, parseErr := scrapeCollectorMetrics(context.Background(), client, "secret-metrics-host\x7f:8888", "logs", "bigquery")
			if parseErr == nil || !strings.Contains(parseErr.Error(), "parse: invalid metrics URL") {
				t.Fatalf("scrapeCollectorMetrics(invalid URL) = %v, want 'parse: invalid metrics URL'", parseErr)
			}
			var parseURLErr *url.Error
			if errors.As(parseErr, &parseURLErr) || strings.Contains(parseErr.Error(), "secret-metrics-host") {
				t.Fatalf("scrapeCollectorMetrics(invalid URL) = %v, must strip *url.Error and host", parseErr)
			}
		})

		t.Run("drain_timeout_does_not_wrap_internal_scrape_deadline_exceeded", func(t *testing.T) {
			deadlineClient := &http.Client{
				Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, context.DeadlineExceeded
				}),
			}
			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			_, _, err := drainCollectorPipelineWithOptions(
				context.Background(), deadlineClient, "127.0.0.1:8888",
				"logs", "bigquery", collectorMetricsSample{}, 10, 10*time.Millisecond,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			if err == nil {
				t.Fatal("drain(internal scrape deadline) = nil, want timeout error")
			}
			if !strings.Contains(err.Error(), "timed out after 10ms") ||
				!strings.Contains(err.Error(), "last_scrape_err=") ||
				!strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
				t.Fatalf("drain(internal scrape deadline) = %v, want drain timeout with last_scrape_err text", err)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("drain(internal scrape deadline) = %v, must not wrap context.DeadlineExceeded when caller ctx is live", err)
			}
		})
	})

	t.Run("scrapeCollectorMetricsWithRetry_respects_retryability", func(t *testing.T) {
		var redirectHits atomic.Int32
		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectHits.Add(1)
			http.Redirect(w, r, "http://127.0.0.1/other", http.StatusFound)
		}))
		t.Cleanup(redirectSrv.Close)

		client, transport := newCollectorMetricsHTTPClient()
		t.Cleanup(transport.CloseIdleConnections)

		_, err := scrapeCollectorMetricsWithRetry(
			context.Background(), client, redirectSrv.Listener.Addr().String(), "logs", "bigquery", 3,
		)
		if err == nil || !strings.Contains(err.Error(), "unexpected status 302") {
			t.Fatalf("scrapeCollectorMetricsWithRetry(302) error = %v, want unexpected status 302", err)
		}
		if got := redirectHits.Load(); got != 1 {
			t.Fatalf("scrapeCollectorMetricsWithRetry(302) hits = %d, want 1", got)
		}

		var transientHits atomic.Int32
		transientSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if transientHits.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 7\n"))
		}))
		t.Cleanup(transientSrv.Close)

		sample, err := scrapeCollectorMetricsWithRetry(
			context.Background(), client, transientSrv.Listener.Addr().String(), "logs", "bigquery", 3,
		)
		if err != nil {
			t.Fatalf("scrapeCollectorMetricsWithRetry(503->200) unexpected error: %v", err)
		}
		if sample.Sent != 7 || transientHits.Load() != 2 {
			t.Fatalf("sample.Sent=%d hits=%d, want 7 and 2", sample.Sent, transientHits.Load())
		}

		for _, tc := range []struct {
			name string
			fail func() (*http.Response, error)
		}{
			{
				name: "transport_error_retries_and_succeeds",
				fail: func() (*http.Response, error) {
					return nil, errors.New("transient dial error")
				},
			},
			{
				name: "body_read_error_retries_and_succeeds",
				fail: func() (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       &testbenchErrReadCloser{err: errors.New("transient body read error")},
					}, nil
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				rtClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						if hits.Add(1) == 1 {
							return tc.fail()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 7\n")),
						}, nil
					}),
				}
				sample, err := scrapeCollectorMetricsWithRetry(
					context.Background(), rtClient, "127.0.0.1:8888", "logs", "bigquery", 3,
				)
				if err != nil {
					t.Fatalf("scrapeCollectorMetricsWithRetry(%s) unexpected error: %v", tc.name, err)
				}
				if sample.Sent != 7 || hits.Load() != 2 {
					t.Fatalf("%s: sample.Sent=%d hits=%d, want 7 and 2", tc.name, sample.Sent, hits.Load())
				}
			})
		}

		t.Run("status_classification_bounds", func(t *testing.T) {
			for _, tc := range []struct {
				status           int
				wantNonRetryable bool
			}{
				{status: http.StatusMultipleChoices, wantNonRetryable: true},
				{status: http.StatusMovedPermanently, wantNonRetryable: true},
				{status: http.StatusSeeOther, wantNonRetryable: true},
				{status: http.StatusPermanentRedirect, wantNonRetryable: true},
				{status: http.StatusBadRequest, wantNonRetryable: false},
				{status: http.StatusNotFound, wantNonRetryable: false},
				{status: http.StatusTooManyRequests, wantNonRetryable: false},
				{status: http.StatusInternalServerError, wantNonRetryable: false},
			} {
				statusClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: tc.status,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					}),
				}
				_, err := scrapeCollectorMetrics(context.Background(), statusClient, "127.0.0.1:8888", "logs", "bigquery")
				if err == nil {
					t.Fatalf("scrapeCollectorMetrics(%d) error = nil, want status error", tc.status)
				}
				if got := isNonRetryableScrapeError(err); got != tc.wantNonRetryable {
					t.Fatalf("isNonRetryableScrapeError(%d) = %v, want %v", tc.status, got, tc.wantNonRetryable)
				}
			}
		})
	})

	t.Run("runWarmRebaseline_fails_fast_on_non_retryable_scrape_errors", func(t *testing.T) {
		newWarmTestHandle := func(t *testing.T, readFDs func(int) (int, bool)) (*collectorRuntimeHandle, chan struct{}) {
			t.Helper()
			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)
			doneCh := make(chan struct{})
			h := &collectorRuntimeHandle{
				procCtx:            t.Context(),
				metricsHTTP:        client,
				signal:             "logs",
				exporterID:         "bigquery",
				generation:         1,
				pendingWarmGen:     1,
				fdBefore:           20,
				fdBeforeOK:         true,
				goroutinesBefore:   40,
				goroutinesBeforeOK: true,
				trafficCh:          make(chan struct{}, 1),
				readFDs:            readFDs,
			}
			return h, doneCh
		}

		launchWarm := func(t *testing.T, h *collectorRuntimeHandle, metricsAddr string, doneCh <-chan struct{}, waitCfg collectorBatchWaitConfig) {
			t.Helper()
			warmCtx, warmCancel := context.WithTimeout(t.Context(), 3*time.Second)
			stopIdleCh := make(chan struct{})
			h.warmCancel = warmCancel
			h.stopIdleCh = stopIdleCh
			h.warmWg.Add(1)
			t.Cleanup(func() {
				warmCancel()
				h.warmWg.Wait()
			})
			go h.runWarmRebaseline(
				warmCtx, warmCancel, stopIdleCh, 1, 12345, metricsAddr, doneCh,
				0, waitCfg, h.readFDs,
			)
		}

		assertBaselineUnavailable := func(t *testing.T, h *collectorRuntimeHandle) {
			t.Helper()
			h.mu.RLock()
			defer h.mu.RUnlock()
			if h.fdBeforeOK || !h.fdUnavailable || h.goroutinesBeforeOK || !h.goroutinesUnavailable || h.pendingWarmGen != 0 {
				t.Fatalf(
					"warm baseline state = (fdOK=%v fdUnavail=%v gOK=%v gUnavail=%v pending=%d), want (false, true, false, true, 0)",
					h.fdBeforeOK, h.fdUnavailable, h.goroutinesBeforeOK, h.goroutinesUnavailable, h.pendingWarmGen,
				)
			}
		}

		const quiescedActiveMetricsBody = "otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n" +
			"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n" +
			"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n" +
			"go_goroutines 55\n"

		t.Run("step3_refused_redirect_aborts_immediately", func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scrapeHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 28, true })
			h.postRestartBatches.Store(1)

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step3 redirect scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("step3 redirect target hits = %d, want 0", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step3 redirect warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step3_oversized_response_aborts_immediately", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(256)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 28, true })
			h.postRestartBatches.Store(1)

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step3 oversized scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step3 oversized warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step3_transient_503_still_retries_and_updates_baseline", func(t *testing.T) {
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if scrapeHits.Add(1) <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, quiescedActiveMetricsBody)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 28, true })
			h.postRestartBatches.Store(1)

			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()

			h.mu.RLock()
			gotFD, fdOK, fdUnavail := h.fdBefore, h.fdBeforeOK, h.fdUnavailable
			gotG, gOK, gUnavail := h.goroutinesBefore, h.goroutinesBeforeOK, h.goroutinesUnavailable
			h.mu.RUnlock()
			if gotFD != 28 || !fdOK || fdUnavail || gotG != 55 || !gOK || gUnavail {
				t.Fatalf("step3 transient 503 baseline = (fd=%d ok=%v unavail=%v g=%d ok=%v unavail=%v), want (28, true, false, 55, true, false)",
					gotFD, fdOK, fdUnavail, gotG, gOK, gUnavail)
			}
			if got := scrapeHits.Load(); got != 3 {
				t.Fatalf("step3 transient 503 scrape hits = %d, want 3", got)
			}
		})

		t.Run("step1_poll_refused_redirect_aborts_immediately", func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scrapeHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })
			// postRestartBatches stays 0 so runWarmRebaseline enters Step 1 poll loop.

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step1 redirect scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("step1 redirect target hits = %d, want 0", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step1 redirect warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step1_poll_oversized_response_aborts_immediately", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(256)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step1 oversized scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step1 oversized warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step1_poll_transient_503_recovers_on_subsequent_poll", func(t *testing.T) {
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if scrapeHits.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, quiescedActiveMetricsBody)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()

			h.mu.RLock()
			gotFD, fdOK, fdUnavail := h.fdBefore, h.fdBeforeOK, h.fdUnavailable
			gotG, gOK, gUnavail := h.goroutinesBefore, h.goroutinesBeforeOK, h.goroutinesUnavailable
			h.mu.RUnlock()
			if gotFD != 31 || !fdOK || fdUnavail || gotG != 55 || !gOK || gUnavail {
				t.Fatalf("step1 transient 503 baseline = (fd=%d ok=%v unavail=%v g=%d ok=%v unavail=%v), want (31, true, false, 55, true, false)",
					gotFD, fdOK, fdUnavail, gotG, gOK, gUnavail)
			}
			if got := scrapeHits.Load(); got < 3 {
				t.Fatalf("step1 transient 503 scrape hits = %d, want >= 3 (1x 503 + Step 1 active + Step 3 quiesced)", got)
			}
		})

		t.Run("step1_poll_canceled_during_non_retryable_scrape_preserves_baseline", func(t *testing.T) {
			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })
			warmCtx, warmCancel := context.WithTimeout(t.Context(), 3*time.Second)
			stopIdleCh := make(chan struct{})
			h.warmCancel = warmCancel
			h.stopIdleCh = stopIdleCh

			var scrapeHits atomic.Int32
			h.metricsHTTP = &http.Client{
				CheckRedirect: refuseCollectorRedirects,
				Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
					scrapeHits.Add(1)
					warmCancel()
					return &http.Response{
						StatusCode: http.StatusTemporaryRedirect,
						Header:     http.Header{"Location": []string{"http://127.0.0.1/other"}},
						Body:       io.NopCloser(strings.NewReader("")),
					}, nil
				}),
			}

			h.warmWg.Add(1)
			t.Cleanup(func() {
				warmCancel()
				h.warmWg.Wait()
			})
			go h.runWarmRebaseline(
				warmCtx, warmCancel, stopIdleCh, 1, 12345, "127.0.0.1:8888", doneCh,
				0, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond}, h.readFDs,
			)
			h.warmWg.Wait()

			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step1 canceled non-retryable scrape hits = %d, want 1", got)
			}
			h.mu.RLock()
			fdBefore, fdOK, fdUnavail := h.fdBefore, h.fdBeforeOK, h.fdUnavailable
			gBefore, gOK, gUnavail := h.goroutinesBefore, h.goroutinesBeforeOK, h.goroutinesUnavailable
			pending := h.pendingWarmGen
			h.mu.RUnlock()
			if fdBefore != 20 || !fdOK || fdUnavail || gBefore != 40 || !gOK || gUnavail || pending != 0 {
				t.Fatalf(
					"baseline state after canceled non-retryable scrape = (fd=%d ok=%v unavail=%v g=%d ok=%v unavail=%v pending=%d), want preserved (20, true, false, 40, true, false, 0)",
					fdBefore, fdOK, fdUnavail, gBefore, gOK, gUnavail, pending,
				)
			}
		})
	})
}
