// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"google.golang.org/api/option"
)

type staticCustomBearerTokenProvider string

func (p staticCustomBearerTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{Value: string(p)}, nil
}

type fakeCustomRoundTripper struct {
	called bool
}

func (f *fakeCustomRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	f.called = true
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("fake-ok")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

func waitForBackfillSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, msg string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatal(msg)
	}
}

func captureCustomImpersonationBaseTransport(t *testing.T) **http.Transport {
	t.Helper()
	var captured *http.Transport
	prev := newCustomImpersonationTransport
	newCustomImpersonationTransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
		if tr, ok := base.(*http.Transport); ok {
			captured = tr
		}
		return prev(ctx, base, opts...)
	}
	t.Cleanup(func() { newCustomImpersonationTransport = prev })
	return &captured
}

func cloneDefaultBackfillTransportForTest(t *testing.T, mutate func(*http.Transport)) *http.Transport {
	t.Helper()
	orig := http.DefaultTransport
	origTr, ok := orig.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport = %T, want *http.Transport", orig)
	}
	customDefault := origTr.Clone()
	if mutate != nil {
		mutate(customDefault)
	}
	http.DefaultTransport = customDefault
	t.Cleanup(func() { http.DefaultTransport = orig })
	return customDefault
}

func TestNewCustomImpersonationHTTPClientTLSFloorAndImmutability(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("default transport enforces TLS 1.2 and bounded timeouts without mutating DefaultTransport", func(t *testing.T) {
		customDefault := cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = nil
			tr.ResponseHeaderTimeout = 0
		})
		captured := captureCustomImpersonationBaseTransport(t)

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		if client.Timeout != 60*time.Second {
			t.Errorf("client.Timeout = %v, want 60s", client.Timeout)
		}
		tr := *captured
		if tr == nil {
			t.Fatal("base transport was not passed to htransport.NewTransport")
		}
		if tr == customDefault {
			t.Fatal("base transport aliases http.DefaultTransport")
		}
		if tr.TLSClientConfig == nil {
			t.Fatal("base TLSClientConfig = nil, want non-nil with MinVersion TLS 1.2")
		}
		if tr.TLSClientConfig == customDefault.TLSClientConfig {
			t.Fatal("base TLSClientConfig aliases http.DefaultTransport.TLSClientConfig")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("TLSClientConfig.MinVersion = %#x, want %#x (TLS 1.2)", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		if tr.ResponseHeaderTimeout != 30*time.Second {
			t.Errorf("ResponseHeaderTimeout = %v, want 30s", tr.ResponseHeaderTimeout)
		}
		// Transport.Clone may populate NextProtos on ForceAttemptHTTP2 transports,
		// so verify our hardening never wrote MinVersion onto DefaultTransport.
		if customDefault.TLSClientConfig != nil && customDefault.TLSClientConfig.MinVersion != 0 {
			t.Errorf("http.DefaultTransport.TLSClientConfig.MinVersion mutated to %#x", customDefault.TLSClientConfig.MinVersion)
		}
		if customDefault.ResponseHeaderTimeout != 0 {
			t.Errorf("http.DefaultTransport.ResponseHeaderTimeout mutated to %v", customDefault.ResponseHeaderTimeout)
		}
	})

	t.Run("nil TLSClientConfig without ForceAttemptHTTP2 allocates TLS 1.2 config without mutating DefaultTransport", func(t *testing.T) {
		customDefault := cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.ForceAttemptHTTP2 = false
			tr.TLSClientConfig = nil
			tr.ResponseHeaderTimeout = 0
		})
		captured := captureCustomImpersonationBaseTransport(t)

		_, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		tr := *captured
		if tr == nil || tr.TLSClientConfig == nil {
			t.Fatal("expected non-nil cloned transport and TLSClientConfig")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("TLSClientConfig.MinVersion = %#x, want %#x (TLS 1.2)", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		if customDefault.TLSClientConfig != nil {
			t.Errorf("http.DefaultTransport.TLSClientConfig mutated to %+v", customDefault.TLSClientConfig)
		}
	})

	t.Run("clamps TLS 1.0 MinVersion up to TLS 1.2 without mutating caller TLSClientConfig", func(t *testing.T) {
		origTLS := &tls.Config{
			MinVersion: tls.VersionTLS10,
			ServerName: "custom-iam.example",
		}
		customDefault := cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = origTLS
			tr.ResponseHeaderTimeout = 0
		})
		captured := captureCustomImpersonationBaseTransport(t)

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()
		if client.Timeout != customImpersonationClientTimeout {
			t.Errorf("client.Timeout = %v, want %v", client.Timeout, customImpersonationClientTimeout)
		}

		tr := *captured
		if tr == nil || tr.TLSClientConfig == nil {
			t.Fatal("expected non-nil cloned transport and TLSClientConfig")
		}
		if tr.TLSClientConfig == origTLS || tr.TLSClientConfig == customDefault.TLSClientConfig {
			t.Fatal("base TLSClientConfig aliases caller TLSClientConfig")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("TLSClientConfig.MinVersion = %#x, want %#x (TLS 1.2)", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		if tr.TLSClientConfig.ServerName != "custom-iam.example" {
			t.Errorf("TLSClientConfig.ServerName = %q, want %q", tr.TLSClientConfig.ServerName, "custom-iam.example")
		}
		if origTLS.MinVersion != tls.VersionTLS10 {
			t.Errorf("caller TLSClientConfig.MinVersion mutated to %#x, want %#x", origTLS.MinVersion, tls.VersionTLS10)
		}
	})

	t.Run("preserves TLS 1.3 MinVersion and tighter ResponseHeaderTimeout", func(t *testing.T) {
		origTLS := &tls.Config{MinVersion: tls.VersionTLS13}
		cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = origTLS
			tr.ResponseHeaderTimeout = 10 * time.Second
		})
		captured := captureCustomImpersonationBaseTransport(t)

		_, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		tr := *captured
		if tr == nil || tr.TLSClientConfig == nil {
			t.Fatal("expected non-nil cloned transport and TLSClientConfig")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Errorf("TLSClientConfig.MinVersion = %#x, want %#x (TLS 1.3 preserved)", tr.TLSClientConfig.MinVersion, tls.VersionTLS13)
		}
		if tr.ResponseHeaderTimeout != 10*time.Second {
			t.Errorf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, 10*time.Second)
		}
	})

	t.Run("customImpersonationTransport returning *http.Transport is cloned and hardened without mutating caller", func(t *testing.T) {
		callerTLS := &tls.Config{MinVersion: tls.VersionTLS10}
		callerTr := &http.Transport{TLSClientConfig: callerTLS}
		prevHook := customImpersonationTransport
		customImpersonationTransport = func() http.RoundTripper { return callerTr }
		t.Cleanup(func() { customImpersonationTransport = prevHook })
		captured := captureCustomImpersonationBaseTransport(t)

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		if client.Timeout != customImpersonationClientTimeout {
			t.Errorf("client.Timeout = %v, want %v", client.Timeout, customImpersonationClientTimeout)
		}
		tr := *captured
		if tr == nil || tr == callerTr {
			t.Fatal("expected cloned *http.Transport distinct from caller transport")
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig == callerTLS {
			t.Fatal("expected cloned TLSClientConfig distinct from caller config")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("TLSClientConfig.MinVersion = %#x, want %#x", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		if tr.ResponseHeaderTimeout != customImpersonationResponseHeaderTimeout {
			t.Errorf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, customImpersonationResponseHeaderTimeout)
		}
		if callerTLS.MinVersion != tls.VersionTLS10 {
			t.Errorf("caller TLSClientConfig.MinVersion mutated to %#x", callerTLS.MinVersion)
		}
		if callerTr.ResponseHeaderTimeout != 0 {
			t.Errorf("caller ResponseHeaderTimeout mutated to %v", callerTr.ResponseHeaderTimeout)
		}
	})

	t.Run("customImpersonationTransport returning fake RoundTripper keeps hook working with bounded client timeout", func(t *testing.T) {
		fake := &fakeCustomRoundTripper{}
		prevHook := customImpersonationTransport
		customImpersonationTransport = func() http.RoundTripper { return fake }
		t.Cleanup(func() { customImpersonationTransport = prevHook })

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		if client.Timeout != customImpersonationClientTimeout {
			t.Errorf("client.Timeout = %v, want %v", client.Timeout, customImpersonationClientTimeout)
		}
		resp, err := client.Get("https://iamcredentials.example/v1/projects/-/serviceAccounts/test:generateAccessToken")
		if err != nil {
			t.Fatalf("client.Get() error = %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !fake.called || string(body) != "fake-ok" {
			t.Fatalf("fake called=%v body=%q, want called=true body=%q", fake.called, string(body), "fake-ok")
		}
	})

	t.Run("customImpersonationTransport returning nil falls back to hardened DefaultTransport", func(t *testing.T) {
		customDefault := cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = nil
			tr.ResponseHeaderTimeout = 0
		})
		prevHook := customImpersonationTransport
		customImpersonationTransport = func() http.RoundTripper { return nil }
		t.Cleanup(func() { customImpersonationTransport = prevHook })
		captured := captureCustomImpersonationBaseTransport(t)

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		if client.Timeout != customImpersonationClientTimeout {
			t.Errorf("client.Timeout = %v, want %v", client.Timeout, customImpersonationClientTimeout)
		}
		tr := *captured
		if tr == nil || tr == customDefault {
			t.Fatal("expected cloned *http.Transport distinct from http.DefaultTransport")
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.2", tr.TLSClientConfig)
		}
		if tr.ResponseHeaderTimeout != customImpersonationResponseHeaderTimeout {
			t.Errorf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, customImpersonationResponseHeaderTimeout)
		}
	})

	t.Run("hardenCustomImpersonationTransport does not mutate caller TLSClientConfig in place", func(t *testing.T) {
		origTLS := &tls.Config{MinVersion: tls.VersionTLS10}
		tr := &http.Transport{TLSClientConfig: origTLS}
		hardenCustomImpersonationTransport(tr, 0)

		if tr.TLSClientConfig == origTLS {
			t.Fatal("hardenCustomImpersonationTransport mutated TLSClientConfig in place instead of cloning")
		}
		if origTLS.MinVersion != tls.VersionTLS10 {
			t.Errorf("caller TLSClientConfig.MinVersion = %#x, want %#x", origTLS.MinVersion, tls.VersionTLS10)
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("hardened MinVersion = %#x, want %#x", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		if tr.ResponseHeaderTimeout != 30*time.Second {
			t.Errorf("ResponseHeaderTimeout = %v, want 30s", tr.ResponseHeaderTimeout)
		}
	})
}

func TestNewCustomImpersonationHTTPClientRefusesRedirects(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	for _, tc := range []struct {
		name       string
		method     string
		statusCode int
	}{
		{name: "refuses 307 temporary redirect on POST", method: http.MethodPost, statusCode: http.StatusTemporaryRedirect},
		{name: "refuses 302 found redirect on GET", method: http.MethodGet, statusCode: http.StatusFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				targetHits atomic.Int32
				authMu     sync.Mutex
				targetAuth string
			)
			targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				authMu.Lock()
				targetAuth = r.Header.Get("Authorization")
				authMu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "redirected")
			}))
			defer targetSrv.Close()

			var firstHopAuth atomic.Value
			redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				firstHopAuth.Store(r.Header.Get("Authorization"))
				http.Redirect(w, r, targetSrv.URL+"/steal", tc.statusCode)
			}))
			defer redirectSrv.Close()

			roots := x509.NewCertPool()
			roots.AddCert(redirectSrv.Certificate())
			roots.AddCert(targetSrv.Certificate())
			cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
				tr.TLSClientConfig = &tls.Config{
					RootCAs:    roots,
					MinVersion: tls.VersionTLS12,
				}
			})

			creds := auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: staticCustomBearerTokenProvider("secret-source-bearer"),
			})
			client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithAuthCredentials(creds))
			if err != nil {
				t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
			}
			defer closeFn()

			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader(`{"scope":["https://www.googleapis.com/auth/cloud-platform"]}`)
			}
			req, err := http.NewRequestWithContext(context.Background(), tc.method, redirectSrv.URL+"/v1/projects/-/serviceAccounts/test:generateAccessToken", body)
			if err != nil {
				t.Fatalf("http.NewRequestWithContext() error = %v", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("client.Do() error = %v, want %d response without following redirect", err, tc.statusCode)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != tc.statusCode {
				t.Errorf("resp.StatusCode = %d, want %d", resp.StatusCode, tc.statusCode)
			}
			if gotLoc, wantLoc := resp.Header.Get("Location"), targetSrv.URL+"/steal"; gotLoc != wantLoc {
				t.Errorf("Location header = %q, want %q", gotLoc, wantLoc)
			}
			if gotAuth, _ := firstHopAuth.Load().(string); gotAuth != "Bearer secret-source-bearer" {
				t.Errorf("first-hop Authorization = %q, want source bearer token", gotAuth)
			}
			if hits := targetHits.Load(); hits != 0 {
				authMu.Lock()
				leaked := targetAuth
				authMu.Unlock()
				t.Fatalf("redirect target received %d request(s) (Authorization=%q), want 0", hits, leaked)
			}
		})
	}
}

func TestNewCustomImpersonationHTTPClientTLSHandshakeAndTimeouts(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	newTLSServer := func(t *testing.T, minVer, maxVer uint16) *httptest.Server {
		t.Helper()
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		srv.TLS = &tls.Config{
			MinVersion: minVer,
			MaxVersion: maxVer,
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("rejects TLS 1.1 server even when DefaultTransport allows TLS 1.0", func(t *testing.T) {
		srv := newTLSServer(t, tls.VersionTLS10, tls.VersionTLS11)
		srvTr := srv.Client().Transport.(*http.Transport)
		cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    srvTr.TLSClientConfig.RootCAs,
				MinVersion: tls.VersionTLS10,
			}
		})

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		resp, err := client.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("GET to TLS 1.1-only server succeeded, want TLS version rejection")
		}
	})

	t.Run("accepts TLS 1.2 server under default floor", func(t *testing.T) {
		srv := newTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
		srvTr := srv.Client().Transport.(*http.Transport)
		cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs: srvTr.TLSClientConfig.RootCAs,
			}
		})

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("GET to TLS 1.2 server error = %v, want success", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS12 {
			t.Fatalf("negotiated TLS = %+v, want TLS 1.2", resp.TLS)
		}
	})

	t.Run("rejects TLS 1.2 server when DefaultTransport requires TLS 1.3", func(t *testing.T) {
		srv := newTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
		srvTr := srv.Client().Transport.(*http.Transport)
		cloneDefaultBackfillTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    srvTr.TLSClientConfig.RootCAs,
				MinVersion: tls.VersionTLS13,
			}
		})

		client, closeFn, err := newCustomImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		resp, err := client.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("GET to TLS 1.2-only server succeeded with TLS 1.3 floor, want rejection")
		}
	})

	t.Run("stalled response headers fail at ResponseHeaderTimeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
			case <-timer.C:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		client, closeFn, err := newCustomImpersonationHTTPClientWithTimeouts(
			context.Background(),
			120*time.Millisecond,
			5*time.Second,
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClientWithTimeouts() error = %v", err)
		}
		defer closeFn()

		start := time.Now()
		resp, err := client.Get(srv.URL)
		elapsed := time.Since(start)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("GET to stalled-header server succeeded, want ResponseHeaderTimeout error")
		}
		var netErr net.Error
		if !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Errorf("stalled-header request error = %v, want timeout or deadline error", err)
		}
		if strings.Contains(err.Error(), "Client.Timeout") {
			t.Errorf("stalled-header request error = %v, want ResponseHeaderTimeout before Client.Timeout", err)
		}
		if elapsed > time.Second {
			t.Errorf("stalled-header request took %v, want prompt timeout near 120ms", elapsed)
		}
		waitForBackfillSignal(t, handlerDone, 5*time.Second, "server handler did not exit after ResponseHeaderTimeout")
	})

	t.Run("stalled mid-body stream fails at Client.Timeout", func(t *testing.T) {
		handlerDone := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "partial")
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

		client, closeFn, err := newCustomImpersonationHTTPClientWithTimeouts(
			context.Background(),
			5*time.Second,
			120*time.Millisecond,
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newCustomImpersonationHTTPClientWithTimeouts() error = %v", err)
		}
		defer closeFn()

		start := time.Now()
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("client.Get() error = %v, want response headers before mid-body stall", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("resp.StatusCode = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		body, err := io.ReadAll(resp.Body)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("stalled mid-body read succeeded, want Client.Timeout error")
		}
		if string(body) != "partial" {
			t.Errorf("stalled mid-body read returned %q before timeout, want %q", string(body), "partial")
		}
		var netErr net.Error
		if !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Errorf("stalled mid-body read error = %v, want timeout or deadline error", err)
		}
		if elapsed > time.Second {
			t.Errorf("stalled-body request took %v, want prompt timeout near 120ms", elapsed)
		}
		waitForBackfillSignal(t, handlerDone, 5*time.Second, "server handler did not exit after Client.Timeout")
	})
}

type failingCredentialsReader struct {
	err error
}

func (r failingCredentialsReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestReadBoundedCredentialsFileErrorFormatting(t *testing.T) {
	t.Parallel()

	t.Run("wrapCredentialsReadError_helper", func(t *testing.T) {
		t.Parallel()
		const target = "/tmp/adc.json"

		if got := wrapCredentialsReadError(target, nil); got != nil {
			t.Fatalf("wrapCredentialsReadError(nil) = %v, want nil", got)
		}

		same := &fs.PathError{Op: "open", Path: target, Err: fs.ErrPermission}
		gotSame := wrapCredentialsReadError(target, same)
		if gotSame.Error() != "reading credentials file: "+same.Error() {
			t.Fatalf("wrapCredentialsReadError(same) = %q, want %q", gotSame.Error(), "reading credentials file: "+same.Error())
		}
		if strings.Count(gotSame.Error(), target) != 1 {
			t.Fatalf("wrapCredentialsReadError(same) = %q, want path once", gotSame.Error())
		}
		if !errors.Is(gotSame, fs.ErrPermission) {
			t.Fatalf("wrapCredentialsReadError(same) = %v, want fs.ErrPermission", gotSame)
		}
		var samePathErr *fs.PathError
		if !errors.As(gotSame, &samePathErr) || samePathErr.Path != target {
			t.Fatalf("wrapCredentialsReadError(same) PathError = %v, want path %q", samePathErr, target)
		}

		wrappedSame := fmt.Errorf("io layer: %w", same)
		gotWrappedSame := wrapCredentialsReadError(target, wrappedSame)
		if gotWrappedSame.Error() != "reading credentials file: "+wrappedSame.Error() {
			t.Fatalf("wrapCredentialsReadError(wrappedSame) = %q, want %q", gotWrappedSame.Error(), "reading credentials file: "+wrappedSame.Error())
		}
		if strings.Count(gotWrappedSame.Error(), target) != 1 {
			t.Fatalf("wrapCredentialsReadError(wrappedSame) = %q, want path once", gotWrappedSame.Error())
		}
		if !errors.Is(gotWrappedSame, fs.ErrPermission) {
			t.Fatalf("wrapCredentialsReadError(wrappedSame) = %v, want fs.ErrPermission", gotWrappedSame)
		}

		other := &fs.PathError{Op: "open", Path: "/tmp/other.json", Err: fs.ErrNotExist}
		gotOther := wrapCredentialsReadError(target, other)
		wantOther := fmt.Sprintf("reading credentials file %q: %s", target, other.Error())
		if gotOther.Error() != wantOther {
			t.Fatalf("wrapCredentialsReadError(other) = %q, want %q", gotOther.Error(), wantOther)
		}
		if !errors.Is(gotOther, fs.ErrNotExist) {
			t.Fatalf("wrapCredentialsReadError(other) = %v, want fs.ErrNotExist", gotOther)
		}

		wrappedOther := fmt.Errorf("io layer: %w", other)
		gotWrappedOther := wrapCredentialsReadError(target, wrappedOther)
		wantWrappedOther := fmt.Sprintf("reading credentials file %q: %s", target, wrappedOther.Error())
		if gotWrappedOther.Error() != wantWrappedOther {
			t.Fatalf("wrapCredentialsReadError(wrappedOther) = %q, want %q", gotWrappedOther.Error(), wantWrappedOther)
		}
		if !errors.Is(gotWrappedOther, wrappedOther) || !errors.Is(gotWrappedOther, fs.ErrNotExist) {
			t.Fatalf("wrapCredentialsReadError(wrappedOther) = %v, want wrappedOther and fs.ErrNotExist", gotWrappedOther)
		}

		plain := errors.New("short read")
		gotPlain := wrapCredentialsReadError(target, plain)
		wantPlain := fmt.Sprintf("reading credentials file %q: short read", target)
		if gotPlain.Error() != wantPlain {
			t.Fatalf("wrapCredentialsReadError(plain) = %q, want %q", gotPlain.Error(), wantPlain)
		}
		if !errors.Is(gotPlain, plain) {
			t.Fatalf("wrapCredentialsReadError(plain) = %v, want %v", gotPlain, plain)
		}
	})

	t.Run("stat_io_errors", func(t *testing.T) {
		t.Parallel()
		absent := filepath.Join(t.TempDir(), "absent.json")
		_, err := readBoundedCredentialsFile(absent)
		if err == nil {
			t.Fatal("readBoundedCredentialsFile(absent) = nil, want error")
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("readBoundedCredentialsFile(absent) = %v, want fs.ErrNotExist", err)
		}
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != absent {
			t.Fatalf("readBoundedCredentialsFile(absent) PathError = %v, want path %q", pathErr, absent)
		}
		if strings.Count(err.Error(), absent) != 1 {
			t.Fatalf("readBoundedCredentialsFile(absent) = %q, want path once", err.Error())
		}
		if strings.Contains(err.Error(), fmt.Sprintf("reading credentials file %q:", absent)) {
			t.Fatalf("readBoundedCredentialsFile(absent) = %q, must not duplicate path", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading credentials file: ") {
			t.Fatalf("readBoundedCredentialsFile(absent) = %q, want prefix %q", err.Error(), "reading credentials file: ")
		}

		plainErr := errors.New("stat fault")
		_, err = readBoundedCredentialsFileWithHooks(
			absent,
			func(string) (os.FileInfo, error) { return nil, plainErr },
			os.Open,
		)
		if !errors.Is(err, plainErr) {
			t.Fatalf("readBoundedCredentialsFileWithHooks(stat plain) = %v, want %v", err, plainErr)
		}
		wantPlain := fmt.Sprintf("reading credentials file %q: stat fault", absent)
		if err.Error() != wantPlain {
			t.Fatalf("readBoundedCredentialsFileWithHooks(stat plain) = %q, want %q", err.Error(), wantPlain)
		}
	})

	t.Run("open_io_errors", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "open-err.json")
		if err := os.WriteFile(path, []byte(`{"type":"authorized_user"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := readBoundedCredentialsFileWithHooks(
			path,
			os.Stat,
			func(name string) (*os.File, error) {
				return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
			},
		)
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("readBoundedCredentialsFileWithHooks(open PathError) = %v, want fs.ErrPermission", err)
		}
		if strings.Count(err.Error(), path) != 1 {
			t.Fatalf("readBoundedCredentialsFileWithHooks(open PathError) = %q, want path once", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading credentials file: open ") {
			t.Fatalf("readBoundedCredentialsFileWithHooks(open PathError) = %q, want prefix %q", err.Error(), "reading credentials file: open ")
		}

		plainErr := errors.New("open fault")
		_, err = readBoundedCredentialsFileWithHooks(
			path,
			os.Stat,
			func(string) (*os.File, error) { return nil, plainErr },
		)
		if !errors.Is(err, plainErr) {
			t.Fatalf("readBoundedCredentialsFileWithHooks(open plain) = %v, want %v", err, plainErr)
		}
		wantPlain := fmt.Sprintf("reading credentials file %q: open fault", path)
		if err.Error() != wantPlain {
			t.Fatalf("readBoundedCredentialsFileWithHooks(open plain) = %q, want %q", err.Error(), wantPlain)
		}
	})

	t.Run("fstat_io_path_error", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "fstat-err.json")
		if err := os.WriteFile(path, []byte(`{"type":"authorized_user"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := readBoundedCredentialsFileWithHooks(
			path,
			os.Stat,
			func(name string) (*os.File, error) {
				f, openErr := os.Open(name)
				if openErr != nil {
					return nil, openErr
				}
				_ = f.Close()
				return f, nil
			},
		)
		if err == nil {
			t.Fatal("readBoundedCredentialsFileWithHooks(closed f.Stat) = nil, want error")
		}
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != path {
			t.Fatalf("readBoundedCredentialsFileWithHooks(closed f.Stat) = %v, want *fs.PathError with Path %q", err, path)
		}
		if strings.Count(err.Error(), path) != 1 {
			t.Fatalf("readBoundedCredentialsFileWithHooks(closed f.Stat) = %q, want path once", err.Error())
		}
		if strings.Contains(err.Error(), fmt.Sprintf("reading credentials file %q:", path)) {
			t.Fatalf("readBoundedCredentialsFileWithHooks(closed f.Stat) = %q, must not duplicate path", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading credentials file: ") {
			t.Fatalf("readBoundedCredentialsFileWithHooks(closed f.Stat) = %q, want prefix %q", err.Error(), "reading credentials file: ")
		}
	})

	t.Run("read_io_and_content_limit_errors", func(t *testing.T) {
		t.Parallel()
		const path = "/tmp/read-err.json"

		_, err := readBoundedCredentialsReader(
			path,
			failingCredentialsReader{err: &fs.PathError{Op: "read", Path: path, Err: fs.ErrClosed}},
			maxCredentialsFileBytes,
		)
		if !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("readBoundedCredentialsReader(pathErr) = %v, want fs.ErrClosed", err)
		}
		if strings.Count(err.Error(), path) != 1 {
			t.Fatalf("readBoundedCredentialsReader(pathErr) = %q, want path once", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading credentials file: read ") {
			t.Fatalf("readBoundedCredentialsReader(pathErr) = %q, want prefix %q", err.Error(), "reading credentials file: read ")
		}

		plainErr := errors.New("unexpected io fault")
		_, err = readBoundedCredentialsReader(
			path,
			failingCredentialsReader{err: plainErr},
			maxCredentialsFileBytes,
		)
		if !errors.Is(err, plainErr) {
			t.Fatalf("readBoundedCredentialsReader(plainErr) = %v, want %v", err, plainErr)
		}
		wantPlain := fmt.Sprintf("reading credentials file %q: unexpected io fault", path)
		if err.Error() != wantPlain {
			t.Fatalf("readBoundedCredentialsReader(plainErr) = %q, want %q", err.Error(), wantPlain)
		}

		_, err = readBoundedCredentialsReader(path, strings.NewReader("0123456789"), 8)
		wantLimit := fmt.Sprintf("reading credentials file %q: content exceeds maximum size of 8 bytes", path)
		if err == nil || err.Error() != wantLimit {
			t.Fatalf("readBoundedCredentialsReader(oversized) = %v, want %q", err, wantLimit)
		}
	})

	t.Run("happy_path_and_validation_errors", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		validPath := filepath.Join(dir, "valid.json")
		wantData := []byte(`{"type":"authorized_user"}`)
		if err := os.WriteFile(validPath, wantData, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readBoundedCredentialsFile(validPath)
		if err != nil {
			t.Fatalf("readBoundedCredentialsFile(valid) error = %v", err)
		}
		if string(got) != string(wantData) {
			t.Fatalf("readBoundedCredentialsFile(valid) = %q, want %q", string(got), string(wantData))
		}

		_, err = readBoundedCredentialsFile(dir)
		wantDirErr := fmt.Sprintf("reading credentials file %q: not a regular file", dir)
		if err == nil || err.Error() != wantDirErr {
			t.Fatalf("readBoundedCredentialsFile(dir) = %v, want %q", err, wantDirErr)
		}

		bigPath := filepath.Join(dir, "big.json")
		f, err := os.Create(bigPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(maxCredentialsFileBytes + 1); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		_, err = readBoundedCredentialsFile(bigPath)
		wantBigErr := fmt.Sprintf(
			"reading credentials file %q: file size %d exceeds maximum size of %d bytes",
			bigPath, maxCredentialsFileBytes+1, maxCredentialsFileBytes,
		)
		if err == nil || err.Error() != wantBigErr {
			t.Fatalf("readBoundedCredentialsFile(big) = %v, want %q", err, wantBigErr)
		}
	})
}
