// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package cliauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"google.golang.org/api/option"
)

type staticBearerTokenProvider string

func (p staticBearerTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{Value: string(p)}, nil
}

func waitForSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, msg string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatal(msg)
	}
}

func captureImpersonationBaseTransport(t *testing.T) **http.Transport {
	t.Helper()
	var captured *http.Transport
	prev := newImpersonationTransport
	newImpersonationTransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
		tr, ok := base.(*http.Transport)
		if !ok {
			t.Errorf("base RoundTripper = %T, want *http.Transport", base)
		} else {
			captured = tr
		}
		return prev(ctx, base, opts...)
	}
	t.Cleanup(func() { newImpersonationTransport = prev })
	return &captured
}

func cloneDefaultTransportForTest(t *testing.T, mutate func(*http.Transport)) *http.Transport {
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

func TestNewImpersonationHTTPClientTLSFloorAndImmutability(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("default transport enforces TLS 1.2 and bounded timeouts without mutating DefaultTransport", func(t *testing.T) {
		customDefault := cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = nil
			tr.ResponseHeaderTimeout = 0
		})
		captured := captureImpersonationBaseTransport(t)

		client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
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
			t.Errorf("http.DefaultTransport.TLSClientConfig.MinVersion was mutated to %#x", customDefault.TLSClientConfig.MinVersion)
		}
		if customDefault.ResponseHeaderTimeout != 0 {
			t.Errorf("http.DefaultTransport.ResponseHeaderTimeout was mutated to %v", customDefault.ResponseHeaderTimeout)
		}
	})

	t.Run("nil TLSClientConfig without ForceAttemptHTTP2 allocates TLS 1.2 config without mutating DefaultTransport", func(t *testing.T) {
		customDefault := cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.ForceAttemptHTTP2 = false
			tr.TLSClientConfig = nil
			tr.ResponseHeaderTimeout = 0
		})
		captured := captureImpersonationBaseTransport(t)

		_, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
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
			t.Errorf("http.DefaultTransport.TLSClientConfig was mutated to %+v", customDefault.TLSClientConfig)
		}
	})

	t.Run("clamps TLS 1.0 MinVersion up to TLS 1.2 without mutating caller TLSClientConfig", func(t *testing.T) {
		origTLS := &tls.Config{
			MinVersion: tls.VersionTLS10,
			ServerName: "iamcredentials.example",
		}
		customDefault := cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = origTLS
			tr.ResponseHeaderTimeout = 0
		})
		captured := captureImpersonationBaseTransport(t)

		client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()
		if client.Timeout != impersonationClientTimeout {
			t.Errorf("client.Timeout = %v, want %v", client.Timeout, impersonationClientTimeout)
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
		if tr.TLSClientConfig.ServerName != "iamcredentials.example" {
			t.Errorf("TLSClientConfig.ServerName = %q, want %q", tr.TLSClientConfig.ServerName, "iamcredentials.example")
		}
		if origTLS.MinVersion != tls.VersionTLS10 {
			t.Errorf("caller TLSClientConfig.MinVersion was mutated to %#x, want %#x", origTLS.MinVersion, tls.VersionTLS10)
		}
	})

	t.Run("preserves TLS 1.3 MinVersion and tighter ResponseHeaderTimeout", func(t *testing.T) {
		origTLS := &tls.Config{MinVersion: tls.VersionTLS13}
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = origTLS
			tr.ResponseHeaderTimeout = 10 * time.Second
		})
		captured := captureImpersonationBaseTransport(t)

		_, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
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
			t.Errorf("ResponseHeaderTimeout = %v, want %v (existing positive timeout preserved)", tr.ResponseHeaderTimeout, 10*time.Second)
		}
		if origTLS.MinVersion != tls.VersionTLS13 {
			t.Errorf("caller TLSClientConfig.MinVersion mutated to %#x", origTLS.MinVersion)
		}
	})

	t.Run("hardenImpersonationTransport does not mutate caller TLSClientConfig in place", func(t *testing.T) {
		origTLS := &tls.Config{MinVersion: tls.VersionTLS10}
		tr := &http.Transport{TLSClientConfig: origTLS}
		hardenImpersonationTransport(tr, 0)

		if tr.TLSClientConfig == origTLS {
			t.Fatal("hardenImpersonationTransport mutated TLSClientConfig in place instead of cloning")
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

func TestNewImpersonationHTTPClientRefusesRedirects(t *testing.T) {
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
			cloneDefaultTransportForTest(t, func(tr *http.Transport) {
				tr.TLSClientConfig = &tls.Config{
					RootCAs:    roots,
					MinVersion: tls.VersionTLS12,
				}
			})

			creds := auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: staticBearerTokenProvider("secret-source-bearer"),
			})
			client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithAuthCredentials(creds))
			if err != nil {
				t.Fatalf("newImpersonationHTTPClient() error = %v", err)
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

func TestNewImpersonationHTTPClientTLSHandshakeEnforcement(t *testing.T) {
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
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    srvTr.TLSClientConfig.RootCAs,
				MinVersion: tls.VersionTLS10,
			}
		})

		client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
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
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs: srvTr.TLSClientConfig.RootCAs,
			}
		})

		client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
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
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    srvTr.TLSClientConfig.RootCAs,
				MinVersion: tls.VersionTLS13,
			}
		})

		client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		resp, err := client.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("GET to TLS 1.2-only server succeeded with TLS 1.3 floor, want rejection")
		}
	})
}

func TestNewImpersonationHTTPClientTimeouts(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("stalled response headers fail at ResponseHeaderTimeout before Client.Timeout", func(t *testing.T) {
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

		client, closeFn, err := newImpersonationHTTPClientWithTimeouts(
			context.Background(),
			120*time.Millisecond,
			5*time.Second,
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newImpersonationHTTPClientWithTimeouts() error = %v", err)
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
		waitForSignal(t, handlerDone, 5*time.Second, "server handler did not exit after ResponseHeaderTimeout")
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

		client, closeFn, err := newImpersonationHTTPClientWithTimeouts(
			context.Background(),
			5*time.Second,
			120*time.Millisecond,
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newImpersonationHTTPClientWithTimeouts() error = %v", err)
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
		waitForSignal(t, handlerDone, 5*time.Second, "server handler did not exit after Client.Timeout")
	})

	t.Run("preserves SetImpersonationHTTPTransport hook", func(t *testing.T) {
		hookCalled := false
		restore := SetImpersonationHTTPTransport(func(rt http.RoundTripper) http.RoundTripper {
			hookCalled = true
			return rt
		})
		defer restore()

		client, closeFn, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
		}
		defer closeFn()

		if !hookCalled {
			t.Fatal("impersonationTransportHook was not invoked")
		}
		if client.Timeout != impersonationClientTimeout {
			t.Errorf("client.Timeout = %v, want %v", client.Timeout, impersonationClientTimeout)
		}
	})
}
