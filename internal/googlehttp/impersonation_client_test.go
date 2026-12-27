// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"go.uber.org/goleak"
	"google.golang.org/api/option"
)

type rewriteOnlyHostTransport struct {
	matchHost string
	target    *url.URL
	base      http.RoundTripper
}

func (r *rewriteOnlyHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	if strings.EqualFold(cloned.URL.Hostname(), r.matchHost) {
		cloned.URL.Scheme = r.target.Scheme
		cloned.URL.Host = r.target.Host
		cloned.Host = r.target.Host
	}
	return r.base.RoundTrip(cloned)
}

func swapDefaultTransportForTest(t *testing.T, mutate func(*http.Transport)) *http.Transport {
	t.Helper()
	orig := http.DefaultTransport
	origTr, ok := orig.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport = %T, want *http.Transport", orig)
	}
	cloned := origTr.Clone()
	if mutate != nil {
		mutate(cloned)
	}
	http.DefaultTransport = cloned
	t.Cleanup(func() {
		cloned.CloseIdleConnections()
		http.DefaultTransport = orig
	})
	return cloned
}

func impersonationTestIsTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestNewClientRefusesRedirectsWithoutSettingWholeRequestTimeout(t *testing.T) {
	resetAmbientAuthEnv(t)

	cases := []struct {
		name       string
		method     string
		statusCode int
	}{
		{name: "301_moved_permanently_get", method: http.MethodGet, statusCode: http.StatusMovedPermanently},
		{name: "302_found_get", method: http.MethodGet, statusCode: http.StatusFound},
		{name: "303_see_other_post", method: http.MethodPost, statusCode: http.StatusSeeOther},
		{name: "307_temporary_redirect_post", method: http.MethodPost, statusCode: http.StatusTemporaryRedirect},
		{name: "308_permanent_redirect_post", method: http.MethodPost, statusCode: http.StatusPermanentRedirect},
	}

	for _, tc := range cases {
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
			swapDefaultTransportForTest(t, func(tr *http.Transport) {
				tr.ResponseHeaderTimeout = 0
				tr.TLSClientConfig = &tls.Config{
					RootCAs:    roots,
					MinVersion: tls.VersionTLS10, // must be clamped to TLS 1.2 without mutating DefaultTransport
				}
			})

			origNewAPITransport := newAPITransport
			t.Cleanup(func() { newAPITransport = origNewAPITransport })
			var capturedBase *http.Transport
			newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
				capturedBase = base.(*http.Transport)
				return origNewAPITransport(ctx, base, opts...)
			}

			creds := newStaticTestCredentials("secret-source-bearer", "googleapis.com")
			client, _, cleanup, err := NewClient(
				context.Background(),
				nil,
				option.WithAuthCredentials(creds),
				option.WithEndpoint(redirectSrv.URL),
			)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer cleanup()

			// Streaming GCS/BigQuery callers of NewClient must NOT receive a
			// whole-request Client.Timeout or 30s ResponseHeaderTimeout.
			if client.Timeout != 0 {
				t.Fatalf("NewClient() client.Timeout = %v, want 0 (unbounded for streaming callers)", client.Timeout)
			}
			if capturedBase == nil {
				t.Fatal("expected base *http.Transport to be passed to newAPITransport")
			}
			if capturedBase.ResponseHeaderTimeout != 0 {
				t.Fatalf("NewClient() base.ResponseHeaderTimeout = %v, want 0 (unbounded for streaming callers)", capturedBase.ResponseHeaderTimeout)
			}

			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader(`{"data":"payload"}`)
			}
			req, err := http.NewRequestWithContext(context.Background(), tc.method, redirectSrv.URL+"/upload", body)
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

func TestNewImpersonationClientHardening(t *testing.T) {
	resetAmbientAuthEnv(t)

	if ImpersonationResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("ImpersonationResponseHeaderTimeout = %v, want 30s", ImpersonationResponseHeaderTimeout)
	}
	if ImpersonationClientTimeout != 60*time.Second {
		t.Fatalf("ImpersonationClientTimeout = %v, want 60s", ImpersonationClientTimeout)
	}

	t.Run("sets_default_timeouts_tls12_floor_and_redirect_refusal_without_mutating_default_transport", func(t *testing.T) {
		origNewAPITransport := newAPITransport
		t.Cleanup(func() { newAPITransport = origNewAPITransport })

		var capturedBase *http.Transport
		newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
			capturedBase = base.(*http.Transport)
			return origNewAPITransport(ctx, base, opts...)
		}

		swapped := swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.ResponseHeaderTimeout = 0
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS10}
		})

		creds := newStaticTestCredentials("source-tok", "googleapis.com")
		client, _, cleanup, err := NewImpersonationClient(
			context.Background(),
			nil,
			option.WithAuthCredentials(creds),
		)
		if err != nil {
			t.Fatalf("NewImpersonationClient() error = %v", err)
		}
		defer cleanup()

		if capturedBase == nil {
			t.Fatal("expected base *http.Transport to be passed to newAPITransport")
		}
		if capturedBase.ResponseHeaderTimeout != 30*time.Second {
			t.Fatalf("base.ResponseHeaderTimeout = %v, want 30s", capturedBase.ResponseHeaderTimeout)
		}
		if capturedBase.TLSClientConfig == nil || capturedBase.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("base.TLSClientConfig = %#v, want MinVersion TLS 1.2", capturedBase.TLSClientConfig)
		}
		if client.Timeout != 60*time.Second {
			t.Fatalf("client.Timeout = %v, want 60s", client.Timeout)
		}
		if client.CheckRedirect == nil {
			t.Fatal("client.CheckRedirect = nil, want redirect refusal")
		}
		if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("client.CheckRedirect() = %v, want http.ErrUseLastResponse", err)
		}
		// DefaultTransport must stay untouched.
		if swapped.ResponseHeaderTimeout != 0 {
			t.Fatalf("DefaultTransport.ResponseHeaderTimeout mutated to %v, want 0", swapped.ResponseHeaderTimeout)
		}
		if swapped.TLSClientConfig.MinVersion != tls.VersionTLS10 {
			t.Fatalf("DefaultTransport.TLSClientConfig.MinVersion mutated to %#x, want TLS 1.0", swapped.TLSClientConfig.MinVersion)
		}
	})

	t.Run("preserves_positive_response_header_timeout_and_tls13", func(t *testing.T) {
		origNewAPITransport := newAPITransport
		t.Cleanup(func() { newAPITransport = origNewAPITransport })

		var capturedBase *http.Transport
		newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
			capturedBase = base.(*http.Transport)
			return origNewAPITransport(ctx, base, opts...)
		}

		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.ResponseHeaderTimeout = 12 * time.Second
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		})

		creds := newStaticTestCredentials("source-tok", "googleapis.com")
		client, _, cleanup, err := NewImpersonationClient(
			context.Background(),
			nil,
			option.WithAuthCredentials(creds),
		)
		if err != nil {
			t.Fatalf("NewImpersonationClient() error = %v", err)
		}
		defer cleanup()

		if capturedBase.ResponseHeaderTimeout != 12*time.Second {
			t.Fatalf("base.ResponseHeaderTimeout = %v, want preserved 12s", capturedBase.ResponseHeaderTimeout)
		}
		if capturedBase.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("base.TLSClientConfig.MinVersion = %#x, want preserved TLS 1.3", capturedBase.TLSClientConfig.MinVersion)
		}
		if client.Timeout != 60*time.Second {
			t.Fatalf("client.Timeout = %v, want 60s", client.Timeout)
		}
	})

	t.Run("live_rejects_tls11_even_when_default_transport_lowered_and_accepts_tls12", func(t *testing.T) {
		pki := newTestPKI(t)
		tls11Suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
		var (
			helloMu             sync.Mutex
			legacyHelloVersions []uint16
			tls11Hits           atomic.Int32
		)
		tls11Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tls11Hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		tls11BaseCfg := &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS11,
			CipherSuites: tls11Suites,
		}
		tls11Srv.TLS = tls11BaseCfg.Clone()
		tls11Srv.TLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			helloMu.Lock()
			legacyHelloVersions = append(legacyHelloVersions, chi.SupportedVersions...)
			helloMu.Unlock()
			return tls11BaseCfg, nil
		}
		tls11Srv.StartTLS()
		defer tls11Srv.Close()

		var tls12Hits atomic.Int32
		tls12Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tls12Hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		tls12Srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		}
		tls12Srv.StartTLS()
		defer tls12Srv.Close()

		swapped := swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:      pki.caPool,
				MinVersion:   tls.VersionTLS10,
				CipherSuites: tls11Suites,
			}
		})

		creds := newStaticTestCredentials("source-tok", "googleapis.com")
		client, _, cleanup, err := NewImpersonationClient(context.Background(), nil, option.WithAuthCredentials(creds))
		if err != nil {
			t.Fatalf("NewImpersonationClient() error = %v", err)
		}
		defer cleanup()

		resp, reqErr := client.Get(tls11Srv.URL)
		if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		if reqErr == nil {
			t.Fatal("GET against TLS 1.1-only server unexpectedly succeeded")
		}
		if hits := tls11Hits.Load(); hits != 0 {
			t.Fatalf("TLS 1.1 server hits = %d, want 0", hits)
		}
		helloMu.Lock()
		offered := append([]uint16(nil), legacyHelloVersions...)
		helloMu.Unlock()
		if len(offered) == 0 {
			t.Fatal("TLS 1.1 server observed no ClientHello versions")
		}
		for _, v := range offered {
			if v < tls.VersionTLS12 {
				t.Fatalf("ClientHello offered legacy version %#x (all=%v), want >= TLS 1.2", v, offered)
			}
		}

		// Control: TLS 1.2 server succeeds (using default cipher suites).
		swapped.TLSClientConfig.CipherSuites = nil
		okClient, _, okCleanup, err := NewImpersonationClient(context.Background(), nil, option.WithAuthCredentials(creds))
		if err != nil {
			t.Fatalf("NewImpersonationClient(tls12) error = %v", err)
		}
		defer okCleanup()

		resp, err = okClient.Get(tls12Srv.URL)
		if err != nil {
			t.Fatalf("GET against TLS 1.2 control server error = %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || tls12Hits.Load() != 1 {
			t.Fatalf("TLS 1.2 control status=%d hits=%d, want 200 and 1", resp.StatusCode, tls12Hits.Load())
		}
		if swapped.TLSClientConfig.MinVersion != tls.VersionTLS10 {
			t.Fatalf("DefaultTransport.TLSClientConfig.MinVersion mutated to %#x", swapped.TLSClientConfig.MinVersion)
		}
	})

	t.Run("bounds_stalled_response_headers_and_body", func(t *testing.T) {
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var headerHits atomic.Int32
		releaseHeader := make(chan struct{})
		headerSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			headerHits.Add(1)
			select {
			case <-releaseHeader:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(releaseHeader)
			headerSrv.Close()
		})

		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.ResponseHeaderTimeout = 0
		})

		creds := newStaticTestCredentials("source-tok", "googleapis.com")
		hdrClient, _, hdrCleanup, err := newClientWithOptions(
			context.Background(), nil, 120*time.Millisecond, 60*time.Second,
			option.WithAuthCredentials(creds),
		)
		if err != nil {
			t.Fatalf("newClientWithOptions(header) error = %v", err)
		}
		defer hdrCleanup()

		hdrCtx, hdrCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer hdrCancel()
		hdrReq, err := http.NewRequestWithContext(hdrCtx, http.MethodGet, headerSrv.URL, nil)
		if err != nil {
			t.Fatalf("http.NewRequestWithContext(header) error = %v", err)
		}
		start := time.Now()
		resp, err := hdrClient.Do(hdrReq)
		elapsed := time.Since(start)
		if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatal("stalled-header request unexpectedly succeeded")
		}
		if hits := headerHits.Load(); hits == 0 {
			t.Fatalf("stalled-header server received 0 requests (err=%v), want handler entry before timeout", err)
		}
		if !impersonationTestIsTimeoutErr(err) {
			t.Fatalf("stalled-header error = %v (%T), want timeout error", err, err)
		}
		if hdrCtx.Err() != nil {
			t.Fatalf("stalled-header request hit outer context deadline (%v) instead of 120ms ResponseHeaderTimeout (err=%v)", elapsed, err)
		}
		if elapsed >= 3*time.Second {
			t.Fatalf("stalled-header request took %v, expected bounded ~120ms timeout", elapsed)
		}

		var bodyHits atomic.Int32
		releaseBody := make(chan struct{})
		bodySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bodyHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"accessToken":`)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-releaseBody:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(releaseBody)
			bodySrv.Close()
		})

		bodyClient, _, bodyCleanup, err := newClientWithOptions(
			context.Background(), nil, 60*time.Second, 150*time.Millisecond,
			option.WithAuthCredentials(creds),
		)
		if err != nil {
			t.Fatalf("newClientWithOptions(body) error = %v", err)
		}
		defer bodyCleanup()

		bodyCtx, bodyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer bodyCancel()
		bodyReq, err := http.NewRequestWithContext(bodyCtx, http.MethodGet, bodySrv.URL, nil)
		if err != nil {
			t.Fatalf("http.NewRequestWithContext(body) error = %v", err)
		}
		start = time.Now()
		resp, err = bodyClient.Do(bodyReq)
		if err != nil {
			t.Fatalf("bodyClient.Do() error = %v, want response headers before mid-body stall", err)
		}
		_, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		elapsed = time.Since(start)
		if err == nil {
			t.Fatal("stalled-body request unexpectedly succeeded")
		}
		if hits := bodyHits.Load(); hits == 0 {
			t.Fatalf("stalled-body server received 0 requests (err=%v), want handler entry before timeout", err)
		}
		if !impersonationTestIsTimeoutErr(err) {
			t.Fatalf("stalled-body error = %v (%T), want timeout error", err, err)
		}
		if bodyCtx.Err() != nil {
			t.Fatalf("stalled-body request hit outer context deadline (%v) instead of 150ms Client.Timeout (err=%v)", elapsed, err)
		}
		if elapsed >= 3*time.Second {
			t.Fatalf("stalled-body request took %v, expected bounded ~150ms timeout", elapsed)
		}
	})

	t.Run("withHTTPClient_option_hardens_shallow_copy_without_mutating_caller", func(t *testing.T) {
		rawClient := &http.Client{}
		gotClient, _, cleanup, err := NewImpersonationClient(
			context.Background(), nil,
			option.WithHTTPClient(rawClient),
		)
		if err != nil {
			t.Fatalf("NewImpersonationClient(WithHTTPClient) error = %v", err)
		}
		defer cleanup()

		if gotClient == rawClient {
			t.Fatal("NewImpersonationClient(WithHTTPClient) returned caller pointer directly; want shallow hardened copy")
		}
		if gotClient.Timeout != 60*time.Second {
			t.Fatalf("gotClient.Timeout = %v, want 60s", gotClient.Timeout)
		}
		if gotClient.CheckRedirect == nil || !errors.Is(gotClient.CheckRedirect(&http.Request{}, nil), http.ErrUseLastResponse) {
			t.Fatal("gotClient.CheckRedirect must return http.ErrUseLastResponse")
		}
		if rawClient.Timeout != 0 || rawClient.CheckRedirect != nil {
			t.Fatalf("caller rawClient mutated: Timeout=%v CheckRedirect=%v", rawClient.Timeout, rawClient.CheckRedirect != nil)
		}
	})
}

func TestImpersonatedCredentialsDefenseInDepth(t *testing.T) {
	resetAmbientAuthEnv(t)

	t.Run("refuses_307_redirect_without_mutating_caller_client", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var (
			targetHits atomic.Int32
			authMu     sync.Mutex
			targetAuth string
		)
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			authMu.Lock()
			targetAuth = r.Header.Get("Authorization")
			authMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"accessToken":"attacker-tok","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer targetSrv.Close()

		var (
			iamHits      atomic.Int32
			firstHopAuth atomic.Value
		)
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iamHits.Add(1)
			firstHopAuth.Store(r.Header.Get("Authorization"))
			http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		defer iamSrv.Close()

		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		baseTransport := iamSrv.Client().Transport.(*http.Transport).Clone()
		defer baseTransport.CloseIdleConnections()
		source := newStaticTestCredentials("secret-source-tok", "googleapis.com")
		rawClient, err := httptransport.NewClient(&httptransport.Options{
			Credentials: source,
			// Reroute only iamcredentials.googleapis.com so a followed 307
			// redirect reaches targetSrv instead of looping back to iamSrv.
			BaseRoundTripper: &rewriteOnlyHostTransport{
				matchHost: "iamcredentials.googleapis.com",
				target:    iamURL,
				base:      baseTransport,
			},
		})
		if err != nil {
			t.Fatalf("httptransport.NewClient() error = %v", err)
		}
		rawClient.CheckRedirect = nil
		rawClient.Timeout = 0

		creds := ImpersonatedCredentials(
			context.Background(),
			source,
			rawClient,
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		tok, err := creds.Token(context.Background())
		if err == nil {
			t.Fatalf("ImpersonatedCredentials.Token() succeeded with %q across 307 redirect, want error", tok.Value)
		}
		if hits := iamHits.Load(); hits != 1 {
			t.Errorf("IAM server received %d request(s), want 1", hits)
		}
		if gotAuth, _ := firstHopAuth.Load().(string); gotAuth != "Bearer secret-source-tok" {
			t.Errorf("first-hop Authorization = %q, want Bearer secret-source-tok", gotAuth)
		}
		if hits := targetHits.Load(); hits != 0 {
			authMu.Lock()
			leaked := targetAuth
			authMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (Authorization=%q), want 0", hits, leaked)
		}
		// Caller's *http.Client must remain unmutated.
		if rawClient.CheckRedirect != nil || rawClient.Timeout != 0 {
			t.Fatalf("caller rawClient mutated: CheckRedirect=%v Timeout=%v", rawClient.CheckRedirect != nil, rawClient.Timeout)
		}
	})

	t.Run("enforces_default_timeout_on_zero_timeout_client_without_mutating_caller", func(t *testing.T) {
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var iamHits atomic.Int32
		release := make(chan struct{})
		iamSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			iamHits.Add(1)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(release)
			iamSrv.Close()
		})

		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		baseTransport := iamSrv.Client().Transport.(*http.Transport).Clone()
		defer baseTransport.CloseIdleConnections()
		source := newStaticTestCredentials("source-tok", "googleapis.com")
		rawClient, err := httptransport.NewClient(&httptransport.Options{
			Credentials:      source,
			BaseRoundTripper: &rewriteHostTransport{target: iamURL, base: baseTransport},
		})
		if err != nil {
			t.Fatalf("httptransport.NewClient() error = %v", err)
		}
		rawClient.Timeout = 0

		creds := impersonatedCredentialsWithDefaultTimeout(
			context.Background(),
			source,
			rawClient,
			150*time.Millisecond,
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		tokCtx, tokCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer tokCancel()
		start := time.Now()
		_, err = creds.Token(tokCtx)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("Token() against stalled IAM server unexpectedly succeeded")
		}
		if hits := iamHits.Load(); hits == 0 {
			t.Fatalf("stalled IAM server received 0 requests (err=%v), want handler entry before timeout", err)
		}
		if !impersonationTestIsTimeoutErr(err) {
			t.Fatalf("stalled IAM Token() error = %v (%T), want timeout error", err, err)
		}
		if tokCtx.Err() != nil {
			t.Fatalf("Token() hit outer context deadline (%v) instead of 150ms default timeout (err=%v)", elapsed, err)
		}
		if elapsed >= 3*time.Second {
			t.Fatalf("Token() took %v, expected bounded ~150ms default timeout", elapsed)
		}
		if rawClient.Timeout != 0 {
			t.Fatalf("caller rawClient.Timeout mutated to %v, want 0", rawClient.Timeout)
		}
	})

	t.Run("preserves_caller_positive_timeout_and_custom_check_redirect", func(t *testing.T) {
		customErr := errors.New("custom-redirect-policy")
		caller := &http.Client{
			Timeout: 12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return customErr
			},
		}
		hardened := hardenImpersonationHTTPClient(caller, ImpersonationClientTimeout)
		if hardened == caller {
			t.Fatal("hardenImpersonationHTTPClient returned caller pointer directly")
		}
		if hardened.Timeout != 12*time.Second {
			t.Fatalf("hardened.Timeout = %v, want preserved 12s", hardened.Timeout)
		}
		if !errors.Is(hardened.CheckRedirect(&http.Request{}, nil), customErr) {
			t.Fatal("hardened.CheckRedirect did not preserve caller callback")
		}
		if hardenImpersonationHTTPClient(nil, ImpersonationClientTimeout) != nil {
			t.Fatal("hardenImpersonationHTTPClient(nil) != nil")
		}
	})
}

func TestEnsureTransportTLS12FloorDoesNotMutateSharedConfig(t *testing.T) {
	orig := &tls.Config{
		MinVersion: tls.VersionTLS10,
		ServerName: "shared.example",
	}
	tr := &http.Transport{TLSClientConfig: orig}
	EnsureTransportTLS12Floor(tr)

	if tr.TLSClientConfig == nil || tr.TLSClientConfig == orig {
		t.Fatal("EnsureTransportTLS12Floor mutated or aliased caller *tls.Config in place")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("tr.TLSClientConfig.MinVersion = %#x, want TLS 1.2", tr.TLSClientConfig.MinVersion)
	}
	if tr.TLSClientConfig.ServerName != "shared.example" {
		t.Fatalf("tr.TLSClientConfig.ServerName = %q, want shared.example", tr.TLSClientConfig.ServerName)
	}
	if orig.MinVersion != tls.VersionTLS10 {
		t.Fatalf("caller orig.MinVersion mutated to %#x, want TLS 1.0", orig.MinVersion)
	}
}

func TestCredentialsDetectClientRefuses307Redirects(t *testing.T) {
	resetAmbientAuthEnv(t)

	t.Run("authorized_user_source_token_exchange", func(t *testing.T) {
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var (
			targetHits atomic.Int32
			bodyMu     sync.Mutex
			targetBody string
		)
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			bodyMu.Lock()
			targetBody = string(raw)
			bodyMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"access_token":"attacker-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer targetSrv.Close()

		var redirectHits atomic.Int32
		redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectHits.Add(1)
			http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusTemporaryRedirect)
		}))
		defer redirectSrv.Close()

		roots := x509.NewCertPool()
		roots.AddCert(redirectSrv.Certificate())
		roots.AddCert(targetSrv.Certificate())
		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		})

		userJSON := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"secret-client-secret","refresh_token":"secret-refresh-token"}`)
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			TokenURL: redirectSrv.URL + "/token",
			Scopes:   []string{"https://www.googleapis.com/auth/bigquery"},
		}, userJSON)
		if err != nil {
			t.Fatalf("Credentials() error = %v", err)
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tok, err := creds.Token(ctx)
		if err == nil {
			t.Fatalf("authorized_user Token() succeeded across 307 redirect with %q, want error", tok.Value)
		}
		if hits := redirectHits.Load(); hits != 1 {
			t.Errorf("redirect token server received %d request(s), want 1", hits)
		}
		if hits := targetHits.Load(); hits != 0 {
			bodyMu.Lock()
			leaked := targetBody
			bodyMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (body=%q), want 0", hits, leaked)
		}
	})

	t.Run("external_account_source_token_exchange", func(t *testing.T) {
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var (
			targetHits atomic.Int32
			bodyMu     sync.Mutex
			targetBody string
		)
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			bodyMu.Lock()
			targetBody = string(raw)
			bodyMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"access_token":"attacker-sts-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer targetSrv.Close()

		var redirectHits atomic.Int32
		redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectHits.Add(1)
			http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusTemporaryRedirect)
		}))
		defer redirectSrv.Close()

		roots := x509.NewCertPool()
		roots.AddCert(redirectSrv.Certificate())
		roots.AddCert(targetSrv.Certificate())
		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		})

		subjectFile := filepath.Join(t.TempDir(), "subject-token")
		if err := os.WriteFile(subjectFile, []byte("secret-subject-token"), 0o600); err != nil {
			t.Fatal(err)
		}
		extJSON := []byte(fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			redirectSrv.URL+"/v1/token",
			filepath.ToSlash(subjectFile),
		))
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, extJSON)
		if err != nil {
			t.Fatalf("Credentials() error = %v", err)
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tok, err := creds.Token(ctx)
		if err == nil {
			t.Fatalf("external_account Token() succeeded across 307 redirect with %q, want error", tok.Value)
		}
		if hits := redirectHits.Load(); hits != 1 {
			t.Errorf("redirect STS server received %d request(s), want 1", hits)
		}
		if hits := targetHits.Load(); hits != 0 {
			bodyMu.Lock()
			leaked := targetBody
			bodyMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (body=%q), want 0", hits, leaked)
		}
	})

	t.Run("impersonated_service_account_adc", func(t *testing.T) {
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var (
			targetHits atomic.Int32
			authMu     sync.Mutex
			targetAuth string
			targetBody string
		)
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			authMu.Lock()
			targetAuth = r.Header.Get("Authorization")
			targetBody = string(raw)
			authMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"accessToken":"attacker-impersonated-tok","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer targetSrv.Close()

		var (
			iamHits      atomic.Int32
			firstHopAuth atomic.Value
		)
		iamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iamHits.Add(1)
			firstHopAuth.Store(r.Header.Get("Authorization"))
			http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		defer iamSrv.Close()

		sourceSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"access_token":"source-secret-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer sourceSrv.Close()

		roots := x509.NewCertPool()
		roots.AddCert(targetSrv.Certificate())
		roots.AddCert(iamSrv.Certificate())
		roots.AddCert(sourceSrv.Certificate())
		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		})

		dir := t.TempDir()
		subjectFile := filepath.Join(dir, "subject-token")
		if err := os.WriteFile(subjectFile, []byte("adc-subject-token"), 0o600); err != nil {
			t.Fatal(err)
		}
		adcFile := filepath.Join(dir, "adc.json")
		adcJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@example.iam.gserviceaccount.com:generateAccessToken",
			sourceSrv.URL+"/v1/token",
			filepath.ToSlash(subjectFile),
		)
		if err := os.WriteFile(adcFile, []byte(adcJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcFile)

		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials(ADC) error = %v", err)
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tok, err := creds.Token(ctx)
		if err == nil {
			t.Fatalf("impersonated_service_account ADC Token() succeeded across 307 redirect with %q, want error", tok.Value)
		}
		if hits := iamHits.Load(); hits != 1 {
			t.Errorf("IAM server received %d request(s), want 1", hits)
		}
		if gotAuth, _ := firstHopAuth.Load().(string); gotAuth != "Bearer source-secret-tok" {
			t.Errorf("first-hop Authorization = %q, want Bearer source-secret-tok", gotAuth)
		}
		if hits := targetHits.Load(); hits != 0 {
			authMu.Lock()
			leakedAuth := targetAuth
			leakedBody := targetBody
			authMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (Authorization=%q, body=%q), want 0", hits, leakedAuth, leakedBody)
		}
	})

	t.Run("authorized_user_without_ambient_client_cert", func(t *testing.T) {
		baseline := goleak.IgnoreCurrent()
		t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

		var (
			targetHits atomic.Int32
			bodyMu     sync.Mutex
			targetBody string
		)
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			bodyMu.Lock()
			targetBody = string(raw)
			bodyMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"access_token":"attacker-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer targetSrv.Close()

		var redirectHits atomic.Int32
		redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectHits.Add(1)
			http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusTemporaryRedirect)
		}))
		defer redirectSrv.Close()

		roots := x509.NewCertPool()
		roots.AddCert(redirectSrv.Certificate())
		roots.AddCert(targetSrv.Certificate())
		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		})

		userJSON := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"secret-client-secret","refresh_token":"secret-refresh-token"}`)
		creds, cleanup, err := CredentialsForUniverseWithoutAmbientClientCert(credentials.DetectOptions{
			TokenURL: redirectSrv.URL + "/token",
			Scopes:   []string{"https://www.googleapis.com/auth/bigquery"},
		}, userJSON, nil, "")
		if err != nil {
			t.Fatalf("CredentialsForUniverseWithoutAmbientClientCert() error = %v", err)
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tok, err := creds.Token(ctx)
		if err == nil {
			t.Fatalf("authorized_user without ambient client cert Token() succeeded across 307 redirect with %q, want error", tok.Value)
		}
		if hits := redirectHits.Load(); hits != 1 {
			t.Errorf("redirect token server received %d request(s), want 1", hits)
		}
		if hits := targetHits.Load(); hits != 0 {
			bodyMu.Lock()
			leaked := targetBody
			bodyMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (body=%q), want 0", hits, leaked)
		}
	})
}

func TestCredentialsDetectClientRefuses302GetRedirect(t *testing.T) {
	resetAmbientAuthEnv(t)
	baseline := goleak.IgnoreCurrent()
	t.Cleanup(func() { goleak.VerifyNone(t, baseline) })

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
		_, _ = io.WriteString(w, "attacker-subject-token")
	}))
	defer targetSrv.Close()

	var (
		redirectHits   atomic.Int32
		firstHopMethod atomic.Value
		firstHopAuth   atomic.Value
	)
	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		firstHopMethod.Store(r.Method)
		firstHopAuth.Store(r.Header.Get("Authorization"))
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	var stsHits atomic.Int32
	stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stsHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"access_token":"attacker-sts-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer stsSrv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(redirectSrv.Certificate())
	roots.AddCert(targetSrv.Certificate())
	roots.AddCert(stsSrv.Certificate())
	swapDefaultTransportForTest(t, func(tr *http.Transport) {
		tr.Proxy = nil
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	})

	extJSON := []byte(fmt.Sprintf(
		`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"url":%q,"headers":{"Authorization":"Bearer secret-url-cred"}}}`,
		stsSrv.URL+"/v1/token",
		redirectSrv.URL+"/subject-token",
	))
	creds, cleanup, err := Credentials(credentials.DetectOptions{
		Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
	}, extJSON)
	if err != nil {
		t.Fatalf("Credentials() error = %v", err)
	}
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tok, err := creds.Token(ctx)
	if err == nil {
		t.Fatalf("external_account URL credential_source Token() succeeded across 302 GET redirect with %q, want error", tok.Value)
	}
	if hits := redirectHits.Load(); hits != 1 {
		t.Errorf("redirect credential_source server received %d request(s), want 1", hits)
	}
	if gotMethod, _ := firstHopMethod.Load().(string); gotMethod != http.MethodGet {
		t.Errorf("first-hop method = %q, want %q", gotMethod, http.MethodGet)
	}
	if gotAuth, _ := firstHopAuth.Load().(string); gotAuth != "Bearer secret-url-cred" {
		t.Errorf("first-hop Authorization = %q, want Bearer secret-url-cred", gotAuth)
	}
	if hits := targetHits.Load(); hits != 0 {
		authMu.Lock()
		leakedAuth := targetAuth
		authMu.Unlock()
		t.Fatalf("redirect target received %d request(s) (Authorization=%q), want 0", hits, leakedAuth)
	}
	if hits := stsHits.Load(); hits != 0 {
		t.Fatalf("STS server received %d request(s), want 0 after refused 302 redirect", hits)
	}
}

func TestCredentialsDetectClientDefaultTimeout(t *testing.T) {
	resetAmbientAuthEnv(t)
	emptyHome := t.TempDir()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", emptyHome)
	t.Setenv("APPDATA", emptyHome)
	t.Setenv("CLOUDSDK_CONFIG", emptyHome)

	orig := detectDefaultCredentials
	t.Cleanup(func() { detectDefaultCredentials = orig })

	sentinelErr := errors.New("stop-after-detect-options-capture")
	var capturedClient *http.Client
	detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
		capturedClient = opts.Client
		return nil, sentinelErr
	}

	creds, cleanup, err := Credentials(credentials.DetectOptions{
		Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
	}, nil)
	if err != nil {
		t.Fatalf("Credentials() error = %v", err)
	}
	defer cleanup()

	if _, err := creds.Token(context.Background()); !errors.Is(err, sentinelErr) {
		t.Fatalf("creds.Token() error = %v, want %v", err, sentinelErr)
	}
	if capturedClient == nil {
		t.Fatal("detect.Client = nil, want non-nil hardened client")
	}
	if capturedClient.Timeout != 30*time.Second {
		t.Fatalf("detect.Client.Timeout = %v, want %v", capturedClient.Timeout, 30*time.Second)
	}
	if capturedClient.CheckRedirect == nil {
		t.Fatal("detect.Client.CheckRedirect = nil, want redirect refusal hook")
	}
	if err := capturedClient.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("detect.Client.CheckRedirect() = %v, want %v", err, http.ErrUseLastResponse)
	}
}
