// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

type destHTTPTestTokenProvider string

func (p destHTTPTestTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{Value: string(p)}, nil
}

func destHTTPTestSwapDefaultTransport(t *testing.T, mutate func(*stdhttp.Transport)) *stdhttp.Transport {
	t.Helper()
	orig := stdhttp.DefaultTransport
	origTr, ok := orig.(*stdhttp.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport = %T, want *http.Transport", orig)
	}
	cloned := origTr.Clone()
	// Bypass ambient proxy environment variables so loopback and custom-dialer
	// tests stay hermetic; callers may still override tr.Proxy inside mutate.
	cloned.Proxy = nil
	if mutate != nil {
		mutate(cloned)
	}
	stdhttp.DefaultTransport = cloned
	t.Cleanup(func() { stdhttp.DefaultTransport = orig })
	return cloned
}

func destHTTPTestIsTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func destHTTPTestSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() error = %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, parsed
}

func TestNewBigQueryHTTPClientRefusesRedirects(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	cases := []struct {
		name       string
		method     string
		statusCode int
	}{
		{name: "301 moved permanently GET", method: stdhttp.MethodGet, statusCode: stdhttp.StatusMovedPermanently},
		{name: "302 found GET", method: stdhttp.MethodGet, statusCode: stdhttp.StatusFound},
		{name: "303 see other POST", method: stdhttp.MethodPost, statusCode: stdhttp.StatusSeeOther},
		{name: "307 temporary redirect POST", method: stdhttp.MethodPost, statusCode: stdhttp.StatusTemporaryRedirect},
		{name: "308 permanent redirect POST", method: stdhttp.MethodPost, statusCode: stdhttp.StatusPermanentRedirect},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				targetHits atomic.Int32
				authMu     sync.Mutex
				targetAuth string
			)
			targetSrv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				targetHits.Add(1)
				authMu.Lock()
				targetAuth = r.Header.Get("Authorization")
				authMu.Unlock()
				w.WriteHeader(stdhttp.StatusOK)
				_, _ = io.WriteString(w, "redirected")
			}))
			defer targetSrv.Close()

			var firstHopAuth atomic.Value
			redirectSrv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				firstHopAuth.Store(r.Header.Get("Authorization"))
				stdhttp.Redirect(w, r, targetSrv.URL+"/steal", tc.statusCode)
			}))
			defer redirectSrv.Close()

			roots := x509.NewCertPool()
			roots.AddCert(redirectSrv.Certificate())
			roots.AddCert(targetSrv.Certificate())
			destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
				tr.TLSClientConfig = &tls.Config{
					RootCAs:    roots,
					MinVersion: tls.VersionTLS12,
				}
			})

			creds := auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: destHTTPTestTokenProvider("secret-source-bearer"),
			})
			client, base, err := newBigQueryHTTPClient(context.Background(), option.WithAuthCredentials(creds))
			if err != nil {
				t.Fatalf("newBigQueryHTTPClient() error = %v", err)
			}
			defer base.CloseIdleConnections()

			var body io.Reader
			if tc.method == stdhttp.MethodPost {
				body = strings.NewReader(`{"query":"SELECT 1"}`)
			}
			req, err := stdhttp.NewRequestWithContext(context.Background(), tc.method, redirectSrv.URL+"/bigquery/v2/projects/p/queries", body)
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

func TestNewBigQueryHTTPClientImpersonationRefusesRedirect(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	// Set ambient proxy env vars and also assert Proxy == nil directly below so
	// proxy isolation does not depend on http.ProxyFromEnvironment's process-global
	// sync.Once caching order.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var (
		targetHits atomic.Int32
		authMu     sync.Mutex
		targetAuth string
	)
	targetSrv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		targetHits.Add(1)
		authMu.Lock()
		targetAuth = r.Header.Get("Authorization")
		authMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(stdhttp.StatusOK)
		_, _ = io.WriteString(w, `{"accessToken":"attacker-minted-token","expireTime":"2099-01-01T00:00:00Z"}`)
	}))
	defer targetSrv.Close()

	iamTLSCert, iamX509 := destHTTPTestSelfSignedCert(t, "iamcredentials.googleapis.com")
	var firstHopAuth atomic.Value
	iamSrv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		firstHopAuth.Store(r.Header.Get("Authorization"))
		stdhttp.Redirect(w, r, targetSrv.URL+r.URL.Path, stdhttp.StatusTemporaryRedirect)
	}))
	iamSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{iamTLSCert},
		MinVersion:   tls.VersionTLS12,
	}
	iamSrv.StartTLS()
	defer iamSrv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(iamX509)
	roots.AddCert(targetSrv.Certificate())
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	iamAddr := iamSrv.Listener.Addr().String()
	swapped := destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
		tr.TLSClientConfig = &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "iamcredentials.googleapis.com:443" {
				return dialer.DialContext(ctx, network, iamAddr)
			}
			return dialer.DialContext(ctx, network, addr)
		}
	})
	if swapped.Proxy != nil {
		t.Fatal("destHTTPTestSwapDefaultTransport() left Proxy non-nil; ambient proxy env vars could hijack loopback tests")
	}

	sourceCreds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: destHTTPTestTokenProvider("secret-source-bearer"),
	})
	client, base, err := newBigQueryHTTPClient(context.Background(), option.WithAuthCredentials(sourceCreds))
	if err != nil {
		t.Fatalf("newBigQueryHTTPClient() error = %v", err)
	}
	defer base.CloseIdleConnections()
	if base.Proxy != nil {
		t.Fatal("newBigQueryHTTPClient() base.Proxy != nil, want nil cloned from loopback DefaultTransport")
	}

	impCreds := googlehttp.ImpersonatedCredentials(
		context.Background(),
		sourceCreds,
		client,
		"target@example-project.iam.gserviceaccount.com",
		nil,
		[]string{"https://www.googleapis.com/auth/bigquery.insertdata"},
	)
	tok, err := impCreds.Token(context.Background())
	if err == nil {
		t.Fatalf("ImpersonatedCredentials.Token() succeeded with %q across 307 redirect, want error", tok.Value)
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
}

func TestNewBigQueryHTTPClientEnforcesTLS12FloorWithoutWholeRequestTimeout(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	cases := []struct {
		name         string
		initialTLS   *tls.Config
		disableHTTP2 bool
		wantMin      uint16
	}{
		{
			name:         "nil_default_tls_http1_sets_explicit_tls12_floor_and_keeps_nil",
			initialTLS:   nil,
			disableHTTP2: true,
			wantMin:      tls.VersionTLS12,
		},
		{
			name:       "nil_default_tls_http2_sets_explicit_tls12_floor",
			initialTLS: nil,
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "tls10_default_clamped_without_mutating_default_transport",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS10},
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "tls13_default_preserved_without_aliasing",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS13},
			wantMin:    tls.VersionTLS13,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			swapped := destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
				tr.ResponseHeaderTimeout = 0
				if tc.disableHTTP2 {
					// Prevent (*http.Transport).Clone's one-time HTTP/2 ALPN setup
					// from allocating a non-nil TLSClientConfig on swapped itself,
					// so swapped.TLSClientConfig must remain strictly nil.
					tr.ForceAttemptHTTP2 = false
					tr.TLSNextProto = make(map[string]func(string, *tls.Conn) stdhttp.RoundTripper)
				}
				if tc.initialTLS != nil {
					tr.TLSClientConfig = tc.initialTLS.Clone()
				} else {
					tr.TLSClientConfig = nil
				}
			})

			client, base, err := newBigQueryHTTPClient(context.Background(), option.WithoutAuthentication())
			if err != nil {
				t.Fatalf("newBigQueryHTTPClient() error = %v", err)
			}
			defer base.CloseIdleConnections()

			if base.TLSClientConfig == nil {
				t.Fatal("base.TLSClientConfig = nil, want non-nil")
			}
			if base.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("base.TLSClientConfig.MinVersion = %#x, want %#x", base.TLSClientConfig.MinVersion, tc.wantMin)
			}
			// Admin/DDL callers of newBigQueryHTTPClient must not inherit a 60s
			// whole-request Client.Timeout or 30s ResponseHeaderTimeout.
			if client.Timeout != 0 {
				t.Fatalf("newBigQueryHTTPClient() client.Timeout = %v, want 0", client.Timeout)
			}
			if base.ResponseHeaderTimeout != 0 {
				t.Fatalf("newBigQueryHTTPClient() base.ResponseHeaderTimeout = %v, want 0", base.ResponseHeaderTimeout)
			}
			if base.TLSClientConfig == swapped.TLSClientConfig {
				t.Fatal("base.TLSClientConfig aliased DefaultTransport.TLSClientConfig")
			}
			if tc.initialTLS == nil {
				if tc.disableHTTP2 {
					if swapped.TLSClientConfig != nil {
						t.Fatalf("DefaultTransport.TLSClientConfig mutated to %+v, want nil", swapped.TLSClientConfig)
					}
				} else if swapped.TLSClientConfig != nil && swapped.TLSClientConfig.MinVersion != 0 {
					t.Fatalf("DefaultTransport.TLSClientConfig.MinVersion mutated to %#x, want 0", swapped.TLSClientConfig.MinVersion)
				}
			} else {
				if swapped.TLSClientConfig == nil {
					t.Fatal("DefaultTransport.TLSClientConfig mutated to nil, want non-nil")
				}
				if swapped.TLSClientConfig.MinVersion != tc.initialTLS.MinVersion {
					t.Fatalf("DefaultTransport.TLSClientConfig.MinVersion mutated to %#x, want %#x", swapped.TLSClientConfig.MinVersion, tc.initialTLS.MinVersion)
				}
			}
		})
	}

	t.Run("live_rejects_tls11_when_default_transport_lowered_and_accepts_tls12", func(t *testing.T) {
		cert, parsed := destHTTPTestSelfSignedCert(t, "127.0.0.1")
		roots := x509.NewCertPool()
		roots.AddCert(parsed)
		tls11Suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}

		var (
			helloMu       sync.Mutex
			helloVersions []uint16
			tls11Hits     atomic.Int32
		)
		tls11Srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			tls11Hits.Add(1)
			w.WriteHeader(stdhttp.StatusOK)
		}))
		tls11BaseCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS11,
			CipherSuites: tls11Suites,
		}
		tls11Srv.TLS = tls11BaseCfg.Clone()
		tls11Srv.TLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			helloMu.Lock()
			helloVersions = append(helloVersions, chi.SupportedVersions...)
			helloMu.Unlock()
			return tls11BaseCfg, nil
		}
		tls11Srv.StartTLS()
		defer tls11Srv.Close()

		var tls12Hits atomic.Int32
		tls12Srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			tls12Hits.Add(1)
			w.WriteHeader(stdhttp.StatusOK)
		}))
		tls12Srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		}
		tls12Srv.StartTLS()
		defer tls12Srv.Close()

		swapped := destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:      roots,
				MinVersion:   tls.VersionTLS10,
				CipherSuites: tls11Suites,
			}
		})

		client, base, err := newBigQueryHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newBigQueryHTTPClient() error = %v", err)
		}
		defer base.CloseIdleConnections()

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
		offered := append([]uint16(nil), helloVersions...)
		helloMu.Unlock()
		if len(offered) == 0 {
			t.Fatal("TLS 1.1 server observed no ClientHello versions")
		}
		for _, v := range offered {
			if v < tls.VersionTLS12 {
				t.Fatalf("ClientHello offered legacy version %#x (all=%v), want >= TLS 1.2", v, offered)
			}
		}

		// Control: TLS 1.2 succeeds.
		swapped.TLSClientConfig.CipherSuites = nil
		okClient, okBase, err := newBigQueryHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newBigQueryHTTPClient(tls12) error = %v", err)
		}
		defer okBase.CloseIdleConnections()

		resp, err = okClient.Get(tls12Srv.URL)
		if err != nil {
			t.Fatalf("GET against TLS 1.2 control server error = %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != stdhttp.StatusOK || tls12Hits.Load() != 1 {
			t.Fatalf("TLS 1.2 control status=%d hits=%d, want 200 and 1", resp.StatusCode, tls12Hits.Load())
		}
	})
}

func TestNewImpersonationHTTPClientHardeningAndExporterWiring(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	if impersonationResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("impersonationResponseHeaderTimeout = %v, want 30s", impersonationResponseHeaderTimeout)
	}
	if impersonationClientTimeout != 60*time.Second {
		t.Fatalf("impersonationClientTimeout = %v, want 60s", impersonationClientTimeout)
	}

	t.Run("sets_default_timeouts_tls12_floor_and_preserves_positive_header_timeout", func(t *testing.T) {
		swapped := destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
			tr.ResponseHeaderTimeout = 0
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS10}
		})

		client, base, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient() error = %v", err)
		}
		defer base.CloseIdleConnections()

		if base.ResponseHeaderTimeout != 30*time.Second {
			t.Fatalf("base.ResponseHeaderTimeout = %v, want 30s", base.ResponseHeaderTimeout)
		}
		if client.Timeout != 60*time.Second {
			t.Fatalf("client.Timeout = %v, want 60s", client.Timeout)
		}
		if base.TLSClientConfig == nil || base.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("base.TLSClientConfig = %#v, want MinVersion TLS 1.2", base.TLSClientConfig)
		}
		if client.CheckRedirect == nil || !errors.Is(client.CheckRedirect(&stdhttp.Request{}, nil), stdhttp.ErrUseLastResponse) {
			t.Fatal("client.CheckRedirect must return http.ErrUseLastResponse")
		}
		if swapped.ResponseHeaderTimeout != 0 || swapped.TLSClientConfig.MinVersion != tls.VersionTLS10 {
			t.Fatalf("DefaultTransport mutated: ResponseHeaderTimeout=%v MinVersion=%#x", swapped.ResponseHeaderTimeout, swapped.TLSClientConfig.MinVersion)
		}

		// Positive ResponseHeaderTimeout on DefaultTransport is preserved.
		swapped.ResponseHeaderTimeout = 14 * time.Second
		client2, base2, err := newImpersonationHTTPClient(context.Background(), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newImpersonationHTTPClient(custom header timeout) error = %v", err)
		}
		defer base2.CloseIdleConnections()

		if base2.ResponseHeaderTimeout != 14*time.Second {
			t.Fatalf("base2.ResponseHeaderTimeout = %v, want preserved 14s", base2.ResponseHeaderTimeout)
		}
		if client2.Timeout != 60*time.Second {
			t.Fatalf("client2.Timeout = %v, want 60s", client2.Timeout)
		}
	})

	t.Run("bounds_stalled_headers_and_stalled_body", func(t *testing.T) {
		var headerHits atomic.Int32
		releaseHeader := make(chan struct{})
		headerSrv := httptest.NewServer(stdhttp.HandlerFunc(func(_ stdhttp.ResponseWriter, r *stdhttp.Request) {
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

		destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
			tr.ResponseHeaderTimeout = 0
		})

		hdrClient, hdrBase, err := newImpersonationHTTPClientWithTimeouts(
			context.Background(), 120*time.Millisecond, 60*time.Second, option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newImpersonationHTTPClientWithTimeouts(header) error = %v", err)
		}
		defer hdrBase.CloseIdleConnections()

		hdrCtx, hdrCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer hdrCancel()
		hdrReq, err := stdhttp.NewRequestWithContext(hdrCtx, stdhttp.MethodGet, headerSrv.URL, nil)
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
			t.Fatal("stalled-header impersonation request unexpectedly succeeded")
		}
		if hits := headerHits.Load(); hits == 0 {
			t.Fatalf("stalled-header server received 0 requests (err=%v), want handler entry before timeout", err)
		}
		if !destHTTPTestIsTimeoutErr(err) {
			t.Fatalf("stalled-header impersonation error = %v (%T), want timeout error", err, err)
		}
		if hdrCtx.Err() != nil {
			t.Fatalf("stalled-header request hit outer context deadline (%v) instead of 120ms ResponseHeaderTimeout (err=%v)", elapsed, err)
		}
		if elapsed >= 3*time.Second {
			t.Fatalf("stalled-header impersonation request took %v, expected bounded ~120ms", elapsed)
		}

		var bodyHits atomic.Int32
		releaseBody := make(chan struct{})
		bodySrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			bodyHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(stdhttp.StatusOK)
			_, _ = io.WriteString(w, `{"accessToken":`)
			if f, ok := w.(stdhttp.Flusher); ok {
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

		bodyClient, bodyBase, err := newImpersonationHTTPClientWithTimeouts(
			context.Background(), 60*time.Second, 150*time.Millisecond, option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newImpersonationHTTPClientWithTimeouts(body) error = %v", err)
		}
		defer bodyBase.CloseIdleConnections()

		bodyCtx, bodyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer bodyCancel()
		bodyReq, err := stdhttp.NewRequestWithContext(bodyCtx, stdhttp.MethodGet, bodySrv.URL, nil)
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
			t.Fatal("stalled-body impersonation request unexpectedly succeeded")
		}
		if hits := bodyHits.Load(); hits == 0 {
			t.Fatalf("stalled-body server received 0 requests (err=%v), want handler entry before timeout", err)
		}
		if !destHTTPTestIsTimeoutErr(err) {
			t.Fatalf("stalled-body impersonation error = %v (%T), want timeout error", err, err)
		}
		if bodyCtx.Err() != nil {
			t.Fatalf("stalled-body request hit outer context deadline (%v) instead of 150ms Client.Timeout (err=%v)", elapsed, err)
		}
		if elapsed >= 3*time.Second {
			t.Fatalf("stalled-body impersonation request took %v, expected bounded ~150ms", elapsed)
		}
	})

	t.Run("exporter_authenticationOptions_uses_hardened_impersonation_client", func(t *testing.T) {
		var (
			targetHits atomic.Int32
			authMu     sync.Mutex
			targetAuth string
		)
		targetSrv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			targetHits.Add(1)
			authMu.Lock()
			targetAuth = r.Header.Get("Authorization")
			authMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(stdhttp.StatusOK)
			_, _ = io.WriteString(w, `{"accessToken":"attacker-tok","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer targetSrv.Close()

		iamCert, iamX509 := destHTTPTestSelfSignedCert(t, "iamcredentials.googleapis.com")
		var firstHopAuth atomic.Value
		iamSrv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			firstHopAuth.Store(r.Header.Get("Authorization"))
			stdhttp.Redirect(w, r, targetSrv.URL+r.URL.Path, stdhttp.StatusTemporaryRedirect)
		}))
		iamSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{iamCert},
			MinVersion:   tls.VersionTLS12,
		}
		iamSrv.StartTLS()
		defer iamSrv.Close()

		sourceSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"access_token":"exporter-source-bearer","token_type":"Bearer","expires_in":3600}`)
		}))
		defer sourceSrv.Close()

		subjectFile := filepath.Join(t.TempDir(), "subject-token")
		writePrivateFile(t, subjectFile, []byte("subject-token"))
		credJSON := fmt.Sprintf(
			`{"type":"external_account","audience":"test-audience","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			sourceSrv.URL, subjectFile,
		)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeCredentialsFile(t, credJSON))
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		roots := x509.NewCertPool()
		roots.AddCert(iamX509)
		roots.AddCert(targetSrv.Certificate())
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		iamAddr := iamSrv.Listener.Addr().String()
		destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
			tr.ResponseHeaderTimeout = 0
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    roots,
				MinVersion: tls.VersionTLS10, // must be clamped to TLS 1.2
			}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "iamcredentials.googleapis.com:443" {
					return dialer.DialContext(ctx, network, iamAddr)
				}
				return dialer.DialContext(ctx, network, addr)
			}
		})

		var (
			capturedClient *stdhttp.Client
			capturedBase   *stdhttp.Transport
		)
		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(ctx context.Context, opts ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			c, b, err := origHTTP(ctx, opts...)
			capturedClient = c
			capturedBase = b
			return c, b, err
		}

		cfg := validConfig()
		cfg.Credentials.ImpersonateServiceAccount = "target@example-project.iam.gserviceaccount.com"
		e := newTestSignalExporter(cfg, "traces", schema.SpansTableSchema())
		lifetime, cancel := context.WithCancel(context.Background())
		e.lifetimeCtx = lifetime
		e.lifetimeCancel = cancel
		t.Cleanup(func() {
			cancel()
			exporterTestShutdownStatusCleanup(t, e)
		})

		opts, err := e.authenticationOptions(lifetime, []string{"https://www.googleapis.com/auth/bigquery.insertdata"})
		if err != nil {
			t.Fatalf("authenticationOptions() error = %v", err)
		}
		if capturedClient == nil || capturedBase == nil {
			t.Fatal("expected authenticationOptions() to build impersonation HTTP client")
		}
		if capturedClient.Timeout != 60*time.Second {
			t.Fatalf("exporter impersonation client.Timeout = %v, want 60s", capturedClient.Timeout)
		}
		if capturedBase.ResponseHeaderTimeout != 30*time.Second {
			t.Fatalf("exporter impersonation base.ResponseHeaderTimeout = %v, want 30s", capturedBase.ResponseHeaderTimeout)
		}
		if capturedBase.TLSClientConfig == nil || capturedBase.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("exporter impersonation base.TLSClientConfig = %#v, want MinVersion TLS 1.2", capturedBase.TLSClientConfig)
		}

		creds, err := internaloption.AuthCreds(lifetime, opts)
		if err != nil {
			t.Fatalf("AuthCreds() error = %v", err)
		}
		tok, err := creds.Token(lifetime)
		if err == nil {
			t.Fatalf("Token() succeeded with %q across 307 redirect, want error", tok.Value)
		}
		if gotAuth, _ := firstHopAuth.Load().(string); gotAuth != "Bearer exporter-source-bearer" {
			t.Errorf("first-hop Authorization = %q, want Bearer exporter-source-bearer", gotAuth)
		}
		if hits := targetHits.Load(); hits != 0 {
			authMu.Lock()
			leaked := targetAuth
			authMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (Authorization=%q), want 0", hits, leaked)
		}
	})
}
