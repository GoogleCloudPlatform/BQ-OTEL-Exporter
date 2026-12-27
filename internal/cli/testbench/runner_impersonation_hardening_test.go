// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

func testbenchSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, *x509.Certificate) {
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

func testbenchWriteExternalAccountADC(t *testing.T, tokenURL string) string {
	t.Helper()
	dir := t.TempDir()
	subjectPath := filepath.Join(dir, "subject-token")
	if err := os.WriteFile(subjectPath, []byte("testbench-subject"), 0o600); err != nil {
		t.Fatalf("WriteFile(subject): %v", err)
	}
	adcPath := filepath.Join(dir, "adc.json")
	data := fmt.Sprintf(
		`{"type":"external_account","audience":"testbench-aud","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
		tokenURL, subjectPath,
	)
	if err := os.WriteFile(adcPath, []byte(data), 0o600); err != nil {
		t.Fatalf("WriteFile(adc): %v", err)
	}
	return adcPath
}

func TestBuildLiveRESTClientOptionsImpersonationHardening(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	sourceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"testbench-source-bearer","token_type":"Bearer","expires_in":3600}`)
	}))
	defer sourceSrv.Close()

	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", testbenchWriteExternalAccountADC(t, sourceSrv.URL))

	t.Run("uses_hardened_impersonation_client_and_refuses_307_redirect", func(t *testing.T) {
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
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"accessToken":"attacker-tok","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer targetSrv.Close()

		iamCert, iamX509 := testbenchSelfSignedCert(t, "iamcredentials.googleapis.com")
		var firstHopAuth atomic.Value
		iamSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			firstHopAuth.Store(r.Header.Get("Authorization"))
			http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		iamSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{iamCert},
			MinVersion:   tls.VersionTLS12,
		}
		iamSrv.StartTLS()
		defer iamSrv.Close()

		roots := x509.NewCertPool()
		roots.AddCert(iamX509)
		roots.AddCert(targetSrv.Certificate())

		origDefault := http.DefaultTransport
		cloned := origDefault.(*http.Transport).Clone()
		cloned.Proxy = nil
		cloned.ResponseHeaderTimeout = 0
		cloned.TLSClientConfig = &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS10,
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		iamAddr := iamSrv.Listener.Addr().String()
		cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "iamcredentials.googleapis.com:443" {
				return dialer.DialContext(ctx, network, iamAddr)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		http.DefaultTransport = cloned
		t.Cleanup(func() {
			cloned.CloseIdleConnections()
			http.DefaultTransport = origDefault
		})

		var capturedClient *http.Client
		origCtor := newTestbenchImpersonationClient
		t.Cleanup(func() { newTestbenchImpersonationClient = origCtor })
		newTestbenchImpersonationClient = func(ctx context.Context, scopes []string, opts ...option.ClientOption) (*http.Client, string, func(), error) {
			c, ep, cl, err := origCtor(ctx, scopes, opts...)
			capturedClient = c
			return c, ep, cl, err
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		opts, closeOpts, err := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
			ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com",
		})
		if err != nil {
			t.Fatalf("buildLiveRESTClientOptions() error = %v", err)
		}
		defer closeOpts()

		if capturedClient == nil {
			t.Fatal("expected buildLiveRESTClientOptions() to call newTestbenchImpersonationClient")
		}
		if capturedClient.Timeout != googlehttp.ImpersonationClientTimeout {
			t.Fatalf("testbench impersonation client.Timeout = %v, want %v", capturedClient.Timeout, googlehttp.ImpersonationClientTimeout)
		}
		if capturedClient.CheckRedirect == nil || !errors.Is(capturedClient.CheckRedirect(&http.Request{}, nil), http.ErrUseLastResponse) {
			t.Fatal("testbench impersonation client.CheckRedirect must return http.ErrUseLastResponse")
		}

		creds, err := internaloption.AuthCreds(ctx, opts)
		if err != nil {
			t.Fatalf("AuthCreds() error = %v", err)
		}
		tok, err := creds.Token(ctx)
		if err == nil {
			t.Fatalf("Token() succeeded with %q across 307 redirect, want error", tok.Value)
		}
		if gotAuth, _ := firstHopAuth.Load().(string); gotAuth != "Bearer testbench-source-bearer" {
			t.Errorf("first-hop Authorization = %q, want Bearer testbench-source-bearer", gotAuth)
		}
		if hits := targetHits.Load(); hits != 0 {
			authMu.Lock()
			leaked := targetAuth
			authMu.Unlock()
			t.Fatalf("redirect target received %d request(s) (Authorization=%q), want 0", hits, leaked)
		}
	})

	t.Run("rejects_tls11_only_iam_server_even_when_default_transport_lowered", func(t *testing.T) {
		iamCert, iamX509 := testbenchSelfSignedCert(t, "iamcredentials.googleapis.com")
		tls11Suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
		var (
			helloMu       sync.Mutex
			helloVersions []uint16
			iamHits       atomic.Int32
		)
		iamSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			iamHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accessToken":"downgraded-tok","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		iamBaseCfg := &tls.Config{
			Certificates: []tls.Certificate{iamCert},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS11,
			CipherSuites: tls11Suites,
		}
		iamSrv.TLS = iamBaseCfg.Clone()
		iamSrv.TLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			helloMu.Lock()
			helloVersions = append(helloVersions, chi.SupportedVersions...)
			helloMu.Unlock()
			return iamBaseCfg, nil
		}
		iamSrv.StartTLS()
		defer iamSrv.Close()

		roots := x509.NewCertPool()
		roots.AddCert(iamX509)

		origDefault := http.DefaultTransport
		cloned := origDefault.(*http.Transport).Clone()
		cloned.Proxy = nil
		cloned.TLSClientConfig = &tls.Config{
			RootCAs:      roots,
			MinVersion:   tls.VersionTLS10,
			CipherSuites: tls11Suites,
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		iamAddr := iamSrv.Listener.Addr().String()
		cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "iamcredentials.googleapis.com:443" {
				return dialer.DialContext(ctx, network, iamAddr)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		http.DefaultTransport = cloned
		t.Cleanup(func() {
			cloned.CloseIdleConnections()
			http.DefaultTransport = origDefault
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		opts, closeOpts, err := buildLiveRESTClientOptions(ctx, RunnerConfig{Mode: ModeLive}, "", &bigqueryexporter.CredentialsConfig{
			ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com",
		})
		if err != nil {
			t.Fatalf("buildLiveRESTClientOptions() error = %v", err)
		}
		defer closeOpts()

		creds, err := internaloption.AuthCreds(ctx, opts)
		if err != nil {
			t.Fatalf("AuthCreds() error = %v", err)
		}
		if tok, err := creds.Token(ctx); err == nil {
			t.Fatalf("Token() against TLS 1.1-only IAM server unexpectedly succeeded with %q", tok.Value)
		}
		if hits := iamHits.Load(); hits != 0 {
			t.Fatalf("TLS 1.1-only IAM server hits = %d, want 0", hits)
		}
		helloMu.Lock()
		offered := append([]uint16(nil), helloVersions...)
		helloMu.Unlock()
		if len(offered) == 0 {
			t.Fatal("TLS 1.1-only IAM server observed no ClientHello versions")
		}
		for _, v := range offered {
			if v < tls.VersionTLS12 {
				t.Fatalf("ClientHello offered legacy version %#x (all=%v), want >= TLS 1.2", v, offered)
			}
		}
		if cloned.TLSClientConfig.MinVersion != tls.VersionTLS10 {
			t.Fatalf("DefaultTransport.TLSClientConfig.MinVersion mutated to %#x, want TLS 1.0", cloned.TLSClientConfig.MinVersion)
		}
	})
}
