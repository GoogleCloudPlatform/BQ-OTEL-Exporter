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
	"io"
	"math/big"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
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
	if mutate != nil {
		mutate(cloned)
	}
	stdhttp.DefaultTransport = cloned
	t.Cleanup(func() { stdhttp.DefaultTransport = orig })
	return cloned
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
	destHTTPTestSwapDefaultTransport(t, func(tr *stdhttp.Transport) {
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

	sourceCreds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: destHTTPTestTokenProvider("secret-source-bearer"),
	})
	client, base, err := newBigQueryHTTPClient(context.Background(), option.WithAuthCredentials(sourceCreds))
	if err != nil {
		t.Fatalf("newBigQueryHTTPClient() error = %v", err)
	}
	defer base.CloseIdleConnections()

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
