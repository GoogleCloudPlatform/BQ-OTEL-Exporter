// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"go.uber.org/goleak"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
)

func resetAmbientAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
}

func startConnTrackedServer(t *testing.T) (*httptest.Server, *lifecycleConnections) {
	t.Helper()
	conns := &lifecycleConnections{done: make(chan struct{})}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = conns.state
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, conns
}

func openKeepAliveConn(t *testing.T, rt http.RoundTripper, targetURL string, conns *lifecycleConnections) {
	t.Helper()
	resp, err := (&http.Client{Transport: rt}).Get(targetURL)
	if err != nil {
		t.Fatalf("GET %s failed: %v", targetURL, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if gotOpen, gotClosed := conns.opened.Load(), conns.closed.Load(); gotOpen != 1 || gotClosed != 0 {
		t.Fatalf("before cleanup: opened=%d closed=%d, want 1 and 0 (keep-alive pooled)", gotOpen, gotClosed)
	}
}

const googleHTTPTestWaitTimeout = 2 * time.Second

func waitHTTPTestSignalUntil(ch <-chan struct{}, deadline time.Time) bool {
	select {
	case <-ch:
		return true
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

func awaitHTTPTestSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	if !waitHTTPTestSignalUntil(ch, time.Now().Add(timeout)) {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func awaitHTTPTestValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed while waiting for %s", what)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
		var zero T
		return zero
	}
}

func drainHTTPTestValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case _, ok := <-ch:
		if !ok {
			t.Errorf("channel closed while waiting for %s during cleanup", what)
		}
	case <-timer.C:
		t.Errorf("timed out after %v waiting for %s during cleanup", timeout, what)
	}
}

func waitConnClosed(t *testing.T, name string, conns *lifecycleConnections) {
	t.Helper()
	if !waitHTTPTestSignalUntil(conns.done, time.Now().Add(googleHTTPTestWaitTimeout)) {
		t.Fatalf("%s connection still open after cleanup: opened=%d closed=%d", name, conns.opened.Load(), conns.closed.Load())
	}
	if gotOpen, gotClosed := conns.opened.Load(), conns.closed.Load(); gotOpen != 1 || gotClosed != 1 {
		t.Fatalf("%s after cleanup: opened=%d closed=%d, want 1 and 1", name, gotOpen, gotClosed)
	}
}

func TestHasAuthOption(t *testing.T) {
	cases := []struct {
		name     string
		opts     []option.ClientOption
		expected bool
	}{
		{
			name:     "empty options",
			opts:     nil,
			expected: false,
		},
		{
			name:     "non-auth option endpoint",
			opts:     []option.ClientOption{option.WithEndpoint("https://example.com")},
			expected: false,
		},
		{
			name:     "without authentication",
			opts:     []option.ClientOption{option.WithoutAuthentication()},
			expected: true,
		},
		{
			name:     "with api key",
			opts:     []option.ClientOption{option.WithAPIKey("fake-key")},
			expected: true,
		},
		{
			name:     "with auth credentials file",
			opts:     []option.ClientOption{option.WithAuthCredentialsFile(option.ServiceAccount, "/nonexistent/sa.json")},
			expected: true,
		},
		{
			name: "mixed options containing auth",
			opts: []option.ClientOption{
				option.WithEndpoint("https://example.com"),
				option.WithoutAuthentication(),
			},
			expected: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hasAuthOption(tc.opts)
			if got != tc.expected {
				t.Fatalf("hasAuthOption(%v) = %v; want %v", tc.opts, got, tc.expected)
			}
		})
	}
}

func TestNewClientWithoutAuthentication(t *testing.T) {
	resetAmbientAuthEnv(t)
	ctx := context.Background()
	client, endpoint, cleanup, err := NewClient(ctx, nil, option.WithoutAuthentication(), option.WithEndpoint("https://bigquery.googleapis.com/"))
	if err != nil {
		t.Fatalf("NewClient with WithoutAuthentication failed: %v", err)
	}
	defer cleanup()

	if client == nil {
		t.Fatal("expected non-nil client")
	}
	if endpoint == "" {
		t.Fatal("expected non-empty endpoint")
	}
}

func TestNewClientWithHTTPClient(t *testing.T) {
	resetAmbientAuthEnv(t)
	ctx := context.Background()
	customClient := &http.Client{}
	client, _, cleanup, err := NewClient(ctx, nil, option.WithHTTPClient(customClient))
	if err != nil {
		t.Fatalf("NewClient with WithHTTPClient failed: %v", err)
	}
	defer cleanup()

	if client != customClient {
		t.Fatalf("expected client to match customClient; got %v, want %v", client, customClient)
	}
}

func TestLazyCredentialsEmptySliceAndMissingHome(t *testing.T) {
	t.Run("explicit empty slice does not fall back to ADC", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte{})
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		_, err = creds.ProjectID(context.Background())
		var synErr *json.SyntaxError
		if !errors.As(err, &synErr) {
			t.Fatalf("ProjectID() with explicit empty JSON slice = %v; want *json.SyntaxError without ADC fallback", err)
		}
	})

	t.Run("empty HOME never reads CWD .config/gcloud", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		tmp := t.TempDir()
		adcDir := filepath.Join(tmp, ".config", "gcloud")
		if err := os.MkdirAll(adcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		poison := `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok","quota_project_id":"poison-cwd-project"}`
		if err := os.WriteFile(filepath.Join(adcDir, "application_default_credentials.json"), []byte(poison), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(tmp)
		t.Setenv("HOME", "")
		t.Setenv("APPDATA", "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		pid, _ := creds.QuotaProjectID(ctx)
		if pid == "poison-cwd-project" {
			t.Fatal("Credentials() read relative CWD .config/gcloud/application_default_credentials.json when HOME was empty")
		}
	})
}

func TestTokenConnectionTraceClosesObservedConnections(t *testing.T) {
	t.Run("closes_synthetic_connections", func(t *testing.T) {
		trace, closeConns := tokenConnectionTrace()
		c1, c2 := net.Pipe()
		defer func() {
			_ = c1.Close()
			_ = c2.Close()
		}()
		if err := c1.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline() error = %v", err)
		}

		trace.GotConn(httptrace.GotConnInfo{Conn: c1})
		closeConns()

		if _, err := c1.Write([]byte("ping")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Write() after closeConnections = %v, want io.ErrClosedPipe", err)
		}
	})

	t.Run("captures_real_http_client_connection", func(t *testing.T) {
		conns := &lifecycleConnections{done: make(chan struct{})}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.Config.ConnState = conns.state
		srv.Start()
		defer srv.Close()

		tr := &http.Transport{}
		defer tr.CloseIdleConnections()
		trace, closeConns := tokenConnectionTrace()
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatalf("GET %s failed: %v", srv.URL, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		if gotOpen, gotClosed := conns.opened.Load(), conns.closed.Load(); gotOpen != 1 || gotClosed != 0 {
			t.Fatalf("before closeConns: opened=%d closed=%d, want 1 and 0 (keep-alive pooled)", gotOpen, gotClosed)
		}

		closeConns()

		if !waitHTTPTestSignalUntil(conns.done, time.Now().Add(googleHTTPTestWaitTimeout)) {
			t.Fatalf("connection still open after closeConns: opened=%d closed=%d", conns.opened.Load(), conns.closed.Load())
		}
		if gotOpen, gotClosed := conns.opened.Load(), conns.closed.Load(); gotOpen != 1 || gotClosed != 1 {
			t.Fatalf("after closeConns: opened=%d closed=%d, want 1 and 1", gotOpen, gotClosed)
		}
	})
}

func TestLazyCredentialsValidationAndTokenPaths(t *testing.T) {
	t.Run("missing_google_application_credentials_file", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "does-not-exist.json"))
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Token() with missing GOOGLE_APPLICATION_CREDENTIALS = %v; want os.ErrNotExist", err)
		}
	})

	t.Run("missing_type_field_in_json", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte(`{}`))
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		_, err = creds.Token(context.Background())
		if err == nil || !strings.Contains(err.Error(), "missing 'type' field") {
			t.Fatalf("Token() = %v, want error containing %q", err, "missing 'type' field")
		}
	})

	t.Run("unsupported_credentials_type", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte(`{"type":"custom_unsupported"}`))
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		_, err = creds.Token(context.Background())
		if err == nil || !strings.Contains(err.Error(), "unsupported credentials type") {
			t.Fatalf("Token() = %v, want error containing %q", err, "unsupported credentials type")
		}
	})

	t.Run("external_account_malformed_credential_source", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte(`{"type":"external_account","credential_source":"not-an-object"}`))
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		_, err = creds.Token(context.Background())
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			t.Fatalf("Token() with malformed external_account credential_source = %v; want *json.UnmarshalTypeError", err)
		}
	})

	t.Run("external_account_certificate_enables_token_connection_closing", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		cert, _ := lifecycleTLSCertificate(t)
		keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
		}

		tmp := t.TempDir()
		certPath := filepath.Join(tmp, "workload.pem")
		keyPath := filepath.Join(tmp, "workload.key")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		certConfigPath := filepath.Join(tmp, "cert_config.json")
		certCfgJSON := `{"version":1,"cert_configs":{"workload":{"cert_path":"` + filepath.ToSlash(certPath) + `","key_path":"` + filepath.ToSlash(keyPath) + `"}}}`
		if err := os.WriteFile(certConfigPath, []byte(certCfgJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		credJSON := `{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"certificate_config_location":"` + filepath.ToSlash(certConfigPath) + `"}}}`

		customClient := &http.Client{}
		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: customClient,
			},
			data: []byte(credJSON),
		}
		loaded, err := lazy.load()
		if err != nil {
			t.Fatalf("lazy.load() unexpected error = %v", err)
		}
		if loaded == nil {
			t.Fatal("lazy.load() returned nil credentials")
		}
		if !lazy.closeTokenConnections {
			t.Fatal("expected external_account with certificate source to enable closeTokenConnections")
		}
		if lazy.detect.Client != customClient {
			t.Fatal("expected external_account with explicit certificate_config_location to preserve custom detect.Client")
		}
	})

	t.Run("lazy_token_traces_and_closes_when_closeTokenConnections_enabled", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		conns := &lifecycleConnections{done: make(chan struct{})}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.Config.ConnState = conns.state
		srv.Start()
		defer srv.Close()

		tr := &http.Transport{}
		defer tr.CloseIdleConnections()
		var sawTrace bool
		lazy := &lazyCredentials{closeTokenConnections: true}
		lazy.once.Do(func() {
			lazy.creds = auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: tokenProviderFunc(func(ctx context.Context) (*auth.Token, error) {
					sawTrace = httptrace.ContextClientTrace(ctx) != nil
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
					if err != nil {
						return nil, err
					}
					resp, err := (&http.Client{Transport: tr}).Do(req)
					if err != nil {
						return nil, err
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if gotOpen, gotClosed := conns.opened.Load(), conns.closed.Load(); gotOpen != 1 || gotClosed != 0 {
						t.Errorf("during TokenProvider: opened=%d closed=%d, want 1 and 0 before deferred close", gotOpen, gotClosed)
					}
					return &auth.Token{Value: "traced-tok", Expiry: time.Now().Add(time.Hour)}, nil
				}),
			})
		})
		tok, err := lazy.Token(context.Background())
		if err != nil {
			t.Fatalf("lazy.Token() error = %v", err)
		}
		if tok.Value != "traced-tok" || !sawTrace {
			t.Fatalf("lazy.Token() = (%q, sawTrace=%v), want (traced-tok, true)", tok.Value, sawTrace)
		}
		if !waitHTTPTestSignalUntil(conns.done, time.Now().Add(googleHTTPTestWaitTimeout)) {
			t.Fatalf("token connection still open after lazy.Token() returned: opened=%d closed=%d", conns.opened.Load(), conns.closed.Load())
		}
		if gotOpen, gotClosed := conns.opened.Load(), conns.closed.Load(); gotOpen != 1 || gotClosed != 1 {
			t.Fatalf("after lazy.Token(): opened=%d closed=%d, want 1 and 1", gotOpen, gotClosed)
		}
	})

	t.Run("home_without_adc_file_falls_back_to_detect_default", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		const wantScope = "https://www.googleapis.com/auth/bigquery"
		const wantToken = "metadata-fallback-token"
		var metadataHits atomic.Int32
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Metadata-Flavor"); got != "Google" {
				t.Errorf("Metadata-Flavor = %q, want %q", got, "Google")
			}
			w.Header().Set("Metadata-Flavor", "Google")
			if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" {
				http.NotFound(w, r)
				return
			}
			if gotScope := r.URL.Query().Get("scopes"); gotScope != wantScope {
				t.Errorf("metadata token scopes = %q, want %q", gotScope, wantScope)
			}
			metadataHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"` + wantToken + `","token_type":"Bearer","expires_in":3600}`))
		}))
		defer metaSrv.Close()

		t.Setenv("HOME", t.TempDir())
		// An empty APPDATA would point the Windows ADC lookup at the working directory.
		t.Setenv("APPDATA", t.TempDir())
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(metaSrv.URL, "http://"))

		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{wantScope},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		tok, err := creds.Token(ctx)
		if err != nil {
			t.Fatalf("Token() via DetectDefault metadata fallback failed: %v", err)
		}
		if tok.Value != wantToken {
			t.Fatalf("Token().Value = %q, want %q", tok.Value, wantToken)
		}
		if got := metadataHits.Load(); got != 1 {
			t.Fatalf("metadata token hits = %d, want 1", got)
		}
	})
}

func TestDefaultTransportAndCertificateErrorPaths(t *testing.T) {
	t.Run("non_configurable_default_transport_rejected", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		orig := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = orig })
		http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("unused")
		})

		if _, err := newBase(); err == nil || !strings.Contains(err.Error(), "not configurable") {
			t.Fatalf("newBase() = %v, want not configurable error", err)
		}
		if _, _, err := Credentials(credentials.DetectOptions{}, nil); err == nil || !strings.Contains(err.Error(), "not configurable") {
			t.Fatalf("Credentials() = %v, want not configurable error", err)
		}
		if _, _, _, err := NewClient(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "not configurable") {
			t.Fatalf("NewClient() (ADC path) = %v, want not configurable error", err)
		}
		if _, _, _, err := NewClient(context.Background(), nil, option.WithoutAuthentication()); err == nil || !strings.Contains(err.Error(), "not configurable") {
			t.Fatalf("NewClient() (explicit auth path) = %v, want not configurable error", err)
		}
	})

	t.Run("configureAPICertificate_handles_nil_option_and_nil_tls_config", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		base := &http.Transport{}
		called := false
		opts := []option.ClientOption{
			nil,
			option.WithClientCertSource(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				called = true
				return &tls.Certificate{}, nil
			}),
		}
		if err := configureAPICertificate(base, opts); err != nil {
			t.Fatalf("configureAPICertificate() error = %v", err)
		}
		if base.TLSClientConfig == nil || base.TLSClientConfig.GetClientCertificate == nil {
			t.Fatal("expected TLSClientConfig.GetClientCertificate to be populated")
		}
		if _, err := base.TLSClientConfig.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatalf("GetClientCertificate() error = %v", err)
		}
		if !called {
			t.Fatal("expected custom ClientCertSource callback to be invoked")
		}
	})

	t.Run("configureAPICertificate_error_cleans_up_newClient", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		authSrv, authConns := startConnTrackedServer(t)
		apiSrv, apiConns := startConnTrackedServer(t)
		sentinel := errors.New("certificate provider initialization failed")
		origAuthClient := newAuthHTTPClient
		origAPITransport := newAPITransport
		t.Cleanup(func() {
			newAuthHTTPClient = origAuthClient
			newAPITransport = origAPITransport
		})

		var authClientCalls atomic.Int32
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			if authClientCalls.Add(1) == 1 {
				// Open a keep-alive connection on Credentials()'s owned base transport,
				// then let Credentials() succeed on the ADC path.
				openKeepAliveConn(t, opts.BaseRoundTripper, authSrv.URL, authConns)
				return origAuthClient(opts)
			}
			// Open a keep-alive connection on NewClient()'s API base transport,
			// then fail inside configureAPICertificate().
			openKeepAliveConn(t, opts.BaseRoundTripper, apiSrv.URL, apiConns)
			return nil, sentinel
		}
		var transportCalled atomic.Bool
		newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
			transportCalled.Store(true)
			return origAPITransport(ctx, base, opts...)
		}

		client, endpoint, cleanup, err := NewClient(context.Background(), []string{"https://www.googleapis.com/auth/bigquery"})
		if !errors.Is(err, sentinel) {
			t.Fatalf("NewClient() error = %v, want %v", err, sentinel)
		}
		if client != nil || endpoint != "" || cleanup != nil {
			t.Fatalf("NewClient() on configureAPICertificate error = (%v, %q, %v), want nil/empty", client, endpoint, cleanup != nil)
		}
		if transportCalled.Load() {
			t.Fatal("newAPITransport was called despite configureAPICertificate failure")
		}
		if got := authClientCalls.Load(); got != 2 {
			t.Fatalf("newAuthHTTPClient calls = %d, want 2 (Credentials + configureAPICertificate)", got)
		}
		waitConnClosed(t, "Credentials auth pool", authConns)
		waitConnClosed(t, "NewClient API pool", apiConns)
	})

	t.Run("credentials_auth_client_error_and_mtls_provider", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		origAuthClient := newAuthHTTPClient
		t.Cleanup(func() { newAuthHTTPClient = origAuthClient })

		errSrv, errConns := startConnTrackedServer(t)
		sentinel := errors.New("ambient client certificate config invalid")
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			openKeepAliveConn(t, opts.BaseRoundTripper, errSrv.URL, errConns)
			return nil, sentinel
		}
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if !errors.Is(err, sentinel) || creds != nil || cleanup != nil {
			t.Fatalf("Credentials() on auth client error = (%v, %v, %v), want sentinel error", creds, cleanup != nil, err)
		}
		waitConnClosed(t, "Credentials failed auth pool", errConns)

		var (
			gotCertProvider bool
			capturedBase    *http.Transport
		)
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			capturedBase = opts.BaseRoundTripper.(*http.Transport)
			capturedBase.TLSClientConfig = nil
			opts.ClientCertProvider = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				gotCertProvider = true
				return &tls.Certificate{}, nil
			}
			return &http.Client{Transport: opts.BaseRoundTripper}, nil
		}

		creds, cleanup, err = Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`))
		if err != nil {
			t.Fatalf("Credentials() with resolved ClientCertProvider error = %v", err)
		}
		defer cleanup()
		if creds == nil {
			t.Fatal("Credentials() returned nil credentials")
		}
		if capturedBase == nil || capturedBase.TLSClientConfig == nil || capturedBase.TLSClientConfig.GetClientCertificate == nil {
			t.Fatal("expected Credentials() to initialize TLSClientConfig.GetClientCertificate on cloned base transport")
		}
		if _, err := capturedBase.TLSClientConfig.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatalf("GetClientCertificate() error = %v", err)
		}
		if !gotCertProvider {
			t.Fatal("expected Credentials() to install resolved ClientCertProvider callback")
		}

		// Verify Token() targets the mTLS token endpoint without hitting the network.
		var gotTokenURL string
		proxyErr := errors.New("intercepted token request")
		capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
			gotTokenURL = req.URL.String()
			return nil, proxyErr
		}
		if _, err := creds.Token(context.Background()); !errors.Is(err, proxyErr) {
			t.Fatalf("creds.Token() error = %v, want wrapped %v", err, proxyErr)
		}
		if gotTokenURL != credentials.GoogleMTLSTokenURL {
			t.Fatalf("mTLS token URL = %q, want %q", gotTokenURL, credentials.GoogleMTLSTokenURL)
		}
	})

	t.Run("mtls_and_non_default_universe_conflict_fails_configureAPICertificate_and_newClient", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		opts := []option.ClientOption{
			option.WithoutAuthentication(),
			option.WithUniverseDomain("custom.universe.example"),
			option.WithClientCertSource(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			}),
		}
		if err := configureAPICertificate(&http.Transport{}, opts); err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("configureAPICertificate() error = %v, want mTLS/universe conflict error", err)
		}
		_, _, _, err := NewClient(context.Background(), nil, opts...)
		if err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("NewClient() error = %v, want mTLS/universe conflict error", err)
		}
	})
}

type policyCall struct {
	credType credentials.CredType
	data     string
}

// recordingPolicy records every credential it inspects and rejects the
// credential types in reject with the returned sentinel.
func recordingPolicy(reject ...credentials.CredType) (CredentialsPolicy, *[]policyCall, error) {
	sentinel := errors.New("credential rejected by policy")
	var calls []policyCall
	policy := func(credType credentials.CredType, data []byte) error {
		calls = append(calls, policyCall{credType: credType, data: string(data)})
		for _, rejected := range reject {
			if credType == rejected {
				return sentinel
			}
		}
		return nil
	}
	return policy, &calls, sentinel
}

func TestCredentialsWithPolicy(t *testing.T) {
	const gdchJSON = `{"type":"gdch_service_account","project":"p","name":"n","token_uri":"http://127.0.0.1:1/token"}`
	const userJSON = `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok","quota_project_id":"policy-quota-project"}`
	scopes := []string{"https://www.googleapis.com/auth/bigquery"}

	// isolateADC points every application default credentials location at
	// empty temporary directories and returns the directory standing in for
	// HOME and APPDATA.
	isolateADC := func(t *testing.T) string {
		t.Helper()
		resetAmbientAuthEnv(t)
		home := t.TempDir()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("HOME", home)
		t.Setenv("APPDATA", home)
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
		return home
	}
	assertRejected := func(t *testing.T, creds *auth.Credentials, sentinel error) {
		t.Helper()
		if _, err := creds.QuotaProjectID(context.Background()); !errors.Is(err, sentinel) {
			t.Fatalf("QuotaProjectID() error = %v, want policy error %v", err, sentinel)
		}
		if _, err := creds.Token(context.Background()); !errors.Is(err, sentinel) {
			t.Fatalf("Token() error = %v, want policy error %v", err, sentinel)
		}
		if _, err := creds.UniverseDomain(context.Background()); !errors.Is(err, sentinel) {
			t.Fatalf("UniverseDomain() error = %v, want policy error %v", err, sentinel)
		}
	}

	t.Run("google_application_credentials_file_without_json_suffix", func(t *testing.T) {
		isolateADC(t)
		adcPath := filepath.Join(t.TempDir(), "credentials")
		if err := os.WriteFile(adcPath, []byte(gdchJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
		policy, calls, sentinel := recordingPolicy(credentials.GDCHServiceAccount)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes, STSAudience: "aud"}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		assertRejected(t, creds, sentinel)
		if want := []policyCall{{credentials.GDCHServiceAccount, gdchJSON}}; !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("gcloud_well_known_file", func(t *testing.T) {
		home := isolateADC(t)
		for _, dir := range []string{filepath.Join(home, ".config", "gcloud"), filepath.Join(home, "gcloud")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "application_default_credentials.json"), []byte(gdchJSON), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		policy, calls, sentinel := recordingPolicy(credentials.GDCHServiceAccount)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes, STSAudience: "aud"}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		assertRejected(t, creds, sentinel)
		if want := []policyCall{{credentials.GDCHServiceAccount, gdchJSON}}; !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("explicit_json", func(t *testing.T) {
		isolateADC(t)
		policy, calls, sentinel := recordingPolicy(credentials.GDCHServiceAccount)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes, STSAudience: "aud"}, []byte(gdchJSON), policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		assertRejected(t, creds, sentinel)
		if want := []policyCall{{credentials.GDCHServiceAccount, gdchJSON}}; !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("impersonation_chain_sources", func(t *testing.T) {
		isolateADC(t)
		wrap := func(source string) string {
			return `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + source + `}`
		}
		middle := wrap(gdchJSON)
		outer := wrap(middle)
		adcPath := filepath.Join(t.TempDir(), "impersonated")
		if err := os.WriteFile(adcPath, []byte(outer), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
		policy, calls, sentinel := recordingPolicy(credentials.GDCHServiceAccount)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes, STSAudience: "aud"}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		assertRejected(t, creds, sentinel)
		want := []policyCall{
			{credentials.ImpersonatedServiceAccount, outer},
			{credentials.ImpersonatedServiceAccount, middle},
			{credentials.GDCHServiceAccount, gdchJSON},
		}
		if !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("malformed_impersonation_source_fails_closed", func(t *testing.T) {
		isolateADC(t)
		data := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://example.invalid","source_credentials":"not-an-object"}`
		policy, calls, _ := recordingPolicy()
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes}, []byte(data), policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		_, err = creds.QuotaProjectID(context.Background())
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) || !strings.Contains(err.Error(), "source_credentials") {
			t.Fatalf("QuotaProjectID() error = %v, want source_credentials *json.UnmarshalTypeError", err)
		}
		if want := []policyCall{{credentials.ImpersonatedServiceAccount, data}}; !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("accepted_credentials_load_once", func(t *testing.T) {
		isolateADC(t)
		adcPath := filepath.Join(t.TempDir(), "adc")
		if err := os.WriteFile(adcPath, []byte(userJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
		policy, calls, _ := recordingPolicy(credentials.GDCHServiceAccount)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		for range 2 {
			got, err := creds.QuotaProjectID(context.Background())
			if err != nil || got != "policy-quota-project" {
				t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "policy-quota-project")
			}
		}
		if want := []policyCall{{credentials.AuthorizedUser, userJSON}}; !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("credential_file_found_by_default_detection", func(t *testing.T) {
		isolateADC(t)
		orig := detectDefaultCredentials
		t.Cleanup(func() { detectDefaultCredentials = orig })
		var detectCalls int
		detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
			detectCalls++
			return credentials.NewCredentialsFromJSON(credentials.AuthorizedUser, []byte(userJSON), opts)
		}
		policy, calls, sentinel := recordingPolicy(credentials.AuthorizedUser)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		assertRejected(t, creds, sentinel)
		if detectCalls != 1 {
			t.Fatalf("default detection calls = %d, want 1", detectCalls)
		}
		if want := []policyCall{{credentials.AuthorizedUser, userJSON}}; !slicesEqualPolicyCalls(*calls, want) {
			t.Fatalf("policy calls = %+v, want %+v", *calls, want)
		}
	})

	t.Run("metadata_credentials_without_json_are_not_inspected", func(t *testing.T) {
		isolateADC(t)
		orig := detectDefaultCredentials
		t.Cleanup(func() { detectDefaultCredentials = orig })
		detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
			return auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
					return &auth.Token{Value: "metadata-token", Type: "Bearer"}, nil
				}),
			}), nil
		}
		policy, calls, _ := recordingPolicy(credentials.AuthorizedUser, credentials.GDCHServiceAccount)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()
		tok, err := creds.Token(context.Background())
		if err != nil || tok.Value != "metadata-token" {
			t.Fatalf("Token() = (%v, %v), want metadata-token", tok, err)
		}
		if len(*calls) != 0 {
			t.Fatalf("policy calls = %+v, want none for credentials without JSON", *calls)
		}
	})
}

func TestWellKnownCredentialsFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	want := filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
	if runtime.GOOS == "windows" {
		want = filepath.Join(home, "gcloud", "application_default_credentials.json")
	}
	if got := WellKnownCredentialsFile(); got != want {
		t.Fatalf("WellKnownCredentialsFile() = %q, want %q", got, want)
	}

	t.Setenv("HOME", "")
	t.Setenv("APPDATA", "")
	got := WellKnownCredentialsFile()
	if runtime.GOOS == "windows" {
		if got != "" {
			t.Fatalf("WellKnownCredentialsFile() without APPDATA = %q, want empty", got)
		}
		return
	}
	// Without HOME the current user's home directory is used, never the
	// working directory.
	if got != "" && !filepath.IsAbs(got) {
		t.Fatalf("WellKnownCredentialsFile() without HOME = %q, want an absolute path or empty", got)
	}
}

func slicesEqualPolicyCalls(got, want []policyCall) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// newServiceAccountKeyFile writes a service_account key that declares
// universeDomain, or omits universe_domain when it is empty, and returns the
// file path. NewClient signs a self-signed JWT with the key, so its token_uri
// is never contacted.
func newServiceAccountKeyFile(t *testing.T, key *rsa.PrivateKey, universeDomain string) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() = %v", err)
	}
	file := map[string]string{
		"type":           "service_account",
		"project_id":     "test-project",
		"private_key_id": "test-key-id",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "exporter@test-project.iam.gserviceaccount.com",
		"client_id":      "1234567890",
		"token_uri":      "http://127.0.0.1:1/token",
	}
	if universeDomain != "" {
		file["universe_domain"] = universeDomain
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("json.Marshal(service account key) = %v", err)
	}
	path := filepath.Join(t.TempDir(), "service-account.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("os.WriteFile(%q) = %v", path, err)
	}
	return path
}

// apiRequests records the requests that reach a test API server.
type apiRequests struct {
	count         atomic.Int32
	authorization atomic.Value // Authorization header of the latest request
}

func (r *apiRequests) lastAuthorization() string {
	s, _ := r.authorization.Load().(string)
	return s
}

func startRecordingAPIServer(t *testing.T) (*httptest.Server, *apiRequests) {
	t.Helper()
	got := &apiRequests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.count.Add(1)
		got.authorization.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

// getThroughADCClient sends one GET to srv through a NewClient that resolves
// application default credentials. It returns the error from NewClient or
// from the request.
func getThroughADCClient(srv *httptest.Server, opts ...option.ClientOption) error {
	opts = append([]option.ClientOption{option.WithEndpoint(srv.URL)}, opts...)
	client, _, cleanup, err := NewClient(context.Background(),
		[]string{"https://www.googleapis.com/auth/devstorage.read_write"}, opts...)
	if err != nil {
		return err
	}
	defer cleanup()
	resp, err := client.Get(srv.URL)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// TestNewClientADCKeepsCredentialUniverseDomain proves that the universe
// domain configured for the API never replaces the universe domain that
// application default credentials declare. Credentials from another universe
// must fail closed before any request, and so any bearer token, leaves the
// client.
func TestNewClientADCKeepsCredentialUniverseDomain(t *testing.T) {
	const configuredUniverse = "apis-tpclp.goog"

	isolateADC := func(t *testing.T) {
		t.Helper()
		resetAmbientAuthEnv(t)
		home := t.TempDir()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("HOME", home)
		t.Setenv("APPDATA", home)
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	}
	assertFailedClosed := func(t *testing.T, err error, got *apiRequests) {
		t.Helper()
		if n := got.count.Load(); n != 0 {
			t.Fatalf("API server received %d request(s) with Authorization %.24q (request error %v); want none",
				n, got.lastAuthorization(), err)
		}
		if err == nil || !strings.Contains(err.Error(), "does not match the universe domain found in the credentials") {
			t.Fatalf("request error = %v, want a universe domain mismatch", err)
		}
	}
	assertSentOnce := func(t *testing.T, err error, got *apiRequests) string {
		t.Helper()
		if err != nil {
			t.Fatalf("request error = %v, want nil", err)
		}
		if n := got.count.Load(); n != 1 {
			t.Fatalf("API server received %d request(s), want 1", n)
		}
		token, ok := strings.CutPrefix(got.lastAuthorization(), "Bearer ")
		if !ok {
			t.Fatalf("Authorization = %q, want a Bearer token", got.lastAuthorization())
		}
		return token
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() = %v", err)
	}
	for _, tc := range []struct {
		name         string
		keyUniverse  string // empty omits universe_domain, which means googleapis.com
		wantRejected bool
	}{
		{name: "service_account_key_from_default_universe_fails_closed", keyUniverse: "googleapis.com", wantRejected: true},
		{name: "service_account_key_without_universe_fails_closed", wantRejected: true},
		{name: "service_account_key_from_configured_universe_succeeds", keyUniverse: configuredUniverse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateADC(t)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", newServiceAccountKeyFile(t, key, tc.keyUniverse))
			srv, got := startRecordingAPIServer(t)

			err := getThroughADCClient(srv, option.WithUniverseDomain(configuredUniverse))
			if tc.wantRejected {
				assertFailedClosed(t, err, got)
				return
			}
			// A service account key signs a self-signed JWT locally.
			if token := assertSentOnce(t, err, got); strings.Count(token, ".") != 2 {
				t.Fatalf("Bearer token = %q, want a self-signed JWT", token)
			}
		})
	}

	// stubAmbientADC replaces the remaining default detection, which finds
	// metadata server and workload credentials, with credentials that declare
	// universe. As in the credential loaders, a non-empty
	// DetectOptions.UniverseDomain replaces the declared universe domain. The
	// returned function reports the universe domain that detection received.
	stubAmbientADC := func(t *testing.T, universe string) func() string {
		t.Helper()
		var requested atomic.Value
		orig := detectDefaultCredentials
		t.Cleanup(func() { detectDefaultCredentials = orig })
		detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
			requested.Store(opts.UniverseDomain)
			effective := universe
			if opts.UniverseDomain != "" {
				effective = opts.UniverseDomain
			}
			return auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
					return &auth.Token{Value: "ambient-token", Type: "Bearer", Expiry: time.Now().Add(time.Hour)}, nil
				}),
				UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
					return effective, nil
				}),
			}), nil
		}
		return func() string {
			s, ok := requested.Load().(string)
			if !ok {
				t.Fatal("default credential detection was not called")
			}
			return s
		}
	}

	t.Run("ambient_credentials_from_configured_universe_succeed", func(t *testing.T) {
		isolateADC(t)
		requested := stubAmbientADC(t, configuredUniverse)
		srv, got := startRecordingAPIServer(t)

		err := getThroughADCClient(srv, option.WithUniverseDomain(configuredUniverse))
		if token := assertSentOnce(t, err, got); token != "ambient-token" {
			t.Fatalf("Bearer token = %q, want %q", token, "ambient-token")
		}
		if u := requested(); u != "" {
			t.Fatalf("DetectOptions.UniverseDomain = %q, want empty", u)
		}
	})

	t.Run("ambient_credentials_from_default_universe_fail_closed", func(t *testing.T) {
		isolateADC(t)
		requested := stubAmbientADC(t, "googleapis.com")
		srv, got := startRecordingAPIServer(t)

		assertFailedClosed(t, getThroughADCClient(srv, option.WithUniverseDomain(configuredUniverse)), got)
		if u := requested(); u != "" {
			t.Fatalf("DetectOptions.UniverseDomain = %q, want empty", u)
		}
	})

	t.Run("configured_universe_still_resolves_default_endpoint_template", func(t *testing.T) {
		isolateADC(t)
		stubAmbientADC(t, configuredUniverse)

		_, endpoint, cleanup, err := NewClient(context.Background(),
			[]string{"https://www.googleapis.com/auth/devstorage.read_write"},
			internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN"),
			option.WithUniverseDomain(configuredUniverse),
		)
		if err != nil {
			t.Fatalf("NewClient() = %v", err)
		}
		defer cleanup()
		if want := "https://storage." + configuredUniverse; endpoint != want {
			t.Fatalf("NewClient() endpoint = %q, want %q", endpoint, want)
		}
	})
}

// stubMetadataServerADC isolates application default credentials and replaces
// the remaining default detection with credentials that declare universe and
// mark their tokens as the metadata server does. The universe domain lookup
// returns lookupErr when it is set. The returned counter reports how often the
// universe domain was looked up; unlike this stub, the real metadata server
// provider caches the first successful answer.
func stubMetadataServerADC(t *testing.T, universe string, lookupErr error) *atomic.Int32 {
	t.Helper()
	resetAmbientAuthEnv(t)
	home := t.TempDir()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	lookups := &atomic.Int32{}
	orig := detectDefaultCredentials
	t.Cleanup(func() { detectDefaultCredentials = orig })
	detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
		return auth.NewCredentials(&auth.CredentialsOptions{
			TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
				return &auth.Token{
					Value: "metadata-token", Type: "Bearer", Expiry: time.Now().Add(time.Hour),
					Metadata: map[string]interface{}{"auth.google.tokenSource": "compute-metadata"},
				}, nil
			}),
			UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
				lookups.Add(1)
				if lookupErr != nil {
					return "", lookupErr
				}
				return universe, nil
			}),
		}), nil
	}
	return lookups
}

// TestNewClientChecksMetadataServerCredentialUniverseDomain proves that a
// configured universe domain also applies to metadata server credentials.
// Such credentials from another universe, or whose universe domain cannot be
// looked up, must fail closed before any request, and so any bearer token,
// leaves the client.
func TestNewClientChecksMetadataServerCredentialUniverseDomain(t *testing.T) {
	const (
		configuredUniverse = "apis-tpclp.goog"
		universeMismatch   = "does not match the universe domain found in the credentials"
	)
	lookupErr := errors.New("metadata server unavailable")
	for _, tc := range []struct {
		name        string
		credsDomain string
		lookupErr   error
		option      string // configured with option.WithUniverseDomain unless empty
		env         string // GOOGLE_CLOUD_UNIVERSE_DOMAIN
		wantErr     string // empty when the request must succeed
		wantLookups int32
	}{
		{
			name: "option_rejects_credentials_from_default_universe", credsDomain: "googleapis.com",
			option: configuredUniverse, wantErr: universeMismatch, wantLookups: 1,
		},
		{
			name: "environment_rejects_credentials_from_default_universe", credsDomain: "googleapis.com",
			env: configuredUniverse, wantErr: universeMismatch, wantLookups: 1,
		},
		{
			name: "option_rejects_credentials_from_configured_environment_universe", credsDomain: configuredUniverse,
			option: "googleapis.com", env: configuredUniverse, wantErr: universeMismatch, wantLookups: 1,
		},
		{
			name: "failed_universe_lookup_fails_closed", lookupErr: lookupErr,
			option: configuredUniverse, wantErr: lookupErr.Error(), wantLookups: 1,
		},
		// The auth transport looks up the universe domain before it asks for a
		// token, and the credentials look it up again before returning one.
		{name: "credentials_from_configured_universe_succeed", credsDomain: configuredUniverse, option: configuredUniverse, wantLookups: 2},
		// Without a configured universe domain, only the auth transport looks
		// it up, to compare it with the default googleapis.com.
		{name: "unconfigured_universe_is_looked_up_by_transport_only", credsDomain: "googleapis.com", wantLookups: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := stubMetadataServerADC(t, tc.credsDomain, tc.lookupErr)
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.env)
			srv, got := startRecordingAPIServer(t)
			var opts []option.ClientOption
			if tc.option != "" {
				opts = append(opts, option.WithUniverseDomain(tc.option))
			}

			err := getThroughADCClient(srv, opts...)
			if tc.wantErr != "" {
				if n := got.count.Load(); n != 0 {
					t.Fatalf("API server received %d request(s) with Authorization %.24q (request error %v); want none",
						n, got.lastAuthorization(), err)
				}
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("request error = %v, want it to contain %q", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("request error = %v, want nil", err)
				}
				if n, authorization := got.count.Load(), got.lastAuthorization(); n != 1 || authorization != "Bearer metadata-token" {
					t.Fatalf("API server received %d request(s) with Authorization %q, want 1 with the metadata server token",
						n, authorization)
				}
			}
			if n := lookups.Load(); n != tc.wantLookups {
				t.Fatalf("universe domain lookups = %d, want %d", n, tc.wantLookups)
			}
		})
	}
}

// TestCredentialsForUniverseChecksMetadataServerCredentials proves that
// credentials a caller passes to its own clients, together with their
// configured universe domain, check metadata server tokens against that
// universe domain before any request, and so any bearer token, leaves a client.
func TestCredentialsForUniverseChecksMetadataServerCredentials(t *testing.T) {
	const configuredUniverse = "apis-tpclp.goog"
	for _, tc := range []struct {
		name         string
		credsDomain  string
		wantRejected bool
	}{
		{name: "credentials_from_default_universe_fail_closed", credsDomain: "googleapis.com", wantRejected: true},
		{name: "credentials_from_configured_universe_succeed", credsDomain: configuredUniverse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubMetadataServerADC(t, tc.credsDomain, nil)
			creds, closeAuth, err := CredentialsForUniverse(credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"}, UseSelfSignedJWT: true,
			}, nil, nil, configuredUniverse)
			if err != nil {
				t.Fatalf("CredentialsForUniverse() = %v", err)
			}
			defer closeAuth()
			// The auth transport below rejects a mismatch before it asks for a
			// token, so check that the credentials reject it on their own too.
			if _, err := creds.Token(context.Background()); (err != nil) != tc.wantRejected {
				t.Fatalf("Token() error = %v, want rejected = %v", err, tc.wantRejected)
			}
			srv, got := startRecordingAPIServer(t)

			err = getThroughADCClient(srv, option.WithAuthCredentials(creds), option.WithUniverseDomain(configuredUniverse))
			if tc.wantRejected {
				if n := got.count.Load(); n != 0 {
					t.Fatalf("API server received %d request(s) with Authorization %.24q (request error %v); want none",
						n, got.lastAuthorization(), err)
				}
				if err == nil || !strings.Contains(err.Error(), "does not match the universe domain found in the credentials") {
					t.Fatalf("request error = %v, want a universe domain mismatch", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("request error = %v, want nil", err)
			}
			if n, authorization := got.count.Load(), got.lastAuthorization(); n != 1 || authorization != "Bearer metadata-token" {
				t.Fatalf("API server received %d request(s) with Authorization %q, want 1 with the metadata server token",
					n, authorization)
			}
		})
	}
}

type testPKI struct {
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
	clientCN   string
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "googlehttp-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage) tls.Certificate {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    caTmpl.NotBefore,
			NotAfter:     caTmpl.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := tls.X509KeyPair(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	const clientCN = "googlehttp-test-client"
	return testPKI{
		caPool:     caPool,
		serverCert: makeLeaf(2, "localhost", x509.ExtKeyUsageServerAuth),
		clientCert: makeLeaf(3, clientCN, x509.ExtKeyUsageClientAuth),
		clientCN:   clientCN,
	}
}

func TestWithTLSConfig(t *testing.T) {
	pki := newTestPKI(t)

	startMTLSServer := func(t *testing.T, clientAuth tls.ClientAuthType) (*httptest.Server, *lifecycleConnections, *atomic.Value) {
		t.Helper()
		conns := &lifecycleConnections{done: make(chan struct{})}
		var peerCN atomic.Value
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				peerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
			}
			w.WriteHeader(http.StatusOK)
		}))
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   clientAuth,
			MinVersion:   tls.VersionTLS12,
		}
		srv.Config.ConnState = conns.state
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv, conns, &peerCN
	}

	t.Run("custom_ca_and_mtls_with_cleanup_and_goleak", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		rejectSrv, _, _ := startMTLSServer(t, tls.RequireAndVerifyClientCert)

		// Without WithTLSConfig, the self-signed CA is rejected.
		plainClient, _, plainCleanup, err := NewClient(
			context.Background(), nil,
			option.WithoutAuthentication(),
			option.WithEndpoint(rejectSrv.URL),
		)
		if err != nil {
			t.Fatalf("NewClient(without TLS) error = %v", err)
		}
		resp, reqErr := plainClient.Get(rejectSrv.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		plainCleanup()
		if reqErr == nil {
			t.Fatal("GET without WithTLSConfig unexpectedly succeeded against self-signed mTLS server")
		}
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(reqErr, &unknownAuth) && !strings.Contains(strings.ToLower(reqErr.Error()), "certificate") {
			t.Fatalf("GET without WithTLSConfig error = %v, want x509.UnknownAuthorityError or certificate error", reqErr)
		}

		// Use a fresh connection-tracked server so conn open/close counts reflect
		// strictly the mTLS client's keep-alive pool.
		srv, conns, peerCN := startMTLSServer(t, tls.RequireAndVerifyClientCert)
		baseline := goleak.IgnoreCurrent()

		// With WithTLSConfig, custom CA + client cert succeeds, and mutating
		// the caller's tls.Config afterwards has no effect (defensive clone).
		callerTLS := &tls.Config{
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			MinVersion:   tls.VersionTLS12,
		}
		tlsOpt := WithTLSConfig(callerTLS)
		callerTLS.RootCAs = x509.NewCertPool()
		callerTLS.Certificates = nil

		client, endpoint, cleanup, err := NewClient(
			context.Background(), nil,
			option.WithoutAuthentication(),
			option.WithEndpoint(srv.URL),
			tlsOpt,
		)
		if err != nil {
			t.Fatalf("NewClient(WithTLSConfig) error = %v", err)
		}
		cleanupOnce := sync.OnceFunc(cleanup)
		defer cleanupOnce()
		if endpoint != srv.URL {
			t.Fatalf("endpoint = %q, want %q", endpoint, srv.URL)
		}
		resp, err = client.Get(srv.URL)
		if err != nil {
			t.Fatalf("GET with WithTLSConfig error = %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("server observed client CN = %q, want %q", gotCN, pki.clientCN)
		}
		cleanupOnce()
		waitConnClosed(t, "mTLS API pool", conns)
		goleak.VerifyNone(t, baseline)
	})

	t.Run("nil_tls_config_is_noop", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		srv, got := startRecordingAPIServer(t)
		client, _, cleanup, err := NewClient(
			context.Background(), nil,
			option.WithoutAuthentication(),
			option.WithEndpoint(srv.URL),
			WithTLSConfig(nil),
		)
		if err != nil {
			t.Fatalf("NewClient(WithTLSConfig(nil)) error = %v", err)
		}
		defer cleanup()
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("GET failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if got.count.Load() != 1 {
			t.Fatalf("server hits = %d, want 1", got.count.Load())
		}
	})

	t.Run("rejects_combining_with_http_client", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		_, _, _, err := NewClient(
			context.Background(), nil,
			option.WithHTTPClient(&http.Client{}),
			WithTLSConfig(&tls.Config{RootCAs: pki.caPool, MinVersion: tls.VersionTLS12}),
		)
		if err == nil || !strings.Contains(err.Error(), "WithHTTPClient") {
			t.Fatalf("NewClient(WithHTTPClient + WithTLSConfig) error = %v, want conflict error", err)
		}
	})

	t.Run("preserves_universe_domain_fail_closed", func(t *testing.T) {
		const configuredUniverse = "apis-tpclp.goog"
		srv, _, _ := startMTLSServer(t, tls.NoClientCert)
		lookups := stubMetadataServerADC(t, "googleapis.com", nil)

		client, _, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/devstorage.read_write"},
			option.WithEndpoint(srv.URL),
			option.WithUniverseDomain(configuredUniverse),
			WithTLSConfig(&tls.Config{RootCAs: pki.caPool, MinVersion: tls.VersionTLS12}),
		)
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		defer cleanup()
		resp, reqErr := client.Get(srv.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if reqErr == nil || !strings.Contains(reqErr.Error(), "does not match the universe domain found in the credentials") {
			t.Fatalf("GET error = %v, want universe domain mismatch", reqErr)
		}
		if lookups.Load() != 1 {
			t.Fatalf("universe domain lookups = %d, want 1", lookups.Load())
		}
	})

	t.Run("client_cert_precedence_with_client_cert_source", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		// CA-only WithTLSConfig preserves ClientCertSource callback.
		var sourceCalls atomic.Int32
		srv, _, peerCN := startMTLSServer(t, tls.RequireAndVerifyClientCert)
		client, _, cleanup, err := NewClient(
			context.Background(), nil,
			option.WithoutAuthentication(),
			option.WithEndpoint(srv.URL),
			option.WithClientCertSource(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				sourceCalls.Add(1)
				return &pki.clientCert, nil
			}),
			WithTLSConfig(&tls.Config{RootCAs: pki.caPool, MinVersion: tls.VersionTLS12}),
		)
		if err != nil {
			t.Fatalf("NewClient(CA-only + ClientCertSource) error = %v", err)
		}
		resp, err := client.Get(srv.URL)
		if err != nil {
			cleanup()
			t.Fatalf("GET(CA-only + ClientCertSource) error = %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		cleanup()
		if sourceCalls.Load() != 1 {
			t.Fatalf("ClientCertSource calls = %d, want 1", sourceCalls.Load())
		}
		if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("server observed client CN = %q, want %q", gotCN, pki.clientCN)
		}

		// Explicit WithTLSConfig GetClientCertificate takes precedence over ClientCertSource.
		var explicitCalls atomic.Int32
		sourceCalls.Store(0)
		client2, _, cleanup2, err := NewClient(
			context.Background(), nil,
			option.WithoutAuthentication(),
			option.WithEndpoint(srv.URL),
			option.WithClientCertSource(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				sourceCalls.Add(1)
				return nil, errors.New("ambient source should not be called")
			}),
			WithTLSConfig(&tls.Config{
				RootCAs:    pki.caPool,
				MinVersion: tls.VersionTLS12,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					explicitCalls.Add(1)
					return &pki.clientCert, nil
				},
			}),
		)
		if err != nil {
			t.Fatalf("NewClient(explicit mTLS + ClientCertSource) error = %v", err)
		}
		resp2, err := client2.Get(srv.URL)
		if err != nil {
			cleanup2()
			t.Fatalf("GET(explicit mTLS) error = %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		_ = resp2.Body.Close()
		cleanup2()
		if explicitCalls.Load() != 1 || sourceCalls.Load() != 0 {
			t.Fatalf("calls explicit=%d source=%d, want 1 and 0", explicitCalls.Load(), sourceCalls.Load())
		}
	})

	t.Run("explicit_mtls_cert_skips_broken_ambient_certificate_config", func(t *testing.T) {
		if os.Getenv("BQ_TEST_EXPLICIT_MTLS_SUBPROCESS") == "" {
			badCfg := filepath.Join(t.TempDir(), "broken-cert-config.json")
			if err := os.WriteFile(badCfg, []byte("{not-valid-json"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(
				t.Context(),
				os.Args[0],
				"-test.run=^TestWithTLSConfig/explicit_mtls_cert_skips_broken_ambient_certificate_config$",
				"-test.v",
				"-test.timeout=25s",
			)
			cmd.Env = append(os.Environ(),
				"BQ_TEST_EXPLICIT_MTLS_SUBPROCESS=1",
				"GOOGLE_API_USE_CLIENT_CERTIFICATE=true",
				"GOOGLE_API_CERTIFICATE_CONFIG="+badCfg,
				"GOOGLE_API_USE_MTLS_ENDPOINT=never",
				"GOOGLE_CLOUD_UNIVERSE_DOMAIN=",
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("subprocess failed: %v\n%s", err, output)
			}
			if !strings.Contains(string(output), "--- PASS: TestWithTLSConfig/explicit_mtls_cert_skips_broken_ambient_certificate_config") {
				t.Fatalf("subprocess did not execute test:\n%s", output)
			}
			return
		}

		srv, _, peerCN := startMTLSServer(t, tls.RequireAndVerifyClientCert)
		creds := auth.NewCredentials(&auth.CredentialsOptions{
			TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
				return &auth.Token{Value: "test-token", Type: "Bearer", Expiry: time.Now().Add(time.Hour)}, nil
			}),
		})
		for _, tc := range []struct {
			name    string
			authOpt option.ClientOption
			tlsCfg  *tls.Config
		}{
			{
				name:    "static_certificates_unauth",
				authOpt: option.WithoutAuthentication(),
				tlsCfg: &tls.Config{
					RootCAs:      pki.caPool,
					Certificates: []tls.Certificate{pki.clientCert},
					MinVersion:   tls.VersionTLS12,
				},
			},
			{
				name:    "get_client_certificate_unauth",
				authOpt: option.WithoutAuthentication(),
				tlsCfg: &tls.Config{
					RootCAs:    pki.caPool,
					MinVersion: tls.VersionTLS12,
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
						return &pki.clientCert, nil
					},
				},
			},
			{
				name:    "static_certificates_with_auth_credentials",
				authOpt: option.WithAuthCredentials(creds),
				tlsCfg: &tls.Config{
					RootCAs:      pki.caPool,
					Certificates: []tls.Certificate{pki.clientCert},
					MinVersion:   tls.VersionTLS12,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				peerCN.Store("")
				opts := []option.ClientOption{
					tc.authOpt,
					option.WithEndpoint(srv.URL),
					WithTLSConfig(tc.tlsCfg),
				}
				client, _, cleanup, err := NewClient(context.Background(), nil, opts...)
				if err != nil {
					t.Fatalf("NewClient() with explicit client cert + broken ambient config error = %v", err)
				}
				resp, reqErr := client.Get(srv.URL)
				if resp != nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				cleanup()
				if reqErr != nil {
					t.Fatalf("GET() error = %v", reqErr)
				}
				if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
					t.Fatalf("server observed client CN = %q, want %q", gotCN, pki.clientCN)
				}

				base := &http.Transport{}
				defer base.CloseIdleConnections()
				if err := ConfigureAPICertificate(base, opts); err != nil {
					t.Fatalf("ConfigureAPICertificate() with explicit client cert + broken ambient config error = %v", err)
				}
			})
		}

		t.Run("non_gdu_empty_endpoint_explicit_mtls_does_not_fail", func(t *testing.T) {
			tlsOpt := WithTLSConfig(&tls.Config{
				RootCAs:      pki.caPool,
				Certificates: []tls.Certificate{pki.clientCert},
				MinVersion:   tls.VersionTLS12,
			})
			for _, mtlsMode := range []string{"auto", "always"} {
				t.Run("mtls_"+mtlsMode, func(t *testing.T) {
					t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", mtlsMode)
					for _, authCase := range []struct {
						name string
						opt  option.ClientOption
					}{
						{name: "without_authentication", opt: option.WithoutAuthentication()},
						{name: "with_auth_credentials", opt: option.WithAuthCredentials(creds)},
					} {
						t.Run(authCase.name, func(t *testing.T) {
							client, endpoint, cleanup, err := NewClient(
								context.Background(), nil,
								authCase.opt,
								option.WithUniverseDomain("partner.example"),
								tlsOpt,
							)
							if err != nil {
								t.Fatalf("NewClient(non-GDU, empty endpoint, explicit mTLS) error = %v", err)
							}
							cleanup()
							if client == nil || endpoint != "" {
								t.Fatalf("NewClient(non-GDU, empty endpoint) = (%v, %q), want non-nil client and empty endpoint", client, endpoint)
							}

							client2, endpoint2, cleanup2, err := NewClient(
								context.Background(), nil,
								authCase.opt,
								option.WithUniverseDomain("partner.example"),
								internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
								internaloption.WithDefaultMTLSEndpoint("https://storage.mtls.googleapis.com/storage/v1/"),
								tlsOpt,
							)
							if err != nil {
								t.Fatalf("NewClient(non-GDU, default template, explicit mTLS) error = %v", err)
							}
							cleanup2()
							if client2 == nil || endpoint2 != "https://storage.partner.example/storage/v1/" {
								t.Fatalf("NewClient(non-GDU, default template) = (%v, %q), want non-nil client and %q",
									client2, endpoint2, "https://storage.partner.example/storage/v1/")
							}
						})
					}
				})
			}
		})

		t.Run("gdu_and_non_gdu_always_mtls_endpoint_selection", func(t *testing.T) {
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
			tlsOpt := WithTLSConfig(&tls.Config{
				RootCAs:      pki.caPool,
				Certificates: []tls.Certificate{pki.clientCert},
				MinVersion:   tls.VersionTLS12,
			})
			clientGDU, endpointGDU, cleanupGDU, err := NewClient(
				context.Background(), nil,
				option.WithoutAuthentication(),
				internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
				internaloption.WithDefaultMTLSEndpoint("https://storage.mtls.googleapis.com/storage/v1/"),
				tlsOpt,
			)
			if err != nil {
				t.Fatalf("NewClient(GDU, always mTLS, explicit mTLS) error = %v", err)
			}
			cleanupGDU()
			if clientGDU == nil || endpointGDU != "https://storage.mtls.googleapis.com/storage/v1/" {
				t.Fatalf("NewClient(GDU, always mTLS) = (%v, %q), want %q",
					clientGDU, endpointGDU, "https://storage.mtls.googleapis.com/storage/v1/")
			}

			clientPartner, endpointPartner, cleanupPartner, err := NewClient(
				context.Background(), nil,
				option.WithoutAuthentication(),
				option.WithUniverseDomain("partner.example"),
				internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
				internaloption.WithDefaultMTLSEndpoint("https://storage.mtls.googleapis.com/storage/v1/"),
				tlsOpt,
			)
			if err != nil {
				t.Fatalf("NewClient(non-GDU, always mTLS, explicit mTLS) error = %v", err)
			}
			cleanupPartner()
			if clientPartner == nil || endpointPartner != "https://storage.partner.example/storage/v1/" {
				t.Fatalf("NewClient(non-GDU, always mTLS) = (%v, %q), want %q",
					clientPartner, endpointPartner, "https://storage.partner.example/storage/v1/")
			}
		})

		t.Run("credentials_without_ambient_client_cert_and_adc_new_client", func(t *testing.T) {
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
			rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
			if err != nil {
				t.Fatal(err)
			}
			saBytes, err := json.Marshal(map[string]string{
				"type":           "service_account",
				"project_id":     "my-project",
				"private_key_id": "k",
				"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
				"client_email":   "sa@my-project.iam.gserviceaccount.com",
				"client_id":      "1",
				"token_uri":      "http://127.0.0.1:1/token",
			})
			if err != nil {
				t.Fatal(err)
			}
			origAuthClient := newAuthHTTPClient
			t.Cleanup(func() { newAuthHTTPClient = origAuthClient })
			var authClientCalls atomic.Int32
			newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
				authClientCalls.Add(1)
				return origAuthClient(opts)
			}

			creds, closeAuth, err := CredentialsForUniverseWithoutAmbientClientCert(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}, UseSelfSignedJWT: true},
				saBytes, nil, "",
			)
			if err != nil {
				t.Fatalf("CredentialsForUniverseWithoutAmbientClientCert() error = %v", err)
			}
			tok, err := creds.Token(context.Background())
			if err != nil {
				closeAuth()
				t.Fatalf("creds.Token() error = %v", err)
			}
			if tok == nil || tok.Value == "" {
				closeAuth()
				t.Fatal("creds.Token() returned empty token")
			}
			closeAuth()
			if got := authClientCalls.Load(); got != 0 {
				t.Fatalf("newAuthHTTPClient calls = %d, want 0", got)
			}

			// Prove NewClient with ADC (!hasAuthOption) and explicit WithTLSConfig
			// bypasses broken GOOGLE_API_CERTIFICATE_CONFIG on the token plane
			// and sends a real mTLS request with a Bearer token.
			saPath := filepath.Join(t.TempDir(), "sa.json")
			if err := os.WriteFile(saPath, saBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saPath)
			peerCN.Store("")
			adcClient, _, adcCleanup, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				option.WithEndpoint(srv.URL),
				WithTLSConfig(&tls.Config{
					RootCAs:      pki.caPool,
					Certificates: []tls.Certificate{pki.clientCert},
					MinVersion:   tls.VersionTLS12,
				}),
			)
			if err != nil {
				t.Fatalf("NewClient(ADC + explicit mTLS + broken ambient config) error = %v", err)
			}
			resp, reqErr := adcClient.Get(srv.URL)
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			adcCleanup()
			if reqErr != nil {
				t.Fatalf("adcClient.Get() error = %v", reqErr)
			}
			if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
				t.Fatalf("ADC server observed client CN = %q, want %q", gotCN, pki.clientCN)
			}
			if got := authClientCalls.Load(); got != 0 {
				t.Fatalf("NewClient(ADC + explicit mTLS) newAuthHTTPClient calls = %d, want 0", got)
			}
		})

		t.Run("without_ambient_client_cert_new_client", func(t *testing.T) {
			reqClientSrv, _, reqPeerCN := startMTLSServer(t, tls.RequestClientCert)
			caOnlyTLS := WithTLSConfig(&tls.Config{
				RootCAs:    pki.caPool,
				MinVersion: tls.VersionTLS12,
			})
			for _, tc := range []struct {
				name    string
				authOpt option.ClientOption
			}{
				{name: "without_authentication", authOpt: option.WithoutAuthentication()},
				{name: "with_auth_credentials", authOpt: option.WithAuthCredentials(creds)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					reqPeerCN.Store("")
					client, _, cleanup, err := NewClient(
						context.Background(), nil,
						tc.authOpt,
						WithoutAmbientClientCert(),
						option.WithEndpoint(reqClientSrv.URL),
						caOnlyTLS,
					)
					if err != nil {
						t.Fatalf("NewClient(WithoutAmbientClientCert + broken ambient config) error = %v", err)
					}
					resp, reqErr := client.Get(reqClientSrv.URL)
					if resp != nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
					cleanup()
					if reqErr != nil {
						t.Fatalf("GET() error = %v", reqErr)
					}
					if gotCN, _ := reqPeerCN.Load().(string); gotCN != "" {
						t.Fatalf("server observed client CN = %q, want empty (no ambient client cert sent)", gotCN)
					}
				})
			}

			for _, tc := range []struct {
				name         string
				universe     string
				mtlsEnv      string
				wantEndpoint string
			}{
				{
					name:         "gdu_auto_stays_regular_endpoint",
					universe:     "",
					mtlsEnv:      "auto",
					wantEndpoint: "https://storage.googleapis.com/storage/v1/",
				},
				{
					name:         "gdu_always_uses_mtls_endpoint",
					universe:     "",
					mtlsEnv:      "always",
					wantEndpoint: "https://storage.mtls.googleapis.com/storage/v1/",
				},
				{
					name:         "non_gdu_auto_keeps_partner_endpoint",
					universe:     "partner.example",
					mtlsEnv:      "auto",
					wantEndpoint: "https://storage.partner.example/storage/v1/",
				},
				{
					name:         "non_gdu_always_keeps_partner_endpoint",
					universe:     "partner.example",
					mtlsEnv:      "always",
					wantEndpoint: "https://storage.partner.example/storage/v1/",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsEnv)
					opts := []option.ClientOption{
						option.WithoutAuthentication(),
						WithoutAmbientClientCert(),
						internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
						internaloption.WithDefaultMTLSEndpoint("https://storage.mtls.googleapis.com/storage/v1/"),
						caOnlyTLS,
					}
					if tc.universe != "" {
						opts = append(opts, option.WithUniverseDomain(tc.universe))
					}
					client, endpoint, cleanup, err := NewClient(context.Background(), nil, opts...)
					if err != nil {
						t.Fatalf("NewClient(%s) error = %v", tc.name, err)
					}
					cleanup()
					if client == nil || endpoint != tc.wantEndpoint {
						t.Fatalf("NewClient(%s) = (%v, %q), want non-nil client and %q", tc.name, client, endpoint, tc.wantEndpoint)
					}
				})
			}

			for _, authCase := range []struct {
				name string
				opt  option.ClientOption
			}{
				{name: "without_authentication", opt: option.WithoutAuthentication()},
				{name: "with_auth_credentials", opt: option.WithAuthCredentials(creds)},
			} {
				t.Run(authCase.name+"_non_gdu_empty_endpoint", func(t *testing.T) {
					for _, mtlsMode := range []string{"auto", "always"} {
						t.Run("mtls_"+mtlsMode, func(t *testing.T) {
							t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", mtlsMode)
							clientEmpty, endpointEmpty, cleanupEmpty, err := NewClient(
								context.Background(), nil,
								authCase.opt,
								WithoutAmbientClientCert(),
								option.WithUniverseDomain("partner.example"),
								caOnlyTLS,
							)
							if err != nil {
								t.Fatalf("NewClient(non-GDU, empty endpoint, WithoutAmbientClientCert) error = %v", err)
							}
							cleanupEmpty()
							if clientEmpty == nil || endpointEmpty != "" {
								t.Fatalf("NewClient(non-GDU, empty endpoint) = (%v, %q), want non-nil client and empty endpoint", clientEmpty, endpointEmpty)
							}
						})
					}
				})
			}
		})
	})

	t.Run("transport_options_with_explicit_client_cert_exclusions", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		tlsOpt := WithTLSConfig(&tls.Config{
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			MinVersion:   tls.VersionTLS12,
		})
		creds := auth.NewCredentials(&auth.CredentialsOptions{
			TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
				return &auth.Token{Value: "tok", Type: "Bearer", Expiry: time.Now().Add(time.Hour)}, nil
			}),
		})
		withCreds := TransportOptionsWithExplicitClientCert([]option.ClientOption{
			option.WithAuthCredentials(creds),
			tlsOpt,
		})
		if len(withCreds) != 3 {
			t.Fatalf("TransportOptionsWithExplicitClientCert(WithAuthCredentials) len = %d, want 3 (appended ClientCertSource)", len(withCreds))
		}

		withWithoutAmbient := TransportOptionsWithExplicitClientCert([]option.ClientOption{
			option.WithAuthCredentials(creds),
			WithoutAmbientClientCert(),
		})
		if len(withWithoutAmbient) != 3 {
			t.Fatalf("TransportOptionsWithExplicitClientCert(WithoutAmbientClientCert) len = %d, want 3", len(withWithoutAmbient))
		}
		withNonGDU := TransportOptionsWithExplicitClientCert([]option.ClientOption{
			option.WithAuthCredentials(creds),
			option.WithUniverseDomain("partner.example"),
			tlsOpt,
		})
		if gotEP, _ := inspectEndpointDialSettings(withNonGDU); gotEP != "https://partner.example" {
			t.Fatalf("TransportOptionsWithExplicitClientCert(non-GDU, empty endpoint) endpoint = %q, want %q", gotEP, "https://partner.example")
		}
		withNonGDUTemplate := TransportOptionsWithExplicitClientCert([]option.ClientOption{
			option.WithAuthCredentials(creds),
			option.WithUniverseDomain("partner.example"),
			internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
			tlsOpt,
		})
		if gotEP, _ := inspectEndpointDialSettings(withNonGDUTemplate); gotEP != "https://storage.partner.example/storage/v1/" {
			t.Fatalf("TransportOptionsWithExplicitClientCert(non-GDU, template) endpoint = %q, want %q", gotEP, "https://storage.partner.example/storage/v1/")
		}
		withNonGDUExplicitEP := TransportOptionsWithExplicitClientCert([]option.ClientOption{
			option.WithAuthCredentials(creds),
			option.WithUniverseDomain("partner.example"),
			option.WithEndpoint("https://custom.partner.example"),
			tlsOpt,
		})
		if len(withNonGDUExplicitEP) != 5 {
			t.Fatalf("TransportOptionsWithExplicitClientCert(non-GDU, explicit endpoint) len = %d, want 5 (no extra endpoint pinned)", len(withNonGDUExplicitEP))
		}
		baseNoAmbient := &http.Transport{}
		defer baseNoAmbient.CloseIdleConnections()
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", filepath.Join(t.TempDir(), "missing-cert-config.json"))
		if err := ConfigureAPICertificate(baseNoAmbient, []option.ClientOption{WithoutAmbientClientCert()}); err != nil {
			t.Fatalf("ConfigureAPICertificate(WithoutAmbientClientCert) error = %v", err)
		}
		emptyCert, emptyCertErr := noClientCertSource(nil)
		if emptyCertErr != nil || emptyCert == nil || len(emptyCert.Certificate) != 0 {
			t.Fatalf("noClientCertSource(nil) = (%#v, %v), want non-nil empty &tls.Certificate{}, nil", emptyCert, emptyCertErr)
		}
		reqClientSrv, _, _ := startMTLSServer(t, tls.RequestClientCert)
		noCertClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:              pki.caPool,
					GetClientCertificate: noClientCertSource,
					MinVersion:           tls.VersionTLS12,
				},
			},
		}
		defer noCertClient.CloseIdleConnections()
		noCertResp, noCertReqErr := noCertClient.Get(reqClientSrv.URL)
		if noCertResp != nil {
			_, _ = io.Copy(io.Discard, noCertResp.Body)
			_ = noCertResp.Body.Close()
		}
		if noCertReqErr != nil {
			t.Fatalf("GET with noClientCertSource against RequestClientCert server error = %v", noCertReqErr)
		}

		for _, tc := range []struct {
			name string
			opt  option.ClientOption
		}{
			{name: "with_auth_credentials_json", opt: option.WithAuthCredentialsJSON(option.ServiceAccount, []byte(`{}`))},
			{name: "with_auth_credentials_file", opt: option.WithAuthCredentialsFile(option.ServiceAccount, "/nonexistent/sa.json")},
			//nolint:staticcheck // SA1019: intentionally verifying deprecated credential detect option exclusions.
			{name: "with_credentials_json", opt: option.WithCredentialsJSON([]byte(`{}`))},
			//nolint:staticcheck // SA1019: intentionally verifying deprecated credential detect option exclusions.
			{name: "with_credentials_file", opt: option.WithCredentialsFile("/nonexistent/sa.json")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := []option.ClientOption{tc.opt, tlsOpt}
				out := TransportOptionsWithExplicitClientCert(in)
				if len(out) != len(in) {
					t.Fatalf("TransportOptionsWithExplicitClientCert(%s) len = %d, want %d (must exclude raw detect option)", tc.name, len(out), len(in))
				}

				inNonGDU := []option.ClientOption{
					tc.opt,
					tlsOpt,
					option.WithUniverseDomain("partner.example"),
					internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
				}
				outNonGDU := TransportOptionsWithExplicitClientCert(inNonGDU)
				if len(outNonGDU) != len(inNonGDU)+1 {
					t.Fatalf("TransportOptionsWithExplicitClientCert(%s, non-GDU) len = %d, want %d (pin endpoint without appending ClientCertSource)", tc.name, len(outNonGDU), len(inNonGDU)+1)
				}
				if gotEP, _ := inspectEndpointDialSettings(outNonGDU); gotEP != "https://storage.partner.example/storage/v1/" {
					t.Fatalf("TransportOptionsWithExplicitClientCert(%s, non-GDU) endpoint = %q, want %q", tc.name, gotEP, "https://storage.partner.example/storage/v1/")
				}
			})
		}
	})
}

func isolateBoundsADC(t *testing.T) (string, string) {
	t.Helper()
	resetAmbientAuthEnv(t)
	home := t.TempDir()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	return home, WellKnownCredentialsFile()
}

func stubBoundsDetectDefault(t *testing.T) *atomic.Int32 {
	t.Helper()
	orig := detectDefaultCredentials
	t.Cleanup(func() { detectDefaultCredentials = orig })
	var calls atomic.Int32
	detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
		calls.Add(1)
		return auth.NewCredentials(&auth.CredentialsOptions{
			QuotaProjectIDProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
				return "fallback-quota-project", nil
			}),
		}), nil
	}
	return &calls
}

func countOpenCredentialsCalls(t *testing.T) *atomic.Int32 {
	t.Helper()
	orig := openCredentialsFile
	t.Cleanup(func() { openCredentialsFile = orig })
	var calls atomic.Int32
	openCredentialsFile = func(name string) (*os.File, error) {
		calls.Add(1)
		return orig(name)
	}
	return &calls
}

func newPaddedAuthorizedUserJSON(t *testing.T, totalBytes int) []byte {
	t.Helper()
	const base = `{"type":"authorized_user","client_id":"id","client_secret":"secret-value-must-not-leak",` +
		`"refresh_token":"tok","quota_project_id":"bounded-quota-project"}`
	if totalBytes < len(base) {
		t.Fatalf("totalBytes %d < base len %d", totalBytes, len(base))
	}
	out := make([]byte, totalBytes)
	copy(out, base)
	copy(out[len(base):], bytes.Repeat([]byte{' '}, totalBytes-len(base)))
	return out
}

type countingCredentialsReader struct {
	prefix    []byte
	remaining int64
	readBytes int64
	err       error
}

func (r *countingCredentialsReader) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		r.readBytes += int64(n)
		return n, nil
	}
	if r.remaining <= 0 {
		if r.err != nil {
			return 0, r.err
		}
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := range n {
		p[i] = ' '
	}
	r.remaining -= int64(n)
	r.readBytes += int64(n)
	return n, nil
}

// readClosedFileErr probes whether f is closed via Read instead of Stat:
// on Windows, os.File.Stat bypasses poll.FD locking and returns
// ERROR_INVALID_HANDLE rather than fs.ErrClosed for a closed handle.
func readClosedFileErr(f *os.File) error {
	var buf [1]byte
	_, err := f.Read(buf[:])
	return err
}

func TestLazyCredentialsBoundedFileRead(t *testing.T) {
	const limitBytes = 1 << 20
	if maxCredentialsFileBytes != limitBytes {
		t.Fatalf("maxCredentialsFileBytes = %d, want %d", maxCredentialsFileBytes, limitBytes)
	}
	scopes := []string{"https://www.googleapis.com/auth/bigquery"}

	loadQuotaProject := func(t *testing.T) (string, error) {
		t.Helper()
		creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: scopes}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		return creds.QuotaProjectID(context.Background())
	}
	assertCredentialsPathError := func(t *testing.T, err error, wantOp, wantPath string) {
		t.Helper()
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) || pathErr == nil {
			t.Fatalf("error %v does not wrap *fs.PathError", err)
		}
		if pathErr.Op != wantOp || pathErr.Path != wantPath {
			t.Fatalf(
				"PathError = {Op:%q, Path:%q}, want {Op:%q, Path:%q}",
				pathErr.Op, pathErr.Path, wantOp, wantPath,
			)
		}
		if isMissingCredentialsPath(err) {
			t.Fatalf("isMissingCredentialsPath(%v) = true, want false", err)
		}
		if got := strings.Count(err.Error(), wantPath); got != 1 {
			t.Fatalf("error %q mentions path %q %d times, want 1", err.Error(), wantPath, got)
		}
		if !strings.HasPrefix(err.Error(), CredentialsFileReadErrPrefix+": ") {
			t.Fatalf("error %q does not start with %q", err.Error(), CredentialsFileReadErrPrefix+": ")
		}
	}

	t.Run("exact_1mib_boundary_succeeds", func(t *testing.T) {
		payload := newPaddedAuthorizedUserJSON(t, limitBytes)

		t.Run("google_application_credentials", func(t *testing.T) {
			isolateBoundsADC(t)
			detectCalls := stubBoundsDetectDefault(t)
			path := filepath.Join(t.TempDir(), "exact-1mib.json")
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

			got, err := loadQuotaProject(t)
			if err != nil || got != "bounded-quota-project" {
				t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "bounded-quota-project")
			}
			if detectCalls.Load() != 0 {
				t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
			}
		})

		t.Run("well_known_credentials_file", func(t *testing.T) {
			_, wellKnown := isolateBoundsADC(t)
			detectCalls := stubBoundsDetectDefault(t)
			if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(wellKnown, payload, 0o600); err != nil {
				t.Fatal(err)
			}

			got, err := loadQuotaProject(t)
			if err != nil || got != "bounded-quota-project" {
				t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "bounded-quota-project")
			}
			if detectCalls.Load() != 0 {
				t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
			}
		})
	})

	t.Run("oversized_google_application_credentials_rejected", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)
		path := filepath.Join(t.TempDir(), "oversized.json")
		if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, limitBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("QuotaProjectID() error = %v, want exceeds maximum size error", err)
		}
		assertCredentialsPathError(t, err, "open", path)
		if strings.Contains(err.Error(), "secret-value-must-not-leak") {
			t.Fatalf("error leaked file content: %v", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open oversized rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("oversized_well_known_credentials_rejected_without_fallback", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)
		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wellKnown, newPaddedAuthorizedUserJSON(t, limitBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("QuotaProjectID() error = %v, want exceeds maximum size error", err)
		}
		assertCredentialsPathError(t, err, "open", wellKnown)
		if strings.Contains(err.Error(), "secret-value-must-not-leak") {
			t.Fatalf("error leaked file content: %v", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open oversized rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("directory_google_application_credentials_rejected", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)
		dir := t.TempDir()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", dir)

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID() error = %v, want not a regular file error", err)
		}
		assertCredentialsPathError(t, err, "open", dir)
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open non-regular rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("directory_well_known_credentials_rejected_without_fallback", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)
		if err := os.MkdirAll(wellKnown, 0o700); err != nil {
			t.Fatal(err)
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID() error = %v, want not a regular file error", err)
		}
		assertCredentialsPathError(t, err, "open", wellKnown)
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open non-regular rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("empty_file_google_application_credentials_fails_json_parse", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		path := filepath.Join(t.TempDir(), "empty.json")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		_, err := loadQuotaProject(t)
		var synErr *json.SyntaxError
		if !errors.As(err, &synErr) {
			t.Fatalf("QuotaProjectID() error = %v, want *json.SyntaxError", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("empty_file_well_known_credentials_fails_json_parse_without_fallback", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wellKnown, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := loadQuotaProject(t)
		var synErr *json.SyntaxError
		if !errors.As(err, &synErr) {
			t.Fatalf("QuotaProjectID() error = %v, want *json.SyntaxError", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("missing_well_known_credentials_falls_back_to_detect_default", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		got, err := loadQuotaProject(t)
		if err != nil || got != "fallback-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("non_directory_home_parent_falls_back_to_detect_default", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		detectCalls := stubBoundsDetectDefault(t)

		notADir := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(notADir, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("HOME", notADir)
		t.Setenv("APPDATA", notADir)
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		got, err := loadQuotaProject(t)
		if err != nil || got != "fallback-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("permission_error_google_application_credentials_propagated", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		path := filepath.Join(t.TempDir(), "unreadable.json")
		if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origOpen := openCredentialsFile
		t.Cleanup(func() { openCredentialsFile = origOpen })
		openCredentialsFile = func(name string) (*os.File, error) {
			return nil, &os.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
		}

		_, err := loadQuotaProject(t)
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("QuotaProjectID() error = %v, want fs.ErrPermission", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("permission_error_well_known_credentials_propagated_without_fallback", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wellKnown, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}

		origOpen := openCredentialsFile
		t.Cleanup(func() { openCredentialsFile = origOpen })
		openCredentialsFile = func(name string) (*os.File, error) {
			return nil, &os.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
		}

		_, err := loadQuotaProject(t)
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("QuotaProjectID() error = %v, want fs.ErrPermission", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("toctou_swapped_file_rejected", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		dir := t.TempDir()
		stated := filepath.Join(dir, "stated.json")
		swapped := filepath.Join(dir, "swapped.json")
		payload := newPaddedAuthorizedUserJSON(t, 256)
		if err := os.WriteFile(stated, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(swapped, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", stated)

		origOpen := openCredentialsFile
		t.Cleanup(func() { openCredentialsFile = origOpen })
		openCredentialsFile = func(string) (*os.File, error) {
			return os.Open(swapped)
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf("QuotaProjectID() error = %v, want file changed while opening error", err)
		}
		assertCredentialsPathError(t, err, "open", stated)
		if !errors.Is(err, errCredentialsFileChanged) {
			t.Fatalf("QuotaProjectID() error = %v, want errors.Is(_, errCredentialsFileChanged)", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("toctou_grown_file_rejected", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		path := filepath.Join(t.TempDir(), "growing.json")
		initial := newPaddedAuthorizedUserJSON(t, 256)
		if err := os.WriteFile(path, initial, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origOpen := openCredentialsFile
		t.Cleanup(func() { openCredentialsFile = origOpen })
		openCredentialsFile = func(name string) (*os.File, error) {
			wf, err := os.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return nil, err
			}
			_, werr := wf.Write(bytes.Repeat([]byte{' '}, limitBytes))
			cerr := wf.Close()
			if werr != nil {
				return nil, werr
			}
			if cerr != nil {
				return nil, cerr
			}
			return os.Open(name)
		}

		_, err := loadQuotaProject(t)
		if err == nil ||
			!strings.Contains(err.Error(), "file size") ||
			!strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("QuotaProjectID() error = %v, want f.Stat file size exceeds maximum size error", err)
		}
		assertCredentialsPathError(t, err, "open", path)
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("toctou_swapped_to_directory_rejected", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		dir := t.TempDir()
		stated := filepath.Join(dir, "stated.json")
		if err := os.WriteFile(stated, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", stated)

		origOpen := openCredentialsFile
		t.Cleanup(func() { openCredentialsFile = origOpen })
		openCredentialsFile = func(string) (*os.File, error) {
			return os.Open(dir)
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID() error = %v, want not a regular file error", err)
		}
		assertCredentialsPathError(t, err, "open", stated)
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("missing_google_application_credentials_fails_closed_without_fallback", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing.json"))

		_, err := loadQuotaProject(t)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("QuotaProjectID() error = %v, want fs.ErrNotExist", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("read_time_cap_exact_limit_succeeds", func(t *testing.T) {
		prefix := newPaddedAuthorizedUserJSON(t, 256)
		r := &countingCredentialsReader{
			prefix:    prefix,
			remaining: int64(limitBytes - len(prefix)),
		}

		data, err := readBoundedCredentialsReader("creds.json", r, limitBytes)
		if err != nil {
			t.Fatalf("readBoundedCredentialsReader(exact limit) unexpected error: %v", err)
		}
		if int64(len(data)) != limitBytes {
			t.Fatalf("readBoundedCredentialsReader(exact limit) len = %d, want %d", len(data), limitBytes)
		}
		if r.readBytes != limitBytes {
			t.Fatalf("countingCredentialsReader read %d bytes, want %d", r.readBytes, limitBytes)
		}
	})

	t.Run("read_time_cap_rejects_oversized_and_bounds_consumption", func(t *testing.T) {
		prefix := newPaddedAuthorizedUserJSON(t, 256)
		r := &countingCredentialsReader{
			prefix:    prefix,
			remaining: int64(limitBytes + (64 << 10) - len(prefix)),
		}

		_, err := readBoundedCredentialsReader("creds.json", r, limitBytes)
		if err == nil || !strings.Contains(err.Error(), "content exceeds maximum size of 1048576 bytes") {
			t.Fatalf(
				"readBoundedCredentialsReader(oversized) error = %v, want content exceeds maximum size error",
				err,
			)
		}
		assertCredentialsPathError(t, err, "read", "creds.json")
		if strings.Contains(err.Error(), "secret-value-must-not-leak") {
			t.Fatalf("error leaked credential content: %v", err)
		}
		if r.readBytes > limitBytes+1 {
			t.Fatalf("countingCredentialsReader consumed %d bytes, want <= %d", r.readBytes, limitBytes+1)
		}
		if r.readBytes != limitBytes+1 {
			t.Fatalf("countingCredentialsReader consumed %d bytes, want %d", r.readBytes, limitBytes+1)
		}
	})

	t.Run("read_time_cap_propagates_reader_error", func(t *testing.T) {
		r := &countingCredentialsReader{
			prefix: []byte(`{"type":"authorized_user"`),
			err:    io.ErrUnexpectedEOF,
		}

		_, err := readBoundedCredentialsReader("creds.json", r, limitBytes)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("readBoundedCredentialsReader(io error) = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("toctou_lazy_samefile_priming_detects_same_path_replacement", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		dir := t.TempDir()
		path := filepath.Join(dir, "adc.json")
		payload := newPaddedAuthorizedUserJSON(t, 256)
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origOpen := openCredentialsFile
		origSame := sameCredentialsFile
		t.Cleanup(func() {
			openCredentialsFile = origOpen
			sameCredentialsFile = origSame
		})

		// Simulate Windows os.SameFile lazy file-ID loading by path: each
		// fs.FileInfo captures the current file generation at path the first
		// time sameCredentialsFile inspects it.
		type capturedID struct {
			info fs.FileInfo
			gen  int
		}
		var captured []capturedID
		pathGen := 1
		resolveGen := func(fi fs.FileInfo) int {
			for _, c := range captured {
				if c.info == fi {
					return c.gen
				}
			}
			captured = append(captured, capturedID{info: fi, gen: pathGen})
			return pathGen
		}
		sameCredentialsFile = func(fi1, fi2 fs.FileInfo) bool {
			return resolveGen(fi1) == resolveGen(fi2)
		}
		openCredentialsFile = func(name string) (*os.File, error) {
			replacement := filepath.Join(dir, "replacement.json")
			if err := os.WriteFile(replacement, payload, 0o600); err != nil {
				return nil, err
			}
			if err := os.Rename(replacement, name); err != nil {
				return nil, err
			}
			pathGen++
			return origOpen(name)
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf(
				"QuotaProjectID(lazy same-path replacement) error = %v, want file changed while opening error",
				err,
			)
		}
		assertCredentialsPathError(t, err, "open", path)
		if !errors.Is(err, errCredentialsFileChanged) {
			t.Fatalf("QuotaProjectID(lazy same-path replacement) error = %v, want errCredentialsFileChanged", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("toctou_pre_open_samefile_prime_failure_skips_open", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		path := filepath.Join(t.TempDir(), "vanished.json")
		if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origStat := statCredentialsFile
		origOpen := openCredentialsFile
		origSame := sameCredentialsFile
		t.Cleanup(func() {
			statCredentialsFile = origStat
			openCredentialsFile = origOpen
			sameCredentialsFile = origSame
		})

		var statCalls atomic.Int32
		var sameCalls atomic.Int32
		var openCalls atomic.Int32
		statCredentialsFile = func(name string) (fs.FileInfo, error) {
			statCalls.Add(1)
			return origStat(name)
		}
		sameCredentialsFile = func(fs.FileInfo, fs.FileInfo) bool {
			sameCalls.Add(1)
			return false
		}
		openCredentialsFile = func(name string) (*os.File, error) {
			openCalls.Add(1)
			return origOpen(name)
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf("QuotaProjectID(prime failed) error = %v, want file changed while opening error", err)
		}
		assertCredentialsPathError(t, err, "open", path)
		if !errors.Is(err, errCredentialsFileChanged) {
			t.Fatalf("QuotaProjectID(prime failed) error = %v, want errCredentialsFileChanged", err)
		}
		if got := statCalls.Load(); got != 1 {
			t.Fatalf("statCredentialsFile calls = %d, want 1 when pre-open priming fails", got)
		}
		if got := sameCalls.Load(); got != 1 {
			t.Fatalf("sameCredentialsFile calls = %d, want 1 when pre-open priming fails", got)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 when pre-open priming fails", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("toctou_in_read_growth_after_fstat_rejected", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		path := filepath.Join(t.TempDir(), "late-growing.json")
		if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origSame := sameCredentialsFile
		t.Cleanup(func() { sameCredentialsFile = origSame })
		var grew atomic.Bool
		var appendErr error
		sameCredentialsFile = func(fi1, fi2 fs.FileInfo) bool {
			// Append after f.Stat() snapshots the 256-byte size and before
			// readBoundedCredentialsReader reads from the opened file handle.
			if fi1 != fi2 && grew.CompareAndSwap(false, true) {
				wf, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					appendErr = err
				} else {
					_, werr := wf.Write(bytes.Repeat([]byte{' '}, limitBytes))
					cerr := wf.Close()
					if werr != nil {
						appendErr = werr
					} else if cerr != nil {
						appendErr = cerr
					}
				}
			}
			return origSame(fi1, fi2)
		}

		_, err := loadQuotaProject(t)
		if appendErr != nil {
			t.Fatalf("appending after f.Stat(): %v", appendErr)
		}
		if !grew.Load() {
			t.Fatal("expected post-f.Stat() sameCredentialsFile hook to fire")
		}
		if err == nil || !strings.Contains(err.Error(), "content exceeds maximum size of 1048576 bytes") {
			t.Fatalf(
				"QuotaProjectID(in-read growth) error = %v, want content exceeds maximum size of 1048576 bytes",
				err,
			)
		}
		assertCredentialsPathError(t, err, "read", path)
		if strings.Contains(err.Error(), "secret-value-must-not-leak") {
			t.Fatalf("error leaked file content: %v", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("toctou_samefile_rotation_retries_once_and_succeeds", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		dir := t.TempDir()
		path := filepath.Join(dir, "adc.json")
		initial := newPaddedAuthorizedUserJSON(t, 256)
		rotated := []byte(
			`{"type":"authorized_user","client_id":"id","client_secret":"secret-value-must-not-leak",` +
				`"refresh_token":"tok","quota_project_id":"rotated-quota-project"}`,
		)
		if err := os.WriteFile(path, initial, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origStat := statCredentialsFile
		origOpen := openCredentialsFile
		t.Cleanup(func() {
			statCredentialsFile = origStat
			openCredentialsFile = origOpen
		})
		var statCalls atomic.Int32
		statCredentialsFile = func(name string) (fs.FileInfo, error) {
			statCalls.Add(1)
			return origStat(name)
		}
		var openCalls atomic.Int32
		var openedFiles []*os.File
		var firstClosedBeforeRetry bool
		openCredentialsFile = func(name string) (*os.File, error) {
			call := openCalls.Add(1)
			if call == 1 {
				replacement := filepath.Join(dir, "rotated.json")
				if err := os.WriteFile(replacement, rotated, 0o600); err != nil {
					return nil, err
				}
				if err := os.Rename(replacement, name); err != nil {
					return nil, err
				}
			} else if call == 2 && len(openedFiles) == 1 {
				firstClosedBeforeRetry = errors.Is(readClosedFileErr(openedFiles[0]), fs.ErrClosed)
			}
			f, err := origOpen(name)
			if err == nil {
				openedFiles = append(openedFiles, f)
			}
			return f, err
		}

		got, err := loadQuotaProject(t)
		if err != nil || got != "rotated-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "rotated-quota-project")
		}
		if statCalls.Load() != 2 {
			t.Fatalf("statCredentialsFile calls = %d, want 2", statCalls.Load())
		}
		if openCalls.Load() != 2 {
			t.Fatalf("openCredentialsFile calls = %d, want 2 (initial mismatch + single retry)", openCalls.Load())
		}
		if !firstClosedBeforeRetry {
			t.Fatal("first attempt file handle was not closed before retry opened second handle")
		}
		if len(openedFiles) != 2 {
			t.Fatalf("openedFiles len = %d, want 2", len(openedFiles))
		}
		for i, f := range openedFiles {
			if readErr := readClosedFileErr(f); !errors.Is(readErr, fs.ErrClosed) {
				t.Fatalf("openedFiles[%d].Read() = %v, want fs.ErrClosed (FD must not leak)", i, readErr)
			}
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("toctou_samefile_persistent_mismatch_fails_closed_without_fd_leak", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		dir := t.TempDir()
		stated := filepath.Join(dir, "stated.json")
		swapped := filepath.Join(dir, "swapped.json")
		payload := newPaddedAuthorizedUserJSON(t, 256)
		if err := os.WriteFile(stated, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(swapped, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", stated)

		origStat := statCredentialsFile
		origOpen := openCredentialsFile
		t.Cleanup(func() {
			statCredentialsFile = origStat
			openCredentialsFile = origOpen
		})
		var statCalls atomic.Int32
		statCredentialsFile = func(name string) (fs.FileInfo, error) {
			statCalls.Add(1)
			return origStat(name)
		}
		var openCalls atomic.Int32
		var openedFiles []*os.File
		var firstClosedBeforeRetry bool
		openCredentialsFile = func(string) (*os.File, error) {
			call := openCalls.Add(1)
			if call == 2 && len(openedFiles) == 1 {
				firstClosedBeforeRetry = errors.Is(readClosedFileErr(openedFiles[0]), fs.ErrClosed)
			}
			f, err := origOpen(swapped)
			if err == nil {
				openedFiles = append(openedFiles, f)
			}
			return f, err
		}

		_, err := loadQuotaProject(t)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf("QuotaProjectID() error = %v, want file changed while opening error", err)
		}
		assertCredentialsPathError(t, err, "open", stated)
		if !errors.Is(err, errCredentialsFileChanged) {
			t.Fatalf("QuotaProjectID() error = %v, want errCredentialsFileChanged", err)
		}
		if statCalls.Load() != 2 {
			t.Fatalf("statCredentialsFile calls = %d, want 2", statCalls.Load())
		}
		if openCalls.Load() != 2 {
			t.Fatalf("openCredentialsFile calls = %d, want 2 (bounded to 1 retry)", openCalls.Load())
		}
		if !firstClosedBeforeRetry {
			t.Fatal("first attempt file handle was not closed before retry opened second handle")
		}
		if len(openedFiles) != 2 {
			t.Fatalf("openedFiles len = %d, want 2", len(openedFiles))
		}
		for i, f := range openedFiles {
			if readErr := readClosedFileErr(f); !errors.Is(readErr, fs.ErrClosed) {
				t.Fatalf("openedFiles[%d].Read() = %v, want fs.ErrClosed (FD must not leak)", i, readErr)
			}
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("well_known_stat_errors_fall_back_and_join_diagnostics", func(t *testing.T) {
		loopErr := errors.New("too many levels of symbolic links")
		nameTooLongErr := errors.New("file name too long")
		for _, tc := range []struct {
			name    string
			statErr error
		}{
			{name: "permission_denied", statErr: fs.ErrPermission},
			{name: "symlink_loop", statErr: loopErr},
			{name: "name_too_long", statErr: nameTooLongErr},
		} {
			t.Run(tc.name+"_detect_succeeds", func(t *testing.T) {
				isolateBoundsADC(t)
				detectCalls := stubBoundsDetectDefault(t)
				openCalls := countOpenCredentialsCalls(t)

				origStat := statCredentialsFile
				t.Cleanup(func() { statCredentialsFile = origStat })
				statCredentialsFile = func(name string) (fs.FileInfo, error) {
					return nil, &os.PathError{Op: "stat", Path: name, Err: tc.statErr}
				}

				got, err := loadQuotaProject(t)
				if err != nil || got != "fallback-quota-project" {
					t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
				}
				if detectCalls.Load() != 1 {
					t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
				}
				if openCalls.Load() != 0 {
					t.Fatalf("openCredentialsFile calls = %d, want 0", openCalls.Load())
				}
			})

			t.Run(tc.name+"_detect_fails_joins_stat_error", func(t *testing.T) {
				isolateBoundsADC(t)
				openCalls := countOpenCredentialsCalls(t)

				defaultErr := errors.New("default credentials unavailable")
				origDetect := detectDefaultCredentials
				t.Cleanup(func() { detectDefaultCredentials = origDetect })
				var detectCalls atomic.Int32
				detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
					detectCalls.Add(1)
					return nil, defaultErr
				}

				origStat := statCredentialsFile
				t.Cleanup(func() { statCredentialsFile = origStat })
				statCredentialsFile = func(name string) (fs.FileInfo, error) {
					return nil, &os.PathError{Op: "stat", Path: name, Err: tc.statErr}
				}

				_, err := loadQuotaProject(t)
				if !errors.Is(err, defaultErr) || !errors.Is(err, tc.statErr) {
					t.Fatalf("QuotaProjectID() error = %v, want joined %v and %v", err, defaultErr, tc.statErr)
				}
				if detectCalls.Load() != 1 {
					t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
				}
				if openCalls.Load() != 0 {
					t.Fatalf("openCredentialsFile calls = %d, want 0", openCalls.Load())
				}
			})

			t.Run(tc.name+"_explicit_env_fails_closed", func(t *testing.T) {
				isolateBoundsADC(t)
				detectCalls := stubBoundsDetectDefault(t)
				openCalls := countOpenCredentialsCalls(t)
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "creds.json"))

				origStat := statCredentialsFile
				t.Cleanup(func() { statCredentialsFile = origStat })
				statCredentialsFile = func(name string) (fs.FileInfo, error) {
					return nil, &os.PathError{Op: "stat", Path: name, Err: tc.statErr}
				}

				_, err := loadQuotaProject(t)
				if !errors.Is(err, tc.statErr) {
					t.Fatalf("QuotaProjectID() error = %v, want %v", err, tc.statErr)
				}
				if detectCalls.Load() != 0 {
					t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
				}
				if openCalls.Load() != 0 {
					t.Fatalf("openCredentialsFile calls = %d, want 0", openCalls.Load())
				}
			})
		}
	})

	t.Run("well_known_missing_stat_error_not_joined_when_detect_fails", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			statErr error
		}{
			{name: "not_exist", statErr: fs.ErrNotExist},
			{name: "not_dir", statErr: syscall.ENOTDIR},
		} {
			t.Run(tc.name, func(t *testing.T) {
				isolateBoundsADC(t)

				defaultErr := errors.New("default credentials unavailable")
				origDetect := detectDefaultCredentials
				t.Cleanup(func() { detectDefaultCredentials = origDetect })
				var detectCalls atomic.Int32
				detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
					detectCalls.Add(1)
					return nil, defaultErr
				}

				origStat := statCredentialsFile
				t.Cleanup(func() { statCredentialsFile = origStat })
				statCredentialsFile = func(name string) (fs.FileInfo, error) {
					return nil, &os.PathError{Op: "stat", Path: name, Err: tc.statErr}
				}

				_, err := loadQuotaProject(t)
				if !errors.Is(err, defaultErr) {
					t.Fatalf("QuotaProjectID() error = %v, want %v", err, defaultErr)
				}
				if errors.Is(err, tc.statErr) {
					t.Fatalf("QuotaProjectID() error = %v, must not join missing-path error %v", err, tc.statErr)
				}
				if detectCalls.Load() != 1 {
					t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
				}
			})
		}
	})

	t.Run("well_known_stat_fallback_enforces_credentials_policy", func(t *testing.T) {
		isolateBoundsADC(t)

		origStat := statCredentialsFile
		t.Cleanup(func() { statCredentialsFile = origStat })
		statCredentialsFile = func(name string) (fs.FileInfo, error) {
			return nil, &os.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
		}

		userJSON := newPaddedAuthorizedUserJSON(t, 256)
		origDetect := detectDefaultCredentials
		t.Cleanup(func() { detectDefaultCredentials = origDetect })
		var detectCalls atomic.Int32
		detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
			detectCalls.Add(1)
			return credentials.NewCredentialsFromJSON(credentials.AuthorizedUser, userJSON, opts)
		}

		policy, _, sentinel := recordingPolicy(credentials.AuthorizedUser)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: scopes}, nil, policy)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() init error = %v", err)
		}
		defer cleanup()

		_, err = creds.QuotaProjectID(context.Background())
		if !errors.Is(err, sentinel) {
			t.Fatalf("QuotaProjectID() error = %v, want policy error %v", err, sentinel)
		}
		if errors.Is(err, fs.ErrPermission) {
			t.Fatalf("QuotaProjectID() error = %v, policy error must be returned unchanged", err)
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("toctou_samefile_retry_stat_error_fails_closed_on_well_known", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		payload := newPaddedAuthorizedUserJSON(t, 256)
		if err := os.WriteFile(wellKnown, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		swapped := filepath.Join(t.TempDir(), "swapped.json")
		if err := os.WriteFile(swapped, payload, 0o600); err != nil {
			t.Fatal(err)
		}

		origStat := statCredentialsFile
		origOpen := openCredentialsFile
		t.Cleanup(func() {
			statCredentialsFile = origStat
			openCredentialsFile = origOpen
		})
		var statCalls atomic.Int32
		statCredentialsFile = func(name string) (fs.FileInfo, error) {
			if statCalls.Add(1) == 2 {
				return nil, &os.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
			}
			return origStat(name)
		}
		openCredentialsFile = func(string) (*os.File, error) {
			return origOpen(swapped)
		}

		_, err := loadQuotaProject(t)
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("QuotaProjectID() error = %v, want fs.ErrPermission", err)
		}
		if statCalls.Load() != 2 {
			t.Fatalf("statCredentialsFile calls = %d, want 2", statCalls.Load())
		}
		if detectCalls.Load() != 0 {
			t.Fatalf(
				"detectDefaultCredentials calls = %d, want 0 (retry Stat error must not fall back)",
				detectCalls.Load(),
			)
		}
	})

	t.Run("real_io_path_error_deduplicates_matching_path_only", func(t *testing.T) {
		t.Run("WrapCredentialsReadError_helper", func(t *testing.T) {
			const target = "/tmp/adc.json"
			const prefix = CredentialsFileReadErrPrefix

			if prefix != "reading credentials file" {
				t.Fatalf("CredentialsFileReadErrPrefix = %q, want %q", prefix, "reading credentials file")
			}

			if got := WrapCredentialsReadError(prefix, target, nil); got != nil {
				t.Fatalf("WrapCredentialsReadError(prefix, nil) = %v, want nil", got)
			}
			if got := WrapCredentialsReadError("", target, nil); got != nil {
				t.Fatalf("WrapCredentialsReadError(empty prefix, nil) = %v, want nil", got)
			}

			same := &fs.PathError{Op: "open", Path: target, Err: fs.ErrPermission}
			gotSame := WrapCredentialsReadError(prefix, target, same)
			if gotSame.Error() != prefix+": "+same.Error() {
				t.Fatalf("WrapCredentialsReadError(same) = %q, want %q", gotSame.Error(), prefix+": "+same.Error())
			}
			if strings.Count(gotSame.Error(), target) != 1 {
				t.Fatalf("WrapCredentialsReadError(same) = %q, want path once", gotSame.Error())
			}
			if !errors.Is(gotSame, fs.ErrPermission) {
				t.Fatalf("WrapCredentialsReadError(same) = %v, want fs.ErrPermission", gotSame)
			}
			var gotPathErr *fs.PathError
			if !errors.As(gotSame, &gotPathErr) || gotPathErr.Path != target {
				t.Fatalf("WrapCredentialsReadError(same) PathError = %v, want path %q", gotPathErr, target)
			}

			gotSameCustom := WrapCredentialsReadError("reading -credentials-file", target, same)
			if gotSameCustom.Error() != "reading -credentials-file: "+same.Error() {
				t.Fatalf("WrapCredentialsReadError(custom, same) = %q, want %q", gotSameCustom.Error(), "reading -credentials-file: "+same.Error())
			}
			if !errors.Is(gotSameCustom, fs.ErrPermission) {
				t.Fatalf("WrapCredentialsReadError(custom, same) = %v, want fs.ErrPermission", gotSameCustom)
			}

			gotSameEmpty := WrapCredentialsReadError("", target, same)
			if gotSameEmpty.Error() != same.Error() {
				t.Fatalf("WrapCredentialsReadError(empty, same) = %q, want %q", gotSameEmpty.Error(), same.Error())
			}
			if !errors.Is(gotSameEmpty, fs.ErrPermission) {
				t.Fatalf("WrapCredentialsReadError(empty, same) = %v, want fs.ErrPermission", gotSameEmpty)
			}

			wrappedSame := fmt.Errorf("io layer: %w", same)
			gotWrappedSame := WrapCredentialsReadError(prefix, target, wrappedSame)
			if gotWrappedSame.Error() != prefix+": "+wrappedSame.Error() {
				t.Fatalf("WrapCredentialsReadError(wrappedSame) = %q, want %q", gotWrappedSame.Error(), prefix+": "+wrappedSame.Error())
			}
			if strings.Count(gotWrappedSame.Error(), target) != 1 {
				t.Fatalf("WrapCredentialsReadError(wrappedSame) = %q, want path once", gotWrappedSame.Error())
			}
			if !errors.Is(gotWrappedSame, fs.ErrPermission) {
				t.Fatalf("WrapCredentialsReadError(wrappedSame) = %v, want fs.ErrPermission", gotWrappedSame)
			}

			other := &fs.PathError{Op: "open", Path: "/tmp/other.json", Err: fs.ErrNotExist}
			gotOther := WrapCredentialsReadError(prefix, target, other)
			wantOther := fmt.Sprintf("%s %q: %s", prefix, target, other.Error())
			if gotOther.Error() != wantOther {
				t.Fatalf("WrapCredentialsReadError(other) = %q, want %q", gotOther.Error(), wantOther)
			}
			if !errors.Is(gotOther, fs.ErrNotExist) {
				t.Fatalf("WrapCredentialsReadError(other) = %v, want fs.ErrNotExist", gotOther)
			}

			gotOtherEmpty := WrapCredentialsReadError("", target, other)
			wantOtherEmpty := fmt.Sprintf("%q: %s", target, other.Error())
			if gotOtherEmpty.Error() != wantOtherEmpty {
				t.Fatalf("WrapCredentialsReadError(empty, other) = %q, want %q", gotOtherEmpty.Error(), wantOtherEmpty)
			}
			if !errors.Is(gotOtherEmpty, fs.ErrNotExist) {
				t.Fatalf("WrapCredentialsReadError(empty, other) = %v, want fs.ErrNotExist", gotOtherEmpty)
			}

			wrappedOther := fmt.Errorf("io layer: %w", other)
			gotWrappedOther := WrapCredentialsReadError(prefix, target, wrappedOther)
			wantWrappedOther := fmt.Sprintf("%s %q: %s", prefix, target, wrappedOther.Error())
			if gotWrappedOther.Error() != wantWrappedOther {
				t.Fatalf("WrapCredentialsReadError(wrappedOther) = %q, want %q", gotWrappedOther.Error(), wantWrappedOther)
			}
			if !errors.Is(gotWrappedOther, wrappedOther) || !errors.Is(gotWrappedOther, fs.ErrNotExist) {
				t.Fatalf("WrapCredentialsReadError(wrappedOther) = %v, want wrappedOther and fs.ErrNotExist", gotWrappedOther)
			}

			plain := errors.New("short read")
			gotPlain := WrapCredentialsReadError(prefix, target, plain)
			wantPlain := fmt.Sprintf("%s %q: short read", prefix, target)
			if gotPlain.Error() != wantPlain {
				t.Fatalf("WrapCredentialsReadError(plain) = %q, want %q", gotPlain.Error(), wantPlain)
			}
			if !errors.Is(gotPlain, plain) {
				t.Fatalf("WrapCredentialsReadError(plain) = %v, want %v", gotPlain, plain)
			}

			gotPlainEmpty := WrapCredentialsReadError("", target, plain)
			wantPlainEmpty := fmt.Sprintf("%q: short read", target)
			if gotPlainEmpty.Error() != wantPlainEmpty {
				t.Fatalf("WrapCredentialsReadError(empty, plain) = %q, want %q", gotPlainEmpty.Error(), wantPlainEmpty)
			}
			if !errors.Is(gotPlainEmpty, plain) {
				t.Fatalf("WrapCredentialsReadError(empty, plain) = %v, want %v", gotPlainEmpty, plain)
			}

			var nilPathErr *fs.PathError
			gotTypedNil := WrapCredentialsReadError(prefix, target, nilPathErr)
			wantTypedNil := fmt.Sprintf("%s %q: <nil>", prefix, target)
			if gotTypedNil == nil || gotTypedNil.Error() != wantTypedNil {
				t.Fatalf("WrapCredentialsReadError(typed nil) = %v, want %q", gotTypedNil, wantTypedNil)
			}
			if !errors.Is(gotTypedNil, nilPathErr) {
				t.Fatalf("WrapCredentialsReadError(typed nil) = %v, want errors.Is(nilPathErr)", gotTypedNil)
			}
			var asNilPathErr *fs.PathError
			if !errors.As(gotTypedNil, &asNilPathErr) || asNilPathErr != nil {
				t.Fatalf("WrapCredentialsReadError(typed nil) PathError = %v, want typed nil", asNilPathErr)
			}

			gotTypedNilEmpty := WrapCredentialsReadError("", target, nilPathErr)
			wantTypedNilEmpty := fmt.Sprintf("%q: <nil>", target)
			if gotTypedNilEmpty == nil || gotTypedNilEmpty.Error() != wantTypedNilEmpty {
				t.Fatalf("WrapCredentialsReadError(empty, typed nil) = %v, want %q", gotTypedNilEmpty, wantTypedNilEmpty)
			}
			if !errors.Is(gotTypedNilEmpty, nilPathErr) {
				t.Fatalf("WrapCredentialsReadError(empty, typed nil) = %v, want errors.Is(nilPathErr)", gotTypedNilEmpty)
			}

			wrappedTypedNil := fmt.Errorf("io layer: %w", nilPathErr)
			gotWrappedTypedNil := WrapCredentialsReadError(prefix, target, wrappedTypedNil)
			wantWrappedTypedNil := fmt.Sprintf("%s %q: io layer: <nil>", prefix, target)
			if gotWrappedTypedNil == nil || gotWrappedTypedNil.Error() != wantWrappedTypedNil {
				t.Fatalf("WrapCredentialsReadError(wrapped typed nil) = %v, want %q", gotWrappedTypedNil, wantWrappedTypedNil)
			}
			if !errors.Is(gotWrappedTypedNil, wrappedTypedNil) || !errors.Is(gotWrappedTypedNil, nilPathErr) {
				t.Fatalf("WrapCredentialsReadError(wrapped typed nil) = %v, want wrappedTypedNil and nilPathErr", gotWrappedTypedNil)
			}
			var asWrappedNilPathErr *fs.PathError
			if !errors.As(gotWrappedTypedNil, &asWrappedNilPathErr) || asWrappedNilPathErr != nil {
				t.Fatalf("WrapCredentialsReadError(wrapped typed nil) PathError = %v, want typed nil", asWrappedNilPathErr)
			}

			gotWrappedTypedNilEmpty := WrapCredentialsReadError("", target, wrappedTypedNil)
			wantWrappedTypedNilEmpty := fmt.Sprintf("%q: io layer: <nil>", target)
			if gotWrappedTypedNilEmpty == nil || gotWrappedTypedNilEmpty.Error() != wantWrappedTypedNilEmpty {
				t.Fatalf("WrapCredentialsReadError(empty, wrapped typed nil) = %v, want %q", gotWrappedTypedNilEmpty, wantWrappedTypedNilEmpty)
			}
			if !errors.Is(gotWrappedTypedNilEmpty, wrappedTypedNil) || !errors.Is(gotWrappedTypedNilEmpty, nilPathErr) {
				t.Fatalf("WrapCredentialsReadError(empty, wrapped typed nil) = %v, want wrappedTypedNil and nilPathErr", gotWrappedTypedNilEmpty)
			}
		})

		t.Run("stat_io_path_error", func(t *testing.T) {
			isolateBoundsADC(t)
			stubBoundsDetectDefault(t)
			path := filepath.Join(t.TempDir(), "stat-err.json")
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

			origStat := statCredentialsFile
			t.Cleanup(func() { statCredentialsFile = origStat })
			statCredentialsFile = func(name string) (fs.FileInfo, error) {
				return nil, &os.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
			}

			_, err := loadQuotaProject(t)
			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("QuotaProjectID(stat err) = %v, want fs.ErrPermission", err)
			}
			if strings.Count(err.Error(), path) != 1 {
				t.Fatalf("QuotaProjectID(stat err) = %q, want path once", err.Error())
			}
			if !strings.HasPrefix(err.Error(), "reading credentials file: stat ") {
				t.Fatalf("QuotaProjectID(stat err) = %q, want prefix %q", err.Error(), "reading credentials file: stat ")
			}
		})

		t.Run("open_io_path_error", func(t *testing.T) {
			isolateBoundsADC(t)
			stubBoundsDetectDefault(t)
			path := filepath.Join(t.TempDir(), "open-err.json")
			if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

			origOpen := openCredentialsFile
			t.Cleanup(func() { openCredentialsFile = origOpen })
			openCredentialsFile = func(name string) (*os.File, error) {
				return nil, &os.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
			}

			_, err := loadQuotaProject(t)
			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("QuotaProjectID(open err) = %v, want fs.ErrPermission", err)
			}
			if strings.Count(err.Error(), path) != 1 {
				t.Fatalf("QuotaProjectID(open err) = %q, want path once", err.Error())
			}
			if !strings.HasPrefix(err.Error(), "reading credentials file: open ") {
				t.Fatalf("QuotaProjectID(open err) = %q, want prefix %q", err.Error(), "reading credentials file: open ")
			}
		})

		t.Run("fstat_io_path_error", func(t *testing.T) {
			isolateBoundsADC(t)
			stubBoundsDetectDefault(t)
			path := filepath.Join(t.TempDir(), "fstat-err.json")
			if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

			origOpen := openCredentialsFile
			t.Cleanup(func() { openCredentialsFile = origOpen })
			openCredentialsFile = func(name string) (*os.File, error) {
				f, err := origOpen(name)
				if err != nil {
					return nil, err
				}
				_ = f.Close()
				return f, nil
			}

			_, err := loadQuotaProject(t)
			if err == nil {
				t.Fatal("QuotaProjectID(f.Stat on closed file) = nil, want error")
			}
			var pathErr *fs.PathError
			if !errors.As(err, &pathErr) || pathErr.Path != path {
				t.Fatalf("QuotaProjectID(f.Stat err) = %v, want *fs.PathError with Path %q", err, path)
			}
			if strings.Count(err.Error(), path) != 1 {
				t.Fatalf("QuotaProjectID(f.Stat err) = %q, want path once", err.Error())
			}
			if strings.Contains(err.Error(), fmt.Sprintf("reading credentials file %q:", path)) {
				t.Fatalf("QuotaProjectID(f.Stat err) = %q, must not duplicate path", err.Error())
			}
			if !strings.HasPrefix(err.Error(), CredentialsFileReadErrPrefix+": ") {
				t.Fatalf("QuotaProjectID(f.Stat err) = %q, want prefix %q", err.Error(), CredentialsFileReadErrPrefix+": ")
			}
		})

		t.Run("read_io_path_and_plain_errors", func(t *testing.T) {
			const path = "/tmp/read-err.json"
			_, err := readBoundedCredentialsReader(
				path,
				&countingCredentialsReader{err: &fs.PathError{Op: "read", Path: path, Err: fs.ErrClosed}},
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
				&countingCredentialsReader{err: plainErr},
				maxCredentialsFileBytes,
			)
			if !errors.Is(err, plainErr) {
				t.Fatalf("readBoundedCredentialsReader(plainErr) = %v, want %v", err, plainErr)
			}
			wantPlain := fmt.Sprintf("reading credentials file %q: unexpected io fault", path)
			if err.Error() != wantPlain {
				t.Fatalf("readBoundedCredentialsReader(plainErr) = %q, want %q", err.Error(), wantPlain)
			}
		})
	})
}

func TestWithResponseHeaderTimeout(t *testing.T) {
	resetAmbientAuthEnv(t)

	t.Run("sets_transport_header_timeout_without_whole_request_timeout_and_last_positive_wins", func(t *testing.T) {
		origNewAPITransport := newAPITransport
		t.Cleanup(func() { newAPITransport = origNewAPITransport })

		var capturedBase *http.Transport
		newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
			capturedBase = base.(*http.Transport)
			return origNewAPITransport(ctx, base, opts...)
		}

		swapped := swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.ResponseHeaderTimeout = 0
		})

		opts := []option.ClientOption{
			option.WithoutAuthentication(),
			WithResponseHeaderTimeout(5 * time.Second),
			WithResponseHeaderTimeout(0),
			WithResponseHeaderTimeout(-time.Second),
			WithResponseHeaderTimeout(12 * time.Second),
			WithResponseHeaderTimeout(0),
			WithResponseHeaderTimeout(-time.Second),
		}
		if got := ConfiguredResponseHeaderTimeout(opts); got != 12*time.Second {
			t.Fatalf("ConfiguredResponseHeaderTimeout(opts) = %v, want 12s", got)
		}
		client, _, cleanup, err := NewClient(context.Background(), nil, opts...)
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		defer cleanup()

		if client.Timeout != 0 {
			t.Fatalf("client.Timeout = %v, want 0", client.Timeout)
		}
		if capturedBase == nil {
			t.Fatal("expected base *http.Transport to be passed to newAPITransport")
		}
		if capturedBase.ResponseHeaderTimeout != 12*time.Second {
			t.Fatalf("base.ResponseHeaderTimeout = %v, want 12s", capturedBase.ResponseHeaderTimeout)
		}
		if swapped.ResponseHeaderTimeout != 0 {
			t.Fatalf("DefaultTransport.ResponseHeaderTimeout mutated to %v, want 0", swapped.ResponseHeaderTimeout)
		}
	})

	t.Run("non_positive_duration_is_noop", func(t *testing.T) {
		origNewAPITransport := newAPITransport
		t.Cleanup(func() { newAPITransport = origNewAPITransport })

		var capturedBase *http.Transport
		newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
			capturedBase = base.(*http.Transport)
			return origNewAPITransport(ctx, base, opts...)
		}

		swapDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.ResponseHeaderTimeout = 0
		})

		opts := []option.ClientOption{
			option.WithoutAuthentication(),
			WithResponseHeaderTimeout(0),
			WithResponseHeaderTimeout(-5 * time.Second),
		}
		if got := ConfiguredResponseHeaderTimeout(opts); got != 0 {
			t.Fatalf("ConfiguredResponseHeaderTimeout(non-positive) = %v, want 0", got)
		}
		_, _, cleanup, err := NewClient(context.Background(), nil, opts...)
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		defer cleanup()

		if capturedBase.ResponseHeaderTimeout != 0 {
			t.Fatalf("base.ResponseHeaderTimeout = %v, want 0", capturedBase.ResponseHeaderTimeout)
		}
	})

	t.Run("rejects_combination_with_WithHTTPClient", func(t *testing.T) {
		_, _, cleanup, err := NewClient(
			context.Background(),
			nil,
			option.WithHTTPClient(&http.Client{}),
			WithResponseHeaderTimeout(5*time.Second),
		)
		if cleanup != nil {
			cleanup()
		}
		if err == nil || !strings.Contains(err.Error(), "WithResponseHeaderTimeout cannot be combined with option.WithHTTPClient") {
			t.Fatalf("NewClient(WithHTTPClient + WithResponseHeaderTimeout) err = %v, want rejection", err)
		}
	})

	t.Run("times_out_stalled_headers_while_allowing_long_streaming_body", func(t *testing.T) {
		releaseStall := make(chan struct{})
		t.Cleanup(func() { close(releaseStall) })

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/stall" {
				select {
				case <-releaseStall:
				case <-r.Context().Done():
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			for i := range 4 {
				if i > 0 {
					timer := time.NewTimer(45 * time.Millisecond)
					select {
					case <-timer.C:
					case <-r.Context().Done():
						timer.Stop()
						return
					}
					timer.Stop()
				}
				_, _ = io.WriteString(w, "chunk-")
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
		}))
		t.Cleanup(srv.Close)

		client, _, cleanup, err := NewClient(
			context.Background(),
			nil,
			option.WithoutAuthentication(),
			option.WithEndpoint(srv.URL),
			WithResponseHeaderTimeout(50*time.Millisecond),
		)
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		defer cleanup()

		stallCtx, cancelStall := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelStall()
		reqStall, err := http.NewRequestWithContext(stallCtx, http.MethodGet, srv.URL+"/stall", nil)
		if err != nil {
			t.Fatalf("NewRequestWithContext(stall): %v", err)
		}
		start := time.Now()
		respStall, err := client.Do(reqStall)
		if respStall != nil {
			_ = respStall.Body.Close()
		}
		if err == nil {
			t.Fatal("stalled-header request succeeded, want timeout error")
		}
		if stallCtx.Err() != nil {
			t.Fatalf("stalled-header request hit outer context deadline (%v) instead of ResponseHeaderTimeout: %v", time.Since(start), err)
		}

		streamCtx, cancelStream := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelStream()
		reqStream, err := http.NewRequestWithContext(streamCtx, http.MethodGet, srv.URL+"/stream", nil)
		if err != nil {
			t.Fatalf("NewRequestWithContext(stream): %v", err)
		}
		respStream, err := client.Do(reqStream)
		if err != nil {
			t.Fatalf("streaming request failed: %v", err)
		}
		defer func() { _ = respStream.Body.Close() }()
		got, err := io.ReadAll(respStream.Body)
		if err != nil {
			t.Fatalf("reading streaming body: %v", err)
		}
		if want := "chunk-chunk-chunk-chunk-"; string(got) != want {
			t.Fatalf("streaming body = %q, want %q", string(got), want)
		}
	})
}

func TestHasHTTPClientOption(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		opts []option.ClientOption
		want bool
	}{
		{name: "empty", opts: nil, want: false},
		{name: "nil_client", opts: []option.ClientOption{option.WithHTTPClient(nil)}, want: false},
		{name: "non_nil_client", opts: []option.ClientOption{option.WithHTTPClient(&http.Client{})}, want: true},
		{
			name: "non_nil_then_nil_clears_client",
			opts: []option.ClientOption{option.WithHTTPClient(&http.Client{}), option.WithHTTPClient(nil)},
			want: false,
		},
		{
			name: "nil_then_non_nil_sets_client",
			opts: []option.ClientOption{option.WithHTTPClient(nil), option.WithHTTPClient(&http.Client{})},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasHTTPClientOption(tc.opts); got != tc.want {
				t.Fatalf("HasHTTPClientOption() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCanonicalCustomUniverseDomainCase(t *testing.T) {
	t.Run("folds_gdu_case_insensitively_and_preserves_sovereign_exact_casing", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain("GOOGLEAPIS.COM")}); got != "googleapis.com" {
			t.Fatalf("ConfiguredUniverseDomain(GOOGLEAPIS.COM) = %q, want %q", got, "googleapis.com")
		}
		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain(" googleapis.com ")}); got != " googleapis.com " {
			t.Fatalf("ConfiguredUniverseDomain(padded GDU) = %q, want unchanged padded string", got)
		}
		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain("Apis-Tpclp.Goog")}); got != "Apis-Tpclp.Goog" {
			t.Fatalf("ConfiguredUniverseDomain(Apis-Tpclp.Goog) = %q, want exact casing %q", got, "Apis-Tpclp.Goog")
		}
		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain("SOVEREIGN.EXAMPLE")}); got != "SOVEREIGN.EXAMPLE" {
			t.Fatalf("ConfiguredUniverseDomain(SOVEREIGN.EXAMPLE) = %q, want exact casing %q", got, "SOVEREIGN.EXAMPLE")
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		// GDU folds case-insensitively between client option and ADC credentials.
		credsGDU := auth.NewCredentials(&auth.CredentialsOptions{
			TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
				return &auth.Token{Value: "gdu-token", Type: "Bearer"}, nil
			}),
			UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
				return "googleapis.com", nil
			}),
		})
		client, _, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/devstorage.read_only"},
			option.WithEndpoint(srv.URL),
			option.WithUniverseDomain("GOOGLEAPIS.COM"),
			option.WithAuthCredentials(credsGDU),
		)
		if err != nil {
			t.Fatalf("NewClient(GOOGLEAPIS.COM) error = %v", err)
		}
		defer cleanup()

		resp, err := client.Get(srv.URL + "/ok")
		if err != nil {
			t.Fatalf("client.Get(GOOGLEAPIS.COM vs googleapis.com ADC) error = %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		// Non-default sovereign ADC JSON preserves exact JSON casing via CredentialsForUniverse.
		adcJSON := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"Apis-Tpclp.Goog"}`)
		credsSov, credsCleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			adcJSON,
			nil,
			"Apis-Tpclp.Goog",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse(mixed-case sovereign ADC JSON) error = %v", err)
		}
		defer credsCleanup()
		gotU, err := credsSov.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("credsSov.UniverseDomain() error = %v", err)
		}
		if gotU != "Apis-Tpclp.Goog" {
			t.Fatalf("credsSov.UniverseDomain() = %q, want exact JSON casing %q", gotU, "Apis-Tpclp.Goog")
		}
	})

	t.Run("metadata_server_gdu_folds_and_sovereign_enforces_exact_casing", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		emptyHome := t.TempDir()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("HOME", emptyHome)
		t.Setenv("APPDATA", emptyHome)
		t.Setenv("CLOUDSDK_CONFIG", emptyHome)
		origDetect := detectDefaultCredentials
		t.Cleanup(func() { detectDefaultCredentials = origDetect })

		var mdsUniverse string
		detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
			return auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
					return &auth.Token{
						Value:    "mds-token",
						Type:     "Bearer",
						Metadata: map[string]any{"auth.google.tokenSource": "compute-metadata"},
					}, nil
				}),
				UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
					return mdsUniverse, nil
				}),
			}), nil
		}

		// GDU folds case-insensitively on metadata-server credentials.
		mdsUniverse = "googleapis.com"
		gduCreds, gduCleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil, nil, "GOOGLEAPIS.COM",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse(MDS GDU) error = %v", err)
		}
		defer gduCleanup()
		tok, err := gduCreds.Token(context.Background())
		if err != nil || tok.Value != "mds-token" {
			t.Fatalf("gduCreds.Token() = (%v, %v), want mds-token", tok, err)
		}

		// Exact-casing sovereign metadata-server credentials succeed.
		mdsUniverse = "Apis-Tpclp.Goog"
		exactCreds, exactCleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil, nil, "Apis-Tpclp.Goog",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse(MDS exact sovereign) error = %v", err)
		}
		defer exactCleanup()
		tok, err = exactCreds.Token(context.Background())
		if err != nil || tok.Value != "mds-token" {
			t.Fatalf("exactCreds.Token() = (%v, %v), want mds-token", tok, err)
		}

		// Differing sovereign casing fails closed without silently folding non-GDU domains.
		mismatchCreds, mismatchCleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil, nil, "apis-tpclp.goog",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse(MDS mismatched sovereign) error = %v", err)
		}
		defer mismatchCleanup()
		if _, err := mismatchCreds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("mismatchCreds.Token() error = %v, want universe mismatch error", err)
		}
	})
}
