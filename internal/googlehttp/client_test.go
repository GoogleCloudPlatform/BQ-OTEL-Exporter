// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"google.golang.org/api/option"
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

func waitConnClosed(t *testing.T, name string, conns *lifecycleConnections) {
	t.Helper()
	select {
	case <-conns.done:
	case <-time.After(2 * time.Second):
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

		select {
		case <-conns.done:
		case <-time.After(2 * time.Second):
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

		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: &http.Client{},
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
		if lazy.detect.Client != nil {
			t.Fatal("expected external_account with certificate source to clear custom detect.Client")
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
		select {
		case <-conns.done:
		case <-time.After(2 * time.Second):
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

	t.Run("mtls_and_non_default_universe_conflict_fails_newAPITransport", func(t *testing.T) {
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
		if err := configureAPICertificate(&http.Transport{}, opts); err != nil {
			t.Fatalf("configureAPICertificate() with BaseRoundTripper unexpected error = %v", err)
		}
		_, _, _, err := NewClient(context.Background(), nil, opts...)
		if err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("NewClient() error = %v, want newAPITransport mTLS/universe conflict error", err)
		}
	})
}
