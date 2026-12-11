// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"google.golang.org/api/option"
)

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
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte{})
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.ProjectID(context.Background()); err == nil {
			t.Fatal("ProjectID() with explicit empty JSON slice succeeded; want parse error without ADC fallback")
		}
	})

	t.Run("empty HOME never reads CWD .config/gcloud", func(t *testing.T) {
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
		defer func() { _ = c2.Close() }()

		trace.GotConn(httptrace.GotConnInfo{Conn: c1})
		closeConns()

		if _, err := c1.Write([]byte("ping")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Write() after closeConnections = %v, want io.ErrClosedPipe", err)
		}
	})

	t.Run("captures_real_http_client_connection", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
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

		closeConns()
	})
}

func TestLazyCredentialsValidationAndTokenPaths(t *testing.T) {
	t.Run("missing_google_application_credentials_file", func(t *testing.T) {
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "does-not-exist.json"))
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("Token() with missing GOOGLE_APPLICATION_CREDENTIALS succeeded; want read error")
		}
	})

	t.Run("missing_type_field_in_json", func(t *testing.T) {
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
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, []byte(`{"type":"external_account","credential_source":"not-an-object"}`))
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("Token() with malformed external_account credential_source succeeded; want unmarshal error")
		}
	})

	t.Run("external_account_certificate_enables_token_connection_closing", func(t *testing.T) {
		cert, _ := lifecycleTLSCertificate(t)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"workload-cert-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		defer srv.Close()

		tmp := t.TempDir()
		certConfigPath := filepath.Join(tmp, "cert_config.json")
		if err := os.WriteFile(certConfigPath, []byte(`{"version":1,"cert_configs":{"workload":{"cert_path":"`+filepath.ToSlash(filepath.Join(tmp, "missing.pem"))+`","key_path":"`+filepath.ToSlash(filepath.Join(tmp, "missing.key"))+`"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		credJSON := `{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"` + srv.URL + `","credential_source":{"certificate":{"certificate_config_location":"` + filepath.ToSlash(certConfigPath) + `"}}}`

		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: &http.Client{},
			},
			data: []byte(credJSON),
		}
		_, _ = lazy.load()
		if !lazy.closeTokenConnections {
			t.Fatal("expected external_account with certificate source to enable closeTokenConnections")
		}
		if lazy.detect.Client != nil {
			t.Fatal("expected external_account with certificate source to clear custom detect.Client")
		}
	})

	t.Run("lazy_token_traces_and_closes_when_closeTokenConnections_enabled", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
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
	})

	t.Run("home_without_adc_file_falls_back_to_detect_default", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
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
		if _, err := creds.Token(ctx); err == nil {
			t.Fatal("Token() with no ADC file and unreachable metadata server unexpectedly succeeded")
		}
	})
}

func TestDefaultTransportAndCertificateErrorPaths(t *testing.T) {
	t.Run("non_configurable_default_transport_rejected", func(t *testing.T) {
		orig := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = orig })
		http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("unused")
		})

		if _, err := newBase(); err == nil || !strings.Contains(err.Error(), "not configurable") {
			t.Fatalf("newBase() = %v, want not configurable error", err)
		}
		if _, _, err := Credentials(credentials.DetectOptions{}, nil); err == nil {
			t.Fatal("Credentials() succeeded with non-*http.Transport DefaultTransport")
		}
		if _, _, _, err := NewClient(context.Background(), nil); err == nil {
			t.Fatal("NewClient() (ADC path) succeeded with non-*http.Transport DefaultTransport")
		}
		if _, _, _, err := NewClient(context.Background(), nil, option.WithoutAuthentication()); err == nil {
			t.Fatal("NewClient() (explicit auth path) succeeded with non-*http.Transport DefaultTransport")
		}
	})

	t.Run("configureAPICertificate_handles_nil_option_and_nil_tls_config", func(t *testing.T) {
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

	t.Run("mtls_and_non_default_universe_conflict_fails_configureAPICertificate", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
		opts := []option.ClientOption{
			option.WithoutAuthentication(),
			option.WithUniverseDomain("custom.universe.example"),
			option.WithClientCertSource(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			}),
		}
		if _, _, _, err := NewClient(context.Background(), nil, opts...); err == nil {
			t.Fatal("NewClient() succeeded with client certificate on non-default universe domain")
		}
	})
}
