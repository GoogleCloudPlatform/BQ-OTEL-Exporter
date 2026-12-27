// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"testing"

	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"go.uber.org/goleak"
	"google.golang.org/api/option"
)

func sameClientCertFunc(a, b func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func TestApplyTLSConfigEnforcesTLS12Floor(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		inMin          uint16
		inMax          uint16
		wantMin        uint16
		wantMax        uint16
		preserveClient bool
		callerHasCert  bool
	}{
		{
			name:    "zero_min_version_clamped_to_tls12",
			inMin:   0,
			wantMin: tls.VersionTLS12,
		},
		{
			name:    "tls10_clamped_to_tls12",
			inMin:   tls.VersionTLS10,
			wantMin: tls.VersionTLS12,
		},
		{
			name:    "tls11_clamped_to_tls12",
			inMin:   tls.VersionTLS11,
			wantMin: tls.VersionTLS12,
		},
		{
			name:    "tls12_preserved",
			inMin:   tls.VersionTLS12,
			wantMin: tls.VersionTLS12,
		},
		{
			name:           "tls13_preserved_with_existing_client_cert_callback",
			inMin:          tls.VersionTLS13,
			wantMin:        tls.VersionTLS13,
			preserveClient: true,
		},
		{
			name:          "tls10_with_caller_client_cert_clamped_without_mutating_caller",
			inMin:         tls.VersionTLS10,
			wantMin:       tls.VersionTLS12,
			callerHasCert: true,
		},
		{
			name:    "max_tls11_keeps_max_and_clamps_min_to_fail_closed",
			inMin:   tls.VersionTLS10,
			inMax:   tls.VersionTLS11,
			wantMin: tls.VersionTLS12,
			wantMax: tls.VersionTLS11,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			callerCfg := &tls.Config{
				MinVersion: tc.inMin,
				MaxVersion: tc.inMax,
			}
			if tc.callerHasCert {
				callerCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{}, nil
				}
			}
			origCallerCert := callerCfg.GetClientCertificate
			base := &http.Transport{}
			var preservedCalled bool
			if tc.preserveClient {
				base.TLSClientConfig = &tls.Config{
					MinVersion: tls.VersionTLS12,
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
						preservedCalled = true
						return &tls.Certificate{}, nil
					},
				}
			}

			tlsOpt := WithTLSConfig(callerCfg)
			ApplyTLSConfig(base, []option.ClientOption{tlsOpt})

			if base.TLSClientConfig == nil {
				t.Fatal("base.TLSClientConfig = nil, want non-nil")
			}
			if base.TLSClientConfig == callerCfg {
				t.Fatal("base.TLSClientConfig aliased callerCfg; want defensive clone")
			}
			if base.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("base.TLSClientConfig.MinVersion = %#x, want %#x", base.TLSClientConfig.MinVersion, tc.wantMin)
			}
			if base.TLSClientConfig.MaxVersion != tc.wantMax {
				t.Fatalf("base.TLSClientConfig.MaxVersion = %#x, want %#x", base.TLSClientConfig.MaxVersion, tc.wantMax)
			}
			if callerCfg.MinVersion != tc.inMin {
				t.Fatalf("callerCfg.MinVersion mutated to %#x, want %#x", callerCfg.MinVersion, tc.inMin)
			}
			if !sameClientCertFunc(callerCfg.GetClientCertificate, origCallerCert) {
				t.Fatal("callerCfg.GetClientCertificate was mutated in place")
			}
			if tc.callerHasCert && !sameClientCertFunc(base.TLSClientConfig.GetClientCertificate, origCallerCert) {
				t.Fatal("expected caller GetClientCertificate to be copied onto base.TLSClientConfig")
			}
			if tc.preserveClient {
				if base.TLSClientConfig.GetClientCertificate == nil {
					t.Fatal("expected existing GetClientCertificate to be preserved")
				}
				if _, err := base.TLSClientConfig.GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
					t.Fatalf("preserved GetClientCertificate error = %v", err)
				}
				if !preservedCalled {
					t.Fatal("preserved GetClientCertificate callback was not invoked")
				}
				// Reusing the same WithTLSConfig option on a fresh transport must not
				// leak base's preserved GetClientCertificate via option mutation.
				secondBase := &http.Transport{}
				ApplyTLSConfig(secondBase, []option.ClientOption{tlsOpt})
				if secondBase.TLSClientConfig == nil || secondBase.TLSClientConfig.GetClientCertificate != nil {
					t.Fatal("reused WithTLSConfig option leaked preserved GetClientCertificate")
				}
			}
		})
	}

	// Nil transport and nil WithTLSConfig remain safe no-ops.
	ApplyTLSConfig(nil, []option.ClientOption{WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS10})})
	noopBase := &http.Transport{}
	ApplyTLSConfig(noopBase, []option.ClientOption{WithTLSConfig(nil)})
	if noopBase.TLSClientConfig != nil {
		t.Fatalf("noopBase.TLSClientConfig = %#v, want nil", noopBase.TLSClientConfig)
	}
}

func TestTLSConfigCaptureClonesCipherSuites(t *testing.T) {
	t.Parallel()

	origSuites := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	callerCfg := &tls.Config{
		MinVersion:   tls.VersionTLS10,
		CipherSuites: slices.Clone(origSuites),
	}

	tlsOpt := WithTLSConfig(callerCfg)

	// Mutate callerCfg's MinVersion and CipherSuites after WithTLSConfig
	// capture and before ApplyTLSConfig: neither the captured option nor any
	// transport it configures may observe those post-capture mutations.
	callerCfg.CipherSuites[0] = tls.TLS_RSA_WITH_AES_128_CBC_SHA
	callerCfg.MinVersion = tls.VersionTLS13

	base := &http.Transport{}
	ApplyTLSConfig(base, []option.ClientOption{tlsOpt})
	if base.TLSClientConfig == nil {
		t.Fatal("base.TLSClientConfig = nil, want non-nil")
	}
	if base.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf(
			"base.TLSClientConfig.MinVersion = %#x, want %#x",
			base.TLSClientConfig.MinVersion, tls.VersionTLS12,
		)
	}
	if !slices.Equal(base.TLSClientConfig.CipherSuites, origSuites) {
		t.Fatalf(
			"base.TLSClientConfig.CipherSuites = %v, want %v (caller mutation leaked)",
			base.TLSClientConfig.CipherSuites, origSuites,
		)
	}

	// Mutating the applied transport's slice must also not leak across reuse.
	base.TLSClientConfig.CipherSuites[0] = tls.TLS_RSA_WITH_AES_256_CBC_SHA
	secondBase := &http.Transport{}
	ApplyTLSConfig(secondBase, []option.ClientOption{tlsOpt})
	if secondBase.TLSClientConfig == nil {
		t.Fatal("secondBase.TLSClientConfig = nil, want non-nil")
	}
	if !slices.Equal(secondBase.TLSClientConfig.CipherSuites, origSuites) {
		t.Fatalf(
			"secondBase.TLSClientConfig.CipherSuites = %v, want %v (reuse mutation leaked)",
			secondBase.TLSClientConfig.CipherSuites, origSuites,
		)
	}
}

func TestCredentialsMTLSTransportEnforcesTLS12Floor(t *testing.T) {
	priorCert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &tls.Certificate{}, nil
	}
	cases := []struct {
		name       string
		initialTLS *tls.Config
		wantMin    uint16
	}{
		{
			name:       "nil_tls_config_allocates_tls12_floor",
			initialTLS: nil,
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "existing_tls10_clamped_without_mutating_prior_config",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS10},
			wantMin:    tls.VersionTLS12,
		},
		{
			name: "existing_tls10_with_client_cert_clamped_without_mutating_prior_config",
			initialTLS: &tls.Config{
				MinVersion:           tls.VersionTLS10,
				GetClientCertificate: priorCert,
			},
			wantMin: tls.VersionTLS12,
		},
		{
			name:       "existing_tls13_preserved",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS13},
			wantMin:    tls.VersionTLS13,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origAuthClient := newAuthHTTPClient
			t.Cleanup(func() { newAuthHTTPClient = origAuthClient })

			var (
				origMin  uint16
				origCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
			)
			if tc.initialTLS != nil {
				origMin = tc.initialTLS.MinVersion
				origCert = tc.initialTLS.GetClientCertificate
			}

			var (
				capturedBase *http.Transport
				mtlsProvider func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
			)
			newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
				capturedBase = opts.BaseRoundTripper.(*http.Transport)
				capturedBase.TLSClientConfig = tc.initialTLS
				mtlsProvider = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{}, nil
				}
				opts.ClientCertProvider = mtlsProvider
				return &http.Client{Transport: opts.BaseRoundTripper}, nil
			}

			creds, cleanup, err := Credentials(credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
			}, []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`))
			if err != nil {
				t.Fatalf("Credentials() error = %v", err)
			}
			t.Cleanup(cleanup)
			if creds == nil {
				t.Fatal("Credentials() returned nil")
			}
			if capturedBase == nil || capturedBase.TLSClientConfig == nil {
				t.Fatal("expected Credentials() to configure non-nil TLSClientConfig")
			}
			if capturedBase.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("TLSClientConfig.MinVersion = %#x, want %#x", capturedBase.TLSClientConfig.MinVersion, tc.wantMin)
			}
			if !sameClientCertFunc(capturedBase.TLSClientConfig.GetClientCertificate, mtlsProvider) {
				t.Fatal("expected resolved ClientCertProvider to be installed on cloned TLSClientConfig")
			}
			if tc.initialTLS != nil {
				if capturedBase.TLSClientConfig == tc.initialTLS {
					t.Fatal("TLSClientConfig aliased tc.initialTLS; want defensive clone")
				}
				if tc.initialTLS.MinVersion != origMin {
					t.Fatalf("initialTLS.MinVersion mutated to %#x, want %#x", tc.initialTLS.MinVersion, origMin)
				}
				if !sameClientCertFunc(tc.initialTLS.GetClientCertificate, origCert) {
					t.Fatal("tc.initialTLS.GetClientCertificate was mutated in place")
				}
			}
		})
	}
}

func TestConfigureAPICertificateEnforcesTLS12Floor(t *testing.T) {
	priorCert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &tls.Certificate{}, nil
	}
	cases := []struct {
		name       string
		initialTLS *tls.Config
		wantMin    uint16
	}{
		{
			name:       "nil_tls_config_allocates_tls12_floor",
			initialTLS: nil,
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "existing_tls10_clamped_without_mutating_caller_config",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS10},
			wantMin:    tls.VersionTLS12,
		},
		{
			name: "existing_tls10_with_client_cert_clamped_without_mutating_caller_config",
			initialTLS: &tls.Config{
				MinVersion:           tls.VersionTLS10,
				GetClientCertificate: priorCert,
			},
			wantMin: tls.VersionTLS12,
		},
		{
			name:       "existing_tls13_preserved",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS13},
			wantMin:    tls.VersionTLS13,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origAuthClient := newAuthHTTPClient
			t.Cleanup(func() { newAuthHTTPClient = origAuthClient })

			newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
				return &http.Client{Transport: opts.BaseRoundTripper}, nil
			}

			var (
				origMin  uint16
				origCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
			)
			if tc.initialTLS != nil {
				origMin = tc.initialTLS.MinVersion
				origCert = tc.initialTLS.GetClientCertificate
			}

			base := &http.Transport{TLSClientConfig: tc.initialTLS}
			t.Cleanup(base.CloseIdleConnections)

			certSrc := option.ClientCertSource(func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			})
			if err := ConfigureAPICertificate(base, []option.ClientOption{option.WithClientCertSource(certSrc)}); err != nil {
				t.Fatalf("ConfigureAPICertificate() error = %v", err)
			}
			if base.TLSClientConfig == nil {
				t.Fatal("base.TLSClientConfig = nil, want non-nil")
			}
			if base.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("base.TLSClientConfig.MinVersion = %#x, want %#x", base.TLSClientConfig.MinVersion, tc.wantMin)
			}
			if !sameClientCertFunc(base.TLSClientConfig.GetClientCertificate, certSrc) {
				t.Fatal("expected ClientCertSource to be installed on cloned TLSClientConfig")
			}
			if tc.initialTLS != nil {
				if base.TLSClientConfig == tc.initialTLS {
					t.Fatal("base.TLSClientConfig aliased tc.initialTLS; want defensive clone")
				}
				if tc.initialTLS.MinVersion != origMin {
					t.Fatalf("caller initialTLS.MinVersion mutated to %#x, want %#x", tc.initialTLS.MinVersion, origMin)
				}
				if !sameClientCertFunc(tc.initialTLS.GetClientCertificate, origCert) {
					t.Fatal("caller initialTLS.GetClientCertificate was mutated in place")
				}
			}
		})
	}
}

func TestNewClientWithTLSConfigRejectsTLS10Downgrade(t *testing.T) {
	resetAmbientAuthEnv(t)
	pki := newTestPKI(t)

	startVersionServer := func(t *testing.T, minVer, maxVer uint16) (*httptest.Server, *lifecycleConnections) {
		t.Helper()
		conns := &lifecycleConnections{done: make(chan struct{})}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   minVer,
			MaxVersion:   maxVer,
		}
		srv.Config.ConnState = conns.state
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv, conns
	}

	var (
		helloMu             sync.Mutex
		legacyHelloVersions []uint16
	)
	legacySrv, _ := startVersionServer(t, tls.VersionTLS10, tls.VersionTLS11)
	legacyBaseTLS := legacySrv.TLS.Clone()
	legacySrv.TLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		helloMu.Lock()
		legacyHelloVersions = append(legacyHelloVersions, chi.SupportedVersions...)
		helloMu.Unlock()
		return legacyBaseTLS, nil
	}
	tls12Srv, tls12Conns := startVersionServer(t, tls.VersionTLS12, tls.VersionTLS12)
	baseline := goleak.IgnoreCurrent()

	// Caller explicitly attempts to lower MinVersion to TLS 1.0; ApplyTLSConfig
	// must clamp the transport to TLS 1.2 so the TLS 1.0/1.1-only server is
	// rejected while the TLS 1.2 server using the same CA succeeds.
	downgraded := &tls.Config{
		RootCAs:    pki.caPool,
		MinVersion: tls.VersionTLS10,
	}

	legacyClient, _, legacyCleanup, err := NewClient(
		context.Background(), nil,
		option.WithoutAuthentication(),
		option.WithEndpoint(legacySrv.URL),
		WithTLSConfig(downgraded),
	)
	if err != nil {
		t.Fatalf("NewClient(legacy) error = %v", err)
	}
	legacyCleanupOnce := sync.OnceFunc(legacyCleanup)
	t.Cleanup(legacyCleanupOnce)

	resp, reqErr := legacyClient.Get(legacySrv.URL)
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	legacyCleanupOnce()
	if reqErr == nil {
		t.Fatal("GET with WithTLSConfig(MinVersion: TLS 1.0) unexpectedly succeeded against TLS 1.0/1.1-only server")
	}
	helloMu.Lock()
	offered := append([]uint16(nil), legacyHelloVersions...)
	helloMu.Unlock()
	if len(offered) == 0 {
		t.Fatal("legacy TLS server observed no ClientHello SupportedVersions")
	}
	for _, ver := range offered {
		if ver < tls.VersionTLS12 {
			t.Fatalf("ClientHello offered legacy TLS version %#x (all=%v), want >= TLS 1.2 (%#x)", ver, offered, tls.VersionTLS12)
		}
	}

	tls12Client, _, tls12Cleanup, err := NewClient(
		context.Background(), nil,
		option.WithoutAuthentication(),
		option.WithEndpoint(tls12Srv.URL),
		WithTLSConfig(downgraded),
	)
	if err != nil {
		t.Fatalf("NewClient(tls12) error = %v", err)
	}
	tls12CleanupOnce := sync.OnceFunc(tls12Cleanup)
	t.Cleanup(tls12CleanupOnce)

	resp, err = tls12Client.Get(tls12Srv.URL)
	if err != nil {
		t.Fatalf("GET against TLS 1.2 server failed unexpectedly: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("TLS 1.2 server status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	tls12CleanupOnce()
	waitConnClosed(t, "tls12 client pool", tls12Conns)
	goleak.VerifyNone(t, baseline)
}

func TestNewBaseEnforcesTLS12FloorWithoutMutatingDefaultTransport(t *testing.T) {
	cases := []struct {
		name         string
		initialTLS   *tls.Config
		disableHTTP2 bool
		wantMin      uint16
	}{
		{
			name:         "nil_tls_config_http1_sets_explicit_tls12_floor_and_keeps_nil",
			initialTLS:   nil,
			disableHTTP2: true,
			wantMin:      tls.VersionTLS12,
		},
		{
			name:       "nil_tls_config_http2_sets_explicit_tls12_floor",
			initialTLS: nil,
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "tls10_default_transport_clamped_without_mutating_default",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS10},
			wantMin:    tls.VersionTLS12,
		},
		{
			name:       "tls13_default_transport_preserved_without_aliasing",
			initialTLS: &tls.Config{MinVersion: tls.VersionTLS13},
			wantMin:    tls.VersionTLS13,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := http.DefaultTransport
			origTr, ok := orig.(*http.Transport)
			if !ok {
				t.Fatalf("http.DefaultTransport = %T, want *http.Transport", orig)
			}
			swapped := origTr.Clone()
			if tc.disableHTTP2 {
				// Prevent (*http.Transport).Clone's one-time HTTP/2 ALPN setup
				// from allocating a non-nil TLSClientConfig on swapped itself,
				// so swapped.TLSClientConfig must remain strictly nil.
				swapped.ForceAttemptHTTP2 = false
				swapped.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
			}
			if tc.initialTLS != nil {
				swapped.TLSClientConfig = tc.initialTLS.Clone()
			} else {
				swapped.TLSClientConfig = nil
			}
			http.DefaultTransport = swapped
			t.Cleanup(func() {
				swapped.CloseIdleConnections()
				http.DefaultTransport = orig
			})

			base, err := newBase()
			if err != nil {
				t.Fatalf("newBase() error = %v", err)
			}
			defer base.CloseIdleConnections()

			if base.TLSClientConfig == nil {
				t.Fatal("newBase() TLSClientConfig = nil, want non-nil")
			}
			if base.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("newBase() TLSClientConfig.MinVersion = %#x, want %#x", base.TLSClientConfig.MinVersion, tc.wantMin)
			}
			if base.TLSClientConfig == swapped.TLSClientConfig {
				t.Fatal("newBase() TLSClientConfig aliased DefaultTransport.TLSClientConfig")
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
}
