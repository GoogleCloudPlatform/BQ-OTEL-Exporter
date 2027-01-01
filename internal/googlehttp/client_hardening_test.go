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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"go.uber.org/goleak"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
)

func writeTempWorkloadCertConfig(t *testing.T) string {
	t.Helper()
	cert, _ := lifecycleTLSCertificate(t)
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() = %v", err)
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
	cfgPath := filepath.Join(tmp, "certificate_config.json")
	cfgJSON := `{"version":1,"cert_configs":{"workload":{"cert_path":"` + filepath.ToSlash(certPath) + `","key_path":"` + filepath.ToSlash(keyPath) + `"}}}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	// Record the pre-test state with t.Setenv so t.Cleanup restores it even when
	// the test runner sets the variable (for example GOOGLE_API_USE_CLIENT_CERTIFICATE).
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("os.Unsetenv(%q): %v", key, err)
	}
}

func runIsolatedSubprocessTest(t *testing.T, testPattern, guardEnv string, extraEnv []string) bool {
	t.Helper()
	if os.Getenv(guardEnv) != "" {
		return true
	}
	emptyHome := t.TempDir()
	cmd := exec.CommandContext(
		t.Context(),
		os.Args[0],
		"-test.run="+testPattern,
		"-test.v",
		"-test.timeout=25s",
	)
	env := make([]string, 0, len(os.Environ())+len(extraEnv)+6)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if upper == "GOOGLE_API_USE_CLIENT_CERTIFICATE" ||
			upper == "GOOGLE_API_CERTIFICATE_CONFIG" ||
			upper == "GOOGLE_API_USE_MTLS_ENDPOINT" ||
			upper == "GOOGLE_API_USE_MTLS" ||
			upper == "EXPERIMENTAL_GOOGLE_API_USE_S2A" ||
			upper == "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB" ||
			upper == "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB" ||
			upper == "GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED" ||
			upper == "GOOGLE_CLOUD_UNIVERSE_DOMAIN" ||
			upper == "GOOGLE_APPLICATION_CREDENTIALS" ||
			upper == "GCE_METADATA_HOST" ||
			upper == "HTTP_PROXY" ||
			upper == "HTTPS_PROXY" ||
			upper == "NO_PROXY" ||
			upper == "HOME" ||
			upper == "XDG_CONFIG_HOME" ||
			upper == "APPDATA" ||
			upper == "USERPROFILE" ||
			strings.HasPrefix(upper, "CLOUDSDK_") {
			continue
		}
		env = append(env, entry)
	}
	env = append(
		env,
		"HOME="+emptyHome,
		"XDG_CONFIG_HOME="+filepath.Join(emptyHome, ".config"),
		"APPDATA="+emptyHome,
		"USERPROFILE="+emptyHome,
		guardEnv+"=1",
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated subprocess %s failed: %v\n%s", testPattern, err, output)
	}
	if !strings.Contains(string(output), "--- PASS:") {
		t.Fatalf("isolated subprocess %s did not report PASS:\n%s", testPattern, output)
	}
	return false
}

func TestSovereignUniverseAmbientMTLSIsolation(t *testing.T) {
	const certCfgEnv = "BQ_TEST_WORKLOAD_CERT_CFG"
	certCfgPath := os.Getenv(certCfgEnv)
	if certCfgPath == "" {
		certCfgPath = writeTempWorkloadCertConfig(t)
	}
	if !runIsolatedSubprocessTest(
		t,
		"^TestSovereignUniverseAmbientMTLSIsolation$",
		"BQ_TEST_SOVEREIGN_MTLS_SUBPROCESS",
		[]string{certCfgEnv + "=" + certCfgPath},
	) {
		return
	}
	const sovereignUniverse = "apis-tpclp.goog"

	t.Run("credentialsForUniverse_passes_clientUniverse_and_blocks_GDU_mtls_token_url", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_API_USE_MTLS", "")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		origAuthClient := newAuthHTTPClient
		t.Cleanup(func() { newAuthHTTPClient = origAuthClient })

		var capturedBase *http.Transport
		var capturedUniverse string
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			capturedUniverse = opts.UniverseDomain
			capturedBase = opts.BaseRoundTripper.(*http.Transport)
			return origAuthClient(opts)
		}

		sovereignUserADC := []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"sovereign-refresh-tok","universe_domain":"` + sovereignUniverse + `"}`)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{
				Scopes:           []string{"https://www.googleapis.com/auth/bigquery"},
				UseSelfSignedJWT: true,
			},
			sovereignUserADC,
			nil,
			sovereignUniverse,
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() unexpected error = %v", err)
		}
		defer cleanup()

		if capturedBase == nil {
			t.Fatal("newAuthHTTPClient did not capture base *http.Transport")
		}
		proxyErr := errors.New("intercepted outbound token refresh")
		var outboundTokenURL string
		capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
			outboundTokenURL = req.URL.String()
			return nil, proxyErr
		}
		_, err = creds.Token(context.Background())
		if !errors.Is(err, proxyErr) {
			t.Fatalf("creds.Token() error = %v, want wrapped %v", err, proxyErr)
		}

		if capturedUniverse != sovereignUniverse {
			t.Errorf("newAuthHTTPClient received UniverseDomain = %q, want %q", capturedUniverse, sovereignUniverse)
		}
		if capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
			t.Errorf("sovereign token transport attached ambient GDU GetClientCertificate for universe %q", sovereignUniverse)
		}
		if outboundTokenURL == "" {
			t.Fatal("outboundTokenURL is empty; token refresh did not reach capturedBase.Proxy")
		}
		if outboundTokenURL == credentials.GoogleMTLSTokenURL {
			t.Errorf("sovereign token refresh targeted GDU mTLS endpoint %q", outboundTokenURL)
		}
	})

	t.Run("newClient_respects_GOOGLE_CLOUD_UNIVERSE_DOMAIN_env_for_auth_and_api_certs", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_API_USE_MTLS", "")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)

		// Isolate ambient ADC with a temporary sovereign ADC file so NewClient
		// exercises its default-credentials path deterministically on non-GCE
		// runners without consulting real metadata.OnGCE().
		emptyHome := t.TempDir()
		t.Setenv("HOME", emptyHome)
		t.Setenv("APPDATA", emptyHome)
		sovereignADCPath := filepath.Join(t.TempDir(), "sovereign_adc.json")
		sovereignADC := `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"sovereign-refresh-tok","universe_domain":"` + sovereignUniverse + `"}`
		if err := os.WriteFile(sovereignADCPath, []byte(sovereignADC), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignADCPath)

		origAuthClient := newAuthHTTPClient
		origOnGCE := onGCE
		origDetect := detectDefaultCredentials
		t.Cleanup(func() {
			newAuthHTTPClient = origAuthClient
			onGCE = origOnGCE
			detectDefaultCredentials = origDetect
		})
		onGCE = func() bool {
			t.Errorf("unexpected onGCE() call when GOOGLE_APPLICATION_CREDENTIALS is set")
			return false
		}
		detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
			t.Errorf("unexpected detectDefaultCredentials() call when GOOGLE_APPLICATION_CREDENTIALS is set")
			return nil, errNoDefaultCredentials
		}

		var capturedUniverses []string
		var capturedBases []*http.Transport
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			capturedUniverses = append(capturedUniverses, opts.UniverseDomain)
			capturedBases = append(capturedBases, opts.BaseRoundTripper.(*http.Transport))
			return origAuthClient(opts)
		}

		client, _, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithEndpoint("https://bigquery."+sovereignUniverse),
		)
		if err != nil {
			t.Fatalf("NewClient() unexpected error = %v", err)
		}
		defer cleanup()
		if client == nil {
			t.Fatal("NewClient() returned nil")
		}
		if len(capturedUniverses) != 2 {
			t.Fatalf("newAuthHTTPClient calls = %d, want 2 (auth + API)", len(capturedUniverses))
		}
		for i, u := range capturedUniverses {
			if u != sovereignUniverse {
				t.Errorf("newAuthHTTPClient call %d UniverseDomain = %q, want %q", i, u, sovereignUniverse)
			}
		}
		for i, base := range capturedBases {
			if base != nil && base.TLSClientConfig != nil && base.TLSClientConfig.GetClientCertificate != nil {
				t.Errorf("call %d attached ambient GDU GetClientCertificate despite GOOGLE_CLOUD_UNIVERSE_DOMAIN=%q", i, sovereignUniverse)
			}
		}
	})

	for _, mtlsMode := range []string{"auto", "never"} {
		t.Run("credentialsForUniverse_rejects_forced_client_cert_on_sovereign_"+mtlsMode, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", mtlsMode)
			t.Setenv("GOOGLE_API_USE_MTLS", "")
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

			creds, cleanup, err := CredentialsForUniverse(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				nil,
				nil,
				sovereignUniverse,
			)
			if err == nil {
				cleanup()
				t.Fatalf("CredentialsForUniverse(GOOGLE_API_USE_CLIENT_CERTIFICATE=true, mtls=%s) succeeded with %v; want error", mtlsMode, creds)
			}
			if !strings.Contains(err.Error(), "mTLS") {
				t.Fatalf("CredentialsForUniverse() error = %v; want error mentioning mTLS", err)
			}
		})
	}

	t.Run("resolveClientCertProvider_and_configureAPICertificate_respect_GOOGLE_CLOUD_UNIVERSE_DOMAIN", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_API_USE_MTLS", "")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)

		provider, err := ResolveClientCertProvider(nil)
		if err != nil {
			t.Fatalf("ResolveClientCertProvider() unexpected error = %v", err)
		}
		if provider != nil {
			t.Fatalf("ResolveClientCertProvider() returned non-nil GDU client cert provider despite GOOGLE_CLOUD_UNIVERSE_DOMAIN=%q", sovereignUniverse)
		}

		base := &http.Transport{}
		defer base.CloseIdleConnections()
		if err := ConfigureAPICertificate(base, nil); err != nil {
			t.Fatalf("ConfigureAPICertificate() unexpected error = %v", err)
		}
		if base.TLSClientConfig != nil && base.TLSClientConfig.GetClientCertificate != nil {
			t.Fatalf("ConfigureAPICertificate() attached ambient GDU GetClientCertificate despite GOOGLE_CLOUD_UNIVERSE_DOMAIN=%q", sovereignUniverse)
		}
	})

	t.Run("configureAPICertificate_rejects_forced_ambient_cert_on_sovereign_with_endpoint_but_allows_explicit", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
		t.Setenv("GOOGLE_API_USE_MTLS", "")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)

		if _, err := ResolveClientCertProvider([]option.ClientOption{
			option.WithEndpoint("https://bigquery.apis-tpclp.goog"),
		}); err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("ResolveClientCertProvider(ambient forced on sovereign) error = %v; want mTLS error", err)
		}

		called := false
		explicit := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			called = true
			return &tls.Certificate{}, nil
		}
		provider, err := ResolveClientCertProvider([]option.ClientOption{
			option.WithEndpoint("https://bigquery.apis-tpclp.goog"),
			option.WithClientCertSource(explicit),
		})
		if err != nil {
			t.Fatalf("ResolveClientCertProvider(explicit ClientCertSource on sovereign) error = %v", err)
		}
		if provider == nil {
			t.Fatal("ResolveClientCertProvider(explicit ClientCertSource) returned nil provider")
		}
		if _, err := provider(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatalf("explicit provider() error = %v", err)
		}
		if !called {
			t.Fatal("explicit ClientCertSource was not invoked")
		}

		// Trailing WithClientCertSource(nil) clears the earlier explicit source (last-wins).
		clearedOpts := []option.ClientOption{
			option.WithEndpoint("https://bigquery.apis-tpclp.goog"),
			option.WithClientCertSource(explicit),
			option.WithClientCertSource(nil),
		}
		if hasExplicitClientCertSourceOption(clearedOpts) {
			t.Fatal("hasExplicitClientCertSourceOption([fn, nil]) = true, want false")
		}
		if !hasExplicitClientCertSourceOption([]option.ClientOption{
			option.WithClientCertSource(nil),
			option.WithClientCertSource(explicit),
		}) {
			t.Fatal("hasExplicitClientCertSourceOption([nil, fn]) = false, want true")
		}
		if _, err := ResolveClientCertProvider(clearedOpts); err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("ResolveClientCertProvider([fn, nil] on sovereign forced mTLS) = %v, want mTLS error", err)
		}

		// NewClient without explicit auth option on a sovereign universe with explicit
		// option.WithClientCertSource must suppress ambient GDU cert discovery during
		// credentialsForUniverse instead of failing closed under forced mTLS.
		sovereignADC := filepath.Join(t.TempDir(), "sovereign_adc.json")
		sovereignUserADC := []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok","universe_domain":"` + sovereignUniverse + `"}`)
		if err := os.WriteFile(sovereignADC, sovereignUserADC, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignADC)
		client, endpoint, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithUniverseDomain(sovereignUniverse),
			option.WithEndpoint("https://bigquery."+sovereignUniverse+"/"),
			option.WithClientCertSource(explicit),
		)
		if err != nil || client == nil {
			t.Fatalf("NewClient(sovereign, explicit WithClientCertSource, ADC) = (%v, %q, %v), want success", client, endpoint, err)
		}
		cleanup()
		if endpoint != "https://bigquery."+sovereignUniverse+"/" {
			t.Fatalf("NewClient(sovereign, explicit WithClientCertSource) endpoint = %q, want %q", endpoint, "https://bigquery."+sovereignUniverse+"/")
		}
	})
}

func TestImpersonatedExternalAccountX509CertificateSource(t *testing.T) {
	resetAmbientAuthEnv(t)
	certCfgPath := writeTempWorkloadCertConfig(t)
	t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)

	t.Run("top_level_external_account_default_workload_cert", func(t *testing.T) {
		extJSON := `{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"use_default_certificate_config":true}}}`

		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: &http.Client{},
			},
			data: []byte(extJSON),
		}
		loaded, err := lazy.load()
		if err != nil {
			t.Fatalf("lazy.load() unexpected error = %v", err)
		}
		if loaded == nil {
			t.Fatal("lazy.load() returned nil credentials")
		}
		if !lazy.closeTokenConnections {
			t.Errorf("lazy.closeTokenConnections = false, want true")
		}
		if lazy.detect.Client != nil {
			t.Errorf("lazy.detect.Client = %v, want nil", lazy.detect.Client)
		}
	})

	t.Run("single_hop_default_workload_cert", func(t *testing.T) {
		nestedJSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"use_default_certificate_config":true}}}}`

		customClient := &http.Client{}
		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: customClient,
			},
			data: []byte(nestedJSON),
		}
		loaded, err := lazy.load()
		if err != nil {
			t.Fatalf("lazy.load() unexpected error = %v", err)
		}
		if loaded == nil {
			t.Fatal("lazy.load() returned nil credentials")
		}
		if !lazy.closeTokenConnections {
			t.Errorf("lazy.closeTokenConnections = false, want true")
		}
		if lazy.detect.Client != customClient {
			t.Errorf("lazy.detect.Client = %v, want preserved outer customClient", lazy.detect.Client)
		}
	})

	t.Run("multi_hop_explicit_cert_config_location", func(t *testing.T) {
		leaf := `{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"certificate_config_location":"` + filepath.ToSlash(certCfgPath) + `"}}}`
		mid := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/mid@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + leaf + `}`
		outer := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/outer@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + mid + `}`

		customClient := &http.Client{}
		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: customClient,
			},
			data: []byte(outer),
		}
		loaded, err := lazy.load()
		if err != nil {
			t.Fatalf("lazy.load() unexpected error = %v", err)
		}
		if loaded == nil {
			t.Fatal("lazy.load() returned nil credentials")
		}
		if !lazy.closeTokenConnections {
			t.Errorf("lazy.closeTokenConnections = false for multi-hop impersonated X.509 external_account, want true")
		}
		if lazy.detect.Client != customClient {
			t.Errorf("lazy.detect.Client = %v for explicit certificate_config_location, want preserved custom client", lazy.detect.Client)
		}
	})

	t.Run("impersonated_external_account_with_null_certificate_preserves_client", func(t *testing.T) {
		nestedJSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/tmp/token","certificate": null }}}`
		customClient := &http.Client{}
		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: customClient,
			},
			data: []byte(nestedJSON),
		}
		loaded, err := lazy.load()
		if err != nil {
			t.Fatalf("lazy.load() unexpected error = %v", err)
		}
		if loaded == nil {
			t.Fatal("lazy.load() returned nil credentials")
		}
		if lazy.closeTokenConnections {
			t.Errorf("lazy.closeTokenConnections = true for non-certificate external_account, want false")
		}
		if lazy.detect.Client != customClient {
			t.Errorf("lazy.detect.Client changed unexpectedly for non-certificate external_account")
		}
	})
}

//nolint:staticcheck // Exercising deprecated DetectOptions overrides to verify local bounds and policy.
func detectOptionsWithOverrides(scopes []string, file string, rawJSON []byte) credentials.DetectOptions {
	return credentials.DetectOptions{
		Scopes:          scopes,
		CredentialsFile: file,
		CredentialsJSON: rawJSON,
	}
}

func TestWellKnownRelativeHomeAndDetectOptionsBounds(t *testing.T) {
	writePoisonCWD := func(t *testing.T) string {
		t.Helper()
		cwd := t.TempDir()
		var relPath string
		if runtime.GOOS == "windows" {
			relPath = filepath.Join(cwd, "gcloud", "application_default_credentials.json")
		} else {
			relPath = filepath.Join(cwd, ".config", "gcloud", "application_default_credentials.json")
		}
		if err := os.MkdirAll(filepath.Dir(relPath), 0o700); err != nil {
			t.Fatal(err)
		}
		poison := `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok","quota_project_id":"poison-cwd-project"}`
		if err := os.WriteFile(relPath, []byte(poison), 0o600); err != nil {
			t.Fatal(err)
		}
		return cwd
	}

	t.Run("relative_HOME_dot_returns_empty_and_never_reads_CWD", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		cwd := writePoisonCWD(t)
		t.Chdir(cwd)
		t.Setenv("HOME", ".")
		t.Setenv("APPDATA", ".")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")

		origOnGCE := onGCE
		origDetect := detectDefaultCredentials
		t.Cleanup(func() {
			onGCE = origOnGCE
			detectDefaultCredentials = origDetect
		})
		onGCE = func() bool { return true }
		var detectCalls atomic.Int32
		detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
			detectCalls.Add(1)
			return origDetect(opts)
		}

		if got := WellKnownCredentialsFile(); got != "" {
			t.Fatalf("WellKnownCredentialsFile() with relative HOME='.' = %q, want empty", got)
		}

		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if pid, err := creds.QuotaProjectID(context.Background()); err == nil || pid == "poison-cwd-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want error without reading CWD credentials", pid, err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 when poisoned CWD file exists", detectCalls.Load())
		}
	})

	t.Run("unmapped_uid_empty_HOME_never_reads_CWD_when_not_on_GCE", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		cwd := writePoisonCWD(t)
		t.Chdir(cwd)
		t.Setenv("HOME", "")
		t.Setenv("APPDATA", "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		origHome := currentUserHomeDir
		origOnGCE := onGCE
		origDetect := detectDefaultCredentials
		t.Cleanup(func() {
			currentUserHomeDir = origHome
			onGCE = origOnGCE
			detectDefaultCredentials = origDetect
		})
		currentUserHomeDir = func() (string, error) {
			return "", errors.New("unknown userid")
		}
		onGCE = func() bool { return false }
		var detectCalls atomic.Int32
		detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
			detectCalls.Add(1)
			return origDetect(opts)
		}

		if got := WellKnownCredentialsFile(); got != "" {
			t.Fatalf("WellKnownCredentialsFile() with unmapped UID = %q, want empty", got)
		}
		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if pid, err := creds.QuotaProjectID(context.Background()); err == nil || pid == "poison-cwd-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want error without reading CWD", pid, err)
		} else if !errors.Is(err, errNoDefaultCredentials) {
			t.Fatalf("QuotaProjectID() error = %v, want errors.Is(_, errNoDefaultCredentials)", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 when not on GCE with unknown home", detectCalls.Load())
		}

		// Clean CWD with onGCE() == false must also short-circuit with errNoDefaultCredentials
		// before consulting detectDefaultCredentials.
		t.Chdir(t.TempDir())
		credsClean, cleanupClean, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials(clean CWD, non-GCE) unexpected init error: %v", err)
		}
		defer cleanupClean()
		if _, err := credsClean.QuotaProjectID(context.Background()); !errors.Is(err, errNoDefaultCredentials) {
			t.Fatalf("QuotaProjectID(clean CWD, non-GCE) = %v, want errNoDefaultCredentials", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 on clean CWD when not on GCE", detectCalls.Load())
		}
	})

	t.Run("unmapped_uid_on_GCE_blocks_CWD_file_before_detectDefault_and_allows_clean_CWD", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		cwd := writePoisonCWD(t)
		t.Chdir(cwd)
		t.Setenv("HOME", "")
		t.Setenv("APPDATA", "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")

		origHome := currentUserHomeDir
		origOnGCE := onGCE
		origDetect := detectDefaultCredentials
		t.Cleanup(func() {
			currentUserHomeDir = origHome
			onGCE = origOnGCE
			detectDefaultCredentials = origDetect
		})
		currentUserHomeDir = func() (string, error) {
			return "", errors.New("unknown userid")
		}
		onGCE = func() bool { return true }
		var detectCalls atomic.Int32
		detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
			detectCalls.Add(1)
			return auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
					return &auth.Token{Value: "gce-meta-tok", Type: "Bearer"}, nil
				}),
			}), nil
		}

		creds, cleanup, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "relative well-known") {
			t.Fatalf("Token() with poisoned CWD on GCE = %v, want relative well-known refusal", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 when poisoned CWD file exists", detectCalls.Load())
		}

		// Clean CWD without a relative well-known file still reaches GCE metadata ADC.
		t.Chdir(t.TempDir())
		credsClean, cleanupClean, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials(clean CWD) unexpected init error: %v", err)
		}
		defer cleanupClean()
		tok, err := credsClean.Token(context.Background())
		if err != nil || tok.Value != "gce-meta-tok" {
			t.Fatalf("Token(clean CWD on GCE) = (%v, %v), want gce-meta-tok", tok, err)
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1 on clean CWD", detectCalls.Load())
		}

		// If a concurrent file appeared after Lstat and DetectDefault returned file JSON, fail closed.
		detectDefaultCredentials = func(opts *credentials.DetectOptions) (*auth.Credentials, error) {
			detectCalls.Add(1)
			return credentials.NewCredentialsFromJSON(
				credentials.AuthorizedUser,
				[]byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`),
				opts,
			)
		}
		credsRace, cleanupRace, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials(race) unexpected init error: %v", err)
		}
		defer cleanupRace()
		if _, err := credsRace.QuotaProjectID(context.Background()); err == nil || !strings.Contains(err.Error(), "relative well-known") {
			t.Fatalf("QuotaProjectID(CWD race returning JSON) = %v, want relative well-known refusal", err)
		}

		// A dangling symlink or non-ErrNotExist Lstat error (e.g. fs.ErrPermission)
		// at the relative well-known path must also fail closed before detectDefaultCredentials.
		if runtime.GOOS != "windows" {
			symlinkCWD := t.TempDir()
			relADC := filepath.Join(symlinkCWD, ".config", "gcloud", "application_default_credentials.json")
			if err := os.MkdirAll(filepath.Dir(relADC), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(symlinkCWD, "does-not-exist.json"), relADC); err != nil {
				t.Fatal(err)
			}
			t.Chdir(symlinkCWD)
			detectBefore := detectCalls.Load()
			credsSym, cleanupSym, err := Credentials(credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
			}, nil)
			if err != nil {
				t.Fatalf("Credentials(dangling symlink) unexpected init error: %v", err)
			}
			defer cleanupSym()
			if _, err := credsSym.QuotaProjectID(context.Background()); err == nil || !strings.Contains(err.Error(), "relative well-known") {
				t.Fatalf("QuotaProjectID(dangling symlink) = %v, want relative well-known refusal", err)
			}
			if detectCalls.Load() != detectBefore {
				t.Fatalf("detectDefaultCredentials calls increased on dangling symlink")
			}
		}

		origLstat := lstatCredentialsFile
		t.Cleanup(func() { lstatCredentialsFile = origLstat })
		lstatCredentialsFile = func(name string) (fs.FileInfo, error) {
			return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrPermission}
		}
		t.Chdir(t.TempDir())
		detectBeforePerm := detectCalls.Load()
		credsPerm, cleanupPerm, err := Credentials(credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
		}, nil)
		if err != nil {
			t.Fatalf("Credentials(lstat perm) unexpected init error: %v", err)
		}
		defer cleanupPerm()
		if _, err := credsPerm.QuotaProjectID(context.Background()); err == nil || !strings.Contains(err.Error(), "relative well-known") {
			t.Fatalf("QuotaProjectID(lstat ErrPermission) = %v, want relative well-known refusal", err)
		}
		if detectCalls.Load() != detectBeforePerm {
			t.Fatalf("detectDefaultCredentials calls increased on lstat ErrPermission")
		}
	})

	t.Run("detectOptions_CredentialsFile_enforces_1MiB_cap_policy_and_X509_tracking", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("APPDATA", home)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")

		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)

		oversizePath := filepath.Join(t.TempDir(), "oversize_creds.json")
		pad := strings.Repeat("a", maxCredentialsFileBytes+1024)
		oversizeJSON := `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok","quota_project_id":"` + pad + `"}`
		if err := os.WriteFile(oversizePath, []byte(oversizeJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		creds, cleanup, err := Credentials(detectOptionsWithOverrides(
			[]string{"https://www.googleapis.com/auth/bigquery"},
			oversizePath,
			nil,
		), nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.QuotaProjectID(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("QuotaProjectID(oversize CredentialsFile) = %v, want exceeds maximum size error", err)
		}
		if openCalls.Load() != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open oversize rejection", openCalls.Load())
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}

		// Directory passed as CredentialsFile is rejected as non-regular.
		dirCreds, dirCleanup, err := Credentials(detectOptionsWithOverrides(
			[]string{"https://www.googleapis.com/auth/bigquery"},
			t.TempDir(),
			nil,
		), nil)
		if err != nil {
			t.Fatalf("Credentials(dir) unexpected init error: %v", err)
		}
		defer dirCleanup()
		if _, err := dirCreds.QuotaProjectID(context.Background()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID(dir CredentialsFile) = %v, want not a regular file error", err)
		}

		// Valid CredentialsFile runs policy and tracks X.509 connections while preserving
		// custom detect.Client for explicit certificate_config_location.
		certCfgPath := writeTempWorkloadCertConfig(t)
		x509Path := filepath.Join(t.TempDir(), "x509_imp.json")
		x509JSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"certificate_config_location":"` + filepath.ToSlash(certCfgPath) + `"}}}}`
		if err := os.WriteFile(x509Path, []byte(x509JSON), 0o600); err != nil {
			t.Fatal(err)
		}
		x509Opts := detectOptionsWithOverrides(
			[]string{"https://www.googleapis.com/auth/bigquery"},
			x509Path,
			nil,
		)
		customClient := &http.Client{}
		x509Opts.Client = customClient
		var policyTypes []credentials.CredType
		lazy := &lazyCredentials{
			detect: x509Opts,
			policy: func(credType credentials.CredType, _ []byte) error {
				policyTypes = append(policyTypes, credType)
				return nil
			},
		}
		loaded, err := lazy.load()
		if err != nil || loaded == nil {
			t.Fatalf("lazy.load(CredentialsFile X.509) = (%v, %v), want non-nil creds", loaded, err)
		}
		if len(policyTypes) != 2 || policyTypes[0] != credentials.ImpersonatedServiceAccount || policyTypes[1] != credentials.ExternalAccount {
			t.Fatalf("CredentialsFile policy saw %v, want [impersonated_service_account external_account]", policyTypes)
		}
		if !lazy.closeTokenConnections || lazy.detect.Client != customClient {
			t.Fatalf("CredentialsFile X.509: closeTokenConnections=%v detect.Client=%v, want true and preserved customClient", lazy.closeTokenConnections, lazy.detect.Client)
		}
		policyRejectErr := errors.New("policy rejected credentials file")
		rejectCreds, rejectCleanup, err := CredentialsWithPolicy(
			detectOptionsWithOverrides([]string{"https://www.googleapis.com/auth/bigquery"}, x509Path, nil),
			nil,
			func(credType credentials.CredType, _ []byte) error {
				if credType == credentials.ExternalAccount {
					return policyRejectErr
				}
				return nil
			},
		)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy(CredentialsFile) unexpected init error: %v", err)
		}
		defer rejectCleanup()
		if _, err := rejectCreds.QuotaProjectID(context.Background()); !errors.Is(err, policyRejectErr) {
			t.Fatalf("QuotaProjectID(CredentialsFile rejected by policy) = %v, want %v", err, policyRejectErr)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("detectOptions_CredentialsJSON_enforces_policy_and_rejects_dual_file_and_json", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		policyErr := errors.New("policy rejected credentials JSON")
		creds, cleanup, err := CredentialsWithPolicy(
			detectOptionsWithOverrides(
				[]string{"https://www.googleapis.com/auth/bigquery"},
				"",
				[]byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`),
			),
			nil,
			func(credType credentials.CredType, _ []byte) error {
				if credType == credentials.AuthorizedUser {
					return policyErr
				}
				return nil
			},
		)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() unexpected init error: %v", err)
		}
		defer cleanup()
		if _, err := creds.QuotaProjectID(context.Background()); !errors.Is(err, policyErr) {
			t.Fatalf("QuotaProjectID(CredentialsJSON policy) = %v, want %v", err, policyErr)
		}

		bothCreds, bothCleanup, err := Credentials(
			detectOptionsWithOverrides(
				[]string{"https://www.googleapis.com/auth/bigquery"},
				filepath.Join(t.TempDir(), "a.json"),
				[]byte(`{"type":"authorized_user"}`),
			),
			nil,
		)
		if err != nil {
			t.Fatalf("Credentials(both) unexpected init error: %v", err)
		}
		defer bothCleanup()
		if _, err := bothCreds.QuotaProjectID(context.Background()); err == nil || !strings.Contains(err.Error(), "both credentials file and JSON") {
			t.Fatalf("QuotaProjectID(both file and JSON) = %v, want conflict error", err)
		}
	})
}

func TestImpersonatedCredentialsNilSourceAndNilLifetime(t *testing.T) {
	resetAmbientAuthEnv(t)

	t.Run("nil_source_with_client_fails_closed_without_panic_or_network", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ImpersonatedCredentials with nil source panicked: %v", r)
			}
		}()
		var hits atomic.Int32
		sovereignClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				hits.Add(1)
				return nil, errors.New("unexpected network call from nil-source ImpersonatedCredentials")
			}),
		}
		for _, tc := range []struct {
			name   string
			client *http.Client
		}{
			{name: "plain_http_client", client: &http.Client{}},
			{name: "sovereign_preauth_client", client: sovereignClient},
		} {
			t.Run(tc.name, func(t *testing.T) {
				creds := ImpersonatedCredentials(
					context.Background(),
					nil,
					tc.client,
					"target@example.iam.gserviceaccount.com",
					nil,
					[]string{"https://www.googleapis.com/auth/bigquery"},
				)
				const wantErr = "source credentials are required"
				if _, err := creds.UniverseDomain(context.Background()); err == nil || !strings.Contains(err.Error(), wantErr) {
					t.Fatalf("UniverseDomain(nil source, %s) = %v, want error containing %q", tc.name, err, wantErr)
				}
				if _, err := creds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), wantErr) {
					t.Fatalf("Token(nil source, %s) = %v, want error containing %q", tc.name, err, wantErr)
				}
			})
		}
		if hits.Load() != 0 {
			t.Fatalf("sovereign client received %d HTTP requests with nil source, want 0", hits.Load())
		}
	})

	t.Run("nil_lifetime_token_refresh_does_not_panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ImpersonatedCredentials with nil lifetime panicked: %v", r)
			}
		}()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"nil-lifetime-tok","expireTime":%q}`, exp)
		}))
		defer srv.Close()

		srvURL, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		baseTransport := srv.Client().Transport.(*http.Transport).Clone()
		defer baseTransport.CloseIdleConnections()
		rewriteRT := &rewriteHostTransport{target: srvURL, base: baseTransport}
		source := newStaticTestCredentials("source-tok", "googleapis.com")
		httpClient, err := httptransport.NewClient(&httptransport.Options{
			Credentials:      source,
			BaseRoundTripper: rewriteRT,
		})
		if err != nil {
			t.Fatalf("httptransport.NewClient() = %v", err)
		}

		//nolint:staticcheck // Intentionally testing nil lifetime context defense-in-depth.
		creds := ImpersonatedCredentials(
			nil,
			source,
			httpClient,
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("Token() with nil lifetime error = %v", err)
		}
		if tok.Value != "nil-lifetime-tok" {
			t.Fatalf("Token() = %q, want %q", tok.Value, "nil-lifetime-tok")
		}
	})

	t.Run("nil_rpc_ctx_returns_error_without_panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("nil-context call panicked: %v", r)
			}
		}()
		source := auth.NewCredentials(&auth.CredentialsOptions{
			TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
				return &auth.Token{Value: "source-tok"}, nil
			}),
			UniverseDomainProvider: auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
				if ctx == nil {
					t.Fatal("source.UniverseDomain received nil context")
				}
				return "googleapis.com", nil
			}),
		})
		creds := ImpersonatedCredentials(
			context.Background(),
			source,
			&http.Client{},
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		//nolint:staticcheck // Intentionally testing nil RPC context defense-in-depth.
		if _, err := creds.Token(nil); err == nil || !strings.Contains(err.Error(), "impersonated credentials: nil context") {
			t.Fatalf("Token(nil) = %v, want error containing %q", err, "impersonated credentials: nil context")
		}
		//nolint:staticcheck // Intentionally testing nil RPC context defense-in-depth.
		if _, err := creds.UniverseDomain(nil); err == nil || !strings.Contains(err.Error(), "googlehttp: impersonated credentials: nil context") {
			t.Fatalf("UniverseDomain(nil) = %v, want error containing %q", err, "googlehttp: impersonated credentials: nil context")
		}
		clientOnlyCreds := ImpersonatedCredentials(
			context.Background(),
			nil,
			&http.Client{},
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		//nolint:staticcheck // Intentionally testing nil RPC context defense-in-depth.
		if _, err := clientOnlyCreds.UniverseDomain(nil); err == nil || !strings.Contains(err.Error(), "googlehttp: impersonated credentials: nil context") {
			t.Fatalf("clientOnlyCreds.UniverseDomain(nil) = %v, want error containing %q", err, "googlehttp: impersonated credentials: nil context")
		}
	})

	t.Run("nil_source_and_nil_client_fails_closed", func(t *testing.T) {
		adcPath := filepath.Join(t.TempDir(), "ambient_adc.json")
		if err := os.WriteFile(adcPath, []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
		creds := ImpersonatedCredentials(
			context.Background(),
			nil,
			nil,
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		const wantErr = "source credentials are required"
		if _, err := creds.UniverseDomain(context.Background()); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("UniverseDomain(nil source, nil client) = %v, want error containing %q", err, wantErr)
		}
		if _, err := creds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("Token(nil source, nil client) = %v, want error containing %q", err, wantErr)
		}
	})
}

func TestSovereignUniverseEnvAndEmbeddedJSONIsolation(t *testing.T) {
	const certCfgEnv = "BQ_TEST_WORKLOAD_CERT_CFG"
	certCfgPath := os.Getenv(certCfgEnv)
	if certCfgPath == "" {
		certCfgPath = writeTempWorkloadCertConfig(t)
	}
	if !runIsolatedSubprocessTest(
		t,
		"^TestSovereignUniverseEnvAndEmbeddedJSONIsolation$",
		"BQ_TEST_SOVEREIGN_ENV_JSON_SUBPROCESS",
		[]string{certCfgEnv + "=" + certCfgPath},
	) {
		return
	}
	const sovereignUniverse = "apis-tpclp.goog"
	sovereignUserADC := []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"sovereign-refresh-tok","universe_domain":"` + sovereignUniverse + `"}`)

	t.Run("credentials_rejects_forced_mtls_under_GOOGLE_CLOUD_UNIVERSE_DOMAIN", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)

		creds, cleanup, err := Credentials(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil,
		)
		if err == nil {
			cleanup()
			t.Fatalf("Credentials() succeeded with %v under sovereign GOOGLE_CLOUD_UNIVERSE_DOMAIN and forced mTLS; want error", creds)
		}
		if !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("Credentials() error = %v; want error mentioning mTLS", err)
		}
	})

	t.Run("credentials_auto_skips_ambient_cert_under_GOOGLE_CLOUD_UNIVERSE_DOMAIN", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)

		origAuthClient := newAuthHTTPClient
		t.Cleanup(func() { newAuthHTTPClient = origAuthClient })
		var capturedBase *http.Transport
		var capturedUniverse string
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			capturedUniverse = opts.UniverseDomain
			capturedBase = opts.BaseRoundTripper.(*http.Transport)
			return origAuthClient(opts)
		}

		creds, cleanup, err := Credentials(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			sovereignUserADC,
		)
		if err != nil {
			t.Fatalf("Credentials() unexpected error = %v", err)
		}
		defer cleanup()
		if capturedUniverse != sovereignUniverse {
			t.Fatalf("newAuthHTTPClient received UniverseDomain = %q, want %q", capturedUniverse, sovereignUniverse)
		}
		if capturedBase == nil {
			t.Fatal("newAuthHTTPClient did not capture base transport")
		}
		if capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
			t.Fatal("ambient GDU client cert attached despite sovereign GOOGLE_CLOUD_UNIVERSE_DOMAIN")
		}
		proxyErr := errors.New("intercepted sovereign refresh")
		var outboundURL string
		capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
			outboundURL = req.URL.String()
			return nil, proxyErr
		}
		if _, err := creds.Token(context.Background()); !errors.Is(err, proxyErr) {
			t.Fatalf("creds.Token() error = %v, want %v", err, proxyErr)
		}
		if outboundURL == "" || outboundURL == credentials.GoogleMTLSTokenURL {
			t.Fatalf("outboundURL = %q, want non-empty non-mTLS token URL", outboundURL)
		}
	})

	t.Run("credentialsForUniverse_rejects_forced_mtls_for_embedded_sovereign_JSON", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			sovereignUserADC,
			nil,
			"",
		)
		if err == nil {
			cleanup()
			t.Fatalf("CredentialsForUniverse(sovereign JSON, empty clientUniverse) succeeded with %v; want error", creds)
		}
		if !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("CredentialsForUniverse() error = %v; want error mentioning mTLS", err)
		}
	})

	t.Run("credentialsForUniverse_auto_isolates_embedded_sovereign_JSON_and_nested_impersonation", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		origAuthClient := newAuthHTTPClient
		t.Cleanup(func() { newAuthHTTPClient = origAuthClient })
		var capturedBase *http.Transport
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			capturedBase = opts.BaseRoundTripper.(*http.Transport)
			return origAuthClient(opts)
		}

		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			sovereignUserADC,
			nil,
			"",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() unexpected error = %v", err)
		}
		defer cleanup()
		if capturedBase == nil {
			t.Fatal("capturedBase is nil")
		}
		if capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
			t.Fatal("ambient GDU client cert attached for embedded sovereign JSON")
		}
		proxyErr := errors.New("intercepted embedded JSON refresh")
		var outboundURL string
		capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
			outboundURL = req.URL.String()
			return nil, proxyErr
		}
		if _, err := creds.Token(context.Background()); !errors.Is(err, proxyErr) {
			t.Fatalf("creds.Token() error = %v, want %v", err, proxyErr)
		}
		if outboundURL == "" || outboundURL == credentials.GoogleMTLSTokenURL {
			t.Fatalf("outboundURL = %q, want non-empty non-mTLS token URL", outboundURL)
		}

		// GOOGLE_API_USE_MTLS_ENDPOINT=always without forced client cert must not
		// fail sovereign credential construction before caller endpoint derivation.
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		alwaysCreds, alwaysCleanup, err := Credentials(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			sovereignUserADC,
		)
		if err != nil || alwaysCreds == nil {
			t.Fatalf("Credentials(sovereign JSON, mTLS endpoint always) = (%v, %v), want success", alwaysCreds, err)
		}
		alwaysCleanup()

		// Nested impersonation chain whose source_credentials carries a sovereign universe.
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		nestedSovereignImp := []byte(`{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.` + sovereignUniverse + `/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + string(sovereignUserADC) + `}`)
		impCreds, impCleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nestedSovereignImp,
			nil,
			"",
		)
		if err == nil {
			impCleanup()
			t.Fatalf("CredentialsForUniverse(nested sovereign impersonation, forced mTLS) succeeded with %v; want error", impCreds)
		}
		if !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("CredentialsForUniverse(nested sovereign impersonation) error = %v; want error mentioning mTLS", err)
		}
	})

	t.Run("lazy_loaded_ADC_file_sovereign_universe_fails_closed_when_forced_and_strips_when_auto", func(t *testing.T) {
		adcPath := filepath.Join(t.TempDir(), "sovereign_adc.json")
		if err := os.WriteFile(adcPath, sovereignUserADC, 0o600); err != nil {
			t.Fatal(err)
		}
		gduUserADC := []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"gdu-refresh-tok"}`)
		gduADCPath := filepath.Join(t.TempDir(), "gdu_adc.json")
		if err := os.WriteFile(gduADCPath, gduUserADC, 0o600); err != nil {
			t.Fatal(err)
		}

		for _, mtlsMode := range []string{"auto", "never"} {
			t.Run("mtls_"+mtlsMode, func(t *testing.T) {
				resetAmbientAuthEnv(t)
				t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
				t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", mtlsMode)
				t.Setenv("GOOGLE_API_USE_MTLS", "")
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)

				// Forced mTLS + lazy sovereign ADC file -> fail closed at load time without dialing.
				for _, unsetBeforeLoad := range []bool{false, true} {
					t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
					origForcedAuthClient := newAuthHTTPClient
					var forcedBase *http.Transport
					newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
						forcedBase = opts.BaseRoundTripper.(*http.Transport)
						return origForcedAuthClient(opts)
					}
					forcedCreds, forcedCleanup, err := Credentials(
						credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
						nil,
					)
					newAuthHTTPClient = origForcedAuthClient
					if err != nil {
						t.Fatalf("Credentials(lazy forced, mtls=%s, unsetBeforeLoad=%v) unexpected init error = %v", mtlsMode, unsetBeforeLoad, err)
					}
					defer forcedCleanup()
					if forcedBase == nil {
						t.Fatal("forcedBase is nil")
					}
					if mtlsMode == "never" && forcedBase.TLSClientConfig != nil && forcedBase.TLSClientConfig.GetClientCertificate != nil {
						t.Fatal("mtls=never attached GetClientCertificate on forced lazy credentials")
					}
					var forcedHits atomic.Int32
					forcedBase.Proxy = func(req *http.Request) (*url.URL, error) {
						forcedHits.Add(1)
						t.Errorf("unexpected outbound token request to %q on forced mTLS sovereign ADC (mtls=%s, unsetBeforeLoad=%v)", req.URL, mtlsMode, unsetBeforeLoad)
						return nil, errors.New("unexpected network dial")
					}
					if unsetBeforeLoad {
						unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
					}
					if _, err := forcedCreds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "mTLS") {
						t.Fatalf("forcedCreds.Token(mtls=%s, unsetBeforeLoad=%v) = %v, want fail-closed mTLS error", mtlsMode, unsetBeforeLoad, err)
					}
					if got := forcedHits.Load(); got != 0 {
						t.Fatalf("forcedCreds outbound token hits (mtls=%s, unsetBeforeLoad=%v) = %d, want 0", mtlsMode, unsetBeforeLoad, got)
					}
				}

				// Auto (unset) client cert + lazy sovereign ADC file -> strips GDU client cert (in auto)
				// or keeps it detached (in never) and uses non-mTLS token URL.
				unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
				origAuthClient := newAuthHTTPClient
				t.Cleanup(func() { newAuthHTTPClient = origAuthClient })
				var capturedBase *http.Transport
				newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
					capturedBase = opts.BaseRoundTripper.(*http.Transport)
					return origAuthClient(opts)
				}
				autoCreds, autoCleanup, err := Credentials(
					credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
					nil,
				)
				newAuthHTTPClient = origAuthClient
				if err != nil {
					t.Fatalf("Credentials(lazy auto, mtls=%s) unexpected init error = %v", mtlsMode, err)
				}
				defer autoCleanup()
				if capturedBase == nil {
					t.Fatal("capturedBase is nil")
				}
				proxyErr := errors.New("intercepted lazy auto refresh")
				var outboundURL string
				capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
					outboundURL = req.URL.String()
					return nil, proxyErr
				}
				if _, err := autoCreds.Token(context.Background()); !errors.Is(err, proxyErr) {
					t.Fatalf("autoCreds.Token(mtls=%s) = %v, want %v", mtlsMode, err, proxyErr)
				}
				if capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
					t.Fatalf("lazy load (mtls=%s) left ambient GDU GetClientCertificate attached for sovereign ADC file", mtlsMode)
				}
				if outboundURL == "" || outboundURL == credentials.GoogleMTLSTokenURL {
					t.Fatalf("outboundURL (mtls=%s) = %q, want non-empty non-mTLS token URL", mtlsMode, outboundURL)
				}
			})
		}

		// Forced client cert + mtls=never on a default-universe lazy ADC file must still
		// keep the client certificate detached and avoid rewriting TokenURL to mTLS.
		t.Run("mtls_never_default_universe_lazy_keeps_cert_detached_and_standard_token_url", func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
			t.Setenv("GOOGLE_API_USE_MTLS", "")
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", gduADCPath)

			origAuthClient := newAuthHTTPClient
			t.Cleanup(func() { newAuthHTTPClient = origAuthClient })
			var capturedBase *http.Transport
			newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
				capturedBase = opts.BaseRoundTripper.(*http.Transport)
				return origAuthClient(opts)
			}
			creds, cleanup, err := Credentials(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				nil,
			)
			if err != nil {
				t.Fatalf("Credentials(lazy gdu forced, mtls=never) unexpected init error = %v", err)
			}
			defer cleanup()
			if capturedBase == nil {
				t.Fatal("capturedBase is nil")
			}
			if capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
				t.Fatal("mtls=never attached GetClientCertificate on default-universe lazy ADC")
			}
			proxyErr := errors.New("intercepted lazy gdu refresh")
			var outboundURL string
			capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
				outboundURL = req.URL.String()
				return nil, proxyErr
			}
			if _, err := creds.Token(context.Background()); !errors.Is(err, proxyErr) {
				t.Fatalf("creds.Token(lazy gdu forced, mtls=never) = %v, want %v", err, proxyErr)
			}
			if outboundURL == "" || outboundURL == credentials.GoogleMTLSTokenURL {
				t.Fatalf("outboundURL = %q, want standard non-mTLS token URL", outboundURL)
			}
		})
	})
}

func TestRelativeHomeAmbientCertificateConfigIsolation(t *testing.T) {
	writePoisonCertCWD := func(t *testing.T) string {
		t.Helper()
		certCfgSrc := writeTempWorkloadCertConfig(t)
		raw, err := os.ReadFile(certCfgSrc)
		if err != nil {
			t.Fatal(err)
		}
		cwd := t.TempDir()
		var relPath string
		if runtime.GOOS == "windows" {
			relPath = filepath.Join(cwd, "gcloud", "certificate_config.json")
		} else {
			relPath = filepath.Join(cwd, ".config", "gcloud", "certificate_config.json")
		}
		if err := os.MkdirAll(filepath.Dir(relPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(relPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return cwd
	}

	t.Run("poisoned_CWD_certificate_config_is_rejected", func(t *testing.T) {
		const poisonCWDEnv = "BQ_TEST_POISON_CERT_CWD"
		cwd := os.Getenv(poisonCWDEnv)
		if cwd == "" {
			cwd = writePoisonCertCWD(t)
		}
		if !runIsolatedSubprocessTest(
			t,
			"^TestRelativeHomeAmbientCertificateConfigIsolation/poisoned_CWD_certificate_config_is_rejected$",
			"BQ_TEST_REL_HOME_CERT_POISON_SUBPROCESS",
			[]string{poisonCWDEnv + "=" + cwd},
		) {
			return
		}
		resetAmbientAuthEnv(t)
		t.Chdir(cwd)
		t.Setenv("HOME", ".")
		t.Setenv("APPDATA", ".")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		if provider, err := ResolveClientCertProvider(nil); err == nil || provider != nil {
			t.Fatalf("ResolveClientCertProvider() = (%v, %v), want error and nil provider on relative HOME with CWD certificate_config.json", provider != nil, err)
		}
		if creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}}, nil); err == nil {
			cleanup()
			t.Fatalf("Credentials() succeeded with %v on relative HOME with CWD certificate_config.json; want error", creds)
		}
		if client, _, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithAuthCredentials(newStaticTestCredentials("tok", "googleapis.com")),
			option.WithEndpoint("https://bigquery.googleapis.com"),
		); err == nil {
			cleanup()
			t.Fatalf("NewClient() succeeded with %v on relative HOME with CWD certificate_config.json; want error", client)
		}
	})

	t.Run("forced_client_cert_fails_closed_on_relative_HOME_clean_CWD", func(t *testing.T) {
		if !runIsolatedSubprocessTest(
			t,
			"^TestRelativeHomeAmbientCertificateConfigIsolation/forced_client_cert_fails_closed_on_relative_HOME_clean_CWD$",
			"BQ_TEST_REL_HOME_CERT_FORCED_SUBPROCESS",
			nil,
		) {
			return
		}
		resetAmbientAuthEnv(t)
		t.Chdir(t.TempDir())
		t.Setenv("HOME", ".")
		t.Setenv("APPDATA", ".")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		if _, err := ResolveClientCertProvider(nil); err == nil || !strings.Contains(err.Error(), "relative well-known certificate config") {
			t.Fatalf("ResolveClientCertProvider(forced, relative HOME) = %v, want relative well-known certificate config error", err)
		}
		if _, cleanup, err := Credentials(credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}}, nil); err == nil {
			cleanup()
			t.Fatal("Credentials(forced, relative HOME) succeeded, want error")
		}
	})

	t.Run("clean_CWD_suppresses_ambient_cert_discovery_and_blocks_external_account_default_cert", func(t *testing.T) {
		if !runIsolatedSubprocessTest(
			t,
			"^TestRelativeHomeAmbientCertificateConfigIsolation/clean_CWD_suppresses_ambient_cert_discovery_and_blocks_external_account_default_cert$",
			"BQ_TEST_REL_HOME_CERT_CLEAN_SUBPROCESS",
			nil,
		) {
			return
		}
		resetAmbientAuthEnv(t)
		t.Chdir(t.TempDir())
		t.Setenv("HOME", ".")
		t.Setenv("APPDATA", ".")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		origAuthClient := newAuthHTTPClient
		t.Cleanup(func() { newAuthHTTPClient = origAuthClient })
		authClientCalls := 0
		newAuthHTTPClient = func(opts *httptransport.Options) (*http.Client, error) {
			authClientCalls++
			return origAuthClient(opts)
		}

		provider, err := ResolveClientCertProvider(nil)
		if err != nil || provider != nil {
			t.Fatalf("ResolveClientCertProvider(clean CWD, relative HOME) = (%v, %v), want (nil, nil)", provider != nil, err)
		}
		if authClientCalls != 0 {
			t.Fatalf("ResolveClientCertProvider(clean CWD, relative HOME) invoked newAuthHTTPClient %d times, want 0", authClientCalls)
		}
		newAuthHTTPClient = origAuthClient

		origTransport := newAPITransport
		t.Cleanup(func() { newAPITransport = origTransport })
		var sawWithoutAmbientCert bool
		newAPITransport = func(ctx context.Context, base http.RoundTripper, opts ...option.ClientOption) (http.RoundTripper, error) {
			sawWithoutAmbientCert = hasWithoutAmbientClientCert(opts)
			return origTransport(ctx, base, opts...)
		}
		client, _, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithAuthCredentials(newStaticTestCredentials("tok", "googleapis.com")),
			option.WithEndpoint("https://bigquery.googleapis.com"),
		)
		if err != nil || client == nil {
			t.Fatalf("NewClient(clean CWD, relative HOME) = (%v, %v), want non-nil client", client, err)
		}
		cleanup()
		if !sawWithoutAmbientCert {
			t.Fatal("NewClient(clean CWD, relative HOME) did not attach WithoutAmbientClientCert() to transport options")
		}

		extJSON := `{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"use_default_certificate_config":true}}}`
		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			data:   []byte(extJSON),
		}
		if _, err := lazy.load(); err == nil || !strings.Contains(err.Error(), "relative well-known certificate config") {
			t.Fatalf("lazy.load(use_default_certificate_config, relative HOME) = %v, want relative well-known certificate config error", err)
		}
	})
}

func TestCaseInsensitiveDefaultUniverseMTLS(t *testing.T) {
	const certCfgEnv = "BQ_TEST_WORKLOAD_CERT_CFG"
	certCfgPath := os.Getenv(certCfgEnv)
	if certCfgPath == "" {
		certCfgPath = writeTempWorkloadCertConfig(t)
	}
	if !runIsolatedSubprocessTest(
		t,
		"^TestCaseInsensitiveDefaultUniverseMTLS$",
		"BQ_TEST_CASE_GDU_MTLS_SUBPROCESS",
		[]string{certCfgEnv + "=" + certCfgPath},
	) {
		return
	}

	t.Run("uppercase_and_mixed_case_googleapis_com_support_mTLS", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "GOOGLEAPIS.COM")

		provider, err := ResolveClientCertProvider(nil)
		if err != nil || provider == nil {
			t.Fatalf("ResolveClientCertProvider(env GOOGLEAPIS.COM, forced) = (%v, %v), want non-nil provider", provider != nil, err)
		}

		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		providerOpt, err := ResolveClientCertProvider([]option.ClientOption{option.WithUniverseDomain("GoOgLeApIs.CoM")})
		if err != nil || providerOpt == nil {
			t.Fatalf("ResolveClientCertProvider(opt GoOgLeApIs.CoM, forced) = (%v, %v), want non-nil provider", providerOpt != nil, err)
		}

		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil,
			nil,
			"GOOGLEAPIS.COM",
		)
		if err != nil || creds == nil {
			t.Fatalf("CredentialsForUniverse(GOOGLEAPIS.COM, forced) = (%v, %v), want non-nil creds", creds, err)
		}
		cleanup()

		// Auto mode (unset GOOGLE_API_USE_CLIENT_CERTIFICATE) must not silently downgrade mTLS.
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "GOOGLEAPIS.COM")
		autoProvider, err := ResolveClientCertProvider(nil)
		if err != nil || autoProvider == nil {
			t.Fatalf("ResolveClientCertProvider(env GOOGLEAPIS.COM, auto) = (%v, %v), want non-nil provider", autoProvider != nil, err)
		}

		// ConfiguredUniverseDomain canonicalizes case-insensitive GDU while
		// leaving non-default and whitespace-padded values untouched.
		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain("GOOGLEAPIS.COM")}); got != "googleapis.com" {
			t.Fatalf("ConfiguredUniverseDomain(opt GOOGLEAPIS.COM) = %q, want %q", got, "googleapis.com")
		}
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "GoOgLeApIs.CoM")
		if got := ConfiguredUniverseDomain(nil); got != "googleapis.com" {
			t.Fatalf("ConfiguredUniverseDomain(env GoOgLeApIs.CoM) = %q, want %q", got, "googleapis.com")
		}
		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain("apis-tpclp.goog")}); got != "apis-tpclp.goog" {
			t.Fatalf("ConfiguredUniverseDomain(sovereign) = %q, want %q", got, "apis-tpclp.goog")
		}
		if got := ConfiguredUniverseDomain([]option.ClientOption{option.WithUniverseDomain(" googleapis.com ")}); got != " googleapis.com " {
			t.Fatalf("ConfiguredUniverseDomain(whitespace) = %q, want %q", got, " googleapis.com ")
		}

		// NewClient with option.WithUniverseDomain("GOOGLEAPIS.COM") selects the
		// mTLS endpoint and forwards the resolved workload ClientCertSource (so
		// htransport.NewClient never falls back to legacy cert.DefaultSource)
		// across "true", "1", and unset auto-mTLS modes, while respecting "never",
		// "false", and explicit WithEndpoint overrides.
		origAPIClient := newAPIClient
		t.Cleanup(func() { newAPIClient = origAPIClient })
		var sawForwardedCertSource bool
		newAPIClient = func(ctx context.Context, opts ...option.ClientOption) (*http.Client, string, error) {
			sawForwardedCertSource = hasExplicitClientCertSourceOption(opts)
			return origAPIClient(ctx, opts...)
		}

		endpointCases := []struct {
			name        string
			certEnvSet  bool
			certEnvVal  string
			mtlsMode    string
			extraOpts   []option.ClientOption
			wantEP      string
			wantForward bool
		}{
			{
				name:        "forced_true_auto",
				certEnvSet:  true,
				certEnvVal:  "true",
				mtlsMode:    "auto",
				wantEP:      "https://bigquery.mtls.googleapis.com/",
				wantForward: true,
			},
			{
				name:        "forced_1_auto",
				certEnvSet:  true,
				certEnvVal:  "1",
				mtlsMode:    "auto",
				wantEP:      "https://bigquery.mtls.googleapis.com/",
				wantForward: true,
			},
			{
				name:        "unset_auto_mtls",
				certEnvSet:  false,
				mtlsMode:    "auto",
				wantEP:      "https://bigquery.mtls.googleapis.com/",
				wantForward: true,
			},
			{
				name:        "unset_empty_mtls_mode",
				certEnvSet:  false,
				mtlsMode:    "",
				wantEP:      "https://bigquery.mtls.googleapis.com/",
				wantForward: true,
			},
			{
				name:        "forced_true_never",
				certEnvSet:  true,
				certEnvVal:  "true",
				mtlsMode:    "never",
				wantEP:      "https://bigquery.googleapis.com/",
				wantForward: true,
			},
			{
				name:        "disabled_false_auto",
				certEnvSet:  true,
				certEnvVal:  "false",
				mtlsMode:    "auto",
				wantEP:      "https://bigquery.googleapis.com/",
				wantForward: false,
			},
			{
				name:        "explicit_endpoint_wins",
				certEnvSet:  true,
				certEnvVal:  "true",
				mtlsMode:    "auto",
				extraOpts:   []option.ClientOption{option.WithEndpoint("https://custom.googleapis.com/")},
				wantEP:      "https://custom.googleapis.com/",
				wantForward: true,
			},
		}
		for _, tc := range endpointCases {
			t.Run(tc.name, func(t *testing.T) {
				if tc.certEnvSet {
					t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", tc.certEnvVal)
				} else {
					unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
				}
				t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsMode)
				t.Setenv("GOOGLE_API_USE_MTLS", "")
				sawForwardedCertSource = false
				callOpts := []option.ClientOption{
					option.WithAuthCredentials(newStaticTestCredentials("tok", "googleapis.com")),
					option.WithUniverseDomain("GOOGLEAPIS.COM"),
					internaloption.WithDefaultEndpointTemplate("https://bigquery.UNIVERSE_DOMAIN/"),
					internaloption.WithDefaultMTLSEndpoint("https://bigquery.mtls.googleapis.com/"),
				}
				callOpts = append(callOpts, tc.extraOpts...)
				client, endpoint, clientCleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					callOpts...,
				)
				if err != nil || client == nil {
					t.Fatalf("NewClient(%s) = (%v, %q, %v), want success", tc.name, client, endpoint, err)
				}
				clientCleanup()
				if endpoint != tc.wantEP {
					t.Fatalf("NewClient(%s) endpoint = %q, want %q", tc.name, endpoint, tc.wantEP)
				}
				if sawForwardedCertSource != tc.wantForward {
					t.Fatalf("NewClient(%s) forwarded ClientCertSource = %v, want %v", tc.name, sawForwardedCertSource, tc.wantForward)
				}
			})
		}
		newAPIClient = origAPIClient

		// Outbound RoundTrip ValidateUniverseDomain must succeed for all canonical
		// GDU casing combinations (with and without ambient workload mTLS) while
		// still rejecting sovereign and whitespace-padded universe mismatches.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer tok" {
				t.Errorf("Authorization = %q, want %q", got, "Bearer tok")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		roundTripCases := []struct {
			name         string
			credUniverse string
			optUniverse  string
			disableMTLS  bool
			wantErr      bool
		}{
			{name: "lower_cred_upper_opt_mtls", credUniverse: "googleapis.com", optUniverse: "GOOGLEAPIS.COM", disableMTLS: false, wantErr: false},
			{name: "upper_cred_upper_opt_mtls", credUniverse: "GOOGLEAPIS.COM", optUniverse: "GOOGLEAPIS.COM", disableMTLS: false, wantErr: false},
			{name: "upper_cred_upper_opt_without_ambient", credUniverse: "GOOGLEAPIS.COM", optUniverse: "GOOGLEAPIS.COM", disableMTLS: true, wantErr: false},
			{name: "lower_cred_upper_opt_without_ambient", credUniverse: "googleapis.com", optUniverse: "GOOGLEAPIS.COM", disableMTLS: true, wantErr: false},
			{name: "upper_cred_lower_opt_mtls", credUniverse: "GOOGLEAPIS.COM", optUniverse: "googleapis.com", disableMTLS: false, wantErr: false},
			{name: "sovereign_cred_upper_gdu_opt_rejected", credUniverse: "apis-tpclp.goog", optUniverse: "GOOGLEAPIS.COM", disableMTLS: true, wantErr: true},
			{name: "whitespace_cred_lower_gdu_opt_rejected", credUniverse: " googleapis.com ", optUniverse: "googleapis.com", disableMTLS: true, wantErr: true},
			{name: "lower_cred_whitespace_opt_rejected", credUniverse: "googleapis.com", optUniverse: " googleapis.com ", disableMTLS: true, wantErr: true},
		}
		for _, tc := range roundTripCases {
			t.Run("roundtrip_"+tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
				t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
				t.Setenv("GOOGLE_API_USE_MTLS", "")
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
				callOpts := []option.ClientOption{
					option.WithAuthCredentials(newStaticTestCredentials("tok", tc.credUniverse)),
					option.WithUniverseDomain(tc.optUniverse),
					option.WithEndpoint(srv.URL),
				}
				if tc.disableMTLS {
					callOpts = append(callOpts, WithoutAmbientClientCert())
				}
				client, _, clientCleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					callOpts...,
				)
				if err != nil {
					t.Fatalf("NewClient(%s) unexpected error = %v", tc.name, err)
				}
				defer clientCleanup()
				resp, err := client.Get(srv.URL)
				if tc.wantErr {
					if resp != nil {
						_ = resp.Body.Close()
					}
					if err == nil || !strings.Contains(err.Error(), "universe domain") {
						t.Fatalf("client.Get(%s) = (%v, %v), want universe domain mismatch error", tc.name, resp, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("client.Get(%s) unexpected error = %v", tc.name, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("client.Get(%s) status = %d, want 200", tc.name, resp.StatusCode)
				}
			})
		}

		// inspectEndpointDialSettings and TransportOptionsWithExplicitClientCert treat GOOGLEAPIS.COM as GDU.
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
		_, resolved := inspectEndpointDialSettings([]option.ClientOption{
			option.WithUniverseDomain("GOOGLEAPIS.COM"),
			internaloption.WithDefaultEndpointTemplate("https://bigquery.UNIVERSE_DOMAIN/"),
			internaloption.WithDefaultMTLSEndpoint("https://bigquery.mtls.googleapis.com/"),
		})
		if resolved != "https://bigquery.mtls.googleapis.com/" {
			t.Fatalf("inspectEndpointDialSettings(GOOGLEAPIS.COM, always) = %q, want mTLS endpoint", resolved)
		}

		transportOpts := TransportOptionsWithExplicitClientCert([]option.ClientOption{
			option.WithUniverseDomain("GOOGLEAPIS.COM"),
			WithoutAmbientClientCert(),
		})
		ep, _ := inspectEndpointDialSettings(transportOpts)
		if ep != "" {
			t.Fatalf("TransportOptionsWithExplicitClientCert(GOOGLEAPIS.COM) pinned unexpected endpoint %q", ep)
		}
	})

	t.Run("whitespace_padded_googleapis_com_is_not_treated_as_GDU", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", " googleapis.com ")

		if _, err := ResolveClientCertProvider(nil); err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("ResolveClientCertProvider(' googleapis.com ') = %v, want mTLS error", err)
		}
		if _, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil,
			nil,
			" googleapis.com ",
		); err == nil {
			cleanup()
			t.Fatal("CredentialsForUniverse(' googleapis.com ') succeeded, want mTLS error")
		}
	})
}

func TestImpersonationChainDepthLimit(t *testing.T) {
	resetAmbientAuthEnv(t)
	buildNestedImpersonation := func(hops int, leaf string) []byte {
		cur := leaf
		for range hops {
			cur = `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + cur + `}`
		}
		return []byte(cur)
	}

	leafUser := `{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`

	t.Run("depth_16_allowed_and_depth_17_rejected_by_policy_and_loader", func(t *testing.T) {
		var calls int
		lazy16 := &lazyCredentials{
			detect: credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			data:   buildNestedImpersonation(16, leafUser),
			policy: func(credentials.CredType, []byte) error {
				calls++
				return nil
			},
		}
		if err := lazy16.checkPolicy(credentials.ImpersonatedServiceAccount, lazy16.data); err != nil {
			t.Fatalf("checkPolicy(depth=16) unexpected error = %v", err)
		}
		if calls != 17 {
			t.Fatalf("checkPolicy(depth=16) calls = %d, want 17 (16 outer + 1 leaf)", calls)
		}

		lazy17 := &lazyCredentials{
			detect: credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			data:   buildNestedImpersonation(17, leafUser),
			policy: func(credentials.CredType, []byte) error { return nil },
		}
		if err := lazy17.checkPolicy(credentials.ImpersonatedServiceAccount, lazy17.data); err == nil || !strings.Contains(err.Error(), "depth") {
			t.Fatalf("checkPolicy(depth=17) = %v, want depth limit error", err)
		}

		// Even with nil policy, lazy.load(), inspectExternalAccountCertificateSource,
		// and embeddedUniverseDomain must all reject depth > 16 before touching upstream.
		depth17 := buildNestedImpersonation(17, leafUser)
		if _, err := inspectExternalAccountCertificateSource(credentials.ImpersonatedServiceAccount, depth17); err == nil || !strings.Contains(err.Error(), "depth") {
			t.Fatalf("inspectExternalAccountCertificateSource(depth=17) = %v, want depth limit error", err)
		}
		if _, err := embeddedUniverseDomain(depth17); err == nil || !strings.Contains(err.Error(), "depth") {
			t.Fatalf("embeddedUniverseDomain(depth=17) = %v, want depth limit error", err)
		}
		if _, err := inspectExternalAccountCertificateSource(credentials.ImpersonatedServiceAccount, lazy16.data); err != nil {
			t.Fatalf("inspectExternalAccountCertificateSource(depth=16) unexpected error = %v", err)
		}
		if _, err := embeddedUniverseDomain(lazy16.data); err != nil {
			t.Fatalf("embeddedUniverseDomain(depth=16) unexpected error = %v", err)
		}

		lazy200 := &lazyCredentials{
			detect: credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			data:   buildNestedImpersonation(200, leafUser),
		}
		if _, err := lazy200.load(); err == nil || !strings.Contains(err.Error(), "depth") {
			t.Fatalf("lazy.load(depth=200) = %v, want depth limit error", err)
		}
	})
}

func writeWorkloadCertConfigFromPair(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() = %v", err)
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
	cfgPath := filepath.Join(tmp, "certificate_config.json")
	cfgJSON := `{"version":1,"cert_configs":{"workload":{"cert_path":"` + filepath.ToSlash(certPath) + `","key_path":"` + filepath.ToSlash(keyPath) + `"}}}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func isLoopbackDialAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func startFailClosedProxy(t *testing.T) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.Host)
		mu.Unlock()
		http.Error(w, "external network access forbidden in unit test", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(hits))
		copy(out, hits)
		return out
	}
}

func withTestRootCA(t *testing.T, pool *x509.CertPool) {
	t.Helper()
	orig := http.DefaultTransport
	base, ok := orig.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport is %T, want *http.Transport", orig)
	}
	cloned := base.Clone()
	cloned.Proxy = nil
	cloned.TLSClientConfig = CloneTLSConfigWithFloor(cloned.TLSClientConfig)
	cloned.TLSClientConfig.RootCAs = pool
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !isLoopbackDialAddr(addr) {
			return nil, fmt.Errorf("unexpected external dial to %s", addr)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	http.DefaultTransport = cloned
	t.Cleanup(func() {
		cloned.CloseIdleConnections()
		http.DefaultTransport = orig
	})
}

func TestSovereignExplicitClientCertSourceEndToEnd(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestSovereignExplicitClientCertSourceEndToEnd$",
		"BQ_TEST_SOVEREIGN_EXPLICIT_CERT_SUBPROCESS",
		nil,
	) {
		return
	}
	pki := newTestPKI(t)
	ambientCertCfg := writeWorkloadCertConfigFromPair(t, pki.clientCert)
	const sovereignUniverse = "sovereign.example"

	subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
	if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	var tokenSawCert atomic.Bool
	tokenSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			tokenSawCert.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"sovereign-sts-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	tokenSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	tokenSrv.StartTLS()
	t.Cleanup(tokenSrv.Close)

	sovereignADCPath := filepath.Join(t.TempDir(), "sovereign_external_account.json")
	sovereignADCJSON := fmt.Sprintf(
		`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"universe_domain":%q,"credential_source":{"file":%q}}`,
		tokenSrv.URL, sovereignUniverse, filepath.ToSlash(subjectTokenFile),
	)
	if err := os.WriteFile(sovereignADCPath, []byte(sovereignADCJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	withTestRootCA(t, pki.caPool)

	explicitCertFn := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert := pki.clientCert
		return &cert, nil
	}

	cases := []struct {
		name        string
		envMode     string
		setEnv      bool
		useOptUniv  bool
		wantSuccess bool
	}{
		{name: "env_universe_cert_env_unset", setEnv: false, wantSuccess: true},
		{name: "opt_universe_cert_env_unset", setEnv: false, useOptUniv: true, wantSuccess: true},
		{name: "env_universe_cert_env_true", setEnv: true, envMode: "true", wantSuccess: true},
		{name: "env_universe_cert_env_false", setEnv: true, envMode: "false", wantSuccess: false},
		{name: "env_universe_cert_env_zero", setEnv: true, envMode: "0", wantSuccess: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			tokenSawCert.Store(false)
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignADCPath)
			if tc.setEnv {
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", tc.envMode)
			} else {
				unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
			}

			var gatewayCN atomic.Value
			var gatewayAuth atomic.Value
			gatewaySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
					gatewayCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
				}
				gatewayAuth.Store(r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusOK)
			}))
			gatewaySrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				ClientCAs:    pki.caPool,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				MinVersion:   tls.VersionTLS12,
			}
			gatewaySrv.StartTLS()
			t.Cleanup(gatewaySrv.Close)

			opts := []option.ClientOption{
				option.WithEndpoint(gatewaySrv.URL),
				option.WithClientCertSource(explicitCertFn),
			}
			if tc.useOptUniv {
				opts = append(opts, option.WithUniverseDomain(sovereignUniverse))
			} else {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)
			}

			client, endpoint, cleanup, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				opts...,
			)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer cleanup()
			if endpoint != gatewaySrv.URL {
				t.Fatalf("endpoint = %q, want %q", endpoint, gatewaySrv.URL)
			}

			resp, reqErr := client.Get(endpoint)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if tc.wantSuccess {
				if reqErr != nil {
					t.Fatalf("client.Get() error = %v, want mTLS handshake success", reqErr)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				if got, _ := gatewayCN.Load().(string); got != pki.clientCN {
					t.Fatalf("gateway saw client CN %q, want %q", got, pki.clientCN)
				}
				if got, _ := gatewayAuth.Load().(string); got != "Bearer sovereign-sts-token" {
					t.Fatalf("gateway Authorization = %q, want Bearer sovereign-sts-token", got)
				}
				if tokenSawCert.Load() {
					t.Fatal("sovereign token endpoint unexpectedly received a client certificate")
				}
				return
			}
			if reqErr == nil {
				t.Fatal("client.Get() succeeded with GOOGLE_API_USE_CLIENT_CERTIFICATE opted out, want TLS handshake failure")
			}
			if got, _ := gatewayCN.Load().(string); got != "" {
				t.Fatalf("gateway unexpectedly saw client CN %q after opt-out", got)
			}
		})
	}

	t.Run("sovereign_without_endpoint_auto_mtls_fails_closed", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)
		if _, err := ResolveClientCertProvider([]option.ClientOption{
			option.WithClientCertSource(explicitCertFn),
		}); err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("ResolveClientCertProvider(sovereign, no endpoint, auto mTLS) = %v, want mTLS error", err)
		}
	})
}

func TestNestedImpersonatedDefaultExternalCertPresentsAmbientClientCertToIAM(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestNestedImpersonatedDefaultExternalCertPresentsAmbientClientCertToIAM$",
		"BQ_TEST_NESTED_IMPERSONATED_CERT_SUBPROCESS",
		nil,
	) {
		return
	}
	pki := newTestPKI(t)
	certCfgPath := writeWorkloadCertConfigFromPair(t, pki.clientCert)
	withTestRootCA(t, pki.caPool)

	var stsHits atomic.Int32
	var stsSubjectToken atomic.Value
	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsHits.Add(1)
		if err := r.ParseForm(); err == nil {
			stsSubjectToken.Store(r.Form.Get("subject_token"))
		}
		if got, _ := stsSubjectToken.Load().(string); got == "" {
			http.Error(w, "missing subject_token", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"sts-source-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(stsSrv.Close)

	type iamCall struct {
		path   string
		peerCN string
		scopes string
	}
	startIAMServer := func(t *testing.T, clientAuth tls.ClientAuthType) (*httptest.Server, *atomic.Int32, func() []iamCall) {
		t.Helper()
		var hits atomic.Int32
		var mu sync.Mutex
		var calls []iamCall
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			cn := ""
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				cn = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			var reqBody struct {
				Scope     []string `json:"scope"`
				Delegates []string `json:"delegates"`
			}
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			mu.Lock()
			calls = append(calls, iamCall{
				path:   r.URL.Path,
				peerCN: cn,
				scopes: strings.Join(reqBody.Scope, ","),
			})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"iam-tok-%d","expireTime":%q}`, hits.Load(), exp)
		}))
		srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   clientAuth,
			MinVersion:   tls.VersionTLS12,
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		getCalls := func() []iamCall {
			mu.Lock()
			defer mu.Unlock()
			out := make([]iamCall, len(calls))
			copy(out, calls)
			return out
		}
		return srv, &hits, getCalls
	}

	leafExternal := fmt.Sprintf(
		`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":%q,"credential_source":{"certificate":{"use_default_certificate_config":true}}}`,
		stsSrv.URL,
	)

	for _, tc := range []struct {
		name    string
		setEnv  bool
		envMode string
	}{
		{name: "single_hop_ambient_mtls_auto_unset", setEnv: false},
		{name: "single_hop_ambient_mtls_explicit_true", setEnv: true, envMode: "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			stsHits.Store(0)
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
			if tc.setEnv {
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", tc.envMode)
			} else {
				unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
			}
			iamSrv, iamHits, getCalls := startIAMServer(t, tls.RequireAndVerifyClientCert)
			nestedJSON := fmt.Sprintf(
				`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`,
				iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
				leafExternal,
			)
			creds, cleanup, err := CredentialsForUniverse(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				[]byte(nestedJSON), nil, "",
			)
			if err != nil {
				t.Fatalf("CredentialsForUniverse() error = %v", err)
			}
			defer cleanup()
			tok, err := creds.Token(context.Background())
			if err != nil {
				t.Fatalf("creds.Token() error = %v, want mTLS IAM success", err)
			}
			if tok.Value != "iam-tok-1" {
				t.Fatalf("token = %q, want iam-tok-1", tok.Value)
			}
			if stsHits.Load() != 1 || iamHits.Load() != 1 {
				t.Fatalf("hits sts=%d iam=%d, want 1 and 1", stsHits.Load(), iamHits.Load())
			}
			if got, _ := stsSubjectToken.Load().(string); got == "" {
				t.Fatal("STS did not receive X.509 subject_token from default workload certificate config")
			}
			calls := getCalls()
			if len(calls) != 1 {
				t.Fatalf("recorded IAM calls = %d, want 1", len(calls))
			}
			if calls[0].peerCN != pki.clientCN {
				t.Fatalf("IAM saw client CN %q, want %q", calls[0].peerCN, pki.clientCN)
			}
			if calls[0].scopes != "https://www.googleapis.com/auth/bigquery" {
				t.Fatalf("IAM saw scopes %q, want bigquery scope", calls[0].scopes)
			}
		})
	}

	t.Run("multi_hop_ambient_mtls_presents_cert_on_every_iam_hop", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		stsHits.Store(0)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		iamSrv, iamHits, getCalls := startIAMServer(t, tls.RequireAndVerifyClientCert)
		mid := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/mid@p.iam.gserviceaccount.com:generateAccessToken",
			leafExternal,
		)
		outer := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/outer@p.iam.gserviceaccount.com:generateAccessToken",
			mid,
		)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			[]byte(outer), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()
		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("creds.Token() error = %v", err)
		}
		if tok.Value != "iam-tok-2" || stsHits.Load() != 1 || iamHits.Load() != 2 {
			t.Fatalf("tok=%q sts=%d iam=%d, want iam-tok-2, 1, 2", tok.Value, stsHits.Load(), iamHits.Load())
		}
		calls := getCalls()
		if len(calls) != 2 {
			t.Fatalf("recorded IAM calls = %d, want 2", len(calls))
		}
		for i, c := range calls {
			if c.peerCN != pki.clientCN {
				t.Fatalf("IAM hop %d saw client CN %q, want %q", i, c.peerCN, pki.clientCN)
			}
		}
		if calls[0].scopes != "https://www.googleapis.com/auth/cloud-platform" {
			t.Fatalf("intermediate IAM hop scopes = %q, want cloud-platform", calls[0].scopes)
		}
		if calls[1].scopes != "https://www.googleapis.com/auth/bigquery" {
			t.Fatalf("outer IAM hop scopes = %q, want bigquery", calls[1].scopes)
		}
	})

	t.Run("ambient_mtls_opted_out_does_not_present_cert_to_iam", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		iamSrv, _, getCalls := startIAMServer(t, tls.RequireAndVerifyClientCert)
		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
			leafExternal,
		)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("creds.Token() succeeded with ambient client cert opted out, want mTLS handshake failure")
		}
		if calls := getCalls(); len(calls) != 0 {
			t.Fatalf("IAM unexpectedly accepted %d calls after opt-out: %+v", len(calls), calls)
		}
	})

	t.Run("sovereign_universe_keeps_ambient_cert_off_outer_iam_hop", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		iamSrv, iamHits, getCalls := startIAMServer(t, tls.RequestClientCert)
		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","universe_domain":"sovereign.example","service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
			leafExternal,
		)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); err != nil {
			t.Fatalf("creds.Token(sovereign) error = %v", err)
		}
		if iamHits.Load() != 1 {
			t.Fatalf("iamHits = %d, want 1", iamHits.Load())
		}
		calls := getCalls()
		if len(calls) != 1 || calls[0].peerCN != "" {
			t.Fatalf("sovereign IAM hop unexpectedly received client cert: %+v", calls)
		}
		ud, err := creds.UniverseDomain(context.Background())
		if err != nil || ud != "sovereign.example" {
			t.Fatalf("UniverseDomain() = (%q, %v), want (sovereign.example, nil)", ud, err)
		}
	})

	t.Run("outer_iam_hop_refuses_redirects", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		var targetHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(targetSrv.Close)

		var redirectHits atomic.Int32
		var redirectPeerCN atomic.Value
		redirectSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectHits.Add(1)
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				redirectPeerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
			}
			http.Redirect(w, r, targetSrv.URL, http.StatusFound)
		}))
		redirectSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequestClientCert,
			MinVersion:   tls.VersionTLS12,
		}
		redirectSrv.StartTLS()
		t.Cleanup(redirectSrv.Close)

		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`,
			redirectSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
			leafExternal,
		)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("creds.Token() succeeded on HTTP 302 redirect, want error")
		}
		if redirectHits.Load() != 1 {
			t.Fatalf("redirectSrv hits = %d, want 1", redirectHits.Load())
		}
		if got, _ := redirectPeerCN.Load().(string); got != pki.clientCN {
			t.Fatalf("redirectSrv saw client CN %q, want %q", got, pki.clientCN)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target received %d hits, want 0", targetHits.Load())
		}
	})

	t.Run("delegates_file_scopes_and_quota_project_preserved", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		var gotDelegates atomic.Value
		var gotScopes atomic.Value
		var gotAuth atomic.Value
		iamSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth.Store(r.Header.Get("Authorization"))
			var reqBody struct {
				Scope     []string `json:"scope"`
				Delegates []string `json:"delegates"`
			}
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			gotScopes.Store(strings.Join(reqBody.Scope, ","))
			gotDelegates.Store(strings.Join(reqBody.Delegates, ","))
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"delegated-tok","expireTime":%q}`, exp)
		}))
		iamSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS12,
		}
		iamSrv.StartTLS()
		t.Cleanup(iamSrv.Close)

		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","quota_project_id":"quota-proj-1","delegates":["projects/-/serviceAccounts/del@p.iam.gserviceaccount.com"],"scopes":["https://www.googleapis.com/auth/devstorage.read_only"],"service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
			leafExternal,
		)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()
		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("creds.Token() error = %v", err)
		}
		if tok.Value != "delegated-tok" {
			t.Fatalf("token = %q, want delegated-tok", tok.Value)
		}
		if got, _ := gotAuth.Load().(string); got != "Bearer sts-source-tok" {
			t.Fatalf("Authorization = %q, want Bearer sts-source-tok", got)
		}
		if got, _ := gotDelegates.Load().(string); got != "projects/-/serviceAccounts/del@p.iam.gserviceaccount.com" {
			t.Fatalf("delegates = %q, want delegate SA", got)
		}
		if got, _ := gotScopes.Load().(string); got != "https://www.googleapis.com/auth/devstorage.read_only" {
			t.Fatalf("scopes = %q, want file fallback scope", got)
		}
		qp, err := creds.QuotaProjectID(context.Background())
		if err != nil || qp != "quota-proj-1" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (quota-proj-1, nil)", qp, err)
		}
	})

	t.Run("inner_external_account_uses_default_x509_client_not_outer_client", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		iamSrv, iamHits, _ := startIAMServer(t, tls.RequestClientCert)

		var outerSawSTS atomic.Bool
		var outerSawIAM atomic.Bool
		outerRT := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasPrefix(req.URL.String(), stsSrv.URL) {
				outerSawSTS.Store(true)
			}
			if strings.HasPrefix(req.URL.String(), iamSrv.URL) {
				outerSawIAM.Store(true)
			}
			return http.DefaultTransport.RoundTrip(req)
		})
		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
			leafExternal,
		)
		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: &http.Client{Transport: outerRT, Timeout: 30 * time.Second, CheckRedirect: refuseRedirects},
			},
			data: []byte(nestedJSON),
		}
		creds, err := lazy.load()
		if err != nil {
			t.Fatalf("lazy.load() error = %v", err)
		}
		if _, err := creds.Token(context.Background()); err != nil {
			t.Fatalf("creds.Token() error = %v", err)
		}
		if iamHits.Load() != 1 || !outerSawIAM.Load() {
			t.Fatalf("outer IAM hop did not use detect.Client (iamHits=%d outerSawIAM=%v)", iamHits.Load(), outerSawIAM.Load())
		}
		if outerSawSTS.Load() {
			t.Fatal("inner external_account reused outer detect.Client instead of default X.509 client")
		}
	})
}

func newTestPKIWithHosts(t *testing.T, dnsNames ...string) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "googlehttp-trust-boundary-test-ca"},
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

	makeLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage, hosts []string) tls.Certificate {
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
			DNSNames:     append([]string{"localhost"}, hosts...),
		}
		der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}

	const clientCN = "googlehttp-trust-boundary-client"
	return testPKI{
		caPool:     caPool,
		serverCert: makeLeaf(2, "iamcredentials.googleapis.com", x509.ExtKeyUsageServerAuth, dnsNames),
		clientCert: makeLeaf(3, clientCN, x509.ExtKeyUsageClientAuth, nil),
		clientCN:   clientCN,
	}
}

func withTestRootCAAndDialRedirects(t *testing.T, pool *x509.CertPool, hostMap map[string]string) {
	t.Helper()
	orig := http.DefaultTransport
	base, ok := orig.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport is %T, want *http.Transport", orig)
	}
	cloned := base.Clone()
	cloned.Proxy = nil
	cloned.TLSClientConfig = CloneTLSConfigWithFloor(cloned.TLSClientConfig)
	cloned.TLSClientConfig.RootCAs = pool
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if target, ok := hostMap[addr]; ok {
			addr = target
		} else if !isLoopbackDialAddr(addr) {
			return nil, fmt.Errorf("unexpected external dial to %s", addr)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	http.DefaultTransport = cloned
	t.Cleanup(func() {
		cloned.CloseIdleConnections()
		http.DefaultTransport = orig
	})
}

func TestNestedImpersonatedDefaultExternalCertTrustBoundaryEndToEnd(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestNestedImpersonatedDefaultExternalCertTrustBoundaryEndToEnd$",
		"BQ_TEST_TRUST_BOUNDARY_IMPERSONATED_SUBPROCESS",
		[]string{"GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED=true"},
	) {
		return
	}

	pki := newTestPKIWithHosts(t, "iamcredentials.googleapis.com")
	certCfgPath := writeWorkloadCertConfigFromPair(t, pki.clientCert)

	const wantEncodedLocations = "0x01020304"
	const targetSA = "target@p.iam.gserviceaccount.com"
	const midSA = "mid@p.iam.gserviceaccount.com"

	targetURL := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + targetSA + ":generateAccessToken"
	midURL := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + midSA + ":generateAccessToken"

	cases := []struct {
		name               string
		makeJSONBody       func(stsURL string) string
		wantGenerateHits   int32
		expectDefaultField bool
	}{
		{
			name: "default_cert_config_single_hop",
			makeJSONBody: func(stsURL string) string {
				leafDefaultCert := fmt.Sprintf(
					`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":%q,"credential_source":{"certificate":{"use_default_certificate_config":true}}}`,
					stsURL,
				)
				return fmt.Sprintf(`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`, targetURL, leafDefaultCert)
			},
			wantGenerateHits:   1,
			expectDefaultField: true,
		},
		{
			name: "default_cert_config_multi_hop",
			makeJSONBody: func(stsURL string) string {
				leafDefaultCert := fmt.Sprintf(
					`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":%q,"credential_source":{"certificate":{"use_default_certificate_config":true}}}`,
					stsURL,
				)
				return fmt.Sprintf(
					`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}}`,
					targetURL, midURL, leafDefaultCert,
				)
			},
			wantGenerateHits:   2,
			expectDefaultField: true,
		},
		{
			name: "explicit_cert_config_location_single_hop",
			makeJSONBody: func(stsURL string) string {
				leafExplicitCert := fmt.Sprintf(
					`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":%q,"credential_source":{"certificate":{"certificate_config_location":%q}}}`,
					stsURL,
					filepath.ToSlash(certCfgPath),
				)
				return fmt.Sprintf(`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":%s}`, targetURL, leafExplicitCert)
			},
			wantGenerateHits:   1,
			expectDefaultField: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")

			var stsHits atomic.Int32
			stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				stsHits.Add(1)
				if err := r.ParseForm(); err != nil || r.Form.Get("subject_token") == "" {
					http.Error(w, "missing subject_token", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"sts-source-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
			}))
			t.Cleanup(stsSrv.Close)

			var generateHits atomic.Int32
			var targetAllowedHits atomic.Int32
			var unexpectedAllowedHits atomic.Int32
			var iamPeerCN atomic.Value
			allowedLocationsDone := make(chan struct{}, 4)

			iamSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
					iamPeerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
				}
				switch {
				case strings.HasSuffix(r.URL.Path, ":generateAccessToken"):
					generateHits.Add(1)
					w.Header().Set("Content-Type", "application/json")
					exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
					_, _ = fmt.Fprintf(w, `{"accessToken":"iam-tb-tok-%d","expireTime":%q}`, generateHits.Load(), exp)
				case r.URL.Path == "/v1/projects/-/serviceAccounts/"+targetSA+"/allowedLocations":
					targetAllowedHits.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"locations":["us"],"encodedLocations":%q}`, wantEncodedLocations)
					select {
					case allowedLocationsDone <- struct{}{}:
					default:
					}
				case strings.HasSuffix(r.URL.Path, "/allowedLocations"):
					unexpectedAllowedHits.Add(1)
					http.Error(w, "unexpected allowedLocations target: "+r.URL.Path, http.StatusBadRequest)
				default:
					http.NotFound(w, r)
				}
			}))
			iamSrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				ClientCAs:    pki.caPool,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				MinVersion:   tls.VersionTLS12,
			}
			iamSrv.StartTLS()
			t.Cleanup(iamSrv.Close)

			withTestRootCAAndDialRedirects(t, pki.caPool, map[string]string{
				"iamcredentials.googleapis.com:443": iamSrv.Listener.Addr().String(),
			})

			var lastAllowedHeader atomic.Value
			var lastAuthHeader atomic.Value
			apiSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lastAuthHeader.Store(r.Header.Get("Authorization"))
				lastAllowedHeader.Store(r.Header.Get("x-allowed-locations"))
				w.WriteHeader(http.StatusOK)
			}))
			apiSrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				MinVersion:   tls.VersionTLS12,
			}
			apiSrv.StartTLS()
			t.Cleanup(apiSrv.Close)

			jsonBody := tc.makeJSONBody(stsSrv.URL)

			creds, closeCreds, err := CredentialsForUniverse(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				[]byte(jsonBody), nil, "",
			)
			if err != nil {
				t.Fatalf("CredentialsForUniverse() error = %v", err)
			}
			defer closeCreds()

			if string(creds.JSON()) != jsonBody {
				t.Fatalf("creds.JSON() mutated; got %s, want %s", creds.JSON(), jsonBody)
			}
			if tc.expectDefaultField && strings.Contains(string(creds.JSON()), "certificate_config_location") {
				t.Fatalf("creds.JSON() leaked rewritten certificate_config_location: %s", creds.JSON())
			}

			// Verify inner lazyCredentials.load() also preserves original JSON bytes.
			lazyCheck := &lazyCredentials{
				detect: credentials.DetectOptions{
					Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
					Client: &http.Client{Transport: http.DefaultTransport, Timeout: 30 * time.Second, CheckRedirect: refuseRedirects},
				},
				data: []byte(jsonBody),
			}
			loadedCreds, err := lazyCheck.load()
			if err != nil {
				t.Fatalf("lazyCheck.load() error = %v", err)
			}
			if string(loadedCreds.JSON()) != jsonBody {
				t.Fatalf("loadedCreds.JSON() mutated; got %s, want %s", loadedCreds.JSON(), jsonBody)
			}

			client, endpoint, cleanup, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				option.WithAuthCredentials(creds),
				option.WithEndpoint(apiSrv.URL),
				WithoutAmbientClientCert(),
			)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer cleanup()

			// First API request triggers the async target allowedLocations fetch.
			resp1, err := client.Get(endpoint)
			if err != nil {
				t.Fatalf("first client.Get() error = %v", err)
			}
			_ = resp1.Body.Close()

			select {
			case <-allowedLocationsDone:
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for target %s allowedLocations lookup (hits=%d unexpected=%d)",
					targetSA, targetAllowedHits.Load(), unexpectedAllowedHits.Load())
			}

			// Poll briefly until fetchAsync finishes storing cached data after writing the HTTP response.
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				resp, err := client.Get(endpoint)
				if err != nil {
					t.Fatalf("follow-up client.Get() error = %v", err)
				}
				_ = resp.Body.Close()
				if got, _ := lastAllowedHeader.Load().(string); got == wantEncodedLocations {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}

			if got, _ := lastAllowedHeader.Load().(string); got != wantEncodedLocations {
				t.Fatalf("x-allowed-locations = %q, want %q", got, wantEncodedLocations)
			}
			if got, _ := lastAuthHeader.Load().(string); !strings.HasPrefix(got, "Bearer iam-tb-tok-") {
				t.Fatalf("Authorization = %q, want Bearer iam-tb-tok-*", got)
			}
			if targetAllowedHits.Load() < 1 {
				t.Fatalf("target allowedLocations hits = %d, want >= 1", targetAllowedHits.Load())
			}
			if unexpectedAllowedHits.Load() != 0 {
				t.Fatalf("unexpected non-target allowedLocations hits = %d, want 0", unexpectedAllowedHits.Load())
			}
			if stsHits.Load() != 1 {
				t.Fatalf("stsHits = %d, want 1", stsHits.Load())
			}
			if generateHits.Load() != tc.wantGenerateHits {
				t.Fatalf("IAM generateAccessToken hits = %d, want %d", generateHits.Load(), tc.wantGenerateHits)
			}
			if got, _ := iamPeerCN.Load().(string); got != pki.clientCN {
				t.Fatalf("IAM saw client CN %q, want %q", got, pki.clientCN)
			}
		})
	}
}

func TestImpersonatedChainUniverseDomainPropagationAndConflicts(t *testing.T) {
	resetAmbientAuthEnv(t)

	t.Run("conflicting_universe_domain_across_hops_fails_closed", func(t *testing.T) {
		cases := []struct {
			name      string
			outerUD   string
			innerUD   string
			wantError bool
		}{
			{name: "gdu_outer_sovereign_inner", outerUD: "googleapis.com", innerUD: "sovereign.example", wantError: true},
			{name: "sovereign_outer_gdu_inner", outerUD: "sovereign.example", innerUD: "googleapis.com", wantError: true},
			{name: "distinct_sovereign_hops", outerUD: "sovereign-a.example", innerUD: "sovereign-b.example", wantError: true},
			{name: "matching_gdu_different_case", outerUD: "GOOGLEAPIS.COM", innerUD: "googleapis.com", wantError: false},
			{name: "matching_sovereign_hops", outerUD: "sovereign.example", innerUD: "sovereign.example", wantError: false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				nestedJSON := fmt.Sprintf(
					`{"type":"impersonated_service_account","universe_domain":%q,"service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok","universe_domain":%q}}`,
					tc.outerUD, tc.innerUD,
				)
				_, err := embeddedUniverseDomain([]byte(nestedJSON))
				if tc.wantError {
					if err == nil || !strings.Contains(err.Error(), "conflicting universe_domain") {
						t.Fatalf("embeddedUniverseDomain() = %v, want conflicting universe_domain error", err)
					}
					creds, cleanup, cerr := CredentialsForUniverse(
						credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
						[]byte(nestedJSON), nil, "",
					)
					if cerr != nil {
						t.Fatalf("CredentialsForUniverse() = %v", cerr)
					}
					defer cleanup()
					if _, uerr := creds.UniverseDomain(context.Background()); uerr == nil || !strings.Contains(uerr.Error(), "conflicting universe_domain") {
						t.Fatalf("creds.UniverseDomain() = %v, want conflicting universe_domain error", uerr)
					}
					return
				}
				if err != nil {
					t.Fatalf("embeddedUniverseDomain() unexpected error = %v", err)
				}
			})
		}
	})

	t.Run("omitted_outer_universe_domain_inherits_inner_sovereign_and_blocks_gdu_transport", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
		if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
			t.Fatal(err)
		}
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"sov-sts-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(tokenSrv.Close)

		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"sov-iam-tok","expireTime":%q}`, exp)
		}))
		t.Cleanup(iamSrv.Close)

		var gduAPIHits atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gduAPIHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		const sovereignUniverse = "sovereign.example"
		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":{"type":"external_account","audience":"//iam.sovereign.example/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"universe_domain":%q,"credential_source":{"file":%q}}}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
			tokenSrv.URL, sovereignUniverse, filepath.ToSlash(subjectTokenFile),
		)
		adcPath := filepath.Join(t.TempDir(), "nested_sovereign_adc.json")
		if err := os.WriteFile(adcPath, []byte(nestedJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)

		creds, closeCreds, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer closeCreds()

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("creds.UniverseDomain() error = %v", err)
		}
		if ud != sovereignUniverse {
			t.Fatalf("creds.UniverseDomain() = %q, want %q", ud, sovereignUniverse)
		}

		// Default-GDU NewClient MUST fail closed on RoundTrip without hitting the API server.
		gduClient, gduEndpoint, closeGDU, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithEndpoint(apiSrv.URL),
		)
		if err != nil {
			t.Fatalf("NewClient(GDU) error = %v", err)
		}
		defer closeGDU()
		resp, reqErr := gduClient.Get(gduEndpoint)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if reqErr == nil || !strings.Contains(reqErr.Error(), sovereignUniverse) {
			t.Fatalf("GDU client.Get() = %v, want universe mismatch error mentioning %q", reqErr, sovereignUniverse)
		}
		if gduAPIHits.Load() != 0 {
			t.Fatalf("GDU API server received %d hits, want 0", gduAPIHits.Load())
		}

		// Matching sovereign NewClient succeeds cleanly.
		sovClient, sovEndpoint, closeSov, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithUniverseDomain(sovereignUniverse),
			option.WithEndpoint(apiSrv.URL),
		)
		if err != nil {
			t.Fatalf("NewClient(sovereign) error = %v", err)
		}
		defer closeSov()
		resp2, err := sovClient.Get(sovEndpoint)
		if err != nil {
			t.Fatalf("sovereign client.Get() error = %v", err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || gduAPIHits.Load() != 1 {
			t.Fatalf("sovereign status=%d hits=%d, want 200 and 1", resp2.StatusCode, gduAPIHits.Load())
		}
	})
}

func TestNewClientCanonicalizesGDUAuthCredentialsJSONAndFile(t *testing.T) {
	resetAmbientAuthEnv(t)

	subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
	if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"gdu-json-file-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(tokenSrv.Close)

	var apiHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(apiSrv.Close)

	makeExtJSON := func(universe string) []byte {
		return []byte(fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"universe_domain":%q,"credential_source":{"file":%q}}`,
			tokenSrv.URL, universe, filepath.ToSlash(subjectTokenFile),
		))
	}

	upperGDUJSON := makeExtJSON("GOOGLEAPIS.COM")
	sovereignJSON := makeExtJSON("sovereign.example")

	upperGDUFile := filepath.Join(t.TempDir(), "upper_gdu.json")
	sovereignFile := filepath.Join(t.TempDir(), "sovereign.json")
	if err := os.WriteFile(upperGDUFile, upperGDUJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sovereignFile, sovereignJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		authOpt   option.ClientOption
		wantError bool
	}{
		{
			name:    "WithAuthCredentialsJSON_upper_GDU_succeeds",
			authOpt: option.WithAuthCredentialsJSON(option.ExternalAccount, upperGDUJSON),
		},
		{
			name:    "WithAuthCredentialsFile_upper_GDU_succeeds",
			authOpt: option.WithAuthCredentialsFile(option.ExternalAccount, upperGDUFile),
		},
		{
			name:      "WithAuthCredentialsJSON_sovereign_fails_closed",
			authOpt:   option.WithAuthCredentialsJSON(option.ExternalAccount, sovereignJSON),
			wantError: true,
		},
		{
			name:      "WithAuthCredentialsFile_sovereign_fails_closed",
			authOpt:   option.WithAuthCredentialsFile(option.ExternalAccount, sovereignFile),
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiHits.Store(0)
			client, endpoint, cleanup, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				option.WithUniverseDomain("GOOGLEAPIS.COM"),
				option.WithEndpoint(apiSrv.URL),
				tc.authOpt,
			)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer cleanup()

			resp, reqErr := client.Get(endpoint)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if tc.wantError {
				if reqErr == nil {
					t.Fatal("client.Get() succeeded with mismatched sovereign credential, want error")
				}
				if apiHits.Load() != 0 {
					t.Fatalf("API server received %d hits on mismatched sovereign credential, want 0", apiHits.Load())
				}
				return
			}
			if reqErr != nil {
				t.Fatalf("client.Get() error = %v, want success", reqErr)
			}
			if resp.StatusCode != http.StatusOK || apiHits.Load() != 1 {
				t.Fatalf("status=%d hits=%d, want 200 and 1", resp.StatusCode, apiHits.Load())
			}
		})
	}
}

func TestNewClientPreservesDefaultEndpointTemplateWhenDefaultMTLSEmpty(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestNewClientPreservesDefaultEndpointTemplateWhenDefaultMTLSEmpty$",
		"BQ_TEST_PRESERVE_DEFAULT_TEMPLATE_EMPTY_MTLS_SUBPROCESS",
		nil,
	) {
		return
	}

	pki := newTestPKI(t)
	certCfgPath := writeWorkloadCertConfigFromPair(t, pki.clientCert)
	explicitCertFn := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert := pki.clientCert
		return &cert, nil
	}

	const wantStorageEndpoint = "https://storage.googleapis.com/storage/v1/"
	const wantStorageMTLS = "https://storage.mtls.googleapis.com/storage/v1/"

	cases := []struct {
		name     string
		mtlsMode string
		extraOpt []option.ClientOption
		wantEP   string
	}{
		{
			name:     "ambient_workload_cert_auto_mtls_without_default_mtls_endpoint",
			mtlsMode: "auto",
			wantEP:   wantStorageEndpoint,
		},
		{
			name:     "ambient_workload_cert_always_mtls_without_default_mtls_endpoint",
			mtlsMode: "always",
			wantEP:   wantStorageEndpoint,
		},
		{
			name:     "explicit_client_cert_source_auto_mtls_without_default_mtls_endpoint",
			mtlsMode: "auto",
			extraOpt: []option.ClientOption{option.WithClientCertSource(explicitCertFn)},
			wantEP:   wantStorageEndpoint,
		},
		{
			name:     "ambient_workload_cert_auto_mtls_with_default_mtls_endpoint_uses_mtls",
			mtlsMode: "auto",
			extraOpt: []option.ClientOption{internaloption.WithDefaultMTLSEndpoint(wantStorageMTLS)},
			wantEP:   wantStorageMTLS,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsMode)

			opts := []option.ClientOption{
				option.WithoutAuthentication(),
				internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN/storage/v1/"),
			}
			opts = append(opts, tc.extraOpt...)

			client, endpoint, cleanup, err := NewClient(context.Background(), nil, opts...)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer cleanup()
			if client == nil {
				t.Fatal("NewClient() returned nil client")
			}
			if endpoint != tc.wantEP {
				t.Fatalf("endpoint = %q, want %q", endpoint, tc.wantEP)
			}
		})
	}
}

func TestNewClientSovereignRawCredentialOptionsIsolateTokenTransport(t *testing.T) {
	const guardEnv = "BQ_TEST_SOVEREIGN_RAW_CRED_ISOLATE_SUBPROCESS"
	var extraEnv []string
	var forbiddenHits func() []string
	if os.Getenv(guardEnv) == "" {
		var proxyURL string
		proxyURL, forbiddenHits = startFailClosedProxy(t)
		extraEnv = []string{
			"HTTP_PROXY=" + proxyURL,
			"HTTPS_PROXY=" + proxyURL,
			"NO_PROXY=127.0.0.1,localhost,::1",
		}
	}
	if !runIsolatedSubprocessTest(
		t,
		"^TestNewClientSovereignRawCredentialOptionsIsolateTokenTransport$",
		guardEnv,
		extraEnv,
	) {
		if hits := forbiddenHits(); len(hits) > 0 {
			t.Fatalf("unexpected external network requests via fallback proxy: %v", hits)
		}
		return
	}

	pki := newTestPKIWithHosts(t, "oauth2.googleapis.com", "oauth2.mtls.googleapis.com")
	ambientCertCfg := writeWorkloadCertConfigFromPair(t, pki.clientCert)
	const sovereignUniverse = "sovereign.example"

	explicitCertFn := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert := pki.clientCert
		return &cert, nil
	}

	sovereignUserJSON := []byte(fmt.Sprintf(
		`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":%q}`,
		sovereignUniverse,
	))

	subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
	if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	var tokenSawCert atomic.Bool
	var tokenHits atomic.Int32
	tokenSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			tokenSawCert.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"sovereign-sts-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	tokenSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	tokenSrv.StartTLS()
	t.Cleanup(tokenSrv.Close)

	sovereignExtJSON := []byte(fmt.Sprintf(
		`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"universe_domain":%q,"credential_source":{"file":%q}}`,
		tokenSrv.URL, sovereignUniverse, filepath.ToSlash(subjectTokenFile),
	))
	sovereignExtFile := filepath.Join(t.TempDir(), "sovereign_ext.json")
	if err := os.WriteFile(sovereignExtFile, sovereignExtJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("authorized_user_json_with_client_cert_source_and_tls_config_avoids_mtls_token_url", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			certOpt  option.ClientOption
			certMode string
		}{
			{
				name:     "WithClientCertSource_cert_env_true",
				certOpt:  option.WithClientCertSource(explicitCertFn),
				certMode: "true",
			},
			{
				name: "WithTLSConfig_explicit_cert_env_true",
				certOpt: WithTLSConfig(&tls.Config{
					RootCAs:      pki.caPool,
					Certificates: []tls.Certificate{pki.clientCert},
					MinVersion:   tls.VersionTLS12,
				}),
				certMode: "true",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resetAmbientAuthEnv(t)
				t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", tc.certMode)
				t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")

				var oauthHost atomic.Value
				var oauthSawCert atomic.Bool
				var oauthHits atomic.Int32
				oauthSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					oauthHits.Add(1)
					oauthHost.Store(r.Host)
					if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
						oauthSawCert.Store(true)
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"sovereign-user-token","token_type":"Bearer","expires_in":3600}`)
				}))
				oauthSrv.TLS = &tls.Config{
					Certificates: []tls.Certificate{pki.serverCert},
					ClientCAs:    pki.caPool,
					ClientAuth:   tls.RequestClientCert,
					MinVersion:   tls.VersionTLS12,
				}
				oauthSrv.StartTLS()
				t.Cleanup(oauthSrv.Close)

				withTestRootCAAndDialRedirects(t, pki.caPool, map[string]string{
					"oauth2.googleapis.com:443":      oauthSrv.Listener.Addr().String(),
					"oauth2.mtls.googleapis.com:443": oauthSrv.Listener.Addr().String(),
				})

				var gatewayCN atomic.Value
				var gatewayAuth atomic.Value
				gatewaySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
						gatewayCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
					}
					gatewayAuth.Store(r.Header.Get("Authorization"))
					w.WriteHeader(http.StatusOK)
				}))
				gatewaySrv.TLS = &tls.Config{
					Certificates: []tls.Certificate{pki.serverCert},
					ClientCAs:    pki.caPool,
					ClientAuth:   tls.RequireAndVerifyClientCert,
					MinVersion:   tls.VersionTLS12,
				}
				gatewaySrv.StartTLS()
				t.Cleanup(gatewaySrv.Close)

				client, endpoint, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					option.WithUniverseDomain(sovereignUniverse),
					option.WithEndpoint(gatewaySrv.URL),
					option.WithAuthCredentialsJSON(option.AuthorizedUser, sovereignUserJSON),
					tc.certOpt,
				)
				if err != nil {
					t.Fatalf("NewClient() error = %v", err)
				}
				defer cleanup()

				resp, reqErr := client.Get(endpoint)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if reqErr != nil {
					t.Fatalf("client.Get() error = %v", reqErr)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				if oauthHits.Load() != 1 {
					t.Fatalf("oauth token endpoint hits = %d, want 1", oauthHits.Load())
				}
				if gotHost, _ := oauthHost.Load().(string); gotHost != "oauth2.googleapis.com" {
					t.Fatalf("oauth token request Host = %q, want oauth2.googleapis.com (must not target oauth2.mtls.googleapis.com)", gotHost)
				}
				if oauthSawCert.Load() {
					t.Fatal("sovereign oauth token endpoint unexpectedly received a client certificate")
				}
				if got, _ := gatewayCN.Load().(string); got != pki.clientCN {
					t.Fatalf("API gateway saw client CN %q, want %q", got, pki.clientCN)
				}
				if got, _ := gatewayAuth.Load().(string); got != "Bearer sovereign-user-token" {
					t.Fatalf("API gateway Authorization = %q, want Bearer sovereign-user-token", got)
				}
			})
		}
	})

	t.Run("external_account_file_and_deprecated_json_isolate_token_cert_end_to_end", func(t *testing.T) {
		withTestRootCA(t, pki.caPool)
		for _, tc := range []struct {
			name    string
			authOpt option.ClientOption
			certOpt option.ClientOption
		}{
			{
				name:    "WithAuthCredentialsFile_and_WithClientCertSource",
				authOpt: option.WithAuthCredentialsFile(option.ExternalAccount, sovereignExtFile),
				certOpt: option.WithClientCertSource(explicitCertFn),
			},
			{
				name:    "WithAuthCredentialsFile_and_WithTLSConfig_explicit_cert",
				authOpt: option.WithAuthCredentialsFile(option.ExternalAccount, sovereignExtFile),
				certOpt: WithTLSConfig(&tls.Config{
					RootCAs:      pki.caPool,
					Certificates: []tls.Certificate{pki.clientCert},
					MinVersion:   tls.VersionTLS12,
				}),
			},
			{
				name: "deprecated_WithCredentialsJSON_and_WithClientCertSource",
				//nolint:staticcheck // SA1019: testing legacy credential option isolation.
				authOpt: option.WithCredentialsJSON(sovereignExtJSON),
				certOpt: option.WithClientCertSource(explicitCertFn),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resetAmbientAuthEnv(t)
				tokenSawCert.Store(false)
				tokenHits.Store(0)
				t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
				t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")

				var gatewayCN atomic.Value
				var gatewayAuth atomic.Value
				gatewaySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
						gatewayCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
					}
					gatewayAuth.Store(r.Header.Get("Authorization"))
					w.WriteHeader(http.StatusOK)
				}))
				gatewaySrv.TLS = &tls.Config{
					Certificates: []tls.Certificate{pki.serverCert},
					ClientCAs:    pki.caPool,
					ClientAuth:   tls.RequireAndVerifyClientCert,
					MinVersion:   tls.VersionTLS12,
				}
				gatewaySrv.StartTLS()
				t.Cleanup(gatewaySrv.Close)

				client, endpoint, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					option.WithUniverseDomain(sovereignUniverse),
					option.WithEndpoint(gatewaySrv.URL),
					tc.authOpt,
					tc.certOpt,
				)
				if err != nil {
					t.Fatalf("NewClient() error = %v", err)
				}
				defer cleanup()

				resp, err := client.Get(endpoint)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err != nil {
					t.Fatalf("client.Get() error = %v", err)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				if tokenHits.Load() != 1 {
					t.Fatalf("token endpoint hits = %d, want 1", tokenHits.Load())
				}
				if tokenSawCert.Load() {
					t.Fatal("sovereign STS token endpoint unexpectedly received a client certificate")
				}
				if got, _ := gatewayCN.Load().(string); got != pki.clientCN {
					t.Fatalf("API gateway saw client CN %q, want %q", got, pki.clientCN)
				}
				if got, _ := gatewayAuth.Load().(string); got != "Bearer sovereign-sts-token" {
					t.Fatalf("API gateway Authorization = %q, want Bearer sovereign-sts-token", got)
				}
			})
		}
	})

	t.Run("type_mismatch_and_conflicting_auth_options_fail_closed", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		if _, _, _, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithAuthCredentialsJSON(option.ServiceAccount, sovereignUserJSON),
		); err == nil || !strings.Contains(err.Error(), "credential type mismatch") {
			t.Fatalf("NewClient(type mismatch) error = %v, want credential type mismatch", err)
		}

		if _, _, _, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithoutAuthentication(),
			option.WithAuthCredentialsJSON(option.AuthorizedUser, sovereignUserJSON),
		); err == nil || !strings.Contains(err.Error(), "WithoutAuthentication") {
			t.Fatalf("NewClient(WithoutAuthentication + JSON) error = %v, want incompatible error", err)
		}

		if _, _, _, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithAuthCredentialsJSON(option.AuthorizedUser, sovereignUserJSON),
			option.WithAuthCredentialsFile(option.ExternalAccount, sovereignExtFile),
		); err == nil || !strings.Contains(err.Error(), "multiple credential options") {
			t.Fatalf("NewClient(JSON + File) error = %v, want multiple credential options error", err)
		}
	})
}

func TestNewClientSovereignAlwaysMTLSFailsClosedWithRelativeHome(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestNewClientSovereignAlwaysMTLSFailsClosedWithRelativeHome$",
		"BQ_TEST_SOVEREIGN_ALWAYS_MTLS_REL_HOME_SUBPROCESS",
		nil,
	) {
		return
	}

	const sovereignUniverse = "sovereign.example"
	for _, tc := range []struct {
		name     string
		certEnv  string
		setCert  bool
		useOptUD bool
	}{
		{name: "cert_env_unset_opt_universe", setCert: false, useOptUD: true},
		{name: "cert_env_unset_env_universe", setCert: false, useOptUD: false},
		{name: "cert_env_false_opt_universe", setCert: true, certEnv: "false", useOptUD: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("HOME", ".")
			t.Setenv("APPDATA", ".")
			t.Setenv("USERPROFILE", ".")
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
			if tc.setCert {
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", tc.certEnv)
			} else {
				unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
			}

			opts := []option.ClientOption{
				option.WithoutAuthentication(),
				internaloption.WithDefaultEndpointTemplate("https://bigquery.UNIVERSE_DOMAIN/"),
			}
			if tc.useOptUD {
				opts = append(opts, option.WithUniverseDomain(sovereignUniverse))
			} else {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)
			}

			if _, err := ResolveClientCertProvider(opts); err == nil || !strings.Contains(err.Error(), "mTLS") {
				t.Fatalf("ResolveClientCertProvider(sovereign, always mTLS, relative HOME) = %v, want mTLS error", err)
			}

			_, _, _, err := NewClient(context.Background(), nil, opts...)
			if err == nil || !strings.Contains(err.Error(), "mTLS") {
				t.Fatalf("NewClient(sovereign, always mTLS, relative HOME) error = %v, want mTLS error", err)
			}
		})
	}
}

func TestNewClientEmptyAuthOptionsPreserveADCHardening(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestNewClientEmptyAuthOptionsPreserveADCHardening$",
		"BQ_TEST_EMPTY_AUTH_OPTS_ADC_HARDENING_SUBPROCESS",
		nil,
	) {
		return
	}

	pki := newTestPKIWithHosts(t, "oauth2.googleapis.com", "oauth2.mtls.googleapis.com")
	ambientCertCfg := writeWorkloadCertConfigFromPair(t, pki.clientCert)
	const sovereignUniverse = "sovereign.example"

	sovereignUserADCPath := filepath.Join(t.TempDir(), "sovereign_user_adc.json")
	sovereignUserADCJSON := fmt.Sprintf(
		`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":%q}`,
		sovereignUniverse,
	)
	if err := os.WriteFile(sovereignUserADCPath, []byte(sovereignUserADCJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
	if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"sov-sts-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(stsSrv.Close)
	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"accessToken":"sov-iam-tok","expireTime":%q}`, exp)
	}))
	t.Cleanup(iamSrv.Close)

	nestedSovADCPath := filepath.Join(t.TempDir(), "nested_sovereign_imp_adc.json")
	nestedSovADCJSON := fmt.Sprintf(
		`{"type":"impersonated_service_account","service_account_impersonation_url":%q,"source_credentials":{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"universe_domain":%q,"credential_source":{"file":%q}}}`,
		iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
		stsSrv.URL,
		sovereignUniverse,
		filepath.ToSlash(subjectTokenFile),
	)
	if err := os.WriteFile(nestedSovADCPath, []byte(nestedSovADCJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	emptyOpts := []struct {
		name string
		opts []option.ClientOption
	}{
		//nolint:staticcheck // SA1019: testing empty deprecated credential file option.
		{name: "WithCredentialsFile_empty", opts: []option.ClientOption{option.WithCredentialsFile("")}},
		//nolint:staticcheck // SA1019: testing nil deprecated credential JSON option.
		{name: "WithCredentialsJSON_nil", opts: []option.ClientOption{option.WithCredentialsJSON(nil)}},
		{name: "WithAuthCredentialsFile_empty", opts: []option.ClientOption{option.WithAuthCredentialsFile(option.AuthorizedUser, "")}},
		{name: "WithAuthCredentialsJSON_nil", opts: []option.ClientOption{option.WithAuthCredentialsJSON(option.AuthorizedUser, nil)}},
		{name: "WithAuthCredentials_nil", opts: []option.ClientOption{option.WithAuthCredentials(nil)}},
		{name: "WithTokenSource_nil", opts: []option.ClientOption{option.WithTokenSource(nil)}},
		{name: "WithAPIKey_empty", opts: []option.ClientOption{option.WithAPIKey("")}},
		//nolint:staticcheck // SA1019: testing nil deprecated credentials option.
		{name: "WithCredentials_nil", opts: []option.ClientOption{option.WithCredentials(nil)}},
		{name: "WithHTTPClient_nil", opts: []option.ClientOption{option.WithHTTPClient(nil)}},
		{name: "WithHTTPClient_overridden_with_nil", opts: []option.ClientOption{option.WithHTTPClient(&http.Client{}), option.WithHTTPClient(nil)}},
	}

	for _, tc := range emptyOpts {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("predicates", func(t *testing.T) {
				if hasAuthOption(tc.opts) {
					t.Fatalf("hasAuthOption(%s) = true, want false", tc.name)
				}
				if hasCredentialDetectOption(tc.opts) {
					t.Fatalf("hasCredentialDetectOption(%s) = true, want false", tc.name)
				}
			})

			t.Run("sovereign_authorized_user_adc_isolated_from_mtls_oauth2", func(t *testing.T) {
				resetAmbientAuthEnv(t)
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignUserADCPath)
				t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
				t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")

				var oauthHost atomic.Value
				var oauthSawCert atomic.Bool
				var oauthHits atomic.Int32
				oauthSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					oauthHits.Add(1)
					oauthHost.Store(r.Host)
					if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
						oauthSawCert.Store(true)
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"sovereign-adc-user-token","token_type":"Bearer","expires_in":3600}`)
				}))
				oauthSrv.TLS = &tls.Config{
					Certificates: []tls.Certificate{pki.serverCert},
					ClientCAs:    pki.caPool,
					ClientAuth:   tls.RequestClientCert,
					MinVersion:   tls.VersionTLS12,
				}
				oauthSrv.StartTLS()
				t.Cleanup(oauthSrv.Close)

				withTestRootCAAndDialRedirects(t, pki.caPool, map[string]string{
					"oauth2.googleapis.com:443":      oauthSrv.Listener.Addr().String(),
					"oauth2.mtls.googleapis.com:443": oauthSrv.Listener.Addr().String(),
				})

				var gatewayCN atomic.Value
				var gatewayAuth atomic.Value
				gatewaySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
						gatewayCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
					}
					gatewayAuth.Store(r.Header.Get("Authorization"))
					w.WriteHeader(http.StatusOK)
				}))
				gatewaySrv.TLS = &tls.Config{
					Certificates: []tls.Certificate{pki.serverCert},
					ClientCAs:    pki.caPool,
					ClientAuth:   tls.RequireAndVerifyClientCert,
					MinVersion:   tls.VersionTLS12,
				}
				gatewaySrv.StartTLS()
				t.Cleanup(gatewaySrv.Close)

				clientOpts := append([]option.ClientOption{
					option.WithUniverseDomain(sovereignUniverse),
					option.WithEndpoint(gatewaySrv.URL),
					WithTLSConfig(&tls.Config{
						RootCAs:      pki.caPool,
						Certificates: []tls.Certificate{pki.clientCert},
						MinVersion:   tls.VersionTLS12,
					}),
				}, tc.opts...)
				client, endpoint, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					clientOpts...,
				)
				if err != nil {
					t.Fatalf("NewClient(%s) error = %v", tc.name, err)
				}
				defer cleanup()

				resp, reqErr := client.Get(endpoint)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if reqErr != nil {
					t.Fatalf("client.Get(%s) error = %v", tc.name, reqErr)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				if oauthHits.Load() != 1 {
					t.Fatalf("oauth token hits = %d, want 1", oauthHits.Load())
				}
				if gotHost, _ := oauthHost.Load().(string); gotHost != "oauth2.googleapis.com" {
					t.Fatalf("oauth Host = %q, want oauth2.googleapis.com (must not target oauth2.mtls.googleapis.com)", gotHost)
				}
				if oauthSawCert.Load() {
					t.Fatal("sovereign oauth token endpoint unexpectedly received a client certificate")
				}
				if got, _ := gatewayCN.Load().(string); got != pki.clientCN {
					t.Fatalf("gateway CN = %q, want %q", got, pki.clientCN)
				}
				if got, _ := gatewayAuth.Load().(string); got != "Bearer sovereign-adc-user-token" {
					t.Fatalf("gateway Authorization = %q, want Bearer sovereign-adc-user-token", got)
				}
			})

			t.Run("nested_sovereign_impersonation_adc_fails_closed_against_gdu", func(t *testing.T) {
				resetAmbientAuthEnv(t)
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", nestedSovADCPath)

				var gduAPIHits atomic.Int32
				gduAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					gduAPIHits.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(gduAPISrv.Close)

				gduClientOpts := append([]option.ClientOption{option.WithEndpoint(gduAPISrv.URL)}, tc.opts...)
				client, endpoint, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					gduClientOpts...,
				)
				if err != nil {
					t.Fatalf("NewClient(%s) error = %v", tc.name, err)
				}
				defer cleanup()

				resp, reqErr := client.Get(endpoint)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if reqErr == nil {
					t.Fatalf("client.Get(%s) succeeded sending nested sovereign ADC token to GDU, want universe mismatch error", tc.name)
				}
				if gduAPIHits.Load() != 0 {
					t.Fatalf("GDU API server received %d hits, want 0", gduAPIHits.Load())
				}
			})
		})
	}
}

func TestImpersonatedChainOuterUniversePropagatesToInnerSAAndCanonicalizesGDU(t *testing.T) {
	t.Run("outer_sovereign_propagates_to_inner_sa_omitting_universe_without_gdu_2lo", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey() error = %v", err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		if err != nil {
			t.Fatalf("x509.MarshalPKCS8PrivateKey() error = %v", err)
		}
		innerSA, err := json.Marshal(map[string]string{
			"type":           "service_account",
			"project_id":     "test-project",
			"private_key_id": "test-key-id",
			"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
			"client_email":   "source@test-project.iam.gserviceaccount.com",
			"client_id":      "1234567890",
		})
		if err != nil {
			t.Fatal(err)
		}

		var oauth2Hits atomic.Int32
		proxyErr := errors.New("unexpected-gdu-2lo-token-exchange")
		origDefault := http.DefaultTransport
		base, ok := origDefault.(*http.Transport)
		if !ok {
			t.Fatalf("http.DefaultTransport is %T, want *http.Transport", origDefault)
		}
		intercept := base.Clone()
		intercept.Proxy = func(req *http.Request) (*url.URL, error) {
			if strings.Contains(req.URL.Host, "oauth2.googleapis.com") {
				oauth2Hits.Add(1)
				return nil, proxyErr
			}
			return nil, nil
		}
		http.DefaultTransport = intercept
		t.Cleanup(func() {
			intercept.CloseIdleConnections()
			http.DefaultTransport = origDefault
		})

		var iamHits atomic.Int32
		var iamAuth atomic.Value
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iamHits.Add(1)
			iamAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"sov-sa-iam-tok","expireTime":%q}`, exp)
		}))
		t.Cleanup(iamSrv.Close)

		nestedJSON := fmt.Sprintf(
			`{"type":"impersonated_service_account","universe_domain":"sovereign.example","service_account_impersonation_url":%q,"source_credentials":%s}`,
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
			string(innerSA),
		)

		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{
				Scopes:           []string{"https://www.googleapis.com/auth/bigquery"},
				UseSelfSignedJWT: false,
			},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil || ud != "sovereign.example" {
			t.Fatalf("UniverseDomain() = (%q, %v), want (sovereign.example, nil)", ud, err)
		}
		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("creds.Token() error = %v, want self-signed JWT impersonation without GDU 2LO", err)
		}
		if tok.Value != "sov-sa-iam-tok" {
			t.Fatalf("token = %q, want sov-sa-iam-tok", tok.Value)
		}
		if oauth2Hits.Load() != 0 {
			t.Fatalf("GDU oauth2 token endpoint received %d hits, want 0", oauth2Hits.Load())
		}
		if iamHits.Load() != 1 {
			t.Fatalf("IAM endpoint received %d hits, want 1", iamHits.Load())
		}
		gotAuth, _ := iamAuth.Load().(string)
		if !strings.HasPrefix(gotAuth, "Bearer ") || strings.Count(strings.TrimPrefix(gotAuth, "Bearer "), ".") != 2 {
			t.Fatalf("IAM Authorization = %q, want self-signed JWT Bearer token", gotAuth)
		}
	})

	t.Run("direct_credentials_for_universe_outer_upper_gdu_returns_canonical_googleapis_com", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		nestedJSON := `{"type":"impersonated_service_account","universe_domain":"GOOGLEAPIS.COM","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"googleapis.com"}}`

		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			[]byte(nestedJSON), nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("UniverseDomain() error = %v", err)
		}
		if ud != "googleapis.com" {
			t.Fatalf("UniverseDomain() = %q, want canonical %q", ud, "googleapis.com")
		}
	})
}

func TestNewClientDefaultUniverseTokenMTLSClientCert(t *testing.T) {
	const guardEnv = "BQ_TEST_GDU_TOKEN_MTLS_CERT_SUBPROCESS"
	var extraEnv []string
	var forbiddenHits func() []string
	if os.Getenv(guardEnv) == "" {
		var proxyURL string
		proxyURL, forbiddenHits = startFailClosedProxy(t)
		extraEnv = []string{
			"HTTP_PROXY=" + proxyURL,
			"HTTPS_PROXY=" + proxyURL,
			"NO_PROXY=127.0.0.1,localhost,::1",
		}
	}
	if !runIsolatedSubprocessTest(
		t,
		"^TestNewClientDefaultUniverseTokenMTLSClientCert$",
		guardEnv,
		extraEnv,
	) {
		if hits := forbiddenHits(); len(hits) > 0 {
			t.Fatalf("unexpected external network requests via fallback proxy: %v", hits)
		}
		return
	}

	pki := newTestPKIWithHosts(t, "oauth2.googleapis.com", "oauth2.mtls.googleapis.com")
	ambientCertCfg := writeWorkloadCertConfigFromPair(t, pki.clientCert)

	explicitCertFn := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert := pki.clientCert
		return &cert, nil
	}

	gduUserJSON := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)
	gduUserFile := filepath.Join(t.TempDir(), "gdu_user.json")
	if err := os.WriteFile(gduUserFile, gduUserJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	sovUserJSON := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"sovereign.example"}`)
	sovUserFile := filepath.Join(t.TempDir(), "sov_user.json")
	if err := os.WriteFile(sovUserFile, sovUserJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name            string
		certEnv         string
		setCertEnv      bool
		mtlsMode        string
		setAmbientCfg   bool
		setADCFile      string
		extraOpts       []option.ClientOption
		wantTokenHost   string
		wantTokenCertCN string
		wantAPICertCN   string
	}{
		{
			name:            "WithAuthCredentialsJSON_WithClientCertSource_cert_true_always",
			certEnv:         "true",
			setCertEnv:      true,
			mtlsMode:        "always",
			extraOpts:       []option.ClientOption{option.WithAuthCredentialsJSON(option.AuthorizedUser, gduUserJSON), option.WithClientCertSource(explicitCertFn)},
			wantTokenHost:   "oauth2.mtls.googleapis.com",
			wantTokenCertCN: pki.clientCN,
			wantAPICertCN:   pki.clientCN,
		},
		{
			name:            "WithAuthCredentialsFile_WithClientCertSource_auto",
			setCertEnv:      false,
			mtlsMode:        "auto",
			extraOpts:       []option.ClientOption{option.WithAuthCredentialsFile(option.AuthorizedUser, gduUserFile), option.WithClientCertSource(explicitCertFn)},
			wantTokenHost:   "oauth2.mtls.googleapis.com",
			wantTokenCertCN: pki.clientCN,
			wantAPICertCN:   pki.clientCN,
		},
		{
			name:            "WithAuthCredentialsJSON_ambient_cert_true_always",
			certEnv:         "true",
			setCertEnv:      true,
			mtlsMode:        "always",
			setAmbientCfg:   true,
			extraOpts:       []option.ClientOption{option.WithAuthCredentialsJSON(option.AuthorizedUser, gduUserJSON)},
			wantTokenHost:   "oauth2.mtls.googleapis.com",
			wantTokenCertCN: pki.clientCN,
			wantAPICertCN:   pki.clientCN,
		},
		{
			name:            "ADC_WithClientCertSource_cert_true_auto",
			certEnv:         "true",
			setCertEnv:      true,
			mtlsMode:        "auto",
			setADCFile:      gduUserFile,
			extraOpts:       []option.ClientOption{option.WithClientCertSource(explicitCertFn)},
			wantTokenHost:   "oauth2.mtls.googleapis.com",
			wantTokenCertCN: pki.clientCN,
			wantAPICertCN:   pki.clientCN,
		},
		{
			name:       "WithAuthCredentialsJSON_WithClientCertSource_uppercase_GDU_universe",
			certEnv:    "true",
			setCertEnv: true,
			mtlsMode:   "auto",
			extraOpts: []option.ClientOption{
				option.WithUniverseDomain("GOOGLEAPIS.COM"),
				option.WithAuthCredentialsJSON(option.AuthorizedUser, gduUserJSON),
				option.WithClientCertSource(explicitCertFn),
			},
			wantTokenHost:   "oauth2.mtls.googleapis.com",
			wantTokenCertCN: pki.clientCN,
			wantAPICertCN:   pki.clientCN,
		},
		{
			name:          "opt_out_cert_env_false",
			certEnv:       "false",
			setCertEnv:    true,
			mtlsMode:      "auto",
			setAmbientCfg: true,
			extraOpts:     []option.ClientOption{option.WithAuthCredentialsJSON(option.AuthorizedUser, gduUserJSON), option.WithClientCertSource(explicitCertFn)},
			wantTokenHost: "oauth2.googleapis.com",
		},
		{
			name:          "opt_out_WithoutAmbientClientCert",
			certEnv:       "true",
			setCertEnv:    true,
			mtlsMode:      "auto",
			setAmbientCfg: true,
			extraOpts: []option.ClientOption{
				option.WithAuthCredentialsJSON(option.AuthorizedUser, gduUserJSON),
				option.WithClientCertSource(explicitCertFn),
				WithoutAmbientClientCert(),
			},
			wantTokenHost: "oauth2.googleapis.com",
		},
		{
			name:          "gateway_only_WithTLSConfig_cert_isolates_token_transport",
			certEnv:       "true",
			setCertEnv:    true,
			mtlsMode:      "auto",
			setAmbientCfg: true,
			extraOpts: []option.ClientOption{
				option.WithAuthCredentialsJSON(option.AuthorizedUser, gduUserJSON),
				WithTLSConfig(&tls.Config{
					RootCAs:      pki.caPool,
					Certificates: []tls.Certificate{pki.clientCert},
					MinVersion:   tls.VersionTLS12,
				}),
			},
			wantTokenHost: "oauth2.googleapis.com",
			wantAPICertCN: pki.clientCN,
		},
		{
			name:       "sovereign_universe_with_WithClientCertSource_isolates_token_transport",
			certEnv:    "true",
			setCertEnv: true,
			mtlsMode:   "auto",
			extraOpts: []option.ClientOption{
				option.WithUniverseDomain("sovereign.example"),
				option.WithAuthCredentialsJSON(option.AuthorizedUser, sovUserJSON),
				option.WithClientCertSource(explicitCertFn),
			},
			wantTokenHost: "oauth2.googleapis.com",
			wantAPICertCN: pki.clientCN,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			if tc.setCertEnv {
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", tc.certEnv)
			} else {
				unsetEnvForTest(t, "GOOGLE_API_USE_CLIENT_CERTIFICATE")
			}
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsMode)
			if tc.setAmbientCfg {
				t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
			}
			if tc.setADCFile != "" {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", tc.setADCFile)
			}

			var oauthHost atomic.Value
			var oauthCertCN atomic.Value
			var oauthHits atomic.Int32
			oauthSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				oauthHits.Add(1)
				oauthHost.Store(r.Host)
				if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
					oauthCertCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"gdu-mtls-token","token_type":"Bearer","expires_in":3600}`)
			}))
			oauthSrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				ClientCAs:    pki.caPool,
				ClientAuth:   tls.RequestClientCert,
				MinVersion:   tls.VersionTLS12,
			}
			oauthSrv.StartTLS()
			t.Cleanup(oauthSrv.Close)

			withTestRootCAAndDialRedirects(t, pki.caPool, map[string]string{
				"oauth2.googleapis.com:443":      oauthSrv.Listener.Addr().String(),
				"oauth2.mtls.googleapis.com:443": oauthSrv.Listener.Addr().String(),
			})

			var apiCertCN atomic.Value
			var apiAuth atomic.Value
			apiSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
					apiCertCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
				}
				apiAuth.Store(r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusOK)
			}))
			apiSrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				ClientCAs:    pki.caPool,
				ClientAuth:   tls.RequestClientCert,
				MinVersion:   tls.VersionTLS12,
			}
			apiSrv.StartTLS()
			t.Cleanup(apiSrv.Close)

			opts := append([]option.ClientOption{option.WithEndpoint(apiSrv.URL)}, tc.extraOpts...)
			client, endpoint, cleanup, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				opts...,
			)
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer cleanup()

			resp, err := client.Get(endpoint)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err != nil {
				t.Fatalf("client.Get() error = %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if oauthHits.Load() != 1 {
				t.Fatalf("oauth token hits = %d, want 1", oauthHits.Load())
			}
			if gotHost, _ := oauthHost.Load().(string); gotHost != tc.wantTokenHost {
				t.Fatalf("oauth token host = %q, want %q", gotHost, tc.wantTokenHost)
			}
			gotTokenCN, _ := oauthCertCN.Load().(string)
			if gotTokenCN != tc.wantTokenCertCN {
				t.Fatalf("oauth token peer client CN = %q, want %q", gotTokenCN, tc.wantTokenCertCN)
			}
			gotAPICN, _ := apiCertCN.Load().(string)
			if gotAPICN != tc.wantAPICertCN {
				t.Fatalf("API peer client CN = %q, want %q", gotAPICN, tc.wantAPICertCN)
			}
			if gotAuth, _ := apiAuth.Load().(string); gotAuth != "Bearer gdu-mtls-token" {
				t.Fatalf("API Authorization = %q, want Bearer gdu-mtls-token", gotAuth)
			}
		})
	}

	t.Run("sovereign_adc_lazy_load_strips_explicit_token_cert_and_mtls_url", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovUserFile)

		var oauthHost atomic.Value
		var oauthSawCert atomic.Bool
		oauthSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			oauthHost.Store(r.Host)
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				oauthSawCert.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"sov-adc-token","token_type":"Bearer","expires_in":3600}`)
		}))
		oauthSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequestClientCert,
			MinVersion:   tls.VersionTLS12,
		}
		oauthSrv.StartTLS()
		t.Cleanup(oauthSrv.Close)

		withTestRootCAAndDialRedirects(t, pki.caPool, map[string]string{
			"oauth2.googleapis.com:443":      oauthSrv.Listener.Addr().String(),
			"oauth2.mtls.googleapis.com:443": oauthSrv.Listener.Addr().String(),
		})

		creds, cleanup, err := credentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			nil, nil, "", false, explicitCertFn,
		)
		if err != nil {
			t.Fatalf("credentialsForUniverse() error = %v", err)
		}
		defer cleanup()

		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("creds.Token() error = %v", err)
		}
		if tok.Value != "sov-adc-token" {
			t.Fatalf("token = %q, want sov-adc-token", tok.Value)
		}
		if gotHost, _ := oauthHost.Load().(string); gotHost != "oauth2.googleapis.com" {
			t.Fatalf("sovereign ADC token host = %q, want oauth2.googleapis.com", gotHost)
		}
		if oauthSawCert.Load() {
			t.Fatal("sovereign ADC token request unexpectedly sent explicit client certificate")
		}
	})
}

type testStaticTokenProvider struct {
	token string
}

func (p testStaticTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{Value: p.token, Type: "Bearer"}, nil
}

func TestNewClientLegacyAuthLibDisabledNeverFallsBackToAmbientADC(t *testing.T) {
	const guardEnv = "BQ_TEST_LEGACY_AUTH_LIB_DISABLED_SUBPROCESS"
	var extraEnv []string
	var forbiddenHits func() []string
	if os.Getenv(guardEnv) == "" {
		var proxyURL string
		proxyURL, forbiddenHits = startFailClosedProxy(t)
		extraEnv = []string{
			"HTTP_PROXY=" + proxyURL,
			"HTTPS_PROXY=" + proxyURL,
			"NO_PROXY=127.0.0.1,localhost,::1",
		}
	}
	if !runIsolatedSubprocessTest(
		t,
		"^TestNewClientLegacyAuthLibDisabledNeverFallsBackToAmbientADC$",
		guardEnv,
		extraEnv,
	) {
		if hits := forbiddenHits(); len(hits) > 0 {
			t.Fatalf("unexpected external network requests via fallback proxy: %v", hits)
		}
		return
	}

	subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
	if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	var ambientHits atomic.Int32
	ambientTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ambientHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"ambient-account-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(ambientTokenSrv.Close)

	var explicitHits atomic.Int32
	explicitTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		explicitHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"explicit-account-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(explicitTokenSrv.Close)

	var apiHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(apiSrv.Close)

	ambientADCJSON := []byte(fmt.Sprintf(
		`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ambient/providers/p","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
		ambientTokenSrv.URL, filepath.ToSlash(subjectTokenFile),
	))
	ambientADCFile := filepath.Join(t.TempDir(), "ambient_adc.json")
	if err := os.WriteFile(ambientADCFile, ambientADCJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	explicitJSON := []byte(fmt.Sprintf(
		`{"type":"external_account","audience":"//iam.googleapis.com/projects/2/locations/global/workloadIdentityPools/explicit/providers/p","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
		explicitTokenSrv.URL, filepath.ToSlash(subjectTokenFile),
	))
	explicitFile := filepath.Join(t.TempDir(), "explicit_creds.json")
	if err := os.WriteFile(explicitFile, explicitJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	staticAuthCreds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: testStaticTokenProvider{token: "explicit-static-token"},
	})

	cases := []struct {
		name      string
		envVal    string
		authOpts  []option.ClientOption
		wantError bool
	}{
		{
			name:      "WithAuthCredentialsJSON_true",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithAuthCredentialsJSON(option.ExternalAccount, explicitJSON)},
			wantError: true,
		},
		{
			name:      "WithAuthCredentialsFile_true",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithAuthCredentialsFile(option.ExternalAccount, explicitFile)},
			wantError: true,
		},
		{
			name:   "WithCredentialsJSON_true",
			envVal: "true",
			//nolint:staticcheck // SA1019: testing deprecated option under legacy auth lib disable env.
			authOpts:  []option.ClientOption{option.WithCredentialsJSON(explicitJSON)},
			wantError: true,
		},
		{
			name:   "WithCredentialsFile_1",
			envVal: "1",
			//nolint:staticcheck // SA1019: testing deprecated option under legacy auth lib disable env.
			authOpts:  []option.ClientOption{option.WithCredentialsFile(explicitFile)},
			wantError: true,
		},
		{
			name:      "WithAuthCredentials_true",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithAuthCredentials(staticAuthCreds)},
			wantError: true,
		},
		{
			name:      "default_ADC_true",
			envVal:    "true",
			authOpts:  nil,
			wantError: true,
		},
		{
			name:      "WithHTTPClient_nil_true",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithHTTPClient(nil)},
			wantError: true,
		},
		{
			name:      "WithHTTPClient_overridden_with_nil_true",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithHTTPClient(&http.Client{}), option.WithHTTPClient(nil)},
			wantError: true,
		},
		{
			name:      "WithoutAuthentication_allowed",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithoutAuthentication()},
			wantError: false,
		},
		{
			name:      "WithAPIKey_allowed",
			envVal:    "true",
			authOpts:  []option.ClientOption{option.WithAPIKey("test-api-key")},
			wantError: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetAmbientAuthEnv(t)
			ambientHits.Store(0)
			explicitHits.Store(0)
			apiHits.Store(0)
			t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB", tc.envVal)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", ambientADCFile)

			opts := append([]option.ClientOption{option.WithEndpoint(apiSrv.URL)}, tc.authOpts...)
			client, endpoint, cleanup, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				opts...,
			)
			if tc.wantError {
				if err == nil {
					if cleanup != nil {
						cleanup()
					}
					t.Fatal("NewClient() succeeded under GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB, want fail-closed error")
				}
				if !strings.Contains(err.Error(), "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB") {
					t.Fatalf("NewClient() error = %v, want error naming GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB", err)
				}
				if ambientHits.Load() != 0 {
					t.Fatalf("ambient ADC token endpoint hits = %d, want 0", ambientHits.Load())
				}
				if apiHits.Load() != 0 {
					t.Fatalf("API endpoint hits = %d, want 0", apiHits.Load())
				}
				return
			}
			if err != nil {
				t.Fatalf("NewClient() unexpected error = %v", err)
			}
			defer cleanup()
			resp, reqErr := client.Get(endpoint)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if reqErr != nil {
				t.Fatalf("client.Get() error = %v", reqErr)
			}
			if ambientHits.Load() != 0 {
				t.Fatalf("ambient ADC token endpoint hits = %d, want 0", ambientHits.Load())
			}
		})
	}
}

func TestRelativeHomeCertificateConfigErrorNamesRemediationEnvVars(t *testing.T) {
	t.Run("forced_client_cert_names_home_cert_config_and_disable_env", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("HOME", ".")
		t.Setenv("APPDATA", ".")
		t.Setenv("USERPROFILE", ".")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")

		_, err := ResolveClientCertProvider(nil)
		if err == nil {
			t.Fatal("ResolveClientCertProvider() = nil, want error for relative HOME")
		}
		for _, want := range []string{
			"relative well-known certificate config",
			"HOME",
			"GOOGLE_API_CERTIFICATE_CONFIG",
			"GOOGLE_API_USE_CLIENT_CERTIFICATE=false",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), want)
			}
		}
	})

	t.Run("external_account_default_cert_config_names_home_and_cert_config", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("HOME", ".")
		t.Setenv("APPDATA", ".")
		t.Setenv("USERPROFILE", ".")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", "")

		extJSON := []byte(`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"use_default_certificate_config":true}}}`)
		creds, cleanup, err := CredentialsWithPolicy(credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}}, extJSON, nil)
		if err != nil {
			t.Fatalf("CredentialsWithPolicy() error = %v", err)
		}
		defer cleanup()

		_, err = creds.Token(context.Background())
		if err == nil {
			t.Fatal("creds.Token() = nil, want error for relative HOME")
		}
		for _, want := range []string{
			"relative well-known certificate config",
			"HOME",
			"GOOGLE_API_CERTIFICATE_CONFIG",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), want)
			}
		}
	})
}

func TestNewClientLegacyGoogleCredentialsImpersonateAndTrailingNilAuthCreds(t *testing.T) {
	t.Run("hasAuthOption_detects_WithCredentials_InternalCredentials_and_ImpersonateCredentials", func(t *testing.T) {
		gCreds := &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "legacy-tok"}),
		}
		if !hasAuthOption([]option.ClientOption{option.WithCredentials(gCreds)}) {
			t.Fatal("hasAuthOption(WithCredentials(non-nil)) = false, want true")
		}
		if !hasAuthOption([]option.ClientOption{internaloption.WithCredentials(gCreds)}) {
			t.Fatal("hasAuthOption(internaloption.WithCredentials(non-nil)) = false, want true")
		}
		//nolint:staticcheck // SA1019: testing deprecated option.ImpersonateCredentials handling.
		if !hasAuthOption([]option.ClientOption{option.ImpersonateCredentials("target@example.iam.gserviceaccount.com")}) {
			t.Fatal("hasAuthOption(ImpersonateCredentials) = false, want true")
		}
		if hasAuthOption([]option.ClientOption{internaloption.WithCredentials(nil)}) {
			t.Fatal("hasAuthOption(internaloption.WithCredentials(nil)) = true, want false")
		}
	})

	t.Run("ImpersonateCredentials_fails_closed_without_sending_base_token", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
		if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
			t.Fatal(err)
		}
		var ambientHits atomic.Int32
		ambientTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			ambientHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"unimpersonated-base-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(ambientTokenSrv.Close)

		var apiHits atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		ambientADCFile := filepath.Join(t.TempDir(), "ambient_adc.json")
		ambientADCJSON := fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			ambientTokenSrv.URL, filepath.ToSlash(subjectTokenFile),
		)
		if err := os.WriteFile(ambientADCFile, []byte(ambientADCJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", ambientADCFile)

		//nolint:staticcheck // SA1019: testing deprecated option.ImpersonateCredentials fail-closed rejection.
		impersonateOpt := option.ImpersonateCredentials("target@example.iam.gserviceaccount.com")
		for _, tc := range []struct {
			name       string
			enableEnv  string
			disableEnv string
			extra      []option.ClientOption
		}{
			{name: "default"},
			{name: "EnableNewAuthLibrary_option", extra: []option.ClientOption{internaloption.EnableNewAuthLibrary()}},
			{name: "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB_true", enableEnv: "true"},
			{name: "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB_true", disableEnv: "true"},
			{name: "WithHTTPClient", extra: []option.ClientOption{option.WithHTTPClient(&http.Client{})}},
			{
				name: "WithHTTPClient_and_SkipDialSettingsValidation",
				extra: []option.ClientOption{
					option.WithHTTPClient(&http.Client{}),
					option.WithScopes("https://www.googleapis.com/auth/bigquery"),
					internaloption.SkipDialSettingsValidation(),
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", tc.enableEnv)
				t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB", tc.disableEnv)
				opts := append([]option.ClientOption{
					impersonateOpt,
					option.WithEndpoint(apiSrv.URL),
					WithoutAmbientClientCert(),
				}, tc.extra...)
				_, _, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					opts...,
				)
				if cleanup != nil {
					cleanup()
				}
				if err == nil {
					t.Fatal("NewClient(ImpersonateCredentials) succeeded, want fail-closed error")
				}
				if !strings.Contains(err.Error(), "googlehttp: option.ImpersonateCredentials is not supported") {
					t.Fatalf("NewClient(ImpersonateCredentials) error = %v, want googlehttp ImpersonateCredentials rejection", err)
				}
			})
		}
		if ambientHits.Load() != 0 {
			t.Fatalf("ambient ADC token hits = %d, want 0", ambientHits.Load())
		}
		if apiHits.Load() != 0 {
			t.Fatalf("API hits = %d, want 0", apiHits.Load())
		}
	})

	t.Run("WithCredentials_and_internaloption_WithCredentials_legacy_universe_mismatch_fails_closed", func(t *testing.T) {
		directions := []struct {
			name           string
			credUniverse   string
			clientUniverse string
		}{
			{
				name:           "gdu_creds_to_sovereign_client",
				credUniverse:   "googleapis.com",
				clientUniverse: "sovereign.example",
			},
			{
				name:           "sovereign_creds_to_gdu_client",
				credUniverse:   "sovereign.example",
				clientUniverse: "",
			},
		}
		for _, dir := range directions {
			for _, disableNewAuth := range []string{"", "true"} {
				for _, tc := range []struct {
					name string
					opt  func(*google.Credentials) option.ClientOption
				}{
					{name: "option.WithCredentials", opt: option.WithCredentials},
					{name: "internaloption.WithCredentials", opt: internaloption.WithCredentials},
				} {
					subName := dir.name + "_" + tc.name + "_disableNewAuth=" + disableNewAuth
					t.Run(subName, func(t *testing.T) {
						resetAmbientAuthEnv(t)
						if disableNewAuth != "" {
							t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB", disableNewAuth)
						}
						var apiHits atomic.Int32
						apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							apiHits.Add(1)
							w.WriteHeader(http.StatusOK)
						}))
						t.Cleanup(apiSrv.Close)

						legacyCreds := &google.Credentials{
							TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "mismatched-secret-token"}),
							UniverseDomainProvider: func() (string, error) {
								return dir.credUniverse, nil
							},
						}
						opts := []option.ClientOption{
							tc.opt(legacyCreds),
							option.WithEndpoint(apiSrv.URL),
							WithoutAmbientClientCert(),
						}
						if dir.clientUniverse != "" {
							opts = append(opts, option.WithUniverseDomain(dir.clientUniverse))
						}
						client, endpoint, cleanup, err := NewClient(
							context.Background(),
							[]string{"https://www.googleapis.com/auth/bigquery"},
							opts...,
						)
						if err != nil {
							t.Fatalf("NewClient() unexpected error = %v", err)
						}
						defer cleanup()

						resp, reqErr := client.Get(endpoint)
						if resp != nil {
							_ = resp.Body.Close()
						}
						if reqErr == nil {
							t.Fatalf("client.Get() succeeded with mismatched universes (cred=%q client=%q), want universe mismatch error", dir.credUniverse, dir.clientUniverse)
						}
						if !strings.Contains(reqErr.Error(), "does not match the universe domain found in the credentials") {
							t.Fatalf("client.Get() error = %v, want canonical universe domain mismatch phrasing", reqErr)
						}
						if apiHits.Load() != 0 {
							t.Fatalf("API server received %d hits, want 0", apiHits.Load())
						}
					})
				}
			}
		}
	})

	t.Run("WithCredentials_and_internaloption_WithCredentials_uppercase_GDU_universe_canonicalized", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		var gotAuth atomic.Value
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		for _, tc := range []struct {
			name    string
			opt     func(*google.Credentials) option.ClientOption
			newAuth bool
		}{
			{
				name:    "option.WithCredentials_new_auth",
				opt:     option.WithCredentials,
				newAuth: true,
			},
			{
				name:    "option.WithCredentials_legacy",
				opt:     option.WithCredentials,
				newAuth: false,
			},
			{
				name:    "internaloption.WithCredentials_new_auth",
				opt:     internaloption.WithCredentials,
				newAuth: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gotAuth.Store("")
				gCreds := &google.Credentials{
					TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "upper-gdu-legacy-tok"}),
					UniverseDomainProvider: func() (string, error) {
						return "GOOGLEAPIS.COM", nil
					},
				}
				opts := []option.ClientOption{
					option.WithUniverseDomain("GOOGLEAPIS.COM"),
					option.WithEndpoint(apiSrv.URL),
					tc.opt(gCreds),
					WithoutAmbientClientCert(),
				}
				if tc.newAuth {
					opts = append(opts, internaloption.EnableNewAuthLibrary())
				}
				client, endpoint, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					opts...,
				)
				if err != nil {
					t.Fatalf("NewClient() error = %v", err)
				}
				defer cleanup()

				resp, err := client.Get(endpoint)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err != nil {
					t.Fatalf("client.Get() error = %v, want uppercase GOOGLEAPIS.COM legacy credentials to succeed", err)
				}
				if got, _ := gotAuth.Load().(string); got != "Bearer upper-gdu-legacy-tok" {
					t.Fatalf("Authorization = %q, want Bearer upper-gdu-legacy-tok", got)
				}
			})
		}
	})

	t.Run("trailing_WithAuthCredentials_nil_does_not_clobber_explicit_raw_credentials_or_ADC", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
		if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
			t.Fatal(err)
		}

		var ambientHits atomic.Int32
		ambientTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			ambientHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"ambient-adc-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(ambientTokenSrv.Close)

		var explicitHits atomic.Int32
		explicitTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			explicitHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"explicit-raw-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(explicitTokenSrv.Close)

		var gotAuth atomic.Value
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		ambientADCFile := filepath.Join(t.TempDir(), "ambient_adc.json")
		ambientADCJSON := fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ambient/providers/p","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			ambientTokenSrv.URL, filepath.ToSlash(subjectTokenFile),
		)
		if err := os.WriteFile(ambientADCFile, []byte(ambientADCJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", ambientADCFile)

		explicitJSON := []byte(fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/2/locations/global/workloadIdentityPools/explicit/providers/p","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			explicitTokenSrv.URL, filepath.ToSlash(subjectTokenFile),
		))

		// Explicit raw credentials + trailing WithAuthCredentials(nil) must use explicit creds, never ambient ADC.
		client, endpoint, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithAuthCredentialsJSON(option.ExternalAccount, explicitJSON),
			option.WithAuthCredentials(nil),
			option.WithEndpoint(apiSrv.URL),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient(raw JSON + trailing nil WithAuthCredentials) error = %v", err)
		}
		defer cleanup()

		resp, err := client.Get(endpoint)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatalf("client.Get() error = %v", err)
		}
		if got, _ := gotAuth.Load().(string); got != "Bearer explicit-raw-token" {
			t.Fatalf("Authorization = %q, want Bearer explicit-raw-token", got)
		}
		if explicitHits.Load() != 1 {
			t.Fatalf("explicit token endpoint hits = %d, want 1", explicitHits.Load())
		}
		if ambientHits.Load() != 0 {
			t.Fatalf("ambient ADC token endpoint hits = %d, want 0", ambientHits.Load())
		}

		// Default ADC + trailing WithAuthCredentials(nil) must still authenticate via hardened ADC.
		gotAuth.Store("")
		adcClient, adcEndpoint, adcCleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithEndpoint(apiSrv.URL),
			option.WithAuthCredentials(nil),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient(ADC + trailing nil WithAuthCredentials) error = %v", err)
		}
		defer adcCleanup()

		resp2, err := adcClient.Get(adcEndpoint)
		if resp2 != nil {
			_ = resp2.Body.Close()
		}
		if err != nil {
			t.Fatalf("adcClient.Get() error = %v", err)
		}
		if got, _ := gotAuth.Load().(string); got != "Bearer ambient-adc-token" {
			t.Fatalf("ADC Authorization = %q, want Bearer ambient-adc-token", got)
		}
		if ambientHits.Load() != 1 {
			t.Fatalf("ambient ADC token endpoint hits = %d, want 1", ambientHits.Load())
		}
	})
}

type withCredentialsJSON struct {
	*internaloption.EmbeddableAdapter
}

type withEndpoint struct {
	*internaloption.EmbeddableAdapter
}

type withUniverseDomain struct {
	*internaloption.EmbeddableAdapter
}

func TestNilHTTPClientSkipValidationTokenSourceAndOptionInspectionHardening(t *testing.T) {
	t.Run("WithHTTPClient_nil_enforces_hardening_impersonation_timeout_and_allows_WithTLSConfig", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		oversizedFile := filepath.Join(t.TempDir(), "oversized_adc.json")
		oversizedBody := make([]byte, maxCredentialsFileBytes+1)
		for i := range oversizedBody {
			oversizedBody[i] = ' '
		}
		if err := os.WriteFile(oversizedFile, oversizedBody, 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			opts []option.ClientOption
		}{
			{
				name: "nil_only",
				opts: []option.ClientOption{option.WithHTTPClient(nil)},
			},
			{
				name: "custom_then_nil",
				opts: []option.ClientOption{option.WithHTTPClient(&http.Client{}), option.WithHTTPClient(nil)},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// Oversized GOOGLE_APPLICATION_CREDENTIALS must fail closed on both NewClient and NewImpersonationClient.
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", oversizedFile)

				redirectTargetHits := atomic.Int32{}
				redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					redirectTargetHits.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(redirectTarget.Close)

				redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
				}))
				t.Cleanup(redirectSrv.Close)

				adcClientOpts := append([]option.ClientOption{
					option.WithEndpoint(redirectSrv.URL),
					WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
					WithoutAmbientClientCert(),
				}, tc.opts...)
				_, _, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					adcClientOpts...,
				)
				if cleanup != nil {
					cleanup()
				}
				if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
					t.Fatalf("NewClient(%s) error = %v, want oversized credentials error", tc.name, err)
				}

				_, _, impErrCleanup, impErr := NewImpersonationClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					adcClientOpts...,
				)
				if impErrCleanup != nil {
					impErrCleanup()
				}
				if impErr == nil || !strings.Contains(impErr.Error(), "exceeds maximum size") {
					t.Fatalf("NewImpersonationClient(%s) error = %v, want oversized credentials error", tc.name, impErr)
				}

				// With WithoutAuthentication, verify redirect refusal, ImpersonationClientTimeout, and WithTLSConfig compatibility.
				noAuthOpts := append([]option.ClientOption{
					option.WithoutAuthentication(),
					option.WithEndpoint(redirectSrv.URL),
					WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
					WithoutAmbientClientCert(),
				}, tc.opts...)
				noAuthClient, noAuthEndpoint, noAuthCleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					noAuthOpts...,
				)
				if err != nil {
					t.Fatalf("NewClient(%s, WithoutAuthentication) error = %v", tc.name, err)
				}
				defer noAuthCleanup()

				impClient, _, impCleanup, err := NewImpersonationClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					noAuthOpts...,
				)
				if err != nil {
					t.Fatalf("NewImpersonationClient(%s, WithoutAuthentication) error = %v", tc.name, err)
				}
				defer impCleanup()
				if impClient.Timeout != ImpersonationClientTimeout {
					t.Fatalf("NewImpersonationClient(%s) Timeout = %v, want %v", tc.name, impClient.Timeout, ImpersonationClientTimeout)
				}

				redirResp, err := noAuthClient.Get(noAuthEndpoint)
				if err != nil {
					t.Fatalf("noAuthClient.Get(%s) error = %v", tc.name, err)
				}
				_ = redirResp.Body.Close()
				if redirResp.StatusCode != http.StatusFound {
					t.Fatalf("redirect status = %d, want 302 (must refuse redirects)", redirResp.StatusCode)
				}
				if redirectTargetHits.Load() != 0 {
					t.Fatalf("redirect target hits = %d, want 0", redirectTargetHits.Load())
				}
			})
		}

		// Non-nil WithHTTPClient combined with WithTLSConfig must still fail closed.
		_, _, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithHTTPClient(&http.Client{}),
			WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
		)
		if cleanup != nil {
			cleanup()
		}
		if err == nil || !strings.Contains(err.Error(), "WithTLSConfig cannot be combined with option.WithHTTPClient") {
			t.Fatalf("NewClient(non-nil WithHTTPClient + WithTLSConfig) error = %v, want incompatibility error", err)
		}
	})

	t.Run("SkipDialSettingsValidation_multiple_raw_credentials_fails_closed", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
		if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
			t.Fatal(err)
		}
		var tokenHits atomic.Int32
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"bypass-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(tokenSrv.Close)

		validJSON := fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			tokenSrv.URL, filepath.ToSlash(subjectTokenFile),
		)
		// Pad valid JSON past maxCredentialsFileBytes so an unbounded os.ReadFile bypass would succeed.
		oversizedValid := append([]byte(validJSON), bytes.Repeat([]byte(" "), maxCredentialsFileBytes+1024)...)
		oversizedFile := filepath.Join(t.TempDir(), "oversized_valid_external_account.json")
		if err := os.WriteFile(oversizedFile, oversizedValid, 0o600); err != nil {
			t.Fatal(err)
		}

		var apiHits atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		cases := []struct {
			name string
			opts []option.ClientOption
		}{
			{
				name: "AuthCredentialsFile_and_CredentialsJSON",
				opts: []option.ClientOption{
					internaloption.SkipDialSettingsValidation(),
					option.WithAuthCredentialsFile(option.ExternalAccount, oversizedFile),
					//nolint:staticcheck // SA1019: testing conflicting raw credential options with SkipDialSettingsValidation.
					option.WithCredentialsJSON([]byte(validJSON)),
					option.WithEndpoint(apiSrv.URL),
					WithoutAmbientClientCert(),
				},
			},
			{
				name: "CredentialsFile_and_AuthCredentialsJSON",
				opts: []option.ClientOption{
					internaloption.SkipDialSettingsValidation(),
					//nolint:staticcheck // SA1019: testing conflicting raw credential options with SkipDialSettingsValidation.
					option.WithCredentialsFile(oversizedFile),
					option.WithAuthCredentialsJSON(option.ExternalAccount, []byte(validJSON)),
					option.WithEndpoint(apiSrv.URL),
					WithoutAmbientClientCert(),
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					tc.opts...,
				)
				if cleanup != nil {
					cleanup()
				}
				if err == nil {
					t.Fatal("NewClient(SkipDialSettingsValidation + multiple raw creds) succeeded, want fail-closed error")
				}
				if !strings.Contains(err.Error(), "multiple raw credential options") {
					t.Fatalf("NewClient() error = %v, want multiple raw credential options error", err)
				}
				if tokenHits.Load() != 0 {
					t.Fatalf("token hits = %d, want 0", tokenHits.Load())
				}
				if apiHits.Load() != 0 {
					t.Fatalf("API hits = %d, want 0", apiHits.Load())
				}
			})
		}
	})

	t.Run("WithTokenSource_combined_with_raw_credentials_fails_closed", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		oversizedFile := filepath.Join(t.TempDir(), "oversized_1_5mib.json")
		oversizedData := make([]byte, (3*maxCredentialsFileBytes)/2)
		for i := range oversizedData {
			oversizedData[i] = ' '
		}
		if err := os.WriteFile(oversizedFile, oversizedData, 0o600); err != nil {
			t.Fatal(err)
		}

		var apiHits atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "static-ts-token"})
		combos := []struct {
			name string
			opt  option.ClientOption
		}{
			//nolint:staticcheck // SA1019: testing WithTokenSource + deprecated WithCredentialsFile rejection.
			{name: "WithCredentialsFile", opt: option.WithCredentialsFile(oversizedFile)},
			{name: "WithAuthCredentialsFile", opt: option.WithAuthCredentialsFile(option.ExternalAccount, oversizedFile)},
			//nolint:staticcheck // SA1019: testing WithTokenSource + deprecated WithCredentialsJSON rejection.
			{name: "WithCredentialsJSON", opt: option.WithCredentialsJSON([]byte(`{"type":"authorized_user"}`))},
			{name: "WithAuthCredentialsJSON", opt: option.WithAuthCredentialsJSON(option.AuthorizedUser, []byte(`{"type":"authorized_user"}`))},
		}

		for _, tc := range combos {
			t.Run(tc.name, func(t *testing.T) {
				_, _, cleanup, err := NewClient(
					context.Background(),
					[]string{"https://www.googleapis.com/auth/bigquery"},
					option.WithTokenSource(ts),
					tc.opt,
					option.WithEndpoint(apiSrv.URL),
					WithoutAmbientClientCert(),
				)
				if cleanup != nil {
					cleanup()
				}
				if err == nil {
					t.Fatalf("NewClient(WithTokenSource + %s) succeeded, want fail-closed error", tc.name)
				}
				if !strings.Contains(err.Error(), "WithTokenSource") {
					t.Fatalf("NewClient(WithTokenSource + %s) error = %v, want WithTokenSource conflict error", tc.name, err)
				}
				if apiHits.Load() != 0 {
					t.Fatalf("API hits = %d, want 0", apiHits.Load())
				}
			})
		}
	})

	t.Run("foreign_option_type_names_do_not_spoof_api_option_inspection", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		if isCredentialDetectOption(withCredentialsJSON{EmbeddableAdapter: &internaloption.EmbeddableAdapter{}}) {
			t.Fatal("isCredentialDetectOption(foreign withCredentialsJSON) = true, want false")
		}

		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
		base := &http.Transport{}
		defer base.CloseIdleConnections()
		_, err := configureAPICertificateSource(base, []option.ClientOption{
			option.WithUniverseDomain("sovereign.example"),
			withEndpoint{EmbeddableAdapter: &internaloption.EmbeddableAdapter{}},
			withUniverseDomain{EmbeddableAdapter: &internaloption.EmbeddableAdapter{}},
		})
		if err == nil || !strings.Contains(err.Error(), "mTLS is not supported for universe domain") {
			t.Fatalf("configureAPICertificateSource(foreign withEndpoint/withUniverseDomain) error = %v, want non-GDU mTLS rejection", err)
		}
	})
}

func TestCredentialsForUniverseMTLSNeverAndCustomTokenURL(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestCredentialsForUniverseMTLSNeverAndCustomTokenURL$",
		"BQ_TEST_MTLS_NEVER_AND_CUSTOM_TOKEN_URL_SUBPROCESS",
		nil,
	) {
		return
	}

	pki := newTestPKIWithHosts(t, "oauth2.googleapis.com", "oauth2.mtls.googleapis.com")
	ambientCertCfg := writeWorkloadCertConfigFromPair(t, pki.clientCert)

	userADC := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)

	for _, envName := range []string{"GOOGLE_API_USE_MTLS_ENDPOINT", "GOOGLE_API_USE_MTLS"} {
		t.Run(envName+"_never_skips_cert_and_mtls_token_url", func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "")
			t.Setenv("GOOGLE_API_USE_MTLS", "")
			t.Setenv(envName, "never")
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")

			var gotHost atomic.Value
			var sawCert atomic.Bool
			var hits atomic.Int32
			oauthSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				gotHost.Store(r.Host)
				if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
					sawCert.Store(true)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"never-mtls-tok","token_type":"Bearer","expires_in":3600}`)
			}))
			oauthSrv.TLS = &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				ClientCAs:    pki.caPool,
				ClientAuth:   tls.RequestClientCert,
				MinVersion:   tls.VersionTLS12,
			}
			oauthSrv.StartTLS()
			t.Cleanup(oauthSrv.Close)

			withTestRootCAAndDialRedirects(t, pki.caPool, map[string]string{
				"oauth2.googleapis.com:443":      oauthSrv.Listener.Addr().String(),
				"oauth2.mtls.googleapis.com:443": oauthSrv.Listener.Addr().String(),
			})

			explicitCert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &pki.clientCert, nil
			}
			for _, tc := range []struct {
				name         string
				explicitCert option.ClientCertSource
			}{
				{name: "ambient_cert", explicitCert: nil},
				{name: "explicit_cert", explicitCert: explicitCert},
			} {
				t.Run(tc.name, func(t *testing.T) {
					hits.Store(0)
					sawCert.Store(false)
					gotHost.Store("")

					creds, cleanup, err := credentialsForUniverse(
						credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
						userADC, nil, "",
						true, tc.explicitCert,
					)
					if err != nil {
						t.Fatalf("credentialsForUniverse(%s) error = %v", tc.name, err)
					}
					defer cleanup()

					tok, err := creds.Token(context.Background())
					if err != nil {
						t.Fatalf("Token(%s) error = %v", tc.name, err)
					}
					if tok.Value != "never-mtls-tok" {
						t.Fatalf("token = %q, want never-mtls-tok", tok.Value)
					}
					if hits.Load() != 1 {
						t.Fatalf("oauth hits = %d, want 1", hits.Load())
					}
					if h, _ := gotHost.Load().(string); h != "oauth2.googleapis.com" {
						t.Fatalf("oauth Host = %q, want oauth2.googleapis.com", h)
					}
					if sawCert.Load() {
						t.Fatalf("oauth token endpoint unexpectedly received a client certificate under %s=never", envName)
					}
				})
			}

			// Ambient cert on sovereign universe must still fail closed even when mTLS endpoint mode is never.
			_, cleanup, err := credentialsForUniverse(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				userADC, nil, "sovereign.example",
				true, nil,
			)
			if cleanup != nil {
				cleanup()
			}
			if err == nil || !strings.Contains(err.Error(), "mTLS client certificate is not supported for universe domain") {
				t.Fatalf("sovereign ambient cert under %s=never error = %v, want non-GDU rejection", envName, err)
			}

			// Lazy sovereign ADC file with forced ambient cert under never must also fail closed before connecting.
			sovereignADCPath := filepath.Join(t.TempDir(), "sovereign_lazy_adc.json")
			sovereignADC := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"sovereign.example"}`)
			if err := os.WriteFile(sovereignADCPath, sovereignADC, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignADCPath)
			hits.Store(0)
			lazyCreds, lazyCleanup, err := Credentials(
				credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
				nil,
			)
			if err != nil {
				t.Fatalf("Credentials(lazy sovereign under %s=never) unexpected init error = %v", envName, err)
			}
			defer lazyCleanup()
			if _, err := lazyCreds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "mTLS client certificate is not supported for universe domain") {
				t.Fatalf("lazyCreds.Token(sovereign under %s=never) error = %v, want non-GDU rejection", envName, err)
			}
			if got := hits.Load(); got != 0 {
				t.Fatalf("lazy sovereign ADC under %s=never dialed oauth endpoint %d times, want 0", envName, got)
			}
		})
	}

	t.Run("custom_detect_TokenURL_preserved_under_mtls_auto", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", ambientCertCfg)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")

		var customHits atomic.Int32
		customTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			customHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"custom-token-url-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(customTokenSrv.Close)

		explicitCert := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &pki.clientCert, nil
		}
		for _, tc := range []struct {
			name         string
			explicitCert option.ClientCertSource
		}{
			{name: "ambient_cert", explicitCert: nil},
			{name: "explicit_cert", explicitCert: explicitCert},
		} {
			t.Run(tc.name, func(t *testing.T) {
				customHits.Store(0)
				creds, cleanup, err := credentialsForUniverse(
					credentials.DetectOptions{
						Scopes:   []string{"https://www.googleapis.com/auth/bigquery"},
						TokenURL: customTokenSrv.URL,
					},
					userADC, nil, "",
					true, tc.explicitCert,
				)
				if err != nil {
					t.Fatalf("credentialsForUniverse(%s) error = %v", tc.name, err)
				}
				defer cleanup()

				tok, err := creds.Token(context.Background())
				if err != nil {
					t.Fatalf("Token(%s) error = %v", tc.name, err)
				}
				if tok.Value != "custom-token-url-tok" {
					t.Fatalf("token = %q, want custom-token-url-tok", tok.Value)
				}
				if customHits.Load() != 1 {
					t.Fatalf("custom token URL hits = %d, want 1", customHits.Load())
				}
			})
		}
	})
}

func TestLazyCredentialsCanonicalGDUPropagationAllTypes(t *testing.T) {
	t.Run("external_account_uppercase_GDU_with_trust_boundary", func(t *testing.T) {
		if !runIsolatedSubprocessTest(
			t,
			"^TestLazyCredentialsCanonicalGDUPropagationAllTypes$/^external_account_uppercase_GDU_with_trust_boundary$",
			"BQ_TEST_LAZY_CREDS_UPPER_GDU_TRUST_BOUNDARY_SUBPROCESS",
			[]string{"GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED=true"},
		) {
			return
		}
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED", "true")

		subjectTokenFile := filepath.Join(t.TempDir(), "subject-token.txt")
		if err := os.WriteFile(subjectTokenFile, []byte("subject-jwt"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stsHits atomic.Int32
		stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stsHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"ext-upper-gdu-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(stsSrv.Close)

		extJSON := []byte(fmt.Sprintf(
			`{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"universe_domain":"GOOGLEAPIS.COM","credential_source":{"file":%q}}`,
			stsSrv.URL, filepath.ToSlash(subjectTokenFile),
		))

		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			extJSON, nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("UniverseDomain() error = %v", err)
		}
		if ud != "googleapis.com" {
			t.Fatalf("UniverseDomain() = %q, want googleapis.com", ud)
		}
		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("Token() error = %v", err)
		}
		if tok.Value != "ext-upper-gdu-tok" {
			t.Fatalf("token = %q, want ext-upper-gdu-tok", tok.Value)
		}
		if stsHits.Load() != 1 {
			t.Fatalf("sts hits = %d, want 1", stsHits.Load())
		}
	})

	t.Run("service_account_uppercase_GDU_preserves_2lo_and_canonical_universe", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey() error = %v", err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
		})

		var tokenHits atomic.Int32
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"sa-2lo-upper-gdu-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(tokenSrv.Close)

		saJSON, err := json.Marshal(map[string]any{
			"type":            "service_account",
			"project_id":      "p",
			"private_key_id":  "kid",
			"private_key":     string(keyPEM),
			"client_email":    "sa@p.iam.gserviceaccount.com",
			"token_uri":       tokenSrv.URL,
			"universe_domain": "GOOGLEAPIS.COM",
		})
		if err != nil {
			t.Fatal(err)
		}

		// UseSelfSignedJWT: false must perform 2LO exchange (not treat GOOGLEAPIS.COM as non-GDU).
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{
				Scopes:           []string{"https://www.googleapis.com/auth/bigquery"},
				UseSelfSignedJWT: false,
			},
			saJSON, nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("UniverseDomain() error = %v", err)
		}
		if ud != "googleapis.com" {
			t.Fatalf("UniverseDomain() = %q, want googleapis.com", ud)
		}
		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("Token() error = %v", err)
		}
		if tok.Value != "sa-2lo-upper-gdu-tok" {
			t.Fatalf("token = %q, want sa-2lo-upper-gdu-tok", tok.Value)
		}
		if tokenHits.Load() != 1 {
			t.Fatalf("2LO token endpoint hits = %d, want 1 (GOOGLEAPIS.COM must not force self-signed JWT)", tokenHits.Load())
		}

		// Also verify caller-supplied DetectOptions.UniverseDomain="GOOGLEAPIS.COM" is canonicalized.
		tokenHits.Store(0)
		saNoUDJSON, err := json.Marshal(map[string]any{
			"type":           "service_account",
			"project_id":     "p",
			"private_key_id": "kid",
			"private_key":    string(keyPEM),
			"client_email":   "sa@p.iam.gserviceaccount.com",
			"token_uri":      tokenSrv.URL,
		})
		if err != nil {
			t.Fatal(err)
		}
		creds2, cleanup2, err := CredentialsForUniverse(
			credentials.DetectOptions{
				Scopes:           []string{"https://www.googleapis.com/auth/bigquery"},
				UseSelfSignedJWT: false,
				UniverseDomain:   "GOOGLEAPIS.COM",
			},
			saNoUDJSON, nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse(detect.UniverseDomain=GOOGLEAPIS.COM) error = %v", err)
		}
		defer cleanup2()
		ud2, err := creds2.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("UniverseDomain() error = %v", err)
		}
		if ud2 != "googleapis.com" {
			t.Fatalf("UniverseDomain() = %q, want googleapis.com", ud2)
		}
		tok2, err := creds2.Token(context.Background())
		if err != nil {
			t.Fatalf("Token() error = %v", err)
		}
		if tok2.Value != "sa-2lo-upper-gdu-tok" || tokenHits.Load() != 1 {
			t.Fatalf("token=%q hits=%d, want sa-2lo-upper-gdu-tok and 1 hit", tok2.Value, tokenHits.Load())
		}
	})

	t.Run("authorized_user_uppercase_GDU_canonicalizes_UniverseDomain", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		userJSON := []byte(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"GOOGLEAPIS.COM"}`)
		creds, cleanup, err := CredentialsForUniverse(
			credentials.DetectOptions{Scopes: []string{"https://www.googleapis.com/auth/bigquery"}},
			userJSON, nil, "",
		)
		if err != nil {
			t.Fatalf("CredentialsForUniverse() error = %v", err)
		}
		defer cleanup()

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("UniverseDomain() error = %v", err)
		}
		if ud != "googleapis.com" {
			t.Fatalf("UniverseDomain() = %q, want googleapis.com", ud)
		}
	})
}

type blockingRefreshTokenSource struct {
	calls        atomic.Int32
	call2Started chan struct{}
	releaseCh    <-chan struct{}
}

func (s *blockingRefreshTokenSource) Token() (*oauth2.Token, error) {
	if s.calls.Add(1) == 1 {
		return &oauth2.Token{
			AccessToken: "short-ttl-tok-1",
			TokenType:   "Bearer",
			Expiry:      time.Now().Add(2 * time.Minute),
		}, nil
	}
	if s.call2Started != nil {
		close(s.call2Started)
	}
	<-s.releaseCh
	return &oauth2.Token{
		AccessToken: "short-ttl-tok-2",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(time.Hour),
	}, nil
}

type rotatingZeroExpiryTokenSource struct {
	calls atomic.Int32
}

func (s *rotatingZeroExpiryTokenSource) Token() (*oauth2.Token, error) {
	n := s.calls.Add(1)
	return &oauth2.Token{
		AccessToken: fmt.Sprintf("rot-tok-%d", n),
		TokenType:   "Bearer",
	}, nil
}

type trackingReadCloser struct {
	io.Reader
	closed atomic.Bool
}

func (rc *trackingReadCloser) Close() error {
	rc.closed.Store(true)
	return nil
}

type embeddedClientOption struct {
	option.ClientOption
}

func TestLegacyCredentialsLifecycleBodyCloseTokenSourceAndEmbeddedOptions(t *testing.T) {
	t.Run("nil_TokenSource_returns_error_without_panicking", func(t *testing.T) {
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		modes := []struct {
			name      string
			enableEnv string
			extra     []option.ClientOption
		}{
			{name: "default"},
			{name: "EnableNewAuthLibrary_option", extra: []option.ClientOption{internaloption.EnableNewAuthLibrary()}},
			{name: "ENABLE_NEW_AUTH_LIB_env", enableEnv: "true"},
		}
		for _, mode := range modes {
			for _, tc := range []struct {
				name string
				opt  func(*google.Credentials) option.ClientOption
			}{
				{name: "option.WithCredentials", opt: option.WithCredentials},
				{name: "internaloption.WithCredentials", opt: internaloption.WithCredentials},
			} {
				t.Run(mode.name+"_"+tc.name, func(t *testing.T) {
					resetAmbientAuthEnv(t)
					if mode.enableEnv != "" {
						t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", mode.enableEnv)
					}
					nilTSCreds := &google.Credentials{
						UniverseDomainProvider: func() (string, error) {
							return "googleapis.com", nil
						},
					}
					opts := append([]option.ClientOption{
						tc.opt(nilTSCreds),
						option.WithEndpoint(apiSrv.URL),
						WithoutAmbientClientCert(),
					}, mode.extra...)
					client, endpoint, cleanup, err := NewClient(
						context.Background(),
						[]string{"https://www.googleapis.com/auth/bigquery"},
						opts...,
					)
					if err != nil {
						t.Fatalf("NewClient() unexpected error = %v", err)
					}
					defer cleanup()

					var panicked any
					var reqErr error
					func() {
						defer func() {
							panicked = recover()
						}()
						var resp *http.Response
						resp, reqErr = client.Get(endpoint)
						if resp != nil {
							_ = resp.Body.Close()
						}
					}()
					if panicked != nil {
						t.Fatalf("client.Get() panicked on nil TokenSource: %v", panicked)
					}
					if reqErr == nil {
						t.Fatal("client.Get() succeeded with nil TokenSource, want error")
					}
					if !strings.Contains(reqErr.Error(), "Source is nil") {
						t.Fatalf("client.Get() error = %v, want nil TokenSource error", reqErr)
					}
				})
			}
		}
	})

	t.Run("short_lived_token_source_leaks_zero_goroutines_past_cleanup", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", "")
		baseline := goleak.IgnoreCurrent()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		call2Started := make(chan struct{})
		releaseCh := make(chan struct{})
		releaseOnce := sync.Once{}
		release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
		defer release()
		ts := &blockingRefreshTokenSource{call2Started: call2Started, releaseCh: releaseCh}
		creds := &google.Credentials{
			TokenSource: ts,
			UniverseDomainProvider: func() (string, error) {
				return "googleapis.com", nil
			},
		}

		client, endpoint, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithCredentials(creds),
			option.WithEndpoint(apiSrv.URL),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}

		resp1, err := client.Get(endpoint)
		if resp1 != nil {
			_ = resp1.Body.Close()
		}
		if err != nil {
			cleanup()
			t.Fatalf("first client.Get() error = %v", err)
		}

		req2Done := make(chan error, 1)
		go func() {
			resp2, reqErr := client.Get(endpoint)
			if resp2 != nil {
				_ = resp2.Body.Close()
			}
			req2Done <- reqErr
		}()

		select {
		case <-call2Started:
		case <-time.After(5 * time.Second):
			cleanup()
			t.Fatal("timed out waiting for second TokenSource call")
		}

		// Under oauth2.Transport, request #2 blocks synchronously on TokenSource
		// rather than returning early while leaving a detached refresh goroutine.
		select {
		case req2Err := <-req2Done:
			cleanup()
			apiSrv.Close()
			if req2Err != nil {
				t.Fatalf("second client.Get() error = %v", req2Err)
			}
			if leakErr := goleak.Find(baseline); leakErr != nil {
				t.Fatalf("WithCredentials leaked background refresh goroutine past cleanup(): %v", leakErr)
			}
			t.Fatal("second client.Get() returned while second TokenSource call was still blocked")
		case <-time.After(50 * time.Millisecond):
			release()
			if req2Err := <-req2Done; req2Err != nil {
				cleanup()
				t.Fatalf("second client.Get() error = %v", req2Err)
			}
		}

		cleanup()
		apiSrv.Close()

		if err := goleak.Find(baseline); err != nil {
			t.Fatalf("WithCredentials leaked goroutines past cleanup(): %v", err)
		}
	})

	t.Run("zero_expiry_rotating_token_source_rotates_per_request", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", "")

		var mu sync.Mutex
		var gotAuths []string
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotAuths = append(gotAuths, r.Header.Get("Authorization"))
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		ts := &rotatingZeroExpiryTokenSource{}
		creds := &google.Credentials{
			TokenSource: ts,
			UniverseDomainProvider: func() (string, error) {
				return "googleapis.com", nil
			},
		}
		client, endpoint, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithCredentials(creds),
			option.WithEndpoint(apiSrv.URL),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient() error = %v", err)
		}
		defer cleanup()

		for range 2 {
			resp, reqErr := client.Get(endpoint)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if reqErr != nil {
				t.Fatalf("client.Get() error = %v", reqErr)
			}
		}

		if ts.calls.Load() != 2 {
			t.Fatalf("TokenSource calls = %d, want 2", ts.calls.Load())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(gotAuths) != 2 || gotAuths[0] != "Bearer rot-tok-1" || gotAuths[1] != "Bearer rot-tok-2" {
			t.Fatalf("Authorization headers = %v, want [Bearer rot-tok-1 Bearer rot-tok-2]", gotAuths)
		}
	})

	t.Run("universeValidatingRoundTripper_closes_request_body_on_errors", func(t *testing.T) {
		providerErr := errors.New("boom")
		cases := []struct {
			name              string
			configuredDomain  string
			cancelCtx         bool
			credProvider      func() (string, error)
			wantErrSentinel   error
			wantErrSubstr     string
			wantProviderCalls int32
		}{
			{
				name:             "universe_provider_error",
				configuredDomain: "googleapis.com",
				credProvider: func() (string, error) {
					return "", providerErr
				},
				wantErrSentinel:   providerErr,
				wantProviderCalls: 1,
			},
			{
				name:             "universe_mismatch",
				configuredDomain: "googleapis.com",
				credProvider: func() (string, error) {
					return "sovereign.example", nil
				},
				wantErrSubstr:     "does not match the universe domain found in the credentials",
				wantProviderCalls: 1,
			},
			{
				name:             "already_canceled_context",
				configuredDomain: "googleapis.com",
				cancelCtx:        true,
				credProvider: func() (string, error) {
					return "googleapis.com", nil
				},
				wantErrSentinel:   context.Canceled,
				wantProviderCalls: 0,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var baseCalls atomic.Int32
				var providerCalls atomic.Int32
				rt := &universeValidatingRoundTripper{
					base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						baseCalls.Add(1)
						return nil, errors.New("unexpected base RoundTrip call")
					}),
					configuredDomain: tc.configuredDomain,
					creds: &google.Credentials{
						UniverseDomainProvider: func() (string, error) {
							providerCalls.Add(1)
							return tc.credProvider()
						},
					},
				}
				reqCtx := context.Background()
				if tc.cancelCtx {
					var cancel context.CancelFunc
					reqCtx, cancel = context.WithCancel(reqCtx)
					cancel()
				}
				body := &trackingReadCloser{Reader: strings.NewReader("payload")}
				req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://example.test/upload", body)
				if err != nil {
					t.Fatal(err)
				}
				resp, rtErr := rt.RoundTrip(req)
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				if rtErr == nil {
					t.Fatal("RoundTrip() succeeded, want error")
				}
				if tc.wantErrSentinel != nil && !errors.Is(rtErr, tc.wantErrSentinel) {
					t.Fatalf("RoundTrip() error = %v, want errors.Is(_, %v)", rtErr, tc.wantErrSentinel)
				}
				if tc.wantErrSubstr != "" && !strings.Contains(rtErr.Error(), tc.wantErrSubstr) {
					t.Fatalf("RoundTrip() error = %v, want substring %q", rtErr, tc.wantErrSubstr)
				}
				if got := providerCalls.Load(); got != tc.wantProviderCalls {
					t.Fatalf("UniverseDomainProvider calls = %d, want %d", got, tc.wantProviderCalls)
				}
				if got := baseCalls.Load(); got != 0 {
					t.Fatalf("base RoundTrip calls = %d, want 0", got)
				}
				if !body.closed.Load() {
					t.Fatalf("RoundTrip() returned error %v without closing req.Body", rtErr)
				}
			})
		}
	})

	t.Run("legacy_credentials_guards_NoAuth_APIKey_InternalCredentials_and_env_universe", func(t *testing.T) {
		t.Run("NoAuth_and_APIKey_bypass_legacy_universe_wrapper", func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", "")

			var apiHits atomic.Int32
			var lastAuth atomic.Value
			var lastKey atomic.Value
			apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiHits.Add(1)
				lastAuth.Store(r.Header.Get("Authorization"))
				gotKey := r.Header.Get("X-Goog-Api-Key")
				if gotKey == "" {
					gotKey = r.URL.Query().Get("key")
				}
				lastKey.Store(gotKey)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(apiSrv.Close)

			sovereignCreds := &google.Credentials{
				TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "sovereign-tok"}),
				UniverseDomainProvider: func() (string, error) {
					return "sovereign.example", nil
				},
			}
			for _, tc := range []struct {
				name       string
				overrideOp option.ClientOption
				wantKey    string
			}{
				{name: "WithoutAuthentication", overrideOp: option.WithoutAuthentication()},
				{name: "WithAPIKey", overrideOp: option.WithAPIKey("test-api-key"), wantKey: "test-api-key"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					apiHits.Store(0)
					lastAuth.Store("")
					lastKey.Store("")
					client, endpoint, cleanup, err := NewClient(
						context.Background(),
						[]string{"https://www.googleapis.com/auth/bigquery"},
						option.WithCredentials(sovereignCreds),
						tc.overrideOp,
						internaloption.SkipDialSettingsValidation(),
						option.WithEndpoint(apiSrv.URL),
						WithoutAmbientClientCert(),
					)
					if err != nil {
						t.Fatalf("NewClient(%s) error = %v", tc.name, err)
					}
					defer cleanup()

					resp, reqErr := client.Get(endpoint)
					if resp != nil {
						_ = resp.Body.Close()
					}
					if reqErr != nil {
						t.Fatalf("client.Get(%s) error = %v, want NoAuth/APIKey to bypass legacy universe wrapper", tc.name, reqErr)
					}
					if apiHits.Load() != 1 {
						t.Fatalf("API hits = %d, want 1", apiHits.Load())
					}
					if gotAuth, _ := lastAuth.Load().(string); gotAuth != "" {
						t.Fatalf("Authorization = %q, want empty", gotAuth)
					}
					if gotKey, _ := lastKey.Load().(string); gotKey != tc.wantKey {
						t.Fatalf("X-Goog-Api-Key = %q, want %q", gotKey, tc.wantKey)
					}
				})
			}
		})

		t.Run("InternalCredentials_takes_precedence_over_Credentials", func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", "")

			var apiHits atomic.Int32
			var lastAuth atomic.Value
			apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiHits.Add(1)
				lastAuth.Store(r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(apiSrv.Close)

			gduCreds := &google.Credentials{
				TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "gdu-tok"}),
				UniverseDomainProvider: func() (string, error) {
					return "googleapis.com", nil
				},
			}
			sovereignCreds := &google.Credentials{
				TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "sovereign-tok"}),
				UniverseDomainProvider: func() (string, error) {
					return "sovereign.example", nil
				},
			}

			// InternalCredentials=sovereign + Credentials=GDU on GDU client must fail closed.
			cFail, epFail, clFail, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				internaloption.WithCredentials(sovereignCreds),
				option.WithCredentials(gduCreds),
				internaloption.SkipDialSettingsValidation(),
				option.WithEndpoint(apiSrv.URL),
				WithoutAmbientClientCert(),
			)
			if err != nil {
				t.Fatalf("NewClient(InternalCredentials=sovereign) error = %v", err)
			}
			defer clFail()
			respFail, errFail := cFail.Get(epFail)
			if respFail != nil {
				_ = respFail.Body.Close()
			}
			if errFail == nil || !strings.Contains(errFail.Error(), "does not match the universe domain found in the credentials") {
				t.Fatalf("client.Get(InternalCredentials=sovereign) error = %v, want canonical universe mismatch", errFail)
			}
			if apiHits.Load() != 0 {
				t.Fatalf("API hits after mismatched InternalCredentials = %d, want 0", apiHits.Load())
			}

			// InternalCredentials=GDU + Credentials=sovereign on GDU client must succeed using InternalCredentials.
			cOK, epOK, clOK, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				internaloption.WithCredentials(gduCreds),
				option.WithCredentials(sovereignCreds),
				internaloption.SkipDialSettingsValidation(),
				option.WithEndpoint(apiSrv.URL),
				WithoutAmbientClientCert(),
			)
			if err != nil {
				t.Fatalf("NewClient(InternalCredentials=GDU) error = %v", err)
			}
			defer clOK()
			respOK, errOK := cOK.Get(epOK)
			if respOK != nil {
				_ = respOK.Body.Close()
			}
			if errOK != nil {
				t.Fatalf("client.Get(InternalCredentials=GDU) error = %v, want 200 OK", errOK)
			}
			if gotAuth, _ := lastAuth.Load().(string); gotAuth != "Bearer gdu-tok" {
				t.Fatalf("Authorization = %q, want Bearer gdu-tok", gotAuth)
			}
		})

		t.Run("GOOGLE_CLOUD_UNIVERSE_DOMAIN_env_applies_to_legacy_WithCredentials", func(t *testing.T) {
			resetAmbientAuthEnv(t)
			t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB", "")
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")

			var apiHits atomic.Int32
			var lastAuth atomic.Value
			apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiHits.Add(1)
				lastAuth.Store(r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(apiSrv.Close)

			gduCreds := &google.Credentials{
				TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "gdu-env-tok"}),
				UniverseDomainProvider: func() (string, error) {
					return "googleapis.com", nil
				},
			}
			cMismatch, epMismatch, clMismatch, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				option.WithCredentials(gduCreds),
				option.WithEndpoint(apiSrv.URL),
				WithoutAmbientClientCert(),
			)
			if err != nil {
				t.Fatalf("NewClient(env universe mismatch) error = %v", err)
			}
			defer clMismatch()
			respMismatch, errMismatch := cMismatch.Get(epMismatch)
			if respMismatch != nil {
				_ = respMismatch.Body.Close()
			}
			if errMismatch == nil || !strings.Contains(errMismatch.Error(), "does not match the universe domain found in the credentials") {
				t.Fatalf("client.Get(env universe mismatch) error = %v, want canonical universe mismatch", errMismatch)
			}
			if apiHits.Load() != 0 {
				t.Fatalf("API hits on env universe mismatch = %d, want 0", apiHits.Load())
			}

			sovereignCreds := &google.Credentials{
				TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "sov-env-tok"}),
				UniverseDomainProvider: func() (string, error) {
					return "sovereign.example", nil
				},
			}
			cMatch, epMatch, clMatch, err := NewClient(
				context.Background(),
				[]string{"https://www.googleapis.com/auth/bigquery"},
				option.WithCredentials(sovereignCreds),
				option.WithEndpoint(apiSrv.URL),
				WithoutAmbientClientCert(),
			)
			if err != nil {
				t.Fatalf("NewClient(env universe match) error = %v", err)
			}
			defer clMatch()
			respMatch, errMatch := cMatch.Get(epMatch)
			if respMatch != nil {
				_ = respMatch.Body.Close()
			}
			if errMatch != nil {
				t.Fatalf("client.Get(env universe match) error = %v, want 200 OK", errMatch)
			}
			if gotAuth, _ := lastAuth.Load().(string); gotAuth != "Bearer sov-env-tok" {
				t.Fatalf("Authorization = %q, want Bearer sov-env-tok", gotAuth)
			}
		})
	})

	t.Run("WithTokenSource_combined_with_explicit_credentials_fails_closed", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		var apiHits atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "unvalidated-ts-tok"})
		gduCreds := &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "gdu-tok"}),
			UniverseDomainProvider: func() (string, error) {
				return "googleapis.com", nil
			},
		}
		staticAuthCreds := auth.NewCredentials(&auth.CredentialsOptions{
			TokenProvider: testStaticTokenProvider{token: "auth-tok"},
		})

		combos := []struct {
			name string
			opt  option.ClientOption
		}{
			{name: "option.WithCredentials", opt: option.WithCredentials(gduCreds)},
			{name: "internaloption.WithCredentials", opt: internaloption.WithCredentials(gduCreds)},
			{name: "option.WithAuthCredentials", opt: option.WithAuthCredentials(staticAuthCreds)},
		}
		for _, skipVal := range []bool{false, true} {
			for _, tc := range combos {
				subName := fmt.Sprintf("%s_skipValidation=%v", tc.name, skipVal)
				t.Run(subName, func(t *testing.T) {
					opts := []option.ClientOption{
						option.WithTokenSource(ts),
						tc.opt,
						option.WithEndpoint(apiSrv.URL),
						WithoutAmbientClientCert(),
					}
					if skipVal {
						opts = append(opts, internaloption.SkipDialSettingsValidation())
					}
					_, _, cleanup, err := NewClient(
						context.Background(),
						[]string{"https://www.googleapis.com/auth/bigquery"},
						opts...,
					)
					if cleanup != nil {
						cleanup()
					}
					if err == nil {
						t.Fatalf("NewClient(WithTokenSource + %s) succeeded, want fail-closed error", subName)
					}
					if !strings.Contains(err.Error(), "WithTokenSource") {
						t.Fatalf("NewClient(WithTokenSource + %s) error = %v, want WithTokenSource conflict error", subName, err)
					}
					if apiHits.Load() != 0 {
						t.Fatalf("API hits = %d, want 0", apiHits.Load())
					}
				})
			}
		}
	})

	t.Run("embedded_ClientOption_wrappers_preserve_universe_and_extractor_hardening", func(t *testing.T) {
		resetAmbientAuthEnv(t)

		var apiHits atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apiHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(apiSrv.Close)

		gduCreds := &google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "gdu-secret-tok"}),
			UniverseDomainProvider: func() (string, error) {
				return "googleapis.com", nil
			},
		}

		// Embedded WithUniverseDomain must still enforce universe mismatch fail-closed.
		wrappedUniv := embeddedClientOption{ClientOption: option.WithUniverseDomain("sovereign.example")}
		if got := configuredUniverseDomain([]option.ClientOption{wrappedUniv}); got != "sovereign.example" {
			t.Fatalf("configuredUniverseDomain(embedded WithUniverseDomain) = %q, want sovereign.example", got)
		}
		client, endpoint, cleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithCredentials(gduCreds),
			wrappedUniv,
			option.WithEndpoint(apiSrv.URL),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient(embedded WithUniverseDomain) error = %v", err)
		}
		defer cleanup()

		resp, reqErr := client.Get(endpoint)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if reqErr == nil {
			t.Fatal("client.Get() succeeded with embedded WithUniverseDomain(sovereign.example) and GDU creds, want mismatch error")
		}
		if !strings.Contains(reqErr.Error(), "does not match the universe domain found in the credentials") {
			t.Fatalf("client.Get() error = %v, want canonical universe domain mismatch phrasing", reqErr)
		}
		if apiHits.Load() != 0 {
			t.Fatalf("API hits = %d, want 0", apiHits.Load())
		}

		// Embedded WithCredentials with uppercase "GOOGLEAPIS.COM" must be canonicalized under new auth.
		wrappedUpperCreds := embeddedClientOption{ClientOption: option.WithCredentials(&google.Credentials{
			TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "upper-gdu-tok"}),
			UniverseDomainProvider: func() (string, error) {
				return "GOOGLEAPIS.COM", nil
			},
		})}
		cUpper, epUpper, clUpper, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			wrappedUpperCreds,
			internaloption.EnableNewAuthLibrary(),
			option.WithEndpoint(apiSrv.URL),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient(embedded WithCredentials uppercase GDU) error = %v", err)
		}
		defer clUpper()
		rUpper, errUpper := cUpper.Get(epUpper)
		if rUpper != nil {
			_ = rUpper.Body.Close()
		}
		if errUpper != nil {
			t.Fatalf("client.Get(embedded WithCredentials uppercase GDU) error = %v, want 200 OK", errUpper)
		}

		// Embedded WithCredentials with nil TokenSource must be guarded against SIGSEGV under new auth.
		wrappedNilTSCreds := embeddedClientOption{ClientOption: option.WithCredentials(&google.Credentials{
			UniverseDomainProvider: func() (string, error) {
				return "googleapis.com", nil
			},
		})}
		c2, ep2, cl2, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			wrappedNilTSCreds,
			internaloption.EnableNewAuthLibrary(),
			option.WithEndpoint(apiSrv.URL),
			WithoutAmbientClientCert(),
		)
		if err != nil {
			t.Fatalf("NewClient(embedded WithCredentials nil TokenSource) error = %v", err)
		}
		defer cl2()
		var panicked any
		var err2 error
		func() {
			defer func() { panicked = recover() }()
			var r2 *http.Response
			r2, err2 = c2.Get(ep2)
			if r2 != nil {
				_ = r2.Body.Close()
			}
		}()
		if panicked != nil {
			t.Fatalf("client.Get(embedded WithCredentials nil TokenSource) panicked: %v", panicked)
		}
		if err2 == nil || !strings.Contains(err2.Error(), "Source is nil") {
			t.Fatalf("client.Get(embedded WithCredentials nil TokenSource) error = %v, want nil TokenSource error", err2)
		}

		// Verify embedded option extractors for ClientCertSource, nil AuthCredentials, and raw credential detect.
		dummyCertSrc := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		}
		if !hasExplicitClientCertSourceOption([]option.ClientOption{
			embeddedClientOption{ClientOption: option.WithClientCertSource(dummyCertSrc)},
		}) {
			t.Fatal("hasExplicitClientCertSourceOption(embedded WithClientCertSource) = false, want true")
		}
		if !isNilAuthCredentialsOption(embeddedClientOption{ClientOption: option.WithAuthCredentials(nil)}) {
			t.Fatal("isNilAuthCredentialsOption(embedded WithAuthCredentials(nil)) = false, want true")
		}
		if !isCredentialDetectOption(embeddedClientOption{ClientOption: option.WithAuthCredentialsFile(option.ExternalAccount, "/tmp/creds.json")}) {
			t.Fatal("isCredentialDetectOption(embedded WithAuthCredentialsFile) = false, want true")
		}
	})
}
