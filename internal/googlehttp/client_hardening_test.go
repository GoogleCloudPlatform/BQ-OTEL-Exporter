// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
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
	cmd := exec.CommandContext(
		t.Context(),
		os.Args[0],
		"-test.run="+testPattern,
		"-test.v",
		"-test.timeout=25s",
	)
	env := make([]string, 0, len(os.Environ())+len(extraEnv)+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "GOOGLE_API_USE_CLIENT_CERTIFICATE=") ||
			strings.HasPrefix(entry, "GOOGLE_API_CERTIFICATE_CONFIG=") ||
			strings.HasPrefix(entry, "GOOGLE_API_USE_MTLS_ENDPOINT=") ||
			strings.HasPrefix(entry, "GOOGLE_API_USE_MTLS=") ||
			strings.HasPrefix(entry, "GOOGLE_CLOUD_UNIVERSE_DOMAIN=") ||
			strings.HasPrefix(entry, "GOOGLE_APPLICATION_CREDENTIALS=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, guardEnv+"=1")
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
	if !runIsolatedSubprocessTest(
		t,
		"^TestSovereignUniverseAmbientMTLSIsolation$",
		"BQ_TEST_SOVEREIGN_MTLS_SUBPROCESS",
		nil,
	) {
		return
	}
	const sovereignUniverse = "apis-tpclp.goog"
	certCfgPath := writeTempWorkloadCertConfig(t)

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
	})
}

func TestImpersonatedExternalAccountX509CertificateSource(t *testing.T) {
	resetAmbientAuthEnv(t)
	certCfgPath := writeTempWorkloadCertConfig(t)
	t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)

	t.Run("single_hop_default_workload_cert", func(t *testing.T) {
		nestedJSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr","subject_token_type":"urn:ietf:params:oauth:token-type:mtls","token_url":"https://sts.mtls.googleapis.com/v1/token","credential_source":{"certificate":{"use_default_certificate_config":true}}}}`

		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: &http.Client{},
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
		if lazy.detect.Client != nil {
			t.Errorf("lazy.detect.Client = %v, want nil", lazy.detect.Client)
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

	t.Run("nil_source_universe_domain_does_not_panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ImpersonatedCredentials with nil source panicked: %v", r)
			}
		}()
		creds := ImpersonatedCredentials(
			context.Background(),
			nil,
			&http.Client{},
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		got, err := creds.UniverseDomain(context.Background())
		if err != nil {
			t.Fatalf("UniverseDomain() error = %v", err)
		}
		if got != "googleapis.com" {
			t.Fatalf("UniverseDomain() = %q, want %q", got, "googleapis.com")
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
				t.Fatalf("Token(nil) panicked: %v", r)
			}
		}()
		source := newStaticTestCredentials("source-tok", "googleapis.com")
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
	})

	t.Run("nil_source_and_nil_client_fails_closed", func(t *testing.T) {
		creds := ImpersonatedCredentials(
			context.Background(),
			nil,
			nil,
			"target@example.iam.gserviceaccount.com",
			nil,
			[]string{"https://www.googleapis.com/auth/bigquery"},
		)
		if _, err := creds.UniverseDomain(context.Background()); err == nil {
			t.Fatal("UniverseDomain(nil source, nil client) = nil error, want fail-closed error")
		}
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("Token(nil source, nil client) = nil error, want fail-closed error")
		}
	})
}

func TestSovereignUniverseEnvAndEmbeddedJSONIsolation(t *testing.T) {
	if !runIsolatedSubprocessTest(
		t,
		"^TestSovereignUniverseEnvAndEmbeddedJSONIsolation$",
		"BQ_TEST_SOVEREIGN_ENV_JSON_SUBPROCESS",
		nil,
	) {
		return
	}
	const sovereignUniverse = "apis-tpclp.goog"
	certCfgPath := writeTempWorkloadCertConfig(t)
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
		resetAmbientAuthEnv(t)
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		adcPath := filepath.Join(t.TempDir(), "sovereign_adc.json")
		if err := os.WriteFile(adcPath, sovereignUserADC, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)

		// Forced mTLS + lazy sovereign ADC file -> fail closed at load time without dialing.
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
			t.Fatalf("Credentials(lazy forced) unexpected init error = %v", err)
		}
		defer forcedCleanup()
		if forcedBase == nil {
			t.Fatal("forcedBase is nil")
		}
		forcedBase.Proxy = func(req *http.Request) (*url.URL, error) {
			t.Errorf("unexpected outbound token request to %q on forced mTLS sovereign ADC", req.URL)
			return nil, errors.New("unexpected network dial")
		}
		if _, err := forcedCreds.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "mTLS") {
			t.Fatalf("forcedCreds.Token() = %v, want fail-closed mTLS error", err)
		}

		// Auto mTLS + lazy sovereign ADC file -> strips GDU client cert & restores TokenURL.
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
		if err != nil {
			t.Fatalf("Credentials(lazy auto) unexpected init error = %v", err)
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
			t.Fatalf("autoCreds.Token() = %v, want %v", err, proxyErr)
		}
		if capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
			t.Fatal("lazy load did not strip ambient GDU GetClientCertificate for sovereign ADC file")
		}
		if outboundURL == "" || outboundURL == credentials.GoogleMTLSTokenURL {
			t.Fatalf("outboundURL = %q, want non-empty non-mTLS token URL", outboundURL)
		}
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
		if !runIsolatedSubprocessTest(
			t,
			"^TestRelativeHomeAmbientCertificateConfigIsolation/poisoned_CWD_certificate_config_is_rejected$",
			"BQ_TEST_REL_HOME_CERT_POISON_SUBPROCESS",
			nil,
		) {
			return
		}
		resetAmbientAuthEnv(t)
		cwd := writePoisonCertCWD(t)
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

		provider, err := ResolveClientCertProvider(nil)
		if err != nil || provider != nil {
			t.Fatalf("ResolveClientCertProvider(clean CWD, relative HOME) = (%v, %v), want (nil, nil)", provider != nil, err)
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
	if !runIsolatedSubprocessTest(
		t,
		"^TestCaseInsensitiveDefaultUniverseMTLS$",
		"BQ_TEST_CASE_GDU_MTLS_SUBPROCESS",
		nil,
	) {
		return
	}
	certCfgPath := writeTempWorkloadCertConfig(t)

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

		// NewClient with option.WithUniverseDomain("GOOGLEAPIS.COM") succeeds under mTLS auto/forced.
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		client, endpoint, clientCleanup, err := NewClient(
			context.Background(),
			[]string{"https://www.googleapis.com/auth/bigquery"},
			option.WithAuthCredentials(newStaticTestCredentials("tok", "googleapis.com")),
			option.WithUniverseDomain("GOOGLEAPIS.COM"),
			internaloption.WithDefaultEndpointTemplate("https://bigquery.UNIVERSE_DOMAIN/"),
			internaloption.WithDefaultMTLSEndpoint("https://bigquery.mtls.googleapis.com/"),
		)
		if err != nil || client == nil {
			t.Fatalf("NewClient(GOOGLEAPIS.COM, mTLS) = (%v, %q, %v), want success", client, endpoint, err)
		}
		clientCleanup()
		if endpoint != "https://bigquery.mtls.googleapis.com/" {
			t.Fatalf("NewClient(GOOGLEAPIS.COM, mTLS) endpoint = %q, want mTLS endpoint", endpoint)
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
