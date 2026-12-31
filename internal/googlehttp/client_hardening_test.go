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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

func TestSovereignUniverseAmbientMTLSIsolation(t *testing.T) {
	const sovereignUniverse = "apis-tpclp.goog"
	certCfgPath := writeTempWorkloadCertConfig(t)

	t.Run("credentialsForUniverse_passes_clientUniverse_and_blocks_GDU_mtls_token_url", func(t *testing.T) {
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		if err := os.Unsetenv("GOOGLE_API_USE_CLIENT_CERTIFICATE"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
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

		proxyErr := errors.New("intercepted outbound token refresh")
		var outboundTokenURL string
		if capturedBase != nil {
			capturedBase.Proxy = func(req *http.Request) (*url.URL, error) {
				outboundTokenURL = req.URL.String()
				return nil, proxyErr
			}
		}
		_, _ = creds.Token(context.Background())

		if capturedUniverse != sovereignUniverse {
			t.Errorf("newAuthHTTPClient received UniverseDomain = %q, want %q", capturedUniverse, sovereignUniverse)
		}
		if capturedBase != nil && capturedBase.TLSClientConfig != nil && capturedBase.TLSClientConfig.GetClientCertificate != nil {
			t.Errorf("sovereign token transport attached ambient GDU GetClientCertificate for universe %q", sovereignUniverse)
		}
		if outboundTokenURL == credentials.GoogleMTLSTokenURL {
			t.Errorf("sovereign token refresh targeted GDU mTLS endpoint %q", outboundTokenURL)
		}
	})

	t.Run("newClient_respects_GOOGLE_CLOUD_UNIVERSE_DOMAIN_env_for_auth_and_api_certs", func(t *testing.T) {
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		if err := os.Unsetenv("GOOGLE_API_USE_CLIENT_CERTIFICATE"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", sovereignUniverse)

		origAuthClient := newAuthHTTPClient
		t.Cleanup(func() { newAuthHTTPClient = origAuthClient })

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
			t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", mtlsMode)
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
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		if err := os.Unsetenv("GOOGLE_API_USE_CLIENT_CERTIFICATE"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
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
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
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

		lazy := &lazyCredentials{
			detect: credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/bigquery"},
				Client: &http.Client{},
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
		if lazy.detect.Client != nil {
			t.Errorf("lazy.detect.Client = %v for multi-hop impersonated X.509 external_account, want nil", lazy.detect.Client)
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
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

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
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 when not on GCE with unknown home", detectCalls.Load())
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

		// Valid CredentialsFile runs policy and clears X.509 client tracking.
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
		x509Opts.Client = &http.Client{}
		lazy := &lazyCredentials{detect: x509Opts}
		loaded, err := lazy.load()
		if err != nil || loaded == nil {
			t.Fatalf("lazy.load(CredentialsFile X.509) = (%v, %v), want non-nil creds", loaded, err)
		}
		if !lazy.closeTokenConnections || lazy.detect.Client != nil {
			t.Fatalf("CredentialsFile X.509: closeTokenConnections=%v detect.Client=%v, want true and nil", lazy.closeTokenConnections, lazy.detect.Client)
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
		if _, err := creds.Token(nil); err == nil {
			t.Fatal("Token(nil) = nil error, want non-nil error")
		}
	})
}
