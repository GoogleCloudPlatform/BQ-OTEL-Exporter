// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package cliauth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	storageapi "google.golang.org/api/storage/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

func generateECDSAPEMForCurve(t *testing.T, curve elliptic.Curve, sec1 bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if sec1 {
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func generateEd25519PrivateKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func writeJSONCredFile(t *testing.T, name string, payload map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func gdchPayload(caCertPath, privPEM, tokenURI string) map[string]any {
	return map[string]any{
		"type":           "gdch_service_account",
		"format_version": "1",
		"project":        "gdch-proj",
		"name":           "gdch-sa",
		"ca_cert_path":   caCertPath,
		"private_key_id": "kid-gdch",
		"private_key":    privPEM,
		"token_uri":      tokenURI,
	}
}

func wrapImpersonated(impersonationURL, universe string, source map[string]any) map[string]any {
	m := map[string]any{
		"type":                              "impersonated_service_account",
		"service_account_impersonation_url": impersonationURL,
		"source_credentials":                source,
	}
	if universe != "" {
		m["universe_domain"] = universe
	}
	return m
}

func writeServerCACertPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("test server has no certificate")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	path := filepath.Join(t.TempDir(), "server-ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertAllOptionBuildersReject(t *testing.T, cfg *Config, forbiddenSubstrings ...string) {
	t.Helper()
	ctx := context.Background()
	builders := []struct {
		name string
		fn   func() ([]option.ClientOption, func(), error)
	}{
		{name: "BigQueryRESTOptions", fn: func() ([]option.ClientOption, func(), error) { return cfg.BigQueryRESTOptions(ctx) }},
		{name: "BigQueryWriteOptions", fn: func() ([]option.ClientOption, func(), error) { return cfg.BigQueryWriteOptions(ctx) }},
		{name: "StorageOptions", fn: func() ([]option.ClientOption, func(), error) { return cfg.StorageOptions(ctx, nil) }},
	}
	for _, b := range builders {
		_, cleanup, err := b.fn()
		if err == nil {
			cleanup()
			t.Errorf("%s succeeded, want fail-closed error", b.name)
			continue
		}
		for _, forbidden := range forbiddenSubstrings {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("%s error leaked secret %q: %v", b.name, forbidden, err)
			}
		}
	}
}

func TestGDCHPrivateKeyValidation(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	_, caCertPath := generateECDSAP256KeyAndCACert(t)
	const tokenURI = "https://sts.gdch.example/authenticate"
	const secretSentinel = "GDCH_SECRET_KEY_MATERIAL_9942"

	p256SEC1 := generateECDSAPEMForCurve(t, elliptic.P256(), true)
	p384PKCS8 := generateECDSAPEMForCurve(t, elliptic.P384(), false)
	p384SEC1 := generateECDSAPEMForCurve(t, elliptic.P384(), true)
	p521PKCS8 := generateECDSAPEMForCurve(t, elliptic.P521(), false)
	rsaPEM := generateRSAPrivateKeyPEM(t)
	ed25519PEM := generateEd25519PrivateKeyPEM(t)

	t.Run("accepts valid P-256 SEC1 EC PRIVATE KEY", func(t *testing.T) {
		credFile := writeJSONCredFile(t, "gdch_p256_sec1.json", gdchPayload(caCertPath, p256SEC1, tokenURI))
		cfg := &Config{CredentialsFile: credFile}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() = %v, want nil for valid P-256 SEC1 key", err)
		}
	})

	invalidKeys := []struct {
		name      string
		privKey   string
		forbidden []string
	}{
		{name: "ECDSA P-384 PKCS8", privKey: p384PKCS8},
		{name: "ECDSA P-384 SEC1", privKey: p384SEC1},
		{name: "ECDSA P-521 PKCS8", privKey: p521PKCS8},
		{name: "RSA 2048", privKey: rsaPEM},
		{name: "Ed25519", privKey: ed25519PEM},
		{name: "malformed PEM", privKey: "-----BEGIN PRIVATE KEY-----\n" + secretSentinel + "\n-----END PRIVATE KEY-----\n", forbidden: []string{secretSentinel}},
		{name: "empty private_key", privKey: ""},
	}

	for _, tc := range invalidKeys {
		t.Run("credentials-file rejects "+tc.name, func(t *testing.T) {
			credFile := writeJSONCredFile(t, "gdch_bad_key.json", gdchPayload(caCertPath, tc.privKey, tokenURI))
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for %s, want error", tc.name)
			}
			for _, f := range tc.forbidden {
				if strings.Contains(err.Error(), f) {
					t.Errorf("Validate() error leaked secret %q: %v", f, err)
				}
			}
			assertAllOptionBuildersReject(t, cfg, tc.forbidden...)
		})
	}

	t.Run("nested gdch_service_account with P-384 key rejected", func(t *testing.T) {
		nested := wrapImpersonated(
			"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			gdchPayload(caCertPath, p384PKCS8, tokenURI),
		)
		credFile := writeJSONCredFile(t, "imp_gdch_p384.json", nested)
		cfg := &Config{CredentialsFile: credFile}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate() succeeded for nested P-384 gdch_service_account, want error")
		}
		assertAllOptionBuildersReject(t, cfg)
	})

	t.Run("ambient ADC gdch_service_account with P-384 key rejected", func(t *testing.T) {
		credFile := writeJSONCredFile(t, "adc_gdch_p384.json", gdchPayload(caCertPath, p384PKCS8, tokenURI))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
		assertAllOptionBuildersReject(t, &Config{QuotaProject: "billing-proj"})
		assertAllOptionBuildersReject(t, &Config{ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com"})
	})
}

func TestGDCHTokenURIAndTLS12Validation(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	p256PEM, caCertPath := generateECDSAP256KeyAndCACert(t)
	const secretSentinel = "GDCH_TOKEN_URI_SECRET_8821"

	invalidURIs := []struct {
		name string
		uri  string
	}{
		{name: "cleartext http remote", uri: "http://sts.gdch.example/" + secretSentinel},
		{name: "cleartext http loopback", uri: "http://127.0.0.1:8080/" + secretSentinel},
		{name: "empty", uri: ""},
		{name: "userinfo", uri: "https://user:" + secretSentinel + "@sts.gdch.example/authenticate"},
		{name: "query", uri: "https://sts.gdch.example/authenticate?k=" + secretSentinel},
		{name: "fragment", uri: "https://sts.gdch.example/authenticate#" + secretSentinel},
		{name: "leading space", uri: " https://sts.gdch.example/" + secretSentinel},
		{name: "embedded space", uri: "https://sts.gdch.example/a " + secretSentinel},
		{name: "control char", uri: "https://sts.gdch.example/\n" + secretSentinel},
		{name: "backslash", uri: "https://sts.gdch.example\\" + secretSentinel},
		{name: "missing host", uri: "https:///" + secretSentinel},
		{name: "invalid port", uri: "https://sts.gdch.example:99999/" + secretSentinel},
		{name: "empty port", uri: "https://sts.gdch.example:/" + secretSentinel},
	}

	for _, tc := range invalidURIs {
		t.Run("credentials-file rejects token_uri "+tc.name, func(t *testing.T) {
			credFile := writeJSONCredFile(t, "gdch_bad_uri.json", gdchPayload(caCertPath, p256PEM, tc.uri))
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for token_uri %s, want error", tc.name)
			}
			if strings.Contains(err.Error(), secretSentinel) {
				t.Errorf("Validate() error leaked raw token_uri secret: %v", err)
			}
			assertAllOptionBuildersReject(t, cfg, secretSentinel)
		})
	}

	t.Run("nested gdch_service_account cleartext http token_uri rejected", func(t *testing.T) {
		nested := wrapImpersonated(
			"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			gdchPayload(caCertPath, p256PEM, "http://sts.gdch.example/"+secretSentinel),
		)
		credFile := writeJSONCredFile(t, "imp_gdch_http.json", nested)
		cfg := &Config{CredentialsFile: credFile}
		err := cfg.Validate()
		if err == nil {
			t.Fatal("Validate() succeeded for nested cleartext token_uri, want error")
		}
		if strings.Contains(err.Error(), secretSentinel) {
			t.Errorf("Validate() error leaked raw token_uri secret: %v", err)
		}
	})

	t.Run("ambient ADC cleartext http token_uri rejected", func(t *testing.T) {
		credFile := writeJSONCredFile(t, "adc_gdch_http.json", gdchPayload(caCertPath, p256PEM, "http://sts.gdch.example/"+secretSentinel))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
		assertAllOptionBuildersReject(t, &Config{QuotaProject: "billing-proj"}, secretSentinel)
		assertAllOptionBuildersReject(t, &Config{ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com"}, secretSentinel)
	})

	t.Run("GDCH token exchange preserves TLS 1.2 floor against TLS 1.1 server", func(t *testing.T) {
		var tls11Hits atomic.Int32
		tls11Server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tls11Hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"downgraded-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		tls11Server.TLS = &tls.Config{
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS11,
		}
		tls11Server.StartTLS()
		defer tls11Server.Close()

		srvCAPath := writeServerCACertPEM(t, tls11Server)
		credFile := writeJSONCredFile(t, "gdch_tls11.json", gdchPayload(srvCAPath, p256PEM, tls11Server.URL+"/authenticate"))

		bqServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer bqServer.Close()

		ctx := context.Background()
		for _, tc := range []struct {
			name  string
			setup func(t *testing.T) *Config
		}{
			{
				name: "credentials-file",
				setup: func(*testing.T) *Config {
					return &Config{CredentialsFile: credFile, BigQueryEndpoint: bqServer.URL}
				},
			},
			{
				name: "ambient ADC",
				setup: func(t *testing.T) *Config {
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
					return &Config{BigQueryEndpoint: bqServer.URL}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := tls11Hits.Load()
				cfg := tc.setup(t)
				opts, cleanup, err := cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer cleanup()

				hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, opts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient: %v", err)
				}
				defer closeHC()

				resp, err := hc.Get(ep + "projects/p/datasets")
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("request against TLS 1.1 GDCH STS succeeded (status=%d), want TLS 1.2 handshake failure", resp.StatusCode)
				}
				if tls11Hits.Load() != before {
					t.Fatalf("TLS 1.1 GDCH STS handler was reached (%d hits), TLS 1.2 floor was bypassed", tls11Hits.Load()-before)
				}
			})
		}
	})

	t.Run("GDCH token exchange succeeds against TLS 1.2+ server via credentials-file and ambient ADC", func(t *testing.T) {
		var tls12Hits atomic.Int32
		tls12Server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tls12Hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"gdch-tls12-token","token_type":"Bearer","expires_in":3600}`))
		}))
		tls12Server.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		tls12Server.StartTLS()
		defer tls12Server.Close()

		srvCAPath := writeServerCACertPEM(t, tls12Server)
		credFile := writeJSONCredFile(t, "gdch_tls12.json", gdchPayload(srvCAPath, p256PEM, tls12Server.URL+"/authenticate"))

		var gotAuth atomic.Value
		bqServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		}))
		defer bqServer.Close()

		ctx := context.Background()
		for _, tc := range []struct {
			name  string
			setup func(t *testing.T) *Config
		}{
			{
				name: "credentials-file",
				setup: func(*testing.T) *Config {
					return &Config{CredentialsFile: credFile, BigQueryEndpoint: bqServer.URL}
				},
			},
			{
				name: "ambient ADC",
				setup: func(t *testing.T) *Config {
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
					return &Config{BigQueryEndpoint: bqServer.URL}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := tls12Hits.Load()
				cfg := tc.setup(t)
				opts, cleanup, err := cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer cleanup()

				hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, opts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient: %v", err)
				}
				defer closeHC()

				resp, err := hc.Get(ep + "projects/p/datasets")
				if err != nil {
					t.Fatalf("request against TLS 1.2 GDCH STS failed: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				if tls12Hits.Load() != before+1 {
					t.Fatalf("TLS 1.2 GDCH STS hits = %d, want %d", tls12Hits.Load(), before+1)
				}
				if got, _ := gotAuth.Load().(string); got != "Bearer gdch-tls12-token" {
					t.Fatalf("Authorization = %q, want %q", got, "Bearer gdch-tls12-token")
				}
			})
		}
	})

	t.Run("GDCH CA root pool is scoped strictly to GDCH token_uri host:port", func(t *testing.T) {
		gdchSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"gdch-inner-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer gdchSrv.Close()

		// Start a second TLS server reusing the exact same server certificate on a
		// different port to simulate an unrelated host sharing the transport (e.g.,
		// an impersonation endpoint). Because gdchRoots is keyed by host:port, the
		// outer impersonation hop must NOT inherit the GDCH CA trust root.
		otherSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accessToken":"should-not-trust","expireTime":"2099-01-01T00:00:00Z"}`))
		}))
		otherSrv.TLS = &tls.Config{
			Certificates: gdchSrv.TLS.Certificates,
			MinVersion:   tls.VersionTLS12,
		}
		otherSrv.StartTLS()
		defer otherSrv.Close()

		srvCAPath := writeServerCACertPEM(t, gdchSrv)
		nested := wrapImpersonated(
			otherSrv.URL+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			gdchPayload(srvCAPath, p256PEM, gdchSrv.URL+"/authenticate"),
		)
		raw, err := json.Marshal(nested)
		if err != nil {
			t.Fatal(err)
		}
		info, err := inspectCredentialsChain(raw, "test")
		if err != nil {
			t.Fatalf("inspectCredentialsChain: %v", err)
		}
		creds, closeCreds, err := newGDCHSafeCredentials(
			info.credType,
			raw,
			credentials.DetectOptions{
				Scopes:           []string{bigqueryapi.BigqueryScope},
				STSAudience:      "https://bigquery.googleapis.com",
				UseSelfSignedJWT: true,
			},
			info.gdchRoots,
		)
		if err != nil {
			t.Fatalf("newGDCHSafeCredentials: %v", err)
		}
		defer closeCreds()

		// Inner GDCH token fetch succeeds against gdchSrv (trusted via gdchRoots),
		// then outer impersonation call to otherSrv must fail TLS verification
		// because the GDCH CA pool is NOT applied to otherSrv's host:port.
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("creds.Token succeeded against unrelated host using GDCH CA, want x509 trust failure")
		}
	})
}

func TestGDCHCACertPathValidation(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	p256PEM, caCertPath := generateECDSAP256KeyAndCACert(t)
	caCertPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatal(err)
	}
	const tokenURI = "https://sts.gdch.example/authenticate"
	const pemSecretSentinel = "NOT_A_PEM_SECRET_CONTENT_7731"

	dir := t.TempDir()
	nonPEMFile := filepath.Join(dir, "not_pem.txt")
	if err := os.WriteFile(nonPEMFile, []byte(pemSecretSentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	oversizedFile := filepath.Join(dir, "oversized.pem")
	oversizedContent := make([]byte, 0, maxCredentialsFileBytes+1)
	oversizedContent = append(oversizedContent, caCertPEM...)
	oversizedContent = append(oversizedContent, bytes.Repeat([]byte("\n"), maxCredentialsFileBytes+1-len(caCertPEM))...)
	if err := os.WriteFile(oversizedFile, oversizedContent, 0o600); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "ca_dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		caPath     string
		wantSubstr string
		forbidden  []string
	}{
		{name: "empty path", caPath: ""},
		{name: "blank path", caPath: "   "},
		{name: "NUL byte path", caPath: filepath.Join(dir, "bad\x00.pem")},
		{name: "missing file", caPath: filepath.Join(dir, "missing.pem")},
		{name: "directory path", caPath: subDir},
		{name: "non-PEM file", caPath: nonPEMFile, forbidden: []string{pemSecretSentinel}},
		{name: "oversized >1 MiB file", caPath: oversizedFile, wantSubstr: "exceeds maximum size"},
	}

	for _, tc := range cases {
		t.Run("credentials-file rejects "+tc.name, func(t *testing.T) {
			credFile := writeJSONCredFile(t, "gdch_bad_ca.json", gdchPayload(tc.caPath, p256PEM, tokenURI))
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for %s, want error", tc.name)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("Validate() error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
			for _, f := range tc.forbidden {
				if strings.Contains(err.Error(), f) {
					t.Errorf("Validate() error leaked secret %q: %v", f, err)
				}
			}
			assertAllOptionBuildersReject(t, cfg, tc.forbidden...)
		})
	}

	t.Run("nested gdch_service_account rejects non-PEM ca_cert_path", func(t *testing.T) {
		nested := wrapImpersonated(
			"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			gdchPayload(nonPEMFile, p256PEM, tokenURI),
		)
		credFile := writeJSONCredFile(t, "imp_gdch_bad_ca.json", nested)
		cfg := &Config{CredentialsFile: credFile}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate() succeeded for nested non-PEM ca_cert_path, want error")
		}
	})

	t.Run("ambient ADC rejects non-PEM and oversized ca_cert_path", func(t *testing.T) {
		for _, path := range []string{nonPEMFile, oversizedFile} {
			credFile := writeJSONCredFile(t, "adc_gdch_bad_ca.json", gdchPayload(path, p256PEM, tokenURI))
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
			assertAllOptionBuildersReject(t, &Config{QuotaProject: "billing-proj"}, pemSecretSentinel)
		}
	})
}

func TestImpersonatedServiceAccountUniverseAndChainValidation(t *testing.T) {
	const gduImpURL = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken"
	const sovImpURL = "https://iamcredentials.sovereign.example/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken"

	authUser := func(universe string) map[string]any {
		m := map[string]any{
			"type":          "authorized_user",
			"client_id":     "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
		}
		if universe != "" {
			m["universe_domain"] = universe
		}
		return m
	}

	t.Run("ambient ADC sovereign impersonated_service_account enforces universe across all builders", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		sovImpFile := writeJSONCredFile(t, "adc_sov_imp.json", wrapImpersonated(sovImpURL, "", authUser("sovereign.example")))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovImpFile)

		// Default GDU must fail closed across all builders (both without and with -impersonate-service-account).
		assertAllOptionBuildersReject(t, &Config{QuotaProject: "billing-proj"})
		assertAllOptionBuildersReject(t, &Config{ImpersonateServiceAccount: "outer@test-proj.iam.gserviceaccount.com"})

		// Matching -universe-domain succeeds and derives sovereign endpoints.
		ctx := context.Background()
		for _, tc := range []struct {
			name string
			cfg  *Config
		}{
			{name: "flag + quota-project", cfg: &Config{QuotaProject: "billing-proj", UniverseDomain: "sovereign.example"}},
			{name: "flag + impersonate-service-account", cfg: &Config{ImpersonateServiceAccount: "outer@test-proj.iam.gserviceaccount.com", UniverseDomain: "sovereign.example"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bqOpts, closeBQ, err := tc.cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer closeBQ()
				_, bqEP, closeBQHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient(BQ): %v", err)
				}
				defer closeBQHC()
				if want := "https://bigquery.sovereign.example/bigquery/v2/"; bqEP != want {
					t.Errorf("BQ endpoint = %q, want %q", bqEP, want)
				}

				_, closeWrite, err := tc.cfg.BigQueryWriteOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryWriteOptions: %v", err)
				}
				defer closeWrite()

				stOpts, closeSt, err := tc.cfg.StorageOptions(ctx, nil)
				if err != nil {
					t.Fatalf("StorageOptions: %v", err)
				}
				defer closeSt()
				_, stEP, closeStHC, err := googlehttp.NewClient(ctx, []string{defaultStorageReadOnlyScope}, stOpts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient(Storage): %v", err)
				}
				defer closeStHC()
				if want := "https://storage.sovereign.example"; stEP != want {
					t.Errorf("Storage endpoint = %q, want %q", stEP, want)
				}
			})
		}

		// Matching GOOGLE_CLOUD_UNIVERSE_DOMAIN with zero flags also succeeds.
		t.Run("env GOOGLE_CLOUD_UNIVERSE_DOMAIN with zero Config", func(t *testing.T) {
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
			cfg := &Config{}
			bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
			if err != nil {
				t.Fatalf("BigQueryRESTOptions: %v", err)
			}
			defer closeBQ()
			_, bqEP, closeBQHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
			if err != nil {
				t.Fatalf("googlehttp.NewClient(BQ): %v", err)
			}
			defer closeBQHC()
			if want := "https://bigquery.sovereign.example/bigquery/v2/"; bqEP != want {
				t.Errorf("BQ endpoint = %q, want %q", bqEP, want)
			}
		})
	})

	t.Run("asymmetric parent and child universe mismatches rejected", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		cases := []struct {
			name    string
			payload map[string]any
		}{
			{
				name:    "top sovereign + child default GDU omitted",
				payload: wrapImpersonated(sovImpURL, "sovereign.example", authUser("")),
			},
			{
				name:    "top explicit googleapis.com + child sovereign",
				payload: wrapImpersonated(gduImpURL, "googleapis.com", authUser("sovereign.example")),
			},
			{
				name: "mid-chain hop sovereign + leaf default GDU omitted",
				payload: wrapImpersonated(sovImpURL, "",
					wrapImpersonated(sovImpURL, "sovereign.example", authUser("")),
				),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				credFile := writeJSONCredFile(t, "asymmetric.json", tc.payload)
				cfg := &Config{CredentialsFile: credFile}
				if err := cfg.Validate(); err == nil {
					t.Fatalf("Validate() succeeded for %s, want universe conflict error", tc.name)
				}
				assertAllOptionBuildersReject(t, cfg)

				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
				assertAllOptionBuildersReject(t, &Config{QuotaProject: "billing-proj"})
			})
		}

		t.Run("valid multi-hop chain with omitted outer hops promotes leaf sovereign universe", func(t *testing.T) {
			credFile := writeJSONCredFile(t, "valid_multihop.json",
				wrapImpersonated(sovImpURL, "",
					wrapImpersonated(sovImpURL, "", authUser("Sovereign.Example")),
				),
			)
			cfg := &Config{CredentialsFile: credFile}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			ctx := context.Background()
			bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
			if err != nil {
				t.Fatalf("BigQueryRESTOptions: %v", err)
			}
			defer closeBQ()
			_, bqEP, closeBQHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
			if err != nil {
				t.Fatalf("googlehttp.NewClient: %v", err)
			}
			defer closeBQHC()
			if want := "https://bigquery.sovereign.example/bigquery/v2/"; bqEP != want {
				t.Errorf("BQ endpoint = %q, want %q", bqEP, want)
			}
		})
	})

	t.Run("service_account_impersonation_url scheme syntax and universe enforcement", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		const secretSentinel = "IMP_URL_SECRET_5543"

		cases := []struct {
			name    string
			payload map[string]any
			wantErr string
		}{
			{
				name:    "cleartext http url",
				payload: wrapImpersonated("http://iamcredentials.googleapis.com/"+secretSentinel, "", authUser("")),
			},
			{
				name:    "userinfo in url",
				payload: wrapImpersonated("https://u:"+secretSentinel+"@iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
			},
			{
				name:    "query in url",
				payload: wrapImpersonated(gduImpURL+"?token="+secretSentinel, "", authUser("")),
			},
			{
				name:    "fragment in url",
				payload: wrapImpersonated(gduImpURL+"#"+secretSentinel, "", authUser("")),
			},
			{
				name:    "whitespace in url",
				payload: wrapImpersonated(" "+gduImpURL, "", authUser("")),
			},
			{
				name:    "empty url",
				payload: wrapImpersonated("", "", authUser("")),
			},
			{
				name:    "cross-universe sovereign url with default GDU credentials",
				payload: wrapImpersonated(sovImpURL, "", authUser("")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name:    "cross-universe GDU url with sovereign child credentials",
				payload: wrapImpersonated(gduImpURL, "", authUser("sovereign.example")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name:    "cross-universe GDU url with sovereign top-level credentials",
				payload: wrapImpersonated(gduImpURL, "sovereign.example", authUser("sovereign.example")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name:    "cross-universe mTLS GDU url with sovereign credentials",
				payload: wrapImpersonated("https://iamcredentials.mtls.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("sovereign.example")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name:    "cross-universe regional GDU url with sovereign credentials",
				payload: wrapImpersonated("https://us-central1-iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("sovereign.example")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name:    "empty trailing-dot iamcredentials universe",
				payload: wrapImpersonated("https://iamcredentials./v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "empty trailing-dot regional iamcredentials universe",
				payload: wrapImpersonated("https://us-central1-iamcredentials./v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "empty trailing-dot mtls iamcredentials universe",
				payload: wrapImpersonated("https://iamcredentials.mtls./v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "single-label iamcredentials universe",
				payload: wrapImpersonated("https://iamcredentials.localhost/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "leading hyphen iamcredentials host with sovereign credentials",
				payload: wrapImpersonated("https://-iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("sovereign.example")),
				wantErr: "invalid universe host",
			},
			{
				name:    "leading dot iamcredentials host with sovereign credentials",
				payload: wrapImpersonated("https://.iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("sovereign.example")),
				wantErr: "invalid universe host",
			},
			{
				name:    "empty label before dot-subdomain iamcredentials host",
				payload: wrapImpersonated("https://sub..iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "leading hyphen label before regional iamcredentials host",
				payload: wrapImpersonated("https://a.-iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "double trailing dot on iamcredentials host",
				payload: wrapImpersonated("https://iamcredentials.googleapis.com../v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("")),
				wantErr: "invalid universe host",
			},
			{
				name:    "dot-subdomain cross-universe GDU url with sovereign credentials",
				payload: wrapImpersonated("https://sub.iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("sovereign.example")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name:    "dot-subdomain cross-universe mTLS GDU url with sovereign credentials",
				payload: wrapImpersonated("https://sub.iamcredentials.mtls.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken", "", authUser("sovereign.example")),
				wantErr: "conflicts with credential universe_domain",
			},
			{
				name: "mid-chain cross-universe url",
				payload: wrapImpersonated(sovImpURL, "",
					wrapImpersonated(gduImpURL, "", authUser("sovereign.example")),
				),
				wantErr: "conflicts with credential universe_domain",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				credFile := writeJSONCredFile(t, "bad_imp_url.json", tc.payload)
				cfg := &Config{CredentialsFile: credFile}
				err := cfg.Validate()
				if err == nil {
					t.Fatalf("Validate() succeeded for %s, want error", tc.name)
				}
				if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Validate() error = %q, want substring %q", err.Error(), tc.wantErr)
				}
				if strings.Contains(err.Error(), secretSentinel) {
					t.Errorf("Validate() error leaked raw impersonation URL secret: %v", err)
				}
			})
		}
	})

	t.Run("nested chain depth limit and malformed source_credentials fail closed", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		buildChain := func(hops int, leaf map[string]any) map[string]any {
			cur := leaf
			for range hops {
				cur = wrapImpersonated(gduImpURL, "", cur)
			}
			return cur
		}

		t.Run("depth 8 succeeds", func(t *testing.T) {
			credFile := writeJSONCredFile(t, "depth8.json", buildChain(8, authUser("")))
			cfg := &Config{CredentialsFile: credFile}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil for 8-hop chain", err)
			}
		})

		t.Run("depth 9 fails closed for credentials-file and ambient ADC", func(t *testing.T) {
			credFile := writeJSONCredFile(t, "depth9.json", buildChain(9, authUser("")))
			cfg := &Config{CredentialsFile: credFile}
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate() succeeded for 9-hop chain, want depth limit error")
			}
			assertAllOptionBuildersReject(t, cfg)

			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
			assertAllOptionBuildersReject(t, &Config{QuotaProject: "billing-proj"})
		})

		t.Run("depth 10 with invalid leaf universe fails closed", func(t *testing.T) {
			credFile := writeJSONCredFile(t, "depth10_bad_leaf.json", buildChain(10, authUser("https://evil.invalid/path")))
			cfg := &Config{CredentialsFile: credFile}
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate() succeeded for 10-hop chain with invalid leaf universe_domain, want error")
			}
		})

		badSources := []struct {
			name string
			raw  string
		}{
			{
				name: "missing source_credentials",
				raw:  `{"type":"impersonated_service_account","service_account_impersonation_url":"` + gduImpURL + `"}`,
			},
			{
				name: "null source_credentials",
				raw:  `{"type":"impersonated_service_account","service_account_impersonation_url":"` + gduImpURL + `","source_credentials":null}`,
			},
			{
				name: "non-object source_credentials",
				raw:  `{"type":"impersonated_service_account","service_account_impersonation_url":"` + gduImpURL + `","source_credentials":"bad"}`,
			},
			{
				name: "missing source_credentials type",
				raw:  `{"type":"impersonated_service_account","service_account_impersonation_url":"` + gduImpURL + `","source_credentials":{"client_id":"cid"}}`,
			},
			{
				name: "unsupported source_credentials type",
				raw:  `{"type":"impersonated_service_account","service_account_impersonation_url":"` + gduImpURL + `","source_credentials":{"type":"unknown_custom_cred"}}`,
			},
		}

		for _, tc := range badSources {
			t.Run(tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "bad_src.json")
				if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
					t.Fatal(err)
				}
				cfg := &Config{CredentialsFile: path}
				if err := cfg.Validate(); err == nil {
					t.Fatalf("Validate() succeeded for %s, want error", tc.name)
				}
			})
		}
	})
}

func TestZeroFlagAmbientADCPolicyAndLazyValidation(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	t.Run("sliceHasAuthOption recognizes WithHTTPClient and WithGRPCConn", func(t *testing.T) {
		if !sliceHasAuthOption([]option.ClientOption{option.WithHTTPClient(http.DefaultClient)}) {
			t.Error("sliceHasAuthOption(option.WithHTTPClient) = false, want true")
		}
		if !sliceHasAuthOption([]option.ClientOption{option.WithGRPCConn(nil)}) {
			t.Error("sliceHasAuthOption(option.WithGRPCConn) = false, want true")
		}
	})

	t.Run("zero-flag sovereign nested impersonated ADC fails universe check across builders", func(t *testing.T) {
		credFile := writeJSONCredFile(t, "sov_imp_adc.json", wrapImpersonated(
			"https://iamcredentials.sovereign.example/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			map[string]any{
				"type":            "authorized_user",
				"client_id":       "cid",
				"client_secret":   "csec",
				"refresh_token":   "rtok",
				"universe_domain": "sovereign.example",
			},
		))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
		ctx := context.Background()
		cfg := &Config{}

		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions returned eager error (want lazy): %v", err)
		}
		defer closeBQ()
		if _, _, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...); err == nil {
			closeHC()
			t.Fatal("googlehttp.NewClient(BQ) succeeded for zero-flag sovereign impersonated ADC, want universe domain error")
		} else if !strings.Contains(strings.ToLower(err.Error()), "universe") {
			t.Errorf("googlehttp.NewClient(BQ) error = %v, want universe mismatch", err)
		}
		if _, err := bigqueryapi.NewService(ctx, bqOpts...); err == nil {
			t.Fatal("bigqueryapi.NewService succeeded for zero-flag sovereign impersonated ADC, want universe domain error")
		}

		stOpts, closeSt, err := cfg.StorageOptions(ctx, nil)
		if err != nil {
			t.Fatalf("StorageOptions returned eager error (want lazy): %v", err)
		}
		defer closeSt()
		if _, _, closeHC, err := googlehttp.NewClient(ctx, []string{defaultStorageReadOnlyScope}, stOpts...); err == nil {
			closeHC()
			t.Fatal("googlehttp.NewClient(Storage) succeeded for zero-flag sovereign impersonated ADC, want universe domain error")
		}

		wOpts, closeW, err := cfg.BigQueryWriteOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryWriteOptions returned eager error (want lazy): %v", err)
		}
		defer closeW()
		if len(wOpts) == 0 {
			t.Fatal("BigQueryWriteOptions returned empty options for zero-flag ambient ADC")
		}
		if _, _, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryInsertdataScope}, wOpts...); err == nil {
			closeHC()
			t.Fatal("BigQueryWriteOptions creds accepted sovereign impersonated ADC under default GDU")
		}
	})

	t.Run("zero-flag cleartext http impersonation ADC fails before sending source bearer token", func(t *testing.T) {
		var cleartextHits atomic.Int32
		clearSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			cleartextHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accessToken":"leaked","expireTime":"2099-01-01T00:00:00Z"}`))
		}))
		defer clearSrv.Close()

		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"SECRET_SRC_BEARER_7788","token_type":"Bearer","expires_in":3600}`))
		}))
		defer tokenSrv.Close()

		credFile := writeJSONCredFile(t, "clear_imp_adc.json", wrapImpersonated(
			clearSrv.URL+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			map[string]any{
				"type":                          "external_account",
				"audience":                      "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/pr",
				"subject_token_type":            "urn:ietf:params:oauth:token-type:jwt",
				"token_url":                     tokenSrv.URL,
				"credential_source":             map[string]any{"file": writeJSONCredFile(t, "subj.txt", map[string]any{"k": "v"})},
				"service_account_impersonation": map[string]any{},
			},
		))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
		ctx := context.Background()
		cfg := &Config{}

		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions returned eager error (want lazy): %v", err)
		}
		defer closeBQ()
		if hc, _, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...); err == nil {
			defer closeHC()
			if resp, reqErr := hc.Get(clearSrv.URL + "/probe"); reqErr == nil {
				_ = resp.Body.Close()
			}
			t.Fatal("googlehttp.NewClient succeeded for zero-flag cleartext http impersonated ADC")
		}
		if cleartextHits.Load() != 0 {
			t.Fatalf("cleartext impersonation server received %d requests, want 0", cleartextHits.Load())
		}
	})

	t.Run("zero-flag valid ambient GDCH ADC succeeds with STSAudience and scoped CA", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		var stsHits atomic.Int32
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stsHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"zero-flag-gdch-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()

		caPath := writeServerCACertPEM(t, stsSrv)
		credFile := writeJSONCredFile(t, "zero_flag_gdch.json", gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		var gotAuth atomic.Value
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		ctx := context.Background()
		cfg := &Config{}
		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer closeBQ()

		hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(zero-flag valid GDCH): %v", err)
		}
		defer closeHC()
		if ep != "" {
			t.Errorf("endpoint = %q, want empty so default mTLS endpoint selection stays intact", ep)
		}
		resp, err := hc.Get(apiSrv.URL + "/bigquery/v2/projects/p/datasets")
		if err != nil {
			t.Fatalf("GET with zero-flag GDCH ADC: %v", err)
		}
		_ = resp.Body.Close()
		if stsHits.Load() != 1 {
			t.Errorf("stsHits = %d, want 1", stsHits.Load())
		}
		if got, _ := gotAuth.Load().(string); got != "Bearer zero-flag-gdch-tok" {
			t.Errorf("Authorization = %q, want Bearer zero-flag-gdch-tok", got)
		}
	})

	t.Run("zero-flag WithHTTPClient and WithGRPCConn extraOpts short-circuit ambient ADC", func(t *testing.T) {
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "nonexistent.json"))
		ctx := context.Background()
		cfg := &Config{}

		httpOpt := option.WithHTTPClient(http.DefaultClient)
		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx, httpOpt)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(WithHTTPClient): %v", err)
		}
		defer closeBQ()
		if len(bqOpts) != 1 {
			t.Fatalf("len(bqOpts) = %d, want 1 (unchanged extraOpts)", len(bqOpts))
		}

		grpcOpt := option.WithGRPCConn(nil)
		wOpts, closeW, err := cfg.BigQueryWriteOptions(ctx, grpcOpt)
		if err != nil {
			t.Fatalf("BigQueryWriteOptions(WithGRPCConn): %v", err)
		}
		defer closeW()
		if len(wOpts) != 1 {
			t.Fatalf("len(wOpts) = %d, want 1 (unchanged extraOpts)", len(wOpts))
		}
	})

	t.Run("concurrent lazy ambient credentials load and cleanup is race-free", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"concurrent-gdch-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()

		caPath := writeServerCACertPEM(t, stsSrv)
		credFile := writeJSONCredFile(t, "concurrent_gdch.json", gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		creds, cleanup := newLazyValidatedAmbientCredentials(context.Background(), []string{bigqueryapi.BigqueryScope}, "", "https://bigquery.googleapis.com", "")
		ctx := context.Background()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = creds.UniverseDomain(ctx)
				_, _ = creds.Token(ctx)
			}()
		}
		close(start)
		wg.Wait()
		cleanup()
		cleanup()

		// Cleanup before first load must fail closed and never open TLS connections.
		var earlyHits atomic.Int32
		earlySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			earlyHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"early-gdch-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer earlySrv.Close()
		earlyCAPath := writeServerCACertPEM(t, earlySrv)
		earlyCredFile := writeJSONCredFile(t, "early_cleanup_gdch.json", gdchPayload(earlyCAPath, p256PEM, earlySrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", earlyCredFile)

		credsEarly, cleanupEarly := newLazyValidatedAmbientCredentials(context.Background(), []string{bigqueryapi.BigqueryScope}, "", "https://bigquery.googleapis.com", "")
		cleanupEarly()
		if _, err := credsEarly.UniverseDomain(ctx); err == nil {
			t.Fatal("UniverseDomain after early cleanup succeeded, want error")
		}
		if _, err := credsEarly.Token(ctx); err == nil {
			t.Fatal("Token after early cleanup succeeded, want error")
		}
		if earlyHits.Load() != 0 {
			t.Fatalf("early cleanup dialed STS %d times, want 0", earlyHits.Load())
		}
	})

	t.Run("zero-flag ambient ADC disables detached async token refresh on stale tokens", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		var stsCalls atomic.Int32
		var secondCtxCanceled atomic.Bool
		secondEntered := make(chan struct{})
		releaseSecond := make(chan struct{})

		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			n := stsCalls.Add(1)
			if n == 1 {
				w.Header().Set("Content-Type", "application/json")
				// 120s is inside cloud.google.com/go/auth's 3m45s stale refresh window.
				_, _ = w.Write([]byte(`{"access_token":"stale-window-tok","token_type":"Bearer","expires_in":120}`))
				return
			}
			if n == 2 {
				close(secondEntered)
				select {
				case <-r.Context().Done():
					secondCtxCanceled.Store(true)
					return
				case <-releaseSecond:
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"refreshed-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()
		defer close(releaseSecond)

		caPath := writeServerCACertPEM(t, stsSrv)
		credFile := writeJSONCredFile(t, "stale_gdch.json", gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		ctx := context.Background()
		bqOpts, closeBQ, err := (&Config{}).BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		hc, _, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
		if err != nil {
			closeBQ()
			t.Fatalf("googlehttp.NewClient: %v", err)
		}

		resp1, err := hc.Get(apiSrv.URL + "/first")
		if err != nil {
			closeHC()
			closeBQ()
			t.Fatalf("first GET: %v", err)
		}
		_ = resp1.Body.Close()

		reqCtx, cancelReq := context.WithCancel(ctx)
		req2, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiSrv.URL+"/second", nil)
		if err != nil {
			cancelReq()
			closeHC()
			closeBQ()
			t.Fatal(err)
		}
		done2 := make(chan error, 1)
		go func() {
			r, doErr := hc.Do(req2)
			if r != nil {
				_ = r.Body.Close()
			}
			done2 <- doErr
		}()

		select {
		case <-secondEntered:
		case <-time.After(5 * time.Second):
			cancelReq()
			closeHC()
			closeBQ()
			t.Fatal("timed out waiting for second STS token refresh request")
		}
		cancelReq()

		select {
		case err2 := <-done2:
			if err2 == nil {
				t.Error("second GET succeeded after request context cancellation, want synchronous refresh cancellation")
			}
		case <-time.After(5 * time.Second):
			closeHC()
			closeBQ()
			t.Fatal("second GET did not exit after request context cancellation")
		}

		closeHC()
		closeBQ()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if secondCtxCanceled.Load() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !secondCtxCanceled.Load() {
			t.Error("second STS request context was not canceled with RPC context (detached background refresh detected)")
		}

		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		if strings.Contains(stacks, "tokenAsync") {
			t.Fatalf("found detached tokenAsync goroutine after ctx cancel and cleanup")
		}
	})

	t.Run("cleanup racing with in-flight lazy ambient token exchange fails closed", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		inFlight := make(chan struct{})
		releaseSTS := make(chan struct{})

		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case <-inFlight:
			default:
				close(inFlight)
			}
			select {
			case <-r.Context().Done():
				return
			case <-releaseSTS:
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"raced-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()
		defer close(releaseSTS)

		caPath := writeServerCACertPEM(t, stsSrv)
		credFile := writeJSONCredFile(t, "race_close_gdch.json", gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		creds, cleanup := newLazyValidatedAmbientCredentials(context.Background(), []string{bigqueryapi.BigqueryScope}, "", "https://bigquery.googleapis.com", "")
		errCh := make(chan error, 1)
		go func() {
			_, err := creds.Token(context.Background())
			errCh <- err
		}()

		select {
		case <-inFlight:
		case <-time.After(5 * time.Second):
			cleanup()
			t.Fatal("timed out waiting for in-flight STS token exchange")
		}
		cleanup()

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("Token() succeeded despite concurrent cleanup(), want closed error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("in-flight Token() did not abort when cleanup() ran")
		}
	})

	t.Run("zero-flag uppercase and mixed-case ambient ADC universe_domain passes RoundTrip", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"case-norm-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()
		caPath := writeServerCACertPEM(t, stsSrv)

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer case-norm-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		for _, tc := range []struct {
			name        string
			adcUniverse string
			extraOpts   []option.ClientOption
		}{
			{
				name:        "uppercase GOOGLEAPIS.COM with default zero-flag client",
				adcUniverse: "GOOGLEAPIS.COM",
			},
			{
				name:        "mixed-case Sovereign.Example with option.WithUniverseDomain",
				adcUniverse: "Sovereign.Example",
				extraOpts:   []option.ClientOption{option.WithUniverseDomain("sovereign.example")},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate")
				payload["universe_domain"] = tc.adcUniverse
				credFile := writeJSONCredFile(t, "case_adc.json", payload)
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

				ctx := context.Background()
				bqOpts, closeBQ, err := (&Config{}).BigQueryRESTOptions(ctx, tc.extraOpts...)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer closeBQ()

				hc, _, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient: %v", err)
				}
				defer closeHC()

				resp, err := hc.Get(apiSrv.URL + "/probe")
				if err != nil {
					t.Fatalf("GET with %s: %v", tc.name, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP status = %d, want 200", resp.StatusCode)
				}
			})
		}
	})

	t.Run("zero-flag whitespace option.WithUniverseDomain fails closed", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()
		caPath := writeServerCACertPEM(t, stsSrv)
		credFile := writeJSONCredFile(t, "ws_ud_gdch.json", gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		ctx := context.Background()
		bqOpts, closeBQ, err := (&Config{}).BigQueryRESTOptions(ctx, option.WithUniverseDomain("   "))
		if err != nil {
			t.Fatalf("BigQueryRESTOptions returned eager error: %v", err)
		}
		defer closeBQ()
		if _, _, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...); err == nil {
			closeHC()
			t.Fatal("googlehttp.NewClient succeeded with whitespace-only option.WithUniverseDomain, want error")
		} else if !strings.Contains(strings.ToLower(err.Error()), "universe domain") {
			t.Errorf("error = %q, want universe domain mismatch", err.Error())
		}
	})

	t.Run("zero-flag option.WithAudiences does not conflict with WithScopes", func(t *testing.T) {
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"aud-tok","token_type":"Bearer","expires_in":3600}`))
		}))
		defer stsSrv.Close()
		caPath := writeServerCACertPEM(t, stsSrv)
		credFile := writeJSONCredFile(t, "aud_gdch.json", gdchPayload(caPath, p256PEM, stsSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		ctx := context.Background()
		bqOpts, closeBQ, err := (&Config{}).BigQueryRESTOptions(ctx, option.WithAudiences("https://bigquery.googleapis.com/"))
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(WithAudiences): %v", err)
		}
		defer closeBQ()
		if _, err := bigqueryapi.NewService(ctx, bqOpts...); err != nil {
			t.Fatalf("bigqueryapi.NewService(WithAudiences) failed: %v", err)
		}
	})
}

func generateHostTLSChain(t *testing.T, hosts ...string) (caPEM []byte, caPool *x509.CertPool, certs map[string]tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-gdch-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool = x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}

	certs = make(map[string]tls.Certificate, len(hosts))
	for i, h := range hosts {
		srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		srvTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject:      pkix.Name{CommonName: h},
			DNSNames:     []string{h},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certs[h] = tls.Certificate{
			Certificate: [][]byte{srvDER, caDER},
			PrivateKey:  srvKey,
		}
	}
	return caPEM, caPool, certs
}

func startTestConnectProxy(t *testing.T, routes map[string]string, wantAuth string, rejectStatus int, trailingBytes string) (addr string, connects *atomic.Int32, gotAuth *atomic.Value) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	connects = &atomic.Int32{}
	gotAuth = &atomic.Value{}

	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				connects.Add(1)
				authHdr := req.Header.Get("Proxy-Authorization")
				gotAuth.Store(authHdr)
				if wantAuth != "" && authHdr != wantAuth {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				if rejectStatus != 0 {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				target := req.Host
				if mapped, ok := routes[target]; ok {
					target = mapped
				}
				upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = upstream.Close() }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+trailingBytes)
				_ = c.SetDeadline(time.Time{})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, upstream); done <- struct{}{} }()
				<-done
			}(clientConn)
		}
	}()
	return ln.Addr().String(), connects, gotAuth
}

func TestGDCHSafeCredentialsHTTPSProxySubprocess(t *testing.T) {
	if os.Getenv("GO_TEST_GDCH_PROXY_HELPER") != "1" {
		t.Skip("helper subprocess test")
	}
	credPath := os.Getenv("GO_TEST_GDCH_CRED_FILE")
	data, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("read cred file: %v", err)
	}
	info, err := inspectCredentialsChain(data, "subprocess cred")
	if err != nil {
		t.Fatalf("inspectCredentialsChain: %v", err)
	}
	creds, cleanup, err := newGDCHSafeCredentials(info.credType, data, credentials.DetectOptions{
		Scopes:           []string{cloudPlatformScope},
		STSAudience:      "https://bigquery.googleapis.com",
		UseSelfSignedJWT: true,
	}, info.gdchRoots)
	if err != nil {
		t.Fatalf("newGDCHSafeCredentials: %v", err)
	}
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tok, tokErr := creds.Token(ctx)
	if tokErr == nil {
		t.Fatalf("expected outer impersonation call to fail TLS verification under HTTPS_PROXY, but got token %q", tok.Value)
	}
}

func TestGDCHSafeCredentialsHTTPSProxyIsolation(t *testing.T) {
	p256PEM, _ := generateECDSAP256KeyAndCACert(t)
	const (
		stsHost   = "sts.gdch.test"
		otherHost = "other.gdch.test"
	)
	caPEM, caPool, hostCerts := generateHostTLSChain(t, stsHost, otherHost)
	caPath := filepath.Join(t.TempDir(), "gdch-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var stsHits, otherHits atomic.Int32
	gdchSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stsHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"gdch-proxied-tok","token_type":"Bearer","expires_in":3600}`))
	}))
	gdchSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{hostCerts[stsHost]},
		MinVersion:   tls.VersionTLS12,
	}
	gdchSrv.StartTLS()
	defer gdchSrv.Close()

	otherSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accessToken":"CROSS_HOST_TRUST_BYPASSED","expireTime":"2099-01-01T00:00:00Z"}`))
	}))
	otherSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{hostCerts[otherHost]},
		MinVersion:   tls.VersionTLS12,
	}
	otherSrv.StartTLS()
	defer otherSrv.Close()

	routes := map[string]string{
		stsHost + ":443":   gdchSrv.Listener.Addr().String(),
		otherHost + ":443": otherSrv.Listener.Addr().String(),
	}

	t.Run("fresh subprocess HTTPS_PROXY preserves per-host RootCAs isolation", func(t *testing.T) {
		credFile := writeJSONCredFile(t, "nested_gdch_proxy.json", wrapImpersonated(
			"https://"+otherHost+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			gdchPayload(caPath, p256PEM, "https://"+stsHost+"/authenticate"),
		))
		proxyAddr, connects, _ := startTestConnectProxy(t, routes, "", 0, "")

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestGDCHSafeCredentialsHTTPSProxySubprocess$")
		env := make([]string, 0, len(os.Environ())+5)
		for _, kv := range os.Environ() {
			upper := strings.ToUpper(kv)
			if strings.HasPrefix(upper, "HTTPS_PROXY=") || strings.HasPrefix(upper, "HTTP_PROXY=") || strings.HasPrefix(upper, "NO_PROXY=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			"GO_TEST_GDCH_PROXY_HELPER=1",
			"GO_TEST_GDCH_CRED_FILE="+credFile,
			"HTTPS_PROXY=http://"+proxyAddr,
			"NO_PROXY=",
		)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("HTTPS_PROXY subprocess failed: %v\noutput:\n%s", err, string(out))
		}
		if stsHits.Load() != 1 {
			t.Errorf("stsHits = %d, want 1 (inner GDCH STS must succeed through CONNECT proxy)", stsHits.Load())
		}
		if otherHits.Load() != 0 {
			t.Errorf("otherHits = %d, want 0 (GDCH RootCAs must not widen to unrelated host under HTTPS_PROXY)", otherHits.Load())
		}
		if connects.Load() < 2 {
			t.Errorf("proxy connects = %d, want >= 2 (both STS and outer hop must traverse proxy)", connects.Load())
		}
	})

	t.Run("dialTLSThroughProxy sends Basic auth enforces TLS 1.2+ and fails closed on bad proxy responses", func(t *testing.T) {
		const (
			proxyUser = "proxy-user"
			proxyPass = "PROXY_SECRET_8821"
		)
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(proxyUser+":"+proxyPass))
		proxyAddr, _, gotAuth := startTestConnectProxy(t, routes, wantAuth, 0, "")
		proxyURL, err := url.Parse("http://" + proxyUser + ":" + proxyPass + "@" + proxyAddr)
		if err != nil {
			t.Fatal(err)
		}

		ctx := context.Background()
		netDialer := &net.Dialer{Timeout: 5 * time.Second}
		proxyBaseTLS := googlehttp.CloneTLSConfigWithFloor(nil)
		conn, err := dialTLSThroughProxy(ctx, netDialer, proxyURL, "tcp", stsHost+":443", proxyBaseTLS, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: stsHost,
			RootCAs:    caPool,
		})
		if err != nil {
			t.Fatalf("dialTLSThroughProxy(valid auth): %v", err)
		}
		_ = conn.Close()
		if got, _ := gotAuth.Load().(string); got != wantAuth {
			t.Errorf("Proxy-Authorization = %q, want %q", got, wantAuth)
		}

		// TLS 1.1 target through proxy must be rejected.
		tls11Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		tls11Srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{hostCerts[stsHost]},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS11,
		}
		tls11Srv.StartTLS()
		defer tls11Srv.Close()

		tls11ProxyAddr, _, _ := startTestConnectProxy(t, map[string]string{stsHost + ":443": tls11Srv.Listener.Addr().String()}, "", 0, "")
		tls11ProxyURL, _ := url.Parse("http://" + tls11ProxyAddr)
		if c, err := dialTLSThroughProxy(ctx, netDialer, tls11ProxyURL, "tcp", stsHost+":443", proxyBaseTLS, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: stsHost,
			RootCAs:    caPool,
		}); err == nil {
			_ = c.Close()
			t.Fatal("dialTLSThroughProxy succeeded against TLS 1.1 target, want TLS 1.2 handshake failure")
		}

		// Non-200 proxy CONNECT response fails closed without leaking proxy password.
		badStatusAddr, _, _ := startTestConnectProxy(t, routes, "", http.StatusBadGateway, "")
		badStatusURL, _ := url.Parse("http://" + proxyUser + ":" + proxyPass + "@" + badStatusAddr)
		if c, err := dialTLSThroughProxy(ctx, netDialer, badStatusURL, "tcp", stsHost+":443", proxyBaseTLS, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: stsHost,
			RootCAs:    caPool,
		}); err == nil {
			_ = c.Close()
			t.Fatal("dialTLSThroughProxy succeeded on HTTP 502 CONNECT response")
		} else if strings.Contains(err.Error(), proxyPass) {
			t.Errorf("error leaked proxy password: %v", err)
		}

		// Unexpected trailing bytes after 200 CONNECT response fail closed.
		trailingAddr, _, _ := startTestConnectProxy(t, routes, "", 0, "SMUGGLED")
		trailingURL, _ := url.Parse("http://" + trailingAddr)
		if c, err := dialTLSThroughProxy(ctx, netDialer, trailingURL, "tcp", stsHost+":443", proxyBaseTLS, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: stsHost,
			RootCAs:    caPool,
		}); err == nil {
			_ = c.Close()
			t.Fatal("dialTLSThroughProxy succeeded despite trailing bytes after 200 CONNECT")
		} else if !strings.Contains(err.Error(), "trailing bytes") {
			t.Errorf("unexpected error for trailing bytes: %v", err)
		}

		// Unsupported proxy scheme fails closed.
		socksURL, _ := url.Parse("socks5://" + proxyUser + ":" + proxyPass + "@127.0.0.1:1080")
		if c, err := dialTLSThroughProxy(ctx, netDialer, socksURL, "tcp", stsHost+":443", proxyBaseTLS, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: stsHost,
		}); err == nil {
			_ = c.Close()
			t.Fatal("dialTLSThroughProxy succeeded for socks5 proxy scheme")
		} else if strings.Contains(err.Error(), proxyPass) {
			t.Errorf("socks5 error leaked proxy password: %v", err)
		}
	})
}

func externalAccountPayload(t *testing.T, tokenURL, universe string) map[string]any {
	t.Helper()
	subjectFile := filepath.Join(t.TempDir(), "subject_token.txt")
	if err := os.WriteFile(subjectFile, []byte("test-subject-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"type":               "external_account",
		"audience":           "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/pr",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
		"token_url":          tokenURL,
		"credential_source": map[string]any{
			"file": subjectFile,
		},
	}
	if universe != "" {
		m["universe_domain"] = universe
	}
	return m
}

func TestDefaultGDUCanonicalizationAndSovereignCasing(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("non-zero Config with top-level uppercase GOOGLEAPIS.COM ambient ADC passes RoundTrip", func(t *testing.T) {
		stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"top-gdu-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer stsSrv.Close()

		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer top-gdu-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"imp-gdu-tok","expireTime":%q}`, exp)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}

		credFile := writeJSONCredFile(t, "top_upper_gdu.json", externalAccountPayload(t, stsSrv.URL, "GOOGLEAPIS.COM"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		for _, tc := range []struct {
			name         string
			cfg          func(apiURL string) Config
			wantToken    string
			wantQuota    string
			useIAMRouter bool
		}{
			{
				name:      "CredentialsFile",
				cfg:       func(string) Config { return Config{CredentialsFile: credFile} },
				wantToken: "Bearer top-gdu-tok",
			},
			{
				name:      "QuotaProject",
				cfg:       func(string) Config { return Config{QuotaProject: "billing-proj"} },
				wantToken: "Bearer top-gdu-tok",
				wantQuota: "billing-proj",
			},
			{
				name:      "BigQueryEndpoint",
				cfg:       func(apiURL string) Config { return Config{BigQueryEndpoint: apiURL} },
				wantToken: "Bearer top-gdu-tok",
			},
			{
				name: "ImpersonateServiceAccount",
				cfg: func(string) Config {
					return Config{ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com"}
				},
				wantToken:    "Bearer imp-gdu-tok",
				useIAMRouter: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.useIAMRouter {
					restore := SetImpersonationHTTPTransport(func(base http.RoundTripper) http.RoundTripper {
						return rewriteHostTransport{base: base, target: iamURL}
					})
					defer restore()
				}

				var gotAuth, gotQuota string
				apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotAuth = r.Header.Get("Authorization")
					gotQuota = r.Header.Get("X-Goog-User-Project")
					w.WriteHeader(http.StatusOK)
				}))
				defer apiSrv.Close()

				ctx := context.Background()
				cfg := tc.cfg(apiSrv.URL)
				opts, cleanup, err := cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer cleanup()

				hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, opts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient: %v", err)
				}
				defer closeHC()

				reqURL := apiSrv.URL + "/probe"
				if ep != "" {
					reqURL = ep + "projects/p/datasets"
				}
				resp, err := hc.Get(reqURL)
				if err != nil {
					t.Fatalf("RoundTrip failed: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP status = %d, want 200", resp.StatusCode)
				}
				if gotAuth != tc.wantToken {
					t.Errorf("Authorization = %q, want %q", gotAuth, tc.wantToken)
				}
				if tc.wantQuota != "" && gotQuota != tc.wantQuota {
					t.Errorf("X-Goog-User-Project = %q, want %q", gotQuota, tc.wantQuota)
				}
			})
		}
	})

	t.Run("non-zero Config with nested impersonated_service_account uppercase GOOGLEAPIS.COM ambient ADC passes RoundTrip", func(t *testing.T) {
		stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"inner-source-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer stsSrv.Close()

		nestedIAMSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer inner-source-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"nested-gdu-tok","expireTime":%q}`, exp)
		}))
		defer nestedIAMSrv.Close()

		outerIAMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer nested-gdu-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"outer-imp-tok","expireTime":%q}`, exp)
		}))
		defer outerIAMSrv.Close()
		outerIAMURL, err := url.Parse(outerIAMSrv.URL)
		if err != nil {
			t.Fatal(err)
		}

		caPool := x509.NewCertPool()
		caPool.AddCert(nestedIAMSrv.Certificate())
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			}
		})

		nestedPayload := wrapImpersonated(
			nestedIAMSrv.URL+"/v1/projects/-/serviceAccounts/mid@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			externalAccountPayload(t, stsSrv.URL, "GOOGLEAPIS.COM"),
		)
		credFile := writeJSONCredFile(t, "nested_upper_gdu.json", nestedPayload)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		for _, tc := range []struct {
			name         string
			cfg          func(apiURL string) Config
			wantToken    string
			wantQuota    string
			useIAMRouter bool
		}{
			{
				name:      "zero-flag parity",
				cfg:       func(string) Config { return Config{} },
				wantToken: "Bearer nested-gdu-tok",
			},
			{
				name:      "CredentialsFile",
				cfg:       func(string) Config { return Config{CredentialsFile: credFile} },
				wantToken: "Bearer nested-gdu-tok",
			},
			{
				name:      "QuotaProject",
				cfg:       func(string) Config { return Config{QuotaProject: "billing-proj"} },
				wantToken: "Bearer nested-gdu-tok",
				wantQuota: "billing-proj",
			},
			{
				name:      "BigQueryEndpoint",
				cfg:       func(apiURL string) Config { return Config{BigQueryEndpoint: apiURL} },
				wantToken: "Bearer nested-gdu-tok",
			},
			{
				name: "ImpersonateServiceAccount",
				cfg: func(string) Config {
					return Config{ImpersonateServiceAccount: "outer@test-proj.iam.gserviceaccount.com"}
				},
				wantToken:    "Bearer outer-imp-tok",
				useIAMRouter: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.useIAMRouter {
					restore := SetImpersonationHTTPTransport(func(base http.RoundTripper) http.RoundTripper {
						return rewriteHostTransport{base: base, target: outerIAMURL}
					})
					defer restore()
				}

				var gotAuth, gotQuota string
				apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotAuth = r.Header.Get("Authorization")
					gotQuota = r.Header.Get("X-Goog-User-Project")
					w.WriteHeader(http.StatusOK)
				}))
				defer apiSrv.Close()

				ctx := context.Background()
				cfg := tc.cfg(apiSrv.URL)
				opts, cleanup, err := cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer cleanup()

				hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, opts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient: %v", err)
				}
				defer closeHC()

				reqURL := apiSrv.URL + "/probe"
				if ep != "" {
					reqURL = ep + "projects/p/datasets"
				}
				resp, err := hc.Get(reqURL)
				if err != nil {
					t.Fatalf("RoundTrip failed: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP status = %d, want 200", resp.StatusCode)
				}
				if gotAuth != tc.wantToken {
					t.Errorf("Authorization = %q, want %q", gotAuth, tc.wantToken)
				}
				if tc.wantQuota != "" && gotQuota != tc.wantQuota {
					t.Errorf("X-Goog-User-Project = %q, want %q", gotQuota, tc.wantQuota)
				}
			})
		}
	})

	t.Run("uppercase GOOGLEAPIS.COM credentials and flags preserve default mTLS endpoints", func(t *testing.T) {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")

		topUpperFile := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "GOOGLEAPIS.COM")
		nestedUpperFile := writeJSONCredFile(t, "mtls_nested_upper_gdu.json", wrapImpersonated(
			"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/mid@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			externalAccountPayload(t, "https://sts.googleapis.com/v1/token", "GOOGLEAPIS.COM"),
		))

		const (
			wantBQMTLS      = "https://bigquery.mtls.googleapis.com/bigquery/v2/"
			wantStorageMTLS = "https://storage.mtls.googleapis.com/storage/v1/"
		)

		for _, tc := range []struct {
			name    string
			cfg     Config
			adcFile string
			envUD   string
		}{
			{
				name: "credentials-file top-level GOOGLEAPIS.COM",
				cfg:  Config{CredentialsFile: topUpperFile},
			},
			{
				name: "credentials-file nested impersonated GOOGLEAPIS.COM",
				cfg:  Config{CredentialsFile: nestedUpperFile},
			},
			{
				name: "credentials-file top-level GOOGLEAPIS.COM with -universe-domain GOOGLEAPIS.COM",
				cfg:  Config{CredentialsFile: topUpperFile, UniverseDomain: "GOOGLEAPIS.COM"},
			},
			{
				name:    "-universe-domain GOOGLEAPIS.COM with uppercase ambient ADC",
				cfg:     Config{UniverseDomain: "GOOGLEAPIS.COM"},
				adcFile: topUpperFile,
			},
			{
				name:    "GOOGLE_CLOUD_UNIVERSE_DOMAIN=GOOGLEAPIS.COM with uppercase ambient ADC",
				cfg:     Config{},
				adcFile: topUpperFile,
				envUD:   "GOOGLEAPIS.COM",
			},
			{
				name:    "zero-flag with uppercase ambient ADC",
				cfg:     Config{},
				adcFile: topUpperFile,
			},
			{
				name:    "QuotaProject with uppercase ambient ADC",
				cfg:     Config{QuotaProject: "billing-proj"},
				adcFile: topUpperFile,
			},
			{
				name:    "ImpersonateServiceAccount with -universe-domain GOOGLEAPIS.COM and uppercase ambient ADC",
				cfg:     Config{ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com", UniverseDomain: "GOOGLEAPIS.COM"},
				adcFile: topUpperFile,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
				if tc.adcFile != "" {
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", tc.adcFile)
				}
				ctx := context.Background()

				bqOpts, closeBQ, err := tc.cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer closeBQ()

				bqSvc, err := bigqueryapi.NewService(ctx, bqOpts...)
				if err != nil {
					t.Fatalf("bigqueryapi.NewService under mTLS: %v", err)
				}
				if bqSvc.BasePath != wantBQMTLS {
					t.Errorf("bigqueryapi.Service.BasePath = %q, want %q", bqSvc.BasePath, wantBQMTLS)
				}

				_, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient(BQ) under mTLS: %v", err)
				}
				defer closeHC()
				if ep != "" {
					t.Errorf("googlehttp.NewClient(BQ) endpoint = %q, want empty for default mTLS", ep)
				}

				stOpts, closeSt, err := tc.cfg.StorageOptions(ctx, nil)
				if err != nil {
					t.Fatalf("StorageOptions: %v", err)
				}
				defer closeSt()

				stSvc, err := storageapi.NewService(ctx, stOpts...)
				if err != nil {
					t.Fatalf("storageapi.NewService under mTLS: %v", err)
				}
				if stSvc.BasePath != wantStorageMTLS {
					t.Errorf("storageapi.Service.BasePath = %q, want %q", stSvc.BasePath, wantStorageMTLS)
				}
			})
		}
	})

	t.Run("non-default mixed-case sovereign universe preserves exact JSON casing across explicit and ambient paths", func(t *testing.T) {
		const (
			exactSovJSON = "Apis-Tpclp.Goog"
			upperSovFlag = "APIS-TPCLP.GOOG"
			wantEndpoint = "https://bigquery.apis-tpclp.goog/bigquery/v2/"
		)

		stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"sov-casing-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer stsSrv.Close()

		nestedIAMSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"sov-nested-tok","expireTime":%q}`, exp)
		}))
		defer nestedIAMSrv.Close()

		caPool := x509.NewCertPool()
		caPool.AddCert(nestedIAMSrv.Certificate())
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			}
		})

		topSovFile := writeJSONCredFile(t, "sov_exact_casing.json", externalAccountPayload(t, stsSrv.URL, exactSovJSON))
		nestedSovFile := writeJSONCredFile(t, "sov_nested_casing.json", wrapImpersonated(
			nestedIAMSrv.URL+"/v1/projects/-/serviceAccounts/mid@sov-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			externalAccountPayload(t, stsSrv.URL, exactSovJSON),
		))

		extractCredsAndUniverse := func(t *testing.T, opts []option.ClientOption) (*auth.Credentials, string) {
			t.Helper()
			var (
				gotCreds *auth.Credentials
				gotUD    string
			)
			for _, opt := range opts {
				if opt == nil {
					continue
				}
				apply := reflect.ValueOf(opt).MethodByName("Apply")
				if !apply.IsValid() {
					continue
				}
				settings := reflect.New(apply.Type().In(0).Elem())
				apply.Call([]reflect.Value{settings})
				if ac := settings.Elem().FieldByName("AuthCredentials"); ac.IsValid() && !ac.IsNil() {
					gotCreds = ac.Interface().(*auth.Credentials)
				}
				if ud := settings.Elem().FieldByName("UniverseDomain"); ud.IsValid() && ud.String() != "" {
					gotUD = ud.String()
				}
			}
			return gotCreds, gotUD
		}

		for _, tc := range []struct {
			name      string
			cfg       Config
			adcFile   string
			wantToken string
		}{
			{
				name:      "explicit credentials-file",
				cfg:       Config{CredentialsFile: topSovFile, UniverseDomain: upperSovFlag},
				wantToken: "Bearer sov-casing-tok",
			},
			{
				name:      "top-level ambient ADC",
				cfg:       Config{UniverseDomain: upperSovFlag},
				adcFile:   topSovFile,
				wantToken: "Bearer sov-casing-tok",
			},
			{
				name:      "nested impersonated ambient ADC",
				cfg:       Config{UniverseDomain: upperSovFlag},
				adcFile:   nestedSovFile,
				wantToken: "Bearer sov-nested-tok",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.adcFile != "" {
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", tc.adcFile)
				}
				ctx := context.Background()

				bqOpts, closeBQ, err := tc.cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					t.Fatalf("BigQueryRESTOptions: %v", err)
				}
				defer closeBQ()

				creds, clientUD := extractCredsAndUniverse(t, bqOpts)
				if creds == nil {
					t.Fatal("expected AuthCredentials in BigQueryRESTOptions")
				}
				credUD, err := creds.UniverseDomain(ctx)
				if err != nil {
					t.Fatalf("creds.UniverseDomain: %v", err)
				}
				if credUD != exactSovJSON || clientUD != exactSovJSON {
					t.Fatalf("creds.UniverseDomain()=%q, clientUniverseDomain=%q, want exact JSON casing %q",
						credUD, clientUD, exactSovJSON)
				}

				apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != tc.wantToken {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					w.WriteHeader(http.StatusOK)
				}))
				defer apiSrv.Close()

				hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
				if err != nil {
					t.Fatalf("googlehttp.NewClient: %v", err)
				}
				defer closeHC()
				if ep != wantEndpoint {
					t.Errorf("derived BQ endpoint = %q, want %q", ep, wantEndpoint)
				}
				resp, err := hc.Get(apiSrv.URL + "/probe")
				if err != nil {
					t.Fatalf("RoundTrip with exact sovereign casing failed: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP status = %d, want 200", resp.StatusCode)
				}
			})
		}
	})
}

func TestExternalAccountImpersonationURLValidation(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	newExtPayload := func(impURL, universe string) map[string]any {
		p := externalAccountPayload(t, "https://sts.googleapis.com/v1/token", universe)
		if impURL != "" {
			p["service_account_impersonation_url"] = impURL
		}
		return p
	}

	invalidCases := []struct {
		name       string
		impURL     string
		universe   string
		wantSubstr string
	}{
		{
			name:       "cleartext http impersonation URL",
			impURL:     "http://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			wantSubstr: "https://",
		},
		{
			name:       "cross-universe impersonation URL on GDU",
			impURL:     "https://iamcredentials.other.universe/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			wantSubstr: "conflicts with credential universe_domain",
		},
		{
			name:       "GDU impersonation URL on sovereign external_account",
			impURL:     "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe:   "sovereign.example",
			wantSubstr: "conflicts with credential universe_domain",
		},
		{
			name:       "userinfo in impersonation URL",
			impURL:     "https://user:pass@iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			wantSubstr: "userinfo",
		},
	}

	for _, tc := range invalidCases {
		t.Run("top-level rejects "+tc.name, func(t *testing.T) {
			credFile := writeJSONCredFile(t, "ext_bad_imp.json", newExtPayload(tc.impURL, tc.universe))
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for %s, want error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("Validate() error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
			assertAllOptionBuildersReject(t, cfg)
		})

		t.Run("nested inside impersonated_service_account rejects "+tc.name, func(t *testing.T) {
			outerURL := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/outer@p.iam.gserviceaccount.com:generateAccessToken"
			if tc.universe != "" {
				outerURL = "https://iamcredentials." + tc.universe + "/v1/projects/-/serviceAccounts/outer@p.iam.gserviceaccount.com:generateAccessToken"
			}
			wrapped := wrapImpersonated(outerURL, tc.universe, newExtPayload(tc.impURL, tc.universe))
			credFile := writeJSONCredFile(t, "imp_ext_bad.json", wrapped)
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for nested %s, want error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("Validate() error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
			assertAllOptionBuildersReject(t, cfg)
		})

		t.Run("ambient ADC rejects "+tc.name, func(t *testing.T) {
			credFile := writeJSONCredFile(t, "ext_bad_adc.json", newExtPayload(tc.impURL, tc.universe))
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
			cfg := &Config{QuotaProject: "billing-proj"}
			if tc.universe != "" {
				cfg.UniverseDomain = tc.universe
			}
			assertAllOptionBuildersReject(t, cfg)
		})
	}

	validCases := []struct {
		name     string
		impURL   string
		universe string
	}{
		{
			name:   "empty impersonation URL",
			impURL: "",
		},
		{
			name:   "valid GDU HTTPS impersonation URL",
			impURL: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
		},
		{
			name:   "valid GDU REP impersonation URL",
			impURL: "https://iamcredentials.us-central1.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
		},
		{
			name:     "valid sovereign HTTPS impersonation URL",
			impURL:   "https://iamcredentials.sovereign.example/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "sovereign.example",
		},
	}

	for _, tc := range validCases {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			credFile := writeJSONCredFile(t, "ext_valid.json", newExtPayload(tc.impURL, tc.universe))
			cfg := &Config{CredentialsFile: credFile}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestImpersonationURLRegionalEndpointValidation(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	validCases := []struct {
		name     string
		url      string
		universe string
	}{
		{
			name:     "GDU REP host",
			url:      "https://iamcredentials.us-central1.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "GDU REP host with trailing dot",
			url:      "https://iamcredentials.europe-west4.rep.googleapis.com./v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "GDU REP with post-rep mtls",
			url:      "https://iamcredentials.us-central1.rep.mtls.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "GDU REP with pre-location mtls",
			url:      "https://iamcredentials.mtls.us-central1.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "sovereign REP host",
			url:      "https://iamcredentials.us-central1.rep.apis-tpclp.goog/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "apis-tpclp.goog",
		},
		{
			name:     "sovereign REP with post-rep mtls",
			url:      "https://iamcredentials.me-central2.rep.mtls.apis-tpclp.goog/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "apis-tpclp.goog",
		},
	}

	for _, tc := range validCases {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			if err := validateImpersonationURL(tc.url, tc.universe, "test"); err != nil {
				t.Fatalf("validateImpersonationURL(%q, %q) = %v, want nil", tc.url, tc.universe, err)
			}
		})
	}

	invalidCases := []struct {
		name     string
		url      string
		universe string
	}{
		{
			name:     "missing location label before rep",
			url:      "https://iamcredentials.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "multi-label location before rep",
			url:      "https://iamcredentials.a.b.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "leading hyphen location label",
			url:      "https://iamcredentials.-us-central1.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "missing universe after rep",
			url:      "https://iamcredentials.us-central1.rep./v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "double mtls around rep",
			url:      "https://iamcredentials.mtls.us-central1.rep.mtls.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "cross-universe REP host",
			url:      "https://iamcredentials.us-central1.rep.evil.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
		{
			name:     "hyphenated prefix with rep suffix",
			url:      "https://us-central1-iamcredentials.us-central1.rep.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
			universe: "googleapis.com",
		},
	}

	for _, tc := range invalidCases {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			if err := validateImpersonationURL(tc.url, tc.universe, "test"); err == nil {
				t.Fatalf("validateImpersonationURL(%q, %q) = nil, want error", tc.url, tc.universe)
			}
		})
	}
}

func TestGDCHSafeCredentialsRapidCancelledTokensNoRace(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	p256PEM, caCertPath := generateECDSAP256KeyAndCACert(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Hold accepted TCP connections open without speaking TLS so dialConnFor
	// goroutines remain in flight when each short-deadline Token(ctx) cancels.
	var (
		connsMu sync.Mutex
		conns   []net.Conn
	)
	doneAccept := make(chan struct{})
	go func() {
		defer close(doneAccept)
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
		}
	}()
	defer func() {
		_ = ln.Close()
		<-doneAccept
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()

	tokenURI := "https://" + ln.Addr().String() + "/authenticate"
	raw, err := json.Marshal(gdchPayload(caCertPath, p256PEM, tokenURI))
	if err != nil {
		t.Fatal(err)
	}
	info, err := inspectCredentialsChain(raw, "test")
	if err != nil {
		t.Fatalf("inspectCredentialsChain: %v", err)
	}

	creds, cleanup, err := newGDCHSafeCredentials(
		credentials.GDCHServiceAccount,
		raw,
		credentials.DetectOptions{STSAudience: "https://bigquery.googleapis.com"},
		info.gdchRoots,
	)
	if err != nil {
		t.Fatalf("newGDCHSafeCredentials: %v", err)
	}
	defer cleanup()

	for range 25 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
		_, _ = creds.Token(ctx)
		cancel()
	}
}

func TestGDCHSafeCredentialsRefusesRedirects(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	var targetHits atomic.Int32
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"redirected-tok","token_type":"Bearer","expires_in":3600}`)
	}))
	defer redirectTarget.Close()

	// Trust redirectTarget on defaultTransport so a missing CheckRedirect would
	// actually complete the redirected request instead of failing TLS verification.
	targetPool := x509.NewCertPool()
	targetPool.AddCert(redirectTarget.Certificate())
	cloneDefaultTransportForTest(t, func(tr *http.Transport) {
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    targetPool,
		}
	})

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("HTTP %d", status), func(t *testing.T) {
			targetHits.Store(0)
			stsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, redirectTarget.URL+"/steal", status)
			}))
			defer stsSrv.Close()

			caCertPath := writeServerCACertPEM(t, stsSrv)
			p256PEM, _ := generateECDSAP256KeyAndCACert(t)
			raw, err := json.Marshal(gdchPayload(caCertPath, p256PEM, stsSrv.URL+"/authenticate"))
			if err != nil {
				t.Fatal(err)
			}
			info, err := inspectCredentialsChain(raw, "test")
			if err != nil {
				t.Fatalf("inspectCredentialsChain: %v", err)
			}
			creds, cleanup, err := newGDCHSafeCredentials(
				credentials.GDCHServiceAccount,
				raw,
				credentials.DetectOptions{STSAudience: "https://bigquery.googleapis.com"},
				info.gdchRoots,
			)
			if err != nil {
				t.Fatalf("newGDCHSafeCredentials: %v", err)
			}
			defer cleanup()

			if _, err := creds.Token(context.Background()); err == nil {
				t.Fatalf("creds.Token() succeeded on HTTP %d redirect, want error", status)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("redirect target received %d requests on HTTP %d, want 0", got, status)
			}
		})
	}
}

func TestLazyAmbientCredentialsCloseCancelsBlockingMetadata(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	emptyDir := t.TempDir()
	t.Setenv("HOME", emptyDir)
	t.Setenv("XDG_CONFIG_HOME", emptyDir)
	t.Setenv("CLOUDSDK_CONFIG", emptyDir)
	t.Setenv("APPDATA", emptyDir)

	t.Run("close cancels blocking UniverseDomain and QuotaProjectID during load", func(t *testing.T) {
		inFlight := make(chan struct{}, 4)
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "universe-domain") {
				select {
				case inFlight <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				return
			}
			w.Header().Set("Metadata-Flavor", "Google")
			_, _ = io.WriteString(w, "ok")
		}))
		defer metaSrv.Close()

		t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(metaSrv.URL, "http://"))

		creds, closeLazy := newLazyValidatedAmbientCredentials(
			context.Background(),
			[]string{bigqueryapi.BigqueryScope},
			"",
			"https://bigquery.googleapis.com",
			"",
		)

		udErrCh := make(chan error, 1)
		go func() {
			_, err := creds.UniverseDomain(context.Background())
			udErrCh <- err
		}()
		qpErrCh := make(chan error, 1)
		go func() {
			_, err := creds.QuotaProjectID(context.Background())
			qpErrCh <- err
		}()

		select {
		case <-inFlight:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for GCE metadata universe-domain request")
		}

		closeDone := make(chan struct{})
		go func() {
			closeLazy()
			close(closeDone)
		}()

		select {
		case <-closeDone:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("closeLazy() blocked while load was waiting on GCE metadata")
		}

		for _, tc := range []struct {
			name string
			ch   <-chan error
		}{
			{name: "UniverseDomain", ch: udErrCh},
			{name: "QuotaProjectID", ch: qpErrCh},
		} {
			select {
			case err := <-tc.ch:
				if !errors.Is(err, errAmbientCredentialsClosed) {
					t.Errorf("%s error = %v, want %v", tc.name, err, errAmbientCredentialsClosed)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("%s did not unblock promptly after closeLazy()", tc.name)
			}
		}
	})

	t.Run("close cancels blocking ProjectID after load completes", func(t *testing.T) {
		projInFlight := make(chan struct{}, 2)
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			switch {
			case strings.Contains(r.URL.Path, "universe-domain"):
				_, _ = io.WriteString(w, "googleapis.com")
			case strings.Contains(r.URL.Path, "project-id"):
				select {
				case projInFlight <- struct{}{}:
				default:
				}
				<-r.Context().Done()
			default:
				_, _ = io.WriteString(w, "ok")
			}
		}))
		defer metaSrv.Close()

		t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(metaSrv.URL, "http://"))

		creds, closeLazy := newLazyValidatedAmbientCredentials(
			context.Background(),
			[]string{bigqueryapi.BigqueryScope},
			"",
			"https://bigquery.googleapis.com",
			"",
		)

		ud, err := creds.UniverseDomain(context.Background())
		if err != nil || ud != "googleapis.com" {
			t.Fatalf("initial UniverseDomain() = %q, %v; want googleapis.com", ud, err)
		}

		projErrCh := make(chan error, 1)
		go func() {
			_, err := creds.ProjectID(context.Background())
			projErrCh <- err
		}()

		select {
		case <-projInFlight:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for GCE metadata project-id request")
		}

		closeLazy()

		select {
		case err := <-projErrCh:
			if !errors.Is(err, errAmbientCredentialsClosed) {
				t.Fatalf("ProjectID error = %v, want %v", err, errAmbientCredentialsClosed)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("ProjectID did not cancel promptly after closeLazy()")
		}
	})
}

func TestAmbientImpersonatedGDCHOptionBuilders(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	var (
		gdchHits atomic.Int32
		iamHits  atomic.Int32
	)
	gdchSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gdchHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"gdch-source-tok","token_type":"Bearer","expires_in":3600}`)
	}))
	defer gdchSrv.Close()

	iamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gdch-source-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		iamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-gdch-tok","expireTime":%q}`, exp)
	}))
	defer iamSrv.Close()

	iamPool := x509.NewCertPool()
	iamPool.AddCert(iamSrv.Certificate())
	cloneDefaultTransportForTest(t, func(tr *http.Transport) {
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    iamPool,
		}
	})

	gdchCAPath := writeServerCACertPEM(t, gdchSrv)
	p256PEM, _ := generateECDSAP256KeyAndCACert(t)
	credFile := writeJSONCredFile(t, "ambient_imp_gdch.json", wrapImpersonated(
		iamSrv.URL+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"",
		gdchPayload(gdchCAPath, p256PEM, gdchSrv.URL+"/authenticate"),
	))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

	extractAuthCreds := func(t *testing.T, opts []option.ClientOption) *auth.Credentials {
		t.Helper()
		for _, opt := range opts {
			if opt == nil {
				continue
			}
			apply := reflect.ValueOf(opt).MethodByName("Apply")
			if !apply.IsValid() {
				continue
			}
			settings := reflect.New(apply.Type().In(0).Elem())
			apply.Call([]reflect.Value{settings})
			if ac := settings.Elem().FieldByName("AuthCredentials"); ac.IsValid() && !ac.IsNil() {
				return ac.Interface().(*auth.Credentials)
			}
		}
		t.Fatal("expected option.WithAuthCredentials in built options")
		return nil
	}

	for _, mode := range []struct {
		name string
		cfg  Config
	}{
		{name: "configured flags (loadAndValidateCredentials)", cfg: Config{QuotaProject: "billing-proj"}},
		{name: "zero-flag (lazyAmbientCredentials)", cfg: Config{}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			ctx := context.Background()
			builders := []struct {
				name string
				fn   func() ([]option.ClientOption, func(), error)
			}{
				{name: "BigQueryRESTOptions", fn: func() ([]option.ClientOption, func(), error) { return mode.cfg.BigQueryRESTOptions(ctx) }},
				{name: "BigQueryWriteOptions", fn: func() ([]option.ClientOption, func(), error) { return mode.cfg.BigQueryWriteOptions(ctx) }},
				{name: "StorageOptions", fn: func() ([]option.ClientOption, func(), error) { return mode.cfg.StorageOptions(ctx, nil) }},
			}
			for _, b := range builders {
				t.Run(b.name, func(t *testing.T) {
					gdchHits.Store(0)
					iamHits.Store(0)
					opts, cleanup, err := b.fn()
					if err != nil {
						t.Fatalf("%s: %v", b.name, err)
					}
					defer cleanup()

					creds := extractAuthCreds(t, opts)
					tok, err := creds.Token(ctx)
					if err != nil {
						t.Fatalf("creds.Token(): %v", err)
					}
					if tok.Value != "impersonated-gdch-tok" {
						t.Fatalf("token = %q, want %q", tok.Value, "impersonated-gdch-tok")
					}
					if gdchHits.Load() == 0 || iamHits.Load() == 0 {
						t.Fatalf("gdchHits=%d iamHits=%d, want both > 0", gdchHits.Load(), iamHits.Load())
					}
				})
			}
		})
	}
}

func TestGDCHSafeCredentialsClonesDefaultTLSConfig(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	var (
		gdchGotMaxTLS atomic.Uint32
		iamGotMaxTLS  atomic.Uint32
		clientCertReq atomic.Int32
	)
	gdchSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			gdchGotMaxTLS.Store(uint32(r.TLS.Version))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"gdch-tls-tok","token_type":"Bearer","expires_in":3600}`)
	}))
	defer gdchSrv.Close()

	iamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			iamGotMaxTLS.Store(uint32(r.TLS.Version))
		}
		if r.Header.Get("Authorization") != "Bearer gdch-tls-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"accessToken":"iam-tls-tok","expireTime":%q}`, exp)
	}))
	defer iamSrv.Close()

	// Configure an HTTPS CONNECT proxy with its own server certificate so the
	// test also proves dialTLSThroughProxy inherits defaultTransport's RootCAs.
	proxyPool := x509.NewCertPool()
	proxyPool.AddCert(iamSrv.Certificate())

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyLn.Close() }()

	proxyTLSCert := iamSrv.TLS.Certificates[0]
	var proxyHits atomic.Int32
	proxyTLSListener := tls.NewListener(proxyLn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{proxyTLSCert},
		ClientAuth:   tls.RequestClientCert,
	})
	go func() {
		for {
			conn, aErr := proxyTLSListener.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, rErr := http.ReadRequest(br)
				if rErr != nil || req.Method != http.MethodConnect {
					return
				}
				proxyHits.Add(1)
				up, dErr := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if dErr != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, br)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(c, up)
				}()
				wg.Wait()
			}(conn)
		}
	}()

	proxyURL, err := url.Parse("https://" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	cloneDefaultTransportForTest(t, func(tr *http.Transport) {
		tr.Proxy = http.ProxyURL(proxyURL)
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS10, // Must be floored to TLS 1.2.
			MaxVersion: tls.VersionTLS12, // Must be preserved on dial.
			RootCAs:    proxyPool,        // Must be preserved for IAM & HTTPS proxy.
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				clientCertReq.Add(1)
				return &tls.Certificate{}, nil
			},
		}
	})

	gdchCAPath := writeServerCACertPEM(t, gdchSrv)
	p256PEM, _ := generateECDSAP256KeyAndCACert(t)
	raw, err := json.Marshal(wrapImpersonated(
		iamSrv.URL+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"",
		gdchPayload(gdchCAPath, p256PEM, gdchSrv.URL+"/authenticate"),
	))
	if err != nil {
		t.Fatal(err)
	}
	info, err := inspectCredentialsChain(raw, "test")
	if err != nil {
		t.Fatalf("inspectCredentialsChain: %v", err)
	}
	creds, cleanup, err := newGDCHSafeCredentials(
		credentials.ImpersonatedServiceAccount,
		raw,
		credentials.DetectOptions{STSAudience: "https://bigquery.googleapis.com"},
		info.gdchRoots,
	)
	if err != nil {
		t.Fatalf("newGDCHSafeCredentials: %v", err)
	}
	defer cleanup()

	tok, err := creds.Token(context.Background())
	if err != nil {
		t.Fatalf("creds.Token() via HTTPS proxy with cloned TLSConfig: %v", err)
	}
	if tok.Value != "iam-tls-tok" {
		t.Fatalf("token = %q, want iam-tls-tok", tok.Value)
	}
	if proxyHits.Load() < 2 {
		t.Errorf("HTTPS proxy hits = %d, want >= 2 (GDCH + IAM)", proxyHits.Load())
	}
	if gdchGotMaxTLS.Load() != tls.VersionTLS12 {
		t.Errorf("GDCH negotiated TLS = %#x, want TLS 1.2 (%#x)", gdchGotMaxTLS.Load(), tls.VersionTLS12)
	}
	if iamGotMaxTLS.Load() != tls.VersionTLS12 {
		t.Errorf("IAM negotiated TLS = %#x, want TLS 1.2 (%#x)", iamGotMaxTLS.Load(), tls.VersionTLS12)
	}
	if clientCertReq.Load() == 0 {
		t.Errorf("GetClientCertificate callback was not preserved on HTTPS proxy TLS config")
	}
}

func TestZeroFlagAmbientOptionsPreservesScopesAndEndpoint(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("option.WithEndpoint drives GDCH STSAudience", func(t *testing.T) {
		var gotAudience string
		gdchSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var req map[string]any
			if err := json.Unmarshal(body, &req); err == nil {
				if aud, ok := req["audience"].(string); ok {
					gotAudience = aud
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"gdch-ep-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer gdchSrv.Close()

		caPath := writeServerCACertPEM(t, gdchSrv)
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		credFile := writeJSONCredFile(t, "gdch_zero_flag_ep.json", gdchPayload(caPath, p256PEM, gdchSrv.URL+"/authenticate"))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		const (
			customScope    = "https://www.googleapis.com/auth/bigquery.readonly"
			customEndpoint = "https://custom-bq.gdch.example:8443/bigquery/v2/"
			wantOrigin     = "https://custom-bq.gdch.example:8443"
		)

		cfg := &Config{}
		opts, cleanup, err := cfg.BigQueryRESTOptions(
			context.Background(),
			option.WithScopes(customScope),
			option.WithEndpoint(customEndpoint),
		)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer cleanup()

		var (
			gotCreds  *auth.Credentials
			gotScopes []string
		)
		for _, opt := range opts {
			if opt == nil {
				continue
			}
			apply := reflect.ValueOf(opt).MethodByName("Apply")
			if !apply.IsValid() {
				continue
			}
			settings := reflect.New(apply.Type().In(0).Elem())
			apply.Call([]reflect.Value{settings})
			if ac := settings.Elem().FieldByName("AuthCredentials"); ac.IsValid() && !ac.IsNil() {
				gotCreds = ac.Interface().(*auth.Credentials)
			}
			if sc := settings.Elem().FieldByName("Scopes"); sc.IsValid() && sc.Len() > 0 {
				gotScopes = make([]string, sc.Len())
				for i := range sc.Len() {
					gotScopes[i] = sc.Index(i).String()
				}
			}
		}
		if len(gotScopes) != 1 || gotScopes[0] != customScope {
			t.Fatalf("effective scopes = %v, want [%q]", gotScopes, customScope)
		}
		if gotCreds == nil {
			t.Fatal("expected AuthCredentials")
		}
		if _, err := gotCreds.Token(context.Background()); err != nil {
			t.Fatalf("creds.Token(): %v", err)
		}
		if gotAudience != wantOrigin {
			t.Fatalf("GDCH STS audience = %q, want %q", gotAudience, wantOrigin)
		}
	})

	t.Run("option.WithScopes propagates into lazy ambient credential detection", func(t *testing.T) {
		var (
			scopesMu     sync.Mutex
			gotIAMScopes []string
		)
		stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"src-scope-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer stsSrv.Close()

		iamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var req struct {
				Scope []string `json:"scope"`
			}
			if json.Unmarshal(body, &req) == nil {
				scopesMu.Lock()
				gotIAMScopes = slices.Clone(req.Scope)
				scopesMu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"scoped-imp-tok","expireTime":%q}`, exp)
		}))
		defer iamSrv.Close()

		iamPool := x509.NewCertPool()
		iamPool.AddCert(iamSrv.Certificate())
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    iamPool,
			}
		})

		credFile := writeJSONCredFile(t, "imp_custom_scope.json", wrapImpersonated(
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			externalAccountPayload(t, stsSrv.URL, ""),
		))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		const customScope = "https://www.googleapis.com/auth/bigquery.readonly"
		cfg := &Config{}
		opts, cleanup, err := cfg.BigQueryRESTOptions(context.Background(), option.WithScopes(customScope))
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer cleanup()

		var gotCreds *auth.Credentials
		for _, opt := range opts {
			if opt == nil {
				continue
			}
			apply := reflect.ValueOf(opt).MethodByName("Apply")
			if !apply.IsValid() {
				continue
			}
			settings := reflect.New(apply.Type().In(0).Elem())
			apply.Call([]reflect.Value{settings})
			if ac := settings.Elem().FieldByName("AuthCredentials"); ac.IsValid() && !ac.IsNil() {
				gotCreds = ac.Interface().(*auth.Credentials)
			}
		}
		if gotCreds == nil {
			t.Fatal("expected AuthCredentials")
		}
		if _, err := gotCreds.Token(context.Background()); err != nil {
			t.Fatalf("creds.Token(): %v", err)
		}
		scopesMu.Lock()
		observedScopes := slices.Clone(gotIAMScopes)
		scopesMu.Unlock()
		if len(observedScopes) != 1 || observedScopes[0] != customScope {
			t.Fatalf("IAM generateAccessToken scopes = %v, want [%q]", observedScopes, customScope)
		}
	})
}

func TestCredentialsJSONRejectsWhitespaceUniverseDomain(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	for _, badUD := range []string{" googleapis.com", "googleapis.com ", "\tgoogleapis.com", "googleapis.com\n"} {
		t.Run(fmt.Sprintf("top-level external_account %q", badUD), func(t *testing.T) {
			credFile := writeJSONCredFile(t, "ws_ud_top.json", externalAccountPayload(t, "https://sts.googleapis.com/v1/token", badUD))
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "invalid universe_domain") {
				t.Fatalf("Validate() = %v, want invalid universe_domain error for %q", err, badUD)
			}
		})

		t.Run(fmt.Sprintf("top-level impersonated_service_account %q", badUD), func(t *testing.T) {
			topImp := wrapImpersonated(
				"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
				badUD,
				externalAccountPayload(t, "https://sts.googleapis.com/v1/token", ""),
			)
			credFile := writeJSONCredFile(t, "ws_ud_top_imp.json", topImp)
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "invalid universe_domain") {
				t.Fatalf("Validate() = %v, want invalid universe_domain error for %q", err, badUD)
			}
		})

		t.Run(fmt.Sprintf("nested %q", badUD), func(t *testing.T) {
			nested := wrapImpersonated(
				"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
				"",
				externalAccountPayload(t, "https://sts.googleapis.com/v1/token", badUD),
			)
			credFile := writeJSONCredFile(t, "ws_ud_nested.json", nested)
			cfg := &Config{CredentialsFile: credFile}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "invalid source_credentials universe_domain") {
				t.Fatalf("Validate() = %v, want invalid source_credentials universe_domain error for %q", err, badUD)
			}
		})
	}
}

func TestLazyAmbientPermanentLoadFailureCachedVsCallerCanceled(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	emptyDir := t.TempDir()
	t.Setenv("HOME", emptyDir)
	t.Setenv("XDG_CONFIG_HOME", emptyDir)
	t.Setenv("CLOUDSDK_CONFIG", emptyDir)
	t.Setenv("APPDATA", emptyDir)

	t.Run("permanent_metadata_403_is_cached", func(t *testing.T) {
		var udHits atomic.Int32
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			if strings.Contains(r.URL.Path, "universe-domain") {
				udHits.Add(1)
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, "metadata forbidden")
				return
			}
			_, _ = io.WriteString(w, "ok")
		}))
		defer metaSrv.Close()

		t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(metaSrv.URL, "http://"))

		creds, closeLazy := newLazyValidatedAmbientCredentials(
			context.Background(),
			[]string{bigqueryapi.BigqueryScope},
			"",
			"https://bigquery.googleapis.com",
			"",
		)
		defer closeLazy()

		_, err1 := creds.UniverseDomain(context.Background())
		if err1 == nil {
			t.Fatal("first UniverseDomain() = nil, want error on HTTP 403 metadata")
		}
		hitsAfterFirst := udHits.Load()
		if hitsAfterFirst == 0 {
			t.Fatal("expected at least one metadata universe-domain hit on first call")
		}

		_, err2 := creds.UniverseDomain(context.Background())
		if err2 == nil {
			t.Fatal("second UniverseDomain() = nil, want cached error")
		}
		hitsAfterSecond := udHits.Load()
		if hitsAfterSecond != hitsAfterFirst {
			t.Fatalf("metadata universe-domain hits grew from %d to %d on second call; permanent load error was not cached",
				hitsAfterFirst, hitsAfterSecond)
		}
	})

	t.Run("caller_canceled_is_not_cached", func(t *testing.T) {
		var udHits atomic.Int32
		firstInFlight := make(chan struct{}, 2)
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			if strings.Contains(r.URL.Path, "universe-domain") {
				if udHits.Add(1) == 1 {
					select {
					case firstInFlight <- struct{}{}:
					default:
					}
					<-r.Context().Done()
					return
				}
				_, _ = io.WriteString(w, "googleapis.com")
				return
			}
			_, _ = io.WriteString(w, "ok")
		}))
		defer metaSrv.Close()

		t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(metaSrv.URL, "http://"))

		creds, closeLazy := newLazyValidatedAmbientCredentials(
			context.Background(),
			[]string{bigqueryapi.BigqueryScope},
			"",
			"https://bigquery.googleapis.com",
			"",
		)
		defer closeLazy()

		ctx1, cancel1 := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := creds.UniverseDomain(ctx1)
			errCh <- err
		}()

		select {
		case <-firstInFlight:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first metadata request")
		}
		cancel1()

		select {
		case err1 := <-errCh:
			if err1 == nil {
				t.Fatal("first canceled UniverseDomain() = nil, want error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("canceled UniverseDomain() did not return promptly")
		}

		ud, err2 := creds.UniverseDomain(context.Background())
		if err2 != nil || ud != "googleapis.com" {
			t.Fatalf("second UniverseDomain() after caller cancel = %q, %v; want googleapis.com, nil", ud, err2)
		}
	})

	t.Run("transient_metadata_timeout_recovers_on_retry_and_caps_consecutive_timeouts", func(t *testing.T) {
		t.Run("caller_deadline_on_slow_metadata_server_recovers", func(t *testing.T) {
			var udHits atomic.Int32
			metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Metadata-Flavor", "Google")
				if strings.Contains(r.URL.Path, "universe-domain") {
					if udHits.Add(1) == 1 {
						select {
						case <-time.After(2 * time.Second):
						case <-r.Context().Done():
						}
						return
					}
					_, _ = io.WriteString(w, "googleapis.com")
					return
				}
				_, _ = io.WriteString(w, "ok")
			}))
			defer metaSrv.Close()

			t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(metaSrv.URL, "http://"))

			creds, closeLazy := newLazyValidatedAmbientCredentials(
				context.Background(),
				[]string{bigqueryapi.BigqueryScope},
				"",
				"https://bigquery.googleapis.com",
				"",
			)
			defer closeLazy()

			shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			_, err1 := creds.UniverseDomain(shortCtx)
			if err1 == nil {
				t.Fatal("first UniverseDomain() = nil, want timeout error")
			}

			ud, err2 := creds.UniverseDomain(context.Background())
			if err2 != nil || ud != "googleapis.com" {
				t.Fatalf("second UniverseDomain() after slow metadata timeout = %q, %v; want googleapis.com, nil", ud, err2)
			}
			if udHits.Load() < 2 {
				t.Fatalf("metadata universe-domain hits = %d, want >= 2", udHits.Load())
			}
		})

		t.Run("backend_timeout_recovers_without_poisoning_cache", func(t *testing.T) {
			origSleep := sleepMetadataRetry
			t.Cleanup(func() { sleepMetadataRetry = origSleep })
			sleepMetadataRetry = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }

			for _, tc := range []struct {
				name       string
				timeoutErr error
			}{
				{name: "net_timeout", timeoutErr: &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
				{name: "context_deadline", timeoutErr: fmt.Errorf("metadata request: %w", context.DeadlineExceeded)},
				{name: "grpc_deadline", timeoutErr: status.Error(codes.DeadlineExceeded, "metadata timeout")},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var calls atomic.Int32
					origDetect := detectAmbientCredentials
					t.Cleanup(func() { detectAmbientCredentials = origDetect })
					detectAmbientCredentials = func(_ credentials.DetectOptions, _ []byte, _ googlehttp.CredentialsPolicy) (*auth.Credentials, func(), error) {
						c := auth.NewCredentials(&auth.CredentialsOptions{
							UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
								if calls.Add(1) == 1 {
									return "", tc.timeoutErr
								}
								return "googleapis.com", nil
							}),
						})
						return c, func() {}, nil
					}

					creds, closeLazy := newLazyValidatedAmbientCredentials(
						context.Background(),
						[]string{bigqueryapi.BigqueryScope},
						"",
						"https://bigquery.googleapis.com",
						"",
					)
					defer closeLazy()

					ud, err := creds.UniverseDomain(context.Background())
					if err != nil || ud != "googleapis.com" {
						t.Fatalf("UniverseDomain() after %s = %q, %v; want googleapis.com, nil", tc.name, ud, err)
					}
					if calls.Load() != 2 {
						t.Fatalf("backend calls = %d, want 2", calls.Load())
					}
				})
			}
		})

		t.Run("caches_after_bounded_consecutive_backend_timeouts", func(t *testing.T) {
			origSleep := sleepMetadataRetry
			t.Cleanup(func() { sleepMetadataRetry = origSleep })
			sleepMetadataRetry = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }

			var calls atomic.Int32
			origDetect := detectAmbientCredentials
			t.Cleanup(func() { detectAmbientCredentials = origDetect })
			detectAmbientCredentials = func(_ credentials.DetectOptions, _ []byte, _ googlehttp.CredentialsPolicy) (*auth.Credentials, func(), error) {
				c := auth.NewCredentials(&auth.CredentialsOptions{
					UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
						calls.Add(1)
						return "", &net.DNSError{Err: "i/o timeout", IsTimeout: true}
					}),
				})
				return c, func() {}, nil
			}

			creds, closeLazy := newLazyValidatedAmbientCredentials(
				context.Background(),
				[]string{bigqueryapi.BigqueryScope},
				"",
				"https://bigquery.googleapis.com",
				"",
			)
			defer closeLazy()

			attemptsPerLoad := len(metadataUniverseLoadBackoffs) + 1
			for wave := 1; wave <= maxTransientUniverseLoadFailures; wave++ {
				_, err := creds.UniverseDomain(context.Background())
				if err == nil {
					t.Fatalf("wave %d: UniverseDomain() = nil, want timeout error", wave)
				}
				wantCalls := wave * attemptsPerLoad
				if got := int(calls.Load()); got != wantCalls {
					t.Fatalf("wave %d: backend calls = %d, want %d", wave, got, wantCalls)
				}
			}

			_, err4 := creds.UniverseDomain(context.Background())
			if err4 == nil {
				t.Fatal("wave 4: UniverseDomain() = nil, want cached timeout error")
			}
			wantCached := maxTransientUniverseLoadFailures * attemptsPerLoad
			if got := int(calls.Load()); got != wantCached {
				t.Fatalf("wave 4: backend calls = %d, want cached at %d", got, wantCached)
			}
		})

		t.Run("permanent_mismatched_universe_still_caches_immediately", func(t *testing.T) {
			var calls atomic.Int32
			origDetect := detectAmbientCredentials
			t.Cleanup(func() { detectAmbientCredentials = origDetect })
			detectAmbientCredentials = func(_ credentials.DetectOptions, _ []byte, _ googlehttp.CredentialsPolicy) (*auth.Credentials, func(), error) {
				c := auth.NewCredentials(&auth.CredentialsOptions{
					UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
						calls.Add(1)
						return "other.universe.example", nil
					}),
				})
				return c, func() {}, nil
			}

			creds, closeLazy := newLazyValidatedAmbientCredentials(
				context.Background(),
				[]string{bigqueryapi.BigqueryScope},
				"",
				"https://bigquery.googleapis.com",
				"googleapis.com",
			)
			defer closeLazy()

			if _, err := creds.UniverseDomain(context.Background()); err == nil {
				t.Fatal("first UniverseDomain() = nil, want universe mismatch error")
			}
			if _, err := creds.UniverseDomain(context.Background()); err == nil {
				t.Fatal("second UniverseDomain() = nil, want cached universe mismatch error")
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("backend calls = %d, want 1 (permanent mismatch cached)", got)
			}
		})
	})

	t.Run("direct_Token_fails_with_context_Canceled_after_cleanup", func(t *testing.T) {
		privPEM := generateRSAPrivateKeyPEM(t)
		saPath := writeServiceAccountCredFile(t, privPEM, "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saPath)

		creds, closeLazy := newLazyValidatedAmbientCredentials(
			context.Background(),
			[]string{bigqueryapi.BigqueryScope},
			"",
			"https://bigquery.googleapis.com",
			"",
		)

		tok1, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("initial Token() = %v, want nil", err)
		}
		if tok1 == nil || tok1.Value == "" {
			t.Fatalf("initial Token() returned empty token: %+v", tok1)
		}

		closeLazy()

		tok2, err := creds.Token(context.Background())
		if err == nil {
			t.Fatalf("Token() after cleanup() succeeded with token %q, want error", tok2.Value)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Token() after cleanup() error = %v, want context.Canceled", err)
		}
		if !errors.Is(err, errAmbientCredentialsClosed) {
			t.Fatalf("Token() after cleanup() error = %v, want errAmbientCredentialsClosed", err)
		}
		if _, udErr := creds.UniverseDomain(context.Background()); !errors.Is(udErr, context.Canceled) {
			t.Fatalf("UniverseDomain() after cleanup() error = %v, want context.Canceled", udErr)
		}
	})

	t.Run("zero_and_far_future_expiry_tokens_fail_with_context_Canceled_after_cleanup", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		cases := []struct {
			name      string
			tokenVal  string
			expiresIn string
		}{
			{
				name:      "gdch_omitted_expires_in",
				tokenVal:  "gdch-zero-expiry-token",
				expiresIn: "",
			},
			{
				name:      "gdch_100_calendar_year_expires_in",
				tokenVal:  "gdch-100y-token",
				expiresIn: `,"expires_in":3155760000`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer"%s}`, tc.tokenVal, tc.expiresIn)
				}))
				defer srv.Close()

				caPath := writeServerCACertPEM(t, srv)
				p256PEM, _ := generateECDSAP256KeyAndCACert(t)
				raw, marshalErr := json.Marshal(gdchPayload(caPath, p256PEM, srv.URL+"/authenticate"))
				if marshalErr != nil {
					t.Fatalf("json.Marshal: %v", marshalErr)
				}
				credPath := filepath.Join(t.TempDir(), "gdch.json")
				if writeErr := os.WriteFile(credPath, raw, 0o600); writeErr != nil {
					t.Fatalf("WriteFile: %v", writeErr)
				}
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credPath)

				creds, closeLazy := newLazyValidatedAmbientCredentials(
					context.Background(),
					[]string{bigqueryapi.BigqueryScope},
					"",
					srv.URL,
					"",
				)

				tok1, err := creds.Token(context.Background())
				if err != nil {
					t.Fatalf("first Token() = %v, want nil", err)
				}
				if tok1 == nil || tok1.Value != tc.tokenVal {
					t.Fatalf("first Token() = %+v, want Value=%q", tok1, tc.tokenVal)
				}
				if tok1.Expiry.IsZero() || !tok1.IsValid() {
					t.Fatalf("first Token() expiry = %v (IsValid=%v), want valid non-zero clamped expiry", tok1.Expiry, tok1.IsValid())
				}

				tok2, err := creds.Token(context.Background())
				if err != nil {
					t.Fatalf("second Token() = %v, want nil", err)
				}
				if tok2 == nil || tok2.Value != tc.tokenVal {
					t.Fatalf("second Token() = %+v, want Value=%q", tok2, tc.tokenVal)
				}
				if gotHits := hits.Load(); gotHits != 1 {
					t.Fatalf("token endpoint hits = %d, want 1 (inner credential cache preserved)", gotHits)
				}

				closeLazy()

				tok3, err := creds.Token(context.Background())
				if err == nil {
					t.Fatalf("Token() after cleanup() succeeded with token %q, want context.Canceled", tok3.Value)
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Token() after cleanup() error = %v, want context.Canceled", err)
				}
				if !errors.Is(err, errAmbientCredentialsClosed) {
					t.Fatalf("Token() after cleanup() error = %v, want errAmbientCredentialsClosed", err)
				}
				if gotHits := hits.Load(); gotHits != 1 {
					t.Fatalf("token endpoint hits after cleanup() = %d, want 1", gotHits)
				}
			})
		}

		t.Run("zero_expiry_inner_token_not_mutated_and_blocked_after_cleanup", func(t *testing.T) {
			origDetect := detectAmbientCredentials
			t.Cleanup(func() { detectAmbientCredentials = origDetect })

			var innerCalls atomic.Int32
			innerTok := &auth.Token{Value: "authorized-user-no-expiry", Type: "Bearer"}
			detectAmbientCredentials = func(_ credentials.DetectOptions, _ []byte, _ googlehttp.CredentialsPolicy) (*auth.Credentials, func(), error) {
				innerTP := auth.NewCachedTokenProvider(testTokenProviderFunc(func(context.Context) (*auth.Token, error) {
					innerCalls.Add(1)
					return innerTok, nil
				}), &auth.CachedTokenProviderOptions{DisableAsyncRefresh: true})
				c := auth.NewCredentials(&auth.CredentialsOptions{
					TokenProvider: innerTP,
					UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
						return "googleapis.com", nil
					}),
				})
				return c, func() {}, nil
			}

			creds, closeLazy := newLazyValidatedAmbientCredentials(
				context.Background(),
				[]string{bigqueryapi.BigqueryScope},
				"",
				"https://bigquery.googleapis.com",
				"googleapis.com",
			)

			tok1, err := creds.Token(context.Background())
			if err != nil {
				t.Fatalf("first Token() = %v, want nil", err)
			}
			if tok1 == nil || tok1.Value != innerTok.Value || tok1.Expiry.IsZero() || !tok1.IsValid() {
				t.Fatalf("first Token() = %+v, want valid clamped token", tok1)
			}
			if !innerTok.Expiry.IsZero() {
				t.Fatalf("inner cached Token.Expiry mutated to %v, want zero (shallow clone required)", innerTok.Expiry)
			}

			tok2, err := creds.Token(context.Background())
			if err != nil || tok2 == nil || tok2.Value != innerTok.Value {
				t.Fatalf("second Token() = (%+v, %v), want %q", tok2, err, innerTok.Value)
			}
			if got := innerCalls.Load(); got != 1 {
				t.Fatalf("inner token provider calls = %d, want 1", got)
			}

			closeLazy()

			if tok3, err := creds.Token(context.Background()); !errors.Is(err, context.Canceled) || !errors.Is(err, errAmbientCredentialsClosed) {
				t.Fatalf("Token() after cleanup() = (%+v, %v), want errAmbientCredentialsClosed wrapping context.Canceled", tok3, err)
			}
			if got := innerCalls.Load(); got != 1 {
				t.Fatalf("inner token provider calls after cleanup() = %d, want 1", got)
			}
		})
	})
}

type testTokenProviderFunc func(context.Context) (*auth.Token, error)

func (f testTokenProviderFunc) Token(ctx context.Context) (*auth.Token, error) {
	return f(ctx)
}

func TestExplicitOptionScopesLastWinsAndEmpty(t *testing.T) {
	t.Run("last_WithScopes_overwrites_earlier", func(t *testing.T) {
		got, found := explicitOptionScopes([]option.ClientOption{
			option.WithScopes("https://www.googleapis.com/auth/cloud-platform"),
			option.WithScopes("https://www.googleapis.com/auth/bigquery.readonly", "https://www.googleapis.com/auth/devstorage.read_only"),
		})
		want := []string{
			"https://www.googleapis.com/auth/bigquery.readonly",
			"https://www.googleapis.com/auth/devstorage.read_only",
		}
		if !found || !slices.Equal(got, want) {
			t.Fatalf("explicitOptionScopes() = (%v, %v), want (%v, true)", got, found, want)
		}
	})

	t.Run("empty_WithScopes_resets_to_default_scopes", func(t *testing.T) {
		gotEmpty, foundEmpty := explicitOptionScopes([]option.ClientOption{option.WithScopes()})
		if foundEmpty || len(gotEmpty) != 0 {
			t.Fatalf("explicitOptionScopes(empty) = (%v, %v), want (nil, false)", gotEmpty, foundEmpty)
		}
		gotReset, foundReset := explicitOptionScopes([]option.ClientOption{
			option.WithScopes("https://www.googleapis.com/auth/bigquery.readonly"),
			option.WithScopes(),
		})
		if foundReset || len(gotReset) != 0 {
			t.Fatalf("explicitOptionScopes(trailing empty) = (%v, %v), want ([], false)", gotReset, foundReset)
		}
	})

	t.Run("zeroFlagAmbientOptions_matches_option_WithScopes_last_wins_and_reset", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		var (
			scopesMu     sync.Mutex
			gotIAMScopes []string
		)
		resetIAMScopes := func() {
			scopesMu.Lock()
			gotIAMScopes = nil
			scopesMu.Unlock()
		}
		readIAMScopes := func() []string {
			scopesMu.Lock()
			defer scopesMu.Unlock()
			return slices.Clone(gotIAMScopes)
		}
		stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"src-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		defer stsSrv.Close()

		iamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var req struct {
				Scope []string `json:"scope"`
			}
			if json.Unmarshal(body, &req) == nil {
				scopesMu.Lock()
				gotIAMScopes = slices.Clone(req.Scope)
				scopesMu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"imp-tok","expireTime":%q}`, exp)
		}))
		defer iamSrv.Close()

		iamPool := x509.NewCertPool()
		iamPool.AddCert(iamSrv.Certificate())
		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    iamPool,
			}
		})

		credFile := writeJSONCredFile(t, "imp_multi_scope.json", wrapImpersonated(
			iamSrv.URL+"/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
			"",
			externalAccountPayload(t, stsSrv.URL, ""),
		))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)

		extractCreds := func(opts []option.ClientOption) *auth.Credentials {
			for _, opt := range opts {
				if opt == nil {
					continue
				}
				apply := reflect.ValueOf(opt).MethodByName("Apply")
				if !apply.IsValid() {
					continue
				}
				settings := reflect.New(apply.Type().In(0).Elem())
				apply.Call([]reflect.Value{settings})
				if ac := settings.Elem().FieldByName("AuthCredentials"); ac.IsValid() && !ac.IsNil() {
					return ac.Interface().(*auth.Credentials)
				}
			}
			t.Fatal("expected AuthCredentials")
			return nil
		}

		cfg := &Config{}
		// Empty option.WithScopes() keeps default BigQuery scope.
		optsEmpty, cleanupEmpty, err := cfg.BigQueryRESTOptions(context.Background(), option.WithScopes())
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(empty WithScopes): %v", err)
		}
		defer cleanupEmpty()
		resetIAMScopes()
		if _, err := extractCreds(optsEmpty).Token(context.Background()); err != nil {
			t.Fatalf("Token(empty WithScopes): %v", err)
		}
		if got := readIAMScopes(); !slices.Equal(got, []string{bigqueryapi.BigqueryScope}) {
			t.Fatalf("IAM scopes with empty WithScopes() = %v, want [%q]", got, bigqueryapi.BigqueryScope)
		}

		// Later narrower option.WithScopes overwrites earlier broader scope (no over-scoping).
		const broadScope = "https://www.googleapis.com/auth/cloud-platform"
		const narrowScope = "https://www.googleapis.com/auth/bigquery.readonly"
		optsNarrow, cleanupNarrow, err := cfg.BigQueryRESTOptions(
			context.Background(),
			option.WithScopes(broadScope),
			option.WithScopes(narrowScope),
		)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(scope downgrade): %v", err)
		}
		defer cleanupNarrow()
		resetIAMScopes()
		if _, err := extractCreds(optsNarrow).Token(context.Background()); err != nil {
			t.Fatalf("Token(scope downgrade): %v", err)
		}
		if got := readIAMScopes(); !slices.Equal(got, []string{narrowScope}) {
			t.Fatalf("IAM scopes after scope downgrade = %v, want [%q]", got, narrowScope)
		}

		// Trailing empty option.WithScopes() clears prior scope override back to default scopes.
		optsReset, cleanupReset, err := cfg.BigQueryRESTOptions(
			context.Background(),
			option.WithScopes(narrowScope),
			option.WithScopes(),
		)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(trailing empty WithScopes): %v", err)
		}
		defer cleanupReset()
		resetIAMScopes()
		if _, err := extractCreds(optsReset).Token(context.Background()); err != nil {
			t.Fatalf("Token(trailing empty WithScopes): %v", err)
		}
		if got := readIAMScopes(); !slices.Equal(got, []string{bigqueryapi.BigqueryScope}) {
			t.Fatalf("IAM scopes after trailing empty WithScopes() = %v, want [%q]", got, bigqueryapi.BigqueryScope)
		}
	})
}

func TestLazyAmbientWithLifetimeCancelSynchronousWhenAlreadyClosed(t *testing.T) {
	closedCtx, cancel := context.WithCancel(context.Background())
	cancel()
	l := &lazyAmbientCredentials{lifetimeCtx: closedCtx}

	for i := range 200 {
		opCtx, stop := l.withLifetimeCancel(context.Background())
		err := opCtx.Err()
		stop()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d: opCtx.Err() = %v immediately after withLifetimeCancel on closed lifetimeCtx, want context.Canceled", i, err)
		}
	}
}

func TestGDCHSafeCredentialsNegotiatesHTTP11ALPN(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("direct_http2_enabled_gdch_server", func(t *testing.T) {
		var (
			mu            sync.Mutex
			offeredProtos []string
			gotProtoMajor int
			gotNegotiated string
		)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotProtoMajor = r.ProtoMajor
			if r.TLS != nil {
				gotNegotiated = r.TLS.NegotiatedProtocol
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"gdch-alpn-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				offeredProtos = slices.Clone(hello.SupportedProtos)
				mu.Unlock()
				return nil, nil
			},
		}
		srv.StartTLS()
		defer srv.Close()

		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2"},
			}
		})

		caPath := writeServerCACertPEM(t, srv)
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		raw, err := json.Marshal(gdchPayload(caPath, p256PEM, srv.URL+"/authenticate"))
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		info, err := inspectCredentialsChain(raw, "test")
		if err != nil {
			t.Fatalf("inspectCredentialsChain: %v", err)
		}

		creds, cleanup, err := newGDCHSafeCredentials(
			credentials.GDCHServiceAccount,
			raw,
			credentials.DetectOptions{
				Scopes:      []string{bigqueryapi.BigqueryScope},
				STSAudience: srv.URL,
			},
			info.gdchRoots,
		)
		if err != nil {
			t.Fatalf("newGDCHSafeCredentials: %v", err)
		}
		defer cleanup()

		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("creds.Token(): %v", err)
		}
		if tok.Value != "gdch-alpn-tok" {
			t.Fatalf("token = %q, want gdch-alpn-tok", tok.Value)
		}

		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(offeredProtos, []string{"http/1.1"}) {
			t.Fatalf("ClientHello ALPN offered %v, want [http/1.1]", offeredProtos)
		}
		if gotProtoMajor != 1 {
			t.Fatalf("server saw ProtoMajor = %d, want 1", gotProtoMajor)
		}
		if gotNegotiated != "http/1.1" {
			t.Fatalf("server saw TLS NegotiatedProtocol = %q, want http/1.1", gotNegotiated)
		}
	})

	t.Run("https_connect_proxy_and_target_both_advertise_h2", func(t *testing.T) {
		var (
			mu               sync.Mutex
			targetOffered    []string
			targetProtoMajor int
			targetNegotiated string
			proxyOffered     []string
			proxyNegotiated  string
			proxyConnects    atomic.Int32
		)
		targetSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			targetProtoMajor = r.ProtoMajor
			if r.TLS != nil {
				targetNegotiated = r.TLS.NegotiatedProtocol
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"gdch-proxy-alpn-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		targetSrv.EnableHTTP2 = true
		targetSrv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				targetOffered = slices.Clone(hello.SupportedProtos)
				mu.Unlock()
				return nil, nil
			},
		}
		targetSrv.StartTLS()
		defer targetSrv.Close()

		// Dedicated TLS cert for the HTTPS CONNECT proxy, advertising h2 + http/1.1.
		proxyCertHolder := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		proxyPool := x509.NewCertPool()
		proxyPool.AddCert(proxyCertHolder.Certificate())
		proxyTLSCert := proxyCertHolder.TLS.Certificates[0]
		proxyCertHolder.Close()

		proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		proxyServerTLS := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{proxyTLSCert},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		proxyTLSListener := tls.NewListener(proxyLn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				proxyOffered = slices.Clone(hello.SupportedProtos)
				mu.Unlock()
				return proxyServerTLS, nil
			},
		})
		var proxyWG sync.WaitGroup
		t.Cleanup(func() {
			_ = proxyLn.Close()
			proxyWG.Wait()
		})
		proxyWG.Add(1)
		go func() {
			defer proxyWG.Done()
			for {
				conn, aErr := proxyTLSListener.Accept()
				if aErr != nil {
					return
				}
				proxyWG.Add(1)
				go func(c net.Conn) {
					defer proxyWG.Done()
					defer func() { _ = c.Close() }()
					tc, ok := c.(*tls.Conn)
					if !ok {
						return
					}
					if err := tc.Handshake(); err != nil {
						return
					}
					mu.Lock()
					proxyNegotiated = tc.ConnectionState().NegotiatedProtocol
					mu.Unlock()
					br := bufio.NewReader(tc)
					req, rErr := http.ReadRequest(br)
					if rErr != nil || req.Method != http.MethodConnect {
						return
					}
					proxyConnects.Add(1)
					up, dErr := net.DialTimeout("tcp", req.Host, 5*time.Second)
					if dErr != nil {
						_, _ = io.WriteString(tc, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
						return
					}
					defer func() { _ = up.Close() }()
					_, _ = io.WriteString(tc, "HTTP/1.1 200 Connection Established\r\n\r\n")
					var wg sync.WaitGroup
					wg.Add(2)
					go func() {
						defer wg.Done()
						_, _ = io.Copy(up, br)
						_ = up.Close()
					}()
					go func() {
						defer wg.Done()
						_, _ = io.Copy(tc, up)
						_ = tc.Close()
					}()
					wg.Wait()
				}(conn)
			}
		}()

		proxyURL, err := url.Parse("https://" + proxyLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		cloneDefaultTransportForTest(t, func(tr *http.Transport) {
			tr.Proxy = http.ProxyURL(proxyURL)
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    proxyPool,
				NextProtos: []string{"h2", "http/1.1"},
			}
		})

		caPath := writeServerCACertPEM(t, targetSrv)
		p256PEM, _ := generateECDSAP256KeyAndCACert(t)
		raw, err := json.Marshal(gdchPayload(caPath, p256PEM, targetSrv.URL+"/authenticate"))
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		info, err := inspectCredentialsChain(raw, "test")
		if err != nil {
			t.Fatalf("inspectCredentialsChain: %v", err)
		}

		creds, cleanup, err := newGDCHSafeCredentials(
			credentials.GDCHServiceAccount,
			raw,
			credentials.DetectOptions{
				Scopes:      []string{bigqueryapi.BigqueryScope},
				STSAudience: targetSrv.URL,
			},
			info.gdchRoots,
		)
		if err != nil {
			t.Fatalf("newGDCHSafeCredentials: %v", err)
		}
		defer cleanup()

		tok, err := creds.Token(context.Background())
		if err != nil {
			t.Fatalf("creds.Token() via HTTPS CONNECT proxy: %v", err)
		}
		if tok.Value != "gdch-proxy-alpn-tok" {
			t.Fatalf("token = %q, want gdch-proxy-alpn-tok", tok.Value)
		}

		mu.Lock()
		gotProxyOffered := slices.Clone(proxyOffered)
		gotProxyNegotiated := proxyNegotiated
		gotTargetOffered := slices.Clone(targetOffered)
		gotTargetProtoMajor := targetProtoMajor
		gotTargetNegotiated := targetNegotiated
		mu.Unlock()

		if proxyConnects.Load() != 1 {
			t.Fatalf("proxyConnects = %d, want 1", proxyConnects.Load())
		}
		if !slices.Equal(gotProxyOffered, []string{"http/1.1"}) {
			t.Fatalf("proxy ClientHello ALPN = %v, want [http/1.1]", gotProxyOffered)
		}
		if gotProxyNegotiated != "http/1.1" {
			t.Fatalf("proxy TLS NegotiatedProtocol = %q, want http/1.1", gotProxyNegotiated)
		}
		if !slices.Equal(gotTargetOffered, []string{"http/1.1"}) {
			t.Fatalf("target ClientHello ALPN = %v, want [http/1.1]", gotTargetOffered)
		}
		if gotTargetProtoMajor != 1 {
			t.Fatalf("target ProtoMajor = %d, want 1", gotTargetProtoMajor)
		}
		if gotTargetNegotiated != "http/1.1" {
			t.Fatalf("target TLS NegotiatedProtocol = %q, want http/1.1", gotTargetNegotiated)
		}

		// Direct dialTLSThroughProxy call with an unscrubbed baseTLS advertising h2
		// must still pin proxyTLS.NextProtos to ["http/1.1"].
		mu.Lock()
		proxyOffered = nil
		proxyNegotiated = ""
		mu.Unlock()
		targetURL, err := url.Parse(targetSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		targetPool := x509.NewCertPool()
		targetPool.AddCert(targetSrv.Certificate())
		conn, err := dialTLSThroughProxy(
			context.Background(),
			&net.Dialer{Timeout: 5 * time.Second},
			proxyURL,
			"tcp",
			targetURL.Host,
			&tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    proxyPool,
				NextProtos: []string{"h2", "http/1.1"},
			},
			&tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: targetURL.Hostname(),
				RootCAs:    targetPool,
				NextProtos: []string{"http/1.1"},
			},
		)
		if err != nil {
			t.Fatalf("direct dialTLSThroughProxy: %v", err)
		}
		_ = conn.Close()
		mu.Lock()
		directProxyOffered := slices.Clone(proxyOffered)
		directProxyNegotiated := proxyNegotiated
		mu.Unlock()
		if !slices.Equal(directProxyOffered, []string{"http/1.1"}) {
			t.Fatalf("direct dialTLSThroughProxy ALPN = %v, want [http/1.1]", directProxyOffered)
		}
		if directProxyNegotiated != "http/1.1" {
			t.Fatalf("direct dialTLSThroughProxy NegotiatedProtocol = %q, want http/1.1", directProxyNegotiated)
		}
	})
}
