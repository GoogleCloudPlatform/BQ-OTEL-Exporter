// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package cliauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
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
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	storageapi "google.golang.org/api/storage/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/resolver"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

type rewriteHostTransport struct {
	base    http.RoundTripper
	target  *url.URL
	onRound func(*http.Request)
}

func (t rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.onRound != nil {
		t.onRound(req)
	}
	cloned := req.Clone(req.Context())
	u := *req.URL
	u.Scheme = t.target.Scheme
	u.Host = t.target.Host
	cloned.URL = &u
	return t.base.RoundTrip(cloned)
}

func writeExternalAccountCredFile(t *testing.T, tokenURL, universe string) string {
	t.Helper()
	dir := t.TempDir()
	subjectPath := filepath.Join(dir, "subject-token")
	if err := os.WriteFile(subjectPath, []byte("test-subject-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"type":               "external_account",
		"audience":           "//iam.googleapis.com/projects/12345/locations/global/workloadIdentityPools/p/providers/pr",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
		"token_url":          tokenURL,
		"credential_source": map[string]any{
			"file": subjectPath,
		},
	}
	if universe != "" {
		payload["universe_domain"] = universe
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(dir, "creds.json")
	if err := os.WriteFile(credPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return credPath
}

func generateRSAPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))
}

func generateECDSAP256KeyAndCACert(t *testing.T) (privPEM, caCertPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-gdch-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	caCertPath = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caCertPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return privPEM, caCertPath
}

func TestRegisterFlagsIsolatedFlagSet(t *testing.T) {
	fs := flag.NewFlagSet("test-cli", flag.ContinueOnError)
	cfg := RegisterFlags(fs)
	if !cfg.IsZero() {
		t.Fatalf("newly registered Config.IsZero() = false, want true: %+v", cfg)
	}

	// Ensure flag.CommandLine was never polluted.
	for _, name := range []string{
		"credentials-file",
		"impersonate-service-account",
		"quota-project",
		"universe-domain",
		"bigquery-endpoint",
		"storage-endpoint",
	} {
		if flag.CommandLine.Lookup(name) != nil {
			t.Errorf("flag.CommandLine polluted with global flag %q", name)
		}
		if fs.Lookup(name) == nil {
			t.Errorf("FlagSet missing expected flag -%s", name)
		}
	}

	args := []string{
		"-impersonate-service-account=runner@my-project.iam.gserviceaccount.com",
		"-quota-project=billing-project-123",
		"-universe-domain=apis-tpclp.goog",
		"-bigquery-endpoint=https://bigquery-psc.p.googleapis.com",
		"-storage-endpoint=https://storage-psc.p.googleapis.com",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("fs.Parse: %v", err)
	}
	if cfg.IsZero() {
		t.Fatal("parsed Config.IsZero() = true, want false")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate(): %v", err)
	}
}

func TestValidateSecurityAndCredentialTypes(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	privPEM := generateRSAPrivateKeyPEM(t)
	dir := t.TempDir()

	writeFile := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	saFile := writeFile("sa.json", fmt.Sprintf(`{
		"type": "service_account",
		"project_id": "test-proj",
		"private_key_id": "kid1",
		"private_key": %q,
		"client_email": "sa@test-proj.iam.gserviceaccount.com",
		"token_uri": "https://oauth2.googleapis.com/token"
	}`, privPEM))

	ecdsaPEM, caCertPath := generateECDSAP256KeyAndCACert(t)
	gdchFile := writeFile("gdch.json", fmt.Sprintf(`{
		"type": "gdch_service_account",
		"format_version": "1",
		"project": "gdch-proj",
		"name": "gdch-sa",
		"ca_cert_path": %q,
		"private_key_id": "kid2",
		"private_key": %q,
		"token_uri": "https://service-identity.gdch.example/authenticate"
	}`, caCertPath, ecdsaPEM))

	impersonatedSAFile := writeFile("impersonated_sa.json", `{
		"type": "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"source_credentials": {
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok"
		}
	}`)

	extAuthorizedUserFile := writeFile("ext_user.json", `{
		"type": "external_account_authorized_user",
		"audience": "//iam.googleapis.com/locations/global/workforcePools/pool/providers/provider",
		"refresh_token": "rtok",
		"token_url": "https://sts.googleapis.com/v1/oauthtoken",
		"client_id": "cid",
		"client_secret": "csec"
	}`)

	authorizedUserFile := writeFile("user.json", `{
		"type": "authorized_user",
		"client_id": "cid",
		"client_secret": "csec",
		"refresh_token": "rtok"
	}`)

	const secretSentinel = "SUPER_SECRET_CREDENTIAL_MATERIAL_DO_NOT_LEAK_9942"

	extFileNoUniverse := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "")
	extFileWithUniverse := writeExternalAccountCredFile(t, "https://sts.example.universe/v1/token", "example.universe")
	userConflictFile := writeFile("user_conflict.json", fmt.Sprintf(`{
		"type": "authorized_user",
		"client_id": "cid",
		"client_secret": %q,
		"refresh_token": %q,
		"universe_domain": "example.universe"
	}`, secretSentinel, secretSentinel))
	badTypeFile := writeFile("bad_type.json", fmt.Sprintf(`{"type":"unknown_custom_cred","client_secret":%q}`, secretSentinel))
	noTypeFile := writeFile("no_type.json", fmt.Sprintf(`{"project_id":"p","private_key":%q}`, secretSentinel))
	badJSONFile := writeFile("bad.json", fmt.Sprintf(`{"private_key":%q, not-json`, secretSentinel))
	badKeySAFile := writeFile("bad_key_sa.json", fmt.Sprintf(`{
		"type": "service_account",
		"project_id": "test-proj",
		"private_key_id": "kid1",
		"private_key": %q,
		"client_email": "sa@test-proj.iam.gserviceaccount.com",
		"token_uri": "https://oauth2.googleapis.com/token"
	}`, secretSentinel))
	invalidFileUniverse := writeFile("bad_universe.json", fmt.Sprintf(`{
		"type": "authorized_user",
		"client_id": "cid",
		"client_secret": %q,
		"refresh_token": %q,
		"universe_domain": "https://bad.universe"
	}`, secretSentinel, secretSentinel))
	oversizedCredFile := writeFile("oversized.json", fmt.Sprintf(`{"type":"authorized_user","client_secret":%q,"padding":%q}`,
		secretSentinel, strings.Repeat("A", (1<<20)+64)))

	symlinkSA := filepath.Join(dir, "sa_symlink.json")
	hasSymlink := true
	if err := os.Symlink(saFile, symlinkSA); err != nil {
		if runtime.GOOS == "windows" {
			hasSymlink = false
		} else {
			t.Fatal(err)
		}
	}

	validCases := []struct {
		name string
		cfg  Config
	}{
		{name: "zero config", cfg: Config{}},
		{name: "service_account file", cfg: Config{CredentialsFile: saFile}},
		{name: "gdch_service_account file", cfg: Config{CredentialsFile: gdchFile}},
		{name: "impersonated_service_account file", cfg: Config{CredentialsFile: impersonatedSAFile}},
		{name: "external_account_authorized_user file", cfg: Config{CredentialsFile: extAuthorizedUserFile}},
		{name: "authorized_user file", cfg: Config{CredentialsFile: authorizedUserFile}},
		{name: "authorized_user without JSON universe + default googleapis.com", cfg: Config{CredentialsFile: authorizedUserFile, UniverseDomain: "googleapis.com"}},
		{name: "gdch_service_account without JSON universe + default googleapis.com", cfg: Config{CredentialsFile: gdchFile, UniverseDomain: "googleapis.com"}},
		{name: "external_account matching universe", cfg: Config{CredentialsFile: extFileWithUniverse, UniverseDomain: "example.universe"}},
		{name: "loopback http ipv4 endpoints", cfg: Config{BigQueryEndpoint: "http://127.0.0.1:8080/bigquery/v2/", StorageEndpoint: "http://127.0.0.1:9090"}},
		{name: "loopback http localhost and ipv6", cfg: Config{BigQueryEndpoint: "http://localhost:8080", StorageEndpoint: "http://[::1]:9090"}},
		{name: "https custom PSC endpoints and bare host:port", cfg: Config{BigQueryEndpoint: "bigquerystorage-psc.p.googleapis.com:443", StorageEndpoint: "https://storage-psc.p.googleapis.com"}},
		{name: "domain-scoped quota project", cfg: Config{QuotaProject: "google.com:my-billing-proj"}},
	}
	if hasSymlink {
		validCases = append(validCases, struct {
			name string
			cfg  Config
		}{name: "symlink to service_account file", cfg: Config{CredentialsFile: symlinkSA}})
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err != nil {
				t.Errorf("Validate() returned unexpected error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name       string
		cfg        Config
		wantSubstr string
	}{
		{
			name:       "mutually exclusive credentials-file and impersonate-service-account",
			cfg:        Config{CredentialsFile: saFile, ImpersonateServiceAccount: "target@proj.iam.gserviceaccount.com"},
			wantSubstr: "mutually exclusive",
		},
		{
			name:       "non-loopback http bigquery-endpoint rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "http://bigquery.example.com/bigquery/v2/" + secretSentinel},
			wantSubstr: "plain http:// is only allowed for loopback",
		},
		{
			name:       "non-loopback private IP http storage-endpoint rejected",
			cfg:        Config{StorageEndpoint: "http://10.128.0.5:8080"},
			wantSubstr: "plain http:// is only allowed for loopback",
		},
		{
			name:       "unsupported ftp scheme rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "ftp://user:" + secretSentinel + "@127.0.0.1:21"},
			wantSubstr: "scheme must be https://",
		},
		{
			name:       "userinfo in endpoint rejected without leaking secret",
			cfg:        Config{StorageEndpoint: "https://user:" + secretSentinel + "@storage.example.com"},
			wantSubstr: "userinfo is not permitted",
		},
		{
			name:       "bare host:port userinfo @ bypass rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "user:" + secretSentinel + "@evil.example:443"},
			wantSubstr: "userinfo is not permitted",
		},
		{
			name:       "query parameters in endpoint rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com?token=" + secretSentinel},
			wantSubstr: "query parameters and fragments are not permitted",
		},
		{
			name:       "trailing question mark ForceQuery in endpoint rejected",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com?"},
			wantSubstr: "query parameters and fragments are not permitted",
		},
		{
			name:       "fragment in endpoint rejected without leaking secret",
			cfg:        Config{StorageEndpoint: "https://storage.example.com#token=" + secretSentinel},
			wantSubstr: "query parameters and fragments are not permitted",
		},
		{
			name:       "trailing hash fragment delimiter in endpoint rejected",
			cfg:        Config{StorageEndpoint: "https://storage.example.com#"},
			wantSubstr: "query parameters and fragments are not permitted",
		},
		{
			name:       "url.Parse malformed escape with secret rejected without leaking secret",
			cfg:        Config{StorageEndpoint: "https://user:" + secretSentinel + "@storage.example.com/%zz"},
			wantSubstr: "invalid -storage-endpoint",
		},
		{
			name:       "url.Parse invalid port secret rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com:" + secretSentinel},
			wantSubstr: "invalid -bigquery-endpoint",
		},
		{
			name:       "out-of-range port with secret rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com:99999/" + secretSentinel},
			wantSubstr: "port",
		},
		{
			name:       "empty port after colon with secret rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com:/" + secretSentinel},
			wantSubstr: "empty port after colon",
		},
		{
			name:       "missing host with secret rejected without leaking secret",
			cfg:        Config{StorageEndpoint: "https:///path/" + secretSentinel},
			wantSubstr: "missing host",
		},
		{
			name:       "backslash authority confusion in endpoint rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "https://127.0.0.1\\" + secretSentinel + "@evil.example"},
			wantSubstr: "backslash is not permitted",
		},
		{
			name:       "vertical tab control character in endpoint rejected without leaking secret",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com/v2/" + secretSentinel + "\x0b"},
			wantSubstr: "control characters",
		},
		{
			name:       "unit separator control character in endpoint rejected",
			cfg:        Config{StorageEndpoint: "https://storage.example.com\x1f"},
			wantSubstr: "control characters",
		},
		{
			name:       "DEL 0x7f control character in endpoint rejected",
			cfg:        Config{BigQueryEndpoint: "https://bigquery.example.com\x7f"},
			wantSubstr: "control characters",
		},
		{
			name:       "oversized credentials-file rejected",
			cfg:        Config{CredentialsFile: oversizedCredFile},
			wantSubstr: "exceeds maximum size",
		},
		{
			name:       "credentials-file pointing to directory rejected",
			cfg:        Config{CredentialsFile: dir},
			wantSubstr: "directory",
		},
		{
			name:       "missing credentials-file rejected",
			cfg:        Config{CredentialsFile: filepath.Join(dir, "nonexistent.json")},
			wantSubstr: "reading -credentials-file",
		},
		{
			name:       "malformed credentials JSON rejected",
			cfg:        Config{CredentialsFile: badJSONFile},
			wantSubstr: "parsing -credentials-file",
		},
		{
			name:       "missing type in credentials JSON rejected",
			cfg:        Config{CredentialsFile: noTypeFile},
			wantSubstr: "missing required \"type\"",
		},
		{
			name:       "unsupported type in credentials JSON rejected",
			cfg:        Config{CredentialsFile: badTypeFile},
			wantSubstr: "unsupported type",
		},
		{
			name:       "invalid private key in service_account JSON rejected without leaking key",
			cfg:        Config{CredentialsFile: badKeySAFile},
			wantSubstr: "validating -credentials-file",
		},
		{
			name:       "invalid universe_domain in credentials JSON rejected without leaking secret",
			cfg:        Config{CredentialsFile: invalidFileUniverse},
			wantSubstr: "invalid universe_domain",
		},
		{
			name:       "conflicting universe-domain vs credentials file rejected",
			cfg:        Config{CredentialsFile: userConflictFile, UniverseDomain: "other.universe"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "service_account without JSON universe_domain + non-default universe-domain rejected early",
			cfg:        Config{CredentialsFile: saFile, UniverseDomain: "apis-tpclp.goog"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "external_account without JSON universe_domain + non-default universe-domain rejected early",
			cfg:        Config{CredentialsFile: extFileNoUniverse, UniverseDomain: "apis-tpclp.goog"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "impersonated_service_account without JSON universe_domain + non-default universe-domain rejected early",
			cfg:        Config{CredentialsFile: impersonatedSAFile, UniverseDomain: "apis-tpclp.goog"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "authorized_user without JSON universe_domain + non-default universe-domain rejected early",
			cfg:        Config{CredentialsFile: authorizedUserFile, UniverseDomain: "apis-tpclp.goog"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "gdch_service_account without JSON universe_domain + non-default universe-domain rejected early",
			cfg:        Config{CredentialsFile: gdchFile, UniverseDomain: "apis-tpclp.goog"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "external_account_authorized_user without JSON universe_domain + non-default universe-domain rejected early",
			cfg:        Config{CredentialsFile: extAuthorizedUserFile, UniverseDomain: "apis-tpclp.goog"},
			wantSubstr: "conflicts with universe_domain",
		},
		{
			name:       "impersonate-service-account path traversal rejected",
			cfg:        Config{ImpersonateServiceAccount: "../../evil@proj.iam.gserviceaccount.com"},
			wantSubstr: "invalid -impersonate-service-account",
		},
		{
			name:       "quota-project header injection rejected",
			cfg:        Config{QuotaProject: "bad-proj\r\nX-Evil: 1"},
			wantSubstr: "invalid -quota-project",
		},
		{
			name:       "universe-domain with scheme rejected",
			cfg:        Config{UniverseDomain: "https://apis-tpclp.goog"},
			wantSubstr: "invalid -universe-domain",
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for %+v, want error containing %q", tc.cfg, tc.wantSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("Validate() error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
			if strings.Contains(err.Error(), secretSentinel) {
				t.Fatalf("Validate() error leaked credential secret sentinel: %q", err.Error())
			}
		})
	}
}

type captureWriteStreamServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	mu          sync.Mutex
	authHeaders []string
	quotaProjs  []string
}

func (s *captureWriteStreamServer) GetWriteStream(ctx context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		s.mu.Lock()
		s.authHeaders = append(s.authHeaders, md.Get("authorization")...)
		s.quotaProjs = append(s.quotaProjs, md.Get("x-goog-user-project")...)
		s.mu.Unlock()
	}
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Type:     storagepb.WriteStream_COMMITTED,
		Location: "US",
	}, nil
}

func TestWireCredentialsEndpointsQuotaProjectAndImpersonation(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("credentials-file, quota-project, and loopback HTTP/gRPC endpoints", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"file-cred-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()

		credFile := writeExternalAccountCredFile(t, tokenSrv.URL, "")

		var (
			restMu           sync.Mutex
			gotRESTAuth      string
			gotRESTQuotaProj string
		)
		restSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			restMu.Lock()
			gotRESTAuth = r.Header.Get("Authorization")
			gotRESTQuotaProj = r.Header.Get("X-Goog-User-Project")
			restMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer restSrv.Close()

		var (
			gcsMu           sync.Mutex
			gotGCSAuth      string
			gotGCSQuotaProj string
		)
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gcsMu.Lock()
			gotGCSAuth = r.Header.Get("Authorization")
			gotGCSQuotaProj = r.Header.Get("X-Goog-User-Project")
			gcsMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[]}`)
		}))
		defer gcsSrv.Close()

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		grpcSrv := grpc.NewServer()
		captureWrite := &captureWriteStreamServer{}
		storagepb.RegisterBigQueryWriteServer(grpcSrv, captureWrite)
		grpcDone := make(chan struct{})
		go func() {
			defer close(grpcDone)
			_ = grpcSrv.Serve(lis)
		}()
		defer func() {
			grpcSrv.Stop()
			<-grpcDone
		}()

		ctx := context.Background()
		restCfg := Config{
			CredentialsFile:  credFile,
			QuotaProject:     "quota-billing-proj",
			BigQueryEndpoint: restSrv.URL,
			StorageEndpoint:  gcsSrv.URL,
		}

		// 1. BigQuery REST options
		bqOpts, closeBQ, err := restCfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer closeBQ()
		bqClient, bqEndpoint, closeBQClient, err := googlehttp.NewClient(ctx, []string{"https://www.googleapis.com/auth/bigquery"}, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(BQ): %v", err)
		}
		defer closeBQClient()
		if want := restSrv.URL + "/bigquery/v2/"; bqEndpoint != want {
			t.Errorf("bqEndpoint = %q, want %q", bqEndpoint, want)
		}
		resp, err := bqClient.Get(bqEndpoint + "projects/p/datasets/d")
		if err != nil {
			t.Fatalf("bqClient.Get: %v", err)
		}
		_ = resp.Body.Close()
		restMu.Lock()
		restAuthSnap, restQuotaSnap := gotRESTAuth, gotRESTQuotaProj
		restMu.Unlock()
		if restAuthSnap != "Bearer file-cred-token" || restQuotaSnap != "quota-billing-proj" {
			t.Errorf("BQ REST headers = (Auth=%q, Quota=%q), want (Bearer file-cred-token, quota-billing-proj)",
				restAuthSnap, restQuotaSnap)
		}

		// 2. Storage options
		stOpts, closeSt, err := restCfg.StorageOptions(ctx, nil)
		if err != nil {
			t.Fatalf("StorageOptions: %v", err)
		}
		defer closeSt()
		stClient, stEndpoint, closeStClient, err := googlehttp.NewClient(ctx, []string{defaultStorageReadOnlyScope}, stOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(Storage): %v", err)
		}
		defer closeStClient()
		if stEndpoint != gcsSrv.URL {
			t.Errorf("stEndpoint = %q, want %q", stEndpoint, gcsSrv.URL)
		}
		stResp, err := stClient.Get(stEndpoint + "/storage/v1/b/bkt/o")
		if err != nil {
			t.Fatalf("stClient.Get: %v", err)
		}
		_ = stResp.Body.Close()
		gcsMu.Lock()
		gcsAuthSnap, gcsQuotaSnap := gotGCSAuth, gotGCSQuotaProj
		gcsMu.Unlock()
		if gcsAuthSnap != "Bearer file-cred-token" || gcsQuotaSnap != "quota-billing-proj" {
			t.Errorf("GCS headers = (Auth=%q, Quota=%q), want (Bearer file-cred-token, quota-billing-proj)",
				gcsAuthSnap, gcsQuotaSnap)
		}

		// 3. BigQuery Storage Write gRPC options over loopback http://127.0.0.1:port
		writeCfg := Config{
			CredentialsFile:  credFile,
			QuotaProject:     "quota-billing-proj",
			BigQueryEndpoint: "http://" + lis.Addr().String(),
		}
		wOpts, closeW, err := writeCfg.BigQueryWriteOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryWriteOptions: %v", err)
		}
		defer closeW()
		mwClient, err := managedwriter.NewClient(ctx, "test-proj", wOpts...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		defer func() { _ = mwClient.Close() }()
		if _, err := mwClient.GetWriteStream(ctx, &storagepb.GetWriteStreamRequest{
			Name: "projects/test-proj/datasets/otel/tables/otel_spans/streams/_default",
		}); err != nil {
			t.Fatalf("GetWriteStream: %v", err)
		}
		captureWrite.mu.Lock()
		gotWriteAuth := slices.Clone(captureWrite.authHeaders)
		gotWriteQuota := slices.Clone(captureWrite.quotaProjs)
		captureWrite.mu.Unlock()
		if !slices.Contains(gotWriteAuth, "Bearer file-cred-token") {
			t.Errorf("gRPC authorization metadata = %v, want Bearer file-cred-token", gotWriteAuth)
		}
		if !slices.Contains(gotWriteQuota, "quota-billing-proj") {
			t.Errorf("gRPC x-goog-user-project metadata = %v, want quota-billing-proj", gotWriteQuota)
		}
	})

	t.Run("impersonate-service-account and universe-domain derive universe endpoints", func(t *testing.T) {
		const universe = "sovereign.example"
		const targetSA = "writer@sovereign-proj.iam.gserviceaccount.com"

		var sourceCalls, iamCalls atomic.Int32
		sourceTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			sourceCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"ambient-source-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer sourceTokenSrv.Close()

		adcFile := writeExternalAccountCredFile(t, sourceTokenSrv.URL, universe)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcFile)

		var (
			iamMu      sync.Mutex
			gotIAMHost string
			gotIAMPath string
			gotIAMAuth string
		)
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iamCalls.Add(1)
			iamMu.Lock()
			gotIAMAuth = r.Header.Get("Authorization")
			gotIAMPath = r.URL.Path
			iamMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-sovereign-token","expireTime":%q}`, exp)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		restore := SetImpersonationHTTPTransport(func(base http.RoundTripper) http.RoundTripper {
			return rewriteHostTransport{
				base:   base,
				target: iamURL,
				onRound: func(req *http.Request) {
					iamMu.Lock()
					gotIAMHost = req.URL.Host
					iamMu.Unlock()
				},
			}
		})
		defer restore()

		cfg := Config{
			ImpersonateServiceAccount: targetSA,
			UniverseDomain:            universe,
		}
		ctx := context.Background()

		// Without explicit -bigquery-endpoint / -storage-endpoint, UniverseDomain
		// derives https://bigquery.<universe>/bigquery/v2/ and https://storage.<universe>.
		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer closeBQ()
		bqClient, bqEndpoint, closeBQClient, err := googlehttp.NewClient(ctx, []string{"https://www.googleapis.com/auth/bigquery"}, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(BQ): %v", err)
		}
		defer closeBQClient()
		if want := "https://bigquery." + universe + "/bigquery/v2/"; bqEndpoint != want {
			t.Errorf("derived BigQuery universe endpoint = %q, want %q", bqEndpoint, want)
		}

		stOpts, closeSt, err := cfg.StorageOptions(ctx, nil)
		if err != nil {
			t.Fatalf("StorageOptions: %v", err)
		}
		defer closeSt()
		_, stEndpoint, closeStClient, err := googlehttp.NewClient(ctx, []string{defaultStorageReadOnlyScope}, stOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(Storage): %v", err)
		}
		defer closeStClient()
		if want := "https://storage." + universe; stEndpoint != want {
			t.Errorf("derived Storage universe endpoint = %q, want %q", stEndpoint, want)
		}

		// Exercise an authenticated request against a local mock endpoint using the impersonated client.
		var (
			apiMu      sync.Mutex
			gotAPIAuth string
		)
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiMu.Lock()
			gotAPIAuth = r.Header.Get("Authorization")
			apiMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer apiSrv.Close()
		resp, err := bqClient.Get(apiSrv.URL + "/bigquery/v2/projects/p/datasets/d")
		if err != nil {
			t.Fatalf("impersonated bqClient.Get: %v", err)
		}
		_ = resp.Body.Close()

		if sourceCalls.Load() != 1 || iamCalls.Load() != 1 {
			t.Errorf("token exchange counts = (source=%d, iam=%d), want (1, 1)", sourceCalls.Load(), iamCalls.Load())
		}
		iamMu.Lock()
		iamHostSnap, iamAuthSnap, iamPathSnap := gotIAMHost, gotIAMAuth, gotIAMPath
		iamMu.Unlock()
		apiMu.Lock()
		apiAuthSnap := gotAPIAuth
		apiMu.Unlock()
		if iamHostSnap != "iamcredentials."+universe {
			t.Errorf("IAM Credentials host = %q, want %q", iamHostSnap, "iamcredentials."+universe)
		}
		if iamAuthSnap != "Bearer ambient-source-token" {
			t.Errorf("IAM Credentials Authorization = %q, want Bearer ambient-source-token", iamAuthSnap)
		}
		if !strings.Contains(iamPathSnap, "serviceAccounts/"+targetSA+":generateAccessToken") {
			t.Errorf("IAM Credentials path = %q, want target %s", iamPathSnap, targetSA)
		}
		if apiAuthSnap != "Bearer impersonated-sovereign-token" {
			t.Errorf("downstream BigQuery Authorization = %q, want Bearer impersonated-sovereign-token", apiAuthSnap)
		}
	})

	t.Run("extraOpts WithoutAuthentication stays compatible with endpoint and quota flags", func(t *testing.T) {
		var (
			pathMu  sync.Mutex
			gotPath string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pathMu.Lock()
			gotPath = r.URL.Path
			pathMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer srv.Close()

		cfg := Config{
			QuotaProject:     "test-quota-proj",
			BigQueryEndpoint: srv.URL + "/bigquery/v2",
			StorageEndpoint:  srv.URL + "/storage/v1/",
		}
		ctx := context.Background()
		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer closeBQ()
		hc, ep, closeHC, err := googlehttp.NewClient(ctx, nil, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(BQ WithoutAuthentication): %v", err)
		}
		defer closeHC()
		if want := srv.URL + "/bigquery/v2/"; ep != want {
			t.Errorf("normalized BQ endpoint = %q, want %q", ep, want)
		}
		resp, err := hc.Get(ep + "projects/p/datasets/d")
		if err != nil {
			t.Fatalf("hc.Get: %v", err)
		}
		_ = resp.Body.Close()
		pathMu.Lock()
		pathSnap := gotPath
		pathMu.Unlock()
		if pathSnap != "/bigquery/v2/projects/p/datasets/d" {
			t.Errorf("request path = %q, want /bigquery/v2/projects/p/datasets/d", pathSnap)
		}

		stOpts, closeSt, err := cfg.StorageOptions(ctx, nil, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("StorageOptions: %v", err)
		}
		defer closeSt()
		_, stEP, closeStHC, err := googlehttp.NewClient(ctx, nil, stOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(Storage WithoutAuthentication): %v", err)
		}
		defer closeStHC()
		if stEP != srv.URL {
			t.Errorf("normalized Storage endpoint = %q, want %q", stEP, srv.URL)
		}
	})

	t.Run("gdch_service_account exchanges token using target endpoint STSAudience", func(t *testing.T) {
		var (
			gdchMu      sync.Mutex
			gotAudience string
		)
		gdchTokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("Decode GDCH request: %v", err)
			}
			gdchMu.Lock()
			gotAudience = body["audience"]
			gdchMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"gdch-sts-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer gdchTokenSrv.Close()

		var (
			apiMu   sync.Mutex
			gotAuth string
		)
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiMu.Lock()
			gotAuth = r.Header.Get("Authorization")
			apiMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer apiSrv.Close()

		ecdsaPEM, _ := generateECDSAP256KeyAndCACert(t)
		tlsCAPath := filepath.Join(t.TempDir(), "gdch_tls_ca.pem")
		tlsCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gdchTokenSrv.Certificate().Raw})
		if err := os.WriteFile(tlsCAPath, tlsCAPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		gdchPath := filepath.Join(t.TempDir(), "gdch_live.json")
		gdchJSON := fmt.Sprintf(`{
			"type": "gdch_service_account",
			"format_version": "1",
			"project": "gdch-proj",
			"name": "exporter-sa",
			"ca_cert_path": %q,
			"private_key_id": "kid-gdch",
			"private_key": %q,
			"token_uri": %q
		}`, tlsCAPath, ecdsaPEM, gdchTokenSrv.URL)
		if err := os.WriteFile(gdchPath, []byte(gdchJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg := Config{
			CredentialsFile:  gdchPath,
			BigQueryEndpoint: apiSrv.URL,
		}
		ctx := context.Background()
		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(GDCH): %v", err)
		}
		defer closeBQ()
		hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{"https://www.googleapis.com/auth/bigquery"}, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(GDCH): %v", err)
		}
		defer closeHC()
		resp, err := hc.Get(ep + "projects/p/datasets/d")
		if err != nil {
			t.Fatalf("GDCH hc.Get: %v", err)
		}
		_ = resp.Body.Close()
		gdchMu.Lock()
		audSnap := gotAudience
		gdchMu.Unlock()
		apiMu.Lock()
		authSnap := gotAuth
		apiMu.Unlock()
		if audSnap != apiSrv.URL {
			t.Errorf("GDCH STS audience = %q, want %q", audSnap, apiSrv.URL)
		}
		if authSnap != "Bearer gdch-sts-token" {
			t.Errorf("GDCH Authorization = %q, want Bearer gdch-sts-token", authSnap)
		}
	})

	t.Run("mixed-case -universe-domain preserves exact JSON universe_domain casing for ValidateUniverseDomain", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"mixed-universe-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		grpcSrv := grpc.NewServer()
		captureWrite := &captureWriteStreamServer{}
		storagepb.RegisterBigQueryWriteServer(grpcSrv, captureWrite)
		grpcDone := make(chan struct{})
		go func() {
			defer close(grpcDone)
			_ = grpcSrv.Serve(lis)
		}()
		defer func() {
			grpcSrv.Stop()
			<-grpcDone
		}()

		// Use mixed-case "Apis-Tpclp.Goog" in JSON so lowercasing fileUniverse
		// would mismatch creds.UniverseDomain() and fail this regression test.
		authUserPath := filepath.Join(t.TempDir(), "auth_user_universe.json")
		authUserJSON := `{
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
			"universe_domain": "Apis-Tpclp.Goog"
		}`
		if err := os.WriteFile(authUserPath, []byte(authUserJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		ctx := context.Background()
		userCfg := Config{
			CredentialsFile: authUserPath,
			UniverseDomain:  "APIS-TPCLP.GOOG",
		}
		resolved, err := userCfg.resolveAndValidate(nil)
		if err != nil {
			t.Fatalf("resolveAndValidate: %v", err)
		}
		if resolved.effectiveUniverse != "Apis-Tpclp.Goog" {
			t.Fatalf("effectiveUniverse = %q, want exact JSON casing %q", resolved.effectiveUniverse, "Apis-Tpclp.Goog")
		}
		bqOpts, closeUserBQ, err := userCfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(authorized_user): %v", err)
		}
		defer closeUserBQ()

		var (
			extractedCreds *auth.Credentials
			clientUD       string
		)
		for _, opt := range bqOpts {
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
				extractedCreds = ac.Interface().(*auth.Credentials)
			}
			if ud := settings.Elem().FieldByName("UniverseDomain"); ud.IsValid() && ud.String() != "" {
				clientUD = ud.String()
			}
		}
		if extractedCreds == nil {
			t.Fatal("expected AuthCredentials in BigQueryRESTOptions")
		}
		gotCredUD, err := extractedCreds.UniverseDomain(ctx)
		if err != nil {
			t.Fatalf("creds.UniverseDomain: %v", err)
		}
		if gotCredUD != "Apis-Tpclp.Goog" || clientUD != "Apis-Tpclp.Goog" {
			t.Fatalf("creds.UniverseDomain()=%q, clientUniverseDomain=%q, want exact JSON casing %q",
				gotCredUD, clientUD, "Apis-Tpclp.Goog")
		}

		_, bqEndpoint, closeHC, err := googlehttp.NewClient(ctx, []string{"https://www.googleapis.com/auth/bigquery"}, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(BQ): %v", err)
		}
		defer closeHC()
		if want := "https://bigquery.apis-tpclp.goog/bigquery/v2/"; bqEndpoint != want {
			t.Errorf("derived BQ endpoint = %q, want %q", bqEndpoint, want)
		}

		// Also verify end-to-end gRPC ValidateUniverseDomain over managedwriter
		// when JSON has mixed-case "Apis-Tpclp.Goog" and -universe-domain is uppercase.
		extMixedFile := writeExternalAccountCredFile(t, tokenSrv.URL, "Apis-Tpclp.Goog")
		writeCfg := Config{
			CredentialsFile:  extMixedFile,
			UniverseDomain:   "APIS-TPCLP.GOOG",
			BigQueryEndpoint: "http://" + lis.Addr().String(),
		}
		wOpts, closeW, err := writeCfg.BigQueryWriteOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryWriteOptions: %v", err)
		}
		defer closeW()
		mwClient, err := managedwriter.NewClient(ctx, "test-proj", wOpts...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient: %v", err)
		}
		defer func() { _ = mwClient.Close() }()
		if _, err := mwClient.GetWriteStream(ctx, &storagepb.GetWriteStreamRequest{
			Name: "projects/test-proj/datasets/otel/tables/otel_spans/streams/_default",
		}); err != nil {
			t.Fatalf("GetWriteStream with mixed-case -universe-domain failed: %v", err)
		}

		// Derived endpoints from mixed-case JSON "Apis-Tpclp.Goog" must use lowercase DNS hostnames.
		stCfg := Config{
			CredentialsFile: extMixedFile,
			UniverseDomain:  "APIS-TPCLP.GOOG",
		}
		stOpts, closeSt, err := stCfg.StorageOptions(ctx, nil)
		if err != nil {
			t.Fatalf("StorageOptions: %v", err)
		}
		defer closeSt()
		_, stEndpoint, closeStHC, err := googlehttp.NewClient(ctx, []string{defaultStorageReadOnlyScope}, stOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(Storage): %v", err)
		}
		defer closeStHC()
		if want := "https://storage.apis-tpclp.goog"; stEndpoint != want {
			t.Errorf("derived Storage endpoint = %q, want lowercase %q", stEndpoint, want)
		}
	})
}

func TestDefaultUniversePreservesMTLSEndpoints(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	gduCredFile := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "googleapis.com")
	noUniverseCredFile := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "")

	const (
		wantBQMTLS      = "https://bigquery.mtls.googleapis.com/bigquery/v2/"
		wantStorageMTLS = "https://storage.mtls.googleapis.com/storage/v1/"
	)

	cases := []struct {
		name      string
		cfg       Config
		adcFile   string
		extraOpts []option.ClientOption
	}{
		{
			name: "credentials-file with explicit googleapis.com universe_domain",
			cfg:  Config{CredentialsFile: gduCredFile},
		},
		{
			name:    "explicit -universe-domain=googleapis.com with ambient credentials",
			cfg:     Config{UniverseDomain: "googleapis.com"},
			adcFile: noUniverseCredFile,
		},
		{
			name:      "explicit mixed-case -universe-domain=GOOGLEAPIS.COM",
			cfg:       Config{UniverseDomain: "GOOGLEAPIS.COM"},
			extraOpts: []option.ClientOption{option.WithoutAuthentication()},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.adcFile != "" {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", tc.adcFile)
			}
			ctx := context.Background()

			bqOpts, closeBQ, err := tc.cfg.BigQueryRESTOptions(ctx, tc.extraOpts...)
			if err != nil {
				t.Fatalf("BigQueryRESTOptions: %v", err)
			}
			defer closeBQ()

			bqSvc, err := bigqueryapi.NewService(ctx, bqOpts...)
			if err != nil {
				t.Fatalf("bigqueryapi.NewService: %v", err)
			}
			if bqSvc.BasePath != wantBQMTLS {
				t.Errorf("bigqueryapi.Service.BasePath = %q, want mTLS endpoint %q", bqSvc.BasePath, wantBQMTLS)
			}

			// Also verify the googlehttp.NewClient -> bigqueryapi.NewService wiring
			// used by operator CLIs leaves endpoint unset so NewService picks mTLS.
			hc, ep, closeHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
			if err != nil {
				t.Fatalf("googlehttp.NewClient(BQ): %v", err)
			}
			defer closeHC()
			if ep != "" {
				t.Errorf("googlehttp.NewClient(BQ) endpoint = %q, want empty so caller service uses mTLS", ep)
			}
			bqSvcHTTP, err := bigqueryapi.NewService(ctx, option.WithHTTPClient(hc))
			if err != nil {
				t.Fatalf("bigqueryapi.NewService(WithHTTPClient): %v", err)
			}
			if bqSvcHTTP.BasePath != wantBQMTLS {
				t.Errorf("bigqueryapi.NewService(WithHTTPClient).BasePath = %q, want mTLS endpoint %q", bqSvcHTTP.BasePath, wantBQMTLS)
			}

			stOpts, closeSt, err := tc.cfg.StorageOptions(ctx, nil, tc.extraOpts...)
			if err != nil {
				t.Fatalf("StorageOptions: %v", err)
			}
			defer closeSt()

			stSvc, err := storageapi.NewService(ctx, stOpts...)
			if err != nil {
				t.Fatalf("storageapi.NewService: %v", err)
			}
			if stSvc.BasePath != wantStorageMTLS {
				t.Errorf("storageapi.Service.BasePath = %q, want mTLS endpoint %q", stSvc.BasePath, wantStorageMTLS)
			}
		})
	}
}

func writeServiceAccountCredFile(t *testing.T, privPEM, universe string) string {
	t.Helper()
	payload := map[string]any{
		"type":           "service_account",
		"project_id":     "test-proj",
		"private_key_id": "kid1",
		"private_key":    privPEM,
		"client_email":   "sa@test-proj.iam.gserviceaccount.com",
		"token_uri":      "https://oauth2.googleapis.com/token",
	}
	if universe != "" {
		payload["universe_domain"] = universe
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(credPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return credPath
}

func TestGoogleCloudUniverseDomainEnvAndSyncValidation(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	privPEM := generateRSAPrivateKeyPEM(t)

	gduSAWithoutUniverse := writeServiceAccountCredFile(t, privPEM, "")
	gduSAExplicitUniverse := writeServiceAccountCredFile(t, privPEM, "googleapis.com")
	sovereignSA := writeServiceAccountCredFile(t, privPEM, "sovereign.example")

	t.Run("invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN rejected when flag unset", func(t *testing.T) {
		for _, bad := range []string{"   ", "https://sovereign.example", "not_a_domain"} {
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", bad)
			cfg := &Config{}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
				t.Errorf("GOOGLE_CLOUD_UNIVERSE_DOMAIN=%q: Validate()=%v, want GOOGLE_CLOUD_UNIVERSE_DOMAIN error", bad, err)
			}
		}
	})

	t.Run("GOOGLE_CLOUD_UNIVERSE_DOMAIN derives sovereign storage and BQ endpoints", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignSA)

		for _, tc := range []struct {
			name string
			cfg  Config
		}{
			{name: "zero config with sovereign env and ADC", cfg: Config{}},
			{name: "quota-project with sovereign env and ADC", cfg: Config{QuotaProject: "billing-proj"}},
			{name: "impersonation with sovereign env and ADC", cfg: Config{ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				cfg := tc.cfg

				stOpts, closeSt, err := cfg.StorageOptions(ctx, nil)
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
					t.Errorf("BQ REST endpoint = %q, want %q", bqEP, want)
				}
			})
		}
	})

	t.Run("GOOGLE_CLOUD_UNIVERSE_DOMAIN conflicts with GDU credentials-file", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
		for _, tc := range []struct {
			name string
			path string
		}{
			{name: "explicit googleapis.com in file", path: gduSAExplicitUniverse},
			{name: "omitted universe_domain in file", path: gduSAWithoutUniverse},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{CredentialsFile: tc.path}
				err := cfg.Validate()
				if err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") || !strings.Contains(err.Error(), "conflicts with universe_domain") {
					t.Fatalf("Validate() = %v, want GOOGLE_CLOUD_UNIVERSE_DOMAIN conflict error", err)
				}
			})
		}
	})

	t.Run("-universe-domain overrides GOOGLE_CLOUD_UNIVERSE_DOMAIN", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")

		cfg := &Config{
			CredentialsFile: gduSAWithoutUniverse,
			UniverseDomain:  "googleapis.com",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(): %v", err)
		}
		ctx := context.Background()
		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions: %v", err)
		}
		defer closeBQ()
		bqSvc, err := bigqueryapi.NewService(ctx, bqOpts...)
		if err != nil {
			t.Fatalf("bigqueryapi.NewService: %v", err)
		}
		if want := "https://bigquery.mtls.googleapis.com/bigquery/v2/"; bqSvc.BasePath != want {
			t.Errorf("bigqueryapi.Service.BasePath = %q, want %q", bqSvc.BasePath, want)
		}
	})

	t.Run("ambient ADC universe mismatch fails synchronously in option builders", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", gduSAWithoutUniverse)

		cases := []struct {
			name string
			env  string
			cfg  Config
		}{
			{
				name: "ambient GDU ADC + -universe-domain=apis-tpclp.goog",
				cfg:  Config{UniverseDomain: "apis-tpclp.goog"},
			},
			{
				name: "ambient GDU ADC + -impersonate-service-account + -universe-domain=apis-tpclp.goog",
				cfg: Config{
					ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com",
					UniverseDomain:            "apis-tpclp.goog",
				},
			},
			{
				name: "ambient GDU ADC + GOOGLE_CLOUD_UNIVERSE_DOMAIN=sovereign.example",
				env:  "sovereign.example",
				cfg:  Config{QuotaProject: "billing-proj"},
			},
			{
				name: "ambient GDU ADC + -impersonate-service-account + GOOGLE_CLOUD_UNIVERSE_DOMAIN=sovereign.example",
				env:  "sovereign.example",
				cfg:  Config{ImpersonateServiceAccount: "target@test-proj.iam.gserviceaccount.com"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.env)
				ctx := context.Background()
				cfg := tc.cfg

				if _, closeBQ, err := cfg.BigQueryRESTOptions(ctx); err == nil {
					closeBQ()
					t.Error("BigQueryRESTOptions succeeded, want synchronous universe conflict error")
				} else if !strings.Contains(err.Error(), "conflicts with credentials universe_domain") {
					t.Errorf("BigQueryRESTOptions error = %q, want credentials universe_domain conflict", err.Error())
				}

				if _, closeW, err := cfg.BigQueryWriteOptions(ctx); err == nil {
					closeW()
					t.Error("BigQueryWriteOptions succeeded, want synchronous universe conflict error")
				} else if !strings.Contains(err.Error(), "conflicts with credentials universe_domain") {
					t.Errorf("BigQueryWriteOptions error = %q, want credentials universe_domain conflict", err.Error())
				}

				if _, closeSt, err := cfg.StorageOptions(ctx, nil); err == nil {
					closeSt()
					t.Error("StorageOptions succeeded, want synchronous universe conflict error")
				} else if !strings.Contains(err.Error(), "conflicts with credentials universe_domain") {
					t.Errorf("StorageOptions error = %q, want credentials universe_domain conflict", err.Error())
				}
			})
		}
	})

	t.Run("ambient sovereign ADC with default universe fails synchronously across all builders with guidance", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sovereignSA)

		ctx := context.Background()
		cfg := &Config{QuotaProject: "billing-proj"}
		for _, tc := range []struct {
			name string
			fn   func() ([]option.ClientOption, func(), error)
		}{
			{name: "BigQueryRESTOptions", fn: func() ([]option.ClientOption, func(), error) { return cfg.BigQueryRESTOptions(ctx) }},
			{name: "BigQueryWriteOptions", fn: func() ([]option.ClientOption, func(), error) { return cfg.BigQueryWriteOptions(ctx) }},
			{name: "StorageOptions", fn: func() ([]option.ClientOption, func(), error) { return cfg.StorageOptions(ctx, nil) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, cleanup, err := tc.fn()
				if err == nil {
					cleanup()
					t.Fatalf("%s succeeded for sovereign ADC under default universe, want conflict error", tc.name)
				}
				for _, want := range []string{
					"conflicts with credentials universe_domain",
					"-universe-domain",
					"GOOGLE_CLOUD_UNIVERSE_DOMAIN",
				} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%s error = %q, want substring %q", tc.name, err.Error(), want)
					}
				}
			})
		}

		// Explicit -universe-domain matching ambient sovereign ADC + -quota-project succeeds.
		matchingCfg := &Config{
			QuotaProject:   "billing-proj",
			UniverseDomain: "sovereign.example",
		}
		bqOpts, closeBQ, err := matchingCfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions with matching -universe-domain: %v", err)
		}
		defer closeBQ()
		_, bqEP, closeBQHC, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(BQ): %v", err)
		}
		defer closeBQHC()
		if want := "https://bigquery.sovereign.example/bigquery/v2/"; bqEP != want {
			t.Errorf("BQ REST endpoint = %q, want %q", bqEP, want)
		}

		wOpts, closeW, err := matchingCfg.BigQueryWriteOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryWriteOptions with matching -universe-domain: %v", err)
		}
		defer closeW()
		if len(wOpts) == 0 {
			t.Error("BigQueryWriteOptions returned empty options")
		}

		stOpts, closeSt, err := matchingCfg.StorageOptions(ctx, nil)
		if err != nil {
			t.Fatalf("StorageOptions with matching -universe-domain: %v", err)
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

func TestImpersonatedServiceAccountNestedSourceUniverse(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	dir := t.TempDir()
	writeFile := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	nestedOnlyFile := writeFile("imp_nested_only.json", `{
		"type": "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.sovereign.example/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"source_credentials": {
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
			"universe_domain": "Sovereign.Example"
		}
	}`)
	conflictFile := writeFile("imp_conflict.json", `{
		"type": "impersonated_service_account",
		"universe_domain": "googleapis.com",
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"source_credentials": {
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
			"universe_domain": "sovereign.example"
		}
	}`)
	badSourceUniverseFile := writeFile("imp_bad_source_ud.json", `{
		"type": "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"source_credentials": {
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
			"universe_domain": "https://bad.universe"
		}
	}`)

	t.Run("promotes nested source_credentials.universe_domain for endpoints and credentials", func(t *testing.T) {
		ctx := context.Background()
		cfg := &Config{CredentialsFile: nestedOnlyFile}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(): %v", err)
		}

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

		stOpts, closeSt, err := cfg.StorageOptions(ctx, nil)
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

	t.Run("nested source_credentials.universe_domain conflicts with -universe-domain=googleapis.com", func(t *testing.T) {
		cfg := &Config{CredentialsFile: nestedOnlyFile, UniverseDomain: "googleapis.com"}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "conflicts with universe_domain") {
			t.Fatalf("Validate() = %v, want universe_domain conflict", err)
		}
	})

	t.Run("top-level vs source_credentials universe_domain conflict rejected", func(t *testing.T) {
		cfg := &Config{CredentialsFile: conflictFile}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "conflicts with source_credentials universe_domain") {
			t.Fatalf("Validate() = %v, want source_credentials universe_domain conflict", err)
		}
	})

	t.Run("invalid source_credentials universe_domain rejected", func(t *testing.T) {
		cfg := &Config{CredentialsFile: badSourceUniverseFile}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "invalid source_credentials universe_domain") {
			t.Fatalf("Validate() = %v, want invalid source_credentials universe_domain error", err)
		}
	})
}

func TestConfigIsZeroWhitespaceSliceHasAuthOptionAndNonSeekableFile(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("IsZero rejects whitespace-only fields and option builders validate them", func(t *testing.T) {
		cases := []Config{
			{CredentialsFile: "   "},
			{ImpersonateServiceAccount: "   "},
			{QuotaProject: "   "},
			{UniverseDomain: "   "},
			{BigQueryEndpoint: "   "},
			{StorageEndpoint: "   "},
		}
		ctx := context.Background()
		for _, tc := range cases {
			cfg := tc
			if cfg.IsZero() {
				t.Errorf("Config(%+v).IsZero() = true, want false", cfg)
			}
			if _, closeBQ, err := cfg.BigQueryRESTOptions(ctx); err == nil {
				closeBQ()
				t.Errorf("BigQueryRESTOptions(%+v) succeeded, want validation error", cfg)
			}
			if _, closeW, err := cfg.BigQueryWriteOptions(ctx); err == nil {
				closeW()
				t.Errorf("BigQueryWriteOptions(%+v) succeeded, want validation error", cfg)
			}
			if _, closeSt, err := cfg.StorageOptions(ctx, nil); err == nil {
				closeSt()
				t.Errorf("StorageOptions(%+v) succeeded, want validation error", cfg)
			}
		}
	})

	t.Run("sliceHasAuthOption detects pointer-backed option.WithCredentials", func(t *testing.T) {
		if !sliceHasAuthOption([]option.ClientOption{option.WithCredentials(nil)}) {
			t.Fatal("sliceHasAuthOption(option.WithCredentials(nil)) = false, want true")
		}
		if sliceHasAuthOption([]option.ClientOption{option.WithEndpoint("https://example.com")}) {
			t.Fatal("sliceHasAuthOption(option.WithEndpoint) = true, want false")
		}
	})

	t.Run("non-seekable pipe /dev/fd credentials file works across Validate and option builders", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("non-seekable /dev/fd pipe test requires Unix /dev/fd")
		}
		if _, err := os.Stat("/dev/fd"); err != nil {
			t.Skipf("/dev/fd unavailable on %s: %v", runtime.GOOS, err)
		}
		privPEM := generateRSAPrivateKeyPEM(t)
		raw, err := json.Marshal(map[string]any{
			"type":           "service_account",
			"project_id":     "test-proj",
			"private_key_id": "kid1",
			"private_key":    privPEM,
			"client_email":   "sa@test-proj.iam.gserviceaccount.com",
			"token_uri":      "https://oauth2.googleapis.com/token",
		})
		if err != nil {
			t.Fatal(err)
		}

		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		writeErrCh := make(chan error, 1)
		go func() {
			_, werr := w.Write(raw)
			cerr := w.Close()
			if werr != nil {
				writeErrCh <- werr
				return
			}
			writeErrCh <- cerr
		}()

		fdPath := fmt.Sprintf("/dev/fd/%d", r.Fd())
		cfg := &Config{CredentialsFile: fdPath}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%s): %v", fdPath, err)
		}
		if werr := <-writeErrCh; werr != nil {
			t.Fatalf("pipe write: %v", werr)
		}

		ctx := context.Background()
		_, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryRESTOptions(%s): %v", fdPath, err)
		}
		defer closeBQ()

		_, closeW, err := cfg.BigQueryWriteOptions(ctx)
		if err != nil {
			t.Fatalf("BigQueryWriteOptions(%s): %v", fdPath, err)
		}
		defer closeW()

		_, closeSt, err := cfg.StorageOptions(ctx, nil)
		if err != nil {
			t.Fatalf("StorageOptions(%s): %v", fdPath, err)
		}
		defer closeSt()
	})

	t.Run("non-seekable pipe /dev/stdin credentials file works across Validate and option builders", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("non-seekable /dev/stdin pipe test requires Unix /dev/stdin")
		}
		if _, err := os.Stat("/dev/stdin"); err != nil {
			t.Skipf("/dev/stdin unavailable on %s: %v", runtime.GOOS, err)
		}
		privPEM := generateRSAPrivateKeyPEM(t)
		raw, err := json.Marshal(map[string]any{
			"type":           "service_account",
			"project_id":     "test-proj",
			"private_key_id": "kid1",
			"private_key":    privPEM,
			"client_email":   "sa@test-proj.iam.gserviceaccount.com",
			"token_uri":      "https://oauth2.googleapis.com/token",
		})
		if err != nil {
			t.Fatal(err)
		}

		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestDevStdinPipeCredentialsSubprocess$")
		cmd.Env = append(os.Environ(), "GO_TEST_DEV_STDIN_HELPER=1")
		cmd.Stdin = r
		writeErrCh := make(chan error, 1)
		go func() {
			_, werr := w.Write(raw)
			cerr := w.Close()
			if werr != nil {
				writeErrCh <- werr
				return
			}
			writeErrCh <- cerr
		}()

		out, runErr := cmd.CombinedOutput()
		if werr := <-writeErrCh; werr != nil {
			t.Fatalf("pipe write: %v", werr)
		}
		if runErr != nil {
			t.Fatalf("/dev/stdin subprocess failed: %v\noutput:\n%s", runErr, string(out))
		}
	})

	t.Run("inherited regular file on /dev/stdin and /dev/fd/3 works across Validate and option builders", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("inherited /dev/stdin and /dev/fd/3 regular-file tests require Unix")
		}
		if _, err := os.Stat("/dev/stdin"); err != nil {
			t.Skipf("/dev/stdin unavailable on %s: %v", runtime.GOOS, err)
		}
		if _, err := os.Stat("/dev/fd"); err != nil {
			t.Skipf("/dev/fd unavailable on %s: %v", runtime.GOOS, err)
		}
		privPEM := generateRSAPrivateKeyPEM(t)
		saPath := writeServiceAccountCredFile(t, privPEM, "")

		t.Run("regular_file_dev_stdin", func(t *testing.T) {
			f, err := os.Open(saPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestDevStdinPipeCredentialsSubprocess$")
			cmd.Env = append(os.Environ(), "GO_TEST_DEV_STDIN_HELPER=1", "GO_TEST_INHERITED_FD_PATH=/dev/stdin")
			cmd.Stdin = f
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Fatalf("/dev/stdin regular-file subprocess failed: %v\noutput:\n%s", runErr, string(out))
			}
		})

		t.Run("unlinked_regular_file_dev_stdin_herestring", func(t *testing.T) {
			raw, err := os.ReadFile(saPath)
			if err != nil {
				t.Fatal(err)
			}
			tmpPath := filepath.Join(t.TempDir(), "herestring.json")
			if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(tmpPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if err := os.Remove(tmpPath); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestDevStdinPipeCredentialsSubprocess$")
			cmd.Env = append(os.Environ(), "GO_TEST_DEV_STDIN_HELPER=1", "GO_TEST_INHERITED_FD_PATH=/dev/stdin")
			cmd.Stdin = f
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Fatalf("/dev/stdin unlinked regular-file subprocess failed: %v\noutput:\n%s", runErr, string(out))
			}
		})

		t.Run("regular_file_dev_fd_3", func(t *testing.T) {
			f, err := os.Open(saPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestDevStdinPipeCredentialsSubprocess$")
			cmd.Env = append(os.Environ(), "GO_TEST_DEV_STDIN_HELPER=1", "GO_TEST_INHERITED_FD_PATH=/dev/fd/3")
			cmd.ExtraFiles = []*os.File{f}
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Fatalf("/dev/fd/3 regular-file subprocess failed: %v\noutput:\n%s", runErr, string(out))
			}
		})
	})
}

func TestDevStdinPipeCredentialsSubprocess(t *testing.T) {
	if os.Getenv("GO_TEST_DEV_STDIN_HELPER") != "1" {
		t.Skip("helper subprocess test")
	}
	credPath := os.Getenv("GO_TEST_INHERITED_FD_PATH")
	if credPath == "" {
		credPath = "/dev/stdin"
	}
	cfg := &Config{CredentialsFile: credPath}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate(%s): %v", credPath, err)
	}
	ctx := context.Background()
	_, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
	if err != nil {
		t.Fatalf("BigQueryRESTOptions(%s): %v", credPath, err)
	}
	defer closeBQ()

	_, closeW, err := cfg.BigQueryWriteOptions(ctx)
	if err != nil {
		t.Fatalf("BigQueryWriteOptions(%s): %v", credPath, err)
	}
	defer closeW()

	_, closeSt, err := cfg.StorageOptions(ctx, nil)
	if err != nil {
		t.Fatalf("StorageOptions(%s): %v", credPath, err)
	}
	defer closeSt()
}

func TestNilConfigAndConcurrentCredCacheInit(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("nil Config with valid GOOGLE_CLOUD_UNIVERSE_DOMAIN does not panic", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
		var cfg *Config
		if !cfg.IsZero() {
			t.Fatal("(*Config)(nil).IsZero() = false, want true")
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("(*Config)(nil).Validate() = %v, want nil", err)
		}
		ctx := context.Background()

		bqOpts, closeBQ, err := cfg.BigQueryRESTOptions(ctx, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("(*Config)(nil).BigQueryRESTOptions: %v", err)
		}
		defer closeBQ()
		_, bqEP, closeBQHC, err := googlehttp.NewClient(ctx, nil, bqOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(BQ): %v", err)
		}
		defer closeBQHC()
		if want := "https://bigquery.sovereign.example/bigquery/v2/"; bqEP != want {
			t.Errorf("BQ endpoint = %q, want %q", bqEP, want)
		}

		wOpts, closeW, err := cfg.BigQueryWriteOptions(ctx, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("(*Config)(nil).BigQueryWriteOptions: %v", err)
		}
		defer closeW()
		if len(wOpts) == 0 {
			t.Error("(*Config)(nil).BigQueryWriteOptions returned empty options")
		}

		stOpts, closeSt, err := cfg.StorageOptions(ctx, nil, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("(*Config)(nil).StorageOptions: %v", err)
		}
		defer closeSt()
		_, stEP, closeStHC, err := googlehttp.NewClient(ctx, nil, stOpts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient(Storage): %v", err)
		}
		defer closeStHC()
		if want := "https://storage.sovereign.example"; stEP != want {
			t.Errorf("Storage endpoint = %q, want %q", stEP, want)
		}
	})

	t.Run("nil Config rejects invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN consistently", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "https://bad.universe")
		var cfg *Config
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
			t.Fatalf("(*Config)(nil).Validate() = %v, want GOOGLE_CLOUD_UNIVERSE_DOMAIN error", err)
		}
		ctx := context.Background()
		if _, closeBQ, err := cfg.BigQueryRESTOptions(ctx); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
			if closeBQ != nil {
				closeBQ()
			}
			t.Fatalf("(*Config)(nil).BigQueryRESTOptions = %v, want GOOGLE_CLOUD_UNIVERSE_DOMAIN error", err)
		}
		if _, closeW, err := cfg.BigQueryWriteOptions(ctx); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
			if closeW != nil {
				closeW()
			}
			t.Fatalf("(*Config)(nil).BigQueryWriteOptions = %v, want GOOGLE_CLOUD_UNIVERSE_DOMAIN error", err)
		}
		if _, closeSt, err := cfg.StorageOptions(ctx, nil); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
			if closeSt != nil {
				closeSt()
			}
			t.Fatalf("(*Config)(nil).StorageOptions = %v, want GOOGLE_CLOUD_UNIVERSE_DOMAIN error", err)
		}
	})

	t.Run("concurrent option builders on shared struct-literal Config are race-free", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		privPEM := generateRSAPrivateKeyPEM(t)
		saPath := writeServiceAccountCredFile(t, privPEM, "")

		// Construct directly without RegisterFlags or prior Validate so
		// credCache starts nil and is initialized concurrently.
		cfg := &Config{CredentialsFile: saPath}
		ctx := context.Background()

		const workers = 8
		start := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, workers*3)
		for range workers {
			wg.Add(3)
			go func() {
				defer wg.Done()
				<-start
				_, closeBQ, err := cfg.BigQueryRESTOptions(ctx)
				if err != nil {
					errCh <- err
					return
				}
				closeBQ()
			}()
			go func() {
				defer wg.Done()
				<-start
				_, closeW, err := cfg.BigQueryWriteOptions(ctx)
				if err != nil {
					errCh <- err
					return
				}
				closeW()
			}()
			go func() {
				defer wg.Done()
				<-start
				_, closeSt, err := cfg.StorageOptions(ctx, nil)
				if err != nil {
					errCh <- err
					return
				}
				closeSt()
			}()
		}
		close(start)
		cliauthTestWaitGroup(t, &wg, cliauthTestWaitTimeout, "concurrent credential option builders")
		close(errCh)
		for err := range errCh {
			t.Errorf("concurrent option builder error: %v", err)
		}
	})
}

func TestBigQueryWriteOptionsRejectsEndpointPath(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	const secretSentinel = "WRITE_ENDPOINT_PATH_SECRET_SENTINEL_7331"
	ctx := context.Background()

	rejected := []struct {
		name     string
		endpoint string
	}{
		{name: "https path prefix", endpoint: "https://proxy.example.com/prefix"},
		{name: "https bigquery v2 path", endpoint: "https://proxy.example.com/bigquery/v2/"},
		{name: "https path with secret sentinel", endpoint: "https://proxy.example.com/prefix/" + secretSentinel},
		{name: "loopback http with path", endpoint: "http://127.0.0.1:8080/prefix"},
		{name: "double slash path", endpoint: "https://proxy.example.com//"},
		{name: "percent-encoded slash path", endpoint: "https://proxy.example.com/%2f"},
	}
	for _, tc := range rejected {
		t.Run("rejected/"+tc.name, func(t *testing.T) {
			cfg := Config{BigQueryEndpoint: tc.endpoint}
			_, cleanup, err := cfg.BigQueryWriteOptions(ctx, option.WithoutAuthentication())
			if err == nil {
				cleanup()
				t.Fatalf("BigQueryWriteOptions(%q) succeeded, want URL path error", tc.endpoint)
			}
			if !strings.Contains(err.Error(), "must not include a URL path") {
				t.Errorf("BigQueryWriteOptions(%q) error = %q, want URL path error", tc.endpoint, err.Error())
			}
			if strings.Contains(err.Error(), secretSentinel) {
				t.Fatalf("BigQueryWriteOptions(%q) error leaked secret sentinel: %q", tc.endpoint, err.Error())
			}
		})
	}

	allowed := []struct {
		name     string
		endpoint string
	}{
		{name: "https host", endpoint: "https://bigquerystorage-psc.p.googleapis.com"},
		{name: "https host with trailing root slash", endpoint: "https://bigquerystorage-psc.p.googleapis.com/"},
		{name: "https host and port", endpoint: "https://bigquerystorage-psc.p.googleapis.com:443"},
		{name: "bare host and port", endpoint: "bigquerystorage-psc.p.googleapis.com:443"},
		{name: "loopback http", endpoint: "http://127.0.0.1:8080"},
	}
	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			cfg := Config{BigQueryEndpoint: tc.endpoint}
			opts, cleanup, err := cfg.BigQueryWriteOptions(ctx, option.WithoutAuthentication())
			if err != nil {
				t.Fatalf("BigQueryWriteOptions(%q) error = %v, want nil", tc.endpoint, err)
			}
			cleanup()
			if len(opts) == 0 {
				t.Errorf("BigQueryWriteOptions(%q) returned empty options", tc.endpoint)
			}
		})
	}

	t.Run("BigQueryRESTOptions still accepts path prefix", func(t *testing.T) {
		cfg := Config{BigQueryEndpoint: "https://proxy.example.com/prefix"}
		opts, cleanup, err := cfg.BigQueryRESTOptions(ctx, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("BigQueryRESTOptions error = %v, want nil", err)
		}
		defer cleanup()
		_, ep, closeHC, err := googlehttp.NewClient(ctx, nil, opts...)
		if err != nil {
			t.Fatalf("googlehttp.NewClient: %v", err)
		}
		defer closeHC()
		if want := "https://proxy.example.com/prefix/"; ep != want {
			t.Errorf("REST endpoint = %q, want %q", ep, want)
		}
	})
}

type captureResolverBuilder struct {
	scheme  string
	onBuild func(endpoint string)
}

func (b *captureResolverBuilder) Scheme() string { return b.scheme }

func (b *captureResolverBuilder) Build(target resolver.Target, cc resolver.ClientConn, _ resolver.BuildOptions) (resolver.Resolver, error) {
	ep := target.Endpoint()
	if b.onBuild != nil {
		b.onBuild(ep)
	}
	if err := cc.UpdateState(resolver.State{
		Addresses: []resolver.Address{{Addr: ep}},
	}); err != nil {
		return nil, err
	}
	return nopResolver{}, nil
}

type nopResolver struct{}

func (nopResolver) ResolveNow(resolver.ResolveNowOptions) {}
func (nopResolver) Close()                                {}

func TestBigQueryWriteOptionsDerivesNonDefaultUniverseEndpointUnderMTLS(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	privPEM := generateRSAPrivateKeyPEM(t)
	gduSA := writeServiceAccountCredFile(t, privPEM, "googleapis.com")
	sovereignSA := writeServiceAccountCredFile(t, privPEM, "sovereign.example")
	mixedCaseSA := writeServiceAccountCredFile(t, privPEM, "Apis-Tpclp.Goog")

	nestedImpersonatedPath := filepath.Join(t.TempDir(), "imp_nested_write.json")
	if err := os.WriteFile(nestedImpersonatedPath, []byte(`{
		"type": "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.sovereign.example/v1/projects/-/serviceAccounts/target@test-proj.iam.gserviceaccount.com:generateAccessToken",
		"source_credentials": {
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
			"universe_domain": "Sovereign.Example"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		envUD     string
		adcFile   string
		cfg       Config
		extraOpts []option.ClientOption
		wantHost  string
	}{
		{
			name:     "sovereign credentials-file derives bigquerystorage.<universe>:443 under mTLS always",
			cfg:      Config{CredentialsFile: sovereignSA},
			wantHost: "bigquerystorage.sovereign.example:443",
		},
		{
			name:     "mixed-case credentials-file and flag lowercases derived write endpoint",
			cfg:      Config{CredentialsFile: mixedCaseSA, UniverseDomain: "APIS-TPCLP.GOOG"},
			wantHost: "bigquerystorage.apis-tpclp.goog:443",
		},
		{
			name:     "zero-flag GOOGLE_CLOUD_UNIVERSE_DOMAIN derives bigquerystorage.<universe>:443",
			envUD:    "sovereign.example",
			adcFile:  sovereignSA,
			cfg:      Config{},
			wantHost: "bigquerystorage.sovereign.example:443",
		},
		{
			name:      "explicit -universe-domain with WithoutAuthentication derives bigquerystorage.<universe>:443",
			cfg:       Config{UniverseDomain: "sovereign.example"},
			extraOpts: []option.ClientOption{option.WithoutAuthentication()},
			wantHost:  "bigquerystorage.sovereign.example:443",
		},
		{
			name:     "nested impersonated_service_account source_credentials universe derives write endpoint",
			cfg:      Config{CredentialsFile: nestedImpersonatedPath},
			wantHost: "bigquerystorage.sovereign.example:443",
		},
		{
			name: "explicit -bigquery-endpoint takes precedence over non-default universe derivation",
			cfg: Config{
				CredentialsFile:  sovereignSA,
				UniverseDomain:   "sovereign.example",
				BigQueryEndpoint: "https://write-psc.sovereign.example:8443",
			},
			wantHost: "write-psc.sovereign.example:8443",
		},
		{
			name:     "default googleapis.com universe preserves mTLS endpoint under mTLS always",
			cfg:      Config{CredentialsFile: gduSA, UniverseDomain: "googleapis.com"},
			wantHost: "bigquerystorage.mtls.googleapis.com:443",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
			if tc.adcFile != "" {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", tc.adcFile)
			}

			var (
				mu          sync.Mutex
				dialTargets []string
			)
			callCtx, cancelCall := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelCall()

			sentinel := errors.New("captured write dial")
			rb := &captureResolverBuilder{scheme: "dns"}
			extra := append(slices.Clone(tc.extraOpts),
				option.WithGRPCDialOption(grpc.WithResolvers(rb)),
				option.WithGRPCDialOption(grpc.WithContextDialer(func(_ context.Context, addr string) (net.Conn, error) {
					mu.Lock()
					dialTargets = append(dialTargets, addr)
					mu.Unlock()
					cancelCall()
					return nil, sentinel
				})),
			)

			wOpts, closeW, err := tc.cfg.BigQueryWriteOptions(context.Background(), extra...)
			if err != nil {
				t.Fatalf("BigQueryWriteOptions: %v", err)
			}
			defer closeW()

			mwClient, err := managedwriter.NewClient(context.Background(), "test-proj", wOpts...)
			if err != nil {
				t.Fatalf("managedwriter.NewClient: %v", err)
			}
			defer func() { _ = mwClient.Close() }()

			_, _ = mwClient.GetWriteStream(callCtx, &storagepb.GetWriteStreamRequest{
				Name: "projects/test-proj/datasets/otel/tables/otel_spans/streams/_default",
			})

			mu.Lock()
			got := slices.Clone(dialTargets)
			mu.Unlock()
			if len(got) == 0 {
				t.Fatalf("expected managedwriter client to attempt a dial to %q, got none", tc.wantHost)
			}
			for _, addr := range got {
				if addr != tc.wantHost {
					t.Errorf("managedwriter dialed %q, want %q", addr, tc.wantHost)
				}
			}
		})
	}
}

func TestValidateBigQueryWriteEndpoint(t *testing.T) {
	const secretSentinel = "WRITE_ENDPOINT_VALIDATE_SECRET_8412"

	var nilCfg *Config
	if err := nilCfg.ValidateBigQueryWriteEndpoint(); err != nil {
		t.Fatalf("(*Config)(nil).ValidateBigQueryWriteEndpoint() = %v, want nil", err)
	}
	if err := (&Config{}).ValidateBigQueryWriteEndpoint(); err != nil {
		t.Fatalf("empty Config.ValidateBigQueryWriteEndpoint() = %v, want nil", err)
	}

	for _, ep := range []string{
		"https://bigquerystorage-psc.p.googleapis.com",
		"https://bigquerystorage-psc.p.googleapis.com/",
		"https://bigquerystorage-psc.p.googleapis.com:443",
		"bigquerystorage-psc.p.googleapis.com:443",
		"http://127.0.0.1:8080",
	} {
		t.Run("valid/"+ep, func(t *testing.T) {
			if err := (&Config{BigQueryEndpoint: ep}).ValidateBigQueryWriteEndpoint(); err != nil {
				t.Errorf("ValidateBigQueryWriteEndpoint(%q) = %v, want nil", ep, err)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		endpoint string
		want     string
	}{
		{name: "https path", endpoint: "https://proxy.example.com/v1", want: "must not include a URL path"},
		{name: "https path with secret", endpoint: "https://proxy.example.com/prefix/" + secretSentinel, want: "must not include a URL path"},
		{name: "loopback http path", endpoint: "http://127.0.0.1:8080/prefix", want: "must not include a URL path"},
		{name: "encoded slash path", endpoint: "https://proxy.example.com/%2f", want: "must not include a URL path"},
		{name: "non-loopback http", endpoint: "http://proxy.example.com:443", want: "plain http:// is only allowed for loopback"},
		{name: "blank endpoint", endpoint: "   ", want: "must not be blank"},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := (&Config{BigQueryEndpoint: tc.endpoint}).ValidateBigQueryWriteEndpoint()
			if err == nil {
				t.Fatalf("ValidateBigQueryWriteEndpoint(%q) = nil, want error containing %q", tc.endpoint, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.want)
			}
			if strings.Contains(err.Error(), secretSentinel) {
				t.Fatalf("error leaked secret sentinel: %q", err.Error())
			}
		})
	}
}

const cliauthTestWaitTimeout = 5 * time.Second

func cliauthTestWaitGroupWithTimeout(wg *sync.WaitGroup, timeout time.Duration) (bool, <-chan struct{}) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true, done
	case <-timer.C:
		return false, done
	}
}

func cliauthTestWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if ok, _ := cliauthTestWaitGroupWithTimeout(wg, timeout); !ok {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func TestCliauthTestWaitGroupBounded(t *testing.T) {
	t.Run("returns true when WaitGroup completes", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { wg.Done() }()
		if ok, _ := cliauthTestWaitGroupWithTimeout(&wg, time.Second); !ok {
			t.Fatal("cliauthTestWaitGroupWithTimeout = false, want true")
		}
	})

	t.Run("returns false when WaitGroup exceeds timeout", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		ok, done := cliauthTestWaitGroupWithTimeout(&wg, 20*time.Millisecond)
		wg.Done()
		drainTimer := time.NewTimer(time.Second)
		defer drainTimer.Stop()
		select {
		case <-done:
		case <-drainTimer.C:
			t.Fatal("waiter goroutine did not exit after wg.Done()")
		}
		if ok {
			t.Fatal("cliauthTestWaitGroupWithTimeout = true, want false on timeout")
		}
	})
}

type failingCliauthCredentialsReader struct {
	err error
}

func (r failingCliauthCredentialsReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestReadBoundedCredentialsFileErrorFormatting(t *testing.T) {
	t.Run("open_io_errors", func(t *testing.T) {
		dir := t.TempDir()
		absent := filepath.Join(dir, "absent.json")

		_, err := readBoundedCredentialsFile(absent)
		if err == nil {
			t.Fatal("readBoundedCredentialsFile(absent) = nil, want error")
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("readBoundedCredentialsFile(absent) = %v, want fs.ErrNotExist", err)
		}
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != absent {
			t.Fatalf("readBoundedCredentialsFile(absent) PathError = %v, want path %q", pathErr, absent)
		}
		if strings.Count(err.Error(), absent) != 1 {
			t.Fatalf("readBoundedCredentialsFile(absent) = %q, want path once", err.Error())
		}
		if strings.Contains(err.Error(), fmt.Sprintf("reading -credentials-file %q:", absent)) {
			t.Fatalf("readBoundedCredentialsFile(absent) = %q, must not duplicate path", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading -credentials-file: ") {
			t.Fatalf("readBoundedCredentialsFile(absent) = %q, want prefix %q", err.Error(), "reading -credentials-file: ")
		}

		existing := filepath.Join(dir, "existing.json")
		if err := os.WriteFile(existing, []byte(`{"type":"authorized_user"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		origOpen := openRegularFile
		t.Cleanup(func() { openRegularFile = origOpen })

		other := &fs.PathError{Op: "open", Path: "/tmp/other.json", Err: fs.ErrPermission}
		openRegularFile = func(string) (*os.File, error) { return nil, other }
		_, err = readBoundedCredentialsFile(existing)
		wantOther := fmt.Sprintf("reading -credentials-file %q: %s", existing, other.Error())
		if err == nil || err.Error() != wantOther {
			t.Fatalf("readBoundedCredentialsFile(mismatched) = %v, want %q", err, wantOther)
		}
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("readBoundedCredentialsFile(mismatched) = %v, want fs.ErrPermission", err)
		}

		plainErr := errors.New("open fault")
		openRegularFile = func(string) (*os.File, error) { return nil, plainErr }
		_, err = readBoundedCredentialsFile(existing)
		wantPlain := fmt.Sprintf("reading -credentials-file %q: open fault", existing)
		if err == nil || err.Error() != wantPlain {
			t.Fatalf("readBoundedCredentialsFile(plain) = %v, want %q", err, wantPlain)
		}
		if !errors.Is(err, plainErr) {
			t.Fatalf("readBoundedCredentialsFile(plain) = %v, want %v", err, plainErr)
		}
	})

	t.Run("fstat_io_path_error", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fstat-err.json")
		if err := os.WriteFile(path, []byte(`{"type":"authorized_user"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		origOpen := openRegularFile
		t.Cleanup(func() { openRegularFile = origOpen })
		openRegularFile = func(name string) (*os.File, error) {
			f, openErr := os.Open(name)
			if openErr != nil {
				return nil, openErr
			}
			_ = f.Close()
			return f, nil
		}

		_, err := readBoundedCredentialsFile(path)
		if err == nil {
			t.Fatal("readBoundedCredentialsFile(closed f.Stat) = nil, want error")
		}
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != path {
			t.Fatalf("readBoundedCredentialsFile(closed f.Stat) = %v, want *fs.PathError with Path %q", err, path)
		}
		if strings.Count(err.Error(), path) != 1 {
			t.Fatalf("readBoundedCredentialsFile(closed f.Stat) = %q, want path once", err.Error())
		}
		if strings.Contains(err.Error(), fmt.Sprintf("reading -credentials-file %q:", path)) {
			t.Fatalf("readBoundedCredentialsFile(closed f.Stat) = %q, must not duplicate path", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading -credentials-file: ") {
			t.Fatalf("readBoundedCredentialsFile(closed f.Stat) = %q, want prefix %q", err.Error(), "reading -credentials-file: ")
		}
	})

	t.Run("read_io_and_content_limit_errors", func(t *testing.T) {
		t.Parallel()
		const path = "/tmp/read-err.json"

		_, err := readBoundedCredentialsReader(
			path,
			failingCliauthCredentialsReader{err: &fs.PathError{Op: "read", Path: path, Err: fs.ErrClosed}},
			maxCredentialsFileBytes,
		)
		if !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("readBoundedCredentialsReader(pathErr) = %v, want fs.ErrClosed", err)
		}
		if strings.Count(err.Error(), path) != 1 {
			t.Fatalf("readBoundedCredentialsReader(pathErr) = %q, want path once", err.Error())
		}
		if !strings.HasPrefix(err.Error(), "reading -credentials-file: read ") {
			t.Fatalf("readBoundedCredentialsReader(pathErr) = %q, want prefix %q", err.Error(), "reading -credentials-file: read ")
		}

		other := &fs.PathError{Op: "read", Path: "/tmp/other.json", Err: fs.ErrPermission}
		_, err = readBoundedCredentialsReader(
			path,
			failingCliauthCredentialsReader{err: other},
			maxCredentialsFileBytes,
		)
		wantOther := fmt.Sprintf("reading -credentials-file %q: %s", path, other.Error())
		if err == nil || err.Error() != wantOther {
			t.Fatalf("readBoundedCredentialsReader(other) = %v, want %q", err, wantOther)
		}
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("readBoundedCredentialsReader(other) = %v, want fs.ErrPermission", err)
		}

		plainErr := errors.New("unexpected io fault")
		_, err = readBoundedCredentialsReader(
			path,
			failingCliauthCredentialsReader{err: plainErr},
			maxCredentialsFileBytes,
		)
		if !errors.Is(err, plainErr) {
			t.Fatalf("readBoundedCredentialsReader(plainErr) = %v, want %v", err, plainErr)
		}
		wantPlain := fmt.Sprintf("reading -credentials-file %q: unexpected io fault", path)
		if err.Error() != wantPlain {
			t.Fatalf("readBoundedCredentialsReader(plainErr) = %q, want %q", err.Error(), wantPlain)
		}

		_, err = readBoundedCredentialsReader(path, strings.NewReader("0123456789"), 8)
		wantLimit := fmt.Sprintf("reading -credentials-file %q: content exceeds maximum size of 8 bytes", path)
		if err == nil || err.Error() != wantLimit {
			t.Fatalf("readBoundedCredentialsReader(oversized) = %v, want %q", err, wantLimit)
		}
	})

	t.Run("happy_path_and_validation_errors", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		validPath := filepath.Join(dir, "valid.json")
		wantData := []byte(`{"type":"authorized_user"}`)
		if err := os.WriteFile(validPath, wantData, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readBoundedCredentialsFile(validPath)
		if err != nil || string(got) != string(wantData) {
			t.Fatalf("readBoundedCredentialsFile(valid) = %q, %v; want %q", string(got), err, string(wantData))
		}

		_, err = readBoundedCredentialsFile(dir)
		wantDirErr := fmt.Sprintf("reading -credentials-file %q: path is a directory", dir)
		if err == nil || err.Error() != wantDirErr {
			t.Fatalf("readBoundedCredentialsFile(dir) = %v, want %q", err, wantDirErr)
		}

		bigPath := filepath.Join(dir, "big.json")
		f, err := os.Create(bigPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(maxCredentialsFileBytes + 1); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		_, err = readBoundedCredentialsFile(bigPath)
		wantBigErr := fmt.Sprintf(
			"reading -credentials-file %q: file size %d exceeds maximum size of %d bytes",
			bigPath, maxCredentialsFileBytes+1, maxCredentialsFileBytes,
		)
		if err == nil || err.Error() != wantBigErr {
			t.Fatalf("readBoundedCredentialsFile(big) = %v, want %q", err, wantBigErr)
		}
	})

	t.Run("file_exactly_at_limit_is_accepted", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "limit.json")
		if err := os.WriteFile(path, make([]byte, maxCredentialsFileBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readBoundedCredentialsFile(path)
		if err != nil || int64(len(got)) != maxCredentialsFileBytes {
			t.Fatalf("readBoundedCredentialsFile(at limit) = %d bytes, %v; want %d bytes", len(got), err, maxCredentialsFileBytes)
		}
	})
}
