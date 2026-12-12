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
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

		var gotRESTAuth, gotRESTQuotaProj string
		restSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRESTAuth = r.Header.Get("Authorization")
			gotRESTQuotaProj = r.Header.Get("X-Goog-User-Project")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer restSrv.Close()

		var gotGCSAuth, gotGCSQuotaProj string
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotGCSAuth = r.Header.Get("Authorization")
			gotGCSQuotaProj = r.Header.Get("X-Goog-User-Project")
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
		if gotRESTAuth != "Bearer file-cred-token" || gotRESTQuotaProj != "quota-billing-proj" {
			t.Errorf("BQ REST headers = (Auth=%q, Quota=%q), want (Bearer file-cred-token, quota-billing-proj)",
				gotRESTAuth, gotRESTQuotaProj)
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
		if gotGCSAuth != "Bearer file-cred-token" || gotGCSQuotaProj != "quota-billing-proj" {
			t.Errorf("GCS headers = (Auth=%q, Quota=%q), want (Bearer file-cred-token, quota-billing-proj)",
				gotGCSAuth, gotGCSQuotaProj)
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

		var gotIAMHost, gotIAMPath, gotIAMAuth string
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iamCalls.Add(1)
			gotIAMAuth = r.Header.Get("Authorization")
			gotIAMPath = r.URL.Path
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
					gotIAMHost = req.URL.Host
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
		var gotAPIAuth string
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAPIAuth = r.Header.Get("Authorization")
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
		if gotIAMHost != "iamcredentials."+universe {
			t.Errorf("IAM Credentials host = %q, want %q", gotIAMHost, "iamcredentials."+universe)
		}
		if gotIAMAuth != "Bearer ambient-source-token" {
			t.Errorf("IAM Credentials Authorization = %q, want Bearer ambient-source-token", gotIAMAuth)
		}
		if !strings.Contains(gotIAMPath, "serviceAccounts/"+targetSA+":generateAccessToken") {
			t.Errorf("IAM Credentials path = %q, want target %s", gotIAMPath, targetSA)
		}
		if gotAPIAuth != "Bearer impersonated-sovereign-token" {
			t.Errorf("downstream BigQuery Authorization = %q, want Bearer impersonated-sovereign-token", gotAPIAuth)
		}
	})

	t.Run("extraOpts WithoutAuthentication stays compatible with endpoint and quota flags", func(t *testing.T) {
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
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
		if gotPath != "/bigquery/v2/projects/p/datasets/d" {
			t.Errorf("request path = %q, want /bigquery/v2/projects/p/datasets/d", gotPath)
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
		var gotAudience string
		gdchTokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("Decode GDCH request: %v", err)
			}
			gotAudience = body["audience"]
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"gdch-sts-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer gdchTokenSrv.Close()

		var gotAuth string
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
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
		if gotAudience != apiSrv.URL {
			t.Errorf("GDCH STS audience = %q, want %q", gotAudience, apiSrv.URL)
		}
		if gotAuth != "Bearer gdch-sts-token" {
			t.Errorf("GDCH Authorization = %q, want Bearer gdch-sts-token", gotAuth)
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

		// Use authorized_user (whose cloud.google.com/go/auth loader sets
		// creds.UniverseDomain strictly to f.UniverseDomain from JSON, ignoring
		// DetectOptions.UniverseDomain) plus external_account for live gRPC RPCs.
		authUserPath := filepath.Join(t.TempDir(), "auth_user_universe.json")
		authUserJSON := `{
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok",
			"universe_domain": "apis-tpclp.goog"
		}`
		if err := os.WriteFile(authUserPath, []byte(authUserJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		ctx := context.Background()
		userCfg := Config{
			CredentialsFile: authUserPath,
			UniverseDomain:  "APIS-TPCLP.GOOG",
		}
		effectiveUD, _, _, _, err := userCfg.resolveAndValidate(nil)
		if err != nil {
			t.Fatalf("resolveAndValidate: %v", err)
		}
		if effectiveUD != "apis-tpclp.goog" {
			t.Fatalf("effectiveUniverse = %q, want exact JSON casing %q", effectiveUD, "apis-tpclp.goog")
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
		if gotCredUD != effectiveUD || clientUD != effectiveUD {
			t.Fatalf("creds.UniverseDomain()=%q, clientUniverseDomain=%q, effectiveUniverse=%q; all must match case-sensitively",
				gotCredUD, clientUD, effectiveUD)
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
