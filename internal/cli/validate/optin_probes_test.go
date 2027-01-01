// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
)

const (
	testKMSKey1         = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/bq-key"
	testKMSKey2         = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/quarantine-key"
	testBQServiceAcct   = "bq-123456789012@bigquery-encryption.iam.gserviceaccount.com"
	testBQServiceMember = "serviceAccount:" + testBQServiceAcct
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonHTTPResponse(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func TestParseCategoriesOptIn(t *testing.T) {
	got, err := ParseCategories("offload,cmek,auto-create,auto_create,schema")
	if err != nil {
		t.Fatalf("ParseCategories() error = %v", err)
	}
	want := []Category{CategoryOffload, CategoryCMEK, CategoryAutoCreate, CategorySchema}
	if !slices.Equal(got, want) {
		t.Errorf("ParseCategories() = %v, want %v", got, want)
	}
	if got, err := ParseCategories("auto_create"); err != nil || !slices.Equal(got, []Category{CategoryAutoCreate}) {
		t.Errorf("ParseCategories(auto_create) = %v, %v; want [%s]", got, err, CategoryAutoCreate)
	}
	if _, err := ParseCategories("unknown-check"); err == nil {
		t.Error("ParseCategories(unknown-check) = nil, want error")
	}
}

func TestParseKMSKeys(t *testing.T) {
	got, err := ParseKMSKeys(" " + testKMSKey1 + " , " + testKMSKey2 + "," + testKMSKey1 + " ")
	if err != nil {
		t.Fatalf("ParseKMSKeys() error = %v", err)
	}
	want := []string{testKMSKey1, testKMSKey2}
	if !slices.Equal(got, want) {
		t.Errorf("ParseKMSKeys() = %v, want %v", got, want)
	}
	for _, bad := range []string{"", " , ", "projects/p/locations/us/keyRings/r", testKMSKey1 + ",bad-key"} {
		if _, err := ParseKMSKeys(bad); err == nil {
			t.Errorf("ParseKMSKeys(%q) = nil, want error", bad)
		}
	}
}

func TestConfigNormalizeOptIn(t *testing.T) {
	t.Run("defaults_unchanged_without_optin", func(t *testing.T) {
		cfg := Config{Project: testProject, Dataset: testDataset}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize() = %v", err)
		}
		want := []Category{CategorySchema, CategoryViews, CategoryIAM, CategoryStorageWrite}
		if !slices.Equal(cfg.Checks, want) {
			t.Errorf("Checks = %v, want %v", cfg.Checks, want)
		}
	})

	t.Run("optin_fields_append_when_checks_empty", func(t *testing.T) {
		cfg := Config{
			Project:       testProject,
			Dataset:       testDataset,
			OffloadBucket: "my-offload-bucket",
			KMSKeys:       []string{testKMSKey1, testKMSKey1},
			AutoCreate:    true,
		}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize() = %v", err)
		}
		want := []Category{
			CategorySchema, CategoryViews, CategoryIAM, CategoryStorageWrite,
			CategoryOffload, CategoryCMEK, CategoryAutoCreate,
		}
		if !slices.Equal(cfg.Checks, want) {
			t.Errorf("Checks = %v, want %v", cfg.Checks, want)
		}
		if !slices.Equal(cfg.KMSKeys, []string{testKMSKey1}) {
			t.Errorf("KMSKeys = %v, want deduplicated [%s]", cfg.KMSKeys, testKMSKey1)
		}
	})

	t.Run("explicit_checks_does_not_add_optin", func(t *testing.T) {
		cfg := Config{
			Project:       testProject,
			Dataset:       testDataset,
			OffloadBucket: "my-offload-bucket",
			KMSKeys:       []string{testKMSKey1},
			AutoCreate:    true,
			Checks:        []Category{CategorySchema},
		}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize() = %v", err)
		}
		if !slices.Equal(cfg.Checks, []Category{CategorySchema}) {
			t.Errorf("Checks = %v, want [schema]", cfg.Checks)
		}
	})

	t.Run("validation_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cfg  Config
			want string
		}{
			{
				name: "offload_missing_bucket",
				cfg:  Config{Project: testProject, Dataset: testDataset, Checks: []Category{CategoryOffload}},
				want: "-offload-bucket",
			},
			{
				name: "offload_gs_prefix",
				cfg:  Config{Project: testProject, Dataset: testDataset, OffloadBucket: "gs://my-bucket", Checks: []Category{CategoryOffload}},
				want: "bare bucket name",
			},
			{
				name: "offload_slash",
				cfg:  Config{Project: testProject, Dataset: testDataset, OffloadBucket: "my-bucket/prefix", Checks: []Category{CategoryOffload}},
				want: "bare bucket name",
			},
			{
				name: "offload_traversal",
				cfg:  Config{Project: testProject, Dataset: testDataset, OffloadBucket: "my..bucket", Checks: []Category{CategoryOffload}},
				want: "invalid GCS bucket",
			},
			{
				name: "cmek_missing_key",
				cfg:  Config{Project: testProject, Dataset: testDataset, Checks: []Category{CategoryCMEK}},
				want: "-kms-key",
			},
			{
				name: "cmek_invalid_key",
				cfg:  Config{Project: testProject, Dataset: testDataset, KMSKeys: []string{"projects/p/locations/us/keyRings/r"}, Checks: []Category{CategoryCMEK}},
				want: "invalid KMS key",
			},
			{
				name: "cmek_traversal_segment",
				cfg:  Config{Project: testProject, Dataset: testDataset, KMSKeys: []string{"projects/p/locations/../keyRings/r/cryptoKeys/k"}, Checks: []Category{CategoryCMEK}},
				want: "invalid KMS key",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := tc.cfg.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("Validate() = %v, want error containing %q", err, tc.want)
				}
			})
		}
	})
}

func TestRunOffloadProbe(t *testing.T) {
	t.Run("pass_and_request_shape", func(t *testing.T) {
		var (
			mu        sync.Mutex
			gotMethod string
			gotPath   string
			gotPerms  []string
			gotUA     string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotPerms = append([]string(nil), r.URL.Query()["permissions"]...)
			gotUA = r.Header.Get("User-Agent")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{"storage.objects.create", "storage.objects.get"},
			})
		}))
		defer srv.Close()

		rep, err := Run(context.Background(), Config{
			Project:              testProject,
			Dataset:              testDataset,
			OffloadBucket:        "otel-offload-bucket",
			Checks:               []Category{CategoryOffload},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !rep.Conforms || rep.Summary.Pass != 1 || rep.Summary.Fail != 0 {
			t.Fatalf("unexpected report: conforms=%v summary=%+v checks=%+v", rep.Conforms, rep.Summary, rep.Checks)
		}
		if gotMethod != http.MethodGet {
			t.Errorf("method = %q, want GET", gotMethod)
		}
		if gotPath != "/storage/v1/b/otel-offload-bucket/iam/testPermissions" {
			t.Errorf("path = %q, want /storage/v1/b/otel-offload-bucket/iam/testPermissions", gotPath)
		}
		wantPerms := []string{"storage.objects.create", "storage.objects.get"}
		if !slices.Equal(gotPerms, wantPerms) {
			t.Errorf("permissions query = %v, want %v", gotPerms, wantPerms)
		}
		if !strings.Contains(gotUA, clientinfo.ValidateToken) {
			t.Errorf("User-Agent = %q, want %q token", gotUA, clientinfo.ValidateToken)
		}
		if rep.Checks[0].Category != CategoryOffload || rep.Checks[0].Resource != "gs://otel-offload-bucket" {
			t.Errorf("check = %+v", rep.Checks[0])
		}
	})

	t.Run("missing_permissions_least_privilege_remediation", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{"storage.objects.get"},
			})
		}))
		defer srv.Close()

		rep, err := Run(context.Background(), Config{
			Project:              testProject,
			Dataset:              testDataset,
			OffloadBucket:        "otel-offload-bucket",
			Checks:               []Category{CategoryOffload},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL + "/storage/v1/"), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if rep.Conforms || rep.Summary.Fail != 1 {
			t.Fatalf("expected failure, got conforms=%v summary=%+v", rep.Conforms, rep.Summary)
		}
		chk := rep.Checks[0]
		if !strings.Contains(chk.Detail, "storage.objects.create") {
			t.Errorf("detail = %q, want missing storage.objects.create", chk.Detail)
		}
		if !strings.Contains(chk.Remediation, "roles/storage.objectCreator") || !strings.Contains(chk.Remediation, "roles/storage.objectViewer") {
			t.Errorf("remediation = %q, want least-privilege objectCreator + objectViewer hint", chk.Remediation)
		}
	})

	t.Run("http_error_codes_and_oversized_body", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			status  int
			body    []byte
			wantMsg string
		}{
			{"not_found", http.StatusNotFound, []byte(`{"error":{"code":404,"message":"simulated error"}}`), "bucket not found"},
			{"forbidden", http.StatusForbidden, []byte(`{"error":{"code":403,"message":"simulated error"}}`), "permission denied"},
			{"unauthenticated", http.StatusUnauthorized, []byte(`{"error":{"code":401,"message":"simulated error"}}`), "credentials were rejected"},
			{"oversized_response", http.StatusOK, bytes.Repeat([]byte("a"), maxProbeResponseBytes+16), "response body exceeded"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = w.Write(tc.body)
				}))
				defer srv.Close()

				rep, err := Run(context.Background(), Config{
					Project:              testProject,
					Dataset:              testDataset,
					OffloadBucket:        "missing-bucket",
					Checks:               []Category{CategoryOffload},
					StorageClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL), option.WithoutAuthentication()},
				})
				if err != nil {
					t.Fatalf("Run() error = %v", err)
				}
				if rep.Conforms || rep.Summary.Fail != 1 || !strings.Contains(rep.Checks[0].Detail, tc.wantMsg) {
					t.Errorf("check = %+v, want fail containing %q", rep.Checks[0], tc.wantMsg)
				}
			})
		}
	})
}

func TestRunCMEKProbe(t *testing.T) {
	newBQServiceAcctServer := func(t *testing.T, status int, email string) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/serviceAccount") {
				http.Error(w, "unexpected path "+r.URL.Path, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if status != http.StatusOK {
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": status, "message": "bq sa error"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"email": email})
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("auditor_direct_and_absent_key_level_bindings", func(t *testing.T) {
		bqSrv := newBQServiceAcctServer(t, http.StatusOK, testBQServiceAcct)
		var (
			mu         sync.Mutex
			requests   []string
			policyVers []string
			gotUA      string
		)
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "want GET", http.StatusMethodNotAllowed)
				return
			}
			mu.Lock()
			requests = append(requests, r.URL.Path)
			policyVers = append(policyVers, r.URL.Query().Get("options.requestedPolicyVersion"))
			gotUA = r.Header.Get("User-Agent")
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "bq-key") {
				_ = json.NewEncoder(w).Encode(iamPolicyResponse{
					Bindings: []iamPolicyBinding{{
						Role:    roleKMSEncrypterDecrypter,
						Members: []string{testBQServiceMember},
					}},
				})
				return
			}
			// Caller SA is bound, but the BigQuery encryption service agent has no direct
			// key-level binding -> must WARN (not PASS, and not FAIL because inherited
			// key-ring/project/custom-role bindings are not inspected).
			_ = json.NewEncoder(w).Encode(iamPolicyResponse{
				Bindings: []iamPolicyBinding{{
					Role:    roleKMSEncrypterDecrypter,
					Members: []string{"serviceAccount:collector@test-project.iam.gserviceaccount.com"},
				}},
			})
		}))
		defer kmsSrv.Close()

		rep, err := Run(context.Background(), Config{
			Project:          testProject,
			Dataset:          testDataset,
			KMSKeys:          []string{testKMSKey1, testKMSKey2},
			Checks:           []Category{CategoryCMEK},
			ClientOptions:    []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !rep.Conforms || rep.Summary.Pass != 1 || rep.Summary.Warn != 1 || rep.Summary.Fail != 0 {
			t.Fatalf("summary = %+v checks = %+v, want 1 pass, 1 warn, 0 fail", rep.Summary, rep.Checks)
		}
		wantPaths := []string{
			"/v1/" + testKMSKey1 + ":getIamPolicy",
			"/v1/" + testKMSKey2 + ":getIamPolicy",
		}
		if !slices.Equal(requests, wantPaths) {
			t.Errorf("paths = %v, want %v", requests, wantPaths)
		}
		if !slices.Equal(policyVers, []string{"3", "3"}) {
			t.Errorf("options.requestedPolicyVersion = %v, want [3 3]", policyVers)
		}
		if !strings.Contains(gotUA, clientinfo.ValidateToken) {
			t.Errorf("User-Agent = %q, want %q token", gotUA, clientinfo.ValidateToken)
		}
		if rep.Checks[0].Status != StatusPass || rep.Checks[1].Status != StatusWarn {
			t.Errorf("checks = %+v", rep.Checks)
		}
		if !strings.Contains(rep.Checks[1].Detail, "inherited") {
			t.Errorf("detail = %q, want note about inherited bindings", rep.Checks[1].Detail)
		}
		if !strings.Contains(rep.Checks[1].Remediation, "gcloud kms keys add-iam-policy-binding") ||
			!strings.Contains(rep.Checks[1].Remediation, testBQServiceMember) {
			t.Errorf("remediation = %q, want gcloud add-iam-policy-binding for %s", rep.Checks[1].Remediation, testBQServiceMember)
		}
	})

	t.Run("kms_roles_and_conditional_binding", func(t *testing.T) {
		bqSrv := newBQServiceAcctServer(t, http.StatusOK, testBQServiceAcct)
		for _, tc := range []struct {
			name       string
			bindings   []iamPolicyBinding
			wantStatus Status
			wantSub    string
		}{
			{
				name: "cloudkms_admin_does_not_pass",
				bindings: []iamPolicyBinding{{
					Role:    "roles/cloudkms.admin",
					Members: []string{testBQServiceMember},
				}},
				wantStatus: StatusWarn,
				wantSub:    "no direct key-level encrypt/decrypt binding",
			},
			{
				name: "conditional_binding_warns",
				bindings: []iamPolicyBinding{{
					Role:      roleKMSEncrypterDecrypter,
					Members:   []string{testBQServiceMember},
					Condition: &iamPolicyCondition{Expression: "request.time < timestamp('2030-01-01T00:00:00Z')"},
				}},
				wantStatus: StatusWarn,
				wantSub:    "conditional KMS binding",
			},
			{
				name: "crypto_operator_passes",
				bindings: []iamPolicyBinding{{
					Role:    roleKMSCryptoOperator,
					Members: []string{testBQServiceMember},
				}},
				wantStatus: StatusPass,
				wantSub:    roleKMSCryptoOperator,
			},
			{
				name: "separate_encrypter_and_decrypter_pass",
				bindings: []iamPolicyBinding{
					{Role: roleKMSEncrypter, Members: []string{testBQServiceMember}},
					{Role: roleKMSDecrypter, Members: []string{testBQServiceMember}},
				},
				wantStatus: StatusPass,
				wantSub:    roleKMSEncrypter + " and " + roleKMSDecrypter,
			},
			{
				name: "encrypter_only_does_not_pass",
				bindings: []iamPolicyBinding{{
					Role:    roleKMSEncrypter,
					Members: []string{testBQServiceMember},
				}},
				wantStatus: StatusWarn,
				wantSub:    "no direct key-level encrypt/decrypt binding",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotPolicyVer string
				kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotPolicyVer = r.URL.Query().Get("options.requestedPolicyVersion")
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(iamPolicyResponse{Bindings: tc.bindings})
				}))
				defer kmsSrv.Close()

				rep, err := Run(context.Background(), Config{
					Project:          testProject,
					Dataset:          testDataset,
					KMSKeys:          []string{testKMSKey1},
					Checks:           []Category{CategoryCMEK},
					ClientOptions:    []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
					KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()},
				})
				if err != nil {
					t.Fatalf("Run() error = %v", err)
				}
				if gotPolicyVer != "3" {
					t.Errorf("options.requestedPolicyVersion = %q, want 3", gotPolicyVer)
				}
				if rep.Checks[0].Status != tc.wantStatus {
					t.Fatalf("status = %s, want %s (check=%+v)", rep.Checks[0].Status, tc.wantStatus, rep.Checks[0])
				}
				if !strings.Contains(rep.Checks[0].Detail, tc.wantSub) {
					t.Errorf("detail = %q, want substring %q", rep.Checks[0].Detail, tc.wantSub)
				}
			})
		}
	})

	t.Run("kms_403_warns_and_404_fails", func(t *testing.T) {
		bqSrv := newBQServiceAcctServer(t, http.StatusOK, testBQServiceAcct)
		for _, tc := range []struct {
			name       string
			status     int
			wantStatus Status
			wantSub    string
		}{
			{"forbidden_warns", http.StatusForbidden, StatusWarn, "gcloud kms keys get-iam-policy"},
			{"not_found_fails", http.StatusNotFound, StatusFail, "KMS key not found"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{"code": tc.status, "message": "kms error"},
					})
				}))
				defer kmsSrv.Close()

				rep, err := Run(context.Background(), Config{
					Project:          testProject,
					Dataset:          testDataset,
					KMSKeys:          []string{testKMSKey1},
					Checks:           []Category{CategoryCMEK},
					ClientOptions:    []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
					KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL + "/v1/"), option.WithoutAuthentication()},
				})
				if err != nil {
					t.Fatalf("Run() error = %v", err)
				}
				if rep.Checks[0].Status != tc.wantStatus {
					t.Fatalf("status = %s, want %s (check=%+v)", rep.Checks[0].Status, tc.wantStatus, rep.Checks[0])
				}
				if !strings.Contains(rep.Checks[0].Detail+" "+rep.Checks[0].Remediation, tc.wantSub) {
					t.Errorf("check = %+v, want text containing %q", rep.Checks[0], tc.wantSub)
				}
			})
		}
	})

	t.Run("bq_service_account_403_warns", func(t *testing.T) {
		bqSrv := newBQServiceAcctServer(t, http.StatusForbidden, "")
		rep, err := Run(context.Background(), Config{
			Project:       testProject,
			Dataset:       testDataset,
			KMSKeys:       []string{testKMSKey1},
			Checks:        []Category{CategoryCMEK},
			ClientOptions: []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !rep.Conforms || rep.Summary.Warn != 1 || rep.Summary.Fail != 0 {
			t.Fatalf("summary = %+v checks = %+v, want 1 warn / 0 fail", rep.Summary, rep.Checks)
		}
		if !strings.Contains(rep.Checks[0].Remediation, "bigquery.jobs.create") {
			t.Errorf("remediation = %q, want bigquery.jobs.create note", rep.Checks[0].Remediation)
		}
	})
}

func TestRunAutoCreateProbe(t *testing.T) {
	t.Run("dataset_level_grants_pass_table_and_warn_dataset_create", func(t *testing.T) {
		// Dataset exists and otel_spans exists; tables:testIamPermissions returns dataset-level grants.
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/datasets/"+testDataset):
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: testProject, DatasetId: testDataset},
				})
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tables/otel_spans"):
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Table{Type: "TABLE"})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tables/otel_spans:testIamPermissions"):
				var req bigqueryapi.TestIamPermissionsRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: req.Permissions})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		defer bqSrv.Close()

		// Project-level CRM grants ONLY bigquery.jobs.create (matching deploy/terraform).
		var gotCRMPerms []string
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotCRMPerms = req.Permissions
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{permJobsCreate}})
		}))
		defer crmSrv.Close()

		rep, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !rep.Conforms || rep.Summary.Fail != 0 || rep.Summary.Pass != 2 || rep.Summary.Warn != 1 {
			t.Fatalf("summary = %+v checks = %+v; want 2 pass, 1 warn, 0 fail", rep.Summary, rep.Checks)
		}
		// Existing dataset should NOT require bigquery.datasets.create in generic -auto-create.
		if slices.Contains(gotCRMPerms, permDatasetsCreate) {
			t.Errorf("CRM requested %v, should not require bigquery.datasets.create when dataset exists", gotCRMPerms)
		}
	})

	t.Run("missing_table_update_fails_on_existing_table", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/datasets/"+testDataset):
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: testProject, DatasetId: testDataset},
				})
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tables/otel_spans"):
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Table{Type: "TABLE"})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tables/otel_spans:testIamPermissions"):
				_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: nil})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer bqSrv.Close()

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{permJobsCreate}})
		}))
		defer crmSrv.Close()

		rep, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			AutoCreatePermissions:        []string{permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if rep.Conforms || rep.Summary.Fail != 1 {
			t.Fatalf("summary = %+v checks = %+v, want 1 fail for missing table update/createIndex", rep.Summary, rep.Checks)
		}
	})

	t.Run("dataset_403_does_not_require_datasets_create", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/datasets/"+testDataset) {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 403, "message": "forbidden"}})
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		}))
		defer bqSrv.Close()

		var gotCRMPerms []string
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotCRMPerms = req.Permissions
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{permJobsCreate}})
		}))
		defer crmSrv.Close()

		rep, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !rep.Conforms || rep.Summary.Fail != 0 {
			t.Fatalf("expected no failure on dataset 403 when bigquery.jobs.create is granted: summary=%+v checks=%+v", rep.Summary, rep.Checks)
		}
		if slices.Contains(gotCRMPerms, permDatasetsCreate) {
			t.Errorf("CRM requested %v; non-404 dataset error must not require bigquery.datasets.create", gotCRMPerms)
		}
	})

	t.Run("missing_dataset_requires_datasets_create_and_runs_even_with_schema_404", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": 404, "message": "Not found: Dataset"},
			})
		}))
		defer bqSrv.Close()

		var (
			gotPath  string
			gotPerms []string
			gotUA    string
		)
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotPath = r.URL.Path
			gotPerms = body.Permissions
			gotUA = r.Header.Get("User-Agent")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{permJobsCreate}})
		}))
		defer crmSrv.Close()

		rep, err := Run(context.Background(), Config{
			Project:                      "example.com:my-project",
			Dataset:                      testDataset,
			Checks:                       []Category{CategorySchema, CategoryAutoCreate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if gotPath != "/v1/projects/example.com:my-project:testIamPermissions" {
			t.Errorf("path = %q, want /v1/projects/example.com:my-project:testIamPermissions", gotPath)
		}
		if !slices.Contains(gotPerms, permDatasetsCreate) || !slices.Contains(gotPerms, permJobsCreate) {
			t.Errorf("permissions = %v, want bigquery.datasets.create and bigquery.jobs.create", gotPerms)
		}
		if !strings.Contains(gotUA, clientinfo.ValidateToken) {
			t.Errorf("User-Agent = %q, want %q token", gotUA, clientinfo.ValidateToken)
		}
		var sawProjectFail bool
		for _, chk := range rep.Checks {
			if chk.Category == CategoryAutoCreate && chk.Name == "project auto-create permissions" &&
				chk.Status == StatusFail && strings.Contains(chk.Detail, permDatasetsCreate) {
				sawProjectFail = true
			}
		}
		if !sawProjectFail {
			t.Errorf("expected FAIL on missing bigquery.datasets.create when dataset 404s; checks = %+v", rep.Checks)
		}
	})

	t.Run("crm_403_warns_when_no_project_perms_required_and_fails_when_required", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		}))
		defer bqSrv.Close()
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 403, "message": "crm disabled"}})
		}))
		defer crmSrv.Close()

		// Only dataset/table perms -> CRM 403 emits WARN (exit 0).
		repWarn, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			AutoCreatePermissions:        []string{permTablesCreate, permTablesUpdate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !repWarn.Conforms || repWarn.Summary.Fail != 0 || repWarn.Summary.Warn == 0 {
			t.Errorf("CRM 403 with dataset-only perms should warn, got summary=%+v checks=%+v", repWarn.Summary, repWarn.Checks)
		}

		// Project-scoped bigquery.jobs.create required -> CRM 403 MUST FAIL.
		repFail, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			AutoCreatePermissions:        []string{permJobsCreate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if repFail.Conforms || repFail.Summary.Fail != 1 {
			t.Errorf("CRM 403 with required project perm should fail, got summary=%+v checks=%+v", repFail.Summary, repFail.Checks)
		}
	})
}

func TestOptInDefaultAndUniverseDomainEndpoints(t *testing.T) {
	captureRequests := func(t *testing.T, opts ...option.ClientOption) (hosts []string, bqSAHost string) {
		t.Helper()
		var mu sync.Mutex
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				mu.Lock()
				hosts = append(hosts, r.URL.Host)
				if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
					bqSAHost = r.URL.Host
				}
				mu.Unlock()
				switch {
				case strings.Contains(r.URL.Path, "/storage/v1/"):
					return jsonHTTPResponse(http.StatusOK, map[string]any{"permissions": defaultOffloadPermissions}), nil
				case strings.HasSuffix(r.URL.Path, "/serviceAccount"):
					return jsonHTTPResponse(http.StatusOK, map[string]any{"email": testBQServiceAcct}), nil
				case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
					return jsonHTTPResponse(http.StatusOK, iamPolicyResponse{
						Bindings: []iamPolicyBinding{{Role: roleKMSEncrypterDecrypter, Members: []string{testBQServiceMember}}},
					}), nil
				case strings.Contains(r.URL.Path, "/v1/projects/") && strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
					return jsonHTTPResponse(http.StatusOK, map[string]any{"permissions": []string{permJobsCreate, permTablesCreate, permTablesUpdate}}), nil
				default:
					return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}), nil
				}
			}),
		}
		allOpts := append([]option.ClientOption{option.WithHTTPClient(hc)}, opts...)
		rep, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			OffloadBucket:                "my-bucket",
			KMSKeys:                      []string{testKMSKey1},
			AutoCreatePermissions:        []string{permJobsCreate, permTablesCreate, permTablesUpdate},
			Checks:                       []Category{CategoryOffload, CategoryCMEK, CategoryAutoCreate},
			ClientOptions:                allOpts,
			StorageClientOptions:         allOpts,
			KMSClientOptions:             allOpts,
			ResourceManagerClientOptions: allOpts,
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !rep.Conforms {
			t.Fatalf("expected conformant report, got %+v", rep.Checks)
		}
		return hosts, bqSAHost
	}

	t.Run("default_production_endpoints", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		hosts, bqSAHost := captureRequests(t)
		if bqSAHost != "bigquery.googleapis.com" {
			t.Errorf("projects.getServiceAccount host = %q, want bigquery.googleapis.com", bqSAHost)
		}
		for _, want := range []string{
			"storage.googleapis.com",
			"bigquery.googleapis.com",
			"cloudkms.googleapis.com",
			"cloudresourcemanager.googleapis.com",
		} {
			if !slices.Contains(hosts, want) {
				t.Errorf("hosts = %v, missing default production host %q", hosts, want)
			}
		}
	})

	t.Run("sovereign_env_routes_all_probes", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "example-universe.test")
		hosts, bqSAHost := captureRequests(t)
		if bqSAHost != "bigquery.example-universe.test" {
			t.Errorf("projects.getServiceAccount host = %q, want bigquery.example-universe.test", bqSAHost)
		}
		for _, want := range []string{
			"storage.example-universe.test",
			"bigquery.example-universe.test",
			"cloudkms.example-universe.test",
			"cloudresourcemanager.example-universe.test",
		} {
			if !slices.Contains(hosts, want) {
				t.Errorf("hosts = %v, missing sovereign host %q", hosts, want)
			}
		}
		for _, h := range hosts {
			if strings.HasSuffix(h, ".googleapis.com") {
				t.Errorf("leaked sovereign probe to googleapis.com host %q", h)
			}
		}
	})

	t.Run("explicit_universe_option_overrides_env", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "example-universe.test")
		hosts, bqSAHost := captureRequests(t, option.WithUniverseDomain("googleapis.com"))
		if bqSAHost != "bigquery.googleapis.com" {
			t.Errorf("projects.getServiceAccount host = %q, want bigquery.googleapis.com", bqSAHost)
		}
		for _, want := range []string{
			"storage.googleapis.com",
			"bigquery.googleapis.com",
			"cloudkms.googleapis.com",
			"cloudresourcemanager.googleapis.com",
		} {
			if !slices.Contains(hosts, want) {
				t.Errorf("hosts = %v, expected explicit googleapis.com override for %q", hosts, want)
			}
		}
	})

	t.Run("malformed_universe_domain_fails_closed_without_dialing", func(t *testing.T) {
		for _, bad := range []string{"evil.com/path", "bad host", "singlelabel", "bad:8080"} {
			t.Run(bad, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", bad)
				var dialed int
				hc := &http.Client{
					Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						dialed++
						return jsonHTTPResponse(http.StatusOK, map[string]any{}), nil
					}),
				}
				opts := []option.ClientOption{option.WithHTTPClient(hc)}
				rep, err := Run(context.Background(), Config{
					Project:                      testProject,
					Dataset:                      testDataset,
					OffloadBucket:                "my-bucket",
					KMSKeys:                      []string{testKMSKey1},
					AutoCreatePermissions:        []string{permJobsCreate},
					Checks:                       []Category{CategoryOffload, CategoryCMEK, CategoryAutoCreate},
					ClientOptions:                opts,
					StorageClientOptions:         opts,
					KMSClientOptions:             opts,
					ResourceManagerClientOptions: opts,
				})
				if err != nil {
					t.Fatalf("Run() error = %v", err)
				}
				if rep.Conforms || rep.Summary.Fail != 3 {
					t.Errorf("expected 3 failures for malformed universe %q, got summary=%+v checks=%+v", bad, rep.Summary, rep.Checks)
				}
				if dialed != 0 {
					t.Errorf("malformed universe %q dialed %d HTTP requests, want 0", bad, dialed)
				}
			})
		}
	})
}

func TestExporterSettingsOptInExtractors(t *testing.T) {
	t.Run("offload_kms_and_autocreate", func(t *testing.T) {
		env := testEnv{
			"BUCKET":   "prod-offload-bucket",
			"TOP_KEY":  testKMSKey1,
			"Q_KEY":    testKMSKey2,
			"AC_TABLE": "true",
		}
		s := exporterSettings(t, env, exporterBlock(
			"kms_key_name: ${env:TOP_KEY}",
			"traces:",
			"  kms_key_name: "+testKMSKey1,
			"quarantine:",
			"  enabled: true",
			"  kms_key_name: ${env:Q_KEY}",
			"offload:",
			"  enabled: true",
			"  bucket: ${env:BUCKET}",
			"auto_create:",
			"  dataset: true",
			"  tables: ${env:AC_TABLE}",
			"  search_indexes: true",
			"  companion_tvfs: true",
		))
		offEnabled, err := s.OffloadEnabled()
		if err != nil || !offEnabled {
			t.Fatalf("OffloadEnabled() = %v, %v; want true, nil", offEnabled, err)
		}
		bucket, ok, err := s.OffloadBucket()
		if err != nil || !ok || bucket != "prod-offload-bucket" {
			t.Fatalf("OffloadBucket() = %q, %v, %v", bucket, ok, err)
		}
		keys, err := s.KMSKeys(allSignals, true)
		if err != nil {
			t.Fatalf("KMSKeys() error = %v", err)
		}
		if !slices.Equal(keys, []string{testKMSKey1, testKMSKey2}) {
			t.Errorf("KMSKeys() = %v, want [%s %s]", keys, testKMSKey1, testKMSKey2)
		}
		perms, err := s.AutoCreatePermissions()
		if err != nil {
			t.Fatalf("AutoCreatePermissions() error = %v", err)
		}
		wantPerms := []string{
			permDatasetsCreate,
			permTablesCreate,
			permTablesUpdate,
			permTablesCreateIndex,
			permJobsCreate,
			permRoutinesCreate,
			permRoutinesGet,
			permRoutinesUpdate,
		}
		if !slices.Equal(perms, wantPerms) {
			t.Errorf("AutoCreatePermissions() = %v, want %v", perms, wantPerms)
		}
	})

	t.Run("lazy_skip_unchecked_signals_and_disabled_sections", func(t *testing.T) {
		s := exporterSettings(t, testEnv{}, exporterBlock(
			"traces:",
			"  kms_key_name: "+testKMSKey1,
			"logs:",
			"  kms_key_name: ${env:UNSET_LOGS_KEY}",
			"quarantine:",
			"  kms_key_name: ${env:UNSET_QUARANTINE_KEY}",
			"offload:",
			"  enabled: false",
			"  bucket: ${env:UNSET_BUCKET}",
		))
		offEnabled, err := s.OffloadEnabled()
		if err != nil || offEnabled {
			t.Fatalf("OffloadEnabled() = %v, %v; want false, nil", offEnabled, err)
		}
		keys, err := s.KMSKeys([]Signal{SignalTraces}, false)
		if err != nil {
			t.Fatalf("KMSKeys() should not resolve unchecked sections, got error = %v", err)
		}
		if !slices.Equal(keys, []string{testKMSKey1}) {
			t.Errorf("KMSKeys() = %v, want [%s]", keys, testKMSKey1)
		}
	})

	t.Run("autocreate_views_and_indexes_without_tables_flag", func(t *testing.T) {
		viewsOnly := exporterSettings(t, testEnv{}, exporterBlock(
			"auto_create:",
			"  tables: false",
			"  companion_views: true",
		))
		gotViews, err := viewsOnly.AutoCreatePermissions()
		if err != nil {
			t.Fatalf("viewsOnly.AutoCreatePermissions() error = %v", err)
		}
		if !slices.Equal(gotViews, []string{permTablesCreate, permTablesUpdate}) {
			t.Errorf("viewsOnly perms = %v, want [bigquery.tables.create bigquery.tables.update]", gotViews)
		}

		indexesOnly := exporterSettings(t, testEnv{}, exporterBlock(
			"auto_create:",
			"  tables: false",
			"  search_indexes: true",
		))
		gotIdx, err := indexesOnly.AutoCreatePermissions()
		if err != nil {
			t.Fatalf("indexesOnly.AutoCreatePermissions() error = %v", err)
		}
		wantIdx := []string{permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate}
		if !slices.Equal(gotIdx, wantIdx) {
			t.Errorf("indexesOnly perms = %v, want %v", gotIdx, wantIdx)
		}
	})
}

func TestRunCMEKCanceledShortCircuits(t *testing.T) {
	const testKMSKey3 = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/third-key"

	t.Run("canceled_during_service_account", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var kmsCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
					cancel()
					return nil, context.Canceled
				}
				return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}), nil
			}),
		}
		kmsClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				kmsCalls++
				return jsonHTTPResponse(http.StatusOK, map[string]any{}), nil
			}),
		}

		rep, err := Run(ctx, Config{
			Project:          testProject,
			Dataset:          testDataset,
			Checks:           []Category{CategoryCMEK},
			KMSKeys:          []string{testKMSKey1, testKMSKey2, testKMSKey3},
			ClientOptions:    []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if kmsCalls != 0 {
			t.Errorf("kmsCalls = %d, want 0", kmsCalls)
		}
		if rep == nil || rep.Conforms || !rep.Incomplete || rep.Summary.Fail != 1 || len(rep.Checks) != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d len=%d), want (false, true, 1, 1); checks=%+v",
				rep.Conforms, rep.Incomplete, rep.Summary.Fail, len(rep.Checks), rep.Checks)
		}
	})

	t.Run("canceled_on_first_key_skips_remaining_keys", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var kmsCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, map[string]any{"email": testBQServiceAcct}), nil
			}),
		}
		kmsClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				kmsCalls++
				cancel()
				return nil, context.Canceled
			}),
		}

		rep, err := Run(ctx, Config{
			Project:          testProject,
			Dataset:          testDataset,
			Checks:           []Category{CategoryCMEK},
			KMSKeys:          []string{testKMSKey1, testKMSKey2, testKMSKey3},
			ClientOptions:    []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if kmsCalls != 1 {
			t.Errorf("kmsCalls = %d, want 1", kmsCalls)
		}
		if rep == nil || rep.Conforms || !rep.Incomplete || rep.Summary.Fail != 1 || len(rep.Checks) != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d len=%d), want (false, true, 1, 1); checks=%+v",
				rep.Conforms, rep.Incomplete, rep.Summary.Fail, len(rep.Checks), rep.Checks)
		}
	})

	t.Run("canceled_after_first_key_skips_remaining_keys", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var kmsCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, map[string]any{"email": testBQServiceAcct}), nil
			}),
		}
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			kmsCalls++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(iamPolicyResponse{
				Bindings: []iamPolicyBinding{{Role: roleKMSEncrypterDecrypter, Members: []string{testBQServiceMember}}},
			})
		}))
		t.Cleanup(kmsSrv.Close)

		kmsClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base:   kmsSrv.Client().Transport,
				should: func(*http.Request) bool { return true },
				cancel: cancel,
			},
		}

		rep, err := Run(ctx, Config{
			Project:          testProject,
			Dataset:          testDataset,
			Checks:           []Category{CategoryCMEK},
			KMSKeys:          []string{testKMSKey1, testKMSKey2, testKMSKey3},
			ClientOptions:    []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if kmsCalls != 1 {
			t.Errorf("kmsCalls = %d, want 1", kmsCalls)
		}
		if rep == nil || rep.Conforms || !rep.Incomplete || rep.Summary.Pass != 1 || rep.Summary.Fail != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v pass=%d fail=%d), want (false, true, 1, 1); checks=%+v",
				rep.Conforms, rep.Incomplete, rep.Summary.Pass, rep.Summary.Fail, rep.Checks)
		}
	})
}

func TestRunAutoCreateCanceledShortCircuits(t *testing.T) {
	t.Run("canceled_during_dataset_metadata", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var tableMetaCalls, tableIAMCalls, crmCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.URL.Path == datasetPath:
					cancel()
					return nil, context.Canceled
				case strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
					tableIAMCalls++
				case strings.HasPrefix(r.URL.Path, tablesPath):
					tableMetaCalls++
				}
				return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}), nil
			}),
		}
		crmClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				crmCalls++
				return jsonHTTPResponse(http.StatusOK, map[string]any{"permissions": []string{}}), nil
			}),
		}

		rep, err := Run(ctx, Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			AutoCreatePermissions:        []string{permDatasetsCreate, permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			ClientOptions:                []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithHTTPClient(crmClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if tableMetaCalls != 0 || tableIAMCalls != 0 || crmCalls != 0 {
			t.Errorf("calls = (tableMeta=%d tableIAM=%d crm=%d), want (0, 0, 0)", tableMetaCalls, tableIAMCalls, crmCalls)
		}
		if rep == nil || rep.Conforms || !rep.Incomplete || rep.Summary.Fail != 1 || len(rep.Checks) != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d len=%d), want (false, true, 1, 1); checks=%+v",
				rep.Conforms, rep.Incomplete, rep.Summary.Fail, len(rep.Checks), rep.Checks)
		}
	})

	t.Run("canceled_during_crm_probe", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var tableIAMCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.URL.Path == datasetPath:
					return jsonHTTPResponse(http.StatusOK, map[string]any{
						"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
						"location":         "US",
					}), nil
				case strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
					tableIAMCalls++
					return jsonHTTPResponse(http.StatusOK, map[string]any{"permissions": []string{permTablesUpdate}}), nil
				case strings.HasPrefix(r.URL.Path, tablesPath):
					tbl := strings.TrimPrefix(r.URL.Path, tablesPath)
					return jsonHTTPResponse(http.StatusOK, map[string]any{
						"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": tbl},
						"type":           "TABLE",
					}), nil
				default:
					return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}), nil
				}
			}),
		}
		crmClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				cancel()
				return nil, context.Canceled
			}),
		}

		rep, err := Run(ctx, Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Signals:                      []Signal{SignalTraces, SignalLogs},
			SkipQuarantine:               true,
			Checks:                       []Category{CategoryAutoCreate},
			AutoCreatePermissions:        []string{permJobsCreate, permTablesCreate, permTablesUpdate},
			ClientOptions:                []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithHTTPClient(crmClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if tableIAMCalls != 0 {
			t.Errorf("tableIAMCalls = %d, want 0 after CRM cancel", tableIAMCalls)
		}
		if rep == nil || rep.Conforms || !rep.Incomplete || rep.Summary.Fail != 1 || len(rep.Checks) != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d len=%d), want (false, true, 1, 1); checks=%+v",
				rep.Conforms, rep.Incomplete, rep.Summary.Fail, len(rep.Checks), rep.Checks)
		}
	})

	t.Run("canceled_mid_table_iam_loop", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var tableIAMCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.URL.Path == datasetPath:
					return jsonHTTPResponse(http.StatusOK, map[string]any{
						"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
						"location":         "US",
					}), nil
				case strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
					tableIAMCalls++
					cancel()
					return nil, context.Canceled
				case strings.HasPrefix(r.URL.Path, tablesPath):
					tbl := strings.TrimPrefix(r.URL.Path, tablesPath)
					return jsonHTTPResponse(http.StatusOK, map[string]any{
						"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": tbl},
						"type":           "TABLE",
					}), nil
				default:
					return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}), nil
				}
			}),
		}

		rep, err := Run(ctx, Config{
			Project:               testProject,
			Dataset:               testDataset,
			Signals:               []Signal{SignalTraces, SignalLogs},
			SkipQuarantine:        true,
			Checks:                []Category{CategoryAutoCreate},
			AutoCreatePermissions: []string{permTablesUpdate},
			ClientOptions:         []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if tableIAMCalls != 1 {
			t.Errorf("tableIAMCalls = %d, want 1", tableIAMCalls)
		}
		if rep == nil || rep.Conforms || !rep.Incomplete || rep.Summary.Fail != 1 || len(rep.Checks) != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d len=%d), want (false, true, 1, 1); checks=%+v",
				rep.Conforms, rep.Incomplete, rep.Summary.Fail, len(rep.Checks), rep.Checks)
		}
	})
}
