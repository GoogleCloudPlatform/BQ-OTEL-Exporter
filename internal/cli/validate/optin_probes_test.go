// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
)

const (
	testKMSKey1 = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/bq-key"
	testKMSKey2 = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/gcs-key"
)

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

	t.Run("missing_permissions", func(t *testing.T) {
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
		if !strings.Contains(chk.Remediation, "roles/storage.objectUser") {
			t.Errorf("remediation = %q, want roles/storage.objectUser hint", chk.Remediation)
		}
	})

	t.Run("http_error_codes", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			status  int
			wantMsg string
		}{
			{"not_found", http.StatusNotFound, "bucket not found"},
			{"forbidden", http.StatusForbidden, "permission denied"},
			{"unauthenticated", http.StatusUnauthorized, "credentials were rejected"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{"code": tc.status, "message": "simulated error"},
					})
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
	t.Run("multiple_keys_pass_and_fail", func(t *testing.T) {
		var (
			mu       sync.Mutex
			requests []string
			gotUA    string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "want POST", http.StatusMethodNotAllowed)
				return
			}
			var body struct {
				Permissions []string `json:"permissions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			requests = append(requests, r.URL.Path)
			gotUA = r.Header.Get("User-Agent")
			mu.Unlock()

			wantPerms := []string{"cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt"}
			if !slices.Equal(body.Permissions, wantPerms) {
				http.Error(w, "unexpected permissions body", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "bq-key") {
				_ = json.NewEncoder(w).Encode(map[string]any{"permissions": wantPerms})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{"cloudkms.cryptoKeyVersions.useToEncrypt"}})
		}))
		defer srv.Close()

		rep, err := Run(context.Background(), Config{
			Project:          testProject,
			Dataset:          testDataset,
			KMSKeys:          []string{testKMSKey1, testKMSKey2},
			Checks:           []Category{CategoryCMEK},
			KMSClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if rep.Conforms || rep.Summary.Pass != 1 || rep.Summary.Fail != 1 {
			t.Fatalf("summary = %+v checks = %+v", rep.Summary, rep.Checks)
		}
		wantPaths := []string{
			"/v1/" + testKMSKey1 + ":testIamPermissions",
			"/v1/" + testKMSKey2 + ":testIamPermissions",
		}
		if !slices.Equal(requests, wantPaths) {
			t.Errorf("paths = %v, want %v", requests, wantPaths)
		}
		if !strings.Contains(gotUA, clientinfo.ValidateToken) {
			t.Errorf("User-Agent = %q, want %q token", gotUA, clientinfo.ValidateToken)
		}
		if rep.Checks[0].Status != StatusPass || rep.Checks[1].Status != StatusFail {
			t.Errorf("checks = %+v", rep.Checks)
		}
		if !strings.Contains(rep.Checks[1].Detail, "cloudkms.cryptoKeyVersions.useToDecrypt") {
			t.Errorf("detail = %q, want missing useToDecrypt", rep.Checks[1].Detail)
		}
		if !strings.Contains(rep.Checks[1].Remediation, "roles/cloudkms.cryptoKeyEncrypterDecrypter") {
			t.Errorf("remediation = %q, want roles/cloudkms.cryptoKeyEncrypterDecrypter", rep.Checks[1].Remediation)
		}
	})

	t.Run("not_found_and_forbidden", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			status  int
			wantMsg string
		}{
			{"not_found", http.StatusNotFound, "KMS key not found"},
			{"forbidden", http.StatusForbidden, "permission denied"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{"code": tc.status, "message": "kms error"},
					})
				}))
				defer srv.Close()

				rep, err := Run(context.Background(), Config{
					Project:          testProject,
					Dataset:          testDataset,
					KMSKeys:          []string{testKMSKey1},
					Checks:           []Category{CategoryCMEK},
					KMSClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL + "/v1/"), option.WithoutAuthentication()},
				})
				if err != nil {
					t.Fatalf("Run() error = %v", err)
				}
				if rep.Conforms || !strings.Contains(rep.Checks[0].Detail, tc.wantMsg) {
					t.Errorf("check = %+v, want fail containing %q", rep.Checks[0], tc.wantMsg)
				}
			})
		}
	})
}

func TestRunAutoCreateProbe(t *testing.T) {
	t.Run("pass_default_permissions_even_when_dataset_missing", func(t *testing.T) {
		// BigQuery REST returns 404 for the dataset, while auto-create probe succeeds.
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
			if r.Method != http.MethodPost {
				http.Error(w, "want POST", http.StatusMethodNotAllowed)
				return
			}
			var body struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotPath = r.URL.Path
			gotPerms = body.Permissions
			gotUA = r.Header.Get("User-Agent")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": body.Permissions})
		}))
		defer crmSrv.Close()

		// Running schema + auto_create: dataset 404 fails schema, but auto_create still executes and passes.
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
		wantPerms := []string{"bigquery.datasets.create", "bigquery.tables.create", "bigquery.routines.create"}
		if !slices.Equal(gotPerms, wantPerms) {
			t.Errorf("permissions = %v, want %v", gotPerms, wantPerms)
		}
		if !strings.Contains(gotUA, clientinfo.ValidateToken) {
			t.Errorf("User-Agent = %q, want %q token", gotUA, clientinfo.ValidateToken)
		}
		var foundAutoCreate bool
		for _, chk := range rep.Checks {
			if chk.Category == CategoryAutoCreate {
				foundAutoCreate = true
				if chk.Status != StatusPass {
					t.Errorf("auto_create check = %+v, want pass", chk)
				}
			}
		}
		if !foundAutoCreate {
			t.Errorf("auto_create check did not run when dataset was 404: %+v", rep.Checks)
		}
	})

	t.Run("missing_permissions_subset", func(t *testing.T) {
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{"bigquery.tables.create"},
			})
		}))
		defer crmSrv.Close()

		rep, err := Run(context.Background(), Config{
			Project:                      testProject,
			Dataset:                      testDataset,
			Checks:                       []Category{CategoryAutoCreate},
			AutoCreatePermissions:        []string{"bigquery.datasets.create", "bigquery.tables.create"},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL + "/v1/"), option.WithoutAuthentication()},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if rep.Conforms || rep.Summary.Fail != 1 {
			t.Fatalf("expected failure, got conforms=%v summary=%+v", rep.Conforms, rep.Summary)
		}
		chk := rep.Checks[0]
		if !strings.Contains(chk.Detail, "bigquery.datasets.create") {
			t.Errorf("detail = %q, want missing bigquery.datasets.create", chk.Detail)
		}
		if strings.Contains(chk.Detail, "bigquery.routines.create") {
			t.Errorf("detail = %q, should not mention unrequested routines.create", chk.Detail)
		}
		if !strings.Contains(chk.Remediation, "roles/bigquery") {
			t.Errorf("remediation = %q, want roles/bigquery hint", chk.Remediation)
		}
	})
}

func TestExporterSettingsOptInExtractors(t *testing.T) {
	t.Run("offload_and_kms_and_autocreate", func(t *testing.T) {
		env := testEnv{
			"BUCKET":   "prod-offload-bucket",
			"TOP_KEY":  testKMSKey1,
			"GCS_KEY":  testKMSKey2,
			"AC_TABLE": "true",
		}
		s := exporterSettings(t, env, exporterBlock(
			"kms_key_name: ${env:TOP_KEY}",
			"traces:",
			"  kms_key_name: "+testKMSKey1,
			"logs:",
			"  kms_key_name: "+testKMSKey2,
			"quarantine:",
			"  enabled: true",
			"  kms_key_name: "+testKMSKey1,
			"offload:",
			"  enabled: true",
			"  bucket: ${env:BUCKET}",
			"  kms_key_name: ${env:GCS_KEY}",
			"auto_create:",
			"  dataset: true",
			"  tables: ${env:AC_TABLE}",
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
		keys, err := s.KMSKeys(allSignals, true, true)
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
		wantPerms := []string{"bigquery.datasets.create", "bigquery.tables.create", "bigquery.routines.create"}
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
			"  kms_key_name: ${env:UNSET_OFFLOAD_KEY}",
		))
		offEnabled, err := s.OffloadEnabled()
		if err != nil || offEnabled {
			t.Fatalf("OffloadEnabled() = %v, %v; want false, nil", offEnabled, err)
		}
		keys, err := s.KMSKeys([]Signal{SignalTraces}, false, false)
		if err != nil {
			t.Fatalf("KMSKeys() should not resolve unchecked sections, got error = %v", err)
		}
		if !slices.Equal(keys, []string{testKMSKey1}) {
			t.Errorf("KMSKeys() = %v, want [%s]", keys, testKMSKey1)
		}
	})

	t.Run("autocreate_subset_mapping", func(t *testing.T) {
		s := exporterSettings(t, testEnv{}, exporterBlock(
			"auto_create:",
			"  tables: true",
		))
		perms, err := s.AutoCreatePermissions()
		if err != nil {
			t.Fatalf("AutoCreatePermissions() error = %v", err)
		}
		if !slices.Equal(perms, []string{"bigquery.tables.create"}) {
			t.Errorf("AutoCreatePermissions() = %v, want [bigquery.tables.create]", perms)
		}
	})
}
