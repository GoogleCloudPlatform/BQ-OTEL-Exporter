// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

const (
	optInKMSKey1         = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/bq-key"
	optInKMSKey2         = "projects/test-project/locations/us/keyRings/otel-ring/cryptoKeys/quarantine-key"
	optInBQServiceAcct   = "bq-123456789012@bigquery-encryption.iam.gserviceaccount.com"
	optInBQServiceMember = "serviceAccount:" + optInBQServiceAcct
)

type fakeOptInServices struct {
	mu                sync.Mutex
	gcsCalls          int
	kmsCalls          int
	crmCalls          int
	bqSACalls         int
	gcsPermissions    []string
	kmsStatus         int
	kmsBindings       []map[string]any
	crmPermissions    []string
	tablePermissions  map[string][]string
	gcsQuotaProjects  []string
	kmsQuotaProjects  []string
	crmQuotaProjects  []string
	gcsAuthHeaders    []string
	kmsAuthHeaders    []string
	crmAuthHeaders    []string
	crmRequestedPerms [][]string
	storageURL        string
	kmsURL            string
	crmURL            string
	bqURL             string
	bqFake            *fakeBigQuery
}

// startOptInFakes starts hermetic fakes for BigQuery REST (including
// projects.getServiceAccount), Storage Write, GCS, Cloud KMS, and Cloud
// Resource Manager, wiring all client seams in cmd/bq-otel-validate.
func startOptInFakes(t *testing.T) *fakeOptInServices {
	t.Helper()
	write := bqfake.NewServer(t)
	bqFake := newConformantFakeBigQuery(t, write)
	st := &fakeOptInServices{
		gcsPermissions: []string{"storage.objects.create", "storage.objects.get"},
		kmsStatus:      http.StatusOK,
		kmsBindings: []map[string]any{{
			"role":    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
			"members": []string{optInBQServiceMember},
		}},
		crmPermissions: []string{
			"bigquery.datasets.create",
			"bigquery.jobs.create",
			"bigquery.tables.create",
			"bigquery.tables.update",
			"bigquery.tables.createIndex",
			"bigquery.routines.create",
			"bigquery.routines.get",
			"bigquery.routines.update",
		},
		bqFake: bqFake,
	}

	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/bigquery/v2/projects/"+testProject+"/serviceAccount" {
			st.mu.Lock()
			st.bqSACalls++
			st.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"email": optInBQServiceAcct})
			return
		}
		const tablesPrefix = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset + "/tables/"
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, tablesPrefix) && strings.HasSuffix(r.URL.Path, ":testIamPermissions") {
			st.mu.Lock()
			override := st.tablePermissions
			st.mu.Unlock()
			if override != nil {
				tblID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, tablesPrefix), ":testIamPermissions")
				var req struct {
					Permissions []string `json:"permissions"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				var granted []string
				for _, p := range req.Permissions {
					if slices.Contains(override[tblID], p) {
						granted = append(granted, p)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"permissions": granted})
				return
			}
		}
		bqFake.ServeHTTP(w, r)
	}))
	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.gcsCalls++
		if qp := r.Header.Get("X-Goog-User-Project"); qp != "" {
			st.gcsQuotaProjects = append(st.gcsQuotaProjects, qp)
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			st.gcsAuthHeaders = append(st.gcsAuthHeaders, auth)
		}
		perms := slices.Clone(st.gcsPermissions)
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": perms})
	}))
	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.kmsCalls++
		if qp := r.Header.Get("X-Goog-User-Project"); qp != "" {
			st.kmsQuotaProjects = append(st.kmsQuotaProjects, qp)
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			st.kmsAuthHeaders = append(st.kmsAuthHeaders, auth)
		}
		status := st.kmsStatus
		bindings := slices.Clone(st.kmsBindings)
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": status, "message": "kms policy error"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"bindings": bindings})
	}))
	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Permissions []string `json:"permissions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		st.mu.Lock()
		st.crmCalls++
		st.crmRequestedPerms = append(st.crmRequestedPerms, req.Permissions)
		if qp := r.Header.Get("X-Goog-User-Project"); qp != "" {
			st.crmQuotaProjects = append(st.crmQuotaProjects, qp)
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			st.crmAuthHeaders = append(st.crmAuthHeaders, auth)
		}
		perms := slices.Clone(st.crmPermissions)
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": perms})
	}))
	t.Cleanup(bqSrv.Close)
	t.Cleanup(gcsSrv.Close)
	t.Cleanup(kmsSrv.Close)
	t.Cleanup(crmSrv.Close)
	st.bqURL = bqSrv.URL
	st.storageURL = gcsSrv.URL
	st.kmsURL = kmsSrv.URL
	st.crmURL = crmSrv.URL

	oldBQ, oldWrite := bigQueryClientOptions, writeClientOptions
	oldStorage, oldKMS, oldCRM := storageClientOptions, kmsClientOptions, resourceManagerClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	writeClientOptions = write.WriteClientOptions
	storageClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()}
	}
	kmsClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()}
	}
	resourceManagerClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()}
	}
	t.Cleanup(func() {
		bigQueryClientOptions, writeClientOptions = oldBQ, oldWrite
		storageClientOptions, kmsClientOptions, resourceManagerClientOptions = oldStorage, oldKMS, oldCRM
	})
	return st
}

func TestDefaultInvocationDoesNotRunOptInProbes(t *testing.T) {
	opt := startOptInFakes(t)

	code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if opt.gcsCalls != 0 || opt.kmsCalls != 0 || opt.crmCalls != 0 || opt.bqSACalls != 0 {
		t.Errorf("default invocation called opt-in services: gcs=%d kms=%d crm=%d bqSA=%d",
			opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
	}
	opt.bqFake.verify(t, 1+3+len(viewNames))
}

func TestOptInCLIFlagsEnableProbes(t *testing.T) {
	opt := startOptInFakes(t)

	code, stdout, stderr := runCommand(t,
		"-project="+testProject,
		"-dataset="+testDataset,
		"-offload-bucket=my-offload-bucket",
		"-kms-key="+optInKMSKey1+","+optInKMSKey2,
		"-auto-create",
	)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if opt.gcsCalls != 1 || opt.kmsCalls != 2 || opt.crmCalls != 1 || opt.bqSACalls != 1 {
		t.Errorf("opt-in calls = gcs:%d kms:%d crm:%d bqSA:%d, want 1, 2, 1, 1",
			opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
	}
	for _, want := range []string{
		"PASS  offload",
		"PASS  cmek",
		"PASS  auto_create",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	opt.bqFake.verify(t, 1+3+len(viewNames))
}

func TestOptInChecksOnlyAndSpellings(t *testing.T) {
	opt := startOptInFakes(t)

	for _, spelling := range []string{"auto-create", "auto_create"} {
		t.Run(spelling, func(t *testing.T) {
			code, stdout, stderr := runCommand(t,
				"-project="+testProject,
				"-dataset="+testDataset,
				"-checks=offload,cmek,"+spelling,
				"-offload-bucket=my-bucket",
				"-kms-key="+optInKMSKey1,
			)
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
			}
			// offload (1) + cmek (1) + auto_create (project + 3 signal tables + quarantine table + dataset = 6) = 8 passing checks.
			if !strings.Contains(stdout, "CONFORMANT: 8 passed, 0 warnings, 0 failed, 0 skipped") {
				t.Errorf("unexpected stdout:\n%s", stdout)
			}
			for _, tbl := range []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"} {
				wantLine := "PASS  auto_create    table auto-create permissions (" + testProject + "." + testDataset + "." + tbl + ")"
				if !strings.Contains(stdout, wantLine) {
					t.Errorf("stdout missing %q:\n%s", wantLine, stdout)
				}
			}
		})
	}
	if opt.gcsCalls != 2 || opt.kmsCalls != 2 || opt.crmCalls != 2 || opt.bqSACalls != 2 {
		t.Errorf("calls = gcs:%d kms:%d crm:%d bqSA:%d, want 2, 2, 2, 2",
			opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
	}
	opt.bqFake.verify(t, 0)
}

func TestOptInReferenceTerraformLeastPrivilege(t *testing.T) {
	// Models the exact least-privilege grants in deploy/terraform/main.tf:
	// - dataset-level otel_collector_provisioner (tables.create, tables.update,
	//   tables.createIndex, routines.create, routines.get, routines.update)
	// - project-level otel_collector_jobs (bigquery.jobs.create ONLY)
	// - GCS bucket roles/storage.objectCreator + roles/storage.objectViewer
	// - collector SA gets 403 on KMS :getIamPolicy
	opt := startOptInFakes(t)
	opt.crmPermissions = []string{"bigquery.jobs.create"}
	opt.kmsStatus = http.StatusForbidden

	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"kms_key_name: "+optInKMSKey1,
		"offload:",
		"  enabled: true",
		"  bucket: tf-offload-bucket",
		"auto_create:",
		"  dataset: false",
		"  tables: true",
		"  companion_views: true",
		"  search_indexes: true",
		"  companion_tvfs: true",
	))
	code, stdout, stderr := runCommand(t, "-config="+config)
	if code != 0 || stderr != "" {
		t.Fatalf("least-privilege Terraform deployment must exit 0: exit=%d stderr=%q stdout:\n%s", code, stderr, stdout)
	}
	wantCRMPerms := []string{
		"bigquery.jobs.create",
		"bigquery.tables.create",
		"bigquery.routines.create",
		"bigquery.routines.get",
		"bigquery.routines.update",
	}
	if len(opt.crmRequestedPerms) != 1 || !slices.Equal(opt.crmRequestedPerms[0], wantCRMPerms) {
		t.Errorf("crmRequestedPerms = %v, want [%v]", opt.crmRequestedPerms, wantCRMPerms)
	}
	for _, want := range []string{
		"PASS  offload",
		"WARN  cmek",
		"PASS  auto_create    project auto-create permissions",
		"PASS  auto_create    table auto-create permissions",
		"WARN  auto_create    dataset auto-create permissions",
		"bigquery.tables.create",
		"bigquery.routines.create",
		"bigquery.routines.get",
		"bigquery.routines.update",
		"otelCollectorProvisioner",
		"0 failed",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}

	t.Run("companion_tvfs_provisioner_permissions_checked_at_project_scope", func(t *testing.T) {
		// Granting every permission declared by otel_collector_jobs +
		// otel_collector_provisioner satisfies auto_create.companion_tvfs: true
		// with zero dataset warnings; omitting any routine permission degrades
		// the dataset auto-create probe to WARN naming the missing permission.
		fullProvisionerAndJobs := []string{
			"bigquery.jobs.create",
			"bigquery.tables.create",
			"bigquery.tables.update",
			"bigquery.tables.createIndex",
			"bigquery.routines.create",
			"bigquery.routines.get",
			"bigquery.routines.update",
		}
		tvfConfig := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"auto_create:",
			"  dataset: false",
			"  tables: true",
			"  companion_tvfs: true",
		))

		optAll := startOptInFakes(t)
		optAll.crmPermissions = slices.Clone(fullProvisionerAndJobs)
		code, stdout, stderr := runCommand(t, "-config="+tvfConfig, "-checks=auto-create")
		if code != 0 || stderr != "" {
			t.Fatalf("full provisioner perms exit=%d stderr=%q stdout:\n%s", code, stderr, stdout)
		}
		for _, want := range []string{
			"PASS  auto_create    project auto-create permissions",
			"PASS  auto_create    table auto-create permissions",
			"PASS  auto_create    dataset auto-create permissions",
			"0 warnings, 0 failed",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("full provisioner stdout missing %q:\n%s", want, stdout)
			}
		}

		for _, dropPerm := range []string{
			"bigquery.routines.create",
			"bigquery.routines.get",
			"bigquery.routines.update",
		} {
			t.Run("missing_"+dropPerm, func(t *testing.T) {
				optMissing := startOptInFakes(t)
				var subset []string
				for _, p := range fullProvisionerAndJobs {
					if p != dropPerm {
						subset = append(subset, p)
					}
				}
				optMissing.crmPermissions = subset
				code, stdout, stderr := runCommand(t, "-config="+tvfConfig, "-checks=auto-create")
				if code != 0 || stderr != "" {
					t.Fatalf("exit=%d stderr=%q stdout:\n%s", code, stderr, stdout)
				}
				for _, want := range []string{
					"WARN  auto_create    dataset auto-create permissions",
					dropPerm,
					"otelCollectorProvisioner",
				} {
					if !strings.Contains(stdout, want) {
						t.Errorf("stdout missing %q:\n%s", want, stdout)
					}
				}
			})
		}
	})
}

func TestOptInMissingPermissionsExitOne(t *testing.T) {
	t.Run("offload_missing_perm", func(t *testing.T) {
		opt := startOptInFakes(t)
		opt.gcsPermissions = []string{"storage.objects.get"}

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=offload",
			"-offload-bucket=my-bucket",
		)
		if code != 1 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "FAIL  offload") || !strings.Contains(stdout, "storage.objects.create") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
	})

	t.Run("cmek_key_not_found_exits_one", func(t *testing.T) {
		opt := startOptInFakes(t)
		opt.kmsStatus = http.StatusNotFound

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=cmek",
			"-kms-key="+optInKMSKey1,
		)
		if code != 1 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "FAIL  cmek") || !strings.Contains(stdout, "KMS key not found") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
	})

	t.Run("cmek_absent_direct_binding_warns_and_exits_zero", func(t *testing.T) {
		opt := startOptInFakes(t)
		opt.kmsBindings = []map[string]any{{
			"role":    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
			"members": []string{"serviceAccount:unrelated@test-project.iam.gserviceaccount.com"},
		}}

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=cmek",
			"-kms-key="+optInKMSKey1,
		)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "WARN  cmek") ||
			!strings.Contains(stdout, optInBQServiceMember) ||
			!strings.Contains(stdout, "gcloud kms keys add-iam-policy-binding") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
	})

	t.Run("auto_create_missing_table_update_on_third_signal_table_exits_one", func(t *testing.T) {
		opt := startOptInFakes(t)
		opt.tablePermissions = map[string][]string{
			"otel_spans":      {"bigquery.tables.update", "bigquery.tables.createIndex"},
			"otel_logs":       {"bigquery.tables.update", "bigquery.tables.createIndex"},
			"otel_metrics":    {"bigquery.tables.createIndex"},
			"otel_quarantine": {"bigquery.tables.update"},
		}

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=auto-create",
		)
		if code != 1 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		for _, want := range []string{
			"PASS  auto_create    table auto-create permissions (" + testProject + "." + testDataset + ".otel_spans)",
			"PASS  auto_create    table auto-create permissions (" + testProject + "." + testDataset + ".otel_logs)",
			"PASS  auto_create    table auto-create permissions (" + testProject + "." + testDataset + ".otel_quarantine)",
			"FAIL  auto_create    table auto-create permissions (" + testProject + "." + testDataset + ".otel_metrics)",
			"missing bigquery.tables.update",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout missing %q:\n%s", want, stdout)
			}
		}
	})
}

func TestOptInExplicitChecksExcludesFlagsAndConfig(t *testing.T) {
	t.Run("cli_flags_excluded_by_explicit_checks", func(t *testing.T) {
		opt := startOptInFakes(t)

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=schema",
			"-offload-bucket=my-bucket",
			"-kms-key="+optInKMSKey1,
			"-auto-create",
		)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if opt.gcsCalls != 0 || opt.kmsCalls != 0 || opt.crmCalls != 0 || opt.bqSACalls != 0 {
			t.Errorf("explicit -checks=schema ran opt-in probes despite CLI flags: gcs=%d kms=%d crm=%d bqSA=%d",
				opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
		}
	})

	t.Run("config_yaml_excluded_by_explicit_checks", func(t *testing.T) {
		opt := startOptInFakes(t)
		config := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"kms_key_name: "+optInKMSKey1,
			"offload:",
			"  enabled: true",
			"  bucket: cfg-bucket",
			"auto_create:",
			"  tables: true",
		))

		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if opt.gcsCalls != 0 || opt.kmsCalls != 0 || opt.crmCalls != 0 || opt.bqSACalls != 0 {
			t.Errorf("explicit -checks=schema ran opt-in probes despite -config: gcs=%d kms=%d crm=%d bqSA=%d",
				opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
		}
	})
}

func TestOptInLazyYAMLNonResolutionWhenExcludedByChecks(t *testing.T) {
	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"kms_key_name: ${env:UNSET_KMS_KEY}",
		"offload:",
		"  enabled: true",
		"  bucket: ${env:UNSET_BUCKET}",
		"auto_create:",
		"  tables: ${env:UNSET_AC}",
	))

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"schema_skips_all_optin", []string{"-config=" + config, "-checks=schema"}},
		{"offload_flag_skips_cmek_and_autocreate", []string{"-config=" + config, "-checks=offload", "-offload-bucket=cli-b"}},
		{"cmek_flag_skips_offload_and_autocreate", []string{"-config=" + config, "-checks=cmek", "-kms-key=" + optInKMSKey1}},
		{"autocreate_flag_skips_offload_and_cmek", []string{"-config=" + config, "-checks=auto-create", "-auto-create"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startOptInFakes(t)
			code, stdout, stderr := runCommand(t, tc.args...)
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
			}
		})
	}
}

func TestOptInEndpointWithoutAuthenticationFailsClosed(t *testing.T) {
	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"endpoint:",
		"  url: http://127.0.0.1:9050",
		"  without_authentication: true",
	))

	for _, check := range []string{"offload", "cmek", "auto-create"} {
		t.Run(check, func(t *testing.T) {
			startOptInFakes(t)
			args := []string{"-config=" + config, "-checks=" + check}
			switch check {
			case "offload":
				args = append(args, "-offload-bucket=my-bucket")
			case "cmek":
				args = append(args, "-kms-key="+optInKMSKey1)
			}
			code, stdout, stderr := runCommand(t, args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "without_authentication") {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 mentioning without_authentication", code, stdout, stderr)
			}
		})
	}
}

func TestOptInConfigExtractionAndCLIOverride(t *testing.T) {
	opt := startOptInFakes(t)

	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"kms_key_name: "+optInKMSKey1,
		"quarantine:",
		"  enabled: true",
		"  kms_key_name: "+optInKMSKey2,
		"offload:",
		"  enabled: true",
		"  bucket: cfg-bucket",
		"auto_create:",
		"  tables: true",
	))
	code, stdout, stderr := runCommand(t, "-config="+config)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if opt.gcsCalls != 1 || opt.kmsCalls != 2 || opt.crmCalls != 1 || opt.bqSACalls != 1 {
		t.Errorf("calls = gcs:%d kms:%d crm:%d bqSA:%d, want 1, 2, 1, 1",
			opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
	}
	if len(opt.crmRequestedPerms) != 1 || !slices.Equal(opt.crmRequestedPerms[0], []string{"bigquery.tables.create"}) {
		t.Errorf("crmRequestedPerms = %v, want [[bigquery.tables.create]]", opt.crmRequestedPerms)
	}
	opt.bqFake.verify(t, 1+3+len(viewNames))

	// CLI overrides prevent reading unset env vars from -config.
	opt2 := startOptInFakes(t)
	overrideCfg := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"kms_key_name: ${env:UNSET_KMS}",
		"offload:",
		"  enabled: ${env:UNSET_OFFLOAD}",
		"  bucket: ${env:UNSET_BUCKET}",
		"auto_create:",
		"  tables: ${env:UNSET_AC}",
	))
	code, stdout, stderr = runCommand(t,
		"-config="+overrideCfg,
		"-checks=offload,cmek",
		"-offload-bucket=cli-bucket",
		"-kms-key="+optInKMSKey1,
		"-auto-create=false",
	)
	if code != 0 || stderr != "" {
		t.Fatalf("CLI override failed: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if opt2.gcsCalls != 1 || opt2.kmsCalls != 1 || opt2.crmCalls != 0 {
		t.Errorf("override calls = gcs:%d kms:%d crm:%d, want 1, 1, 0", opt2.gcsCalls, opt2.kmsCalls, opt2.crmCalls)
	}
}

func TestOptInUsageErrors(t *testing.T) {
	startOptInFakes(t)

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "offload_without_bucket",
			args: []string{"-project=" + testProject, "-dataset=" + testDataset, "-checks=offload"},
			want: "-offload-bucket",
		},
		{
			name: "cmek_without_key",
			args: []string{"-project=" + testProject, "-dataset=" + testDataset, "-checks=cmek"},
			want: "-kms-key",
		},
		{
			name: "invalid_kms_key",
			args: []string{"-project=" + testProject, "-dataset=" + testDataset, "-kms-key=bad-key"},
			want: "invalid KMS key",
		},
		{
			name: "invalid_offload_bucket",
			args: []string{"-project=" + testProject, "-dataset=" + testDataset, "-offload-bucket=gs://bad-bucket"},
			want: "bare bucket name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, tc.args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 containing %q", code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestOptInStorageEndpointAndQuotaProject(t *testing.T) {
	opt := startOptInFakes(t)

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"optin-bearer-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	credFile := writeValidateExtCreds(t, tokenSrv.URL, "")

	oldBQ, oldStorage, oldKMS, oldCRM := bigQueryClientOptions, storageClientOptions, kmsClientOptions, resourceManagerClientOptions
	bigQueryClientOptions = func() []option.ClientOption { return nil }
	storageClientOptions = func() []option.ClientOption { return nil }
	kmsClientOptions = func() []option.ClientOption { return []option.ClientOption{option.WithEndpoint(opt.kmsURL)} }
	resourceManagerClientOptions = func() []option.ClientOption { return []option.ClientOption{option.WithEndpoint(opt.crmURL)} }
	t.Cleanup(func() {
		bigQueryClientOptions, storageClientOptions, kmsClientOptions, resourceManagerClientOptions = oldBQ, oldStorage, oldKMS, oldCRM
	})

	code, stdout, stderr := runCommand(t,
		"-project="+testProject,
		"-dataset="+testDataset,
		"-checks=offload,cmek,auto-create",
		"-offload-bucket=my-bucket",
		"-kms-key="+optInKMSKey1,
		"-credentials-file="+credFile,
		"-bigquery-endpoint="+opt.bqURL,
		"-storage-endpoint="+opt.storageURL,
		"-quota-project=billing-proj",
	)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if opt.gcsCalls != 1 || opt.kmsCalls != 1 || opt.crmCalls != 1 || opt.bqSACalls != 1 {
		t.Fatalf("calls = gcs:%d kms:%d crm:%d bqSA:%d, want 1, 1, 1, 1", opt.gcsCalls, opt.kmsCalls, opt.crmCalls, opt.bqSACalls)
	}
	for name, got := range map[string][]string{
		"gcsQuotaProjects": opt.gcsQuotaProjects,
		"kmsQuotaProjects": opt.kmsQuotaProjects,
		"crmQuotaProjects": opt.crmQuotaProjects,
	} {
		if !slices.Equal(got, []string{"billing-proj"}) {
			t.Errorf("%s = %v, want [billing-proj]", name, got)
		}
	}
	for name, got := range map[string][]string{
		"gcsAuthHeaders": opt.gcsAuthHeaders,
		"kmsAuthHeaders": opt.kmsAuthHeaders,
		"crmAuthHeaders": opt.crmAuthHeaders,
	} {
		if !slices.Equal(got, []string{"Bearer optin-bearer-token"}) {
			t.Errorf("%s = %v, want [Bearer optin-bearer-token]", name, got)
		}
	}
}

type cliRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cliRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func cliJSONResponse(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func TestOptInCLIUniverseDomainRouting(t *testing.T) {
	for _, tc := range []struct {
		name      string
		envVal    string
		extraArgs []string
	}{
		{
			name:      "universe_domain_flag",
			envVal:    "",
			extraArgs: []string{"-universe-domain=example-universe.test"},
		},
		{
			name:   "universe_domain_env",
			envVal: "example-universe.test",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envVal)

			var (
				mu          sync.Mutex
				hostsByPath = map[string]string{}
				allHosts    []string
			)
			hc := &http.Client{
				Transport: cliRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					mu.Lock()
					allHosts = append(allHosts, r.URL.Host)
					hostsByPath[r.URL.Path] = r.URL.Host
					mu.Unlock()

					switch {
					case strings.Contains(r.URL.Path, "/storage/v1/b/"):
						return cliJSONResponse(http.StatusOK, map[string]any{
							"permissions": []string{"storage.objects.create", "storage.objects.get"},
						}), nil
					case strings.HasSuffix(r.URL.Path, "/serviceAccount"):
						return cliJSONResponse(http.StatusOK, map[string]any{"email": optInBQServiceAcct}), nil
					case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
						return cliJSONResponse(http.StatusOK, map[string]any{
							"bindings": []map[string]any{{
								"role":    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
								"members": []string{optInBQServiceMember},
							}},
						}), nil
					case strings.Contains(r.URL.Path, "/v1/projects/") && strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
						return cliJSONResponse(http.StatusOK, map[string]any{
							"permissions": []string{
								"bigquery.jobs.create",
								"bigquery.tables.create",
								"bigquery.tables.update",
								"bigquery.tables.createIndex",
								"bigquery.routines.create",
								"bigquery.routines.get",
								"bigquery.routines.update",
							},
						}), nil
					case strings.HasSuffix(r.URL.Path, "/datasets/"+testDataset):
						return cliJSONResponse(http.StatusOK, map[string]any{
							"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
						}), nil
					default:
						return cliJSONResponse(http.StatusNotFound, map[string]any{
							"error": map[string]any{"code": 404, "message": "not found"},
						}), nil
					}
				}),
			}

			oldBQ, oldStorage, oldKMS, oldCRM := bigQueryClientOptions, storageClientOptions, kmsClientOptions, resourceManagerClientOptions
			seam := func() []option.ClientOption {
				return []option.ClientOption{option.WithHTTPClient(hc), option.WithoutAuthentication()}
			}
			bigQueryClientOptions = seam
			storageClientOptions = seam
			kmsClientOptions = seam
			resourceManagerClientOptions = seam
			t.Cleanup(func() {
				bigQueryClientOptions, storageClientOptions, kmsClientOptions, resourceManagerClientOptions = oldBQ, oldStorage, oldKMS, oldCRM
			})

			args := []string{
				"-project=" + testProject,
				"-dataset=" + testDataset,
				"-checks=offload,cmek,auto-create",
				"-offload-bucket=my-bucket",
				"-kms-key=" + optInKMSKey1,
			}
			args = append(args, tc.extraArgs...)
			code, stdout, stderr := runCommand(t, args...)
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
			}
			for _, wantHost := range []string{
				"storage.example-universe.test",
				"bigquery.example-universe.test",
				"cloudkms.example-universe.test",
				"cloudresourcemanager.example-universe.test",
			} {
				if !slices.Contains(allHosts, wantHost) {
					t.Errorf("hosts = %v, missing sovereign host %q (by path: %v)", allHosts, wantHost, hostsByPath)
				}
			}
			if got := hostsByPath["/bigquery/v2/projects/"+testProject+"/serviceAccount"]; got != "bigquery.example-universe.test" {
				t.Errorf("serviceAccount host = %q, want bigquery.example-universe.test", got)
			}
			for _, h := range allHosts {
				if strings.HasSuffix(h, ".googleapis.com") {
					t.Errorf("leaked sovereign CLI request to googleapis.com host %q", h)
				}
			}
		})
	}
}

func TestOptInFlagsInHelp(t *testing.T) {
	var errOut strings.Builder
	if code := run(context.Background(), []string{"-h"}, io.Discard, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{
		"  -offload-bucket string\n",
		"  -kms-key string\n",
		"  -auto-create\n",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("usage does not contain %q:\n%s", want, errOut.String())
		}
	}
}

func TestOptInCMEKOnlyInheritedDefaultSkipsAutoCreateDataset(t *testing.T) {
	t.Run("inherited_default_key_skips_unset_auto_create_dataset", func(t *testing.T) {
		opt := startOptInFakes(t)
		config := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"kms_key_name: "+optInKMSKey1,
			"auto_create:",
			"  dataset: ${env:CREATE_DATASET_UNSET_ISSUE889}",
		))

		code, stdout, stderr := runCommand(t,
			"-config="+config,
			"-signals=logs",
			"-quarantine=false",
			"-checks=cmek",
			"-auto-create=false",
		)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if opt.kmsCalls != 1 || opt.bqSACalls != 1 || opt.crmCalls != 0 {
			t.Errorf("calls = kms:%d bqSA:%d crm:%d, want 1, 1, 0", opt.kmsCalls, opt.bqSACalls, opt.crmCalls)
		}
		if !strings.Contains(stdout, "PASS  cmek") || !strings.Contains(stdout, "CONFORMANT") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
	})

	t.Run("overridden_signal_still_requires_auto_create_dataset_resolution", func(t *testing.T) {
		startOptInFakes(t)
		config := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"kms_key_name: "+optInKMSKey1,
			"logs:",
			"  kms_key_name: "+optInKMSKey2,
			"auto_create:",
			"  dataset: ${env:CREATE_DATASET_UNSET_ISSUE889}",
		))

		code, stdout, stderr := runCommand(t,
			"-config="+config,
			"-signals=logs",
			"-quarantine=false",
			"-checks=cmek",
			"-auto-create=false",
		)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "CREATE_DATASET_UNSET_ISSUE889") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 mentioning CREATE_DATASET_UNSET_ISSUE889", code, stdout, stderr)
		}
	})

	t.Run("static_quarantine_inheriting_default_skips_auto_create_dataset_while_routed_reads_it", func(t *testing.T) {
		opt := startOptInFakes(t)
		staticCfg := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"kms_key_name: "+optInKMSKey1,
			"logs:",
			"  kms_key_name: "+optInKMSKey2,
			"quarantine:",
			"  enabled: true",
			"auto_create:",
			"  dataset: ${env:CREATE_DATASET_UNSET_ISSUE889}",
		))
		code, stdout, stderr := runCommand(t,
			"-config="+staticCfg,
			"-signals=logs",
			"-checks=cmek",
			"-auto-create=false",
		)
		if code != 0 || stderr != "" {
			t.Fatalf("static exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if opt.kmsCalls != 2 {
			t.Errorf("static kmsCalls = %d, want 2", opt.kmsCalls)
		}

		routedCfg := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"kms_key_name: "+optInKMSKey1,
			"logs:",
			"  kms_key_name: "+optInKMSKey2,
			"quarantine:",
			"  enabled: true",
			"auto_create:",
			"  dataset: ${env:CREATE_DATASET_UNSET_ISSUE889}",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: a",
			"      project: tenant-a",
			"      dataset: ds_a",
		))
		code, stdout, stderr = runCommand(t,
			"-config="+routedCfg,
			"-signals=logs",
			"-checks=cmek",
			"-auto-create=false",
		)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "CREATE_DATASET_UNSET_ISSUE889") {
			t.Fatalf("routed exit %d, stdout %q, stderr %q; want exit 2 mentioning CREATE_DATASET_UNSET_ISSUE889", code, stdout, stderr)
		}
	})
}

func TestRoutedCLIInterruptedJSONMarksNotConformant(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/"), "/")
			proj := parts[0]
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "bq-" + proj + "@bigquery-encryption.iam.gserviceaccount.com"})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bqSrv.Close)

	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bindings": []map[string]any{{
				"role":    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
				"members": []string{"serviceAccount:bq-tenant-a@bigquery-encryption.iam.gserviceaccount.com"},
			}},
		})
	}))
	t.Cleanup(kmsSrv.Close)

	var closeOnce sync.Once
	kmsClient := &http.Client{
		Transport: cliRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := kmsSrv.Client().Transport.RoundTrip(r)
			if err != nil {
				return nil, err
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				return nil, readErr
			}
			// Cancel after tenant A's response has been completely received so
			// tenant A records PASS and the run stops before tenant B starts.
			closeOnce.Do(cancel)
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return resp, nil
		}),
	}

	oldBQ, oldKMS := bigQueryClientOptions, kmsClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	kmsClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()}
	}
	t.Cleanup(func() {
		bigQueryClientOptions, kmsClientOptions = oldBQ, oldKMS
	})

	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: host-proj",
		"dataset: quarantine_ds",
		"kms_key_name: "+optInKMSKey1,
		"quarantine:",
		"  enabled: false",
		"routing:",
		"  from_resource_attribute: tenant.id",
		"  allowed_destinations:",
		"    - alias: a",
		"      project: tenant-a",
		"      dataset: ds_a",
		"    - alias: b",
		"      project: tenant-b",
		"      dataset: ds_b",
	))

	var out, errOut bytes.Buffer
	code := run(ctx, []string{"-config=" + config, "-signals=logs", "-checks=cmek", "-format=json"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%q stdout:\n%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(errOut.String(), "the run did not finish") {
		t.Errorf("stderr = %q, want 'the run did not finish'", errOut.String())
	}
	var wire struct {
		Conforms   bool `json:"conforms"`
		Incomplete bool `json:"incomplete"`
		Summary    struct {
			Pass int `json:"pass"`
			Fail int `json:"fail"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &wire); err != nil {
		t.Fatalf("json.Unmarshal: %v\n%s", err, out.String())
	}
	if wire.Conforms || !wire.Incomplete || wire.Summary.Pass != 1 || wire.Summary.Fail != 1 {
		t.Fatalf("JSON = %+v, want conforms=false incomplete=true pass=1 fail=1\n%s", wire, out.String())
	}
}
