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

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func TestConfigValidateRoutedDestinations(t *testing.T) {
	base := Config{
		Project: "host-proj",
		Dataset: "host_ds",
	}
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "invalid routed project",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: "BAD_PROJ", Dataset: "ds"}}
			},
			wantErr: "invalid BigQuery project ID",
		},
		{
			name: "invalid routed dataset",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: "tenant-a", Dataset: "bad.ds"}}
			},
			wantErr: "invalid BigQuery dataset ID",
		},
		{
			name: "within-destination signal table collision",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "shared", LogsTable: "SHARED",
				}}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "cross-destination different signal table collision",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{
					{Alias: "a", Project: "tenant-a", Dataset: "ds", TracesTable: "shared_tbl"},
					{Alias: "b", Project: "tenant-a", Dataset: "ds", LogsTable: "shared_tbl"},
				}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "quarantine collision in same dataset",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "host_ds", TracesTable: "otel_quarantine",
				}}
			},
			wantErr: "quarantine table",
		},
		{
			name: "within-destination dedup view collision when auto_create.tables enabled",
			mutate: func(c *Config) {
				c.AutoCreateTables = true
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "foo", LogsTable: "FOO_DEDUP",
				}}
			},
			wantErr: "auto-created dedup view",
		},
		{
			name: "cross-destination dedup view collision in same dataset",
			mutate: func(c *Config) {
				c.AutoCreateTables = true
				c.RoutedDestinations = []RoutingDestination{
					{Alias: "a", Project: "tenant-a", Dataset: "ds", LogsTable: "foo_dedup"},
					{Alias: "b", Project: "tenant-a", Dataset: "ds", TracesTable: "foo"},
				}
			},
			wantErr: "auto-created dedup view",
		},
		{
			name: "dedup view collision with quarantine table in same dataset",
			mutate: func(c *Config) {
				c.AutoCreateTables = true
				c.QuarantineTable = "foo_dedup"
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "host_ds", TracesTable: "foo",
				}}
			},
			wantErr: "quarantine table",
		},
		{
			name: "duplicate default signal table names rejected even in routed mode",
			mutate: func(c *Config) {
				c.TracesTable = "shared_tbl"
				c.LogsTable = "SHARED_TBL"
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "a_spans", LogsTable: "a_logs", MetricsTable: "a_metrics",
				}}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "default signal table colliding with quarantine table rejected in routed mode",
			mutate: func(c *Config) {
				c.TracesTable = "otel_quarantine"
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "a_spans", LogsTable: "a_logs", MetricsTable: "a_metrics",
				}}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "routed table differs only by case from default signal table in static dataset",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "host_ds", TracesTable: "OTEL_SPANS",
				}}
			},
			wantErr: "differs only by case from default traces destination",
		},
		{
			name: "routed dataset differs only by case from static dataset with default signal table",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "HOST_DS",
				}}
			},
			wantErr: "differs only by case from default traces destination",
		},
		{
			name: "routed table collides with default signal dedup view in static dataset",
			mutate: func(c *Config) {
				c.AutoCreateTables = true
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "host_ds", TracesTable: "otel_logs_dedup",
				}}
			},
			wantErr: "default logs auto-created dedup view",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	t.Run("dedup name without auto_create.tables allowed when only schema checked", func(t *testing.T) {
		cfg := base
		cfg.Checks = []Category{CategorySchema}
		cfg.RoutedDestinations = []RoutingDestination{{
			Project: "tenant-a", Dataset: "ds", TracesTable: "foo", LogsTable: "foo_dedup",
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error = %v", err)
		}
	})

	t.Run("routed destination matching default signal destination with identical casing is allowed", func(t *testing.T) {
		cfg := base
		cfg.RoutedDestinations = []RoutingDestination{{
			Project: "host-proj", Dataset: "host_ds", TracesTable: DefaultTracesTable, LogsTable: DefaultLogsTable, MetricsTable: DefaultMetricsTable,
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error = %v", err)
		}
	})

	t.Run("routed case-differing dataset with distinct signal tables is allowed", func(t *testing.T) {
		cfg := base
		cfg.RoutedDestinations = []RoutingDestination{{
			Project: "host-proj", Dataset: "HOST_DS", TracesTable: "a_spans", LogsTable: "a_logs", MetricsTable: "a_metrics",
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error = %v", err)
		}
	})
}

func TestRunRoutedMultiProjectAndAutoCreateCache(t *testing.T) {
	write := bqfake.NewServer(t)

	type dsKey struct{ project, dataset string }
	datasets := map[dsKey]map[string]*bigqueryapi.Table{
		{project: "host-proj", dataset: "quarantine_ds"}: {},
		{project: "tenant-a-proj", dataset: "tenant_a1"}: {},
		{project: "tenant-a-proj", dataset: "tenant_a2"}: {},
		{project: "tenant-b-proj", dataset: "tenant_b"}:  {},
	}
	seedTable := func(project, dataset, id string, ts *storagepb.TableSchema, quarantine bool) {
		t.Helper()
		if err := write.SeedTable(project, dataset, id, ts); err != nil {
			t.Fatal(err)
		}
		tbl, ok := write.Table(project, dataset, id)
		if !ok {
			t.Fatalf("missing bqfake table %s.%s.%s", project, dataset, id)
		}
		md, _, err := schema.DestinationMetadata(ts, project, dataset, id)
		if quarantine {
			md, err = schema.QuarantineDestinationMetadata()
		}
		if err != nil {
			t.Fatal(err)
		}
		if md.TimePartitioning != nil {
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
				Type: string(md.TimePartitioning.Type), Field: md.TimePartitioning.Field,
			}
		}
		if md.Clustering != nil {
			tbl.Clustering = &bigqueryapi.Clustering{Fields: md.Clustering.Fields}
		}
		tbl.Labels = md.Labels
		datasets[dsKey{project, dataset}][id] = tbl
	}
	seedView := func(project, dataset, id string) {
		datasets[dsKey{project, dataset}][id] = &bigqueryapi.Table{
			Type: "VIEW",
			View: &bigqueryapi.ViewDefinition{Query: "SELECT 1"},
		}
	}

	// Static dataset holds ONLY quarantine table (no static signal tables).
	seedTable("host-proj", "quarantine_ds", "otel_quarantine", schema.QuarantineTableSchema(), true)
	// tenant_a1 has traces table + dedup view (NO companion views!).
	seedTable("tenant-a-proj", "tenant_a1", "a1_spans", schema.SpansTableSchema(), false)
	seedView("tenant-a-proj", "tenant_a1", "a1_spans_dedup")
	// tenant_a2 shares project tenant-a-proj and has traces table + dedup view.
	seedTable("tenant-a-proj", "tenant_a2", "otel_spans", schema.SpansTableSchema(), false)
	seedView("tenant-a-proj", "tenant_a2", "otel_spans_dedup")
	// tenant_b lives in a second project tenant-b-proj.
	seedTable("tenant-b-proj", "tenant_b", "otel_spans", schema.SpansTableSchema(), false)
	seedView("tenant-b-proj", "tenant_b", "otel_spans_dedup")

	var (
		mu       sync.Mutex
		jobsRuns = map[string]int{}
		crmCalls = map[string]int{}
	)

	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
		parts := strings.Split(path, "/")
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		project := parts[0]
		if parts[1] == "jobs" && r.Method == http.MethodPost {
			var job bigqueryapi.Job
			_ = json.NewDecoder(r.Body).Decode(&job)
			job.Status = &bigqueryapi.JobStatus{State: "DONE"}
			mu.Lock()
			jobsRuns[project]++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(&job)
			return
		}
		if parts[1] == "datasets" && len(parts) >= 3 {
			dataset := parts[2]
			objs, ok := datasets[dsKey{project, dataset}]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
				return
			}
			if len(parts) == 3 && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: project, DatasetId: dataset},
					Location:         "US",
				})
				return
			}
			if len(parts) == 5 && parts[3] == "tables" {
				rawTbl := parts[4]
				if strings.HasSuffix(rawTbl, ":testIamPermissions") && r.Method == http.MethodPost {
					var req bigqueryapi.TestIamPermissionsRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: req.Permissions})
					return
				}
				tbl, exists := objs[rawTbl]
				if !exists {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tbl)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bqSrv.Close)

	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		project := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), ":testIamPermissions")
		var req struct {
			Permissions []string `json:"permissions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		crmCalls[project]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": req.Permissions})
	}))
	t.Cleanup(crmSrv.Close)

	cfg := Config{
		Project:            "host-proj",
		Dataset:            "quarantine_ds",
		Signals:            []Signal{SignalTraces},
		AutoCreate:         true,
		ClientOptions:      []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
		WriteClientOptions: write.WriteClientOptions(),
		ResourceManagerClientOptions: []option.ClientOption{
			option.WithEndpoint(crmSrv.URL),
			option.WithoutAuthentication(),
		},
		RoutedDestinations: []RoutingDestination{
			{Alias: "a1", Project: "tenant-a-proj", Dataset: "tenant_a1", TracesTable: "a1_spans"},
			{Alias: "a1-dup", Project: "tenant-a-proj", Dataset: "tenant_a1", TracesTable: "a1_spans"},
			{Alias: "a2", Project: "tenant-a-proj", Dataset: "tenant_a2"},
			{Alias: "b", Project: "tenant-b-proj", Dataset: "tenant_b"},
		},
	}

	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !report.Conforms {
		var b strings.Builder
		_ = report.WriteText(&b)
		t.Fatalf("expected CONFORMANT report, got:\n%s", b.String())
	}
	// Duplicate alias a1-dup must be deduplicated; unique routed datasets = 3.
	if len(report.RoutedDestinations) != 3 {
		t.Errorf("RoutedDestinations = %v, want 3 unique destinations", report.RoutedDestinations)
	}
	// Check that no companion views (e.g. v_gen_ai_spans) were required on routed destinations.
	for _, c := range report.Checks {
		if c.Category == CategoryViews && !strings.HasSuffix(c.Name, "_dedup") {
			t.Errorf("unexpected non-dedup view check in routed mode: %+v", c)
		}
		if c.Resource == "host-proj.quarantine_ds.otel_spans" {
			t.Errorf("unexpected static signal table check in routed mode: %+v", c)
		}
	}
	// Verify jobs.create was probed once per routed project (not once per dataset and not on quarantine-only host-proj).
	mu.Lock()
	defer mu.Unlock()
	if jobsRuns["host-proj"] != 0 {
		t.Errorf("jobsRuns[host-proj] = %d, want 0 (quarantine-only static dataset has no views)", jobsRuns["host-proj"])
	}
	// tenant-a-proj: 1 jobs.create probe + 2 dedup view dry runs = 3.
	if jobsRuns["tenant-a-proj"] != 3 {
		t.Errorf("jobsRuns[tenant-a-proj] = %d, want 3 (1 probe + 2 dedup views)", jobsRuns["tenant-a-proj"])
	}
	// tenant-b-proj: 1 jobs.create probe + 1 dedup view dry run = 2.
	if jobsRuns["tenant-b-proj"] != 2 {
		t.Errorf("jobsRuns[tenant-b-proj] = %d, want 2 (1 probe + 1 dedup view)", jobsRuns["tenant-b-proj"])
	}
	// CRM should be called once per unique project (tenant-a-proj once across 2 datasets, tenant-b-proj once, host-proj once).
	for _, p := range []string{"tenant-a-proj", "tenant-b-proj", "host-proj"} {
		if crmCalls[p] != 1 {
			t.Errorf("crmCalls[%s] = %d, want 1", p, crmCalls[p])
		}
	}
}

func TestRunRoutedAutoCreateQuarantineOnlyAndCRMCache(t *testing.T) {
	t.Run("quarantine_only_least_privilege_and_table_iam_and_no_routines_in_routed", func(t *testing.T) {
		type dsKey struct{ project, dataset string }
		datasets := map[dsKey]map[string]*bigqueryapi.Table{
			{project: "host-proj", dataset: "quarantine_ds"}: {
				"otel_quarantine": {TableReference: &bigqueryapi.TableReference{ProjectId: "host-proj", DatasetId: "quarantine_ds", TableId: "otel_quarantine"}},
			},
			{project: "tenant-proj", dataset: "tenant_ds"}: {
				"otel_spans": {TableReference: &bigqueryapi.TableReference{ProjectId: "tenant-proj", DatasetId: "tenant_ds", TableId: "otel_spans"}},
			},
		}

		var (
			mu                      sync.Mutex
			quarantineTableIAMCalls int
			quarantineTableIAMPerms []string
			crmRequested            = map[string][]string{}
		)

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
			parts := strings.Split(path, "/")
			if len(parts) < 3 || parts[1] != "datasets" {
				http.NotFound(w, r)
				return
			}
			project, dataset := parts[0], parts[2]
			objs, ok := datasets[dsKey{project, dataset}]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
				return
			}
			if len(parts) == 3 && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: project, DatasetId: dataset},
					Location:         "US",
				})
				return
			}
			if len(parts) == 5 && parts[3] == "tables" {
				rawTbl := parts[4]
				if strings.HasSuffix(rawTbl, ":testIamPermissions") && r.Method == http.MethodPost {
					tblID := strings.TrimSuffix(rawTbl, ":testIamPermissions")
					var req bigqueryapi.TestIamPermissionsRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					if project == "host-proj" && dataset == "quarantine_ds" && tblID == "otel_quarantine" {
						mu.Lock()
						quarantineTableIAMCalls++
						quarantineTableIAMPerms = append([]string(nil), req.Permissions...)
						mu.Unlock()
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: req.Permissions})
					return
				}
				tbl, exists := objs[rawTbl]
				if !exists {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tbl)
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		// Least-privilege host-proj has ONLY tables.create + tables.update (no jobs.create, no tables.createIndex).
		crmGrantedByProject := map[string][]string{
			"host-proj":   {permTablesCreate, permTablesUpdate},
			"tenant-proj": {permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
		}
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			project := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), ":testIamPermissions")
			var req struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			crmRequested[project] = append([]string(nil), req.Permissions...)
			mu.Unlock()
			var granted []string
			for _, p := range req.Permissions {
				if slices.Contains(crmGrantedByProject[project], p) {
					granted = append(granted, p)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": granted})
		}))
		t.Cleanup(crmSrv.Close)

		// Case 1: explicit auto_create: {tables: true, search_indexes: true} permissions from -config.
		cfg := Config{
			Project: "host-proj",
			Dataset: "quarantine_ds",
			Signals: []Signal{SignalTraces},
			Checks:  []Category{CategoryAutoCreate},
			AutoCreatePermissions: []string{
				permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate,
			},
			ClientOptions: []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "t", Project: "tenant-proj", Dataset: "tenant_ds"},
			},
		}
		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run (config perms): %v", err)
		}
		if !report.Conforms || report.Summary.Warn != 0 || report.Summary.Fail != 0 {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected CONFORMANT with 0 warnings/failures, got:\n%s", b.String())
		}
		mu.Lock()
		gotCalls := quarantineTableIAMCalls
		gotPerms := slices.Clone(quarantineTableIAMPerms)
		hostReq := slices.Clone(crmRequested["host-proj"])
		mu.Unlock()
		if gotCalls != 1 || !slices.Equal(gotPerms, []string{permTablesUpdate}) {
			t.Errorf("quarantine table IAM calls = %d perms=%v, want 1 [%s]", gotCalls, gotPerms, permTablesUpdate)
		}
		if slices.Contains(hostReq, permJobsCreate) || slices.Contains(hostReq, permTablesCreateIndex) {
			t.Errorf("host-proj CRM requested signal-only perms: %v", hostReq)
		}

		// Case 2: generic -auto-create (empty AutoCreatePermissions) must omit routines.* on routed signals
		// and omit jobs.create/tables.createIndex on quarantine-only host-proj.
		mu.Lock()
		crmRequested = map[string][]string{}
		mu.Unlock()
		cfg.AutoCreatePermissions = nil
		cfg.AutoCreate = true
		report2, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run (generic auto-create): %v", err)
		}
		if !report2.Conforms || report2.Summary.Warn != 0 || report2.Summary.Fail != 0 {
			var b strings.Builder
			_ = report2.WriteText(&b)
			t.Fatalf("expected CONFORMANT for generic auto-create, got:\n%s", b.String())
		}
		mu.Lock()
		tenantReq := slices.Clone(crmRequested["tenant-proj"])
		hostReq2 := slices.Clone(crmRequested["host-proj"])
		mu.Unlock()
		for _, forbidden := range []string{permRoutinesCreate, permRoutinesGet, permRoutinesUpdate} {
			if slices.Contains(tenantReq, forbidden) {
				t.Errorf("routed tenant-proj CRM unexpectedly requested %s: %v", forbidden, tenantReq)
			}
		}
		if slices.Contains(hostReq2, permJobsCreate) || slices.Contains(hostReq2, permTablesCreateIndex) {
			t.Errorf("quarantine-only host-proj CRM unexpectedly requested signal perms: %v", hostReq2)
		}
	})

	t.Run("same_project_existing_then_missing_dataset_fails_missing_datasets_create", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
			parts := strings.Split(path, "/")
			if len(parts) >= 3 && parts[0] == "tenant-proj" && parts[1] == "datasets" &&
				(parts[2] == "existing_ds" || parts[2] == "existing_ds_2") {
				ds := parts[2]
				if len(parts) == 3 {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
						DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "tenant-proj", DatasetId: ds},
						Location:         "US",
					})
					return
				}
				if len(parts) == 5 && parts[3] == "tables" && strings.HasSuffix(parts[4], ":testIamPermissions") {
					var req bigqueryapi.TestIamPermissionsRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: req.Permissions})
					return
				}
				if len(parts) == 5 && parts[3] == "tables" && parts[4] == "otel_spans" {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&bigqueryapi.Table{
						TableReference: &bigqueryapi.TableReference{ProjectId: "tenant-proj", DatasetId: ds, TableId: "otel_spans"},
					})
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		}))
		t.Cleanup(bqSrv.Close)

		var (
			mu          sync.Mutex
			crmCallCnt  int
			crmReqPerms []string
		)
		// Grant everything EXCEPT bigquery.datasets.create.
		crmGranted := []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex}
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			crmCallCnt++
			crmReqPerms = append([]string(nil), req.Permissions...)
			mu.Unlock()
			var granted []string
			for _, p := range req.Permissions {
				if slices.Contains(crmGranted, p) {
					granted = append(granted, p)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": granted})
		}))
		t.Cleanup(crmSrv.Close)

		cfg := Config{
			Project:        "host-proj",
			Dataset:        "host_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategoryAutoCreate},
			AutoCreate:     true,
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "existing", Project: "tenant-proj", Dataset: "existing_ds"},
				{Alias: "existing2", Project: "tenant-proj", Dataset: "existing_ds_2"},
				{Alias: "missing", Project: "tenant-proj", Dataset: "missing_ds"},
			},
		}
		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if report.Conforms {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected NOT CONFORMANT when missing bigquery.datasets.create on second 404 dataset, got:\n%s", b.String())
		}
		mu.Lock()
		gotCalls := crmCallCnt
		gotReq := slices.Clone(crmReqPerms)
		mu.Unlock()
		if gotCalls != 1 {
			t.Errorf("crmCallCnt = %d, want 1 (cached per project)", gotCalls)
		}
		if !slices.Contains(gotReq, permDatasetsCreate) {
			t.Errorf("CRM request %v did not include %s up front", gotReq, permDatasetsCreate)
		}
		foundMissingDSCreate := false
		jobsCreateEmitCount := 0
		for _, c := range report.Checks {
			if c.Category == CategoryAutoCreate && c.Name == "project auto-create permissions" && c.Resource == "tenant-proj" {
				if c.Status == StatusFail && strings.Contains(c.Detail, permDatasetsCreate) {
					foundMissingDSCreate = true
				}
				if strings.Contains(c.Detail, permJobsCreate) {
					jobsCreateEmitCount++
				}
			}
		}
		if !foundMissingDSCreate {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected FAIL check for missing %s on tenant-proj, got:\n%s", permDatasetsCreate, b.String())
		}
		if jobsCreateEmitCount != 1 {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("project auto-create permissions emitted %s %d times for tenant-proj, want 1:\n%s", permJobsCreate, jobsCreateEmitCount, b.String())
		}
	})
}

func TestRunRoutedScopedCMEK(t *testing.T) {
	const (
		keySignal     = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/sig-key"
		keyQuarantine = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/quar-key"
	)

	saByProject := map[string]string{
		"host-proj":   "bq-111@bigquery-encryption.iam.gserviceaccount.com",
		"tenant-proj": "bq-222@bigquery-encryption.iam.gserviceaccount.com",
	}
	var (
		mu       sync.Mutex
		saCalls  = map[string]int{}
		kmsCalls = map[string]int{}
	)
	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
		parts := strings.Split(path, "/")
		if len(parts) == 2 && parts[1] == "serviceAccount" {
			project := parts[0]
			mu.Lock()
			saCalls[project]++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"email": saByProject[project]})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bqSrv.Close)

	// Least-privilege KMS IAM: host-proj SA only holds role on keyQuarantine;
	// tenant-proj SA only holds role on keySignal.
	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyPath := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/"), ":getIamPolicy")
		mu.Lock()
		kmsCalls[keyPath]++
		mu.Unlock()
		var member string
		switch keyPath {
		case keyQuarantine:
			member = "serviceAccount:" + saByProject["host-proj"]
		case keySignal:
			member = "serviceAccount:" + saByProject["tenant-proj"]
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bindings": []map[string]any{{
				"role":    roleKMSEncrypterDecrypter,
				"members": []string{member},
			}},
		})
	}))
	t.Cleanup(kmsSrv.Close)

	cfg := Config{
		Project:           "host-proj",
		Dataset:           "quarantine_ds",
		Signals:           []Signal{SignalTraces},
		Checks:            []Category{CategoryCMEK},
		KMSKeys:           []string{keySignal, keyQuarantine},
		SignalKMSKeys:     []string{keySignal},
		QuarantineKMSKeys: []string{keyQuarantine},
		ClientOptions:     []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
		KMSClientOptions:  []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()},
		RoutedDestinations: []RoutingDestination{
			{Alias: "t", Project: "tenant-proj", Dataset: "tenant_ds"},
		},
	}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !report.Conforms || report.Summary.Warn != 0 || report.Summary.Fail != 0 || report.Summary.Pass != 2 {
		var b strings.Builder
		_ = report.WriteText(&b)
		t.Fatalf("expected 2 PASS and 0 WARN/FAIL for role-scoped CMEK, got:\n%s", b.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if saCalls["host-proj"] != 1 || saCalls["tenant-proj"] != 1 {
		t.Errorf("saCalls = %v, want 1 each", saCalls)
	}
	if kmsCalls[keySignal] != 1 || kmsCalls[keyQuarantine] != 1 {
		t.Errorf("kmsCalls = %v, want 1 each (no cross-project probing)", kmsCalls)
	}
}

func TestRunRoutedCaseSensitiveDatasets(t *testing.T) {
	makeTable := func(project, dataset, id string, ts *storagepb.TableSchema, quarantine bool) *bigqueryapi.Table {
		t.Helper()
		write := bqfake.NewServer(t)
		if err := write.SeedTable(project, dataset, id, ts); err != nil {
			t.Fatal(err)
		}
		tbl, ok := write.Table(project, dataset, id)
		if !ok {
			t.Fatalf("missing bqfake table %s.%s.%s", project, dataset, id)
		}
		md, _, err := schema.DestinationMetadata(ts, project, dataset, id)
		if quarantine {
			md, err = schema.QuarantineDestinationMetadata()
		}
		if err != nil {
			t.Fatal(err)
		}
		if md.TimePartitioning != nil {
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
				Type: string(md.TimePartitioning.Type), Field: md.TimePartitioning.Field,
			}
		}
		if md.Clustering != nil {
			tbl.Clustering = &bigqueryapi.Clustering{Fields: md.Clustering.Fields}
		}
		tbl.Labels = md.Labels
		return tbl
	}

	t.Run("distinct_case_differing_routed_datasets_probed_separately", func(t *testing.T) {
		type dsKey struct{ project, dataset string }
		datasets := map[dsKey]map[string]*bigqueryapi.Table{
			{project: "tenant-proj", dataset: "Tenant_DS"}: {
				"a_spans": makeTable("tenant-proj", "Tenant_DS", "a_spans", schema.SpansTableSchema(), false),
			},
			{project: "tenant-proj", dataset: "tenant_ds"}: {
				"b_spans": makeTable("tenant-proj", "tenant_ds", "b_spans", schema.SpansTableSchema(), false),
			},
		}
		var (
			mu      sync.Mutex
			dsGets  = map[string]int{}
			tblGets = map[string]int{}
		)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
			parts := strings.Split(path, "/")
			if len(parts) < 3 || parts[1] != "datasets" {
				http.NotFound(w, r)
				return
			}
			project, dataset := parts[0], parts[2]
			objs, ok := datasets[dsKey{project, dataset}]
			if len(parts) == 3 && r.Method == http.MethodGet {
				mu.Lock()
				dsGets[dataset]++
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: project, DatasetId: dataset},
					Location:         "US",
				})
				return
			}
			if len(parts) == 5 && parts[3] == "tables" && r.Method == http.MethodGet {
				tblID := parts[4]
				mu.Lock()
				tblGets[dataset+"."+tblID]++
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				tbl, exists := objs[tblID]
				if !exists {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tbl)
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		cfg := Config{
			Project:        "host-proj",
			Dataset:        "host_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "upper", Project: "tenant-proj", Dataset: "Tenant_DS", TracesTable: "a_spans"},
				{Alias: "lower", Project: "tenant-proj", Dataset: "tenant_ds", TracesTable: "b_spans"},
			},
		}
		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !report.Conforms || report.Summary.Fail != 0 || report.Summary.Pass != 4 {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected 4 PASS and 0 FAIL across both case-distinct datasets, got:\n%s", b.String())
		}
		mu.Lock()
		defer mu.Unlock()
		if dsGets["Tenant_DS"] != 1 || dsGets["tenant_ds"] != 1 {
			t.Errorf("dsGets = %v, want Tenant_DS=1 and tenant_ds=1", dsGets)
		}
		if tblGets["Tenant_DS.a_spans"] != 1 || tblGets["tenant_ds.b_spans"] != 1 {
			t.Errorf("tblGets = %v, want Tenant_DS.a_spans=1 and tenant_ds.b_spans=1", tblGets)
		}
		if tblGets["Tenant_DS.b_spans"] != 0 || tblGets["tenant_ds.a_spans"] != 0 {
			t.Errorf("tblGets folded tables across case-distinct datasets: %v", tblGets)
		}
	})

	t.Run("static_quarantine_dataset_case_distinct_from_routed_signal_dataset", func(t *testing.T) {
		const (
			keySignal     = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/sig-key"
			keyQuarantine = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/quar-key"
		)
		type dsKey struct{ project, dataset string }
		datasets := map[dsKey]map[string]*bigqueryapi.Table{
			{project: "host-proj", dataset: "Telemetry"}: {
				"otel_quarantine": makeTable("host-proj", "Telemetry", "otel_quarantine", schema.QuarantineTableSchema(), true),
			},
			{project: "host-proj", dataset: "telemetry"}: {
				"a_spans": makeTable("host-proj", "telemetry", "a_spans", schema.SpansTableSchema(), false),
			},
		}
		var (
			mu      sync.Mutex
			dsGets  = map[string]int{}
			tblGets = map[string]int{}
		)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
			parts := strings.Split(path, "/")
			if len(parts) < 3 || parts[1] != "datasets" {
				http.NotFound(w, r)
				return
			}
			project, dataset := parts[0], parts[2]
			objs, ok := datasets[dsKey{project, dataset}]
			if len(parts) == 3 && r.Method == http.MethodGet {
				mu.Lock()
				dsGets[dataset]++
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: project, DatasetId: dataset},
					Location:         "US",
				})
				return
			}
			if len(parts) == 5 && parts[3] == "tables" && r.Method == http.MethodGet {
				tblID := parts[4]
				mu.Lock()
				tblGets[dataset+"."+tblID]++
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				tbl, exists := objs[tblID]
				if !exists {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tbl)
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		cfg := Config{
			Project:           "host-proj",
			Dataset:           "Telemetry",
			Signals:           []Signal{SignalTraces},
			Checks:            []Category{CategorySchema},
			KMSKeys:           []string{keySignal, keyQuarantine},
			SignalKMSKeys:     []string{keySignal},
			QuarantineKMSKeys: []string{keyQuarantine},
			ClientOptions:     []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "lower", Project: "host-proj", Dataset: "telemetry", TracesTable: "a_spans"},
			},
		}
		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !report.Conforms || report.Summary.Fail != 0 || report.Summary.Pass != 4 {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected 4 PASS and 0 FAIL for Telemetry quarantine + telemetry routed signal, got:\n%s", b.String())
		}
		mu.Lock()
		gotDS := map[string]int{"Telemetry": dsGets["Telemetry"], "telemetry": dsGets["telemetry"]}
		gotTbl := map[string]int{
			"Telemetry.otel_quarantine": tblGets["Telemetry.otel_quarantine"],
			"telemetry.otel_quarantine": tblGets["telemetry.otel_quarantine"],
			"telemetry.a_spans":         tblGets["telemetry.a_spans"],
		}
		mu.Unlock()
		if gotDS["Telemetry"] != 1 || gotDS["telemetry"] != 1 {
			t.Errorf("dsGets = %v, want Telemetry=1 and telemetry=1", gotDS)
		}
		if gotTbl["Telemetry.otel_quarantine"] != 1 || gotTbl["telemetry.otel_quarantine"] != 0 || gotTbl["telemetry.a_spans"] != 1 {
			t.Errorf("tblGets = %v, want Telemetry.otel_quarantine=1, telemetry.otel_quarantine=0, telemetry.a_spans=1", gotTbl)
		}

		// Verify targetKMSKeys attaches QuarantineKMSKeys only to exact cfg.Dataset ("Telemetry"), not "telemetry".
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		targets, _ := buildRoutedTargets(cfg)
		if len(targets) != 2 {
			t.Fatalf("len(targets) = %d, want 2 (telemetry and Telemetry)", len(targets))
		}
		gotKeysByDS := map[string][]string{}
		for _, target := range targets {
			gotKeysByDS[target.dataset] = targetKMSKeys(target, cfg, true)
		}
		if !slices.Equal(gotKeysByDS["telemetry"], []string{keySignal}) {
			t.Errorf("targetKMSKeys(telemetry) = %v, want [%s] (must not include QuarantineKMSKeys)", gotKeysByDS["telemetry"], keySignal)
		}
		if !slices.Equal(gotKeysByDS["Telemetry"], []string{keyQuarantine}) {
			t.Errorf("targetKMSKeys(Telemetry) = %v, want [%s]", gotKeysByDS["Telemetry"], keyQuarantine)
		}
	})
}

func TestRunRoutedAutoCreateMultipleTablesSameDataset(t *testing.T) {
	makeLogsTable := func(project, dataset, id string) *bigqueryapi.Table {
		t.Helper()
		write := bqfake.NewServer(t)
		if err := write.SeedTable(project, dataset, id, schema.LogsTableSchema()); err != nil {
			t.Fatal(err)
		}
		tbl, ok := write.Table(project, dataset, id)
		if !ok {
			t.Fatalf("missing bqfake table %s.%s.%s", project, dataset, id)
		}
		md, _, err := schema.DestinationMetadata(schema.LogsTableSchema(), project, dataset, id)
		if err != nil {
			t.Fatal(err)
		}
		if md.TimePartitioning != nil {
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
				Type: string(md.TimePartitioning.Type), Field: md.TimePartitioning.Field,
			}
		}
		if md.Clustering != nil {
			tbl.Clustering = &bigqueryapi.Clustering{Fields: md.Clustering.Fields}
		}
		tbl.Labels = md.Labels
		return tbl
	}

	tables := map[string]*bigqueryapi.Table{
		"logs_a": makeLogsTable("tenant-proj", "shared_ds", "logs_a"),
		"logs_b": makeLogsTable("tenant-proj", "shared_ds", "logs_b"),
	}
	// logs_a has both update + createIndex; logs_b is missing createIndex.
	grantedByTable := map[string][]string{
		"logs_a": {permTablesUpdate, permTablesCreateIndex},
		"logs_b": {permTablesUpdate},
	}

	var (
		mu             sync.Mutex
		probedTableIAM = map[string]int{}
	)
	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
		parts := strings.Split(path, "/")
		if len(parts) < 3 || parts[0] != "tenant-proj" || parts[1] != "datasets" || parts[2] != "shared_ds" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			return
		}
		if len(parts) == 3 && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
				DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "tenant-proj", DatasetId: "shared_ds"},
				Location:         "US",
			})
			return
		}
		if len(parts) == 5 && parts[3] == "tables" {
			rawTbl := parts[4]
			if strings.HasSuffix(rawTbl, ":testIamPermissions") && r.Method == http.MethodPost {
				tblID := strings.TrimSuffix(rawTbl, ":testIamPermissions")
				var req bigqueryapi.TestIamPermissionsRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				mu.Lock()
				probedTableIAM[tblID]++
				mu.Unlock()
				var granted []string
				for _, p := range req.Permissions {
					if slices.Contains(grantedByTable[tblID], p) {
						granted = append(granted, p)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: granted})
				return
			}
			tbl, ok := tables[rawTbl]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(tbl)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bqSrv.Close)

	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Permissions []string `json:"permissions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": req.Permissions})
	}))
	t.Cleanup(crmSrv.Close)

	for _, tc := range []struct {
		name   string
		checks []Category
	}{
		{name: "auto_create_only", checks: []Category{CategoryAutoCreate}},
		{name: "schema_and_auto_create", checks: []Category{CategorySchema, CategoryAutoCreate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			probedTableIAM = map[string]int{}
			mu.Unlock()

			cfg := Config{
				Project:        "host-proj",
				Dataset:        "host_ds",
				SkipQuarantine: true,
				Signals:        []Signal{SignalLogs},
				Checks:         tc.checks,
				AutoCreatePermissions: []string{
					permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate,
				},
				ClientOptions: []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
				ResourceManagerClientOptions: []option.ClientOption{
					option.WithEndpoint(crmSrv.URL),
					option.WithoutAuthentication(),
				},
				RoutedDestinations: []RoutingDestination{
					{Alias: "a", Project: "tenant-proj", Dataset: "shared_ds", LogsTable: "logs_a"},
					{Alias: "b", Project: "tenant-proj", Dataset: "shared_ds", LogsTable: "logs_b"},
				},
			}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if report.Conforms {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("expected NOT CONFORMANT when second routed table logs_b lacks %s, got:\n%s", permTablesCreateIndex, b.String())
			}
			mu.Lock()
			gotA, gotB := probedTableIAM["logs_a"], probedTableIAM["logs_b"]
			mu.Unlock()
			if gotA != 1 || gotB != 1 {
				t.Errorf("probedTableIAM = {logs_a:%d, logs_b:%d}, want 1 each", gotA, gotB)
			}
			var passA, failB bool
			for _, c := range report.Checks {
				if c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions" {
					if c.Resource == "tenant-proj.shared_ds.logs_a" && c.Status == StatusPass {
						passA = true
					}
					if c.Resource == "tenant-proj.shared_ds.logs_b" && c.Status == StatusFail && strings.Contains(c.Detail, permTablesCreateIndex) {
						failB = true
					}
				}
			}
			if !passA || !failB {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("expected PASS on logs_a and FAIL missing %s on logs_b, got:\n%s", permTablesCreateIndex, b.String())
			}
		})
	}
}
