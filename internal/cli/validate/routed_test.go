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
			name: "numeric routed project number rejected",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: "123456789012", Dataset: "ds"}}
			},
			wantErr: "invalid BigQuery project ID",
		},
		{
			name: "short routed project ID rejected",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: "short", Dataset: "ds"}}
			},
			wantErr: "invalid BigQuery project ID",
		},
		{
			name: "dot-prefixed routed domain project rejected",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: ".example.com:tenant-a", Dataset: "ds"}}
			},
			wantErr: "invalid BigQuery project ID",
		},
		{
			name: "dash-prefixed routed domain project rejected",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: "-example.com:tenant-a", Dataset: "ds"}}
			},
			wantErr: "invalid BigQuery project ID",
		},
		{
			name: "oversize 129-char routed domain project rejected",
			mutate: func(c *Config) {
				c.RoutedDestinations = []RoutingDestination{{Project: strings.Repeat("a", 116) + ".com:tenant-a", Dataset: "ds"}}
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
		{
			name: "same-destination traces vs logs collision rejected under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "shared_tbl", LogsTable: "SHARED_TBL",
				}}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "same-destination traces vs metrics collision rejected under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "shared_tbl", MetricsTable: "SHARED_TBL",
				}}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "cross-destination traces vs logs collision rejected under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.RoutedDestinations = []RoutingDestination{
					{Alias: "a", Project: "tenant-a", Dataset: "ds", TracesTable: "shared_tbl"},
					{Alias: "b", Project: "tenant-a", Dataset: "ds", LogsTable: "shared_tbl"},
				}
			},
			wantErr: "must differ case-insensitively",
		},
		{
			name: "routed traces table colliding with quarantine table rejected under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "host_ds", TracesTable: "otel_quarantine",
				}}
			},
			wantErr: "quarantine table",
		},
		{
			name: "routed traces dedup view colliding with logs table rejected under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.AutoCreateTables = true
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "foo", LogsTable: "foo_dedup",
				}}
			},
			wantErr: "auto-created dedup view",
		},
		{
			name: "routed logs table colliding with default traces dedup view rejected under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.AutoCreateTables = true
				c.RoutedDestinations = []RoutingDestination{{
					Project: "host-proj", Dataset: "host_ds", TracesTable: "custom_spans", LogsTable: "otel_spans_dedup",
				}}
			},
			wantErr: "default traces auto-created dedup view",
		},
		{
			name: "duplicate default traces and metrics tables rejected in routed mode under logs-only signals",
			mutate: func(c *Config) {
				c.Signals = []Signal{SignalLogs}
				c.TracesTable = "dup_default"
				c.MetricsTable = "DUP_DEFAULT"
				c.RoutedDestinations = []RoutingDestination{{
					Project: "tenant-a", Dataset: "ds", TracesTable: "a_spans", LogsTable: "a_logs", MetricsTable: "a_metrics",
				}}
			},
			wantErr: "must differ case-insensitively",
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

	t.Run("dedup name allowed when auto_create.dataset is enabled without auto_create.tables", func(t *testing.T) {
		cfg := base
		cfg.AutoCreate = true
		cfg.AutoCreateTables = false
		cfg.Checks = []Category{CategoryAutoCreate}
		cfg.AutoCreatePermissions = []string{permDatasetsCreate, permTablesCreate, permTablesUpdate}
		cfg.RoutedDestinations = []RoutingDestination{{
			Project: "tenant-a", Dataset: "ds", TracesTable: "foo", LogsTable: "foo_dedup",
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error when auto_create.tables is false = %v", err)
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
	makeTable := func(t *testing.T, project, dataset, id string, ts *storagepb.TableSchema, quarantine bool) *bigqueryapi.Table {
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
				"a_spans": makeTable(t, "tenant-proj", "Tenant_DS", "a_spans", schema.SpansTableSchema(), false),
			},
			{project: "tenant-proj", dataset: "tenant_ds"}: {
				"b_spans": makeTable(t, "tenant-proj", "tenant_ds", "b_spans", schema.SpansTableSchema(), false),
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
				{Alias: "upper", Project: "tenant-proj", Dataset: "Tenant_DS", TracesTable: "a_spans", LogsTable: "a_logs", MetricsTable: "a_metrics"},
				{Alias: "lower", Project: "tenant-proj", Dataset: "tenant_ds", TracesTable: "b_spans", LogsTable: "b_logs", MetricsTable: "b_metrics"},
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
				"otel_quarantine": makeTable(t, "host-proj", "Telemetry", "otel_quarantine", schema.QuarantineTableSchema(), true),
			},
			{project: "host-proj", dataset: "telemetry"}: {
				"a_spans": makeTable(t, "host-proj", "telemetry", "a_spans", schema.SpansTableSchema(), false),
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
				{Alias: "lower", Project: "host-proj", Dataset: "telemetry", TracesTable: "a_spans", LogsTable: "a_logs", MetricsTable: "a_metrics"},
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
		targets, _, err := buildRoutedTargets(cfg)
		if err != nil {
			t.Fatalf("buildRoutedTargets: %v", err)
		}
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

func TestRoutedProjectIDBoundaryAndNoPanic(t *testing.T) {
	validProjects := []struct {
		name    string
		project string
	}{
		{"domain_scoped", "example.com:tenant-a"},
		{"max_128_domain", strings.Repeat("a", 115) + ".com:tenant-a"},
	}
	for _, tc := range validProjects {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if len(tc.project) > maxProjectIDLength {
				t.Fatalf("test setup error: len(%q) = %d > %d", tc.project, len(tc.project), maxProjectIDLength)
			}
			cfg := Config{
				Project:            "host-proj",
				Dataset:            "host_ds",
				RoutedDestinations: []RoutingDestination{{Project: tc.project, Dataset: "tenant_ds"}},
			}
			if err := cfg.normalize(); err != nil {
				t.Fatalf("normalize(%q) = %v, want nil", tc.project, err)
			}
			targets, labels, err := buildRoutedTargets(cfg)
			if err != nil {
				t.Fatalf("buildRoutedTargets(%q) = %v, want nil", tc.project, err)
			}
			if len(targets) == 0 || len(labels) != 1 {
				t.Fatalf("buildRoutedTargets(%q) = (%d targets, %v labels), want >=1 target and 1 label", tc.project, len(targets), labels)
			}
		})
	}

	invalidProjects := []struct {
		name    string
		project string
	}{
		{"dot_prefixed_domain", ".example.com:tenant-a"},
		{"dash_prefixed_domain", "-example.com:tenant-a"},
		{"over_128_domain", strings.Repeat("a", 116) + ".com:tenant-a"},
	}
	for _, tc := range invalidProjects {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			cfg := Config{
				Project:            "host-proj",
				Dataset:            "host_ds",
				RoutedDestinations: []RoutingDestination{{Project: tc.project, Dataset: "tenant_ds"}},
				ClientOptions:      []option.ClientOption{option.WithoutAuthentication()},
			}
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "invalid BigQuery project ID") {
				t.Errorf("Validate(%q) = %v, want invalid BigQuery project ID", tc.project, err)
			}
			r, err := Run(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), "invalid BigQuery project ID") || r != nil {
				t.Errorf("Run(%q) = (%v, %v), want nil report and invalid BigQuery project ID", tc.project, r, err)
			}
		})
	}

	for _, sig := range allSignals {
		t.Run("buildRoutedTargets_returns_error_without_panic/"+string(sig), func(t *testing.T) {
			cfg := Config{
				Project:            "host-proj",
				Dataset:            "host_ds",
				Signals:            []Signal{sig},
				SkipQuarantine:     true,
				RoutedDestinations: []RoutingDestination{{Project: ".example.com:tenant-a", Dataset: "tenant_ds"}},
			}
			targets, labels, err := buildRoutedTargets(cfg)
			if err == nil || !strings.Contains(err.Error(), "invalid BigQuery project identifier") {
				t.Fatalf("buildRoutedTargets(%s) = (%v, %v, %v), want invalid BigQuery project identifier error", sig, targets, labels, err)
			}
		})
	}
}

func TestRunRoutedAutoCreateMultipleTablesSameDataset(t *testing.T) {
	makeLogsTable := func(t *testing.T, project, dataset, id string) *bigqueryapi.Table {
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
		"logs_a": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_a"),
		"logs_b": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_b"),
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

	t.Run("three_tables_missing_update_on_third_fails", func(t *testing.T) {
		threeTables := map[string]*bigqueryapi.Table{
			"logs_a": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_a"),
			"logs_b": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_b"),
			"logs_c": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_c"),
		}
		threeGranted := map[string][]string{
			"logs_a": {permTablesUpdate},
			"logs_b": {permTablesUpdate},
			"logs_c": nil,
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
			parts := strings.Split(path, "/")
			if len(parts) == 3 && parts[0] == "tenant-proj" && parts[1] == "datasets" && parts[2] == "shared_ds" && r.Method == http.MethodGet {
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
					var granted []string
					for _, p := range req.Permissions {
						if slices.Contains(threeGranted[tblID], p) {
							granted = append(granted, p)
						}
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: granted})
					return
				}
				tbl, ok := threeTables[rawTbl]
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
		t.Cleanup(srv.Close)

		report, err := Run(context.Background(), Config{
			Project:        "host-proj",
			Dataset:        "host_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryAutoCreate},
			AutoCreatePermissions: []string{
				permTablesCreate, permTablesUpdate,
			},
			ClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-proj", Dataset: "shared_ds", LogsTable: "logs_a"},
				{Alias: "b", Project: "tenant-proj", Dataset: "shared_ds", LogsTable: "logs_b"},
				{Alias: "c", Project: "tenant-proj", Dataset: "shared_ds", LogsTable: "logs_c"},
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if report.Conforms {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected NOT CONFORMANT when third table lacks %s, got:\n%s", permTablesUpdate, b.String())
		}
		var passA, passB, failC bool
		for _, c := range report.Checks {
			if c.Category != CategoryAutoCreate || c.Name != "table auto-create permissions" {
				continue
			}
			switch {
			case c.Resource == "tenant-proj.shared_ds.logs_a" && c.Status == StatusPass:
				passA = true
			case c.Resource == "tenant-proj.shared_ds.logs_b" && c.Status == StatusPass:
				passB = true
			case c.Resource == "tenant-proj.shared_ds.logs_c" && c.Status == StatusFail && strings.Contains(c.Detail, permTablesUpdate):
				failC = true
			}
		}
		if !passA || !passB || !failC {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected PASS on logs_a/logs_b and FAIL missing %s on logs_c, got:\n%s", permTablesUpdate, b.String())
		}
	})

	t.Run("shared_quarantine_dataset_checks_update_only_on_quarantine", func(t *testing.T) {
		makeQuarTable := func(t *testing.T, project, dataset, id string) *bigqueryapi.Table {
			t.Helper()
			write := bqfake.NewServer(t)
			if err := write.SeedTable(project, dataset, id, schema.QuarantineTableSchema()); err != nil {
				t.Fatal(err)
			}
			tbl, ok := write.Table(project, dataset, id)
			if !ok {
				t.Fatalf("missing bqfake table %s.%s.%s", project, dataset, id)
			}
			md, err := schema.QuarantineDestinationMetadata()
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

		for _, tc := range []struct {
			name            string
			includeSignal   bool
			quarantinePerms []string
			wantConforms    bool
			wantQuarStatus  Status
			wantFallback    bool
		}{
			{
				name:            "signal_and_quarantine_pass_without_createIndex_on_quarantine",
				includeSignal:   true,
				quarantinePerms: []string{permTablesUpdate},
				wantConforms:    true,
				wantQuarStatus:  StatusPass,
			},
			{
				name:            "quarantine_missing_update_fails_in_shared_dataset",
				includeSignal:   true,
				quarantinePerms: nil,
				wantConforms:    false,
				wantQuarStatus:  StatusFail,
			},
			{
				name:            "quarantine_exists_while_signal_table_absent_still_checks_signal_fallback",
				includeSignal:   false,
				quarantinePerms: []string{permTablesUpdate},
				wantConforms:    true,
				wantQuarStatus:  StatusPass,
				wantFallback:    true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				objs := map[string]*bigqueryapi.Table{
					"otel_quarantine": makeQuarTable(t, "host-proj", "shared_ds", "otel_quarantine"),
				}
				if tc.includeSignal {
					objs["logs_a"] = makeLogsTable(t, "host-proj", "shared_ds", "logs_a")
				}
				var (
					reqMu            sync.Mutex
					requestedByTable = map[string][]string{}
				)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
					parts := strings.Split(path, "/")
					if len(parts) == 3 && parts[0] == "host-proj" && parts[1] == "datasets" && parts[2] == "shared_ds" && r.Method == http.MethodGet {
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
							DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "host-proj", DatasetId: "shared_ds"},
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
							reqMu.Lock()
							requestedByTable[tblID] = slices.Clone(req.Permissions)
							reqMu.Unlock()
							allowed := []string{permTablesUpdate, permTablesCreateIndex}
							if tblID == "otel_quarantine" {
								allowed = tc.quarantinePerms
							}
							var granted []string
							for _, p := range req.Permissions {
								if slices.Contains(allowed, p) {
									granted = append(granted, p)
								}
							}
							w.Header().Set("Content-Type", "application/json")
							_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: granted})
							return
						}
						tbl, ok := objs[rawTbl]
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
				t.Cleanup(srv.Close)

				// CRM grants jobs.create only so dataset-scoped fallback emits WARN.
				jobsOnlyCRM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{permJobsCreate}})
				}))
				t.Cleanup(jobsOnlyCRM.Close)

				report, err := Run(context.Background(), Config{
					Project:        "host-proj",
					Dataset:        "shared_ds",
					SkipQuarantine: false,
					Signals:        []Signal{SignalLogs},
					Checks:         []Category{CategoryAutoCreate},
					AutoCreatePermissions: []string{
						permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate,
					},
					ClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
					ResourceManagerClientOptions: []option.ClientOption{
						option.WithEndpoint(jobsOnlyCRM.URL),
						option.WithoutAuthentication(),
					},
					RoutedDestinations: []RoutingDestination{
						{Alias: "a", Project: "host-proj", Dataset: "shared_ds", LogsTable: "logs_a"},
					},
				})
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				if report.Conforms != tc.wantConforms {
					var b strings.Builder
					_ = report.WriteText(&b)
					t.Fatalf("Conforms = %v, want %v:\n%s", report.Conforms, tc.wantConforms, b.String())
				}
				reqMu.Lock()
				quarReq := slices.Clone(requestedByTable["otel_quarantine"])
				reqMu.Unlock()
				if !slices.Equal(quarReq, []string{permTablesUpdate}) {
					t.Errorf("otel_quarantine TestPermissions requested %v, want [%s] (no createIndex)", quarReq, permTablesUpdate)
				}
				var sawQuar, sawFallback bool
				for _, c := range report.Checks {
					if c.Category != CategoryAutoCreate || c.Name != "table auto-create permissions" {
						continue
					}
					if c.Resource == "host-proj.shared_ds.otel_quarantine" && c.Status == tc.wantQuarStatus {
						sawQuar = true
					}
					if c.Resource == "host-proj.shared_ds" && c.Status == StatusWarn && strings.Contains(c.Detail, "before a signal table exists") {
						sawFallback = true
					}
				}
				if !sawQuar {
					var b strings.Builder
					_ = report.WriteText(&b)
					t.Fatalf("missing expected %s check for host-proj.shared_ds.otel_quarantine:\n%s", tc.wantQuarStatus, b.String())
				}
				if sawFallback != tc.wantFallback {
					var b strings.Builder
					_ = report.WriteText(&b)
					t.Fatalf("sawFallback = %v, want %v:\n%s", sawFallback, tc.wantFallback, b.String())
				}
			})
		}
	})
}

func TestRunRoutedAutoCreateTableMetadataErrors(t *testing.T) {
	makeLogsTable := func(t *testing.T, project, dataset, id string) *bigqueryapi.Table {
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

	type tableBehavior struct {
		metaStatus int
		iamStatus  int
		iamPerms   []string
	}
	cases := []struct {
		name                  string
		checks                []Category
		datasetStatus         int
		tables                map[string]tableBehavior
		crmPerms              []string
		wantConforms          bool
		wantProbed            map[string]int
		wantTableStatuses     map[string]Status
		wantDetailSubstr      map[string]string
		wantDatasetFailSubstr string
		wantFallbackWarn      bool
		wantFallbackPass      bool
	}{
		{
			name:          "second_table_403_metadata_missing_createIndex_fails_auto_create_only",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate}},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_b": permTablesCreateIndex},
		},
		{
			name:          "second_table_403_metadata_with_full_iam_passes_auto_create_only",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      true,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusPass},
		},
		{
			name:          "second_table_403_metadata_then_404_iam_treated_as_absent",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusNotFound},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      true,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass},
		},
		{
			name:          "second_table_501_metadata_fails_closed_without_iam_probe",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusNotImplemented},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 0},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_b": "could not inspect table for auto-create permissions"},
		},
		{
			name:          "second_table_401_metadata_fails_closed_with_auth_detail",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusUnauthorized},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 0},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_b": "credentials were rejected"},
		},
		{
			name:          "all_tables_403_metadata_and_403_iam_fails_without_absent_warn",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusForbidden, iamStatus: http.StatusForbidden},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusForbidden},
			},
			crmPerms:          []string{permJobsCreate},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusFail, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_a": "permission denied testing table permissions"},
		},
		{
			name:          "all_tables_501_metadata_fails_without_absent_warn",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusNotImplemented},
				"logs_b": {metaStatus: http.StatusNotImplemented},
			},
			crmPerms:          []string{permJobsCreate},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 0, "logs_b": 0},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusFail, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_a": "could not inspect table for auto-create permissions"},
		},
		{
			name:          "all_tables_403_metadata_then_404_iam_falls_back_to_crm_pass",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusForbidden, iamStatus: http.StatusNotFound},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusNotFound},
			},
			crmPerms:         []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:     true,
			wantProbed:       map[string]int{"logs_a": 1, "logs_b": 1},
			wantFallbackPass: true,
		},
		{
			name:          "all_tables_403_metadata_then_404_iam_falls_back_to_crm_warn",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusForbidden, iamStatus: http.StatusNotFound},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusNotFound},
			},
			crmPerms:         []string{permJobsCreate},
			wantConforms:     true,
			wantProbed:       map[string]int{"logs_a": 1, "logs_b": 1},
			wantFallbackWarn: true,
		},
		{
			name:          "cached_schema_and_auto_create_dataset_403_still_probes_tables",
			checks:        []Category{CategorySchema, CategoryAutoCreate},
			datasetStatus: http.StatusForbidden,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate}},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_b": permTablesCreateIndex},
		},
		{
			name:          "cached_schema_and_auto_create_second_table_400_fails_closed",
			checks:        []Category{CategorySchema, CategoryAutoCreate},
			datasetStatus: http.StatusOK,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusBadRequest},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 0},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_b": "could not inspect table for auto-create permissions"},
		},
		{
			name:          "direct_auto_create_dataset_403_still_probes_tables",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusForbidden,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate}},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      false,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusFail},
			wantDetailSubstr:  map[string]string{"tenant-proj.shared_ds.logs_b": permTablesCreateIndex},
		},
		{
			name:          "direct_auto_create_dataset_403_all_tables_pass",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusForbidden,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusOK, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
				"logs_b": {metaStatus: http.StatusForbidden, iamStatus: http.StatusOK, iamPerms: []string{permTablesUpdate, permTablesCreateIndex}},
			},
			crmPerms:          []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:      true,
			wantProbed:        map[string]int{"logs_a": 1, "logs_b": 1},
			wantTableStatuses: map[string]Status{"tenant-proj.shared_ds.logs_a": StatusPass, "tenant-proj.shared_ds.logs_b": StatusPass},
		},
		{
			name:          "direct_auto_create_dataset_401_fails_closed_even_when_tables_404",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusUnauthorized,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusNotFound},
				"logs_b": {metaStatus: http.StatusNotFound},
			},
			crmPerms:              []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:          false,
			wantProbed:            map[string]int{"logs_a": 0, "logs_b": 0},
			wantDatasetFailSubstr: "credentials were rejected",
			wantFallbackPass:      true,
		},
		{
			name:          "direct_auto_create_dataset_501_fails_closed_and_probes_tables",
			checks:        []Category{CategoryAutoCreate},
			datasetStatus: http.StatusNotImplemented,
			tables: map[string]tableBehavior{
				"logs_a": {metaStatus: http.StatusNotImplemented},
				"logs_b": {metaStatus: http.StatusNotFound},
			},
			crmPerms:              []string{permJobsCreate, permTablesCreate, permTablesUpdate, permTablesCreateIndex},
			wantConforms:          false,
			wantProbed:            map[string]int{"logs_a": 0, "logs_b": 0},
			wantTableStatuses:     map[string]Status{"tenant-proj.shared_ds.logs_a": StatusFail},
			wantDetailSubstr:      map[string]string{"tenant-proj.shared_ds.logs_a": "could not inspect table for auto-create permissions"},
			wantDatasetFailSubstr: "could not inspect dataset for auto-create permissions",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seeded := map[string]*bigqueryapi.Table{
				"logs_a": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_a"),
				"logs_b": makeLogsTable(t, "tenant-proj", "shared_ds", "logs_b"),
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
					if tc.datasetStatus != http.StatusOK {
						w.WriteHeader(tc.datasetStatus)
						_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": tc.datasetStatus, "message": http.StatusText(tc.datasetStatus)}})
						return
					}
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
						beh := tc.tables[tblID]
						w.Header().Set("Content-Type", "application/json")
						if beh.iamStatus != http.StatusOK {
							w.WriteHeader(beh.iamStatus)
							_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": beh.iamStatus, "message": http.StatusText(beh.iamStatus)}})
							return
						}
						var granted []string
						for _, p := range req.Permissions {
							if slices.Contains(beh.iamPerms, p) {
								granted = append(granted, p)
							}
						}
						_ = json.NewEncoder(w).Encode(&bigqueryapi.TestIamPermissionsResponse{Permissions: granted})
						return
					}
					beh, ok := tc.tables[rawTbl]
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
						return
					}
					w.Header().Set("Content-Type", "application/json")
					if beh.metaStatus != http.StatusOK {
						w.WriteHeader(beh.metaStatus)
						_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": beh.metaStatus, "message": http.StatusText(beh.metaStatus)}})
						return
					}
					_ = json.NewEncoder(w).Encode(seeded[rawTbl])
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
				var granted []string
				for _, p := range req.Permissions {
					if slices.Contains(tc.crmPerms, p) {
						granted = append(granted, p)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"permissions": granted})
			}))
			t.Cleanup(crmSrv.Close)

			report, err := Run(context.Background(), Config{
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
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if report.Conforms != tc.wantConforms {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("Conforms = %v, want %v:\n%s", report.Conforms, tc.wantConforms, b.String())
			}
			mu.Lock()
			for tblID, wantCalls := range tc.wantProbed {
				if probedTableIAM[tblID] != wantCalls {
					t.Errorf("probedTableIAM[%q] = %d, want %d", tblID, probedTableIAM[tblID], wantCalls)
				}
			}
			mu.Unlock()

			gotTableChecks := map[string]Check{}
			var sawFallbackWarn, sawFallbackPass bool
			for _, c := range report.Checks {
				if c.Category != CategoryAutoCreate || c.Name != "table auto-create permissions" {
					continue
				}
				if c.Resource == "tenant-proj.shared_ds" {
					if c.Status == StatusWarn && strings.Contains(c.Detail, "before a signal table exists") {
						sawFallbackWarn = true
					}
					if c.Status == StatusPass {
						sawFallbackPass = true
					}
					continue
				}
				gotTableChecks[c.Resource] = c
			}
			if len(gotTableChecks) != len(tc.wantTableStatuses) {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("got %d per-table checks (%v), want %d:\n%s", len(gotTableChecks), gotTableChecks, len(tc.wantTableStatuses), b.String())
			}
			for res, wantStatus := range tc.wantTableStatuses {
				c, ok := gotTableChecks[res]
				if !ok || c.Status != wantStatus {
					var b strings.Builder
					_ = report.WriteText(&b)
					t.Fatalf("table check %s = %+v, want status %s:\n%s", res, c, wantStatus, b.String())
				}
			}
			for res, wantSub := range tc.wantDetailSubstr {
				c := gotTableChecks[res]
				if !strings.Contains(c.Detail, wantSub) {
					t.Errorf("table check %s detail = %q, want substring %q", res, c.Detail, wantSub)
				}
			}
			if sawFallbackWarn != tc.wantFallbackWarn {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("sawFallbackWarn = %v, want %v:\n%s", sawFallbackWarn, tc.wantFallbackWarn, b.String())
			}
			if sawFallbackPass != tc.wantFallbackPass {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("sawFallbackPass = %v, want %v:\n%s", sawFallbackPass, tc.wantFallbackPass, b.String())
			}
			if tc.wantDatasetFailSubstr != "" {
				var sawDatasetFail bool
				for _, c := range report.Checks {
					if c.Category == CategoryAutoCreate && c.Name == "dataset auto-create metadata" &&
						c.Resource == "tenant-proj.shared_ds" && c.Status == StatusFail &&
						strings.Contains(c.Detail, tc.wantDatasetFailSubstr) {
						sawDatasetFail = true
					}
				}
				if !sawDatasetFail {
					var b strings.Builder
					_ = report.WriteText(&b)
					t.Fatalf("expected FAIL dataset auto-create metadata containing %q, got:\n%s", tc.wantDatasetFailSubstr, b.String())
				}
			}
		})
	}

	t.Run("non_routed_all_tables_403_then_404_iam_requests_table_perms_in_crm", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/datasets/shared_ds"):
				_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
					DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "tenant-proj", DatasetId: "shared_ds"},
					Location:         "US",
				})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			default:
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 403, "message": "forbidden"}})
			}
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

		report, err := Run(context.Background(), Config{
			Project:        "tenant-proj",
			Dataset:        "shared_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryAutoCreate},
			AutoCreatePermissions: []string{
				permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate,
			},
			ClientOptions: []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		var sawFallbackPass bool
		for _, c := range report.Checks {
			if c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions" &&
				c.Resource == "tenant-proj.shared_ds" && c.Status == StatusPass {
				sawFallbackPass = true
			}
		}
		if !sawFallbackPass {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected non-routed CRM fallback PASS when all 403 tables return 404 on TestPermissions, got:\n%s", b.String())
		}
	})

	t.Run("direct_auto_create_bq_client_error_fails_closed", func(t *testing.T) {
		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Permissions []string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": req.Permissions})
		}))
		t.Cleanup(crmSrv.Close)

		report, err := Run(context.Background(), Config{
			Project:        "tenant-proj",
			Dataset:        "shared_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryAutoCreate},
			AutoCreatePermissions: []string{
				permTablesCreate, permTablesUpdate, permTablesCreateIndex, permJobsCreate,
			},
			ClientOptions: []option.ClientOption{option.WithUniverseDomain("bad host")},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
				option.WithUniverseDomain("googleapis.com"),
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if report.Conforms {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected NOT CONFORMANT when BigQuery client creation fails on direct auto-create, got:\n%s", b.String())
		}
		var sawClientFail bool
		for _, c := range report.Checks {
			if c.Category == CategoryAutoCreate && c.Status == StatusFail &&
				c.Resource == "tenant-proj.shared_ds" &&
				strings.Contains(c.Detail, "could not create BigQuery client") {
				sawClientFail = true
				if !strings.Contains(c.Remediation, "-bigquery-endpoint") || strings.Contains(c.Remediation, "-rest-endpoint") {
					t.Errorf("unexpected Remediation = %q, want -bigquery-endpoint and no -rest-endpoint", c.Remediation)
				}
			}
		}
		if !sawClientFail {
			var b strings.Builder
			_ = report.WriteText(&b)
			t.Fatalf("expected StatusFail for BigQuery client creation error, got:\n%s", b.String())
		}
	})
}

func TestRunRoutedCMEKFromConfigExcludesOverriddenDefaultKey(t *testing.T) {
	const (
		keyHost   = "projects/host-proj/locations/us/keyRings/r/cryptoKeys/host-default"
		keyTenant = "projects/tenant-proj/locations/us/keyRings/r/cryptoKeys/tenant-sig"
	)
	saByProject := map[string]string{
		"host-proj":   "bq-111111@bigquery-encryption.iam.gserviceaccount.com",
		"tenant-proj": "bq-222222@bigquery-encryption.iam.gserviceaccount.com",
	}

	cases := []struct {
		name              string
		autoCreateDataset string
		wantWarns         int
		wantHostKeyCalls  int
	}{
		{
			name:              "auto_create.dataset false skips host default key on tenant project",
			autoCreateDataset: "false",
			wantWarns:         0,
			wantHostKeyCalls:  1,
		},
		{
			name:              "auto_create.dataset true checks host default key on tenant project",
			autoCreateDataset: "true",
			wantWarns:         1,
			wantHostKeyCalls:  2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := exporterSettings(t, nil, exporterBlock(
				"project: host-proj",
				"dataset: quarantine_ds",
				"kms_key_name: "+keyHost,
				"auto_create::dataset: "+tc.autoCreateDataset,
				"traces::kms_key_name: "+keyTenant,
				"logs::kms_key_name: "+keyTenant,
				"metrics::kms_key_name: "+keyTenant,
				"quarantine::enabled: true",
			))
			sigKeys, qKeys, err := s.ScopedKMSKeys(allSignals, true)
			if err != nil {
				t.Fatalf("ScopedKMSKeys: %v", err)
			}
			allKeys, err := s.KMSKeys(allSignals, true)
			if err != nil {
				t.Fatalf("KMSKeys: %v", err)
			}

			var mu sync.Mutex
			kmsCalls := map[string]int{}
			bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
					parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/"), "/")
					proj := parts[0]
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"email": saByProject[proj]})
					return
				}
				http.NotFound(w, r)
			}))
			t.Cleanup(bqSrv.Close)

			kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				keyPath := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/"), ":getIamPolicy")
				mu.Lock()
				kmsCalls[keyPath]++
				mu.Unlock()
				var member string
				switch keyPath {
				case keyHost:
					member = "serviceAccount:" + saByProject["host-proj"]
				case keyTenant:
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

			report, err := Run(context.Background(), Config{
				Project:           "host-proj",
				Dataset:           "quarantine_ds",
				Signals:           allSignals,
				Checks:            []Category{CategoryCMEK},
				KMSKeys:           allKeys,
				SignalKMSKeys:     sigKeys,
				QuarantineKMSKeys: qKeys,
				ClientOptions:     []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
				KMSClientOptions:  []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()},
				RoutedDestinations: []RoutingDestination{
					{Alias: "t", Project: "tenant-proj", Dataset: "tenant_ds"},
				},
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !report.Conforms || report.Summary.Fail != 0 || report.Summary.Pass != 2 || report.Summary.Warn != tc.wantWarns {
				var b strings.Builder
				_ = report.WriteText(&b)
				t.Fatalf("summary = (conforms=%v pass=%d warn=%d fail=%d), want (true, 2, %d, 0):\n%s",
					report.Conforms, report.Summary.Pass, report.Summary.Warn, report.Summary.Fail, tc.wantWarns, b.String())
			}
			mu.Lock()
			defer mu.Unlock()
			if kmsCalls[keyHost] != tc.wantHostKeyCalls {
				t.Errorf("kmsCalls[keyHost] = %d, want %d (all=%v)", kmsCalls[keyHost], tc.wantHostKeyCalls, kmsCalls)
			}
			if kmsCalls[keyTenant] != 1 {
				t.Errorf("kmsCalls[keyTenant] = %d, want 1 (all=%v)", kmsCalls[keyTenant], kmsCalls)
			}
		})
	}
}

type cancelAfterCloseBody struct {
	io.ReadCloser
	once   sync.Once
	cancel func()
}

func (b *cancelAfterCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.cancel)
	return err
}

type cancelAfterCloseTransport struct {
	base   http.RoundTripper
	should func(*http.Request) bool
	cancel func()
}

func (t *cancelAfterCloseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if t.should(r) {
		resp.Body = &cancelAfterCloseBody{ReadCloser: resp.Body, cancel: t.cancel}
	}
	return resp, nil
}

func (t *cancelAfterCloseTransport) CloseIdleConnections() {
	if ci, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

func TestRunRoutedInterruptedMarksReportIncomplete(t *testing.T) {
	const keyShared = "projects/shared-proj/locations/us/keyRings/r/cryptoKeys/k"

	decodeJSONReport := func(t *testing.T, r *Report) (conforms, incomplete bool, failCount int) {
		t.Helper()
		var buf bytes.Buffer
		if err := r.WriteJSON(&buf); err != nil {
			t.Fatalf("WriteJSON: %v", err)
		}
		var wire struct {
			Conforms   bool    `json:"conforms"`
			Incomplete bool    `json:"incomplete"`
			Summary    Summary `json:"summary"`
		}
		if err := json.Unmarshal(buf.Bytes(), &wire); err != nil {
			t.Fatalf("json.Unmarshal: %v\n%s", err, buf.String())
		}
		return wire.Conforms, wire.Incomplete, wire.Summary.Fail
	}

	t.Run("canceled_before_first_destination", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		report, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryCMEK},
			KMSKeys:        []string{keyShared},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if report == nil {
			t.Fatalf("Run() returned nil report")
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount == 0 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d), want (false, true, >=1); checks=%+v",
				conforms, incomplete, failCount, report.Checks)
		}
		if report.Conforms || report.Summary.Fail == 0 {
			t.Fatalf("Report = (Conforms=%v Fail=%d), want (false, >=1)", report.Conforms, report.Summary.Fail)
		}
	})

	t.Run("canceled_between_destinations_after_first_passes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var (
			mu          sync.Mutex
			saProjects  []string
			kmsRequests int
		)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
				parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/"), "/")
				proj := parts[0]
				mu.Lock()
				saProjects = append(saProjects, proj)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"email": "bq-" + proj + "@bigquery-encryption.iam.gserviceaccount.com"})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			kmsRequests++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{{
					"role":    roleKMSEncrypterDecrypter,
					"members": []string{"serviceAccount:bq-tenant-a@bigquery-encryption.iam.gserviceaccount.com"},
				}},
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

		report, err := Run(ctx, Config{
			Project:          "host-proj",
			Dataset:          "quarantine_ds",
			SkipQuarantine:   true,
			Signals:          []Signal{SignalLogs},
			Checks:           []Category{CategoryCMEK},
			KMSKeys:          []string{keyShared},
			ClientOptions:    []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if report == nil {
			t.Fatalf("Run() returned nil report")
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount != 1 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				conforms, incomplete, failCount, report.Checks)
		}
		if report.Summary.Pass != 1 {
			t.Errorf("Summary.Pass = %d, want 1 (tenant-a passed before cancel)", report.Summary.Pass)
		}
		var foundIncomplete bool
		for _, c := range report.Checks {
			if c.Name == "validation incomplete" && c.Status == StatusFail && strings.Contains(c.Detail, "tenant-b.ds_b") {
				foundIncomplete = true
			}
		}
		if !foundIncomplete {
			t.Errorf("missing failed validation incomplete check naming tenant-b.ds_b: %+v", report.Checks)
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(saProjects, []string{"tenant-a"}) {
			t.Errorf("saProjects = %v, want only [tenant-a]", saProjects)
		}
	})

	t.Run("canceled_before_offload_after_targets_pass", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var gcsCalls int
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"email": "bq-tenant-a@bigquery-encryption.iam.gserviceaccount.com"})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{{
					"role":    roleKMSEncrypterDecrypter,
					"members": []string{"serviceAccount:bq-tenant-a@bigquery-encryption.iam.gserviceaccount.com"},
				}},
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

		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{"storage.objects.create", "storage.objects.get"}})
		}))
		t.Cleanup(gcsSrv.Close)

		report, err := Run(ctx, Config{
			Project:              "host-proj",
			Dataset:              "quarantine_ds",
			SkipQuarantine:       true,
			Signals:              []Signal{SignalLogs},
			Checks:               []Category{CategoryCMEK, CategoryOffload},
			KMSKeys:              []string{keyShared},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions:     []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls != 0 {
			t.Errorf("gcsCalls = %d, want 0 after cancel", gcsCalls)
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount != 1 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				conforms, incomplete, failCount, report.Checks)
		}
		var foundOffloadIncomplete bool
		for _, c := range report.Checks {
			if c.Category == CategoryOffload && c.Name == "validation incomplete" && c.Status == StatusFail && c.Resource == "my-offload-bucket" {
				foundOffloadIncomplete = true
			}
		}
		if !foundOffloadIncomplete {
			t.Errorf("missing offload validation incomplete check: %+v", report.Checks)
		}
	})

	t.Run("canceled_mid_destination_during_table_metadata", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var tableMetaCalls int
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/otel_spans":
				tableMetaCalls++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a", "tableId": "otel_spans"},
					"type":           "TABLE",
				})
			default:
				tableMetaCalls++
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/otel_spans"
				},
				cancel: cancel,
			},
		}

		report, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces, SignalLogs},
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if tableMetaCalls != 1 {
			t.Errorf("tableMetaCalls = %d, want 1 (must stop fetching remaining tables after cancel)", tableMetaCalls)
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount == 0 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d), want (false, true, >=1); checks=%+v",
				conforms, incomplete, failCount, report.Checks)
		}
		var sawDetail bool
		for _, c := range report.Checks {
			if c.Name == "validation incomplete" && c.Status == StatusFail &&
				strings.Contains(c.Detail, "during tenant-a.ds_a") &&
				strings.Contains(c.Detail, "unchecked destinations: tenant-b.ds_b") {
				sawDetail = true
			}
		}
		if !sawDetail {
			t.Errorf("missing expected during/unchecked detail in validation incomplete check: %+v", report.Checks)
		}
	})

	t.Run("canceled_during_final_table_metadata_marks_interrupted_target", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/otel_spans" {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		report, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount != 1 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				conforms, incomplete, failCount, report.Checks)
		}
		var sawDetail bool
		for _, c := range report.Checks {
			if c.Status == StatusFail && c.Name != "validation incomplete" {
				t.Errorf("unexpected spurious fail check: %+v", c)
			}
			if c.Name == "validation incomplete" &&
				strings.Contains(c.Detail, "during tenant-a.ds_a") &&
				strings.Contains(c.Detail, "unchecked destinations: tenant-b.ds_b") {
				sawDetail = true
			}
		}
		if !sawDetail {
			t.Errorf("missing expected during/unchecked detail: %+v", report.Checks)
		}
	})

	t.Run("canceled_during_single_routed_target_cmek_service_account_attributes_target", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var kmsCalls int
		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/projects/tenant-a/serviceAccount") {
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

		report, err := Run(ctx, Config{
			Project:          "host-proj",
			Dataset:          "quarantine_ds",
			SkipQuarantine:   true,
			Signals:          []Signal{SignalLogs},
			Checks:           []Category{CategoryCMEK},
			KMSKeys:          []string{testKMSKey1, testKMSKey2},
			ClientOptions:    []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if kmsCalls != 0 {
			t.Errorf("kmsCalls = %d, want 0 after /serviceAccount cancel", kmsCalls)
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount != 1 || len(report.Checks) != 1 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d len=%d), want (false, true, 1, 1); checks=%+v",
				conforms, incomplete, failCount, len(report.Checks), report.Checks)
		}
		chk := report.Checks[0]
		if chk.Name != "validation incomplete" || chk.Resource != "tenant-a.ds_a" || !strings.Contains(chk.Detail, "during tenant-a.ds_a") {
			t.Errorf("check = %+v, want validation incomplete attributed to tenant-a.ds_a", chk)
		}
	})

	t.Run("canceled_during_jobs_create_probe_does_not_cache_or_skip_views", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var viewCalls int
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/otel_logs":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a", "tableId": "otel_logs"},
					"type":           "TABLE",
				})
			default:
				viewCalls++
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/bigquery/v2/projects/tenant-a/jobs" {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		report, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryViews},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-a", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if viewCalls != 0 {
			t.Errorf("viewCalls = %d, want 0 after jobs.create cancel", viewCalls)
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount != 1 || report.Summary.Skip != 0 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d skip=%d), want (false, true, 1, 0); checks=%+v",
				conforms, incomplete, failCount, report.Summary.Skip, report.Checks)
		}
		var sawDetail bool
		for _, c := range report.Checks {
			if c.Name == "validation incomplete" &&
				strings.Contains(c.Detail, "during tenant-a.ds_a") &&
				strings.Contains(c.Detail, "unchecked destinations: tenant-a.ds_b") {
				sawDetail = true
			}
		}
		if !sawDetail {
			t.Errorf("missing expected during/unchecked detail: %+v", report.Checks)
		}
	})

	t.Run("canceled_offload_only_does_not_list_destinations_as_unchecked", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		report, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryOffload},
			OffloadBucket:  "my-offload-bucket",
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		conforms, incomplete, failCount := decodeJSONReport(t, report)
		if conforms || !incomplete || failCount != 1 {
			t.Fatalf("JSON report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				conforms, incomplete, failCount, report.Checks)
		}
		chk := report.Checks[0]
		if chk.Category != CategoryOffload || chk.Resource != "my-offload-bucket" || strings.Contains(chk.Detail, "unchecked destinations") {
			t.Errorf("offload-only interrupted check = %+v, want CategoryOffload on my-offload-bucket without unchecked destinations", chk)
		}
	})
}
