// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"strings"
	"testing"
)

func TestMigrationSQLV0Alpha2ToV1IdentifierValidation(t *testing.T) {
	t.Run("accepts valid identifiers including domain-scoped projects", func(t *testing.T) {
		stmts, err := MigrationSQLV0Alpha2ToV1(
			"example.com:src-proj", "otel_v0alpha2",
			"example.com:dst-proj", "otel_v1",
			"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine",
		)
		if err != nil {
			t.Fatalf("MigrationSQLV0Alpha2ToV1(domain-scoped): %v", err)
		}
		if !strings.Contains(stmts["otel_spans"], "`example.com:src-proj.otel_v0alpha2.otel_spans`") ||
			!strings.Contains(stmts["otel_spans"], "`example.com:dst-proj.otel_v1.otel_spans`") {
			t.Fatalf("unexpected spans SQL:\n%s", stmts["otel_spans"])
		}

		// Same project and dataset with 8 distinct tables is allowed.
		pairStmts, err := MigrationSQLV0Alpha2ToV1Pair(
			"my-proj", "otel_shared",
			"spans_old", "logs_old", "metrics_old", "quarantine_old",
			"my-proj", "otel_shared",
			"spans_new", "logs_new", "metrics_new", "quarantine_new",
		)
		if err != nil {
			t.Fatalf("MigrationSQLV0Alpha2ToV1Pair(distinct tables in shared dataset): %v", err)
		}
		if len(pairStmts) != 4 {
			t.Fatalf("len(pairStmts) = %d, want 4", len(pairStmts))
		}
	})

	t.Run("rejects invalid project and dataset identifiers", func(t *testing.T) {
		badProjects := []string{
			"my-proj`bad",
			"my-proj; DROP TABLE x",
			"-leading-dash",
			"proj with space",
		}
		for _, bad := range badProjects {
			if _, err := MigrationSQLV0Alpha2ToV1(
				bad, "ds_src", "dst-proj", "ds_dst",
				"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine",
			); err == nil {
				t.Errorf("MigrationSQLV0Alpha2ToV1(srcProject=%q) succeeded, want error", bad)
			}
			if _, err := MigrationSQLV0Alpha2ToV1(
				"src-proj", "ds_src", bad, "ds_dst",
				"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine",
			); err == nil {
				t.Errorf("MigrationSQLV0Alpha2ToV1(dstProject=%q) succeeded, want error", bad)
			}
		}

		badDatasets := []string{
			"ds`bad",
			"ds-hyphen",
			"ds.dot",
			"ds; SELECT 1",
		}
		for _, bad := range badDatasets {
			if _, err := MigrationSQLV0Alpha2ToV1(
				"src-proj", bad, "dst-proj", "ds_dst",
				"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine",
			); err == nil {
				t.Errorf("MigrationSQLV0Alpha2ToV1(srcDataset=%q) succeeded, want error", bad)
			}
			if _, err := MigrationSQLV0Alpha2ToV1(
				"src-proj", "ds_src", "dst-proj", bad,
				"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine",
			); err == nil {
				t.Errorf("MigrationSQLV0Alpha2ToV1(dstDataset=%q) succeeded, want error", bad)
			}
		}
	})

	t.Run("rejects invalid table identifiers in every slot", func(t *testing.T) {
		base := [8]string{"s1", "l1", "m1", "q1", "s2", "l2", "m2", "q2"}
		for idx := range base {
			for _, bad := range []string{"otel_spans`invalid_ident", "tbl-hyphen", "tbl; DROP"} {
				args := base
				args[idx] = bad
				if _, err := MigrationSQLV0Alpha2ToV1Pair(
					"src-proj", "ds_src", args[0], args[1], args[2], args[3],
					"dst-proj", "ds_dst", args[4], args[5], args[6], args[7],
				); err == nil {
					t.Errorf("MigrationSQLV0Alpha2ToV1Pair(slot=%d, val=%q) succeeded, want error", idx, bad)
				}
			}
		}
	})
}

func TestMigrationSQLV0Alpha2ToV1CollisionGuards(t *testing.T) {
	tests := []struct {
		name                           string
		srcProj, srcDS, dstProj, dstDS string
		srcS, srcL, srcM, srcQ         string
		dstS, dstL, dstM, dstQ         string
		wantErrContains                string
	}{
		{
			name:            "case-folded GCP project self-overwrite",
			srcProj:         "My-Proj",
			srcDS:           "otel_ds",
			dstProj:         "my-proj",
			dstDS:           "otel_ds",
			srcS:            "otel_spans",
			srcL:            "otel_logs",
			srcM:            "otel_metrics",
			srcQ:            "otel_quarantine",
			dstS:            "otel_spans",
			dstL:            "otel_logs_v1",
			dstM:            "otel_metrics_v1",
			dstQ:            "otel_quarantine_v1",
			wantErrContains: "distinct source and destination tables",
		},
		{
			name:            "case-folded dataset self-overwrite",
			srcProj:         "my-proj",
			srcDS:           "OTEL_DS",
			dstProj:         "my-proj",
			dstDS:           "otel_ds",
			srcS:            "otel_spans",
			srcL:            "otel_logs",
			srcM:            "otel_metrics",
			srcQ:            "otel_quarantine",
			dstS:            "otel_spans",
			dstL:            "otel_logs_v1",
			dstM:            "otel_metrics_v1",
			dstQ:            "otel_quarantine_v1",
			wantErrContains: "distinct source and destination tables",
		},
		{
			name:            "case-folded table self-overwrite in same dataset",
			srcProj:         "my-proj",
			srcDS:           "otel_ds",
			dstProj:         "my-proj",
			dstDS:           "otel_ds",
			srcS:            "otel_spans",
			srcL:            "otel_logs",
			srcM:            "otel_metrics",
			srcQ:            "otel_quarantine",
			dstS:            "OTEL_SPANS",
			dstL:            "otel_logs_v1",
			dstM:            "otel_metrics_v1",
			dstQ:            "otel_quarantine_v1",
			wantErrContains: "distinct source and destination tables",
		},
		{
			name:            "cross-signal source vs destination collision in same dataset",
			srcProj:         "my-proj",
			srcDS:           "otel_ds",
			dstProj:         "my-proj",
			dstDS:           "otel_ds",
			srcS:            "spans_v0",
			srcL:            "logs_v0",
			srcM:            "metrics_v0",
			srcQ:            "quarantine_v0",
			dstS:            "spans_v1",
			dstL:            "SPANS_V0",
			dstM:            "metrics_v1",
			dstQ:            "quarantine_v1",
			wantErrContains: "distinct source and destination tables",
		},
		{
			name:            "duplicate destination tables exact match across distinct datasets",
			srcProj:         "src-proj",
			srcDS:           "otel_v0alpha2",
			dstProj:         "dst-proj",
			dstDS:           "otel_v1",
			srcS:            "otel_spans",
			srcL:            "otel_logs",
			srcM:            "otel_metrics",
			srcQ:            "otel_quarantine",
			dstS:            "shared_dest_tbl",
			dstL:            "shared_dest_tbl",
			dstM:            "otel_metrics",
			dstQ:            "otel_quarantine",
			wantErrContains: "distinct destination tables",
		},
		{
			name:            "duplicate destination tables case-folded match",
			srcProj:         "src-proj",
			srcDS:           "otel_v0alpha2",
			dstProj:         "dst-proj",
			dstDS:           "otel_v1",
			srcS:            "otel_spans",
			srcL:            "otel_logs",
			srcM:            "otel_metrics",
			srcQ:            "otel_quarantine",
			dstS:            "otel_spans",
			dstL:            "otel_logs",
			dstM:            "otel_metrics",
			dstQ:            "OTEL_METRICS",
			wantErrContains: "distinct destination tables",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := MigrationSQLV0Alpha2ToV1Pair(
				tc.srcProj, tc.srcDS, tc.srcS, tc.srcL, tc.srcM, tc.srcQ,
				tc.dstProj, tc.dstDS, tc.dstS, tc.dstL, tc.dstM, tc.dstQ,
			)
			if err == nil {
				t.Fatalf("MigrationSQLV0Alpha2ToV1Pair(%s) succeeded, want error containing %q", tc.name, tc.wantErrContains)
			}
			if !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("MigrationSQLV0Alpha2ToV1Pair(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantErrContains)
			}
		})
	}
}
