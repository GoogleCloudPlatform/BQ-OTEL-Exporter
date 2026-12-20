// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type v0Alpha2GoldenSnapshot struct {
	Version string `json:"version"`
	Tables  []struct {
		Name   string `json:"name"`
		Fields []struct {
			Name   string `json:"name"`
			Type   string `json:"type"`
			Mode   string `json:"mode"`
			Fields []struct {
				Name   string `json:"name"`
				Type   string `json:"type"`
				Mode   string `json:"mode"`
				Fields []struct {
					Name string `json:"name"`
					Type string `json:"type"`
					Mode string `json:"mode"`
				} `json:"fields,omitempty"`
			} `json:"fields,omitempty"`
		} `json:"fields"`
	} `json:"tables"`
}

func loadV0Alpha2Golden(t *testing.T) v0Alpha2GoldenSnapshot {
	t.Helper()
	raw := testsupport.ReadRepoText(t, filepath.Join("internal", "schema", "testdata", "v0alpha2_golden.json"))
	var snap v0Alpha2GoldenSnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		t.Fatalf("parse v0alpha2_golden.json: %v", err)
	}
	if snap.Version != "v0alpha2" {
		t.Fatalf("golden version = %q, want v0alpha2", snap.Version)
	}
	return snap
}

// TestMigrationDocsCutoffsAndChecksContract verifies that the SQL runbook in
// docs/migration.md keeps the expected table aliases, avoids IS NOT DISTINCT
// FROM in favor of equality + IS NULL, documents the rolling-update drain and
// no-rebuild invariants, and references only columns that exist in the v0alpha2
// and v1.0.0 golden schemas.
func TestMigrationDocsCutoffsAndChecksContract(t *testing.T) {
	doc := testsupport.ReadRepoText(t, filepath.Join("docs", "migration.md"))

	for _, want := range []string{
		"FROM `my-project.otel_v0alpha2.otel_logs` AS otel_logs",
		"FROM `my-project.otel_v0alpha2.otel_metrics` AS otel_metrics",
		"FROM `my-project.otel_v0alpha2.otel_quarantine` AS otel_quarantine",
		"(c.service_name = otel_logs.service_name OR (c.service_name IS NULL AND otel_logs.service_name IS NULL))",
		"(n.service_name = l.service_name OR (n.service_name IS NULL AND l.service_name IS NULL))",
		"(n.service_name = m.service_name OR (n.service_name IS NULL AND m.service_name IS NULL))",
		"(n.service_name = s.service_name OR (n.service_name IS NULL AND s.service_name IS NULL))",
		"(c.service_name = r.service_name OR (c.service_name IS NULL AND r.service_name IS NULL))",
		"COALESCE(NULLIF(l.insert_id, ''), l.record_fingerprint)",
		"DELETE FROM `my-project.otel_migration.v1_cutoffs_logs`",
		"do not rebuild it afterward",
		"AS missing_logs",
		"AS missing_metrics",
		"AS missing_spans",
		"SELECT 'v0alpha2' AS source, service_name, ingest_time",
		"SELECT 'v1' AS source, service_name, ingest_time",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/migration.md missing expected runbook fragment %q", want)
		}
	}

	// Copying an old window into a table whose partition expiration it is past
	// silently loses the rows (BigQuery marks those partitions expired right
	// away and deletes them asynchronously in the background, so a check run
	// right after the copy can still see them), so the runbook must name the
	// quarantine default the DDL really uses, explain the asynchronous background
	// deletion, show how to lift it, and say how to address the NULL
	// service_name cutoff row.
	quarantineExpiration := fmt.Sprintf("partition_expiration_days = %d", schema.DefaultQuarantinePartitionExpirationDays)
	if ddl := schema.QuarantineDDL; !strings.Contains(ddl, quarantineExpiration) {
		t.Fatalf("schema.QuarantineDDL does not set %s", quarantineExpiration)
	}
	for _, want := range []string{
		"with `" + quarantineExpiration + "`",
		"asynchronously in the background",
		"SET OPTIONS (partition_expiration_days = NULL);",
		"`WHERE service_name IS NULL`",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/migration.md missing expected runbook fragment %q", want)
		}
	}

	v2Snap := loadV0Alpha2Golden(t)
	v3Raw := testsupport.ReadRepoText(t, filepath.Join("internal", "schema", "testdata", "v1.0.0_golden.json"))
	var v3Snap v0Alpha2GoldenSnapshot
	if err := json.Unmarshal([]byte(v3Raw), &v3Snap); err != nil {
		t.Fatalf("parse v1.0.0_golden.json: %v", err)
	}

	colsByTable := func(snap v0Alpha2GoldenSnapshot) map[string]map[string]bool {
		out := make(map[string]map[string]bool, len(snap.Tables))
		for _, tbl := range snap.Tables {
			cols := make(map[string]bool, len(tbl.Fields))
			for _, f := range tbl.Fields {
				cols[f.Name] = true
			}
			out[tbl.Name] = cols
		}
		return out
	}
	v2Cols := colsByTable(v2Snap)
	v3Cols := colsByTable(v3Snap)

	sqlBlocks := extractSQLCodeBlocks(doc)
	if len(sqlBlocks) < 7 {
		t.Fatalf("extracted %d SQL blocks from docs/migration.md, want >= 7", len(sqlBlocks))
	}
	for i, block := range sqlBlocks {
		if strings.Contains(strings.ToUpper(strings.Join(strings.Fields(block), " ")), "IS NOT DISTINCT FROM") {
			t.Errorf("docs/migration.md SQL block #%d must avoid IS NOT DISTINCT FROM and use equality + IS NULL predicates", i+1)
		}
	}

	// Validate aliased column references in the copy filter and completeness checks.
	checkAliasCols := func(label, sqlText string, aliasMap map[string]map[string]bool) []string {
		var problems []string
		colRef := regexp.MustCompile(`\b([a-z_]+)\.([a-z_]+)\b`)
		for _, match := range colRef.FindAllStringSubmatch(sqlText, -1) {
			alias, col := match[1], match[2]
			allowed, tracked := aliasMap[alias]
			if !tracked {
				continue
			}
			if !allowed[col] {
				problems = append(problems, fmt.Sprintf("%s references unknown column %s.%s", label, alias, col))
			}
		}
		return problems
	}

	cutoffCols := map[string]bool{"service_name": true, "cutoff": true}
	var checkedLogsCheck, checkedMetricsCheck, checkedSpansCheck, checkedQuarantineCheck bool
	for _, block := range sqlBlocks {
		for stmt := range strings.SplitSeq(block, ";") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			switch {
			case strings.Contains(stmt, "AS missing_logs"):
				checkedLogsCheck = true
				for _, p := range checkAliasCols("logs completeness check", stmt, map[string]map[string]bool{
					"l": v2Cols["otel_logs"],
					"n": v3Cols["otel_logs"],
					"c": cutoffCols,
				}) {
					t.Error(p)
				}
			case strings.Contains(stmt, "AS missing_metrics"):
				checkedMetricsCheck = true
				for _, p := range checkAliasCols("metrics completeness check", stmt, map[string]map[string]bool{
					"m": v2Cols["otel_metrics"],
					"n": v3Cols["otel_metrics"],
					"c": cutoffCols,
				}) {
					t.Error(p)
				}
			case strings.Contains(stmt, "AS missing_spans"):
				checkedSpansCheck = true
				for _, p := range checkAliasCols("spans completeness check", stmt, map[string]map[string]bool{
					"s": v2Cols["otel_spans"],
					"n": v3Cols["otel_spans"],
				}) {
					t.Error(p)
				}
			case strings.Contains(stmt, "v0alpha2_to_copy"):
				checkedQuarantineCheck = true
				for _, p := range checkAliasCols("quarantine count check", stmt, map[string]map[string]bool{
					"r": {"source": true, "service_name": true, "ingest_time": true},
					"c": cutoffCols,
				}) {
					t.Error(p)
				}
			case strings.Contains(stmt, "v1_cutoffs_logs") && strings.Contains(stmt, "otel_logs.receive_time"):
				for _, p := range checkAliasCols("logs cutoff filter", stmt, map[string]map[string]bool{
					"otel_logs": v2Cols["otel_logs"],
					"c":         cutoffCols,
				}) {
					t.Error(p)
				}
			}
		}
	}
	if !checkedLogsCheck || !checkedMetricsCheck || !checkedSpansCheck || !checkedQuarantineCheck {
		t.Fatalf("did not locate all completeness checks (logs=%v metrics=%v spans=%v quarantine=%v)",
			checkedLogsCheck, checkedMetricsCheck, checkedSpansCheck, checkedQuarantineCheck)
	}

	// Negative control: the column validator must catch a dropped v0alpha2 column on v1 alias n.
	bad := checkAliasCols("negative control", "SELECT 1 FROM v1 n WHERE n.record_fingerprint = l.record_fingerprint", map[string]map[string]bool{
		"l": v2Cols["otel_logs"],
		"n": v3Cols["otel_logs"],
	})
	if len(bad) != 1 || !strings.Contains(bad[0], "n.record_fingerprint") {
		t.Fatalf("negative control problems = %v, want 1 error for n.record_fingerprint", bad)
	}
}

func v1_0ToV1_1MigrationProblems(doc string) []string {
	doc = strings.ReplaceAll(doc, "\r\n", "\n")
	var problems []string

	if !strings.Contains(doc, "| `v1.1.0` |") || !strings.Contains(doc, "(#v100--v110)") {
		problems = append(problems, "docs/migration.md schema version history missing `v1.1.0` entry linking to (#v100--v110)")
	}

	const heading = "#### `v1.0.0` → `v1.1.0`\n"
	idx := strings.Index(doc, heading)
	if idx < 0 {
		problems = append(problems, "docs/migration.md missing heading \"#### `v1.0.0` → `v1.1.0`\"")
		return problems
	}
	rest := doc[idx+len(heading):]
	if nextIdx := strings.Index(rest, "\n#### "); nextIdx >= 0 {
		rest = rest[:nextIdx]
	}
	if nextH3 := strings.Index(rest, "\n### "); nextH3 >= 0 {
		rest = rest[:nextH3]
	}

	normSection := strings.Join(strings.Fields(rest), " ")
	for _, want := range []string{
		"ALTER TABLE `my-project.otel_v1.otel_spans` ADD COLUMN IF NOT EXISTS is_truncated BOOL;",
		"ALTER TABLE `my-project.otel_v1.otel_logs` ADD COLUMN IF NOT EXISTS is_truncated BOOL;",
		"ALTER TABLE `my-project.otel_v1.otel_metrics` ADD COLUMN IF NOT EXISTS is_truncated BOOL;",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_spans'",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_logs'",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_metrics'",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_quarantine'",
		"COALESCE(is_truncated, FALSE) ASC",
		"0.3.x",
		"policy tags",
		"`otel_quarantine`",
		"`auto_create.tables: false`",
		"`ensureView`",
	} {
		if !strings.Contains(normSection, want) {
			problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 section missing %q", want))
		}
	}
	if strings.Contains(normSection, "otel_quarantine` ADD COLUMN") {
		problems = append(problems, "docs/migration.md must not add is_truncated to otel_quarantine")
	}
	return problems
}

func TestMigrationDocsV1_0ToV1_1Contract(t *testing.T) {
	v11Raw := testsupport.ReadRepoText(t, filepath.Join("internal", "schema", "testdata", "v1.1.0_golden.json"))
	var v11Snap v0Alpha2GoldenSnapshot
	if err := json.Unmarshal([]byte(v11Raw), &v11Snap); err != nil {
		t.Fatalf("parse v1.1.0_golden.json: %v", err)
	}
	if v11Snap.Version != schema.VersionV1_1 {
		t.Fatalf("v1.1.0_golden.json version = %q, want %q", v11Snap.Version, schema.VersionV1_1)
	}
	for _, tbl := range v11Snap.Tables {
		hasTrunc := false
		for _, f := range tbl.Fields {
			if f.Name == "is_truncated" {
				hasTrunc = true
				if f.Type != "BOOL" || f.Mode != "NULLABLE" {
					t.Errorf("v1.1.0_golden.json %s.is_truncated = (%s, %s), want (BOOL, NULLABLE)", tbl.Name, f.Type, f.Mode)
				}
			}
		}
		wantTrunc := tbl.Name != "otel_quarantine"
		if hasTrunc != wantTrunc {
			t.Errorf("v1.1.0_golden.json %s has is_truncated=%v, want %v", tbl.Name, hasTrunc, wantTrunc)
		}
	}

	doc := testsupport.ReadRepoText(t, filepath.Join("docs", "migration.md"))
	for _, p := range v1_0ToV1_1MigrationProblems(doc) {
		t.Error(p)
	}

	for _, tc := range []struct {
		name     string
		old, rep string
		wantSubs string
	}{
		{
			name:     "missing_alter_table_spans",
			old:      "ALTER TABLE `my-project.otel_v1.otel_spans` ADD COLUMN IF NOT EXISTS is_truncated BOOL;",
			rep:      "ALTER TABLE `my-project.otel_v1.otel_spans` ADD COLUMN is_truncated BOOL;",
			wantSubs: "ALTER TABLE `my-project.otel_v1.otel_spans` ADD COLUMN IF NOT EXISTS is_truncated BOOL;",
		},
		{
			name:     "missing_bq_update_minor_and_patch_label",
			old:      "bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_logs'",
			rep:      "bq update --set_label otel_schema_minor:1 'my-project:otel_v1.otel_logs'",
			wantSubs: "bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_logs'",
		},
		{
			name:     "missing_auto_create_caveat",
			old:      "`auto_create.tables: false`",
			rep:      "`auto_create.tables: true`",
			wantSubs: "`auto_create.tables: false`",
		},
		{
			name:     "missing_v1_1_anchor_in_history",
			old:      "(#v100--v110)",
			rep:      "(#broken-anchor)",
			wantSubs: "(#v100--v110)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(doc, tc.old, tc.rep, 1)
			if mutated == doc {
				t.Fatalf("mutation %s did not change docs/migration.md", tc.name)
			}
			problems := v1_0ToV1_1MigrationProblems(mutated)
			found := false
			for _, p := range problems {
				if strings.Contains(p, tc.wantSubs) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

func extractPolicySectionAndExperimentalPara(doc string) (policyNorm, expPara string, errMsg string) {
	doc = strings.ReplaceAll(doc, "\r\n", "\n")
	const heading = "### Policy\n"
	idx := strings.Index(doc, heading)
	if idx < 0 {
		return "", "", `docs/migration.md missing heading "### Policy"`
	}
	rest := doc[idx+len(heading):]
	if nextIdx := strings.Index(rest, "\n### "); nextIdx >= 0 {
		rest = rest[:nextIdx]
	}
	if nextH2 := strings.Index(rest, "\n## "); nextH2 >= 0 {
		rest = rest[:nextH2]
	}

	for _, para := range strings.Split(rest, "\n\n") {
		if strings.Contains(para, "`write.backpressure.enabled`") {
			expPara = para
			break
		}
	}
	if expPara == "" {
		return strings.Join(strings.Fields(rest), " "), "", `docs/migration.md ### Policy missing paragraph naming "` + "`write.backpressure.enabled`" + `"`
	}
	return strings.Join(strings.Fields(rest), " "), expPara, ""
}

func experimentalKeyDeprecationProblems(doc string) []string {
	policyNorm, expPara, errMsg := extractPolicySectionAndExperimentalPara(doc)
	if errMsg != "" {
		return []string{errMsg}
	}

	var problems []string
	if strings.Contains(strings.ToLower(policyNorm), "minor release") {
		problems = append(problems, `docs/migration.md ### Policy must say "N+2 releases" (not "minor releases"), matching releaseDistance`)
	}

	paraNorm := strings.Join(strings.Fields(expPara), " ")
	for _, want := range []string{
		"`write.backpressure.enabled`",
		"`write.backpressure.min_request_bytes`",
		"`write.backpressure.min_inflight_requests`",
		"`write.backpressure.decrease_factor`",
		"`write.backpressure.recovery_interval`",
		"`write.backpressure.latency_threshold`",
		"`experimental`",
		"defaults or bounds",
		"`CHANGELOG.md`",
		"`deprecatedConfigKeys`",
		"N+2",
		"six months",
	} {
		if !strings.Contains(paraNorm, want) {
			problems = append(problems, fmt.Sprintf("docs/migration.md ### Policy experimental paragraph missing %q", want))
		}
	}
	if strings.Contains(strings.ToLower(paraNorm), "without deprecation") {
		problems = append(problems, "docs/migration.md ### Policy experimental paragraph must not allow removal without deprecation")
	}
	return problems
}

func TestMigrationDocsExperimentalKeyDeprecationContract(t *testing.T) {
	doc := testsupport.ReadRepoText(t, filepath.Join("docs", "migration.md"))
	for _, p := range experimentalKeyDeprecationProblems(doc) {
		t.Error(p)
	}

	// Verify mutations strictly inside the experimental paragraph fail even when
	// sibling paragraphs in ### Policy still carry N+2, six months, and
	// deprecatedConfigKeys.
	for _, tc := range []struct {
		name     string
		old, rep string
		wantSubs string
	}{
		{
			name:     "missing_backpressure_enabled",
			old:      "`write.backpressure.enabled`",
			rep:      "`write.backpressure.removed`",
			wantSubs: "`write.backpressure.enabled`",
		},
		{
			name:     "missing_n_plus_2_in_experimental_paragraph",
			old:      "N+2",
			rep:      "N+1",
			wantSubs: `"N+2"`,
		},
		{
			name:     "missing_six_months_in_experimental_paragraph",
			old:      "six months",
			rep:      "30 days",
			wantSubs: `"six months"`,
		},
		{
			name:     "missing_deprecatedConfigKeys_in_experimental_paragraph",
			old:      "`deprecatedConfigKeys`",
			rep:      "release notes",
			wantSubs: "`deprecatedConfigKeys`",
		},
		{
			name:     "inverted_without_deprecation_claim",
			old:      "`deprecatedConfigKeys`",
			rep:      "removed without deprecation",
			wantSubs: "without deprecation",
		},
		{
			name:     "reintroduced_minor_releases_wording",
			old:      "counts releases",
			rep:      "counts minor releases",
			wantSubs: "minor releases",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mutated string
			if tc.name == "reintroduced_minor_releases_wording" {
				mutated = strings.Replace(doc, tc.old, tc.rep, 1)
			} else {
				_, expPara, errMsg := extractPolicySectionAndExperimentalPara(doc)
				if errMsg != "" {
					t.Fatal(errMsg)
				}
				mutatedPara := strings.ReplaceAll(expPara, tc.old, tc.rep)
				if mutatedPara == expPara {
					t.Fatalf("mutation %s did not change experimental paragraph", tc.name)
				}
				mutated = strings.Replace(strings.ReplaceAll(doc, "\r\n", "\n"), expPara, mutatedPara, 1)
			}
			if mutated == doc {
				t.Fatalf("mutation %s did not change docs/migration.md", tc.name)
			}
			problems := experimentalKeyDeprecationProblems(mutated)
			found := false
			for _, p := range problems {
				if strings.Contains(p, tc.wantSubs) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

func extractSQLCodeBlocks(md string) []string {
	var blocks []string
	var buf strings.Builder
	inSQL := false
	for line := range strings.SplitSeq(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !inSQL {
			if trimmed == "```sql" {
				inSQL = true
				buf.Reset()
			}
			continue
		}
		if trimmed == "```" {
			inSQL = false
			blocks = append(blocks, buf.String())
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return blocks
}
