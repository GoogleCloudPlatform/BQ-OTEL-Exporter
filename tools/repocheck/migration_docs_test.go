// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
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
	doc = normalizeEOL(doc)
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

	const (
		step2Heading     = "**2. Promote `otel_schema_minor` table labels (`0` → `1`)**"
		unlabeledCallout = "**Unlabeled `v1.0.0` tables:**"
	)
	step2Idx := strings.Index(rest, step2Heading)
	if step2Idx < 0 {
		problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 section missing Step 2 heading %q", step2Heading))
		return problems
	}
	step2 := rest[step2Idx+len(step2Heading):]
	for _, endMarker := range []string{"\n**Terraform-managed deployments", "\n**3. "} {
		if endIdx := strings.Index(step2, endMarker); endIdx >= 0 {
			step2 = step2[:endIdx]
		}
	}
	labeledRaw, unlabeledRaw, foundCallout := strings.Cut(step2, unlabeledCallout)
	if !foundCallout {
		problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 Step 2 missing unlabeled-table callout %q", unlabeledCallout))
		return problems
	}
	labeledBlock := strings.Join(strings.Fields(labeledRaw), " ")
	unlabeledBlock := strings.Join(strings.Fields(unlabeledRaw), " ")

	for _, wantExplain := range []string{
		"all four `otel_schema_*` labels",
		"incomplete `otel_schema_*` labels",
		"repair tables left with only `otel_schema_minor` and `otel_schema_patch`",
	} {
		if !strings.Contains(unlabeledBlock, wantExplain) {
			problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 unlabeled-table callout missing explanation %q", wantExplain))
		}
	}

	twoLabelCmds := []string{
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_spans'",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_logs'",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_metrics'",
		"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_quarantine'",
	}
	fourLabelCmds := []string{
		"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_spans'",
		"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_logs'",
		"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_metrics'",
		"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_quarantine'",
	}

	for _, cmd := range twoLabelCmds {
		if !strings.Contains(labeledBlock, cmd) {
			problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 Step 2 labeled block missing %q", cmd))
		}
		if strings.Contains(unlabeledBlock, cmd) {
			problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 Step 2 unlabeled block must not contain 2-label command %q", cmd))
		}
	}
	for _, cmd := range fourLabelCmds {
		if !strings.Contains(unlabeledBlock, cmd) {
			problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 Step 2 unlabeled block missing %q", cmd))
		}
		if strings.Contains(labeledBlock, cmd) {
			problems = append(problems, fmt.Sprintf("docs/migration.md v1.0.0 -> v1.1.0 Step 2 labeled block must not contain 4-label command %q", cmd))
		}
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
			name:     "missing_unlabeled_four_label_variant",
			old:      "bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_spans'",
			rep:      "bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_spans'",
			wantSubs: "bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_spans'",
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

	t.Run("missing_unlabeled_callout_heading", func(t *testing.T) {
		const callout = "**Unlabeled `v1.0.0` tables:**"
		mutated := mustReplace(t, doc, callout, "Additional `bq update` examples:", 1)
		problems := v1_0ToV1_1MigrationProblems(mutated)
		found := false
		for _, p := range problems {
			if strings.Contains(p, callout) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected problem containing %q, got %v", callout, problems)
		}
	})

	t.Run("missing_unlabeled_explanation_prose", func(t *testing.T) {
		const oldExplain = "If a table has no `otel_schema_*` labels yet, " +
			"set all four `otel_schema_*` labels instead of only `otel_schema_minor` and " +
			"`otel_schema_patch` — setting only minor and patch leaves incomplete " +
			"`otel_schema_*` labels that fail validation and exporter startup"
		mutated := mustReplaceWhitespaceFlex(t, normalizeEOL(doc), oldExplain, "Run these commands instead")
		problems := v1_0ToV1_1MigrationProblems(mutated)
		found := false
		for _, p := range problems {
			if strings.Contains(p, "incomplete `otel_schema_*` labels") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected problem about missing unlabeled-table explanation, got %v", problems)
		}
	})

	t.Run("missing_partial_label_repair_note", func(t *testing.T) {
		const repairNote = "The same four-label commands also repair tables left with only `otel_schema_minor` and `otel_schema_patch`:"
		mutated := mustReplaceWhitespaceFlex(t, normalizeEOL(doc), repairNote, "Run these commands:")
		problems := v1_0ToV1_1MigrationProblems(mutated)
		found := false
		for _, p := range problems {
			if strings.Contains(p, "repair tables left with only `otel_schema_minor` and `otel_schema_patch`") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected problem about missing partial-label repair explanation, got %v", problems)
		}
	})

	t.Run("swapped_labeled_and_unlabeled_command_blocks", func(t *testing.T) {
		const twoLabelBlock = "bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_spans'\n" +
			"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_logs'\n" +
			"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_metrics'\n" +
			"bq update --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 'my-project:otel_v1.otel_quarantine'"
		const fourLabelBlock = "bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_spans'\n" +
			"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_logs'\n" +
			"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_metrics'\n" +
			"bq update --set_label otel_schema_major:1 --set_label otel_schema_minor:1 --set_label otel_schema_patch:0 --set_label otel_schema_variant:default 'my-project:otel_v1.otel_quarantine'"
		normDoc := normalizeEOL(doc)
		if !strings.Contains(normDoc, twoLabelBlock) || !strings.Contains(normDoc, fourLabelBlock) {
			t.Fatal("docs/migration.md missing expected 2-label or 4-label bash command blocks")
		}
		swapped := strings.NewReplacer(twoLabelBlock, fourLabelBlock, fourLabelBlock, twoLabelBlock).Replace(normDoc)
		if swapped == normDoc {
			t.Fatal("swapping command blocks did not modify docs/migration.md")
		}
		problems := v1_0ToV1_1MigrationProblems(swapped)
		var sawLabeledMissing, sawLabeledForbidden, sawUnlabeledMissing, sawUnlabeledForbidden bool
		for _, p := range problems {
			if strings.Contains(p, "Step 2 labeled block missing") {
				sawLabeledMissing = true
			}
			if strings.Contains(p, "Step 2 labeled block must not contain 4-label") {
				sawLabeledForbidden = true
			}
			if strings.Contains(p, "Step 2 unlabeled block missing") {
				sawUnlabeledMissing = true
			}
			if strings.Contains(p, "Step 2 unlabeled block must not contain 2-label") {
				sawUnlabeledForbidden = true
			}
		}
		if !sawLabeledMissing || !sawLabeledForbidden || !sawUnlabeledMissing || !sawUnlabeledForbidden {
			t.Fatalf("expected missing and forbidden problems for both labeled and unlabeled blocks, got %v", problems)
		}
	})
}

func normalizeEOL(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

func extractPolicySectionAndExperimentalPara(doc string) (policyNorm, expPara string, errMsg string) {
	doc = normalizeEOL(doc)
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

// v050OpenEndedAnchorRe matches an open-ended v0.5.0 release-range qualifier
// ("+", "or/and later", "or/and newer", "and above", "or higher", "and/or beyond",
// "or a/any later|newer|subsequent", "and subsequent", "onward(s)", "forward(s)",
// "since/after/as of/starting|beginning in|at|from|with/>= v0.5.0",
// "post-v0.5.0|v0.5.x", or "from v0.5.0 on").
// hasOpenEndedV050ExperimentalClaim strips Markdown backticks, splits text into
// sentences (preserving dots inside version numbers, dotted config keys, and
// wildcards such as routing.*), carries an open-ended v0.5.0 anchor across `;`
// only when the following clause starts with a back-reference, and splits
// contrast clauses so a negation in one clause cannot mask an unnegated
// permissive experimental claim in another clause of the same sentence.
var (
	v050OpenEndedAnchorRe = regexp.MustCompile(
		`(?i)(?:(?:\bsince|\bafter|\bas\s+of|\b(?:starting|beginning)\s+(?:in|at|from|with))\s+v0\.5\.[0x]\b|>=\s*v0\.5\.[0x]\b|\bpost-v0\.5\.[0x]\b|\bfrom\s+v0\.5\.[0x]\b\s*(?:\+|(?:or|and)\s+(?:in\s+)?(?:(?:a|all|any)\s+)?(?:later|newer|future|above|higher|subsequent|beyond)\b|(?:on|for)wards?\b|\bon\b)|\bv0\.5\.[0x](?:\+|\s+(?:(?:or|and)\s+(?:in\s+)?(?:(?:a|all|any)\s+)?(?:later|newer|future|above|higher|subsequent|beyond)\b|(?:on|for)wards?\b)))`,
	)
	v050BackrefStartRe         = regexp.MustCompile(`(?i)^\s*(?:(?:and|but|however|so|therefore|consequently|instead),?\s+)?(?:they|these|those|such)\b`)
	v050ClauseSplitRe          = regexp.MustCompile(`(?i)(?:,?\s+(?:but|while|whereas|however|yet|although|though|except|unless)\b|,\s+and\b)`)
	v050ExperimentalWordRe     = regexp.MustCompile(`(?i)\bexperimental\b`)
	v050ExperimentalNegationRe = regexp.MustCompile(
		`(?i)(?:\bno\s+(?:new\s+|other\s+|such\s+|additional\s+)?(?:keys?|options?|settings?|fields?)(?:\s+(?:(?:added|introduced|created|defined|shipped)\s+)?(?:(?:in|since|after|from|as\s+of|(?:starting|beginning)\s+(?:in|at|from|with))\s+|>=\s*|post-)v[0-9]+\.[0-9]+\.[0-9x]\+?(?:\s+(?:(?:or|and)\s+(?:in\s+)?(?:(?:a|all|any)\s+)?(?:later|newer|future|above|higher|subsequent|beyond)(?:\s+(?:releases?|versions?))?|(?:on|for)wards?|on))?)?\s+(?:may|can|will|should)\s+(?:be|start|begin|remain)|\b(?:may|can|must|will|should)\s+not\s+(?:be|start|begin|remain)|\bcannot\s+(?:be|start|begin|remain)|\bnone\s+(?:is|are|may\s+be)|\bnot)\s+(?:as\s+)?experimental$`,
	)
	leadingPostV100IntroAfterRe = regexp.MustCompile(
		`(?i)^(?:(?:only|strictly|the|any|all|a|an|new|newer|additive)\s+)*(?:(?:keys?|options?|settings?|fields?)\s+(?:(?:added|introduced|created|defined|shipped)\s+)?(?:(?:only|strictly)\s+)?(?:after\s+v1\.0\.0\b|post-v1\.0\.0\b|>\s*v1\.0\.0\b)|post-v1\.0\.0\s+(?:keys?|options?|settings?|fields?)\b|those\s+(?:(?:only|strictly)\s+)?(?:added|introduced|created|defined|shipped)\s+(?:(?:only|strictly)\s+)?(?:after\s+v1\.0\.0\b|post-v1\.0\.0\b|>\s*v1\.0\.0\b))`,
	)
	leadingPostV100IntroSemverRe = regexp.MustCompile(
		`(?i)^(?:(?:only|strictly|the|any|all|a|an|new|newer|additive)\s+)*(?:(?:keys?|options?|settings?|fields?)\s+(?:(?:added|introduced|created|defined|shipped)\s+)?(?:(?:only|strictly)\s+)?|those\s+(?:(?:only|strictly)\s+)?(?:added|introduced|created|defined|shipped)\s+(?:(?:only|strictly)\s+)?)(?:(?:in|since|after|from|as\s+of|(?:starting|beginning)\s+(?:in|at|from|with))\s+|>=?\s*|post-)v([0-9]+)\.([0-9]+)\.([0-9]+|x)\b`,
	)
	postV100ExemptTailRe = regexp.MustCompile(
		`(?i)^\+?(?:\s+(?:or|and)\s+(?:in\s+)?(?:(?:a|all|any)\s+)?(?:later|newer|future|above|higher|subsequent)(?:\s+(?:releases?|versions?))?|\s+(?:on|for)wards?)?\s*(?:may|can|could|might|will)\s+(?:(?:still|also|initially|first)\s+)?(?:start|begin|be|remain|ship|launch|land)\s+(?:(?:out|off)\s+)?(?:as\s+)?experimental\s*$`,
	)
	v050StabilityRe = regexp.MustCompile(
		`(?i)\b(?:are|is|remain|remains|stay|stays|(?:must|will|should)\s+(?:be|remain|stay))\s+(?:(?:all|always|still|now|fully)\s+)?stable\b`,
	)
	v050StabilityNegPrefixRe = regexp.MustCompile(`(?i)\b(?:not|no|never|few|hardly|rarely|seldom|none|neither|nor)\b`)
	v050ForwardEllipsisRe    = regexp.MustCompile(
		`(?i)\b(?:too|also|as\s+well|likewise|similarly|same|so\s+(?:may|can|could|might|will|do|does|did)|do(?:es)?\s+so)\b`,
	)
	v050ClausePredicateRe = regexp.MustCompile(`(?i)\b(?:is|are|was|were|be|been|remain|remains|stay|stays|keep|keeps|follow|follows|must|may|can|cannot|will|should|have|has|had|do|does|did|start|starts|begin|begins)\b`)
	v050RelIntroRe        = regexp.MustCompile(`(?i)\b(?:that|which|who)\b`)
	v050VerbGroupRe       = regexp.MustCompile(`(?i)(?:(\b(?:and|or))\s+)?\b(?:is|are|was|were|be|been|remain|remains|stay|stays|keep|keeps|follow|follows|must|may|can|cannot|will|should|have|has|had|do|does|did|start|starts|begin|begins)\b(?:\s+not\b)?(?:\s+\b(?:is|are|was|were|be|been|remain|remains|stay|stays|keep|keeps|follow|follows|must|may|can|cannot|will|should|have|has|had|do|does|did|start|starts|begin|begins)\b(?:\s+not\b)?)*`)
)

func maskBalancedParens(s string) string {
	b := []byte(s)
	var stack []int
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '(':
			stack = append(stack, i)
		case ')':
			if len(stack) > 0 {
				open := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				for j := open; j <= i; j++ {
					b[j] = ' '
				}
			}
		}
	}
	return string(b)
}

func splitClausesOutsideParens(part string) []string {
	masked := maskBalancedParens(part)
	locs := v050ClauseSplitRe.FindAllStringIndex(masked, -1)
	if len(locs) == 0 {
		return []string{part}
	}
	out := make([]string, 0, len(locs)+1)
	start := 0
	for _, loc := range locs {
		out = append(out, part[start:loc[0]])
		start = loc[1]
	}
	out = append(out, part[start:])
	return out
}

func hasMainClausePredicate(maskedClause string) bool {
	relCount := len(v050RelIntroRe.FindAllStringIndex(maskedClause, -1))
	if relCount == 0 {
		return v050ClausePredicateRe.MatchString(maskedClause)
	}
	verbGroups := 0
	for _, m := range v050VerbGroupRe.FindAllStringSubmatch(maskedClause, -1) {
		if m[1] == "" {
			verbGroups++
		}
	}
	return verbGroups > relCount
}

func hasLeadingPostV100IntroCutoff(clause string) bool {
	trimmed := strings.TrimLeft(clause, " \t,")
	if loc := leadingPostV100IntroAfterRe.FindStringIndex(trimmed); loc != nil {
		return postV100ExemptTailRe.MatchString(trimmed[loc[1]:])
	}
	idx := leadingPostV100IntroSemverRe.FindStringSubmatchIndex(trimmed)
	if idx == nil || !postV100ExemptTailRe.MatchString(trimmed[idx[1]:]) {
		return false
	}
	major, err1 := strconv.Atoi(trimmed[idx[2]:idx[3]])
	minor, err2 := strconv.Atoi(trimmed[idx[4]:idx[5]])
	if err1 != nil || err2 != nil {
		return false
	}
	if major > 1 || (major == 1 && minor > 0) {
		return true
	}
	patchStr := trimmed[idx[6]:idx[7]]
	if major == 1 && minor == 0 && !strings.EqualFold(patchStr, "x") {
		if patch, err := strconv.Atoi(patchStr); err == nil && patch > 0 {
			return true
		}
	}
	return false
}

func hasUnnegatedExperimental(clause string) bool {
	prevEnd := 0
	for _, loc := range v050ExperimentalWordRe.FindAllStringIndex(clause, -1) {
		seg := clause[prevEnd:loc[1]]
		prevEnd = loc[1]
		if !v050ExperimentalNegationRe.MatchString(seg) {
			return true
		}
	}
	return false
}

func isV050StabilityClause(masked string) bool {
	loc := v050StabilityRe.FindStringIndex(masked)
	return loc != nil && !v050StabilityNegPrefixRe.MatchString(masked[:loc[0]])
}

func sentenceHasV050StabilityAssertion(parts []string) bool {
	carriedAnchor := false
	for idx, part := range parts {
		backrefAnchor := idx > 0 && carriedAnchor && v050BackrefStartRe.MatchString(part)
		hasAnchor := v050OpenEndedAnchorRe.MatchString(part) || backrefAnchor
		if hasAnchor {
			bareV050Subject := false
			firstClause := true
			for _, clause := range splitClausesOutsideParens(part) {
				if strings.Trim(clause, " \t,") == "" {
					continue
				}
				leadingPostV100 := hasLeadingPostV100IntroCutoff(clause)
				hasV050 := v050OpenEndedAnchorRe.MatchString(clause) || (firstClause && backrefAnchor && !leadingPostV100)
				firstClause = false
				masked := maskBalancedParens(clause)
				hasPred := hasMainClausePredicate(masked)
				if (hasV050 || bareV050Subject) && hasPred && isV050StabilityClause(masked) {
					return true
				}
				if hasV050 && !hasPred {
					bareV050Subject = true
				} else if hasPred {
					bareV050Subject = false
				}
			}
		}
		carriedAnchor = hasAnchor
	}
	return false
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func splitSentencesPreservingVersions(text string) []string {
	var out []string
	start := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\n':
			out = append(out, text[start:i])
			start = i + 1
		case '.':
			// Preserve dots inside version numbers (v0.5.0, v0.5.x),
			// dotted config keys (write.backpressure.enabled), wildcards
			// (routing.*), and filenames.
			if i+1 >= len(text) || (!isIdentByte(text[i+1]) && text[i+1] != '*') {
				out = append(out, text[start:i])
				start = i + 1
			}
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

func hasOpenEndedV050ExperimentalClaim(text string) bool {
	cleaned := strings.ReplaceAll(text, "`", "")
	for _, sentence := range splitSentencesPreservingVersions(cleaned) {
		if !v050OpenEndedAnchorRe.MatchString(sentence) {
			continue
		}
		parts := strings.Split(sentence, ";")
		allowPostV100Exempt := sentenceHasV050StabilityAssertion(parts)
		carriedAnchor := false
		skippedPostV100Exp := false
		for idx, part := range parts {
			backrefAnchor := idx > 0 && carriedAnchor && v050BackrefStartRe.MatchString(part)
			hasAnchor := v050OpenEndedAnchorRe.MatchString(part) || backrefAnchor
			if !hasAnchor {
				for _, clause := range splitClausesOutsideParens(part) {
					if strings.Trim(clause, " \t,") == "" {
						continue
					}
					if skippedPostV100Exp && !hasLeadingPostV100IntroCutoff(clause) && v050ForwardEllipsisRe.MatchString(maskBalancedParens(clause)) {
						return true
					}
					if hasUnnegatedExperimental(clause) {
						skippedPostV100Exp = true
					}
				}
				carriedAnchor = false
				continue
			}
			bareV050Subject := false
			firstClause := true
			for _, clause := range splitClausesOutsideParens(part) {
				if strings.Trim(clause, " \t,") == "" {
					continue
				}
				leadingPostV100 := hasLeadingPostV100IntroCutoff(clause)
				hasV050 := v050OpenEndedAnchorRe.MatchString(clause) || (firstClause && backrefAnchor && !leadingPostV100)
				firstClause = false
				prevBare := bareV050Subject
				skip := allowPostV100Exempt && !hasV050 && !bareV050Subject && leadingPostV100
				masked := maskBalancedParens(clause)
				hasPred := hasMainClausePredicate(masked)
				if hasV050 && !hasPred {
					bareV050Subject = true
				} else if hasPred {
					bareV050Subject = false
				}
				if skip {
					if hasUnnegatedExperimental(clause) {
						skippedPostV100Exp = true
					}
					continue
				}
				if skippedPostV100Exp && v050ForwardEllipsisRe.MatchString(masked) {
					return true
				}
				if skippedPostV100Exp && (hasV050 || prevBare) && hasPred && !isV050StabilityClause(masked) {
					return true
				}
				if hasUnnegatedExperimental(clause) {
					return true
				}
			}
			if skippedPostV100Exp && bareV050Subject {
				return true
			}
			carriedAnchor = hasAnchor
		}
	}
	return false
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
	if strings.Contains(strings.ToLower(policyNorm), "only the six aimd backpressure keys") {
		problems = append(problems, `docs/migration.md ### Policy must not contradict the 17-key v1.0.0 experimental inventory with "only the six AIMD backpressure keys"`)
	}
	policyNoBackticks := strings.ReplaceAll(policyNorm, "`", "")
	if hasOpenEndedV050ExperimentalClaim(policyNoBackticks) {
		problems = append(problems, `docs/migration.md ### Policy must not state that keys from v0.5.0 or later may start as experimental; only the 17 settled keys remain experimental at v1.0.0 and new experimental keys require > v1.0.0`)
	}
	if !strings.Contains(policyNorm, "introduced after `v1.0.0`") {
		problems = append(problems, `docs/migration.md ### Policy must state that new experimental keys are only introduced after `+"`v1.0.0`")
	}
	for _, key := range []string{
		"`limits.on_oversize`",
		"`redaction.hmac_key`",
		"`redaction.hmac_key_id`",
		"`redaction.pseudonymize_keys`",
		"`redaction.parse_json_strings`",
		"`redaction.max_json_parse_bytes`",
		"`redaction.max_json_parse_depth`",
		"`routing.from_resource_attribute`",
		"`routing.allowed_destinations`",
		"`routing.max_destinations`",
		"`routing.idle_ttl`",
	} {
		if !strings.Contains(policyNorm, key) {
			problems = append(problems, fmt.Sprintf("docs/migration.md ### Policy missing v0.5.0 experimental key %s", key))
		}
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
		{
			name:     "missing_routing_from_resource_attribute",
			old:      "`routing.from_resource_attribute`",
			rep:      "`routing.removed`",
			wantSubs: "`routing.from_resource_attribute`",
		},
		{
			name:     "reintroduced_only_six_contradiction",
			old:      "six AIMD backpressure keys",
			rep:      "only the six AIMD backpressure keys",
			wantSubs: "only the six AIMD backpressure keys",
		},
		{
			name:     "reintroduced_v050_or_later_contradiction",
			old:      "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are",
			rep:      "Keys added in `v0.5.0` or later may also start as `experimental`, as",
			wantSubs: "keys from v0.5.0 or later may start as experimental",
		},
		{
			name:     "reintroduced_v050_paraphrase_contradiction",
			old:      "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are",
			rep:      "Options introduced in `v0.5.0` onward may begin as `experimental`, including",
			wantSubs: "keys from v0.5.0 or later may start as experimental",
		},
		{
			name:     "reintroduced_v050_since_contradiction",
			old:      "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are",
			rep:      "Keys added since `v0.5.0` may start as `experimental`, including",
			wantSubs: "keys from v0.5.0 or later may start as experimental",
		},
		{
			name:     "reintroduced_v050_plus_starts_contradiction",
			old:      "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are",
			rep:      "Any option added in `v0.5.0+` starts as `experimental`, including",
			wantSubs: "keys from v0.5.0 or later may start as experimental",
		},
		{
			name:     "reintroduced_v050_from_or_later_contradiction",
			old:      "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are",
			rep:      "Keys from `v0.5.0` or later (including `v1.0.0`) may be `experimental`, such as",
			wantSubs: "keys from v0.5.0 or later may start as experimental",
		},
		{
			name:     "reintroduced_v050_from_on_begins_contradiction",
			old:      "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are",
			rep:      "An option from `v0.5.0` on begins as `experimental`, including",
			wantSubs: "keys from v0.5.0 or later may start as experimental",
		},
		{
			name:     "dropped_introduced_after_v1_0_0",
			old:      "introduced after `v1.0.0`",
			rep:      "introduced in any release",
			wantSubs: "introduced after `v1.0.0`",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mutated string
			switch tc.name {
			case "reintroduced_minor_releases_wording",
				"missing_routing_from_resource_attribute",
				"reintroduced_only_six_contradiction",
				"reintroduced_v050_or_later_contradiction",
				"reintroduced_v050_paraphrase_contradiction",
				"reintroduced_v050_since_contradiction",
				"reintroduced_v050_plus_starts_contradiction",
				"reintroduced_v050_from_or_later_contradiction",
				"reintroduced_v050_from_on_begins_contradiction",
				"dropped_introduced_after_v1_0_0":
				mutated = mustReplace(t, doc, tc.old, tc.rep, 1)
			default:
				_, expPara, errMsg := extractPolicySectionAndExperimentalPara(doc)
				if errMsg != "" {
					t.Fatal(errMsg)
				}
				mutatedPara := strings.ReplaceAll(expPara, tc.old, tc.rep)
				if mutatedPara == expPara {
					t.Fatalf("mutation %s did not change experimental paragraph", tc.name)
				}
				mutated = mustReplace(t, normalizeEOL(doc), expPara, mutatedPara, 1)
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

	t.Run("v050OpenEndedExperimentalRe_positive_and_negative_cases", func(t *testing.T) {
		for _, okSentence := range []string{
			"In v0.5.0, 11 opt-in keys were added as experimental.",
			"The 11 v0.5.0 opt-in keys grandfathered as experimental at v1.0.0 are listed below.",
			"Keys added since v0.5.0 are documented in the inventory. Experimental keys follow N+2.",
			"Keys added since v0.5.0 are stable; none is experimental.",
			"Since v0.5.0, no new key may be experimental unless introduced after v1.0.0.",
			"Since v0.5.0, keys must not start as experimental.",
			"No key added since v0.5.0 may start as experimental.",
			"Keys added since v0.5.0 must be stable, not experimental.",
			"Keys added in `v0.5.0+` may not start as `experimental`.",
			"Keys added since `v0.5.0` are stable; they may not start as `experimental`.",
			"Keys added since v0.5.0 are stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0 are stable, while keys introduced after v1.0.0 may start as experimental.",
			"Keys added since v0.5.0 are stable, except keys introduced after v1.0.0 may start as experimental.",
			"Keys added since v0.5.0 are stable; those added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0 are stable; keys added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0 are stable, and keys introduced after v1.0.0 may start as experimental.",
			"No key added in v0.5.0 and all later releases may start as experimental.",
			"Keys added since v0.5.0 are stable, whereas keys added in v1.0.1+ may start as experimental.",
			"Keys added since v0.5.0 are stable, while keys introduced in v2.0.0 may start as experimental.",
			"Keys added since v0.5.0 are stable, whereas post-v1.0.0 keys may start as experimental.",
			"Keys that are added since v0.5.0 are stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0 (which are opt-in) are stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0, while opt-in, are stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0 are stable, whereas newer keys added in v1.1.0+ may start as experimental.",
		} {
			if hasOpenEndedV050ExperimentalClaim(okSentence) {
				t.Errorf("hasOpenEndedV050ExperimentalClaim falsely matched valid sentence %q", okSentence)
			}
		}
		for _, badSentence := range []string{
			"Keys added since v0.5.0 may start as experimental.",
			"Keys added in `v0.5.0` or later start as `experimental`.",
			"Keys introduced since `v0.5.0` start as `experimental`.",
			"Keys added in v0.5.0+ start as experimental.",
			"A key added in v0.5.0+ starts as experimental.",
			"Keys from v0.5.0 or later may be experimental.",
			"Keys from v0.5.0 onwards (including v1.0.0) may be experimental.",
			"Keys from v0.5.0 forward may be experimental.",
			"Keys in v0.5.0 forwards may start as experimental.",
			"Keys in v0.5.0 and beyond may start as experimental.",
			"Keys from v0.5.0 or beyond may start as experimental.",
			"Keys in v0.5.0 or any subsequent release may start as experimental.",
			"Keys in v0.5.0 or any newer release may start as experimental.",
			"An option from v0.5.0 on begins as experimental.",
			"Keys introduced in v0.5.0 and later may start as experimental.",
			"Keys added in v0.5.0 or newer may start as experimental.",
			"As of v0.5.0, new keys may start as experimental.",
			"Keys added after v0.5.0 may start as experimental.",
			"Starting in v0.5.0, new keys may start as experimental.",
			"Starting at v0.5.0, new keys may start as experimental.",
			"Starting from v0.5.0, new keys may start as experimental.",
			"Beginning with v0.5.0, new keys may start as experimental.",
			"Beginning in v0.5.0, new keys may start as experimental.",
			"Beginning at v0.5.0, new keys may start as experimental.",
			"Beginning from v0.5.0, new keys may start as experimental.",
			"Keys >= v0.5.0 may be experimental.",
			"Keys >=v0.5.0 may be experimental.",
			"Post-v0.5.0 keys may start as experimental.",
			"Post-v0.5.x keys may start as experimental.",
			"Keys added in v0.5.x or later may be experimental.",
			"Keys added since v0.5.0 such as write.backpressure.enabled may start as experimental.",
			"Keys added since v0.5.0 such as routing.* may start as experimental.",
			"Keys added since v0.5.0 have no stability guarantee and may start as experimental.",
			"Since v0.5.0, keys with no default may start as experimental.",
			"No key was removed since v0.5.0 but new keys may start as experimental.",
			"No key was removed since v0.5.0 and new keys may start as experimental.",
			"Keys added since v0.5.0 are not frozen; they may start as experimental.",
			"Keys added since v0.5.0 are opt-in; these keys may start as experimental.",
			"Keys added since v0.5.0 are opt-in; those may start as experimental.",
			"Keys added since v0.5.0 are opt-in; such keys may start as experimental.",
			"Keys from v0.5.0 or later are not guaranteed stable and may start as experimental.",
			"Keys from v0.5.0 or later may start as experimental, while no other key may be experimental.",
			"Keys added since v0.5.0 may start as experimental, whereas earlier keys cannot be experimental.",
			"Since v0.5.0, stable keys cannot be experimental, while opt-in keys from v0.5.0 or later may start as experimental.",
			"Keys added after v0.5.0 cannot be experimental by default but may start as experimental when opt-in.",
			"Since v0.5.0, no new key may be experimental unless introduced after v1.0.0, but keys from v0.5.0 or later may start as experimental.",
			"Keys added in v0.5.0 and all later releases may start as experimental.",
			"Keys added in v0.5.0 and all future releases may start as experimental.",
			"Keys added in v0.5.0 and all subsequent releases may start as experimental.",
			"Keys added in v0.5.0 or any future release may start as experimental.",
			"Keys added since v0.5.0 are stable, whereas keys added in v1.0.0+ may start as experimental.",
			"Keys may start as experimental, but only if added since v0.5.0.",
			"Keys added since v0.5.0 are stable, but until v2.0.0 they may start as experimental.",
			"Keys added since v0.5.0 are opt-in, but they may start as experimental until v2.0.0.",
			"Keys added since v0.5.0 are opt-in, but may start as experimental and graduate in v1.1.0.",
			"Keys added since v0.5.0 are opt-in, while keys targeting schema v1.1.0 may start as experimental.",
			"Keys added since v0.5.0 are stable, and new keys may start as experimental.",
			"Keys added since v0.5.0, and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0, and keys added in v1.1.0, may start as experimental.",
			"Keys added since v0.5.0, and those added after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or earlier may start as experimental.",
			"Keys added since v0.5.0 are stable, whereas keys added in v1.0.x may start as experimental.",
			"Keys that are added since v0.5.0, and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0 (which are opt-in), and keys introduced after v1.0.0, may start as experimental.",
			"Keys that are added since v0.5.0 and remain opt-in, and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0, while opt-in, and keys introduced in v1.1.0, may start as experimental.",
			"Keys added since v0.5.0 are stable; they may start as experimental just like keys added in v1.1.0.",
			"Keys added since v0.5.0 are opt-in, but they may start as experimental, as can keys added in v1.1.0.",
			"Keys added since v0.5.0 are stable, but those keys, like keys added in v1.1.0, may start as experimental.",
			"Keys added since v0.5.0 shipped before GA; they, and keys introduced in v1.1.0 remain experimental.",
			"Keys added since v0.5.0 are stable, whereas keys added in v1.1.0+ and those keys may start as experimental.",
			"Keys added since v0.5.0 are stable, while keys added in v1.1.0+ and keys added since v0.5.0 may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or any earlier release may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or in earlier releases may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 and below may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or lower may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or previous releases may start as experimental.",
			"Keys added after v1.0.0 may start as experimental, and so may keys added since v0.5.0.",
			"Keys added after v1.0.0 may start as experimental; so may keys added since v0.5.0.",
			"Keys added in v1.1.0 may start as experimental, and keys added since v0.5.0 can too.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 may start as experimental, and so may they.",
			"Keys that are added since v0.5.0 but remain opt-in, and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0, while being opt-in, and keys introduced in v1.1.0, may start as experimental.",
			"Keys added since v0.5.0 (defaults are opt-in), and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0 (which are opt-in, and have defaults), and keys introduced after v1.0.0, may start as experimental.",
			"Keys that are stable since v0.5.0, and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0 (which are stable, and opt-in), and keys introduced after v1.0.0, may start as experimental.",
			"Keys added since v0.5.0 (which may start as experimental) are stable.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or v0.5.0 may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0, as well as older keys, may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 or any release before it may start as experimental.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0, including the v0.5.0 ones, may start as experimental.",
			"Most keys added since v0.5.0 are stable, but keys added in v1.1.0 may start as experimental, and a few keys added since v0.5.0 may follow suit.",
			"Most keys added since v0.5.0 are stable, but keys added in v1.1.0 may start as experimental; ditto for a few keys added since v0.5.0.",
			"Not all keys added since v0.5.0 are stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Few keys added since v0.5.0 are stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Keys added since v0.5.0 are not stable, whereas keys added in v1.1.0+ may start as experimental.",
			"Keys added in v1.1.0 may start as experimental, and keys added since v0.5.0 may follow suit.",
			"Keys added since v0.5.0 are stable, but keys added in v1.1.0 may start as experimental; older keys may too.",
			"Keys added since v0.5.0 are stable, whereas keys added in v1.1.0+ may start as experimental and older keys too.",
		} {
			if !hasOpenEndedV050ExperimentalClaim(badSentence) {
				t.Errorf("hasOpenEndedV050ExperimentalClaim failed to catch open-ended sentence %q", badSentence)
			}
		}

		// End-to-end check on docs/migration.md for dropped paraphrases and valid
		// historical / negation wording inside ### Policy.
		const anchor = "The 11 `v0.5.0` opt-in keys grandfathered as `experimental` at `v1.0.0` are"
		for _, badLead := range []string{
			"Keys introduced in `v0.5.0` and later may start as `experimental`, as",
			"Keys added in `v0.5.0` or newer may start as `experimental`, as",
			"As of `v0.5.0`, new keys may start as `experimental`, as",
			"Keys added after `v0.5.0` may start as `experimental`, as",
			"Starting in `v0.5.0`, new keys may start as `experimental`, as",
		} {
			badDoc := mustReplace(t, doc, anchor, badLead, 1)
			if probs := experimentalKeyDeprecationProblems(badDoc); len(probs) == 0 {
				t.Errorf("expected open-ended lead %q to fail experimentalKeyDeprecationProblems", badLead)
			}
		}

		historicalDoc := mustReplace(
			t,
			doc,
			anchor,
			"In `v0.5.0`, 11 opt-in keys were added as `experimental`; they are",
			1,
		)
		if probs := experimentalKeyDeprecationProblems(historicalDoc); len(probs) != 0 {
			t.Fatalf("finite historical v0.5.0 sentence should pass, got %v", probs)
		}

		// Valid negation wording inside ### Policy must also pass end-to-end.
		negationDoc := mustReplace(
			t,
			doc,
			"No other pre-`v1.0.0` or `v1.0.0` keys may be `experimental`",
			"Since `v0.5.0`, no new key may be `experimental` unless introduced after `v1.0.0`",
			1,
		)
		if probs := experimentalKeyDeprecationProblems(negationDoc); len(probs) != 0 {
			t.Fatalf("valid negation sentence should pass, got %v", probs)
		}
	})
}

func extractSQLCodeBlocks(md string) []string {
	var blocks []string
	var buf strings.Builder
	inSQL := false
	for line := range strings.SplitSeq(normalizeEOL(md), "\n") {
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

var (
	migrationHeadingRe     = regexp.MustCompile(`^#{1,6}\s+(.*?)\s*$`)
	migrationAnchorDropRe  = regexp.MustCompile(`[^a-z0-9 _-]`)
	migrationAnchorSpaceRe = regexp.MustCompile(` `)
)

func extractH3Section(doc, heading string) (string, bool) {
	doc = normalizeEOL(doc)
	padded := "\n" + doc
	marker := "\n" + heading + "\n"
	idx := strings.Index(padded, marker)
	if idx < 0 {
		return "", false
	}
	rest := padded[idx+len(marker):]
	if nextH3 := strings.Index(rest, "\n### "); nextH3 >= 0 {
		rest = rest[:nextH3]
	}
	if nextH2 := strings.Index(rest, "\n## "); nextH2 >= 0 {
		rest = rest[:nextH2]
	}
	return rest, true
}

// leadingFenceRun reports a CommonMark §4.5 opening/closing fence run (at most
// 3 leading spaces, never 4+ spaces or any tab in the leading indentation) and
// the remainder after the fence characters. Keep in exact parity with
// config_inventory_test.go.
func leadingFenceRun(line string) (byte, int, string) {
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
		if indent > 3 {
			return 0, 0, ""
		}
	}
	rest := line[indent:]
	if rest == "" || (rest[0] != '`' && rest[0] != '~') {
		return 0, 0, ""
	}
	ch := rest[0]
	n := 0
	for n < len(rest) && rest[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, ""
	}
	return ch, n, rest[n:]
}

func markdownHeadingAnchors(doc string) map[string]struct{} {
	out := make(map[string]struct{})
	seen := make(map[string]int)
	var fenceChar byte
	fenceLen := 0
	for line := range strings.SplitSeq(normalizeEOL(doc), "\n") {
		ch, n, rest := leadingFenceRun(line)
		if fenceLen == 0 {
			if n >= 3 {
				// Backtick info strings cannot contain backticks per CommonMark.
				if ch != '`' || !strings.ContainsRune(rest, '`') {
					fenceChar = ch
					fenceLen = n
					continue
				}
			}
		} else {
			if ch == fenceChar && n >= fenceLen && strings.TrimSpace(rest) == "" {
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}
		m := migrationHeadingRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		title := strings.ReplaceAll(m[1], "`", "")
		slug := migrationAnchorDropRe.ReplaceAllString(strings.ToLower(title), "")
		slug = migrationAnchorSpaceRe.ReplaceAllString(slug, "-")
		if n := seen[slug]; n > 0 {
			out[fmt.Sprintf("%s-%d", slug, n)] = struct{}{}
		} else {
			out[slug] = struct{}{}
		}
		seen[slug]++
	}
	return out
}

const (
	v1_0_0FrozenTotalKeys        = 122
	v1_0_0FrozenStableKeys       = 105
	v1_0_0FrozenExperimentalKeys = 17
)

var changelogV1_0_0HeadingRe = regexp.MustCompile(`^##[ \t]+\[v?1\.0\.0\][ \t]+-[ \t]+\d{4}-\d{2}-\d{2}\b`)

// asciiLower lowercases ASCII A-Z byte-for-byte so len(asciiLower(s)) == len(s)
// for every UTF-8 input (including multi-byte runes whose Unicode lowercase
// changes byte length, such as U+212A Kelvin sign). Keep in exact parity with
// config_inventory_test.go.
func asciiLower(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(s)
			}
			b[i] = c + ('a' - 'A')
		}
	}
	if b == nil {
		return s
	}
	return string(b)
}

// advanceMarkdownBlockState updates HTML-comment and <pre> block state across
// one line outside fenced code blocks, ignoring CommonMark §4.4 indented code
// lines (4+ spaces or leading tab; list-item continuation indentation is not
// tracked) when not already inside a comment or <pre> block, and skipping
// matched inline backtick code spans so literal `<!--` or `<pre>` tokens in
// prose do not blind later lines. Keep in exact parity with
// config_inventory_test.go.
func advanceMarkdownBlockState(line string, inHTMLComment, inPreBlock bool) (bool, bool) {
	if !inHTMLComment && !inPreBlock {
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent >= 4 || (indent < len(line) && line[indent] == '\t') {
			return false, false
		}
	}
	lower := asciiLower(line)
	for i := 0; i < len(line); {
		if inHTMLComment {
			end := strings.Index(line[i:], "-->")
			if end < 0 {
				return true, inPreBlock
			}
			inHTMLComment = false
			i += end + 3
			continue
		}
		if inPreBlock {
			end := strings.Index(lower[i:], "</pre>")
			if end < 0 {
				return false, true
			}
			inPreBlock = false
			i += end + len("</pre>")
			continue
		}
		if line[i] == '`' {
			k := 0
			for i+k < len(line) && line[i+k] == '`' {
				k++
			}
			j := i + k
			closed := false
			for j < len(line) {
				if line[j] != '`' {
					j++
					continue
				}
				m := 0
				for j+m < len(line) && line[j+m] == '`' {
					m++
				}
				if m == k {
					i = j + m
					closed = true
					break
				}
				j += m
			}
			if !closed {
				i += k
			}
			continue
		}
		if strings.HasPrefix(line[i:], "<!--") {
			inHTMLComment = true
			i += 4
			continue
		}
		if strings.HasPrefix(lower[i:], "<pre") && i+4 < len(lower) && (lower[i+4] == '>' || lower[i+4] == ' ' || lower[i+4] == '\t') {
			if gt := strings.IndexByte(lower[i+4:], '>'); gt >= 0 {
				inPreBlock = true
				i += 4 + gt + 1
				continue
			}
		}
		i++
	}
	return inHTMLComment, inPreBlock
}

func changelogHasV1_0_0Tag(changelogDoc string) bool {
	var fenceChar byte
	fenceLen := 0
	inHTMLComment := false
	inPreBlock := false
	for line := range strings.SplitSeq(normalizeEOL(changelogDoc), "\n") {
		ch, n, rest := leadingFenceRun(line)
		if fenceLen == 0 {
			if !inHTMLComment && !inPreBlock && n >= 3 && (ch != '`' || !strings.ContainsRune(rest, '`')) {
				fenceChar = ch
				fenceLen = n
				continue
			}
		} else {
			if ch == fenceChar && n >= fenceLen && strings.TrimSpace(rest) == "" {
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}
		if !inHTMLComment && !inPreBlock && changelogV1_0_0HeadingRe.MatchString(line) {
			return true
		}
		inHTMLComment, inPreBlock = advanceMarkdownBlockState(line, inHTMLComment, inPreBlock)
	}
	return false
}

func isSinceAtOrBeforeV1_0_0(since string) (bool, error) {
	ver, ok := strings.CutPrefix(strings.TrimSpace(since), "v")
	if !ok {
		return false, fmt.Errorf("invalid Since version %q: missing v prefix", since)
	}
	parts := strings.Split(ver, ".")
	if len(parts) != 3 {
		return false, fmt.Errorf("invalid Since version %q: want vMAJOR.MINOR.PATCH", since)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || major < 0 || minor < 0 || patch < 0 {
		return false, fmt.Errorf("invalid Since version %q: non-numeric semver component", since)
	}
	return major < 1 || (major == 1 && minor == 0 && patch == 0), nil
}

// parseV1_0_0InventoryTableCounts parses the ## Keys table in
// docs/config-inventory.md and counts rows with Since <= v1.0.0 so additive
// post-GA keys (Since > v1.0.0) never shift the historical v1.0.0 GA freeze
// totals.
func parseV1_0_0InventoryTableCounts(inventoryDoc string) (total, stable, experimental int, err error) {
	lines := strings.Split(normalizeEOL(inventoryDoc), "\n")
	inKeysSection := false
	inTable := false
	sawSeparator := false
	for idx, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if !inKeysSection {
			if trimmed == "## Keys" {
				inKeysSection = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			break
		}
		if !inTable {
			if strings.HasPrefix(trimmed, "| Key |") {
				inTable = true
			}
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			if sawSeparator {
				break
			}
			continue
		}
		if !sawSeparator {
			sawSeparator = true
			continue
		}
		cells := strings.Split(trimmed, "|")
		if len(cells) < 7 {
			return 0, 0, 0, fmt.Errorf("docs/config-inventory.md:%d: malformed ## Keys table row", idx+1)
		}
		atOrBeforeV1, err := isSinceAtOrBeforeV1_0_0(cells[4])
		if err != nil {
			return 0, 0, 0, fmt.Errorf("docs/config-inventory.md:%d: %w", idx+1, err)
		}
		if !atOrBeforeV1 {
			continue
		}
		switch strings.TrimSpace(cells[5]) {
		case "stable":
			stable++
			total++
		case "experimental":
			experimental++
			total++
		default:
			return 0, 0, 0, fmt.Errorf("docs/config-inventory.md:%d: unexpected Stability %q", idx+1, strings.TrimSpace(cells[5]))
		}
	}
	if !inKeysSection || !inTable || total == 0 {
		return 0, 0, 0, fmt.Errorf("docs/config-inventory.md missing ## Keys table rows with Since <= v1.0.0")
	}
	return total, stable, experimental, nil
}

func v1_0_0GAFreezeAndEmbedProblems(migrationDoc, inventoryDoc, contribDoc, stagingDoc, changelogDoc string) []string {
	var problems []string

	var invTotal, invStable, invExp int
	var invErr error
	if changelogHasV1_0_0Tag(changelogDoc) {
		invTotal = v1_0_0FrozenTotalKeys
		invStable = v1_0_0FrozenStableKeys
		invExp = v1_0_0FrozenExperimentalKeys
	} else {
		invTotal, invStable, invExp, invErr = parseV1_0_0InventoryTableCounts(inventoryDoc)
		if invErr != nil {
			problems = append(problems, invErr.Error())
		} else if invTotal != v1_0_0FrozenTotalKeys || invStable != v1_0_0FrozenStableKeys || invExp != v1_0_0FrozenExperimentalKeys {
			problems = append(problems, fmt.Sprintf(
				"v1_0_0Frozen* constants (%d/%d/%d) and CONTRIBUTING.md tag-time freeze snapshot must match docs/config-inventory.md Since <= v1.0.0 counts (%d/%d/%d) before v1.0.0 is tagged",
				v1_0_0FrozenTotalKeys, v1_0_0FrozenStableKeys, v1_0_0FrozenExperimentalKeys,
				invTotal, invStable, invExp,
			))
		}
	}

	gaSec, ok := extractH3Section(migrationDoc, "### v1.0.0 GA configuration freeze and deprecation audit")
	if !ok {
		problems = append(problems, `docs/migration.md missing heading "### v1.0.0 GA configuration freeze and deprecation audit"`)
	} else {
		gaNorm := strings.Join(strings.Fields(gaSec), " ")
		wantGA := []string{
			"**0** configuration keys",
			"**0** keys are eligible",
			"`deprecatedConfigKeys`",
			"N+2",
			"six months",
			"`v2.0.0`",
			"(config-inventory.md)",
		}
		if invErr == nil {
			wantGA = append([]string{
				fmt.Sprintf("**%d** configuration keys", invTotal),
				fmt.Sprintf("**%d** `stable` keys", invStable),
				fmt.Sprintf("**%d** `experimental` keys", invExp),
			}, wantGA...)
		}
		for _, want := range wantGA {
			if !strings.Contains(gaNorm, want) {
				problems = append(problems, fmt.Sprintf("docs/migration.md GA freeze section missing %q", want))
			}
		}
		if strings.Contains(strings.ToLower(gaNorm), "minor release") {
			problems = append(problems, `docs/migration.md GA freeze section must not say "minor release"`)
		}
	}

	contribNorm := strings.Join(strings.Fields(contribDoc), " ")
	if strings.Contains(strings.ToLower(contribNorm), "within the beta line") {
		problems = append(problems, `CONTRIBUTING.md must not retain stale "within the beta line" config stability wording`)
	}
	if !strings.Contains(contribNorm, "introduced after `v1.0.0`") {
		problems = append(problems, `CONTRIBUTING.md must state that new experimental keys are only introduced after `+"`v1.0.0`")
	}
	wantContribSnapshot := fmt.Sprintf("(%d total, %d `stable`, %d `experimental`)", v1_0_0FrozenTotalKeys, v1_0_0FrozenStableKeys, v1_0_0FrozenExperimentalKeys)
	if !strings.Contains(contribNorm, wantContribSnapshot) {
		problems = append(problems, fmt.Sprintf("CONTRIBUTING.md must pin the v1.0.0 freeze snapshot as %s", wantContribSnapshot))
	}

	embedSec, ok := extractH3Section(migrationDoc, "### Upstream 0.x Collector pass-through boundary")
	if !ok {
		problems = append(problems, `docs/migration.md missing heading "### Upstream 0.x Collector pass-through boundary"`)
	} else {
		embedNorm := strings.Join(strings.Fields(embedSec), " ")
		const (
			heading0x = "Upstream `0.x` Collector pass-throughs"
			heading1x = "Upstream `1.x` Collector pass-throughs"
		)
		for _, want := range []string{
			heading0x,
			heading1x,
			"`Config.TimeoutSettings`",
			"`exporterhelper.TimeoutConfig`",
			`named field with ` + "`mapstructure:\",squash\"`",
			"`Config.QueueSettings`",
			"`configoptional.Optional[exporterhelper.QueueBatchConfig]`",
			"`TelemetryViews(level configtelemetry.Level)`",
			"`Config.BackOffConfig`",
			"`configretry.BackOffConfig`",
			"`EndpointConfig.TLS`",
			"`configtls.ClientConfig`",
			"`CredentialsConfig.JSON`",
			"`RedactionConfig.HMACKey`",
			"`redaction.hmac_key`",
			"`configopaque.String`",
			"`./scripts/check_apidiff.sh`",
			"`--baseline HEAD`",
			"treats imported named types as opaque",
			"will not fail `./scripts/check_apidiff.sh`",
			"release notes",
		} {
			if !strings.Contains(embedNorm, want) {
				problems = append(problems, fmt.Sprintf("docs/migration.md upstream pass-through boundary section missing %q", want))
			}
		}
		if strings.Contains(strings.ToLower(embedNorm), "squash-embedded") {
			problems = append(problems, `docs/migration.md must describe Config.TimeoutSettings as a named field with mapstructure:",squash" (not "squash-embedded")`)
		}
		idx0x := strings.Index(embedNorm, heading0x)
		idx1x := strings.Index(embedNorm, heading1x)
		if idx0x >= 0 && idx1x > idx0x {
			part0x := embedNorm[idx0x:idx1x]
			part1x := embedNorm[idx1x:]
			for _, tok := range []string{"`Config.TimeoutSettings`", "`Config.QueueSettings`", "`TelemetryViews(level configtelemetry.Level)`"} {
				if !strings.Contains(part0x, tok) {
					problems = append(problems, fmt.Sprintf("docs/migration.md must classify %s under 0.x pass-throughs", tok))
				}
			}
			for _, tok := range []string{"`Config.BackOffConfig`", "`EndpointConfig.TLS`", "`CredentialsConfig.JSON`", "`RedactionConfig.HMACKey`"} {
				if !strings.Contains(part1x, tok) {
					problems = append(problems, fmt.Sprintf("docs/migration.md must classify %s under 1.x pass-throughs", tok))
				}
				if strings.Contains(part0x, tok) {
					problems = append(problems, fmt.Sprintf("docs/migration.md must not misclassify 1.x type %s under 0.x pass-throughs", tok))
				}
			}
		} else if idx0x >= 0 && idx1x >= 0 {
			problems = append(problems, fmt.Sprintf("docs/migration.md must list %q before %q", heading0x, heading1x))
		}

		type crossLink struct {
			targetFile string
			link       string
			anchor     string
			anchors    map[string]struct{}
		}
		contribAnchors := markdownHeadingAnchors(contribDoc)
		stagingAnchors := markdownHeadingAnchors(stagingDoc)
		for _, cl := range []crossLink{
			{
				targetFile: "CONTRIBUTING.md",
				link:       "(../CONTRIBUTING.md#go-module-api-and-0x-collector-embeds)",
				anchor:     "go-module-api-and-0x-collector-embeds",
				anchors:    contribAnchors,
			},
			{
				targetFile: "CONTRIBUTING.md",
				link:       "(../CONTRIBUTING.md#upstream-collector-pass-through-boundary)",
				anchor:     "upstream-collector-pass-through-boundary",
				anchors:    contribAnchors,
			},
			{
				targetFile: "docs/upstream/contrib-pr-staging.md",
				link:       "(upstream/contrib-pr-staging.md#design-of-the-wrapper)",
				anchor:     "design-of-the-wrapper",
				anchors:    stagingAnchors,
			},
			{
				targetFile: "docs/upstream/contrib-pr-staging.md",
				link:       "(upstream/contrib-pr-staging.md#risks)",
				anchor:     "risks",
				anchors:    stagingAnchors,
			},
		} {
			if !strings.Contains(embedNorm, cl.link) {
				problems = append(problems, fmt.Sprintf("docs/migration.md upstream pass-through boundary section missing cross-link %q", cl.link))
			}
			if _, exists := cl.anchors[cl.anchor]; !exists {
				problems = append(problems, fmt.Sprintf("cross-link target %s missing heading anchor #%s", cl.targetFile, cl.anchor))
			}
		}
	}

	return problems
}

func mustReplace(t *testing.T, s, old, repl string, n int) string {
	t.Helper()
	if n > 0 {
		if got := strings.Count(s, old); got != n {
			t.Fatalf("strings.Count(%q) = %d, want exact %d before Replace(..., %q)", old, got, n, repl)
		}
	}
	out := strings.Replace(s, old, repl, n)
	if out == s {
		t.Fatalf("strings.Replace(%q -> %q, n=%d) did not modify input", old, repl, n)
	}
	return out
}

func mustReplaceWhitespaceFlex(t *testing.T, s, phrase, repl string) string {
	t.Helper()
	fields := strings.Fields(phrase)
	if len(fields) == 0 {
		t.Fatal("mustReplaceWhitespaceFlex called with empty phrase")
	}
	quoted := make([]string, len(fields))
	for i, f := range fields {
		quoted[i] = regexp.QuoteMeta(f)
	}
	re := regexp.MustCompile(strings.Join(quoted, `\s+`))
	matches := re.FindAllStringIndex(s, -1)
	if len(matches) != 1 {
		t.Fatalf("whitespace-flexible match count for %q = %d, want exact 1", phrase, len(matches))
	}
	return s[:matches[0][0]] + repl + s[matches[0][1]:]
}

// syntheticV1_0_0InventoryDoc builds a minimal, hermetic docs/config-inventory.md
// fixture with the exact v1.0.0 GA freeze counts (122 total: 105 stable, 17
// experimental, all Since <= v1.0.0) so synthetic subtests remain independent
// of future post-v1.0.0 key graduations or default changes in the live doc.
func syntheticV1_0_0InventoryDoc() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Configuration inventory\n\nThe exporter declares **%d keys**: %d stable and **%d experimental**.\n\n",
		v1_0_0FrozenTotalKeys, v1_0_0FrozenStableKeys, v1_0_0FrozenExperimentalKeys)
	b.WriteString("## Keys\n\n")
	b.WriteString("| Key | Type | Default | Since | Stability | Notes |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for i := 1; i <= v1_0_0FrozenStableKeys; i++ {
		fmt.Fprintf(&b, "| `synthetic.stable_%03d` | `string` | `\"\"` | v0.1.0 | stable | Synthetic stable key. |\n", i)
	}
	for i := 1; i <= v1_0_0FrozenExperimentalKeys; i++ {
		fmt.Fprintf(&b, "| `synthetic.experimental_%02d` | `time.Duration` | `15m0s` | v0.5.0 | experimental | Synthetic experimental key. |\n", i)
	}
	b.WriteString("\n## Deprecated keys\n\n")
	b.WriteString("| Old key | Replacement | Deprecated in | Earliest removal | Migration anchor |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	b.WriteString("| none | | | | |\n")
	return b.String()
}

func TestMigrationDocsV1_0_0GAFreezeAndEmbedCrossLinks(t *testing.T) {
	migrationDoc := testsupport.ReadRepoText(t, filepath.Join("docs", "migration.md"))
	inventoryDoc := testsupport.ReadRepoText(t, filepath.Join("docs", "config-inventory.md"))
	contribDoc := testsupport.ReadRepoText(t, "CONTRIBUTING.md")
	stagingDoc := testsupport.ReadRepoText(t, filepath.Join("docs", "upstream", "contrib-pr-staging.md"))
	changelogDoc := testsupport.ReadRepoText(t, "CHANGELOG.md")

	for _, p := range v1_0_0GAFreezeAndEmbedProblems(migrationDoc, inventoryDoc, contribDoc, stagingDoc, changelogDoc) {
		t.Error(p)
	}

	// Synthetic subtests below use explicit hermetic CHANGELOG and inventory
	// fixtures so tagging ## [1.0.0] in CHANGELOG.md or graduating an
	// experimental key in live docs/config-inventory.md never breaks them.
	const (
		untaggedChangelog     = "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-12-01\n"
		taggedChangelog       = "# Changelog\n\n## [Unreleased]\n\n## [1.0.0] - 2027-01-15\n\n### Changed\n- Initial GA release.\n"
		syntheticExpAnchorRow = "| `synthetic.experimental_17` | `time.Duration` | `15m0s` | v0.5.0 | experimental |"
	)
	syntheticInventory := syntheticV1_0_0InventoryDoc()

	t.Run("changelogHasV1_0_0Tag_ignores_fences_comments_and_indentation", func(t *testing.T) {
		doc := strings.Join([]string{
			"# Changelog",
			"",
			"## [Unreleased]",
			"  ## [1.0.0] - 2027-01-15",
			"<!-- ## [1.0.0] - 2027-01-15 -->",
			"<!-- c -->## [1.0.0] - 2027-01-15",
			"<!--",
			"## [1.0.0] - 2027-01-15",
			"-->## [1.0.0] - 2027-01-15",
			"```markdown",
			"## [1.0.0] - 2027-01-15",
			"```",
			"~~~",
			"## [1.0.0] - 2027-01-15",
			"~~~",
			"<pre>",
			"## [1.0.0] - 2027-01-15",
			"</pre>",
		}, "\n")
		for _, tc := range []struct {
			name string
			in   string
		}{
			{name: "indented_commented_fenced_pre", in: doc},
			{name: "form_feed_whitespace", in: "# Changelog\n##\f[1.0.0] - 2027-01-15\n"},
			{name: "cr_inside_heading", in: "## [1.0.0]\r - 2027-01-15\n"},
			{name: "prerelease_rc_tag", in: "# Changelog\n## [1.0.0-rc.1] - 2027-01-15\n"},
			{name: "mismatched_tilde_does_not_close_backtick_fence", in: "# Changelog\n```markdown\n~~~\n## [1.0.0] - 2027-01-15\n```\n"},
			{name: "kelvin_and_ohm_unicode_inside_pre_block", in: "# Changelog\n\u212aa<PRE>\n## [1.0.0] - 2027-01-15\n\u2126</PRE>\n"},
			{name: "three_space_indented_html_comment_masks_heading", in: "# Changelog\n   <!--\n## [1.0.0] - 2027-01-15\n   -->\n"},
		} {
			if changelogHasV1_0_0Tag(tc.in) {
				t.Fatalf("changelogHasV1_0_0Tag must return false for %s", tc.name)
			}
		}
		for _, tc := range []struct {
			name string
			in   string
		}{
			{name: "tagged_changelog", in: taggedChangelog},
			{name: "after_closed_blocks", in: doc + "\n\n## [1.0.0] - 2027-01-15\n"},
			{name: "lone_cr_eol", in: "# Changelog\r## [1.0.0] - 2027-01-15\r"},
			{name: "inline_code_span_html_comment", in: "# Changelog\n## [Unreleased]\n- Fixed `<!--` parser edge case.\n\n## [1.0.0] - 2027-01-15\n"},
			{name: "fence_marker_inside_html_comment", in: "# Changelog\n<!--\n```\n-->\n## [1.0.0] - 2027-01-15\n"},
			{name: "inline_triple_backtick_code_span", in: "# Changelog\n```code```\n## [1.0.0] - 2027-01-15\n"},
			{name: "four_space_indented_fence", in: "# Changelog\n    ```yaml\n## [1.0.0] - 2027-01-15\n"},
			{name: "tab_indented_fence", in: "# Changelog\n\t```yaml\n## [1.0.0] - 2027-01-15\n"},
			{name: "space_tab_indented_fence", in: "# Changelog\n \t```yaml\n## [1.0.0] - 2027-01-15\n"},
			{name: "three_spaces_tab_indented_fence", in: "# Changelog\n   \t```yaml\n## [1.0.0] - 2027-01-15\n"},
			{name: "kelvin_and_ohm_unicode_closed_pre_block", in: "# Changelog\n\u212aa<PRE>\nignored\n\u2126</PRE>\n## [1.0.0] - 2027-01-15\n"},
			{name: "kelvin_unicode_before_heading", in: "# Changelog\n\u212aa\n## [1.0.0] - 2027-01-15\n"},
			{name: "four_space_indented_pre_does_not_mask_heading", in: "# Changelog\n    <pre>\n## [1.0.0] - 2027-01-15\n"},
			{name: "four_space_indented_html_comment_does_not_mask_heading", in: "# Changelog\n    <!--\n## [1.0.0] - 2027-01-15\n"},
			{name: "tab_indented_html_comment_does_not_mask_heading", in: "# Changelog\n\t<!--\n## [1.0.0] - 2027-01-15\n"},
			{name: "space_tab_indented_pre_does_not_mask_heading", in: "# Changelog\n \t<pre>\n## [1.0.0] - 2027-01-15\n"},
			{name: "indented_closing_html_comment_and_pre", in: "# Changelog\n<!--\n    -->\n<pre>\n    </pre>\n## [1.0.0] - 2027-01-15\n"},
		} {
			if !changelogHasV1_0_0Tag(tc.in) {
				t.Fatalf("changelogHasV1_0_0Tag must return true for %s", tc.name)
			}
		}
	})

	t.Run("post_ga_v1_1_0_rows_do_not_change_v1_0_0_freeze_counts", func(t *testing.T) {
		// Adding Since: v1.1.0 rows (both stable and experimental) and updating
		// the present-tense inventory headline must leave the historical v1.0.0
		// GA freeze counts in docs/migration.md at 122 / 105 / 17.
		iDoc := mustReplace(
			t,
			syntheticInventory,
			"**122 keys**: 105 stable and **17 experimental**",
			"**124 keys**: 106 stable and **18 experimental**",
			1,
		)
		idx := strings.Index(iDoc, syntheticExpAnchorRow)
		if idx < 0 {
			t.Fatalf("missing anchor row %q in synthetic inventory fixture", syntheticExpAnchorRow)
		}
		lineEnd := strings.IndexByte(iDoc[idx:], '\n')
		if lineEnd < 0 {
			t.Fatalf("missing trailing newline after %q", syntheticExpAnchorRow)
		}
		insertAt := idx + lineEnd + 1
		iDoc = iDoc[:insertAt] +
			"| `write.post_ga_stable` | `bool` | `false` | v1.1.0 | stable | Post-GA additive stable key. |\n" +
			"| `write.post_ga_exp` | `bool` | `false` | v1.1.0 | experimental | Post-GA additive experimental key. |\n" +
			iDoc[insertAt:]

		if probs := v1_0_0GAFreezeAndEmbedProblems(migrationDoc, iDoc, contribDoc, stagingDoc, untaggedChangelog); len(probs) != 0 {
			t.Fatalf("post-GA Since > v1.0.0 rows must not shift v1.0.0 freeze counts, got %v", probs)
		}

		driftedMigration := mustReplace(t, migrationDoc, "**122**", "**123**", 1)
		probs := v1_0_0GAFreezeAndEmbedProblems(driftedMigration, iDoc, contribDoc, stagingDoc, untaggedChangelog)
		found := false
		for _, p := range probs {
			if strings.Contains(p, "**122** configuration keys") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("mutating docs/migration.md to 123 with v1.1.0 inventory rows must fail expecting 122, got %v", probs)
		}
	})

	t.Run("pre_ga_row_added_while_v1_0_0_untagged_breaks_migration_check", func(t *testing.T) {
		for _, since := range []string{"v0.5.0", "v1.0.0"} {
			t.Run("since_"+since, func(t *testing.T) {
				idx := strings.Index(syntheticInventory, syntheticExpAnchorRow)
				if idx < 0 {
					t.Fatalf("missing anchor row %q in synthetic inventory fixture", syntheticExpAnchorRow)
				}
				lineEnd := strings.IndexByte(syntheticInventory[idx:], '\n')
				if lineEnd < 0 {
					t.Fatalf("missing trailing newline after %q", syntheticExpAnchorRow)
				}
				insertAt := idx + lineEnd + 1
				iDoc := syntheticInventory[:insertAt] +
					fmt.Sprintf("| `write.pre_ga_extra` | `bool` | `false` | %s | stable | Extra pre-GA key. |\n", since) +
					syntheticInventory[insertAt:]

				probs := v1_0_0GAFreezeAndEmbedProblems(migrationDoc, iDoc, contribDoc, stagingDoc, untaggedChangelog)
				foundMigration, foundFrozen := false, false
				for _, p := range probs {
					if strings.Contains(p, "**123** configuration keys") {
						foundMigration = true
					}
					if strings.Contains(p, "v1_0_0Frozen* constants") {
						foundFrozen = true
					}
				}
				if !foundMigration || !foundFrozen {
					t.Fatalf("adding Since=%s row while v1.0.0 is untagged must report both migration (123) and v1_0_0Frozen* mismatch, got %v", since, probs)
				}

				// Even if docs/migration.md is bumped to 123/106, the untagged
				// check must clear the migration-doc count mismatch and fail
				// solely on v1_0_0Frozen* constants.
				bumpedMigration := mustReplace(t, migrationDoc, "**122**", "**123**", 1)
				bumpedMigration = mustReplace(t, bumpedMigration, "**105**", "**106**", 1)
				if bumpedMigration == migrationDoc {
					t.Fatal("bumping docs/migration.md to 123/106 did not modify document")
				}
				probs = v1_0_0GAFreezeAndEmbedProblems(bumpedMigration, iDoc, contribDoc, stagingDoc, untaggedChangelog)
				if len(probs) != 1 || !strings.Contains(probs[0], "v1_0_0Frozen* constants") {
					t.Fatalf("bumping docs/migration.md to 123/106 without updating v1_0_0Frozen* constants must leave only the v1_0_0Frozen* error, got %v", probs)
				}
			})
		}
	})

	t.Run("tagged_v1_0_0_pins_historical_freeze_against_experimental_graduation", func(t *testing.T) {
		graduatedInventory := mustReplace(
			t,
			syntheticInventory,
			syntheticExpAnchorRow,
			"| `synthetic.experimental_17` | `time.Duration` | `15m0s` | v0.5.0 | stable |",
			1,
		)

		if probs := v1_0_0GAFreezeAndEmbedProblems(migrationDoc, graduatedInventory, contribDoc, stagingDoc, taggedChangelog); len(probs) != 0 {
			t.Fatalf("tagged v1.0.0 must pin historical 122/105/17 freeze despite post-GA graduation, got %v", probs)
		}

		mutatedMigration := mustReplace(t, migrationDoc, "**105**", "**106**", 1)
		mutatedMigration = mustReplace(t, mutatedMigration, "**17**", "**16**", 1)
		probs := v1_0_0GAFreezeAndEmbedProblems(mutatedMigration, graduatedInventory, contribDoc, stagingDoc, taggedChangelog)
		found := false
		for _, p := range probs {
			if strings.Contains(p, "**105** `stable` keys") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("mutating historical v1.0.0 freeze after tag must fail expecting 105 stable, got %v", probs)
		}
	})

	t.Run("extractH3Section_rejects_h4_heading", func(t *testing.T) {
		doc := "#### v1.0.0 GA configuration freeze and deprecation audit\n\nbody\n"
		if _, ok := extractH3Section(doc, "### v1.0.0 GA configuration freeze and deprecation audit"); ok {
			t.Fatal("extractH3Section must not match an H4 heading for an H3 query")
		}
	})

	t.Run("markdownHeadingAnchors_handles_four_backtick_and_tilde_fences", func(t *testing.T) {
		doc := strings.Join([]string{
			"## Real Heading",
			"",
			"````markdown",
			"## Fenced Heading Inside Four Backticks",
			"```yaml",
			"# comment",
			"```",
			"## Still Inside Four Backticks",
			"````",
			"",
			"~~~markdown",
			"## Fenced Heading Inside Tildes",
			"~~~",
			"",
			"## After Fences",
		}, "\n")
		anchors := markdownHeadingAnchors(doc)
		if _, ok := anchors["real-heading"]; !ok {
			t.Fatalf("missing real-heading in %v", anchors)
		}
		if _, ok := anchors["after-fences"]; !ok {
			t.Fatalf("missing after-fences in %v", anchors)
		}
		for _, leaked := range []string{
			"fenced-heading-inside-four-backticks",
			"still-inside-four-backticks",
			"fenced-heading-inside-tildes",
		} {
			if _, ok := anchors[leaked]; ok {
				t.Fatalf("fenced heading %q leaked into anchors %v", leaked, anchors)
			}
		}
	})

	t.Run("rejects_mutations", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			target   string // "migration", "contrib", or "staging"
			old, rep string
			wantSubs string
		}{
			{
				name:     "missing_ga_freeze_heading",
				target:   "migration",
				old:      "### v1.0.0 GA configuration freeze and deprecation audit",
				rep:      "### Legacy configuration notes",
				wantSubs: "### v1.0.0 GA configuration freeze and deprecation audit",
			},
			{
				name:     "non_zero_retired_count",
				target:   "migration",
				old:      "**0** keys are eligible",
				rep:      "**3** keys are eligible",
				wantSubs: "**0** keys are eligible",
			},
			{
				name:     "stale_migration_total_count",
				target:   "migration",
				old:      "**122**",
				rep:      "**121**",
				wantSubs: "**122** configuration keys",
			},
			{
				name:     "inventory_table_stability_drift_breaks_migration_check",
				target:   "inventory",
				old:      syntheticExpAnchorRow,
				rep:      "| `synthetic.experimental_17` | `time.Duration` | `15m0s` | v0.5.0 | stable |",
				wantSubs: "**106** `stable` keys",
			},
			{
				name:     "contrib_reintroduced_within_the_beta_line",
				target:   "contrib",
				old:      "within the `v1.x` line",
				rep:      "within the beta line",
				wantSubs: "within the beta line",
			},
			{
				name:     "contrib_dropped_introduced_after_v1_0_0",
				target:   "contrib",
				old:      "introduced\n  after `v1.0.0`",
				rep:      "introduced\n  at any time",
				wantSubs: "introduced after `v1.0.0`",
			},
			{
				name:     "contrib_stale_v1_0_0_freeze_snapshot",
				target:   "contrib",
				old:      "(122 total, 105 `stable`, 17\n  `experimental`)",
				rep:      "(121 total, 104 `stable`, 17\n  `experimental`)",
				wantSubs: "(122 total, 105 `stable`, 17 `experimental`)",
			},
			{
				name:     "missing_hmac_key_passthrough",
				target:   "migration",
				old:      "`RedactionConfig.HMACKey`",
				rep:      "`RedactionConfig.Removed`",
				wantSubs: "`RedactionConfig.HMACKey`",
			},
			{
				name:     "misclassified_hmac_key_as_0x",
				target:   "migration",
				old:      "  - `TelemetryViews(level configtelemetry.Level)` (`configtelemetry.Level`,\n    `0.x` self-telemetry level filter)",
				rep:      "  - `TelemetryViews(level configtelemetry.Level)` (`configtelemetry.Level`,\n    `0.x` self-telemetry level filter)\n  - `RedactionConfig.HMACKey` (`configopaque.String`, `redaction.hmac_key`)",
				wantSubs: "must not misclassify 1.x type `RedactionConfig.HMACKey`",
			},
			{
				name:     "reintroduced_squash_embedded_wording",
				target:   "migration",
				old:      "named field with\n    `mapstructure:\",squash\"`",
				rep:      "squash-embedded\n    with `mapstructure:\",squash\"`",
				wantSubs: "squash-embedded",
			},
			{
				name:     "missing_timeout_embed_type",
				target:   "migration",
				old:      "`exporterhelper.TimeoutConfig`",
				rep:      "`Timeout`",
				wantSubs: "`exporterhelper.TimeoutConfig`",
			},
			{
				name:     "misclassified_backoff_as_0x",
				target:   "migration",
				old:      "  - `TelemetryViews(level configtelemetry.Level)` (`configtelemetry.Level`,\n    `0.x` self-telemetry level filter)",
				rep:      "  - `TelemetryViews(level configtelemetry.Level)` (`configtelemetry.Level`,\n    `0.x` self-telemetry level filter)\n  - `Config.BackOffConfig` (`configretry.BackOffConfig`)",
				wantSubs: "must not misclassify 1.x type `Config.BackOffConfig`",
			},
			{
				name:     "dropped_opaque_apidiff_caveat",
				target:   "migration",
				old:      "treats imported named types as opaque",
				rep:      "inspects imported struct fields",
				wantSubs: "treats imported named types as opaque",
			},
			{
				name:     "missing_contrib_boundary_link",
				target:   "migration",
				old:      "(../CONTRIBUTING.md#upstream-collector-pass-through-boundary)",
				rep:      "(../CONTRIBUTING.md#policy)",
				wantSubs: "../CONTRIBUTING.md#upstream-collector-pass-through-boundary",
			},
			{
				name:     "broken_contrib_target_heading",
				target:   "contrib",
				old:      "#### Upstream Collector pass-through boundary",
				rep:      "#### Upstream Collector renamed section",
				wantSubs: "#upstream-collector-pass-through-boundary",
			},
			{
				name:     "broken_staging_target_heading",
				target:   "staging",
				old:      "## Design of the wrapper",
				rep:      "## Wrapper overview",
				wantSubs: "#design-of-the-wrapper",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mDoc, iDoc, cDoc, sDoc := migrationDoc, syntheticInventory, contribDoc, stagingDoc
				switch tc.target {
				case "migration":
					mDoc = mustReplace(t, mDoc, tc.old, tc.rep, 1)
				case "inventory":
					iDoc = mustReplace(t, iDoc, tc.old, tc.rep, 1)
				case "contrib":
					cDoc = mustReplace(t, cDoc, tc.old, tc.rep, 1)
				case "staging":
					sDoc = mustReplace(t, sDoc, tc.old, tc.rep, 1)
				default:
					t.Fatalf("unknown mutation target %q", tc.target)
				}
				problems := v1_0_0GAFreezeAndEmbedProblems(mDoc, iDoc, cDoc, sDoc, untaggedChangelog)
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

		t.Run("swapped_list_labels", func(t *testing.T) {
			const (
				label0x = "Upstream `0.x` Collector pass-throughs"
				label1x = "Upstream `1.x` Collector pass-throughs"
			)
			if !strings.Contains(migrationDoc, label0x) || !strings.Contains(migrationDoc, label1x) {
				t.Fatalf("docs/migration.md missing expected list labels %q / %q", label0x, label1x)
			}
			swapped := strings.NewReplacer(label0x, label1x, label1x, label0x).Replace(migrationDoc)
			if swapped == migrationDoc {
				t.Fatal("mutation swapped_list_labels did not change docs/migration.md")
			}
			problems := v1_0_0GAFreezeAndEmbedProblems(swapped, syntheticInventory, contribDoc, stagingDoc, untaggedChangelog)
			want := `must list "Upstream ` + "`0.x`" + ` Collector pass-throughs" before "Upstream ` + "`1.x`" + ` Collector pass-throughs"`
			found := false
			for _, p := range problems {
				if strings.Contains(p, want) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected problem containing %q, got %v", want, problems)
			}
		})
	})
}
