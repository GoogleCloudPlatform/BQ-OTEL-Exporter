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
	if strings.Contains(strings.ToLower(policyNorm), "only the six aimd backpressure keys") {
		problems = append(problems, `docs/migration.md ### Policy must not contradict the 17-key v1.0.0 experimental inventory with "only the six AIMD backpressure keys"`)
	}
	if strings.Contains(strings.ReplaceAll(strings.ToLower(policyNorm), "`", ""), "v0.5.0 or later may also start as") {
		problems = append(problems, `docs/migration.md ### Policy must not say "v0.5.0 or later may also start as"; only the 17 settled keys remain experimental at v1.0.0 and new experimental keys require > v1.0.0`)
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
			wantSubs: "v0.5.0 or later may also start as",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mutated string
			if tc.name == "reintroduced_minor_releases_wording" || tc.name == "missing_routing_from_resource_attribute" || tc.name == "reintroduced_only_six_contradiction" || tc.name == "reintroduced_v050_or_later_contradiction" {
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

var (
	migrationHeadingRe     = regexp.MustCompile(`^#{1,6}\s+(.*?)\s*$`)
	migrationAnchorDropRe  = regexp.MustCompile(`[^a-z0-9 _-]`)
	migrationAnchorSpaceRe = regexp.MustCompile(` `)
)

func extractH3Section(doc, heading string) (string, bool) {
	doc = strings.ReplaceAll(doc, "\r\n", "\n")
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

func leadingFenceRun(s string) (byte, int) {
	if s == "" || (s[0] != '`' && s[0] != '~') {
		return 0, 0
	}
	ch := s[0]
	n := 0
	for n < len(s) && s[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0
	}
	return ch, n
}

func markdownHeadingAnchors(doc string) map[string]struct{} {
	out := make(map[string]struct{})
	seen := make(map[string]int)
	var fenceChar byte
	fenceLen := 0
	for line := range strings.SplitSeq(strings.ReplaceAll(doc, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		ch, n := leadingFenceRun(trimmed)
		if fenceLen == 0 {
			if n >= 3 {
				// Backtick info strings cannot contain backticks per CommonMark.
				if ch != '`' || !strings.ContainsRune(trimmed[n:], '`') {
					fenceChar = ch
					fenceLen = n
					continue
				}
			}
		} else {
			if ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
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

var inventoryCountSentenceRe = regexp.MustCompile(`\*\*(\d+) keys\*\*:\s+(\d+) stable and \*\*(\d+) experimental\*\*`)

func parseConfigInventoryCounts(inventoryDoc string) (total, stable, experimental int, err error) {
	norm := strings.Join(strings.Fields(inventoryDoc), " ")
	m := inventoryCountSentenceRe.FindStringSubmatch(norm)
	if m == nil {
		return 0, 0, 0, fmt.Errorf("docs/config-inventory.md missing live count sentence matching %q", inventoryCountSentenceRe.String())
	}
	total, err = strconv.Atoi(m[1])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse total count: %w", err)
	}
	stable, err = strconv.Atoi(m[2])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse stable count: %w", err)
	}
	experimental, err = strconv.Atoi(m[3])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse experimental count: %w", err)
	}
	if total != stable+experimental {
		return 0, 0, 0, fmt.Errorf("docs/config-inventory.md count mismatch: total=%d != stable(%d)+experimental(%d)", total, stable, experimental)
	}
	return total, stable, experimental, nil
}

func v1_0_0GAFreezeAndEmbedProblems(migrationDoc, inventoryDoc, contribDoc, stagingDoc string) []string {
	var problems []string

	invTotal, invStable, invExp, invErr := parseConfigInventoryCounts(inventoryDoc)
	if invErr != nil {
		problems = append(problems, invErr.Error())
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

func TestMigrationDocsV1_0_0GAFreezeAndEmbedCrossLinks(t *testing.T) {
	migrationDoc := testsupport.ReadRepoText(t, filepath.Join("docs", "migration.md"))
	inventoryDoc := testsupport.ReadRepoText(t, filepath.Join("docs", "config-inventory.md"))
	contribDoc := testsupport.ReadRepoText(t, "CONTRIBUTING.md")
	stagingDoc := testsupport.ReadRepoText(t, filepath.Join("docs", "upstream", "contrib-pr-staging.md"))

	for _, p := range v1_0_0GAFreezeAndEmbedProblems(migrationDoc, inventoryDoc, contribDoc, stagingDoc) {
		t.Error(p)
	}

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
				name:     "inventory_count_drift_breaks_migration_check",
				target:   "inventory",
				old:      "**122 keys**: 105 stable and **17 experimental**",
				rep:      "**123 keys**: 106 stable and **17 experimental**",
				wantSubs: "**123** configuration keys",
			},
			{
				name:     "missing_hmac_key_passthrough",
				target:   "migration",
				old:      "`RedactionConfig.HMACKey`",
				rep:      "`RedactionConfig.Removed`",
				wantSubs: "`RedactionConfig.HMACKey`",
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
				mDoc, iDoc, cDoc, sDoc := migrationDoc, inventoryDoc, contribDoc, stagingDoc
				switch tc.target {
				case "migration":
					mDoc = strings.Replace(mDoc, tc.old, tc.rep, 1)
					if mDoc == migrationDoc {
						t.Fatalf("mutation %s did not change docs/migration.md", tc.name)
					}
				case "inventory":
					iDoc = strings.Replace(iDoc, tc.old, tc.rep, 1)
					if iDoc == inventoryDoc {
						t.Fatalf("mutation %s did not change docs/config-inventory.md", tc.name)
					}
				case "contrib":
					cDoc = strings.Replace(cDoc, tc.old, tc.rep, 1)
					if cDoc == contribDoc {
						t.Fatalf("mutation %s did not change CONTRIBUTING.md", tc.name)
					}
				case "staging":
					sDoc = strings.Replace(sDoc, tc.old, tc.rep, 1)
					if sDoc == stagingDoc {
						t.Fatalf("mutation %s did not change docs/upstream/contrib-pr-staging.md", tc.name)
					}
				}
				problems := v1_0_0GAFreezeAndEmbedProblems(mDoc, iDoc, cDoc, sDoc)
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
			swapped := strings.NewReplacer(
				"Upstream `0.x` Collector pass-throughs", "Upstream `1.x` Collector pass-throughs",
				"Upstream `1.x` Collector pass-throughs", "Upstream `0.x` Collector pass-throughs",
			).Replace(migrationDoc)
			if swapped == migrationDoc {
				t.Fatal("mutation swapped_list_labels did not change docs/migration.md")
			}
			problems := v1_0_0GAFreezeAndEmbedProblems(swapped, inventoryDoc, contribDoc, stagingDoc)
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
