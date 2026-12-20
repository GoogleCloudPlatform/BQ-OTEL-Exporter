// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	tfTestProject      = "tf_test_project"
	tfTestDataset      = "tf_test_dataset"
	tfTestSpans        = "tf_test_spans"
	tfTestLogs         = "tf_test_logs"
	tfTestMetrics      = "tf_test_metrics"
	tfTestGenAISpans   = "tf_test_v_gen_ai_spans"
	tfTestGenAIMetrics = "tf_test_v_gen_ai_metrics"
	tfTestMCPSpans     = "tf_test_v_mcp_spans"
)

var terraformTableRefSubstitutions = map[string]string{
	"otel_spans":                tfTestSpans,
	"otel_logs":                 tfTestLogs,
	"otel_metrics":              tfTestMetrics,
	"otel_spans_dedup":          tfTestSpans + "_dedup",
	"otel_logs_dedup":           tfTestLogs + "_dedup",
	"otel_metrics_dedup":        tfTestMetrics + "_dedup",
	schema.GenAISpansViewName:   tfTestGenAISpans,
	schema.GenAIMetricsViewName: tfTestGenAIMetrics,
	schema.MCPSpansViewName:     tfTestMCPSpans,
}

var terraformExporterViewSubstitutions = strings.NewReplacer(
	"`"+tfTestProject+"."+tfTestDataset+"."+schema.GenAISpansViewName+"`", "`"+tfTestProject+"."+tfTestDataset+"."+tfTestGenAISpans+"`",
	"`"+tfTestProject+"."+tfTestDataset+"."+schema.GenAIMetricsViewName+"`", "`"+tfTestProject+"."+tfTestDataset+"."+tfTestGenAIMetrics+"`",
	"`"+tfTestProject+"."+tfTestDataset+"."+schema.MCPSpansViewName+"`", "`"+tfTestProject+"."+tfTestDataset+"."+tfTestMCPSpans+"`",
)

type terraformViewSpec struct {
	resource    string
	refs        []string
	query       string
	args        []any
	dedupSignal string
}

var terraformDedupViewSpecs = []terraformViewSpec{
	{resource: "otel_spans_dedup", refs: []string{"otel_spans"}, args: []any{tfTestProject, tfTestDataset, tfTestSpans}, dedupSignal: schema.SignalSpans},
	{resource: "otel_logs_dedup", refs: []string{"otel_logs"}, args: []any{tfTestProject, tfTestDataset, tfTestLogs}, dedupSignal: schema.SignalLogs},
	{resource: "otel_metrics_dedup", refs: []string{"otel_metrics"}, args: []any{tfTestProject, tfTestDataset, tfTestMetrics}, dedupSignal: schema.SignalMetrics},
}

var terraformCompanionViewSpecs = []terraformViewSpec{
	{resource: schema.SpansAsAllSpansViewName, refs: []string{"otel_spans_dedup"}, query: schema.SpansAsAllSpansViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
	{resource: schema.LogsAsAllLogsViewName, refs: []string{"otel_logs"}, query: schema.LogsAsAllLogsViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestLogs}},
	{resource: schema.GenAISpansViewName, refs: []string{"otel_spans_dedup"}, query: schema.GenAISpansViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
	{resource: schema.GenAILogsViewName, refs: []string{"otel_logs_dedup", "otel_spans_dedup"}, query: schema.GenAILogsViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestLogs, tfTestSpans}},
	{resource: schema.GenAIMetricsViewName, refs: []string{"otel_metrics_dedup"}, query: schema.GenAIMetricsViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestMetrics}},
	{resource: schema.GenAIMetricExemplarsViewName, refs: []string{schema.GenAIMetricsViewName, "otel_spans_dedup"}, query: schema.GenAIMetricExemplarsViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
	{resource: schema.GenAIModelCostsViewName, refs: []string{schema.GenAISpansViewName}, query: schema.GenAIModelCostsViewQuery, args: []any{tfTestProject, tfTestDataset}},
	{resource: schema.GenAISessionsViewName, refs: []string{schema.GenAISpansViewName}, query: schema.GenAISessionsViewQuery, args: []any{tfTestProject, tfTestDataset}},
	{resource: schema.GenAIToolUsageViewName, refs: []string{schema.GenAISpansViewName}, query: schema.GenAIToolUsageViewQuery, args: []any{tfTestProject, tfTestDataset}},
	{resource: schema.GenAIAgentTrajectoryViewName, refs: []string{schema.GenAISpansViewName}, query: schema.GenAIAgentTrajectoryViewQuery, args: []any{tfTestProject, tfTestDataset}},
	{resource: schema.MCPSpansViewName, refs: []string{"otel_spans_dedup"}, query: schema.MCPSpansViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
	{resource: schema.MCPToolUsageViewName, refs: []string{schema.MCPSpansViewName}, query: schema.MCPToolUsageViewQuery, args: []any{tfTestProject, tfTestDataset}},
	{resource: schema.ServiceSpansViewName, refs: []string{"otel_spans_dedup"}, query: schema.ServiceSpansViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
	{resource: schema.HTTPRequestsViewName, refs: []string{"otel_spans_dedup"}, query: schema.HTTPRequestsViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
	{resource: schema.ErrorSummaryViewName, refs: []string{"otel_spans_dedup"}, query: schema.ErrorSummaryViewQuery, args: []any{tfTestProject, tfTestDataset, tfTestSpans}},
}

func normalizeCompanionViewSQL(sql string) string {
	collapsed := strings.Join(strings.Fields(testsupport.StripSQLComments(sql)), " ")
	collapsed = strings.ReplaceAll(collapsed, "( ", "(")
	collapsed = strings.ReplaceAll(collapsed, " )", ")")
	return collapsed
}

func substituteTerraformQueryRefs(resource, rawQuery string, refs []string) (string, string) {
	if len(refs) == 0 {
		return "", fmt.Sprintf("%s has no expected Terraform table references configured", resource)
	}
	activeSQL := testsupport.StripSQLComments(rawQuery)
	pairs := make([]string, 0, 4+2*len(refs))
	pairs = append(pairs,
		"${var.project_id}", tfTestProject,
		"${google_bigquery_dataset.otel.dataset_id}", tfTestDataset,
	)
	for _, ref := range refs {
		sub, ok := terraformTableRefSubstitutions[ref]
		if !ok {
			return "", fmt.Sprintf("%s configures unknown Terraform table reference %q", resource, ref)
		}
		wantRef := "`${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table." + ref + ".table_id}`"
		if !strings.Contains(activeSQL, wantRef) {
			return "", fmt.Sprintf("%s must reference %s directly via Terraform resource interpolation", resource, wantRef)
		}
		pairs = append(pairs, "${google_bigquery_table."+ref+".table_id}", sub)
	}
	substituted := strings.NewReplacer(pairs...).Replace(activeSQL)
	if i := strings.Index(substituted, "${"); i >= 0 {
		return "", fmt.Sprintf("%s contains an unexpected Terraform interpolation near %q",
			resource, substituted[i:min(len(substituted), i+60)])
	}
	return substituted, ""
}

var tfSchemaVersionTernaryRE = regexp.MustCompile(`\$\{\s*var\.schema_version\s*==\s*"1\.1\.0"\s*\?\s*("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*")\s*\}`)

func evalTerraformSchemaVersionTernary(resource, rawSQL, schemaVersion string) (string, string) {
	var evalErr string
	rendered := tfSchemaVersionTernaryRE.ReplaceAllStringFunc(rawSQL, func(match string) string {
		if evalErr != "" {
			return match
		}
		parts := tfSchemaVersionTernaryRE.FindStringSubmatch(match)
		if len(parts) != 3 {
			evalErr = fmt.Sprintf("%s contains malformed var.schema_version ternary %q", resource, match)
			return match
		}
		trueLit, err := strconv.Unquote(parts[1])
		if err != nil {
			evalErr = fmt.Sprintf("%s has invalid true-branch string literal %s: %v", resource, parts[1], err)
			return match
		}
		falseLit, err := strconv.Unquote(parts[2])
		if err != nil {
			evalErr = fmt.Sprintf("%s has invalid false-branch string literal %s: %v", resource, parts[2], err)
			return match
		}
		if schemaVersion == "1.1.0" {
			return trueLit
		}
		return falseLit
	})
	return rendered, evalErr
}

func terraformViewSQLProblemForContract(mainTF string, tc terraformViewSpec, contract schema.Contract) string {
	block := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+tc.resource+`"`)
	if block == "" {
		return fmt.Sprintf("deploy/terraform/main.tf has no google_bigquery_table.%s resource", tc.resource)
	}
	rawQuery, ok := testsupport.TerraformHeredocAttribute(block, "query")
	if !ok {
		return fmt.Sprintf("google_bigquery_table.%s has no view query heredoc", tc.resource)
	}
	evalQuery := rawQuery
	var wantRaw string
	if tc.dedupSignal != "" {
		schemaVersion := "1.0.0"
		if contract == schema.ContractV1_1 {
			schemaVersion = "1.1.0"
		}
		var errMsg string
		evalQuery, errMsg = evalTerraformSchemaVersionTernary("google_bigquery_table."+tc.resource, rawQuery, schemaVersion)
		if errMsg != "" {
			return errMsg
		}
		if len(tc.args) < 3 {
			return fmt.Sprintf("terraformDedupViewSpecs[%q] missing table argument (got %d args)", tc.resource, len(tc.args))
		}
		tableName, ok := tc.args[2].(string)
		if !ok {
			return fmt.Sprintf("terraformDedupViewSpecs[%q] args[2] = %T, want string", tc.resource, tc.args[2])
		}
		var err error
		wantRaw, err = schema.DedupViewQueryForContract(contract, tc.dedupSignal, tfTestProject, tfTestDataset, tableName)
		if err != nil {
			return fmt.Sprintf("DedupViewQueryForContract(%s, %s): %v", contract, tc.dedupSignal, err)
		}
	} else {
		wantRaw = fmt.Sprintf(tc.query, tc.args...)
	}
	tfQuery, problem := substituteTerraformQueryRefs("google_bigquery_table."+tc.resource, evalQuery, tc.refs)
	if problem != "" {
		return problem
	}
	if tc.dedupSignal != "" && contract == schema.ContractV1 && strings.Contains(strings.ToLower(tfQuery), "is_truncated") {
		return fmt.Sprintf("Terraform view %s (schema_version=1.0.0) must not reference is_truncated", tc.resource)
	}
	got := normalizeCompanionViewSQL(tfQuery)
	want := normalizeCompanionViewSQL(terraformExporterViewSubstitutions.Replace(wantRaw))
	if got != want {
		return fmt.Sprintf("Terraform view %s SQL does not match exporter view SQL (%s):\n--- terraform ---\n%s\n--- exporter ---\n%s",
			tc.resource, contract, got, want)
	}
	return ""
}

func terraformViewSQLProblem(mainTF string, tc terraformViewSpec) string {
	if tc.dedupSignal != "" {
		for _, contract := range []schema.Contract{schema.ContractV1, schema.ContractV1_1} {
			if problem := terraformViewSQLProblemForContract(mainTF, tc, contract); problem != "" {
				return problem
			}
		}
		return ""
	}
	return terraformViewSQLProblemForContract(mainTF, tc, schema.ContractV1)
}

func replaceTerraformViewBlock(mainTF, resource, old, repl string) string {
	return testsupport.ReplaceTerraformBlock(mainTF, `resource "google_bigquery_table" "`+resource+`"`, old, repl)
}

var (
	dedupCloseEqOneRE = regexp.MustCompile(`\)\s*=\s*1\b`)
	orderByKeywordRE  = regexp.MustCompile(`(?i)\bORDER\s+BY\b`)
)

func skipSQLQuotedLiteral(s string, i int) int {
	n := len(s)
	ch := s[i]
	if (ch == '\'' || ch == '"') && i+2 < n && s[i+1] == ch && s[i+2] == ch {
		i += 3
		for i < n {
			if s[i] == '\\' && i+1 < n {
				i += 2
				continue
			}
			if i+2 < n && s[i] == ch && s[i+1] == ch && s[i+2] == ch {
				return i + 3
			}
			i++
		}
		return n
	}
	i++
	for i < n && s[i] != '\n' {
		if s[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if s[i] == ch {
			return i + 1
		}
		i++
	}
	return i
}

// matchingSQLOpenParen returns the byte index of the '(' matching the ')' at
// closeIdx in comment-masked SQL, skipping quoted string and identifier literals.
func matchingSQLOpenParen(masked string, closeIdx int) int {
	var stack []int
	for i := 0; i < closeIdx; {
		switch masked[i] {
		case '\'', '"', '`':
			i = skipSQLQuotedLiteral(masked, i)
		case '(':
			stack = append(stack, i)
			i++
		case ')':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			i++
		default:
			i++
		}
	}
	if len(stack) == 0 {
		return -1
	}
	return stack[len(stack)-1]
}

// findTopLevelOrderBy returns the [start, end) byte span of the first
// `ORDER\s+BY` clause at parenthesis depth 0 in comment-masked SQL.
func findTopLevelOrderBy(masked string) []int {
	// Mask nested parenthesized groups and quoted literals to spaces so the
	// regex only inspects depth-0 SQL keywords while preserving byte offsets.
	flat := []byte(masked)
	depth := 0
	for i := 0; i < len(masked); {
		switch masked[i] {
		case '\'', '"', '`':
			end := skipSQLQuotedLiteral(masked, i)
			for j := i; j < end; j++ {
				if flat[j] != '\n' && flat[j] != '\r' {
					flat[j] = ' '
				}
			}
			i = end
		case '(':
			flat[i] = ' '
			depth++
			i++
		case ')':
			flat[i] = ' '
			if depth > 0 {
				depth--
			}
			i++
		default:
			if depth > 0 && flat[i] != '\n' && flat[i] != '\r' {
				flat[i] = ' '
			}
			i++
		}
	}
	return orderByKeywordRE.FindIndex(flat)
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// dedupOrderByKeysSpan locates the byte span [start, end) of only the ordering
// keys inside a dedup view's `OVER (... ORDER BY <keys>) = 1` window clause,
// ignoring SQL comments (masked to spaces while preserving byte offsets).
func dedupOrderByKeysSpan(rawQuery string) (start, end int, ok bool) {
	masked := testsupport.MaskSQLComments(rawQuery)
	for _, closeLoc := range dedupCloseEqOneRE.FindAllStringIndex(masked, -1) {
		closeParen := closeLoc[0]
		openParen := matchingSQLOpenParen(masked, closeParen)
		if openParen < 0 {
			continue
		}
		inner := masked[openParen+1 : closeParen]
		orderLoc := findTopLevelOrderBy(inner)
		if orderLoc == nil {
			continue
		}
		keysStart := openParen + 1 + orderLoc[1]
		keysEnd := closeParen
		for keysStart < keysEnd && isASCIIWhitespace(masked[keysStart]) {
			keysStart++
		}
		for keysEnd > keysStart && isASCIIWhitespace(masked[keysEnd-1]) {
			keysEnd--
		}
		if keysStart >= keysEnd {
			continue
		}
		return keysStart, keysEnd, true
	}
	return 0, 0, false
}

type terraformDedupOrderByMutationCase struct {
	name     string
	spec     terraformViewSpec
	newOrder string
}

var terraformDedupOrderByMutations = []terraformDedupOrderByMutationCase{
	{
		name:     "otel_spans_dedup_order_by_rewrite",
		spec:     terraformDedupViewSpecs[0],
		newOrder: "receive_time_unix_nano ASC",
	},
	{
		name:     "otel_logs_dedup_order_by_rewrite",
		spec:     terraformDedupViewSpecs[1],
		newOrder: "receive_time ASC",
	},
	{
		name:     "otel_metrics_dedup_order_by_rewrite",
		spec:     terraformDedupViewSpecs[2],
		newOrder: "receive_time ASC",
	},
}

func mutateTerraformDedupOrderBy(mainTF, resource, newOrder string) string {
	start, end, ok := testsupport.TerraformBlockHeredocSpan(mainTF, `resource "google_bigquery_table" "`+resource+`"`, "query")
	if !ok {
		return mainTF
	}
	rawQuery := mainTF[start:end]
	keysStart, keysEnd, ok := dedupOrderByKeysSpan(rawQuery)
	if !ok {
		return mainTF
	}
	mutatedQuery := rawQuery[:keysStart] + newOrder + rawQuery[keysEnd:]
	return mainTF[:start] + mutatedQuery + mainTF[end:]
}

// Each dedup and companion view in deploy/terraform/main.tf must match the SQL
// query the exporter creates via internal/schema, so a view change in one
// place cannot drift from the other.
func TestTerraformCompanionViewsMatchExporter(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	allViews := append(slices.Clone(terraformDedupViewSpecs), terraformCompanionViewSpecs...)
	for _, tc := range allViews {
		t.Run(tc.resource, func(t *testing.T) {
			if problem := terraformViewSQLProblem(mainTF, tc); problem != "" {
				t.Error(problem)
			}
		})
	}
}

func TestTerraformCompanionViewsRejectRefBypassesAndHeredocBraces(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	specByResource := make(map[string]terraformViewSpec)
	for _, spec := range append(slices.Clone(terraformDedupViewSpecs), terraformCompanionViewSpecs...) {
		specByResource[spec.resource] = spec
	}

	for _, tc := range []struct {
		name     string
		resource string
		old      string
		repl     string
		wantSub  string
	}{
		{
			name:     "rejects_literal_otel_logs_in_dedup_view",
			resource: "otel_logs_dedup",
			old:      "${google_bigquery_table.otel_logs.table_id}",
			repl:     "otel_logs",
			wantSub:  "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs.table_id}`",
		},
		{
			name:     "rejects_literal_otel_metrics_in_dedup_view",
			resource: "otel_metrics_dedup",
			old:      "${google_bigquery_table.otel_metrics.table_id}",
			repl:     "otel_metrics",
			wantSub:  "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_metrics.table_id}`",
		},
		{
			name:     "rejects_literal_otel_logs_even_when_comment_mentions_interpolation",
			resource: schema.LogsAsAllLogsViewName,
			old:      "FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs.table_id}`",
			repl:     "-- `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs.table_id}`\n      FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.otel_logs`",
			wantSub:  "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs.table_id}`",
		},
		{
			name:     "rejects_suffix_built_dedup_ref_on_metrics_companion",
			resource: schema.GenAIMetricsViewName,
			old:      "${google_bigquery_table.otel_metrics_dedup.table_id}",
			repl:     "${google_bigquery_table.otel_metrics.table_id}_dedup",
			wantSub:  "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_metrics_dedup.table_id}`",
		},
		{
			name:     "rejects_suffix_built_dedup_ref_on_spans_companion",
			resource: schema.GenAISpansViewName,
			old:      "${google_bigquery_table.otel_spans_dedup.table_id}",
			repl:     "${google_bigquery_table.otel_spans.table_id}_dedup",
			wantSub:  "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_spans_dedup.table_id}`",
		},
		{
			name:     "rejects_literal_companion_view_name",
			resource: schema.GenAIModelCostsViewName,
			old:      "${google_bigquery_table.v_gen_ai_spans.table_id}",
			repl:     "v_gen_ai_spans",
			wantSub:  "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}`",
		},
		{
			name:     "column_zero_brace_inside_heredoc_does_not_truncate_parity_check",
			resource: "otel_metrics_dedup",
			old:      "SELECT *",
			repl:     "SELECT *\n-- column-0 } inside heredoc\n}\n",
			wantSub:  "Terraform view otel_metrics_dedup SQL does not match exporter view SQL",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := replaceTerraformViewBlock(mainTF, tc.resource, tc.old, tc.repl)
			if mutated == mainTF {
				t.Fatalf("mutation %s did not modify %s block", tc.name, tc.resource)
			}
			got := terraformViewSQLProblem(mutated, specByResource[tc.resource])
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("terraformViewSQLProblem(%s, %q) = %q, want substring %q", tc.name, tc.resource, got, tc.wantSub)
			}
		})
	}

	t.Run("column_zero_brace_inside_heredoc_still_allows_valid_replacement_past_brace", func(t *testing.T) {
		withBraceComment := replaceTerraformViewBlock(mainTF, "otel_metrics_dedup", "SELECT *", "/*\n}\n*/\n      SELECT *")
		if withBraceComment == mainTF {
			t.Fatal("failed to inject column-0 brace comment into otel_metrics_dedup")
		}
		// The injected block comment must be ignored by the parity check so the
		// mismatch after mutateTerraformDedupOrderBy is strictly attributed to
		// the ORDER BY change.
		if problem := terraformViewSQLProblem(withBraceComment, specByResource["otel_metrics_dedup"]); problem != "" {
			t.Fatalf("terraformViewSQLProblem(withBraceComment) unexpectedly failed before ORDER BY mutation: %s", problem)
		}
		// Replacing ORDER BY after the column-0 brace inside the heredoc must still
		// succeed across both check and mutation helpers.
		mutated := mutateTerraformDedupOrderBy(withBraceComment, "otel_metrics_dedup", "receive_time ASC")
		if mutated == withBraceComment {
			t.Fatal("mutateTerraformDedupOrderBy truncated at column-0 brace inside heredoc")
		}
		got := terraformViewSQLProblem(mutated, specByResource["otel_metrics_dedup"])
		if !strings.Contains(got, "Terraform view otel_metrics_dedup SQL does not match exporter view SQL") {
			t.Fatalf("got %q, want SQL mismatch after column-0 brace", got)
		}
	})

	t.Run("commented_out_query_does_not_shadow_active_view_query", func(t *testing.T) {
		origStart, origEnd, ok := testsupport.TerraformBlockHeredocSpan(mainTF, `resource "google_bigquery_table" "otel_metrics_dedup"`, "query")
		if !ok {
			t.Fatal("missing active query heredoc in otel_metrics_dedup")
		}
		origQuery := mainTF[origStart:origEnd]

		for _, tc := range []struct {
			name        string
			commented   string
			breakActive bool
			wantSub     string
		}{
			{
				name: "hash_commented_valid_query_does_not_mask_broken_active_query",
				commented: "#   query = <<-EOT\n# " +
					strings.ReplaceAll(origQuery, "\n", "\n# ") + "\n#   EOT\n    use_legacy_sql = false",
				breakActive: true,
				wantSub:     "Terraform view otel_metrics_dedup SQL does not match exporter view SQL",
			},
			{
				name: "slash_commented_valid_query_does_not_mask_broken_active_query",
				commented: "//   query = <<-EOT\n// " +
					strings.ReplaceAll(origQuery, "\n", "\n// ") + "\n//   EOT\n    use_legacy_sql = false",
				breakActive: true,
				wantSub:     "Terraform view otel_metrics_dedup SQL does not match exporter view SQL",
			},
			{
				name:        "block_commented_valid_query_does_not_mask_broken_active_query",
				commented:   "/*\n    query = <<-EOT\n" + origQuery + "\n    EOT\n    */\n    use_legacy_sql = false",
				breakActive: true,
				wantSub:     "Terraform view otel_metrics_dedup SQL does not match exporter view SQL",
			},
			{
				name:        "block_commented_broken_query_does_not_fail_valid_active_query",
				commented:   "/*\n    query = <<-EOT\n      SELECT 1\n    EOT\n    */\n    use_legacy_sql = false",
				breakActive: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tf := mainTF
				if tc.breakActive {
					tf = mutateTerraformDedupOrderBy(tf, "otel_metrics_dedup", "receive_time ASC")
				}
				tf = replaceTerraformViewBlock(tf, "otel_metrics_dedup", "use_legacy_sql = false", tc.commented)
				if tf == mainTF {
					t.Fatalf("%s did not modify otel_metrics_dedup", tc.name)
				}
				got := terraformViewSQLProblem(tf, specByResource["otel_metrics_dedup"])
				if tc.wantSub == "" {
					if got != "" {
						t.Fatalf("terraformViewSQLProblem(%s) = %q, want empty", tc.name, got)
					}
				} else if !strings.Contains(got, tc.wantSub) {
					t.Fatalf("terraformViewSQLProblem(%s) = %q, want substring %q", tc.name, got, tc.wantSub)
				}
			})
		}

		t.Run("header_line_block_comment_valid_query_does_not_mask_drifted_otel_spans_dedup", func(t *testing.T) {
			spansHeader := `resource "google_bigquery_table" "otel_spans_dedup"`
			spansStart, spansEnd, ok := testsupport.TerraformBlockHeredocSpan(mainTF, spansHeader, "query")
			if !ok {
				t.Fatal("missing active query heredoc in otel_spans_dedup")
			}
			origSpansQuery := mainTF[spansStart:spansEnd]
			headerComment := spansHeader + " { /*\n  view {\n    query = <<-EOT\n" + origSpansQuery + "\n    EOT\n  }\n  */\n"

			// Drift the active query first so the commented copy in the header stays valid.
			driftedActive := mutateTerraformDedupOrderBy(mainTF, "otel_spans_dedup", "receive_time_unix_nano ASC")
			if driftedActive == mainTF {
				t.Fatal("failed to drift active otel_spans_dedup query")
			}
			tfDrifted := strings.Replace(driftedActive, spansHeader+" {\n", headerComment, 1)
			if tfDrifted == driftedActive {
				t.Fatal("failed to inject header-line block comment into drifted otel_spans_dedup")
			}
			wantSub := "Terraform view otel_spans_dedup SQL does not match exporter view SQL"
			if got := terraformViewSQLProblem(tfDrifted, specByResource["otel_spans_dedup"]); !strings.Contains(got, wantSub) {
				t.Fatalf("terraformViewSQLProblem(header comment + drifted active) = %q, want substring %q", got, wantSub)
			}

			// When active query is valid, header-line block comment passes and
			// mutateTerraformDedupOrderBy splices only the active query (leaving the comment intact).
			tfValid := strings.Replace(mainTF, spansHeader+" {\n", headerComment, 1)
			if got := terraformViewSQLProblem(tfValid, specByResource["otel_spans_dedup"]); got != "" {
				t.Fatalf("terraformViewSQLProblem(header comment + valid active) = %q, want empty", got)
			}
			spliced := mutateTerraformDedupOrderBy(tfValid, "otel_spans_dedup", "receive_time_unix_nano ASC")
			if !strings.Contains(spliced, headerComment) {
				t.Fatal("mutateTerraformDedupOrderBy mutated the commented copy inside the header-line block comment")
			}
			if got := terraformViewSQLProblem(spliced, specByResource["otel_spans_dedup"]); !strings.Contains(got, wantSub) {
				t.Fatalf("terraformViewSQLProblem(header comment + spliced active) = %q, want substring %q", got, wantSub)
			}
		})
	})
}

func TestTerraformDedupCompanionViewsRejectOrderByMutations(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, tc := range terraformDedupOrderByMutations {
		t.Run(tc.name, func(t *testing.T) {
			mutated := mutateTerraformDedupOrderBy(mainTF, tc.spec.resource, tc.newOrder)
			if mutated == mainTF {
				t.Fatalf("mutation %s did not modify %s block", tc.name, tc.spec.resource)
			}
			got := terraformViewSQLProblem(mutated, tc.spec)
			wantSub := fmt.Sprintf("Terraform view %s SQL does not match exporter view SQL", tc.spec.resource)
			if !strings.Contains(got, wantSub) {
				t.Fatalf("terraformViewSQLProblem(%s, %q) = %q, want substring %q", tc.name, tc.spec.resource, got, wantSub)
			}
		})
	}

	const spansDedupOrderBy = `${var.schema_version == "1.1.0" ? "COALESCE(is_truncated, FALSE) ASC,\n    " : ""}end_time_unix_nano DESC, receive_time_unix_nano DESC`

	t.Run("reformatted_order_by_whitespace_is_still_mutated_and_rejected", func(t *testing.T) {
		reformatted := mutateTerraformDedupOrderBy(mainTF, "otel_spans_dedup", spansDedupOrderBy)
		if problem := terraformViewSQLProblem(reformatted, terraformDedupViewSpecs[0]); problem != "" {
			t.Fatalf("harmlessly reformatted ORDER BY unexpectedly failed: %s", problem)
		}
		mutated := mutateTerraformDedupOrderBy(reformatted, "otel_spans_dedup", "receive_time_unix_nano ASC")
		if mutated == reformatted {
			t.Fatal("mutateTerraformDedupOrderBy failed to mutate reformatted ORDER BY clause")
		}
		got := terraformViewSQLProblem(mutated, terraformDedupViewSpecs[0])
		if !strings.Contains(got, "Terraform view otel_spans_dedup SQL does not match exporter view SQL") {
			t.Fatalf("got %q, want SQL mismatch", got)
		}
	})

	t.Run("dedup_v1_1_schema_version_gate_mutations_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			spec    terraformViewSpec
			old     string
			repl    string
			wantSub string
		}{
			{
				name:    "dropping_v1_1_gate_on_spans_dedup_fails_v1_1_parity",
				spec:    terraformDedupViewSpecs[0],
				old:     `${var.schema_version == "1.1.0" ? "COALESCE(is_truncated, FALSE) ASC,\n    " : ""}`,
				repl:    "",
				wantSub: "Terraform view otel_spans_dedup SQL does not match exporter view SQL (v1.1.0)",
			},
			{
				name:    "leaking_is_truncated_into_v1_0_branch_on_logs_dedup_fails_v1_0_parity",
				spec:    terraformDedupViewSpecs[1],
				old:     `: ""}`,
				repl:    `: "COALESCE(is_truncated, FALSE) ASC,\n    "}`,
				wantSub: "Terraform view otel_logs_dedup (schema_version=1.0.0) must not reference is_truncated",
			},
			{
				name:    "reversing_v1_1_is_truncated_direction_on_metrics_dedup_fails_v1_1_parity",
				spec:    terraformDedupViewSpecs[2],
				old:     `COALESCE(is_truncated, FALSE) ASC,`,
				repl:    `COALESCE(is_truncated, FALSE) DESC,`,
				wantSub: "Terraform view otel_metrics_dedup SQL does not match exporter view SQL (v1.1.0)",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := replaceTerraformViewBlock(mainTF, tc.spec.resource, tc.old, tc.repl)
				if mutated == mainTF {
					t.Fatalf("mutation %s did not modify %s", tc.name, tc.spec.resource)
				}
				got := terraformViewSQLProblem(mutated, tc.spec)
				if !strings.Contains(got, tc.wantSub) {
					t.Fatalf("terraformViewSQLProblem(%s) = %q, want substring %q", tc.name, got, tc.wantSub)
				}
			})
		}
	})

	t.Run("order_by_spacing_and_leading_comments_splice_only_active_ordering_keys", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			old  string
			repl string
		}{
			{
				name: "double_space_between_order_and_by",
				old:  "ORDER BY",
				repl: "ORDER  BY",
			},
			{
				name: "inline_comment_between_order_and_by",
				old:  "ORDER BY",
				repl: "ORDER /* tie-break */ BY",
			},
			{
				name: "leading_line_comment_mentioning_order_by",
				old:  "SELECT *",
				repl: "-- ORDER BY fake_col DESC\n      SELECT *",
			},
			{
				name: "leading_block_comment_mentioning_order_by_and_close",
				old:  "SELECT *",
				repl: "/* ORDER BY fake_col ) = 1 */\n      SELECT *",
			},
			{
				name: "trailing_comment_after_ordering_keys_preserved",
				old:  "receive_time_unix_nano DESC",
				repl: "receive_time_unix_nano DESC -- tie-break",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prepared := replaceTerraformViewBlock(mainTF, "otel_spans_dedup", tc.old, tc.repl)
				if prepared == mainTF {
					t.Fatalf("setup %s did not modify otel_spans_dedup", tc.name)
				}
				if problem := terraformViewSQLProblem(prepared, terraformDedupViewSpecs[0]); problem != "" {
					t.Fatalf("prepared %s unexpectedly failed parity: %s", tc.name, problem)
				}
				// Splicing equivalent keys must preserve surrounding SQL/comments and remain green.
				sameKeys := mutateTerraformDedupOrderBy(prepared, "otel_spans_dedup", spansDedupOrderBy)
				if problem := terraformViewSQLProblem(sameKeys, terraformDedupViewSpecs[0]); problem != "" {
					t.Fatalf("splicing equivalent keys on %s corrupted SQL: %s", tc.name, problem)
				}
				// Splicing drifted keys must fail parity.
				drifted := mutateTerraformDedupOrderBy(prepared, "otel_spans_dedup", "receive_time_unix_nano ASC")
				if drifted == prepared {
					t.Fatalf("mutateTerraformDedupOrderBy(%s) did not modify SQL", tc.name)
				}
				got := terraformViewSQLProblem(drifted, terraformDedupViewSpecs[0])
				if !strings.Contains(got, "Terraform view otel_spans_dedup SQL does not match exporter view SQL") {
					t.Fatalf("got %q, want SQL mismatch for %s", got, tc.name)
				}
			})
		}
	})
}

func TestTerraformDedupViewSpecMalformedArgsReturnsProblem(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, tc := range []struct {
		name    string
		args    []any
		wantSub string
	}{
		{
			name:    "too_few_args",
			args:    []any{"proj", "ds"},
			wantSub: "missing table argument",
		},
		{
			name:    "non_string_table_arg",
			args:    []any{"proj", "ds", 42},
			wantSub: "want string",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := terraformDedupViewSpecs[0]
			spec.args = tc.args
			got := terraformViewSQLProblemForContract(mainTF, spec, schema.ContractV1)
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("terraformViewSQLProblemForContract(%s) = %q, want substring %q", tc.name, got, tc.wantSub)
			}
		})
	}
}
