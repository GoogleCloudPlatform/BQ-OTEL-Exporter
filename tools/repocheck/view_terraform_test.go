// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

var terraformTVFRefs = map[string][]string{
	schema.GenAILogsTVFName:            {"otel_logs_dedup", "otel_spans_dedup"},
	schema.GenAIMetricExemplarsTVFName: {schema.GenAIMetricsViewName, "otel_spans_dedup"},
	schema.GenAIAgentTrajectoryTVFName: {schema.GenAISpansViewName},
}

func terraformBoundedWindowTVFProblems(tf string) []string {
	wantQueries := schema.CompanionTVFQueries(tfTestProject, tfTestDataset, tfTestSpans, tfTestLogs)
	argRe := regexp.MustCompile(`(?s)arguments\s*\{\s*name\s*=\s*"([^"]+)"\s*data_type\s*=\s*jsonencode\(\{\s*typeKind\s*=\s*"([^"]+)"\s*\}\)\s*\}`)

	var problems []string
	for tvfName, wantQuery := range wantQueries {
		block := testsupport.TerraformBlock(tf, `resource "google_bigquery_routine" "`+tvfName+`"`)
		if block == "" {
			problems = append(problems, fmt.Sprintf("deploy/terraform/main.tf missing google_bigquery_routine %q", tvfName))
			continue
		}
		if !regexp.MustCompile(`routine_id\s*=\s*"` + regexp.QuoteMeta(tvfName) + `"`).MatchString(block) {
			problems = append(problems, fmt.Sprintf("Terraform routine %s missing routine_id = %q", tvfName, tvfName))
		}
		if !regexp.MustCompile(`routine_type\s*=\s*"TABLE_VALUED_FUNCTION"`).MatchString(block) {
			problems = append(problems, fmt.Sprintf("Terraform routine %s missing routine_type = \"TABLE_VALUED_FUNCTION\"", tvfName))
		}
		if !regexp.MustCompile(`language\s*=\s*"SQL"`).MatchString(block) {
			problems = append(problems, fmt.Sprintf("Terraform routine %s missing language = \"SQL\"", tvfName))
		}
		args := argRe.FindAllStringSubmatch(block, -1)
		if tvfName == schema.GenAIAgentTrajectoryTVFName {
			if len(args) != 4 ||
				args[0][1] != "start_ts" || args[0][2] != "TIMESTAMP" ||
				args[1][1] != "end_ts" || args[1][2] != "TIMESTAMP" ||
				args[2][1] != "context_start_ts" || args[2][2] != "TIMESTAMP" ||
				args[3][1] != "context_end_ts" || args[3][2] != "TIMESTAMP" {
				problems = append(problems, fmt.Sprintf("Terraform routine %s arguments = %v, want [(start_ts TIMESTAMP), (end_ts TIMESTAMP), (context_start_ts TIMESTAMP), (context_end_ts TIMESTAMP)]", tvfName, args))
			}
		} else if len(args) != 2 ||
			args[0][1] != "start_ts" || args[0][2] != "TIMESTAMP" ||
			args[1][1] != "end_ts" || args[1][2] != "TIMESTAMP" {
			problems = append(problems, fmt.Sprintf("Terraform routine %s arguments = %v, want [(start_ts TIMESTAMP), (end_ts TIMESTAMP)]", tvfName, args))
		}

		rawBody, ok := testsupport.TerraformHeredocAttribute(block, "definition_body")
		if !ok {
			problems = append(problems, fmt.Sprintf("deploy/terraform/main.tf routine %q missing definition_body heredoc", tvfName))
			continue
		}
		tfQuery, problem := substituteTerraformQueryRefs("google_bigquery_routine."+tvfName, rawBody, terraformTVFRefs[tvfName])
		if problem != "" {
			problems = append(problems, problem)
			continue
		}
		gotTokens := strings.Fields(tfQuery)
		wantTokens := strings.Fields(testsupport.StripSQLComments(terraformExporterViewSubstitutions.Replace(wantQuery)))
		if !slices.Equal(gotTokens, wantTokens) {
			problems = append(problems, fmt.Sprintf("Terraform routine %s definition_body drifted from schema.CompanionTVFQueries:\ngot:\n%s\nwant:\n%s",
				tvfName, strings.Join(gotTokens, " "), strings.Join(wantTokens, " ")))
		}
	}
	return problems
}

func TestTerraformBoundedWindowTVFsMatchSchemaContract(t *testing.T) {
	tf := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, p := range terraformBoundedWindowTVFProblems(tf) {
		t.Error(p)
	}
}

func TestTerraformBoundedWindowTVFsRejectRefBypasses(t *testing.T) {
	base := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, tc := range []struct {
		name    string
		routine string
		old     string
		repl    string
		wantSub string
	}{
		{
			name:    "rejects_literal_otel_logs_dedup_in_tvf",
			routine: schema.GenAILogsTVFName,
			old:     "${google_bigquery_table.otel_logs_dedup.table_id}",
			repl:    "otel_logs_dedup",
			wantSub: "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs_dedup.table_id}`",
		},
		{
			name:    "rejects_suffix_built_dedup_ref_in_tvf",
			routine: schema.GenAILogsTVFName,
			old:     "${google_bigquery_table.otel_logs_dedup.table_id}",
			repl:    "${google_bigquery_table.otel_logs.table_id}_dedup",
			wantSub: "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs_dedup.table_id}`",
		},
		{
			name:    "rejects_literal_v_gen_ai_spans_in_tvf",
			routine: schema.GenAIAgentTrajectoryTVFName,
			old:     "${google_bigquery_table.v_gen_ai_spans.table_id}",
			repl:    "v_gen_ai_spans",
			wantSub: "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.v_gen_ai_spans.table_id}`",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := testsupport.ReplaceTerraformBlock(base, `resource "google_bigquery_routine" "`+tc.routine+`"`, tc.old, tc.repl)
			if mutated == base {
				t.Fatalf("mutation %s did not modify routine %s", tc.name, tc.routine)
			}
			got := terraformBoundedWindowTVFProblems(mutated)
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
				t.Fatalf("terraformBoundedWindowTVFProblems(%s) = %v, want substring %q", tc.name, got, tc.wantSub)
			}
		})
	}

	t.Run("commented_definition_body_does_not_shadow_active_tvf", func(t *testing.T) {
		header := `resource "google_bigquery_routine" "` + schema.GenAILogsTVFName + `"`
		origStart, origEnd, ok := testsupport.TerraformBlockHeredocSpan(base, header, "definition_body")
		if !ok {
			t.Fatalf("missing active definition_body heredoc in %s", schema.GenAILogsTVFName)
		}
		origBody := base[origStart:origEnd]
		wantRefSub := "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs_dedup.table_id}`"

		for _, tc := range []struct {
			name        string
			commented   string
			breakActive bool
			wantSub     string
		}{
			{
				name: "hash_commented_valid_body_does_not_mask_broken_active_body",
				commented: "#   definition_body = <<-EOT\n# " +
					strings.ReplaceAll(origBody, "\n", "\n# ") + "\n#   EOT\n  definition_body = <<-EOT",
				breakActive: true,
				wantSub:     wantRefSub,
			},
			{
				name: "slash_commented_valid_body_does_not_mask_broken_active_body",
				commented: "//   definition_body = <<-EOT\n// " +
					strings.ReplaceAll(origBody, "\n", "\n// ") + "\n//   EOT\n  definition_body = <<-EOT",
				breakActive: true,
				wantSub:     wantRefSub,
			},
			{
				name:        "block_commented_valid_body_does_not_mask_broken_active_body",
				commented:   "/*\n  definition_body = <<-EOT\n" + origBody + "\n  EOT\n  */\n  definition_body = <<-EOT",
				breakActive: true,
				wantSub:     wantRefSub,
			},
			{
				name:        "block_commented_broken_body_does_not_fail_valid_active_body",
				commented:   "/*\n  definition_body = <<-EOT\n    SELECT 1\n  EOT\n  */\n  definition_body = <<-EOT",
				breakActive: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tf := base
				if tc.breakActive {
					tf = testsupport.ReplaceTerraformBlock(tf, header, "${google_bigquery_table.otel_logs_dedup.table_id}", "otel_logs_dedup")
				}
				tf = testsupport.ReplaceTerraformBlock(tf, header, "  definition_body = <<-EOT", tc.commented)
				if tf == base {
					t.Fatalf("%s did not modify %s", tc.name, schema.GenAILogsTVFName)
				}
				got := terraformBoundedWindowTVFProblems(tf)
				if tc.wantSub == "" {
					if len(got) != 0 {
						t.Fatalf("terraformBoundedWindowTVFProblems(%s) = %v, want empty", tc.name, got)
					}
				} else if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
					t.Fatalf("terraformBoundedWindowTVFProblems(%s) = %v, want substring %q", tc.name, got, tc.wantSub)
				}
			})
		}

		t.Run("header_line_block_comment_valid_body_does_not_mask_drifted_tvf_gen_ai_logs", func(t *testing.T) {
			drifted := testsupport.ReplaceTerraformBlock(base, header, "${google_bigquery_table.otel_logs_dedup.table_id}", "otel_logs_dedup")
			if drifted == base {
				t.Fatalf("failed to drift active %s body", schema.GenAILogsTVFName)
			}
			headerComment := header + " { /*\n  definition_body = <<-EOT\n" + origBody + "\n  EOT\n  */\n"
			tf := strings.Replace(drifted, header+" {\n", headerComment, 1)
			if tf == drifted {
				t.Fatalf("failed to inject header-line block comment into %s", schema.GenAILogsTVFName)
			}
			got := terraformBoundedWindowTVFProblems(tf)
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantRefSub) }) {
				t.Fatalf("terraformBoundedWindowTVFProblems(header comment + drifted) = %v, want substring %q", got, wantRefSub)
			}
		})
	})

	t.Run("tvf_block_header_comments_close_comments_and_hyphenated_heredoc", func(t *testing.T) {
		header := `resource "google_bigquery_routine" "` + schema.GenAILogsTVFName + `"`
		block := testsupport.TerraformBlock(base, header)
		if block == "" {
			t.Fatalf("missing %s block", header)
		}
		reformattedBlock := strings.Replace(block, "definition_body = <<-EOT", "definition_body = <<-SQL-BODY", 1)
		reformattedBlock = strings.Replace(reformattedBlock, "    SELECT\n", "/*\n}\n*/\n    SELECT\n", 1)
		reformattedBlock = strings.Replace(reformattedBlock, "\n  EOT", "\n  SQL-BODY", 1)
		tf := strings.Replace(base, header+" {\n"+block+"\n}", header+"  { // routine header comment\n"+reformattedBlock+"\n}// end routine", 1)
		if tf == base {
			t.Fatal("failed to rewrite TVF block formatting")
		}
		if got := terraformBoundedWindowTVFProblems(tf); len(got) != 0 {
			t.Fatalf("terraformBoundedWindowTVFProblems(reformatted) = %v, want empty", got)
		}
		// Ensure ref bypass is still caught under the reformatted header/heredoc/close.
		drifted := testsupport.ReplaceTerraformBlock(tf, header, "${google_bigquery_table.otel_logs_dedup.table_id}", "otel_logs_dedup")
		if drifted == tf {
			t.Fatal("failed to mutate reformatted TVF block")
		}
		wantSub := "must reference `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_logs_dedup.table_id}`"
		if got := terraformBoundedWindowTVFProblems(drifted); !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
			t.Fatalf("terraformBoundedWindowTVFProblems(reformatted+drifted) = %v, want substring %q", got, wantSub)
		}
	})
}

func TestTerraformOtelAlertsSchemaMatchesDDL(t *testing.T) {
	tf := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	re := regexp.MustCompile(`(?s)resource "google_bigquery_table" "otel_alerts" \{(.*?)schema\s*=\s*jsonencode\(\[(.*?)\]\)`)
	m := re.FindStringSubmatch(tf)
	if m == nil {
		t.Fatal("deploy/terraform/main.tf missing google_bigquery_table.otel_alerts schema")
	}
	header := m[1]
	if !regexp.MustCompile(`type\s*=\s*"DAY"`).MatchString(header) || !regexp.MustCompile(`field\s*=\s*"event_time"`).MatchString(header) {
		t.Errorf("otel_alerts time_partitioning missing DAY on event_time:\n%s", header)
	}
	if !strings.Contains(header, `clustering = ["alert_kind", "service_name"]`) {
		t.Errorf("otel_alerts clustering missing [\"alert_kind\", \"service_name\"]:\n%s", header)
	}
	fieldRe := regexp.MustCompile(`\{\s*name\s*=\s*"([^"]+)",\s*type\s*=\s*"([^"]+)",\s*mode\s*=\s*"([^"]+)"\s*\}`)
	matches := fieldRe.FindAllStringSubmatch(m[2], -1)

	type colSpec struct{ name, typ, mode string }
	want := []colSpec{
		{"alert_id", "STRING", "REQUIRED"},
		{"alert_kind", "STRING", "REQUIRED"},
		{"event_time", "TIMESTAMP", "REQUIRED"},
		{"service_name", "STRING", "NULLABLE"},
		{"trace_id", "STRING", "REQUIRED"},
		{"span_id", "STRING", "REQUIRED"},
		{"payload", "JSON", "NULLABLE"},
	}
	if len(matches) != len(want) {
		t.Fatalf("otel_alerts schema has %d columns, want %d: %v", len(matches), len(want), matches)
	}
	var colNames []string
	for i, w := range want {
		got := colSpec{matches[i][1], matches[i][2], matches[i][3]}
		if got != w {
			t.Errorf("otel_alerts column[%d] = %+v, want %+v", i, got, w)
		}
		colNames = append(colNames, w.name)
	}

	cqReadme := testsupport.ReadRepoText(t, "deploy/continuous-queries/README.md")
	wantInsertCols := strings.Join(colNames, ", ")
	if !strings.Contains(cqReadme, wantInsertCols) {
		t.Errorf("deploy/continuous-queries/README.md INSERT INTO otel_alerts column list does not contain %q", wantInsertCols)
	}
	for _, p := range cqUpgradeReadmeProblems(cqReadme) {
		t.Error(p)
	}

	// Verify the Pub/Sub BigQuery subscription targets otel_alerts with
	// use_table_schema = true and depends on the Pub/Sub service agent's
	// table IAM bindings, and that all three Continuous Queries templates emit
	// the exact 7 top-level otel_alerts columns (with detail fields serialized
	// into payload for BigQuery's JSON column).
	subBlock := testsupport.TerraformBlock(tf, `resource "google_pubsub_subscription" "otel_alerts_bq"`)
	if subBlock == "" {
		t.Fatal("deploy/terraform/main.tf missing google_pubsub_subscription.otel_alerts_bq")
	}
	const cqGateCount = "var.enable_continuous_queries ? 1 : 0"
	const dlqGateCount = "var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ? 1 : 0"
	const wantPubSubAgent = `"serviceAccount:service-${data.google_project.continuous_queries[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"`
	wantTable := `"${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.${google_bigquery_table.otel_alerts[0].table_id}"`
	subAttrs := []struct{ name, want string }{
		{"count", cqGateCount},
		{"project", "var.project_id"},
		{"topic", "google_pubsub_topic.otel_alerts[0].id"},
		{"use_table_schema", "true"},
		{"drop_unknown_fields", "false"},
		{"ttl", `""`},
		{"minimum_backoff", `"10s"`},
		{"maximum_backoff", `"600s"`},
		{"for_each", "var.enable_alerts_dead_letter_topic ? [1] : []"},
		{"dead_letter_topic", "google_pubsub_topic.otel_alerts_dlq[0].id"},
		{"max_delivery_attempts", "var.alerts_dead_letter_max_delivery_attempts"},
		{"table", wantTable},
	}
	for _, a := range subAttrs {
		if got := testsupport.TerraformAttribute(subBlock, a.name); got != a.want {
			t.Errorf("google_pubsub_subscription.otel_alerts_bq %s = %q, want %s", a.name, got, a.want)
		}
	}
	for _, subFrag := range []string{
		"expiration_policy {",
		"retry_policy {",
		`dynamic "dead_letter_policy"`,
		"google_bigquery_table_iam_member.pubsub_alerts_writer",
		"google_bigquery_table_iam_member.pubsub_alerts_metadata_viewer",
		"google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher",
	} {
		if !strings.Contains(subBlock, subFrag) {
			t.Errorf("google_pubsub_subscription.otel_alerts_bq missing %s:\n%s", subFrag, subBlock)
		}
	}

	iamChecks := []struct {
		header     string
		wantCount  string
		wantRole   string
		targetAttr string
		wantTarget string
	}{
		{
			header:     `resource "google_bigquery_table_iam_member" "pubsub_alerts_writer"`,
			wantCount:  cqGateCount,
			wantRole:   `"roles/bigquery.dataEditor"`,
			targetAttr: "table_id",
			wantTarget: "google_bigquery_table.otel_alerts[0].table_id",
		},
		{
			header:     `resource "google_bigquery_table_iam_member" "pubsub_alerts_metadata_viewer"`,
			wantCount:  cqGateCount,
			wantRole:   `"roles/bigquery.metadataViewer"`,
			targetAttr: "table_id",
			wantTarget: "google_bigquery_table.otel_alerts[0].table_id",
		},
		{
			header:     `resource "google_pubsub_topic_iam_member" "pubsub_alerts_dlq_publisher"`,
			wantCount:  dlqGateCount,
			wantRole:   `"roles/pubsub.publisher"`,
			targetAttr: "topic",
			wantTarget: "google_pubsub_topic.otel_alerts_dlq[0].name",
		},
		{
			header:     `resource "google_pubsub_subscription_iam_member" "pubsub_alerts_dlq_subscriber"`,
			wantCount:  dlqGateCount,
			wantRole:   `"roles/pubsub.subscriber"`,
			targetAttr: "subscription",
			wantTarget: "google_pubsub_subscription.otel_alerts_bq[0].name",
		},
	}
	for _, tc := range iamChecks {
		iamBlock := testsupport.TerraformBlock(tf, tc.header)
		if iamBlock == "" {
			t.Errorf("deploy/terraform/main.tf missing %s", tc.header)
			continue
		}
		for _, a := range []struct{ name, want string }{
			{"count", tc.wantCount},
			{"project", "var.project_id"},
			{"role", tc.wantRole},
			{"member", wantPubSubAgent},
			{tc.targetAttr, tc.wantTarget},
		} {
			if got := testsupport.TerraformAttribute(iamBlock, a.name); got != a.want {
				t.Errorf("%s %s = %q, want %s", tc.header, a.name, got, a.want)
			}
		}
	}

	dlqTopic := testsupport.TerraformBlock(tf, `resource "google_pubsub_topic" "otel_alerts_dlq"`)
	if dlqTopic == "" {
		t.Error(`deploy/terraform/main.tf missing resource "google_pubsub_topic" "otel_alerts_dlq"`)
	} else {
		for _, a := range []struct{ name, want string }{
			{"count", dlqGateCount},
			{"project", "var.project_id"},
			{"name", "local.otel_alerts_dlq_topic_name"},
			{"message_retention_duration", `"604800s"`},
		} {
			if got := testsupport.TerraformAttribute(dlqTopic, a.name); got != a.want {
				t.Errorf("google_pubsub_topic.otel_alerts_dlq %s = %q, want %s", a.name, got, a.want)
			}
		}
	}

	dlqSub := testsupport.TerraformBlock(tf, `resource "google_pubsub_subscription" "otel_alerts_dlq"`)
	if dlqSub == "" {
		t.Error(`deploy/terraform/main.tf missing resource "google_pubsub_subscription" "otel_alerts_dlq"`)
	} else {
		for _, a := range []struct{ name, want string }{
			{"count", dlqGateCount},
			{"project", "var.project_id"},
			{"name", "local.otel_alerts_dlq_subscription_name"},
			{"topic", "google_pubsub_topic.otel_alerts_dlq[0].id"},
			{"message_retention_duration", `"604800s"`},
			{"ttl", `""`},
		} {
			if got := testsupport.TerraformAttribute(dlqSub, a.name); got != a.want {
				t.Errorf("google_pubsub_subscription.otel_alerts_dlq %s = %q, want %s", a.name, got, a.want)
			}
		}
		if !strings.Contains(dlqSub, "expiration_policy {") {
			t.Errorf("google_pubsub_subscription.otel_alerts_dlq missing expiration_policy block:\n%s", dlqSub)
		}
	}

	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	for _, outName := range []string{
		"otel_alerts_dead_letter_pubsub_topic_id",
		"otel_alerts_dead_letter_pubsub_subscription_id",
	} {
		outBlock := testsupport.TerraformBlock(outputs, `output "`+outName+`"`)
		if outBlock == "" {
			t.Errorf("deploy/terraform/outputs.tf missing %s", outName)
			continue
		}
		if !strings.Contains(outBlock, "var.enable_continuous_queries && var.enable_alerts_dead_letter_topic ?") || !strings.Contains(outBlock, ": null") {
			t.Errorf("deploy/terraform/outputs.tf %s not gated on DLQ with null fallback:\n%s", outName, outBlock)
		}
	}

	lookerAlerts := testsupport.ReadRepoText(t, "dashboards/looker_studio/queries/security_sla_alerts.sql")
	for _, col := range colNames {
		if !strings.Contains(lookerAlerts, col) {
			t.Errorf("security_sla_alerts.sql does not reference otel_alerts column %q", col)
		}
	}
	for _, tmpl := range []string{
		"deploy/continuous-queries/agent_latency_p95.sql",
		"deploy/continuous-queries/token_budget_burn.sql",
		"deploy/continuous-queries/tool_error_rate_alert.sql",
	} {
		sql := testsupport.StripSQLComments(testsupport.ReadRepoText(t, tmpl))
		if !hasOuterToJSONStringStruct(sql) {
			t.Errorf("%s missing outer TO_JSON_STRING(STRUCT(...))", tmpl)
		}
		if !hasPayloadToJSONStringStruct(sql) {
			t.Errorf("%s must nest alert details under TO_JSON_STRING(STRUCT(...)) AS payload to match otel_alerts 7-column schema under use_table_schema = true", tmpl)
		}
		for _, col := range colNames {
			if !strings.Contains(sql, col) {
				t.Errorf("%s missing otel_alerts column %q", tmpl, col)
			}
		}
	}
}

func isShellEnvAssign(word string) bool {
	k, _, ok := strings.Cut(word, "=")
	if !ok || k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if !isLetter && (i == 0 || !isDigit) {
			return false
		}
	}
	return true
}

// cqUpgradeShellStatements extracts simple shell statements from bash/sh/shell
// (and unlabeled) fenced blocks plus non-fence inline backtick spans in a
// Markdown section, joining multiline backslash continuations.
func cqUpgradeShellStatements(section string) []string {
	var stmts []string
	var proseBuf strings.Builder
	lines := strings.Split(strings.ReplaceAll(section, "\r\n", "\n"), "\n")

	inFence := false
	fenceLen := 0
	fenceLang := ""
	var fenceLines []string

	stripBlockquote := func(line string) string {
		s := strings.TrimLeft(line, " \t")
		for strings.HasPrefix(s, ">") {
			s = strings.TrimLeft(s[1:], " \t")
		}
		return s
	}

	flushFence := func() {
		lang := strings.ToLower(strings.TrimSpace(fenceLang))
		switch lang {
		case "", "bash", "sh", "shell":
			for _, cmd := range logicalShellCommands(strings.Join(fenceLines, "\n")) {
				stmts = cqAppendShellStatements(stmts, cmd)
			}
		}
		inFence = false
		fenceLen = 0
		fenceLang = ""
		fenceLines = nil
	}

	for _, rawLine := range lines {
		trimmed := stripBlockquote(rawLine)
		if !inFence {
			if strings.HasPrefix(trimmed, "```") {
				n := 0
				for n < len(trimmed) && trimmed[n] == '`' {
					n++
				}
				rest := strings.TrimSpace(trimmed[n:])
				if !strings.Contains(rest, "`") {
					inFence = true
					fenceLen = n
					fields := strings.Fields(rest)
					if len(fields) > 0 {
						fenceLang = fields[0]
					}
					fenceLines = nil
					proseBuf.WriteByte('\n')
					continue
				}
			}
			proseBuf.WriteString(rawLine)
			proseBuf.WriteByte('\n')
			continue
		}
		if strings.HasPrefix(trimmed, "```") {
			n := 0
			for n < len(trimmed) && trimmed[n] == '`' {
				n++
			}
			if n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
				flushFence()
				continue
			}
		}
		fenceLines = append(fenceLines, trimmed)
	}
	if inFence {
		flushFence()
	}

	for _, m := range dfxInlineCodeRE.FindAllStringSubmatch(proseBuf.String(), -1) {
		span := strings.ReplaceAll(m[1], "\r\n", "\n")
		if strings.Contains(span, "\n") {
			var kept []string
			for _, ln := range strings.Split(span, "\n") {
				t := strings.TrimSpace(ln)
				if t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				if hasTrailingUnescapedBackslash(t) {
					t = strings.TrimRight(t[:len(t)-1], " \t")
				}
				if t != "" {
					kept = append(kept, t)
				}
			}
			span = strings.Join(kept, " ")
		}
		stmts = cqAppendShellStatements(stmts, span)
	}
	return stmts
}

func cqAppendShellStatements(dst []string, cmd string) []string {
	stmts, backticks := splitBashStatementsForErrexitDepth(cmd, 0, bashParamScanOpts{allowSingleInDouble: true})
	dst = append(dst, stmts...)
	for _, bt := range backticks {
		dst = cqAppendShellStatements(dst, bt)
	}
	return dst
}

func isCQDocPlaceholder(raw string) bool {
	if len(raw) < 3 || raw[0] != '<' || raw[len(raw)-1] != '>' {
		return false
	}
	return !strings.ContainsAny(raw[1:len(raw)-1], " \t\r\n<>")
}

func cqShellWordsWithoutRedirs(stmt string) []string {
	rawWords := splitRawBashWords(stmt)
	out := make([]string, 0, len(rawWords))
	prevEnd := -1
	prevPlaceholder := false
	appendWord := func(text string, start int, joinPrev bool) {
		if joinPrev && len(out) > 0 && prevEnd == start {
			out[len(out)-1] += text
		} else {
			out = append(out, text)
		}
	}
	for i := 0; i < len(rawWords); i++ {
		raw := rawWords[i].text
		start := rawWords[i].start
		if strings.HasPrefix(raw, "<") {
			afterPrefix := prevEnd == start && start > 0 && strings.ContainsRune("=:/@,[", rune(stmt[start-1]))
			if endIdx, ok := tsPlaceholderEnd(stmt, start, afterPrefix, false); ok &&
				i+1 < len(rawWords) && rawWords[i+1].start == endIdx && matchBashRedirOp(rawWords[i+1].text) == ">" {
				appendWord(stmt[start:endIdx+1], start, prevEnd == start)
				rest := rawWords[i+1].text[1:]
				if rest == "" {
					prevEnd = endIdx + 1
					prevPlaceholder = true
				} else {
					w := decodeBashWord(rest)
					out[len(out)-1] += w.text
					prevEnd = rawWords[i+1].start + len(rawWords[i+1].text)
					prevPlaceholder = false
				}
				i++
				continue
			}
		}
		w := decodeBashWord(raw)
		if w.redir && !isCQDocPlaceholder(raw) {
			if w.redirConsumesNext && i+1 < len(rawWords) {
				i++
			}
			prevEnd = -1
			prevPlaceholder = false
			continue
		}
		appendWord(w.text, start, prevPlaceholder)
		prevEnd = start + len(raw)
		prevPlaceholder = false
	}
	return out
}

func isCQBQJobFlag(w string) bool {
	return w == "-j" || w == "--job" || w == "--nojob" ||
		strings.HasPrefix(w, "--job=") || strings.HasPrefix(w, "-j=")
}

var cqBQBoolFlags = map[string]bool{
	"-j":                          true,
	"--job":                       true,
	"--nojob":                     true,
	"-q":                          true,
	"--quiet":                     true,
	"--noquiet":                   true,
	"--headless":                  true,
	"--noheadless":                true,
	"--debug_mode":                true,
	"--nodebug_mode":              true,
	"--use_gce_service_account":   true,
	"--nouse_gce_service_account": true,
	"--nosynchronous_mode":        true,
	"--synchronous_mode":          true,
	"-sync":                       true,
	"--sync":                      true,
	"--nosync":                    true,
	"--mtls":                      true,
	"--nomtls":                    true,
	"--enable_gdrive":             true,
	"--noenable_gdrive":           true,
	"--use_google_auth":           true,
	"--nouse_google_auth":         true,
	"--disable_ssl_validation":    true,
	"--nodisable_ssl_validation":  true,
	"--fingerprint_job_id":        true,
	"--nofingerprint_job_id":      true,
	"--use_regional_endpoints":    true,
	"--nouse_regional_endpoints":  true,
	"--nouse_legacy_sql":          true,
	"--use_legacy_sql":            true,
}

var cqBQShowBoolFlags = map[string]bool{
	"-d":                             true,
	"--dataset":                      true,
	"--nodataset":                    true,
	"-m":                             true,
	"--model":                        true,
	"--nomodel":                      true,
	"--capacity_commitment":          true,
	"--nocapacity_commitment":        true,
	"--connection":                   true,
	"--noconnection":                 true,
	"--encryption_service_account":   true,
	"--noencryption_service_account": true,
	"--materialized_view":            true,
	"--nomaterialized_view":          true,
	"--migration_workflow":           true,
	"--nomigration_workflow":         true,
	"--reservation":                  true,
	"--noreservation":                true,
	"--reservation_assignment":       true,
	"--noreservation_assignment":     true,
	"--reservation_group":            true,
	"--noreservation_group":          true,
	"--routine":                      true,
	"--noroutine":                    true,
	"--row_access_policy":            true,
	"--norow_access_policy":          true,
	"--schema":                       true,
	"--noschema":                     true,
	"--table_replica":                true,
	"--notable_replica":              true,
	"--transfer_config":              true,
	"--notransfer_config":            true,
	"--transfer_run":                 true,
	"--notransfer_run":               true,
	"--view":                         true,
	"--noview":                       true,
}

// cqUpgradeBQShowProblems validates every `bq show` invocation across fenced
// and inline commands in upgradeSection, requiring an enabled job flag after
// `show` and a non-empty job ID on every invocation.
func cqUpgradeBQShowProblems(upgradeSection string) []string {
	var probs []string
	bqShowCount := 0

	for _, stmt := range cqUpgradeShellStatements(upgradeSection) {
		words := cqShellWordsWithoutRedirs(stmt)
		idx := 0
		for idx < len(words) && isShellEnvAssign(words[idx]) {
			idx++
		}
		if idx < len(words) && words[idx] == "env" {
			idx++
			for idx < len(words) && (isShellEnvAssign(words[idx]) || strings.HasPrefix(words[idx], "-")) {
				idx++
			}
		}
		if idx >= len(words) || path.Base(words[idx]) != "bq" {
			continue
		}

		args := words[idx+1:]
		subcmd := ""
		subIdx := -1
		danglingBeforeShow := false
		preShowJobFlag := false
		for i := 0; i < len(args); i++ {
			w := args[i]
			if w == "--" {
				if i+1 < len(args) {
					subcmd = args[i+1]
					subIdx = i + 1
				}
				break
			}
			if strings.HasPrefix(w, "-") {
				if isCQBQJobFlag(w) {
					preShowJobFlag = true
					continue
				}
				if _, val, hasEq := strings.Cut(w, "="); hasEq {
					if strings.TrimSpace(val) == "" {
						danglingBeforeShow = true
					}
					continue
				}
				takesValue := !cqBQBoolFlags[w]
				if takesValue {
					if i+1 >= len(args) {
						break
					}
					next := args[i+1]
					if strings.HasPrefix(next, "-") {
						danglingBeforeShow = true
						continue
					}
					if strings.TrimSpace(next) == "" {
						danglingBeforeShow = true
						i++
						continue
					}
					if next == "show" {
						danglingBeforeShow = true
						subcmd = "show"
						subIdx = i + 1
						break
					}
					i++
				}
				continue
			}
			subcmd = w
			subIdx = i
			break
		}
		if subcmd != "show" {
			continue
		}
		bqShowCount++
		if danglingBeforeShow {
			probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command has global flag missing value before show: "+stmt)
			continue
		}
		if preShowJobFlag {
			probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command must pass -j or --job for job IDs (after `show`, not before): "+stmt)
			continue
		}

		jobFlagEnabled := false
		applyJobFlag := func(w string) {
			if w == "-j" || w == "--job" {
				jobFlagEnabled = true
				return
			}
			if w == "--nojob" {
				jobFlagEnabled = false
				return
			}
			if val, ok := strings.CutPrefix(w, "--job="); ok {
				lv := strings.ToLower(val)
				jobFlagEnabled = lv == "true" || lv == "1"
				return
			}
			if val, ok := strings.CutPrefix(w, "-j="); ok {
				lv := strings.ToLower(val)
				jobFlagEnabled = lv == "true" || lv == "1"
			}
		}

		danglingAfterShow := false
		var jobIDs []string
		afterDoubleDash := false
		for i := subIdx + 1; i < len(args); i++ {
			w := args[i]
			if !afterDoubleDash && w == "--" {
				afterDoubleDash = true
				continue
			}
			if !afterDoubleDash && strings.HasPrefix(w, "-") {
				if _, val, hasEq := strings.Cut(w, "="); hasEq {
					if strings.TrimSpace(val) == "" {
						danglingAfterShow = true
					}
					applyJobFlag(w)
					continue
				}
				applyJobFlag(w)
				takesValue := !cqBQBoolFlags[w] && !cqBQShowBoolFlags[w]
				if takesValue {
					if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") || strings.TrimSpace(args[i+1]) == "" {
						danglingAfterShow = true
						if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
							i++
						}
						continue
					}
					i++
				}
				continue
			}
			if strings.TrimSpace(w) != "" {
				jobIDs = append(jobIDs, w)
			}
		}
		switch {
		case danglingAfterShow:
			probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command has flag missing value after show: "+stmt)
		case !jobFlagEnabled:
			probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command must pass -j or --job for job IDs: "+stmt)
		case len(jobIDs) == 0:
			probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command must pass -j or --job for job IDs (missing job ID): "+stmt)
		case len(jobIDs) > 1:
			probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command must pass exactly one job ID: "+stmt)
		}
	}

	mentionsBQShow := strings.Contains(strings.ToLower(upgradeSection), "bq show") ||
		strings.Contains(upgradeSection, "statistics.endTime")
	if bqShowCount == 0 && mentionsBQShow {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section `bq show` command must pass -j or --job for job IDs")
	}
	return probs
}

func cqUpgradeReadmeProblems(cqReadme string) []string {
	_, afterUpgrade, hasUpgrade := strings.Cut(cqReadme, "### Upgrading from v0.2.0 Flat-Field Continuous Queries")
	if !hasUpgrade {
		return []string{"deploy/continuous-queries/README.md missing v0.2.0 upgrade section"}
	}
	upgradeSection, _, _ := strings.Cut(afterUpgrade, "\n## ")
	if beforeSub, _, hasSub := strings.Cut(upgradeSection, "\n### "); hasSub {
		upgradeSection = beforeSub
	}

	var probs []string
	planCount, applyCount := 0, 0
	applyBeforePlan := false

	for _, blk := range extractFencedBlocks(upgradeSection) {
		switch blk.lang {
		case "", "bash", "sh", "shell":
		default:
			continue
		}
		for _, cmd := range logicalShellCommands(blk.body) {
			for _, stmt := range splitSimpleShellStatements(cmd) {
				words := splitQuickstartShellWords(stmt)
				idx := 0
				for idx < len(words) && isShellEnvAssign(words[idx]) {
					idx++
				}
				if idx < len(words) && words[idx] == "env" {
					idx++
					for idx < len(words) && (isShellEnvAssign(words[idx]) || strings.HasPrefix(words[idx], "-")) {
						idx++
					}
				}
				if idx >= len(words) || path.Base(words[idx]) != "terraform" {
					continue
				}

				args := words[idx+1:]
				chdir := ""
				subcmd := ""
				subIdx := -1
				for i := 0; i < len(args); i++ {
					w := args[i]
					if w == "--" {
						break
					}
					if v, ok := strings.CutPrefix(w, "-chdir="); ok {
						chdir = v
						continue
					}
					if v, ok := strings.CutPrefix(w, "--chdir="); ok {
						chdir = v
						continue
					}
					if w == "-chdir" || w == "--chdir" {
						if i+1 < len(args) {
							i++
							chdir = args[i]
						}
						continue
					}
					if strings.HasPrefix(w, "-") {
						continue
					}
					subcmd = w
					subIdx = i
					break
				}
				if subcmd != "plan" && subcmd != "apply" {
					continue
				}

				if subcmd == "plan" {
					planCount++
				} else {
					applyCount++
					if planCount == 0 {
						applyBeforePlan = true
					}
				}

				if chdir == "" || path.Clean(chdir) != "deploy/terraform" {
					probs = append(probs, "deploy/continuous-queries/README.md upgrade `terraform "+subcmd+"` command must pass -chdir=deploy/terraform: "+stmt)
				}

				vars := map[string]string{}
				missingVarValue := false
				missingVarFileValue := false
				emptyVarFileValue := false
				varFileOverrodeProject := false
				varFileOverrodeCQ := false
				recordVar := func(assign string) {
					k, val, hasEq := strings.Cut(assign, "=")
					if !hasEq {
						return
					}
					vars[k] = val
					switch k {
					case "project_id":
						varFileOverrodeProject = false
					case "enable_continuous_queries":
						varFileOverrodeCQ = false
					}
				}
				recordVarFile := func() {
					if strings.TrimSpace(vars["project_id"]) != "" {
						varFileOverrodeProject = true
					}
					if vars["enable_continuous_queries"] == "true" {
						varFileOverrodeCQ = true
					}
					clear(vars)
				}
				handleVarFile := func(pathVal string) {
					if strings.TrimSpace(pathVal) == "" {
						emptyVarFileValue = true
						return
					}
					recordVarFile()
				}
				for i := subIdx + 1; i < len(args); i++ {
					w := args[i]
					if w == "--" {
						break
					}
					if v, ok := strings.CutPrefix(w, "-var="); ok {
						recordVar(v)
						continue
					}
					if v, ok := strings.CutPrefix(w, "--var="); ok {
						recordVar(v)
						continue
					}
					if w == "-var" || w == "--var" {
						if i+1 < len(args) {
							i++
							recordVar(args[i])
						} else {
							missingVarValue = true
						}
						continue
					}
					if v, ok := strings.CutPrefix(w, "-var-file="); ok {
						handleVarFile(v)
						continue
					}
					if v, ok := strings.CutPrefix(w, "--var-file="); ok {
						handleVarFile(v)
						continue
					}
					if w == "-var-file" || w == "--var-file" {
						if i+1 < len(args) {
							i++
							handleVarFile(args[i])
						} else {
							missingVarFileValue = true
						}
						continue
					}
				}
				if missingVarValue {
					probs = append(probs, "deploy/continuous-queries/README.md upgrade `terraform "+subcmd+"` command has dangling -var flag: "+stmt)
				}
				if missingVarFileValue {
					probs = append(probs, "deploy/continuous-queries/README.md upgrade `terraform "+subcmd+"` command has dangling -var-file flag: "+stmt)
				}
				if emptyVarFileValue {
					probs = append(probs, "deploy/continuous-queries/README.md upgrade `terraform "+subcmd+"` command has empty -var-file value: "+stmt)
				}
				if strings.TrimSpace(vars["project_id"]) == "" {
					suffix := ""
					if varFileOverrodeProject {
						suffix = " (overridden by later -var-file)"
					}
					probs = append(probs, "deploy/continuous-queries/README.md upgrade `terraform "+subcmd+"` command missing non-empty -var project_id"+suffix+": "+stmt)
				}
				if vars["enable_continuous_queries"] != "true" {
					suffix := ""
					if varFileOverrodeCQ {
						suffix = " (overridden by later -var-file)"
					}
					probs = append(probs, "deploy/continuous-queries/README.md upgrade `terraform "+subcmd+"` command missing -var enable_continuous_queries=true"+suffix+": "+stmt)
				}
			}
		}
	}

	if planCount == 0 {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section missing fenced `terraform -chdir=deploy/terraform plan` command")
	}
	if applyCount == 0 {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section missing fenced `terraform -chdir=deploy/terraform apply` command")
	}
	if applyBeforePlan {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must run `terraform plan` before `terraform apply`")
	}
	cancelIdx := strings.Index(upgradeSection, "bq cancel")
	applyIdx := strings.Index(upgradeSection, "terraform -chdir=deploy/terraform apply")
	preCancelCut := len(upgradeSection)
	if cancelIdx >= 0 {
		preCancelCut = cancelIdx
	}
	if applyIdx >= 0 && applyIdx < preCancelCut {
		preCancelCut = applyIdx
	}
	beforeCancel := strings.ToLower(upgradeSection[:preCancelCut])
	if !strings.Contains(beforeCancel, "record") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must instruct recording a cutoff timestamp before cancelling jobs or running terraform apply")
	}
	if !strings.Contains(beforeCancel, "timestamp") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must name a timestamp to record before cancelling jobs or running terraform apply")
	}
	if !strings.Contains(beforeCancel, "cutoff") && !strings.Contains(beforeCancel, "end timestamp") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must specify a cutoff or end timestamp before cancelling jobs or running terraform apply")
	}
	if !strings.Contains(beforeCancel, "before cancelling") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must instruct recording the timestamp before cancelling jobs")
	}
	probs = append(probs, cqUpgradeBQShowProblems(upgradeSection)...)
	afterCancel := upgradeSection
	if cancelIdx >= 0 {
		afterCancel = upgradeSection[cancelIdx:]
	}
	if !strings.Contains(afterCancel, "APPENDS") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must document the APPENDS restart bound")
	}
	if !strings.Contains(afterCancel, "INTERVAL 10 MINUTE") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must document the default INTERVAL 10 MINUTE lookback limit")
	}
	if !strings.Contains(afterCancel, "TIMESTAMP('") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must document TIMESTAMP('...') for ISO-8601 restart bounds")
	}
	if !strings.Contains(afterCancel, "TIMESTAMP_MILLIS(") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must document TIMESTAMP_MILLIS(...) for statistics.endTime epoch-millisecond bounds")
	}
	if !strings.Contains(afterCancel, "alert_id") {
		probs = append(probs, "deploy/continuous-queries/README.md upgrade section must document alert_id deduplication for restart overlap")
	}
	return probs
}

func TestContinuousQueriesUpgradeReadmeGuards(t *testing.T) {
	cqReadme := testsupport.ReadRepoText(t, "deploy/continuous-queries/README.md")
	if probs := cqUpgradeReadmeProblems(cqReadme); len(probs) != 0 {
		t.Fatalf("shipped deploy/continuous-queries/README.md upgrade section failed: %v", probs)
	}

	cases := []struct {
		name    string
		old     string
		new     string
		wantSub string
	}{
		{
			name:    "plan_drops_project_id",
			old:     "terraform -chdir=deploy/terraform plan \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\"",
			new:     "terraform -chdir=deploy/terraform plan \\\n     -var=\"enable_continuous_queries=true\"",
			wantSub: "upgrade `terraform plan` command missing non-empty -var project_id",
		},
		{
			name:    "plan_drops_enable_continuous_queries",
			old:     "terraform -chdir=deploy/terraform plan \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform plan \\\n     -var=\"project_id=my-project\" \\",
			wantSub: "upgrade `terraform plan` command missing -var enable_continuous_queries=true",
		},
		{
			name:    "apply_drops_project_id",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\"",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"enable_continuous_queries=true\"",
			wantSub: "upgrade `terraform apply` command missing non-empty -var project_id",
		},
		{
			name:    "apply_drops_enable_continuous_queries",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true",
		},
		{
			name:    "apply_comments_out_enable_continuous_queries",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     # -var=\"enable_continuous_queries=true\" \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true",
		},
		{
			name:    "apply_overrides_enable_continuous_queries_false",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var=\"enable_continuous_queries=false\" \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true",
		},
		{
			name:    "apply_empty_project_id",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\"",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=\"",
			wantSub: "upgrade `terraform apply` command missing non-empty -var project_id",
		},
		{
			name:    "chained_terraform_apply_drops_cq",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var=\"enable_alerts_dead_letter_topic=true\"",
			new:     "terraform -chdir=deploy/terraform apply -var=\"project_id=my-project\" -var=\"enable_continuous_queries=true\" && terraform -chdir=deploy/terraform apply -var=\"project_id=my-project\"",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true",
		},
		{
			name:    "bare_terraform_apply_omits_chdir",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\"",
			new:     "terraform apply \\\n     -var=\"project_id=my-project\"",
			wantSub: "upgrade `terraform apply` command must pass -chdir=deploy/terraform",
		},
		{
			name:    "missing_plan_command",
			old:     "terraform -chdir=deploy/terraform plan",
			new:     "terraform -chdir=deploy/terraform validate",
			wantSub: "missing fenced `terraform -chdir=deploy/terraform plan` command",
		},
		{
			name:    "missing_apply_command",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\"",
			new:     "terraform -chdir=deploy/terraform show \\\n     -var=\"project_id=my-project\"",
			wantSub: "missing fenced `terraform -chdir=deploy/terraform apply` command",
		},
		{
			name:    "apply_var_file_after_cq_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file=prod.tfvars \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true (overridden by later -var-file)",
		},
		{
			name:    "apply_space_var_file_after_cq_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file prod.tfvars \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true (overridden by later -var-file)",
		},
		{
			name:    "apply_double_dash_var_file_eq_after_cq_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     --var-file=prod.tfvars \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true (overridden by later -var-file)",
		},
		{
			name:    "apply_double_dash_space_var_file_after_cq_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     --var-file prod.tfvars \\",
			wantSub: "upgrade `terraform apply` command missing -var enable_continuous_queries=true (overridden by later -var-file)",
		},
		{
			name:    "apply_dangling_var_file_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var=\"enable_alerts_dead_letter_topic=true\"",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var=\"enable_alerts_dead_letter_topic=true\" \\\n     -var-file",
			wantSub: "upgrade `terraform apply` command has dangling -var-file flag",
		},
		{
			name:    "apply_var_file_after_project_id_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var-file=prod.tfvars \\\n     -var=\"enable_continuous_queries=true\" \\",
			wantSub: "upgrade `terraform apply` command missing non-empty -var project_id (overridden by later -var-file)",
		},
		{
			name:    "plan_var_file_after_cq_rejected",
			old:     "terraform -chdir=deploy/terraform plan \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform plan \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file=prod.tfvars \\",
			wantSub: "upgrade `terraform plan` command missing -var enable_continuous_queries=true (overridden by later -var-file)",
		},
		{
			name:    "apply_empty_var_file_eq_before_vars_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var-file= \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			wantSub: "upgrade `terraform apply` command has empty -var-file value",
		},
		{
			name:    "apply_empty_double_dash_var_file_eq_before_vars_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     --var-file= \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			wantSub: "upgrade `terraform apply` command has empty -var-file value",
		},
		{
			name:    "apply_empty_space_var_file_before_vars_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var-file \"\" \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			wantSub: "upgrade `terraform apply` command has empty -var-file value",
		},
		{
			name:    "apply_empty_double_dash_space_var_file_before_vars_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     --var-file \"\" \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			wantSub: "upgrade `terraform apply` command has empty -var-file value",
		},
		{
			name:    "apply_empty_var_file_after_vars_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file= \\",
			wantSub: "upgrade `terraform apply` command has empty -var-file value",
		},
		{
			name:    "apply_empty_var_file_whitespace_rejected",
			old:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			new:     "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file=\"   \" \\",
			wantSub: "upgrade `terraform apply` command has empty -var-file value",
		},
		{
			name:    "omits_record_verb_before_cancel",
			old:     "Record a cutoff UTC timestamp",
			new:     "Note a cutoff UTC timestamp",
			wantSub: "must instruct recording a cutoff timestamp before cancelling jobs or running terraform apply",
		},
		{
			name:    "omits_timestamp_noun_before_cancel",
			old:     "Record a cutoff UTC timestamp",
			new:     "Record a cutoff UTC marker",
			wantSub: "must name a timestamp to record before cancelling jobs or running terraform apply",
		},
		{
			name:    "omits_cutoff_or_end_noun_before_cancel",
			old:     "Record a cutoff UTC timestamp",
			new:     "Record a UTC timestamp",
			wantSub: "must specify a cutoff or end timestamp before cancelling jobs or running terraform apply",
		},
		{
			name:    "moves_timestamp_recording_after_cancel",
			old:     "before cancelling the",
			new:     "after cancelling the",
			wantSub: "must instruct recording the timestamp before cancelling jobs",
		},
		{
			name:    "drops_bq_show_job_flag",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_job_false_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson --job=false <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_nojob_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson --nojob <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_job_then_nojob_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j --nojob <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_job_then_job_false_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j --job=false <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_job_then_short_j_false_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j -j=false <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_pre_show_job_flag_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq -j show --format=prettyjson <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_earlier_misplaced_double_dash_job_hidden_by_later_j_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --job show --format=prettyjson -j <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_earlier_misplaced_short_j_hidden_by_later_j_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq -j show --format=prettyjson -j <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_earlier_misplaced_job_eq_true_hidden_by_later_j_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --job=true show --format=prettyjson -j <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_earlier_misplaced_short_j_eq_true_hidden_by_later_j_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq -j=true show --format=prettyjson -j <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_earlier_misplaced_nojob_hidden_by_later_j_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --nojob show --format=prettyjson -j <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_dangling_global_flag_before_show_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_value_global_flag_followed_by_option_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location --project_id=my-project show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_value_global_flag_empty_arg_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location \"\" show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_value_global_flag_whitespace_arg_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location \"   \" show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_value_global_flag_before_double_dash_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location -- show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_dangling_short_n_before_show_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq -n show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_dangling_max_rows_before_show_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --max_rows show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_missing_job_id_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j",
			wantSub: "(missing job ID)",
		},
		{
			name:    "bq_show_attached_placeholder_flag_not_job_id_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j --project_id=<project_id>",
			wantSub: "(missing job ID)",
		},
		{
			name:    "bq_show_secondary_attached_placeholder_missing_j_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`",
			new:     "`bq show --format=prettyjson -j <job_id>` or `bq --location=<location> show <job_id>`",
			wantSub: "bq --location=<location> show <job_id>",
		},
		{
			name:    "bq_show_empty_attached_global_flag_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location= show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_empty_quoted_attached_global_flag_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location=\"\" show --format=prettyjson -j <job_id>",
			wantSub: "global flag missing value before show",
		},
		{
			name:    "bq_show_empty_attached_flag_after_show_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson --project_id= -j <job_id>",
			wantSub: "flag missing value after show",
		},
		{
			name:    "bq_show_dangling_spaced_flag_after_show_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j <job_id> --project_id",
			wantSub: "flag missing value after show",
		},
		{
			name:    "bq_show_multiple_job_ids_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j <job_id_1> <job_id_2>",
			wantSub: "must pass exactly one job ID",
		},
		{
			name:    "bq_show_output_redirect_spaced_not_job_id_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j > job.json",
			wantSub: "(missing job ID)",
		},
		{
			name:    "bq_show_output_redirect_attached_not_job_id_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j >job.json",
			wantSub: "(missing job ID)",
		},
		{
			name:    "bq_show_output_redirect_after_double_dash_not_job_id_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j -- > job.json",
			wantSub: "(missing job ID)",
		},
		{
			name:    "bq_show_fd_redirect_not_job_id_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq show --format=prettyjson -j 2>err.log",
			wantSub: "(missing job ID)",
		},
		{
			name:    "bq_show_cmdsubst_assignment_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`",
			new:     "`END_MS=\"$(bq show --format=prettyjson \"$JOB_ID\" | jq -r .statistics.endTime)\"`",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_secondary_cmdsubst_lookup_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`).",
			new:     "`bq show --format=prettyjson -j <job_id>`).\n\n   ```bash\n   BAD=\"$(bq show job123)\"\n   ```",
			wantSub: "bq show job123",
		},
		{
			name:    "bq_show_unquoted_cmdsubst_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`).",
			new:     "`bq show --format=prettyjson -j <job_id>`).\n\n   ```bash\n   BAD=$(bq show job123 | jq -r .id)\n   ```",
			wantSub: "bq show job123",
		},
		{
			name:    "bq_show_secondary_backtick_cmdsubst_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`).",
			new:     "`bq show --format=prettyjson -j <job_id>`).\n\n   ```bash\n   BAD=`bq show job123`\n   ```",
			wantSub: "bq show job123",
		},
		{
			name:    "bq_show_global_flag_missing_job_flag_rejected",
			old:     "bq show --format=prettyjson -j <job_id>",
			new:     "bq --location=US show --format=prettyjson <job_id>",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "bq_show_second_inline_lookup_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`",
			new:     "`bq show --format=prettyjson -j <job_id>` or `bq show <job_id_2>`",
			wantSub: "bq show <job_id_2>",
		},
		{
			name:    "bq_show_second_env_prefix_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`",
			new:     "`bq show --format=prettyjson -j <job_id>` or `env FOO=bar bq show <job_id_2>`",
			wantSub: "env FOO=bar bq show <job_id_2>",
		},
		{
			name:    "bq_show_multiline_inline_backtick_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`",
			new:     "`bq show --format=prettyjson -j <job_id>` or `bq show \\\n  --format=prettyjson <job_id_2>`",
			wantSub: "bq show --format=prettyjson <job_id_2>",
		},
		{
			name:    "bq_show_second_fenced_lookup_missing_job_flag_rejected",
			old:     "`bq show --format=prettyjson -j <job_id>`).",
			new:     "`bq show --format=prettyjson -j <job_id>`).\n\n   ```bash\n   bq --location=US show \\\n     --format=prettyjson <job_id_2>\n   ```",
			wantSub: "bq --location=US show --format=prettyjson <job_id_2>",
		},
		{
			name:    "bq_show_removed_while_statistics_endtime_remains",
			old:     "`bq show --format=prettyjson -j <job_id>`",
			new:     "the BigQuery jobs API",
			wantSub: "`bq show` command must pass -j or --job for job IDs",
		},
		{
			name:    "omits_restart_appends",
			old:     "   Because `continuous_queries_bq_cli_commands` and\n   `continuous_queries_rendered_sql` default each `APPENDS` call to\n   `CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE`, a pause longer than 10 minutes\n   between cancelling the v0.2.0 jobs and starting the replacement jobs will\n   skip spans committed while no job was publishing. If the maintenance pause\n   exceeded (or may exceed) 10 minutes, use the SQL from\n   `continuous_queries_rendered_sql` and replace\n   `CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE` in the initial `APPENDS` lower",
			new:     "   Because `continuous_queries_bq_cli_commands` and\n   `continuous_queries_rendered_sql` default each stream call to\n   `CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE`, a pause longer than 10 minutes\n   between cancelling the v0.2.0 jobs and starting the replacement jobs will\n   skip spans committed while no job was publishing. If the maintenance pause\n   exceeded (or may exceed) 10 minutes, use the SQL from\n   `continuous_queries_rendered_sql` and replace\n   `CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE` in the initial stream lower",
			wantSub: "must document the APPENDS restart bound",
		},
		{
			name:    "omits_restart_interval_10_minute",
			old:     "   `continuous_queries_rendered_sql` default each `APPENDS` call to\n   `CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE`, a pause longer than 10 minutes\n   between cancelling the v0.2.0 jobs and starting the replacement jobs will\n   skip spans committed while no job was publishing. If the maintenance pause\n   exceeded (or may exceed) 10 minutes, use the SQL from\n   `continuous_queries_rendered_sql` and replace\n   `CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE` in the initial `APPENDS` lower",
			new:     "   `continuous_queries_rendered_sql` default each `APPENDS` call to\n   a 10-minute lookback, a pause longer than 10 minutes\n   between cancelling the v0.2.0 jobs and starting the replacement jobs will\n   skip spans committed while no job was publishing. If the maintenance pause\n   exceeded (or may exceed) 10 minutes, use the SQL from\n   `continuous_queries_rendered_sql` and replace\n   the default lookback in the initial `APPENDS` lower",
			wantSub: "must document the default INTERVAL 10 MINUTE lookback limit",
		},
		{
			name:    "omits_restart_iso_timestamp_helper",
			old:     "TIMESTAMP('<recorded_timestamp>')",
			new:     "DATETIME('<recorded_timestamp>')",
			wantSub: "must document TIMESTAMP('...') for ISO-8601 restart bounds",
		},
		{
			name:    "omits_restart_timestamp_millis_helper",
			old:     "TIMESTAMP_MILLIS(<end_time_ms>)",
			new:     "TIMESTAMP(<end_time_ms>)",
			wantSub: "must document TIMESTAMP_MILLIS(...) for statistics.endTime epoch-millisecond bounds",
		},
		{
			name:    "omits_restart_alert_id_dedup",
			old:     "relying on `alert_id`",
			new:     "relying on `span_id`",
			wantSub: "must document alert_id deduplication for restart overlap",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(cqReadme, tc.old, tc.new, 1)
			if mutated == cqReadme {
				t.Fatalf("mutation %q did not change deploy/continuous-queries/README.md", tc.name)
			}
			probs := cqUpgradeReadmeProblems(mutated)
			found := false
			for _, p := range probs {
				if strings.Contains(p, tc.wantSub) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("cqUpgradeReadmeProblems() = %v, want substring %q", probs, tc.wantSub)
			}
		})
	}

	t.Run("apply_var_false_after_var_file_does_not_claim_var_file_override", func(t *testing.T) {
		mutated := strings.Replace(cqReadme,
			"terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			"terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file=prod.tfvars \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=false\" \\", 1)
		if mutated == cqReadme {
			t.Fatal("mutation did not change deploy/continuous-queries/README.md")
		}
		probs := cqUpgradeReadmeProblems(mutated)
		if len(probs) != 1 || !strings.Contains(probs[0], "missing -var enable_continuous_queries=true:") || strings.Contains(probs[0], "overridden by later -var-file") {
			t.Fatalf("cqUpgradeReadmeProblems() = %v, want single missing enable_continuous_queries=true error without -var-file suffix", probs)
		}
	})

	t.Run("apply_empty_var_file_after_vars_does_not_claim_var_file_override", func(t *testing.T) {
		mutated := strings.Replace(cqReadme,
			"terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			"terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file= \\", 1)
		if mutated == cqReadme {
			t.Fatal("mutation did not change deploy/continuous-queries/README.md")
		}
		probs := cqUpgradeReadmeProblems(mutated)
		if len(probs) != 1 || !strings.Contains(probs[0], "has empty -var-file value:") || strings.Contains(probs[0], "overridden by later -var-file") {
			t.Fatalf("cqUpgradeReadmeProblems() = %v, want single empty -var-file error without -var-file override suffix", probs)
		}
	})

	t.Run("apply_empty_var_file_before_vars_reports_single_error", func(t *testing.T) {
		mutated := strings.Replace(cqReadme,
			"terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
			"terraform -chdir=deploy/terraform apply \\\n     -var-file= \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\", 1)
		if mutated == cqReadme {
			t.Fatal("mutation did not change deploy/continuous-queries/README.md")
		}
		probs := cqUpgradeReadmeProblems(mutated)
		if len(probs) != 1 || !strings.Contains(probs[0], "has empty -var-file value:") || strings.Contains(probs[0], "overridden by later -var-file") {
			t.Fatalf("cqUpgradeReadmeProblems() = %v, want single empty -var-file error without -var-file override suffix", probs)
		}
	})

	t.Run("apply_before_plan", func(t *testing.T) {
		mutated := strings.NewReplacer(
			"terraform -chdir=deploy/terraform plan \\", "terraform -chdir=deploy/terraform apply \\",
			"terraform -chdir=deploy/terraform apply \\", "terraform -chdir=deploy/terraform plan \\",
		).Replace(cqReadme)
		if mutated == cqReadme {
			t.Fatal("mutation did not change deploy/continuous-queries/README.md")
		}
		probs := cqUpgradeReadmeProblems(mutated)
		found := false
		for _, p := range probs {
			if strings.Contains(p, "must run `terraform plan` before `terraform apply`") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("cqUpgradeReadmeProblems() = %v, want apply-before-plan error", probs)
		}
	})
}

func TestContinuousQueriesUpgradeReadmeGuardsAcceptValidVariants(t *testing.T) {
	cqReadme := testsupport.ReadRepoText(t, "deploy/continuous-queries/README.md")
	const applyVars = "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\"

	cases := []struct {
		name        string
		old         string
		replacement string
	}{
		{
			name:        "single_quoted_and_space_separated_vars_and_env_prefix",
			old:         applyVars,
			replacement: "TF_IN_AUTOMATION=1 terraform -chdir='deploy/terraform' apply \\\n     -var='project_id=my-project' \\\n     -var enable_continuous_queries=true \\",
		},
		{
			name:        "var_file_before_explicit_vars",
			old:         applyVars,
			replacement: "terraform -chdir=deploy/terraform apply \\\n     -var-file=prod.tfvars \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
		},
		{
			name:        "vars_re_enabled_after_var_file",
			old:         applyVars,
			replacement: "terraform -chdir=deploy/terraform apply \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\\n     -var-file=prod.tfvars \\\n     -var=\"project_id=my-project\" \\\n     -var=\"enable_continuous_queries=true\" \\",
		},
		{
			name:        "bq_show_with_global_flag",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --location=US show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_space_separated_global_and_show_flags",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --location US show --format prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_job_equals_true",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson --job=true <job_id>",
		},
		{
			name:        "bq_show_with_double_dash_job",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson --job <job_id>",
		},
		{
			name:        "bq_show_nojob_overridden_by_j",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson --nojob -j <job_id>",
		},
		{
			name:        "bq_show_j_equals_true_case_insensitive",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson -j=True <job_id>",
		},
		{
			name:        "bq_show_with_env_prefix",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "env BQ_ENV=1 bq show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_double_dash_before_job_id",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson -j -- -job",
		},
		{
			name:        "bq_show_multiline_inline_backtick",
			old:         "`bq show --format=prettyjson -j <job_id>`",
			replacement: "`bq show \\\n  --format=prettyjson \\\n  -j <job_id>`",
		},
		{
			name:        "bq_show_fenced_multiline_continuation",
			old:         "`bq show --format=prettyjson -j <job_id>`).",
			replacement: "`bq show --format=prettyjson -j <job_id>`).\n\n   ```bash\n   bq --location=US show \\\n     --format=prettyjson \\\n     -j <job_id>\n   ```",
		},
		{
			name:        "bq_show_captured_in_cmdsubst_assignment",
			old:         "`bq show --format=prettyjson -j <job_id>`",
			replacement: "`END_MS=\"$(bq show --format=prettyjson -j \"$JOB_ID\" | jq -r .statistics.endTime)\"`",
		},
		{
			name:        "bq_show_captured_in_unquoted_cmdsubst_assignment",
			old:         "`bq show --format=prettyjson -j <job_id>`",
			replacement: "`END_MS=$(bq show --format=prettyjson -j \"$JOB_ID\" | jq -r .statistics.endTime)`",
		},
		{
			name:        "bq_show_with_attached_placeholder_global_flag",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --location=<location> show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_value_taking_project_id_global_flag",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --project_id my-project show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_global_bool_flags",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --headless -q --nosync show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_trailing_show_bool_flag",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson -j <job_id> --schema",
		},
		{
			name:        "bq_show_with_job_id_and_output_redirect",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --format=prettyjson -j <job_id> > job.json",
		},
		{
			name:        "bq_show_captured_in_backtick_assignment",
			old:         "`bq show --format=prettyjson -j <job_id>`",
			replacement: "```bash\n   END_MS=`bq show --format=prettyjson -j \"$JOB_ID\" | jq -r .statistics.endTime`\n   ```",
		},
		{
			name:        "bq_show_with_mtls_and_sync_bool_flags",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --mtls --sync show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_suffixed_project_placeholder_attached",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --project_id=<team>-prod show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_suffixed_project_placeholder_spaced",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --project_id <team>-prod show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_multi_placeholder_project_flag",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq --project_id=<team>-<env> show --format=prettyjson -j <job_id>",
		},
		{
			name:        "bq_show_with_suffixed_project_placeholder_after_show",
			old:         "bq show --format=prettyjson -j <job_id>",
			replacement: "bq show --project_id=<team>-prod --format=prettyjson -j <job_id>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(cqReadme, tc.old, tc.replacement, 1)
			if mutated == cqReadme {
				t.Fatalf("mutation %q did not change deploy/continuous-queries/README.md", tc.name)
			}
			if probs := cqUpgradeReadmeProblems(mutated); len(probs) != 0 {
				t.Fatalf("cqUpgradeReadmeProblems() for %q = %v, want empty", tc.replacement, probs)
			}
		})
	}

	t.Run("shell_words_preserve_suffixed_placeholders_and_drop_redirects", func(t *testing.T) {
		cases := []struct {
			name string
			stmt string
			want []string
		}{
			{
				name: "suffixed_and_multi_placeholder_flags",
				stmt: "bq --project_id=<team>-prod --dataset=<proj>:<ds> show --impersonate=<sa>@<proj>.iam.gserviceaccount.com -j <job_id>",
				want: []string{"bq", "--project_id=<team>-prod", "--dataset=<proj>:<ds>", "show", "--impersonate=<sa>@<proj>.iam.gserviceaccount.com", "-j", "<job_id>"},
			},
			{
				name: "adjacent_path_redirects_still_dropped",
				stmt: "bq show --format=prettyjson -j <job_id> </tmp/in.jsonl>/tmp/out.json <rows.jsonl>/dev/null",
				want: []string{"bq", "show", "--format=prettyjson", "-j", "<job_id>"},
			},
			{
				name: "adjacent_fd_and_noclobber_redirects_dropped",
				stmt: "bq show --format=prettyjson -j <job_id> <in>&2 <in>|out.txt",
				want: []string{"bq", "show", "--format=prettyjson", "-j", "<job_id>"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := cqShellWordsWithoutRedirs(tc.stmt)
				if !slices.Equal(got, tc.want) {
					t.Errorf("cqShellWordsWithoutRedirs(%q) = %v, want %v", tc.stmt, got, tc.want)
				}
			})
		}
	})
}

func TestHasPayloadToJSONStringStruct(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		want bool
	}{
		{
			name: "valid_nested_payload",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT(name AS span_name, JSON_VALUE(attributes, '$.a') AS a)) AS payload)) AS message",
			want: true,
		},
		{
			name: "case_insensitive_keywords",
			sql:  "SELECT to_json_string(struct(alert_id, to_json_string( struct(name AS span_name) ) as payload)) AS message",
			want: true,
		},
		{
			name: "parens_inside_string_literals_ignored",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT('unbalanced ) ( literal' AS label)) AS payload)) AS message",
			want: true,
		},
		{
			name: "as_payload_inside_string_literal_ignored",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, 'TO_JSON_STRING(STRUCT(a)) AS payload' AS note)) AS message",
			want: false,
		},
		{
			name: "empty_payload_struct_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT()) AS payload)) AS message",
			want: false,
		},
		{
			name: "outer_wrapper_with_to_json_payload_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON(STRUCT(name AS span_name)) AS payload)) AS message",
			want: false,
		},
		{
			name: "non_struct_to_json_string_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(name) AS payload)) AS message",
			want: false,
		},
		{
			name: "concatenated_struct_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(a) || STRUCT(b)) AS payload",
			want: false,
		},
		{
			name: "trailing_concat_after_to_json_string_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(a)) || 'x' AS payload",
			want: false,
		},
		{
			name: "missing_payload_alias_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, name AS span_name)) AS message",
			want: false,
		},
		{
			name: "typed_payload_struct_accepted",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT<span_name STRING>(name)) AS payload)) AS message",
			want: true,
		},
		{
			name: "empty_typed_payload_struct_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT<span_name STRING>()) AS payload)) AS message",
			want: false,
		},
		{
			name: "typed_outer_struct_with_typed_inner_payload_accepted",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING, payload STRING>(alert_id, TO_JSON_STRING(STRUCT<span_name STRING, meta STRUCT<id STRING, title STRING>>(name, STRUCT('a', 'b'))))) AS message",
			want: true,
		},
		{
			name: "typed_outer_struct_with_untyped_inner_payload_accepted",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING, payload STRING>(alert_id, TO_JSON_STRING(STRUCT(name AS span_name)))) AS message",
			want: true,
		},
		{
			name: "typed_outer_struct_arity_mismatch_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING, payload STRING, extra STRING>(alert_id, TO_JSON_STRING(STRUCT<span_name STRING>(name)))) AS message",
			want: false,
		},
		{
			name: "typed_inner_struct_extra_closing_bracket_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT<span_name STRING>>(name)) AS payload)) AS message",
			want: false,
		},
		{
			name: "typed_inner_struct_trailing_type_token_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT<span_name STRING INT64>(name)) AS payload)) AS message",
			want: false,
		},
		{
			name: "typed_inner_struct_arity_mismatch_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id, TO_JSON_STRING(STRUCT<span_name STRING, status_code INT64>(name)) AS payload)) AS message",
			want: false,
		},
		{
			name: "typed_outer_struct_extra_closing_bracket_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING, payload STRING>>(alert_id, TO_JSON_STRING(STRUCT<span_name STRING>(name)))) AS message",
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasPayloadToJSONStringStruct(tc.sql); got != tc.want {
				t.Errorf("hasPayloadToJSONStringStruct(%q) = %v, want %v", tc.sql, got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		sql  string
		want bool
	}{
		{
			name: "untyped_outer_struct",
			sql:  "SELECT TO_JSON_STRING(STRUCT(alert_id)) AS message",
			want: true,
		},
		{
			name: "typed_outer_struct",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING, meta STRUCT<id STRING>>(alert_id, STRUCT('a'))) AS message",
			want: true,
		},
		{
			name: "typed_outer_struct_extra_bracket_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING>>(alert_id)) AS message",
			want: false,
		},
		{
			name: "typed_outer_struct_trailing_type_token_rejected",
			sql:  "SELECT TO_JSON_STRING(STRUCT<alert_id STRING INT64>(alert_id)) AS message",
			want: false,
		},
	} {
		t.Run("outer_"+tc.name, func(t *testing.T) {
			if got := hasOuterToJSONStringStruct(tc.sql); got != tc.want {
				t.Errorf("hasOuterToJSONStringStruct(%q) = %v, want %v", tc.sql, got, tc.want)
			}
		})
	}
}

func isValidNonEmptyPayloadStruct(expr []dashTok) bool {
	if !dashIsToJSONStringStruct(expr) {
		return false
	}
	_, probs := dashValidateInnerPayloadStructFields(expr)
	return len(probs) == 0
}

// hasOuterToJSONStringStruct reports whether sql projects a non-empty outer
// TO_JSON_STRING(STRUCT(...)) or TO_JSON_STRING(STRUCT<...>(...)) expression
// with valid type specification.
func hasOuterToJSONStringStruct(sql string) bool {
	toks, err := dashTokenize(dashPlaceholderPattern.ReplaceAllString(sql, "0"))
	if err != nil {
		return false
	}
	queryToks := toks
	queryDepth := 0
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].depth == 0 && toks[i].up == "AS" && toks[i+1].is("(") {
			if closeIdx := dashClosing(toks, i+1); closeIdx > i+1 {
				queryToks = toks[i+2 : closeIdx]
				queryDepth = toks[i+1].depth + 1
			}
			break
		}
	}
	for i := 0; i+4 < len(queryToks); i++ {
		if queryToks[i].depth != queryDepth || queryToks[i].up != "TO_JSON_STRING" || !queryToks[i+1].is("(") || queryToks[i+2].up != "STRUCT" {
			continue
		}
		openParen, isTyped := dashStructOpenParen(queryToks, i+2)
		if openParen < 0 {
			continue
		}
		end := dashClosing(queryToks, openParen)
		if end <= openParen+1 || dashClosing(queryToks, i+1) != end+1 {
			continue
		}
		if isTyped {
			if _, err := dashTypedStructSpecNames(queryToks, i+2, openParen); err != nil {
				return false
			}
		}
		return true
	}
	return false
}

// hasPayloadToJSONStringStruct reports whether the payload field (either via
// `... AS payload` or via a `payload` declaration in a typed outer
// `STRUCT<...>(...)`) is a non-empty TO_JSON_STRING(STRUCT(...)), using
// dashTokenize so string literals and comments containing parentheses or
// keywords cannot fool the check.
func hasPayloadToJSONStringStruct(sql string) bool {
	toks, err := dashTokenize(dashPlaceholderPattern.ReplaceAllString(sql, "0"))
	if err != nil {
		return false
	}
	asIdx := -1
	for i := len(toks) - 2; i >= 0; i-- {
		if toks[i].up == "AS" &&
			toks[i+1].depth == toks[i].depth &&
			(toks[i+1].kind == dashWord || toks[i+1].kind == dashIdent) &&
			strings.EqualFold(toks[i+1].text, "payload") {
			asIdx = i
			break
		}
	}
	if asIdx > 0 {
		d := toks[asIdx].depth
		exprStart := asIdx
		for exprStart > 0 {
			prev := toks[exprStart-1]
			if prev.depth < d {
				break
			}
			if prev.depth == d && (prev.is(",") || prev.up == "SELECT" || prev.up == "DISTINCT" || prev.up == "ALL") {
				break
			}
			exprStart--
		}
		return isValidNonEmptyPayloadStruct(toks[exprStart:asIdx])
	}
	// Typed outer STRUCT<..., payload STRING>(..., TO_JSON_STRING(STRUCT(...)))
	// does not use `AS payload` on the positional argument.
	queryToks := toks
	queryDepth := 0
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].depth == 0 && toks[i].up == "AS" && toks[i+1].is("(") {
			if closeIdx := dashClosing(toks, i+1); closeIdx > i+1 {
				queryToks = toks[i+2 : closeIdx]
				queryDepth = toks[i+1].depth + 1
			}
			break
		}
	}
	for i := 0; i+4 < len(queryToks); i++ {
		if queryToks[i].depth != queryDepth || queryToks[i].up != "TO_JSON_STRING" || !queryToks[i+1].is("(") || queryToks[i+2].up != "STRUCT" {
			continue
		}
		openParen, isTyped := dashStructOpenParen(queryToks, i+2)
		if !isTyped || openParen < 0 {
			continue
		}
		end := dashClosing(queryToks, openParen)
		if end <= openParen+1 || dashClosing(queryToks, i+1) != end+1 {
			continue
		}
		specNames, specErr := dashTypedStructSpecNames(queryToks, i+2, openParen)
		if specErr != nil {
			return false
		}
		payloadIdx := -1
		for idx, name := range specNames {
			if strings.EqualFold(name, "payload") {
				payloadIdx = idx
				break
			}
		}
		if payloadIdx < 0 {
			return false
		}
		inner := queryToks[openParen+1 : end]
		innerDepth := queryToks[openParen].depth + 1
		inTypeSpec := dashTypeSpecMask(inner)
		var args [][]dashTok
		start := 0
		for k := 0; k <= len(inner); k++ {
			if k < len(inner) && (inner[k].depth != innerDepth || !inner[k].is(",") || inTypeSpec[k]) {
				continue
			}
			args = append(args, inner[start:k])
			start = k + 1
		}
		if len(args) != len(specNames) {
			return false
		}
		return isValidNonEmptyPayloadStruct(args[payloadIdx])
	}
	return false
}
