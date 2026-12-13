// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestTerraformBoundedWindowTVFsMatchSchemaContract(t *testing.T) {
	const (
		confProject = "p"
		confDataset = "d"
		confSpans   = "otel_spans"
		confLogs    = "otel_logs"
	)
	tf := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	replacer := strings.NewReplacer(
		"${var.project_id}", confProject,
		"${google_bigquery_dataset.otel.dataset_id}", confDataset,
		"${google_bigquery_table.otel_spans_dedup.table_id}", confSpans+"_dedup",
		"${google_bigquery_table.otel_logs_dedup.table_id}", confLogs+"_dedup",
		"${google_bigquery_table.v_gen_ai_spans.table_id}", schema.GenAISpansViewName,
		"${google_bigquery_table.v_gen_ai_metrics.table_id}", schema.GenAIMetricsViewName,
	)
	tf = replacer.Replace(tf)

	wantQueries := schema.CompanionTVFQueries(confProject, confDataset, confSpans, confLogs)
	argRe := regexp.MustCompile(`(?s)arguments\s*\{\s*name\s*=\s*"([^"]+)"\s*data_type\s*=\s*jsonencode\(\{\s*typeKind\s*=\s*"([^"]+)"\s*\}\)\s*\}`)
	for tvfName, wantQuery := range wantQueries {
		blockRe := regexp.MustCompile(`(?s)resource "google_bigquery_routine" "` + regexp.QuoteMeta(tvfName) + `" \{(.*?)\n\}`)
		bm := blockRe.FindStringSubmatch(tf)
		if bm == nil {
			t.Fatalf("deploy/terraform/main.tf missing google_bigquery_routine %q", tvfName)
		}
		block := bm[1]
		if !regexp.MustCompile(`routine_id\s*=\s*"` + regexp.QuoteMeta(tvfName) + `"`).MatchString(block) {
			t.Errorf("Terraform routine %s missing routine_id = %q", tvfName, tvfName)
		}
		if !regexp.MustCompile(`routine_type\s*=\s*"TABLE_VALUED_FUNCTION"`).MatchString(block) {
			t.Errorf("Terraform routine %s missing routine_type = \"TABLE_VALUED_FUNCTION\"", tvfName)
		}
		if !regexp.MustCompile(`language\s*=\s*"SQL"`).MatchString(block) {
			t.Errorf("Terraform routine %s missing language = \"SQL\"", tvfName)
		}
		args := argRe.FindAllStringSubmatch(block, -1)
		if tvfName == schema.GenAIAgentTrajectoryTVFName {
			if len(args) != 4 ||
				args[0][1] != "start_ts" || args[0][2] != "TIMESTAMP" ||
				args[1][1] != "end_ts" || args[1][2] != "TIMESTAMP" ||
				args[2][1] != "context_start_ts" || args[2][2] != "TIMESTAMP" ||
				args[3][1] != "context_end_ts" || args[3][2] != "TIMESTAMP" {
				t.Errorf("Terraform routine %s arguments = %v, want [(start_ts TIMESTAMP), (end_ts TIMESTAMP), (context_start_ts TIMESTAMP), (context_end_ts TIMESTAMP)]", tvfName, args)
			}
		} else if len(args) != 2 ||
			args[0][1] != "start_ts" || args[0][2] != "TIMESTAMP" ||
			args[1][1] != "end_ts" || args[1][2] != "TIMESTAMP" {
			t.Errorf("Terraform routine %s arguments = %v, want [(start_ts TIMESTAMP), (end_ts TIMESTAMP)]", tvfName, args)
		}

		bodyRe := regexp.MustCompile(`(?s)definition_body\s*=\s*<<-?EOT\n(.*?)\n\s*EOT`)
		m := bodyRe.FindStringSubmatch(block)
		if m == nil {
			t.Fatalf("deploy/terraform/main.tf routine %q missing definition_body heredoc", tvfName)
		}
		gotTokens := strings.Fields(testsupport.StripSQLComments(m[1]))
		wantTokens := strings.Fields(testsupport.StripSQLComments(wantQuery))
		if !slices.Equal(gotTokens, wantTokens) {
			t.Errorf("Terraform routine %s definition_body drifted from schema.CompanionTVFQueries:\ngot:\n%s\nwant:\n%s",
				tvfName, strings.Join(gotTokens, " "), strings.Join(wantTokens, " "))
		}
	}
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
	_, afterUpgrade, hasUpgrade := strings.Cut(cqReadme, "### Upgrading from v0.2.0 Flat-Field Continuous Queries")
	if !hasUpgrade {
		t.Error("deploy/continuous-queries/README.md missing v0.2.0 upgrade section")
	} else {
		upgradeSection, _, _ := strings.Cut(afterUpgrade, "\n## ")
		for _, wantFrag := range []string{
			"terraform -chdir=deploy/terraform plan",
			"terraform -chdir=deploy/terraform apply",
			`-var="project_id=`,
			`-var="enable_continuous_queries=true"`,
		} {
			if !strings.Contains(upgradeSection, wantFrag) {
				t.Errorf("deploy/continuous-queries/README.md upgrade section missing %q", wantFrag)
			}
		}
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
		if !regexp.MustCompile(`TO_JSON_STRING\(\s*STRUCT\(`).MatchString(sql) {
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
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasPayloadToJSONStringStruct(tc.sql); got != tc.want {
				t.Errorf("hasPayloadToJSONStringStruct(%q) = %v, want %v", tc.sql, got, tc.want)
			}
		})
	}
}

var payloadAliasRE = regexp.MustCompile(`(?i)\bAS\s+payload\b`)

// hasPayloadToJSONStringStruct reports whether the expression immediately
// preceding "AS payload" is TO_JSON_STRING(STRUCT(...)), without being fooled
// by the outer TO_JSON_STRING(STRUCT(...)) AS message wrapper.
func hasPayloadToJSONStringStruct(sql string) bool {
	locs := payloadAliasRE.FindAllStringIndex(sql, -1)
	if len(locs) == 0 {
		return false
	}
	i := locs[len(locs)-1][0] - 1
	for i >= 0 && (sql[i] == ' ' || sql[i] == '\t' || sql[i] == '\n' || sql[i] == '\r') {
		i--
	}
	if i < 0 || sql[i] != ')' {
		return false
	}
	outerClose := i
	depth := 0
	outerOpen := -1
	for ; i >= 0; i-- {
		switch sql[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				outerOpen = i
			}
		}
		if outerOpen >= 0 {
			break
		}
	}
	if outerOpen < 0 {
		return false
	}
	fnEnd := outerOpen
	for fnEnd > 0 && (sql[fnEnd-1] == ' ' || sql[fnEnd-1] == '\t' || sql[fnEnd-1] == '\n' || sql[fnEnd-1] == '\r') {
		fnEnd--
	}
	fnStart := fnEnd
	for fnStart > 0 && (sql[fnStart-1] == '_' || (sql[fnStart-1] >= 'A' && sql[fnStart-1] <= 'Z') || (sql[fnStart-1] >= 'a' && sql[fnStart-1] <= 'z') || (sql[fnStart-1] >= '0' && sql[fnStart-1] <= '9')) {
		fnStart--
	}
	if !strings.EqualFold(sql[fnStart:fnEnd], "TO_JSON_STRING") {
		return false
	}
	inner := strings.TrimSpace(sql[outerOpen+1 : outerClose])
	if len(inner) < 8 || !strings.EqualFold(inner[:6], "STRUCT") {
		return false
	}
	rest := strings.TrimSpace(inner[6:])
	if !strings.HasPrefix(rest, "(") || !strings.HasSuffix(rest, ")") {
		return false
	}
	d := 0
	for j := 0; j < len(rest); j++ {
		switch rest[j] {
		case '(':
			d++
		case ')':
			d--
			if d == 0 {
				return j == len(rest)-1
			}
		}
	}
	return false
}
