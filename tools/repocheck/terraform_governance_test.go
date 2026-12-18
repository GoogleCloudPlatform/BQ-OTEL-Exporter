// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	bq "cloud.google.com/go/bigquery"
	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// columnSecurityGate starts the count of every resource in governance.tf, so
// none of them exists while enable_column_level_security is off.
const columnSecurityGate = "var.enable_column_level_security"

// terraformSensitiveColumns are the columns, by table, that main.tf attaches
// the policy tag to: STRING columns that carry text from the telemetry as it
// was sent.
var terraformSensitiveColumns = map[string][]string{
	"otel_spans":      {"status.message"},
	"otel_logs":       {"severity_text"},
	"otel_metrics":    nil,
	"otel_quarantine": {"error_message", "raw_payload"},
}

// terraformColumnSecurityVariables are the variables of column-level
// security with the type and default variables.tf declares for each: off,
// and no readers, unless set.
var terraformColumnSecurityVariables = []struct{ name, typ, def string }{
	{"enable_column_level_security", "bool", "false"},
	{"policy_taxonomy_display_name", "string", `"otel_telemetry_sensitivity"`},
	{"masking_rule", "string", `"SHA256"`},
	{"fine_grained_reader_members", "list(string)", "[]"},
	{"masked_reader_members", "list(string)", "[]"},
}

// Column-level security is opt-in. Its variables default to off and to no
// readers, the masking rule is one of the three predefined rules, and every
// block governance.tf declares exists only while the option is on, the
// reader bindings only when they have members. The policy tag reaches a table
// only through local.sensitive_column, which is null while the option is
// off, and only on the STRING columns in terraformSensitiveColumns: never on
// a JSON column, a repeated column, or a field of a repeated record. The
// outputs are null while the option is off, and the redacted views return
// none of the tagged or JSON columns.
func TestTerraformColumnSecurityVariablesAndResources(t *testing.T) {
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, v := range terraformColumnSecurityVariables {
		block := testsupport.TerraformBlock(vars, `variable "`+v.name+`"`)
		if block == "" {
			t.Errorf("variables.tf declares no %s", v.name)
			continue
		}
		if got := testsupport.TerraformAttribute(block, "type"); got != v.typ {
			t.Errorf("variables.tf gives %s the type %q, want %q", v.name, got, v.typ)
		}
		if got := testsupport.TerraformAttribute(block, "default"); got != v.def {
			t.Errorf("variables.tf gives %s the default %q, want %q", v.name, got, v.def)
		}
	}
	rules := testsupport.FirstCapture(`(?m)^\s+condition\s+=\s+contains\(\[([^\]]*)\], var\.masking_rule\)$`,
		testsupport.TerraformBlock(vars, `variable "masking_rule"`))
	var accepted []string
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(rules, -1) {
		accepted = append(accepted, m[1])
	}
	if want := []string{"SHA256", "ALWAYS_NULL", "DEFAULT_MASKING_VALUE"}; !slices.Equal(accepted, want) {
		t.Errorf("masking_rule accepts %q, want exactly %q", accepted, want)
	}

	governance := testsupport.ReadRepoText(t, "deploy/terraform/governance.tf")
	gated := columnSecurityGate + " ? 1 : 0"
	blocks := map[string]map[string]string{
		`resource "google_data_catalog_taxonomy" "otel_sensitivity"`: {
			"count":                  gated,
			"region":                 "lower(var.location)",
			"display_name":           "var.policy_taxonomy_display_name",
			"activated_policy_types": `["FINE_GRAINED_ACCESS_CONTROL"]`,
		},
		`resource "google_data_catalog_policy_tag" "sensitive_payload"`: {
			"count":    gated,
			"taxonomy": "google_data_catalog_taxonomy.otel_sensitivity[0].id",
		},
		`resource "google_bigquery_datapolicy_data_policy" "sensitive_payload_mask"`: {
			"count":                 gated,
			"location":              "lower(var.location)",
			"policy_tag":            "google_data_catalog_policy_tag.sensitive_payload[0].name",
			"data_policy_type":      `"DATA_MASKING_POLICY"`,
			"predefined_expression": "var.masking_rule",
		},
		`resource "google_data_catalog_policy_tag_iam_binding" "fine_grained_readers"`: {
			"count":      columnSecurityGate + " && length(var.fine_grained_reader_members) > 0 ? 1 : 0",
			"policy_tag": "google_data_catalog_policy_tag.sensitive_payload[0].name",
			"role":       `"roles/datacatalog.categoryFineGrainedReader"`,
			"members":    "var.fine_grained_reader_members",
		},
		`resource "google_bigquery_datapolicy_data_policy_iam_binding" "masked_readers"`: {
			"count":          columnSecurityGate + " && length(var.masked_reader_members) > 0 ? 1 : 0",
			"data_policy_id": "google_bigquery_datapolicy_data_policy.sensitive_payload_mask[0].data_policy_id",
			"role":           `"roles/bigquerydatapolicy.maskedReader"`,
			"members":        "var.masked_reader_members",
		},
		`resource "google_bigquery_table" "v_otel_spans_redacted"`: {
			"count":               gated,
			"table_id":            `"v_${var.spans_table}_redacted"`,
			"deletion_protection": "false",
			"labels":              "var.labels",
		},
		`resource "google_bigquery_table" "v_otel_logs_redacted"`: {
			"count":               gated,
			"table_id":            `"v_${var.logs_table}_redacted"`,
			"deletion_protection": "false",
			"labels":              "var.labels",
		},
	}
	// governance.tf holds both the opt-in column-level security resources
	// (gated on enable_column_level_security) and the opt-in row-level security
	// resources (gated via for_each = var.row_access_policies, default {}).
	rlsResourceHeaders := map[string]int{
		`resource "terraform_data" "row_access_policy_table"`:   0,
		`resource "google_bigquery_row_access_policy" "tenant"`: 0,
	}
	headers := regexp.MustCompile(`(?m)^(?:resource|data|module) "[^"]+"(?: "[^"]+")? \{$`).FindAllString(governance, -1)
	var clsHeaders []string
	for _, header := range headers {
		trimmed := strings.TrimSuffix(header, " {")
		if _, isRLS := rlsResourceHeaders[trimmed]; isRLS {
			rlsResourceHeaders[trimmed]++
			continue
		}
		clsHeaders = append(clsHeaders, trimmed)
	}
	for header, count := range rlsResourceHeaders {
		if count != 1 {
			t.Errorf("governance.tf declares %s %d times, want 1", header, count)
		}
	}
	if len(clsHeaders) != len(blocks) {
		t.Errorf("governance.tf declares %d non-RLS resources, data sources, and modules, want the %d CLS resources this test checks: %q", len(clsHeaders), len(blocks), clsHeaders)
	}
	for _, header := range clsHeaders {
		want, ok := blocks[header]
		if !ok {
			t.Errorf("governance.tf declares %s, which this test does not check is gated on %s", header, columnSecurityGate)
			continue
		}
		body := testsupport.TerraformBlock(governance, header)
		for name, value := range want {
			if got := testsupport.TerraformAttribute(body, name); got != value {
				t.Errorf("governance.tf %s sets %s = %q, want %q", header, name, got, value)
			}
		}
	}

	localsCode := strings.Join(strings.Fields(terraformCode(testsupport.TerraformBlock(governance, "locals"))), " ")
	wantLocals := "sensitive_column = " + columnSecurityGate + " ? { policyTags = { names = [google_data_catalog_policy_tag.sensitive_payload[0].id] } } : null " +
		"row_access_policy_tables = { " +
		"otel_spans = google_bigquery_table.otel_spans.table_id " +
		"otel_logs = google_bigquery_table.otel_logs.table_id " +
		"otel_metrics = google_bigquery_table.otel_metrics.table_id " +
		"otel_quarantine = google_bigquery_table.otel_quarantine.table_id " +
		"} " +
		"row_access_policy_table_creation_times = { " +
		"otel_spans = google_bigquery_table.otel_spans.creation_time " +
		"otel_logs = google_bigquery_table.otel_logs.creation_time " +
		"otel_metrics = google_bigquery_table.otel_metrics.creation_time " +
		"otel_quarantine = google_bigquery_table.otel_quarantine.creation_time " +
		"}"
	if localsCode != wantLocals {
		t.Errorf("governance.tf locals are:\n%s\nwant:\n%s", localsCode, wantLocals)
	}
	if n := strings.Count(governance, "policyTags"); n != 1 {
		t.Errorf("governance.tf names policyTags %d times, want once, in local.sensitive_column", n)
	}

	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	for name, value := range map[string]string{
		"policy_tag_id":  columnSecurityGate + " ? google_data_catalog_policy_tag.sensitive_payload[0].id : null",
		"data_policy_id": columnSecurityGate + " ? google_bigquery_datapolicy_data_policy.sensitive_payload_mask[0].name : null",
	} {
		if got := testsupport.TerraformAttribute(testsupport.TerraformBlock(outputs, `output "`+name+`"`), "value"); got != value {
			t.Errorf("outputs.tf %s has the value %q, want %q", name, got, value)
		}
	}

	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	if strings.Contains(mainTF, "policyTags") {
		t.Error("main.tf attaches a policy tag other than through local.sensitive_column")
	}
	goSchemas := terraformTableSchemas(t)
	merged := regexp.MustCompile(`(?m)^( +)merge\(\{ name = "(\w+)", type = "(\w+)", mode = "(\w+)" \}, local\.sensitive_column\),$`)
	record := regexp.MustCompile(`(?m)^      name = "(\w+)"$`)
	attached := 0
	for table, want := range terraformSensitiveColumns {
		body := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+table+`"`)
		if body == "" {
			t.Fatalf("main.tf has no %s table", table)
		}
		var got []string
		for _, m := range merged.FindAllStringSubmatchIndex(body, -1) {
			attached++
			indent, name, typ, mode := body[m[2]:m[3]], body[m[4]:m[5]], body[m[6]:m[7]], body[m[8]:m[9]]
			path := name
			// A top-level column is indented four spaces, a field of a record
			// written out in place eight, below that record's name.
			if len(indent) > 4 {
				records := record.FindAllStringSubmatch(body[:m[0]], -1)
				if len(records) == 0 {
					t.Errorf("main.tf %s tags the field %s of no record", table, name)
					continue
				}
				path = records[len(records)-1][1] + "." + name
			}
			got = append(got, path)
			if typ != "STRING" || mode == "REPEATED" {
				t.Errorf("main.tf %s tags %s, a %s %s column; only a scalar STRING column takes the tag", table, path, mode, typ)
			}
			checkTaggableColumn(t, table, goSchemas[table], path)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("main.tf %s tags %q, want %q", table, got, want)
		}
	}
	if n := strings.Count(mainTF, "local.sensitive_column"); n != attached {
		t.Errorf("main.tf uses local.sensitive_column %d times, but only %d are schema entries of a table this test checks", n, attached)
	}

	for _, view := range []struct{ resource, table string }{
		{"v_otel_spans_redacted", "otel_spans"},
		{"v_otel_logs_redacted", "otel_logs"},
	} {
		query := testsupport.FirstCapture(`(?s)\n    query\s+=\s+<<-EOT\n(.*?)\n\s*EOT\n`,
			testsupport.TerraformBlock(governance, `resource "google_bigquery_table" "`+view.resource+`"`))
		if query == "" {
			t.Errorf("governance.tf %s has no view query", view.resource)
			continue
		}
		checkRedactedViewQuery(t, view.resource, view.table, query, goSchemas[view.table])
	}
}

// deploy/README.md documents column-level security in a section of its own:
// each variable with the default variables.tf declares, the APIs to enable,
// both reader roles, the redacted views, and the outputs.
func TestDeployReadmeDocumentsColumnLevelSecurity(t *testing.T) {
	section := testsupport.FirstCapture(`(?s)\n### Column-Level Security and Data Masking\n(.*?)(?:\n##+ |\z)`, testsupport.ReadRepoText(t, "deploy/README.md"))
	if section == "" {
		t.Fatal("deploy/README.md has no Column-Level Security and Data Masking section")
	}
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, v := range terraformColumnSecurityVariables {
		want := strings.Trim(testsupport.TerraformAttribute(testsupport.TerraformBlock(vars, `variable "`+v.name+`"`), "default"), `"`)
		if got := testsupport.FirstCapture("(?m)^\\| `"+v.name+"` \\| `([^`]*)` \\|", section); want == "" || got != want {
			t.Errorf("deploy/README.md gives %s the default %q, but variables.tf declares %q", v.name, got, want)
		}
	}
	for _, want := range []string{
		`-var="enable_column_level_security=true"`,
		"`datacatalog.googleapis.com`",
		"`bigquerydatapolicy.googleapis.com`",
		"Fine-Grained Reader",
		"Masked Reader",
		"`v_otel_spans_redacted`",
		"`v_otel_logs_redacted`",
		"`otel_logs_as_alllogs`",
		"`m_otel_log_volume_rollup`",
		"`policy_tag_id`",
		"`data_policy_id`",
		"`auto_create.tables`",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the Column-Level Security and Data Masking section does not mention %s", want)
		}
	}
}

// CI checks the Terraform module on every change: its terraform job sets up a
// pinned Terraform release without the wrapper and runs terraform fmt
// -check, terraform init -backend=false, and terraform validate, in that
// order, in deploy/terraform.
func TestTerraformCIJobExists(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct {
			Defaults struct {
				Run struct {
					WorkingDirectory string `yaml:"working-directory"`
				} `yaml:"run"`
			} `yaml:"defaults"`
			Steps []struct {
				Uses             string         `yaml:"uses"`
				With             map[string]any `yaml:"with"`
				Run              string         `yaml:"run"`
				WorkingDirectory string         `yaml:"working-directory"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/workflows/ci.yml")), &workflow); err != nil {
		t.Fatalf("unmarshaling ci.yml: %v", err)
	}
	job, ok := workflow.Jobs["terraform"]
	if !ok {
		t.Fatal("ci.yml has no terraform job")
	}
	want := [][]string{
		{"terraform", "fmt", "-check"},
		{"terraform", "init", "-backend=false"},
		{"terraform", "validate"},
		{"terraform", "test"},
	}
	setup, ran := false, 0
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "hashicorp/setup-terraform@") {
			setup = true
			if version := fmt.Sprint(step.With["terraform_version"]); !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(version) {
				t.Errorf("ci.yml terraform job sets up Terraform %q, want a pinned release", version)
			}
			if wrapper := fmt.Sprint(step.With["terraform_wrapper"]); wrapper != "false" {
				t.Errorf("ci.yml terraform job sets terraform_wrapper to %q, want false", wrapper)
			}
		}
		if step.Run == "" {
			continue
		}
		if dir := cmp.Or(step.WorkingDirectory, job.Defaults.Run.WorkingDirectory); dir != "deploy/terraform" {
			t.Errorf("ci.yml terraform job runs %q in %q, want deploy/terraform", step.Run, dir)
		}
		args := strings.Fields(step.Run)
		if ran < len(want) && slices.Equal(args[:min(len(args), 2)], want[ran][:2]) && hasAll(args, want[ran][2:]) {
			ran++
		}
	}
	if !setup {
		t.Error("ci.yml terraform job does not set up Terraform with hashicorp/setup-terraform")
	}
	if ran != len(want) {
		t.Errorf("ci.yml terraform job runs %d of %q in order", ran, want)
	}
}

// terraformCode returns text without its comment lines.
func terraformCode(text string) string {
	return regexp.MustCompile(`(?m)^\s*#.*\n`).ReplaceAllString(text, "")
}

// hasAll reports whether args contains every one of want.
func hasAll(args, want []string) bool {
	for _, w := range want {
		if !slices.Contains(args, w) {
			return false
		}
	}
	return true
}

// terraformTableSchemas returns the exporter's schema of each table main.tf
// provisions, which main.tf matches.
func terraformTableSchemas(t *testing.T) map[string]bq.Schema {
	t.Helper()
	return map[string]bq.Schema{
		"otel_spans":      testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
		"otel_logs":       testsupport.MustBigQuerySchema(t, schema.LogsTableSchema()),
		"otel_metrics":    testsupport.MustBigQuerySchema(t, schema.MetricsTableSchema()),
		"otel_quarantine": testsupport.MustBigQuerySchema(t, schema.QuarantineTableSchema()),
	}
}

// checkTaggableColumn fails the test unless path names a STRING column of s
// that is not repeated and not inside a repeated record.
func checkTaggableColumn(t *testing.T, table string, s bq.Schema, path string) {
	t.Helper()
	parts := strings.Split(path, ".")
	for i, part := range parts {
		idx := slices.IndexFunc(s, func(f *bq.FieldSchema) bool { return f.Name == part })
		if idx < 0 {
			t.Errorf("main.tf %s tags %s, which the exporter's %s schema does not have", table, path, table)
			return
		}
		f := s[idx]
		if f.Repeated {
			t.Errorf("main.tf %s tags %s, but %s is repeated in the exporter's schema", table, path, f.Name)
			return
		}
		s = f.Schema
		if i == len(parts)-1 && f.Type != bq.StringFieldType {
			t.Errorf("main.tf %s tags %s, a %s column in the exporter's schema; only a STRING column takes the tag", table, path, f.Type)
		}
	}
}

// checkRedactedViewQuery fails the test unless query, the query of the
// redacted view of table, reads the table's dedup view and returns every
// column of the table but events, links, and object_refs, which it leaves
// out, with each tagged column and each JSON column, in records too, read as
// NULL of its type and every other column as stored. Its select list names
// no column the table does not have.
func checkRedactedViewQuery(t *testing.T, view, table, query string, s bq.Schema) {
	t.Helper()
	if !strings.Contains(query, "google_bigquery_table."+table+"_dedup.table_id") ||
		strings.Contains(query, "google_bigquery_table."+table+".table_id") {
		t.Errorf("%s does not read %s_dedup alone:\n%s", view, table, query)
	}
	if strings.Contains(query, "*") {
		t.Errorf("%s selects a wildcard, which would return a tagged or JSON column:\n%s", view, query)
	}
	tagged := map[string]bool{}
	for _, path := range terraformSensitiveColumns[table] {
		tagged[path] = true
	}
	// nulled maps each tagged or JSON field name to the type the view reads it
	// as; every mention of such a name must be that NULL.
	nulled := map[string]string{}
	omitted := []string{"events", "links", "object_refs"}
	var walk func(prefix string, s bq.Schema)
	walk = func(prefix string, s bq.Schema) {
		for _, f := range s {
			path := prefix + f.Name
			switch {
			case prefix == "" && slices.Contains(omitted, f.Name):
				if regexp.MustCompile(`\b` + f.Name + `\b`).MatchString(query) {
					t.Errorf("%s reads %s, which it must leave out", view, f.Name)
				}
			case f.Type == bq.JSONFieldType:
				nulled[f.Name] = "JSON"
			case tagged[path]:
				nulled[f.Name] = "STRING"
			case f.Type == bq.RecordFieldType:
				if !strings.Contains(query, ") AS "+f.Name+",") {
					t.Errorf("%s does not rebuild the record %s", view, f.Name)
				}
				walk(path+".", f.Schema)
			case prefix == "":
				if !regexp.MustCompile(`(?m)^\s*` + f.Name + `,?$`).MatchString(query) {
					t.Errorf("%s does not return %s as stored", view, f.Name)
				}
			default:
				if !strings.Contains(query, path+" AS "+f.Name) {
					t.Errorf("%s does not return %s as stored", view, path)
				}
			}
		}
	}
	walk("", s)
	for name, typ := range nulled {
		null := regexp.MustCompile(`CAST\(NULL AS ` + typ + `\) AS ` + name + `\b`)
		mentions := regexp.MustCompile(`\b`+name+`\b`).FindAllStringIndex(query, -1)
		if nulls := null.FindAllStringIndex(query, -1); len(nulls) == 0 || len(nulls) != len(mentions) {
			t.Errorf("%s mentions %s %d times, but returns it as CAST(NULL AS %s) %d times:\n%s", view, name, len(mentions), typ, len(nulls), query)
		}
	}
	known := map[string]bool{}
	var collect func(s bq.Schema)
	collect = func(s bq.Schema) {
		for _, f := range s {
			known[f.Name] = true
			collect(f.Schema)
		}
	}
	collect(s)
	selectList := query
	if loc := regexp.MustCompile(`(?m)^\s*FROM\s`).FindStringIndex(query); loc != nil {
		selectList = query[:loc[0]]
	}
	for _, word := range regexp.MustCompile(`\w+`).FindAllString(selectList, -1) {
		if !known[word] && !slices.Contains([]string{"SELECT", "STRUCT", "CAST", "NULL", "AS", "STRING", "JSON"}, word) {
			t.Errorf("%s names %s, which the exporter's %s schema does not have", view, word, table)
		}
	}
}

func TestTerraformOtelSchemaLabelsContract(t *testing.T) {
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	labelsBlock := testsupport.TerraformBlock(vars, `variable "labels"`)
	if labelsBlock == "" {
		t.Fatal(`variables.tf declares no variable "labels"`)
	}
	if !strings.Contains(labelsBlock, `!startswith(lower(k), "otel_schema_")`) {
		t.Errorf("variables.tf variable \"labels\" validation must reject otel_schema_* keys case-insensitively; got:\n%s", labelsBlock)
	}
	if !strings.Contains(labelsBlock, `length(var.labels) <= 60`) {
		t.Errorf("variables.tf variable \"labels\" validation must cap custom labels at 60; got:\n%s", labelsBlock)
	}

	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, want := range []string{
		`otel_schema_major   = "1"`,
		`otel_schema_minor   = "0"`,
		`otel_schema_patch   = "0"`,
		`otel_schema_variant = "default"`,
	} {
		if !strings.Contains(mainTF, want) {
			t.Errorf("deploy/terraform/main.tf missing %s in local.otel_schema_labels", want)
		}
	}

	for _, table := range []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"} {
		block := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+table+`"`)
		if block == "" {
			t.Errorf("main.tf missing table resource %s", table)
			continue
		}
		if got := testsupport.TerraformAttribute(block, "labels"); got != "merge(var.labels, local.otel_schema_labels)" {
			t.Errorf("main.tf %s labels = %q, want %q", table, got, "merge(var.labels, local.otel_schema_labels)")
		}
		for _, legacy := range []string{`"payload_refs"`, `"attributes_schema"`, `"metric_metadata_schema"`, `"filtered_attributes_schema"`, `"record_fingerprint"`, `"schema_version"`} {
			if strings.Contains(block, legacy) {
				t.Errorf("main.tf %s unexpectedly retains retired v0alpha2 field %s", table, legacy)
			}
		}
	}
	for _, table := range []string{"otel_spans", "otel_logs"} {
		block := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+table+`"`)
		if !strings.Contains(block, `{ name = "object_refs", type = "RECORD", mode = "REPEATED", fields = local.object_ref_fields }`) {
			t.Errorf("main.tf %s missing v1.0.0 4-field ObjectRef object_refs column", table)
		}
	}
	logsBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "otel_logs"`)
	if !strings.Contains(logsBlock, `{ name = "insert_id", type = "STRING", mode = "NULLABLE" }`) {
		t.Errorf("main.tf otel_logs insert_id must be NULLABLE under v1.0.0")
	}
}

func TestTerraformLayoutSearchIndexesAndBackgroundReservation(t *testing.T) {
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")

	for _, tc := range []struct {
		name string
		typ  string
		def  string
	}{
		{"storage_billing_model", "string", "null"},
		{"max_time_travel_hours", "number", "null"},
		{"spans_partition_type", "string", `"HOUR"`},
		{"logs_partition_type", "string", `"DAY"`},
		{"table_deletion_protection", "bool", "true"},
		{"spans_clustering", "list(string)", `["service_name", "trace_id", "name"]`},
		{"logs_clustering", "list(string)", `["service_name", "trace_id", "severity_number"]`},
		{"enable_search_indexes", "bool", "false"},
		{"enable_spans_search_index", "bool", "true"},
		{"enable_logs_search_index", "bool", "true"},
		{"enable_metrics_search_index", "bool", "false"},
		{"spans_search_index_columns", "list(string)", `["trace_id", "span_id"]`},
		{"spans_search_index_analyzer", "string", `"NO_OP_ANALYZER"`},
		{"logs_search_index_columns", "list(string)", `["trace_id", "span_id"]`},
		{"logs_search_index_analyzer", "string", `"NO_OP_ANALYZER"`},
		{"metrics_search_index_columns", "list(string)", `["ALL COLUMNS"]`},
		{"metrics_search_index_analyzer", "string", `"NO_OP_ANALYZER"`},
		{"search_index_job_wait_timeout_seconds", "number", "300"},
		{"enable_background_reservation", "bool", "false"},
		{"background_reservation_slots", "number", "50"},
		{"background_reservation_autoscale_max_slots", "number", "0"},
		{"background_reservation_edition", "string", `"ENTERPRISE"`},
	} {
		block := testsupport.TerraformBlock(vars, `variable "`+tc.name+`"`)
		if block == "" {
			t.Errorf("variables.tf declares no %s", tc.name)
			continue
		}
		if got := testsupport.TerraformAttribute(block, "type"); got != tc.typ {
			t.Errorf("variables.tf %s type = %q, want %q", tc.name, got, tc.typ)
		}
		if got := testsupport.TerraformAttribute(block, "default"); got != tc.def {
			t.Errorf("variables.tf %s default = %q, want %q", tc.name, got, tc.def)
		}
	}

	// Dataset storage billing model and time-travel retention default to null
	// (nullable = true) so upgrades never overwrite out-of-band dataset settings,
	// and max_time_travel_hours accepts only BigQuery-valid multiples of 24.
	storageModelVar := testsupport.TerraformBlock(vars, `variable "storage_billing_model"`)
	if got := testsupport.TerraformAttribute(storageModelVar, "nullable"); got != "true" {
		t.Errorf("variables.tf storage_billing_model nullable = %q, want true", got)
	}
	for _, want := range []string{
		`var.storage_billing_model == null ? true : contains(["LOGICAL", "PHYSICAL"], var.storage_billing_model)`,
	} {
		if !strings.Contains(storageModelVar, want) {
			t.Errorf("variables.tf storage_billing_model validation missing %q:\n%s", want, storageModelVar)
		}
	}
	timeTravelVar := testsupport.TerraformBlock(vars, `variable "max_time_travel_hours"`)
	if got := testsupport.TerraformAttribute(timeTravelVar, "nullable"); got != "true" {
		t.Errorf("variables.tf max_time_travel_hours nullable = %q, want true", got)
	}
	for _, want := range []string{
		`var.max_time_travel_hours == null ? true : contains([48, 72, 96, 120, 144, 168], var.max_time_travel_hours)`,
	} {
		if !strings.Contains(timeTravelVar, want) {
			t.Errorf("variables.tf max_time_travel_hours validation missing %q:\n%s", want, timeTravelVar)
		}
	}
	datasetBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_dataset" "otel"`)
	if got := testsupport.TerraformAttribute(datasetBlock, "storage_billing_model"); got != "var.storage_billing_model" {
		t.Errorf("main.tf otel dataset storage_billing_model = %q, want var.storage_billing_model", got)
	}
	if got := testsupport.TerraformAttribute(datasetBlock, "max_time_travel_hours"); got != "var.max_time_travel_hours == null ? null : tostring(var.max_time_travel_hours)" {
		t.Errorf("main.tf otel dataset max_time_travel_hours = %q, want null-safe ternary tostring(var.max_time_travel_hours)", got)
	}

	// Search index column allowlists in variables.tf must match schema.AllowedSearchIndexColumns
	// and compare ALL COLUMNS via tolist(...) == tolist(["ALL COLUMNS"]) without [0] indexing
	// (On Terraform < 1.12, HCL2 && does not short-circuit, so [0] crashes on []).
	for _, sc := range []struct {
		signal  string
		varName string
		allowed func() ([]string, error)
	}{
		{"spans", "spans_search_index_columns", func() ([]string, error) { return schema.AllowedSearchIndexColumns(schema.SpansTableSchema()) }},
		{"logs", "logs_search_index_columns", func() ([]string, error) { return schema.AllowedSearchIndexColumns(schema.LogsTableSchema()) }},
		{"metrics", "metrics_search_index_columns", func() ([]string, error) { return schema.AllowedSearchIndexColumns(schema.MetricsTableSchema()) }},
	} {
		wantCols, err := sc.allowed()
		if err != nil {
			t.Fatalf("AllowedSearchIndexColumns(%s): %v", sc.varName, err)
		}
		varBlock := testsupport.TerraformBlock(vars, `variable "`+sc.varName+`"`)
		if strings.Contains(varBlock, "[0]") {
			t.Errorf("variables.tf %s must not index [0] inside HCL2 validation (crashes on empty list []):\n%s", sc.varName, varBlock)
		}
		wantAllCols := `tolist(var.` + sc.varName + `) == tolist(["ALL COLUMNS"])`
		if !strings.Contains(varBlock, wantAllCols) {
			t.Errorf("variables.tf %s missing type-safe empty-list-safe check %q:\n%s", sc.varName, wantAllCols, varBlock)
		}
		if !strings.Contains(mainTF, wantAllCols) {
			t.Errorf("main.tf missing type-safe ALL COLUMNS check %q for %s", wantAllCols, sc.signal)
		}
		rawList := testsupport.FirstCapture(`(?m)contains\(\[([^\]]+)\]`, varBlock)
		var gotCols []string
		for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(rawList, -1) {
			gotCols = append(gotCols, m[1])
		}
		if !slices.Equal(gotCols, wantCols) {
			t.Errorf("variables.tf %s allowlist = %q, want %q", sc.varName, gotCols, wantCols)
		}
	}

	// Continuous Queries autoscaling billing floor and deploy/README.md upgrade/layout notes.
	cqAutoVar := testsupport.TerraformBlock(vars, `variable "continuous_query_autoscale_max_slots"`)
	if !strings.Contains(cqAutoVar, "50-slot") {
		t.Errorf("variables.tf continuous_query_autoscale_max_slots description must clarify the 50-slot Enterprise autoscaling billing floor:\n%s", cqAutoVar)
	}
	cqReadme := testsupport.ReadRepoText(t, "deploy/continuous-queries/README.md")
	if !strings.Contains(cqReadme, "50-slot") {
		t.Errorf("deploy/continuous-queries/README.md must clarify the 50-slot Enterprise autoscaling billing floor")
	}
	deployReadme := testsupport.ReadRepoText(t, "deploy/README.md")
	for _, want := range []string{
		"| `storage_billing_model` | `null` |",
		"| `max_time_travel_hours` | `null` |",
		"48, 72, 96, 120, 144, 168",
		"traces.partition_granularity: DAY",
		"table_deletion_protection = true",
		"enable_metrics_search_index = true",
		"DROP SEARCH INDEX",
	} {
		if !strings.Contains(deployReadme, want) {
			t.Errorf("deploy/README.md missing required FinOps/layout/upgrade documentation snippet %q", want)
		}
	}

	// Clustering validation allowlists in variables.tf must stay bounded to the dedup windows.
	logsClusterVar := testsupport.TerraformBlock(vars, `variable "logs_clustering"`)
	for _, allowed := range []string{"service_name", "log_name", "severity_number", "trace_id", "span_id", "insert_id"} {
		if !strings.Contains(logsClusterVar, `"`+allowed+`"`) {
			t.Errorf("variables.tf logs_clustering validation missing dedup-window column %q", allowed)
		}
	}
	for _, forbidden := range []string{`"attributes"`, `"body"`, `"event_name"`} {
		if strings.Contains(logsClusterVar, `contains(`) && strings.Contains(testsupport.FirstCapture(`(?m)contains\(\[([^\]]+)\]`, logsClusterVar), forbidden) {
			t.Errorf("variables.tf logs_clustering allowlist must not permit %s", forbidden)
		}
	}

	spansBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "otel_spans"`)
	if got := testsupport.TerraformAttribute(spansBlock, "type"); got != "var.spans_partition_type" {
		t.Errorf("main.tf otel_spans time_partitioning.type = %q, want var.spans_partition_type", got)
	}
	if got := testsupport.TerraformAttribute(spansBlock, "clustering"); got != "var.spans_clustering" {
		t.Errorf("main.tf otel_spans clustering = %q, want var.spans_clustering", got)
	}
	logsBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "otel_logs"`)
	if got := testsupport.TerraformAttribute(logsBlock, "type"); got != "var.logs_partition_type" {
		t.Errorf("main.tf otel_logs time_partitioning.type = %q, want var.logs_partition_type", got)
	}
	if got := testsupport.TerraformAttribute(logsBlock, "clustering"); got != "var.logs_clustering" {
		t.Errorf("main.tf otel_logs clustering = %q, want var.logs_clustering", got)
	}

	for _, table := range []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"} {
		tblBlock := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+table+`"`)
		if got := testsupport.TerraformAttribute(tblBlock, "deletion_protection"); got != "var.table_deletion_protection" {
			t.Errorf("main.tf %s deletion_protection = %q, want var.table_deletion_protection", table, got)
		}
	}

	hourlyCheck := testsupport.TerraformBlock(mainTF, `check "hourly_partition_limit"`)
	if hourlyCheck == "" {
		t.Error(`main.tf missing check "hourly_partition_limit"`)
	} else {
		for _, want := range []string{
			`var.spans_partition_type != "HOUR"`,
			`var.spans_partition_expiration_days > 0 && var.spans_partition_expiration_days <= 416`,
			`var.logs_partition_type != "HOUR"`,
			`var.logs_partition_expiration_days > 0 && var.logs_partition_expiration_days <= 416`,
		} {
			if !strings.Contains(hourlyCheck, want) {
				t.Errorf("check hourly_partition_limit missing %q:\n%s", want, hourlyCheck)
			}
		}
	}

	bgSlotsVar := testsupport.TerraformBlock(vars, `variable "background_reservation_slots"`)
	for _, want := range []string{
		"var.background_reservation_slots >= 0",
		"var.background_reservation_slots % 50 == 0",
	} {
		if !strings.Contains(bgSlotsVar, want) {
			t.Errorf("background_reservation_slots validation missing %q:\n%s", want, bgSlotsVar)
		}
	}
	bgRes := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_reservation" "background_indexing"`)
	for _, want := range []string{
		`dynamic "autoscale"`,
		"for_each = var.background_reservation_autoscale_max_slots > 0 ? [1] : []",
		"max_slots = var.background_reservation_autoscale_max_slots",
		"var.background_reservation_slots > 0 || var.background_reservation_autoscale_max_slots > 0",
	} {
		if !strings.Contains(bgRes, want) {
			t.Errorf("main.tf background_indexing reservation missing %q:\n%s", want, bgRes)
		}
	}

	bgAssign := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_reservation_assignment" "background_indexing"`)
	if got := testsupport.TerraformAttribute(bgAssign, "job_type"); got != `"BACKGROUND"` {
		t.Errorf("main.tf background_indexing job_type = %q, want \"BACKGROUND\"", got)
	}
	if got := testsupport.TerraformAttribute(bgAssign, "count"); got != "var.enable_background_reservation ? 1 : 0" {
		t.Errorf("main.tf background_indexing count = %q, want opt-in on enable_background_reservation", got)
	}

	logsIdxJob := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_job" "otel_logs_search_index"`)
	if got := testsupport.TerraformAttribute(logsIdxJob, "count"); got != "local.effective_search_indexes.logs ? 1 : 0" {
		t.Errorf("main.tf otel_logs_search_index count = %q, want local.effective_search_indexes.logs ? 1 : 0", got)
	}
	if got := testsupport.TerraformAttribute(logsIdxJob, "ignore_changes"); got != "[query, job_id]" {
		t.Errorf("main.tf otel_logs_search_index ignore_changes = %q, want create-only [query, job_id]", got)
	}
	if testsupport.TerraformBlock(outputs, `output "background_reservation_id"`) == "" ||
		testsupport.TerraformBlock(outputs, `output "search_index_ddl"`) == "" ||
		testsupport.TerraformBlock(outputs, `output "search_index_job_ids"`) == "" {
		t.Error("outputs.tf must expose background_reservation_id, search_index_ddl, and search_index_job_ids")
	}
	for _, outName := range []string{"search_index_ddl", "search_index_job_ids"} {
		outBlock := testsupport.TerraformBlock(outputs, `output "`+outName+`"`)
		if strings.Contains(outBlock, "[0].job_id") {
			t.Errorf("outputs.tf %s must not hardcode [0].job_id (breaks when per-signal toggles are false):\n%s", outName, outBlock)
		}
		if !strings.Contains(outBlock, "anytrue(values(local.effective_search_indexes))") {
			t.Errorf("outputs.tf %s must gate on anytrue(values(local.effective_search_indexes)):\n%s", outName, outBlock)
		}
	}
}

// Each search index job runs once and cannot be updated, so its configuration
// carries five guarantees. tests/*.tftest.hcl exercises them with a mocked
// provider, and TestTerraformSearchIndexJobsOnFakeBigQuery with the real one:
//   - A failure is not silent: the postcondition fails the apply, and every
//     later plan, once the job is DONE with an error_result. The provider
//     records a job as soon as BigQuery accepts it, so
//     terraform_data.search_index_job_wait then runs the wait script for each
//     job, with the provider's own access token, and fails the apply unless
//     the job ends DONE without an error. Only with the wait switched off can
//     an apply end while a job is still running, and then the
//     search_index_jobs_finished check warns about it.
//   - A retry gets a fresh job ID: BigQuery keeps every job ID in its job
//     history, so job_id ends in a uuid(), which ignore_changes keeps stable
//     between replacements.
//   - The job follows its table: replace_triggered_by reruns it whenever
//     terraform_data.search_index_table records a new creation time for the
//     table. That covers a renamed table, a replaced one, and one created
//     again after it was deleted outside Terraform, which a reference to the
//     table itself would miss, and no update of a table in place.
//   - A changed index definition is reported, not applied: ignore_changes on
//     the query keeps column and analyzer changes from replacing the job, and
//     the search_index_definitions check warns while a job's script lacks the
//     statement configured now.
//   - A differently named existing index is tolerated, and nothing else: the
//     script creates the index only when INFORMATION_SCHEMA.SEARCH_INDEXES
//     lists none on the table, and re-raises any error unless the table has
//     an index afterwards.
//
// BigQuery also rejects a create or write disposition on a script, which the
// provider would otherwise send by default.
func TestTerraformSearchIndexJobsFailLoudlyRetryFreshAndFollowTheirTables(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, signal := range []string{"spans", "logs", "metrics"} {
		job := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_job" "otel_`+signal+`_search_index"`)
		if job == "" {
			t.Errorf("main.tf has no otel_%s_search_index job", signal)
			continue
		}
		for _, attr := range []struct{ name, want string }{
			{"count", "local.effective_search_indexes." + signal + " ? 1 : 0"},
			{"query", "local.search_index_scripts." + signal},
			{"use_legacy_sql", "false"},
			{"create_disposition", `""`},
			{"write_disposition", `""`},
			{"ignore_changes", "[query, job_id]"},
			{"replace_triggered_by", `[terraform_data.search_index_table["` + signal + `"]]`},
			{"condition", `try(self.status[0].state, "") != "DONE" || length(try(self.status[0].error_result, [])) == 0`},
		} {
			if got := testsupport.TerraformAttribute(job, attr.name); got != attr.want {
				t.Errorf("otel_%s_search_index %s = %q, want %q", signal, attr.name, got, attr.want)
			}
		}
		if got := testsupport.TerraformAttribute(job, "job_id"); !strings.HasPrefix(got, `"otel_search_idx_`+signal+`_`) ||
			!strings.HasSuffix(got, `_${replace(uuid(), "-", "")}"`) {
			t.Errorf("otel_%s_search_index job_id = %s, want an otel_search_idx_%s_ prefix and a uuid() suffix", signal, got, signal)
		}
		message := testsupport.TerraformAttribute(job, "error_message")
		for _, want := range []string{
			"${self.job_id}",
			"self.status[0].error_result[0].reason",
			"self.status[0].error_result[0].message",
			"terraform apply -replace='google_bigquery_job.otel_" + signal + "_search_index[0]'",
		} {
			if !strings.Contains(message, want) {
				t.Errorf("otel_%s_search_index postcondition error_message = %s, want it to contain %s", signal, message, want)
			}
		}
	}

	scripts := testsupport.FirstCapture(`(?s)\n  search_index_scripts = \{\n(.*?)\n  \}\n`, mainTF)
	if scripts == "" {
		t.Fatal("main.tf declares no local search_index_scripts")
	}
	for _, signal := range []string{"spans", "logs", "metrics"} {
		target := `(?m)^\s+` + signal + `\s+= \{ table_id = google_bigquery_table\.otel_` + signal +
			`\.table_id, ddl = local\.` + signal + `_search_index_ddl \}$`
		if !regexp.MustCompile(target).MatchString(scripts) {
			t.Errorf("search_index_scripts does not run local.%s_search_index_ddl on otel_%s", signal, signal)
		}
	}
	const guard = "IF NOT EXISTS (\n" +
		"          SELECT 1 FROM `${var.project_id}.${google_bigquery_dataset.otel.dataset_id}.INFORMATION_SCHEMA.SEARCH_INDEXES`\n" +
		"          WHERE table_name = '${target.table_id}'\n" +
		"        ) THEN\n"
	want := "      BEGIN\n" +
		"        " + guard +
		"          ${replace(target.ddl, \"\\n\", \"\\n    \")}\n" +
		"        END IF;\n" +
		"      EXCEPTION WHEN ERROR THEN\n" +
		"        " + guard +
		"          RAISE;\n" +
		"        END IF;\n" +
		"      END;\n"
	if !strings.Contains(scripts, want) {
		t.Errorf("search_index_scripts does not guard the DDL with INFORMATION_SCHEMA.SEARCH_INDEXES and re-raise other errors:\n%s\nwant:\n%s", scripts, want)
	}

	tables := testsupport.TerraformBlock(mainTF, `resource "terraform_data" "search_index_table"`)
	if got := testsupport.TerraformAttribute(tables, "input"); got != "each.value" {
		t.Errorf("terraform_data.search_index_table input = %q, want each.value, the creation time of the table", got)
	}
	jobs := testsupport.FirstCapture(`(?s)\n  search_index_jobs = merge\(\n(.*?)\n  \)\n`, mainTF)
	for _, signal := range []string{"spans", "logs", "metrics"} {
		if !regexp.MustCompile(`(?m)^\s+local\.effective_search_indexes\.` + signal + ` \? \{ ` + signal + ` = google_bigquery_table\.otel_` + signal + `\.creation_time \} : \{\},$`).MatchString(tables) {
			t.Errorf("terraform_data.search_index_table does not conditionally record the creation time of otel_%s:\n%s", signal, tables)
		}
		if !regexp.MustCompile(`(?m)^\s+local\.effective_search_indexes\.` + signal + ` \? \{ ` + signal + ` = google_bigquery_job\.otel_` + signal + `_search_index\[0\] \} : \{\},$`).MatchString(jobs) {
			t.Errorf("local.search_index_jobs does not conditionally hold otel_%s_search_index:\n%s", signal, jobs)
		}
	}

	wait := testsupport.TerraformBlock(mainTF, `resource "terraform_data" "search_index_job_wait"`)
	waitWants := []struct{ name, want string }{
		{"for_each", "var.search_index_job_wait_timeout_seconds > 0 ? local.search_index_jobs : {}"},
		{"triggers_replace", "each.value.job_id"},
		{"interpreter", `["python3"]`},
		{"command", `"${path.module}/` + strings.TrimPrefix(searchIndexJobWaitScript, "deploy/terraform/") + `"`},
		{"BQ_JOB_PROJECT", "each.value.project"},
		{"BQ_JOB_LOCATION", "each.value.location"},
		{"BQ_JOB_ID", "each.value.job_id"},
		{"BQ_JOB_STATUS", "jsonencode({ state = try(each.value.status[0].state, null), errorResult = try(each.value.status[0].error_result[0], null) })"},
		{"BQ_JOB_WAIT_TIMEOUT_SECONDS", "var.search_index_job_wait_timeout_seconds"},
		{"BQ_JOB_TERRAFORM_ADDRESS", `"google_bigquery_job.otel_${each.key}_search_index[0]"`},
		{"BQ_ACCESS_TOKEN", "data.google_client_config.search_index_job_wait[0].access_token"},
	}
	for _, attr := range waitWants {
		if got := testsupport.TerraformAttribute(wait, attr.name); got != attr.want {
			t.Errorf("terraform_data.search_index_job_wait %s = %q, want %q", attr.name, got, attr.want)
		}
	}
	// The script reads its input from the environment the provisioner sets:
	// every name it requires is one main.tf passes, and the other way round.
	script := testsupport.ReadRepoText(t, searchIndexJobWaitScript)
	var passed, required []string
	for _, attr := range waitWants {
		if strings.HasPrefix(attr.name, "BQ_") {
			passed = append(passed, attr.name)
		}
	}
	for _, m := range regexp.MustCompile(`(?:required|seconds)\(env, "(\w+)"\)`).FindAllStringSubmatch(script, -1) {
		required = append(required, m[1])
	}
	slices.Sort(passed)
	slices.Sort(required)
	if !slices.Equal(passed, required) {
		t.Errorf("main.tf passes %q to %s, which requires %q", passed, searchIndexJobWaitScript, required)
	}
	// The script asks the endpoint the provider asks: the provider reads its
	// override from this variable, whose name spells BigQuery as two words.
	if !strings.Contains(script, `env.get("GOOGLE_BIG_QUERY_CUSTOM_ENDPOINT") or DEFAULT_ENDPOINT`) ||
		!strings.Contains(script, `DEFAULT_ENDPOINT = "https://bigquery.googleapis.com/bigquery/v2/"`) {
		t.Errorf("%s does not take the BigQuery endpoint from GOOGLE_BIG_QUERY_CUSTOM_ENDPOINT with the provider's default", searchIndexJobWaitScript)
	}

	token := testsupport.TerraformBlock(mainTF, `data "google_client_config" "search_index_job_wait"`)
	if got := testsupport.TerraformAttribute(token, "count"); got != "anytrue(values(local.effective_search_indexes)) && var.search_index_job_wait_timeout_seconds > 0 ? 1 : 0" {
		t.Errorf("data.google_client_config.search_index_job_wait count = %q, want it read only when at least one search index job runs with a wait", got)
	}
	dependsOn := testsupport.FirstCapture(`(?s)\n  depends_on = \[\n(.*?)\n  \]`, token)
	for _, signal := range []string{"spans", "logs", "metrics"} {
		if !strings.Contains(dependsOn, "google_bigquery_job.otel_"+signal+"_search_index,") {
			t.Errorf("data.google_client_config.search_index_job_wait does not depend on otel_%s_search_index, so a saved plan would carry a token read before the job exists:\n%s", signal, token)
		}
	}

	finished := testsupport.TerraformBlock(mainTF, `check "search_index_jobs_finished"`)
	if !strings.Contains(finished, "condition = var.search_index_job_wait_timeout_seconds > 0 || alltrue([\n"+
		"      for job in values(local.search_index_jobs) : try(job.status[0].state, \"\") == \"DONE\"\n"+
		"    ])\n") {
		t.Errorf("check search_index_jobs_finished does not warn about unfinished jobs exactly when nothing waits for them:\n%s", finished)
	}

	definitions := testsupport.TerraformBlock(mainTF, `check "search_index_definitions"`)
	if got := testsupport.TerraformAttribute(definitions, "condition"); got != "length(local.search_index_jobs_with_old_definition) == 0" {
		t.Errorf("check search_index_definitions condition = %q, want no job with an old definition", got)
	}
	for _, want := range []string{
		"${join(\", \", local.search_index_jobs_with_old_definition)}",
		"DROP SEARCH INDEX",
		"terraform apply -replace",
		"*_search_index_columns",
		"*_search_index_analyzer",
		"spans_search_index_columns",
		"spans_search_index_analyzer",
		"logs_search_index_columns",
		"logs_search_index_analyzer",
		"metrics_search_index_columns",
		"metrics_search_index_analyzer",
	} {
		if !strings.Contains(testsupport.TerraformAttribute(definitions, "error_message"), want) {
			t.Errorf("check search_index_definitions error_message does not contain %s:\n%s", want, definitions)
		}
	}
	const oldDefinition = "  search_index_jobs_with_old_definition = [\n" +
		"    for signal, job in local.search_index_jobs :\n" +
		"    \"google_bigquery_job.otel_${signal}_search_index[0]\"\n" +
		"    if !strcontains(replace(job.query[0].query, \"/\\\\s+/\", \" \"), replace(local.search_index_ddl[signal], \"/\\\\s+/\", \" \"))\n" +
		"  ]\n"
	if !strings.Contains(mainTF, oldDefinition) {
		t.Errorf("main.tf does not compare each job's script with the statement configured now, want:\n%s", oldDefinition)
	}
	ddl := testsupport.FirstCapture(`(?s)\n  search_index_ddl = \{\n(.*?)\n  \}\n`, mainTF)
	for _, signal := range []string{"spans", "logs", "metrics"} {
		if !regexp.MustCompile(`(?m)^\s+` + signal + `\s+= local\.` + signal + `_search_index_ddl$`).MatchString(ddl) {
			t.Errorf("local.search_index_ddl does not hold local.%s_search_index_ddl:\n%s", signal, ddl)
		}
	}
}

// Multi-tenant BigQuery Row-Level Security is opt-in through
// var.row_access_policies (default {} so existing deployments see zero plan
// diff). variables.tf validates target tables, BigQuery policy_id format and
// per-table uniqueness, non-empty filter predicates, and IAM grantee format;
// governance.tf binds each policy to the managed base table's configured
// table_id and blocks coexistence with Continuous Queries on every CQ source
// table; outputs.tf exports the created policy IDs; and
// rls_governance.tftest.hcl exercises valid and rejected configurations.
func TestTerraformRowAccessPoliciesContract(t *testing.T) {
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	rlsVar := testsupport.TerraformBlock(vars, `variable "row_access_policies"`)
	if rlsVar == "" {
		t.Fatal(`variables.tf does not declare variable "row_access_policies"`)
	}
	if got := testsupport.TerraformAttribute(rlsVar, "default"); got != "{}" {
		t.Errorf("row_access_policies default = %q, want {}", got)
	}
	if got := testsupport.TerraformAttribute(rlsVar, "nullable"); got != "false" {
		t.Errorf("row_access_policies nullable = %q, want false", got)
	}
	for _, field := range []string{
		"table            = string",
		"policy_id        = string",
		"filter_predicate = string",
		"grantees         = list(string)",
	} {
		// Normalize spacing around '=' so formatting alignment does not couple
		// the schema check to column widths.
		wantField := strings.Join(strings.Fields(field), " ")
		if !strings.Contains(strings.Join(strings.Fields(rlsVar), " "), wantField) {
			t.Errorf("row_access_policies type does not declare field %q:\n%s", wantField, rlsVar)
		}
	}

	// Verify allowed base tables list in validation.
	allowedTablesRaw := testsupport.FirstCapture(`contains\(\[([^\]]*)\], p\.table\)`, rlsVar)
	var allowedTables []string
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(allowedTablesRaw, -1) {
		allowedTables = append(allowedTables, m[1])
	}
	if want := []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"}; !slices.Equal(allowedTables, want) {
		t.Errorf("row_access_policies table validation accepts %q, want %q", allowedTables, want)
	}

	// Verify versions.tf requires hashicorp/google >= 6.36.0 where
	// google_bigquery_row_access_policy was introduced.
	versions := testsupport.ReadRepoText(t, "deploy/terraform/versions.tf")
	if got := testsupport.TerraformAttribute(versions, "version"); got != `">= 6.36.0, < 7.0.0"` {
		t.Errorf("versions.tf hashicorp/google version = %q, want %q", got, `">= 6.36.0, < 7.0.0"`)
	}

	// Verify policy_id regex from variables.tf compiles and enforces BigQuery
	// letter-first identifier rules.
	policyIDPattern := testsupport.FirstCapture(`can\(regex\("([^"]+)", p\.policy_id\)\)`, rlsVar)
	if policyIDPattern == "" {
		t.Fatalf("row_access_policies has no regex validation on p.policy_id:\n%s", rlsVar)
	}
	policyIDRe, err := regexp.Compile(strings.ReplaceAll(policyIDPattern, `\\`, `\`))
	if err != nil {
		t.Fatalf("row_access_policies policy_id regex %q failed to compile: %v", policyIDPattern, err)
	}
	for _, valid := range []string{"tenant_a", "a_1", "TenantA123", strings.Repeat("a", 256)} {
		if !policyIDRe.MatchString(valid) {
			t.Errorf("policy_id regex %q unexpectedly rejected valid ID %q", policyIDPattern, valid)
		}
	}
	for _, invalid := range []string{"", "_policy_1", "1_tenant", "tenant-a", "tenant a", "tenant.a", strings.Repeat("a", 257)} {
		if policyIDRe.MatchString(invalid) {
			t.Errorf("policy_id regex %q unexpectedly accepted invalid ID %q", policyIDPattern, invalid)
		}
	}

	// Verify duplicate (table, policy_id) check and non-empty filter_predicate check.
	normalizedVar := strings.Join(strings.Fields(rlsVar), " ")
	for _, needle := range []string{
		`length(distinct([ for p in values(var.row_access_policies) : "${p.table}/${p.policy_id}" ])) == length(var.row_access_policies)`,
		`length(trimspace(p.filter_predicate)) > 0`,
		`length(p.grantees) > 0`,
	} {
		if !strings.Contains(normalizedVar, needle) {
			t.Errorf("row_access_policies validation is missing %q:\n%s", needle, rlsVar)
		}
	}

	// Verify grantees regex from variables.tf compiles and accepts/rejects expected formats.
	granteePattern := testsupport.FirstCapture(`can\(regex\("([^"]+)", g\)\)`, rlsVar)
	if granteePattern == "" {
		t.Fatalf("row_access_policies has no regex validation on grantee g:\n%s", rlsVar)
	}
	granteeRe, err := regexp.Compile(strings.ReplaceAll(granteePattern, `\\`, `\`))
	if err != nil {
		t.Fatalf("row_access_policies grantee regex %q failed to compile: %v", granteePattern, err)
	}
	for _, valid := range []string{
		"user:alice@example.com",
		"group:tenant-a@example.com",
		"serviceAccount:reader@my-project.iam.gserviceaccount.com",
		"domain:example.com",
		"principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/alice",
		"principalSet://iam.googleapis.com/locations/global/workforcePools/pool/group/team-a",
		"allAuthenticatedUsers",
		"allUsers",
	} {
		if !granteeRe.MatchString(valid) {
			t.Errorf("grantee regex %q unexpectedly rejected valid grantee %q", granteePattern, valid)
		}
	}
	for _, invalid := range []string{
		"",
		"   ",
		"alice@example.com",
		"user:",
		"group:",
		"serviceAccount:",
		"domain:",
		"iamMember:",
		"iamMember:user:alice@example.com",
		"principal://",
		"principalSet://",
		" user:alice@example.com",
		"user:alice@example.com ",
		"user:alice bob@example.com",
		"unknown:alice@example.com",
	} {
		if granteeRe.MatchString(invalid) {
			t.Errorf("grantee regex %q unexpectedly accepted invalid grantee %q", granteePattern, invalid)
		}
	}

	// Verify enable_continuous_queries cross-references row_access_policies.
	cqVar := testsupport.TerraformBlock(vars, `variable "enable_continuous_queries"`)
	if !strings.Contains(cqVar, "row_access_policies") {
		t.Errorf("variables.tf enable_continuous_queries description does not mention row_access_policies:\n%s", cqVar)
	}

	// Verify governance.tf resource wiring, base-table recreation trigger, and
	// Continuous Queries precondition.
	governance := testsupport.ReadRepoText(t, "deploy/terraform/governance.tf")
	rlsTableTracker := testsupport.TerraformBlock(governance, `resource "terraform_data" "row_access_policy_table"`)
	if rlsTableTracker == "" {
		t.Fatal(`governance.tf does not declare resource "terraform_data" "row_access_policy_table"`)
	}
	for _, attr := range []struct{ name, want string }{
		{"for_each", "var.row_access_policies"},
		{"input", "try(local.row_access_policy_table_creation_times[each.value.table], null)"},
	} {
		if got := testsupport.TerraformAttribute(rlsTableTracker, attr.name); got != attr.want {
			t.Errorf("terraform_data.row_access_policy_table %s = %q, want %q", attr.name, got, attr.want)
		}
	}

	rlsResource := testsupport.TerraformBlock(governance, `resource "google_bigquery_row_access_policy" "tenant"`)
	if rlsResource == "" {
		t.Fatal(`governance.tf does not declare resource "google_bigquery_row_access_policy" "tenant"`)
	}
	for _, attr := range []struct{ name, want string }{
		{"for_each", "var.row_access_policies"},
		{"project", "var.project_id"},
		{"dataset_id", "google_bigquery_dataset.otel.dataset_id"},
		{"table_id", "try(local.row_access_policy_tables[each.value.table], each.value.table)"},
		{"policy_id", "each.value.policy_id"},
		{"filter_predicate", "each.value.filter_predicate"},
		{"grantees", "each.value.grantees"},
		{"replace_triggered_by", "[terraform_data.row_access_policy_table[each.key]]"},
		{"condition", `!(var.enable_continuous_queries && contains(["otel_spans", "otel_logs"], each.value.table))`},
	} {
		if got := testsupport.TerraformAttribute(rlsResource, attr.name); got != attr.want {
			t.Errorf("google_bigquery_row_access_policy.tenant %s = %q, want %q", attr.name, got, attr.want)
		}
	}
	if !strings.Contains(rlsResource, "lifecycle {") || !strings.Contains(rlsResource, "precondition {") {
		t.Errorf("google_bigquery_row_access_policy.tenant must enforce CQ mutual exclusion inside a lifecycle precondition:\n%s", rlsResource)
	}
	// Cross-check every shipped Continuous Query SQL template's APPENDS source
	// table is covered by the RLS CQ precondition list.
	cqBlockedRaw := testsupport.FirstCapture(`contains\(\[([^\]]*)\], each\.value\.table\)`, rlsResource)
	var cqBlocked []string
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(cqBlockedRaw, -1) {
		cqBlocked = append(cqBlocked, m[1])
	}
	for _, tmpl := range []string{
		"deploy/continuous-queries/tool_error_rate_alert.sql",
		"deploy/continuous-queries/token_budget_burn.sql",
		"deploy/continuous-queries/agent_latency_p95.sql",
	} {
		sql := testsupport.ReadRepoText(t, tmpl)
		for _, m := range regexp.MustCompile(`\$\{(spans|logs|metrics|quarantine)_table\}`).FindAllStringSubmatch(sql, -1) {
			logicalTable := "otel_" + m[1]
			if !slices.Contains(cqBlocked, logicalTable) {
				t.Errorf("CQ template %s reads %s, which is missing from google_bigquery_row_access_policy.tenant precondition list %q", tmpl, logicalTable, cqBlocked)
			}
		}
	}

	// Verify outputs.tf exports row_access_policy_ids with null fallback when empty.
	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	rlsOutput := testsupport.TerraformBlock(outputs, `output "row_access_policy_ids"`)
	if rlsOutput == "" {
		t.Fatal(`outputs.tf does not declare output "row_access_policy_ids"`)
	}
	normalizedOut := strings.Join(strings.Fields(rlsOutput), " ")
	if !strings.Contains(normalizedOut, "length(var.row_access_policies) > 0 ? { for k, policy in google_bigquery_row_access_policy.tenant : k => policy.id } : null") {
		t.Errorf("outputs.tf row_access_policy_ids does not gate on length(var.row_access_policies) > 0 with null fallback:\n%s", rlsOutput)
	}

	// Verify rls_governance.tftest.hcl covers defaults, all four tables,
	// validation rejections, table recreation trigger, and CQ precondition.
	tfTest := testsupport.ReadRepoText(t, "deploy/terraform/tests/rls_governance.tftest.hcl")
	for _, want := range []string{
		"length(terraform_data.row_access_policy_table) == 0",
		"length(google_bigquery_row_access_policy.tenant) == 0",
		"output.row_access_policy_ids == null",
		`"otel_spans"`,
		`"otel_logs"`,
		`"otel_metrics"`,
		`"otel_quarantine"`,
		"invalid_policy_id_leading_underscore_rejected",
		"malformed_grantee_iam_member_prefix_rejected",
		"recreate_spans_table_replaces_spans_rls_policy",
		"expect_failures = [var.row_access_policies]",
		"expect_failures = [google_bigquery_row_access_policy.tenant]",
		"enable_continuous_queries = true",
		"output.row_access_policy_ids",
	} {
		if !strings.Contains(tfTest, want) {
			t.Errorf("deploy/terraform/tests/rls_governance.tftest.hcl does not cover %s", want)
		}
	}
}

// deploy/README.md documents opt-in Row-Level Security in its own section:
// the row_access_policies variable and default, provider version floor,
// row_access_policy_ids output, base tables, teardown/rename widening safety,
// input-only grantees drift behavior, time-travel limits, interactions with
// _dedup views, search indexes, and Continuous Queries, and cross-reference
// symmetry in the Continuous Queries section.
func TestDeployReadmeDocumentsRowAccessPolicies(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "deploy/README.md")
	section := testsupport.FirstCapture(`(?s)\n### Row-Level Security \(Multi-Tenant Isolation\)\n(.*?)(?:\n##+ |\z)`, readme)
	if section == "" {
		t.Fatal("deploy/README.md has no Row-Level Security (Multi-Tenant Isolation) section")
	}
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	wantDefault := testsupport.TerraformAttribute(testsupport.TerraformBlock(vars, `variable "row_access_policies"`), "default")
	if got := testsupport.FirstCapture("(?m)^\\| `row_access_policies` \\| `([^`]*)` \\|", section); wantDefault == "" || got != wantDefault {
		t.Errorf("deploy/README.md gives row_access_policies default %q, want %q", got, wantDefault)
	}
	if strings.Contains(section, "iamMember:") {
		t.Error("the Row-Level Security (Multi-Tenant Isolation) section must not advertise nonexistent iamMember: grantee prefix")
	}
	for _, want := range []string{
		"terraform -chdir=deploy/terraform",
		"terraform -chdir=deploy/terraform init -upgrade",
		"6.36.0",
		"`row_access_policy_ids`",
		"`otel_spans`",
		"`otel_logs`",
		"`otel_metrics`",
		"`otel_quarantine`",
		"`otel_spans_dedup`",
		"search index",
		"`enable_continuous_queries`",
		"filter_predicate = \"TRUE\"",
		"force=true",
		"moved {}",
		"ignore_read",
		"time-travel",
		"zero resource changes",
		"bigquery.rowAccessPolicies",
		"bigquery.tables.getData",
		"terraform_data.row_access_policy_table",
		"table_deletion_protection = true",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the Row-Level Security (Multi-Tenant Isolation) section does not mention %s", want)
		}
	}

	cqSection := testsupport.FirstCapture(`(?s)\n### Real-Time Alerting \(Continuous Queries\)\n(.*?)(?:\n##+ |\z)`, readme)
	if !strings.Contains(cqSection, "`row_access_policies`") {
		t.Error("the Real-Time Alerting (Continuous Queries) section does not cross-reference `row_access_policies`")
	}

	cqReadme := testsupport.ReadRepoText(t, "deploy/continuous-queries/README.md")
	for _, want := range []string{"`row_access_policies`", "`otel_spans`", "`otel_logs`"} {
		if !strings.Contains(cqReadme, want) {
			t.Errorf("deploy/continuous-queries/README.md does not mention %s alongside Continuous Queries RLS incompatibility", want)
		}
	}
}

// Cloud Monitoring alert policies and dashboard are opt-in through
// enable_cloud_monitoring_alerts and enable_cloud_monitoring_dashboard (both
// default false so existing deployments see zero plan diff). monitoring.tf
// defines 5 PromQL alert policies aligned with deploy/alerts/prometheus-rules.yaml
// and metadata.yaml plus a 12-column mosaicLayout Cloud Monitoring dashboard,
// outputs.tf exports null-when-disabled resource IDs, and
// cloud_monitoring.tftest.hcl tests defaults, opt-in plans/applies, and
// notification channel validation.
func TestTerraformCloudMonitoringContract(t *testing.T) {
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, tc := range []struct {
		name string
		typ  string
		def  string
	}{
		{"enable_cloud_monitoring_alerts", "bool", "false"},
		{"enable_cloud_monitoring_dashboard", "bool", "false"},
		{"monitoring_notification_channels", "list(string)", "[]"},
	} {
		block := testsupport.TerraformBlock(vars, `variable "`+tc.name+`"`)
		if block == "" {
			t.Errorf("variables.tf declares no %s", tc.name)
			continue
		}
		if got := testsupport.TerraformAttribute(block, "type"); got != tc.typ {
			t.Errorf("variables.tf %s type = %q, want %q", tc.name, got, tc.typ)
		}
		if got := testsupport.TerraformAttribute(block, "default"); got != tc.def {
			t.Errorf("variables.tf %s default = %q, want %q", tc.name, got, tc.def)
		}
		if got := testsupport.TerraformAttribute(block, "nullable"); got != "false" {
			t.Errorf("variables.tf %s nullable = %q, want false", tc.name, got)
		}
	}

	channelsVar := testsupport.TerraformBlock(vars, `variable "monitoring_notification_channels"`)
	channelPattern := testsupport.FirstCapture(`can\(regex\("([^"]+)", ch\)\)`, channelsVar)
	if channelPattern == "" {
		t.Fatalf("monitoring_notification_channels has no regex validation on ch:\n%s", channelsVar)
	}
	channelRe, err := regexp.Compile(strings.ReplaceAll(channelPattern, `\\`, `\`))
	if err != nil {
		t.Fatalf("monitoring_notification_channels regex %q failed to compile: %v", channelPattern, err)
	}
	for _, valid := range []string{
		"projects/my-project/notificationChannels/1234567890",
		"projects/123456789012/notificationChannels/abc-def_123",
	} {
		if !channelRe.MatchString(valid) {
			t.Errorf("monitoring_notification_channels regex %q rejected valid channel %q", channelPattern, valid)
		}
	}
	for _, invalid := range []string{
		"",
		"   ",
		"notificationChannels/12345",
		"projects//notificationChannels/12345",
		"projects/my-project/notificationChannels/",
		"projects/my-project/notificationChannels/12345/extra",
		" projects/my-project/notificationChannels/12345",
		"projects/my project/notificationChannels/12345",
		"projects/my-project/notificationChannels/12345 ",
	} {
		if channelRe.MatchString(invalid) {
			t.Errorf("monitoring_notification_channels regex %q accepted invalid channel %q", channelPattern, invalid)
		}
	}
	normalizedChannelsVar := strings.Join(strings.Fields(channelsVar), " ")
	if !strings.Contains(normalizedChannelsVar, "length(distinct(var.monitoring_notification_channels)) == length(var.monitoring_notification_channels)") {
		t.Errorf("monitoring_notification_channels validation must reject duplicate channels:\n%s", channelsVar)
	}

	// Verify monitoring.tf declares exactly the two opt-in resources gated on
	// enable_cloud_monitoring_alerts and enable_cloud_monitoring_dashboard.
	monitoring := testsupport.ReadRepoText(t, "deploy/terraform/monitoring.tf")
	headers := regexp.MustCompile(`(?m)^(?:resource|data|module) "[^"]+"(?: "[^"]+")? \{$`).FindAllString(monitoring, -1)
	wantHeaders := []string{
		`resource "google_monitoring_alert_policy" "exporter" {`,
		`resource "google_monitoring_dashboard" "exporter" {`,
	}
	if !slices.Equal(headers, wantHeaders) {
		t.Errorf("monitoring.tf declares %q, want exactly %q", headers, wantHeaders)
	}

	alertResource := testsupport.TerraformBlock(monitoring, `resource "google_monitoring_alert_policy" "exporter"`)
	for _, attr := range []struct{ name, want string }{
		{"for_each", "var.enable_cloud_monitoring_alerts ? local.cloud_monitoring_alert_policies : {}"},
		{"project", "var.project_id"},
		{"combiner", `"OR"`},
		{"enabled", "true"},
		{"notification_channels", "var.monitoring_notification_channels"},
		{"evaluation_interval", `"30s"`},
		{"disable_metric_validation", "true"},
	} {
		if got := testsupport.TerraformAttribute(alertResource, attr.name); got != attr.want {
			t.Errorf("google_monitoring_alert_policy.exporter %s = %q, want %q", attr.name, got, attr.want)
		}
	}
	if got := testsupport.TerraformAttribute(alertResource, "display_name"); !strings.Contains(got, "${var.dataset_id}") {
		t.Errorf("google_monitoring_alert_policy.exporter display_name = %q, want dataset_id scoping for side-by-side workspaces", got)
	}

	dashResource := testsupport.TerraformBlock(monitoring, `resource "google_monitoring_dashboard" "exporter"`)
	for _, attr := range []struct{ name, want string }{
		{"count", "var.enable_cloud_monitoring_dashboard ? 1 : 0"},
		{"project", "var.project_id"},
	} {
		if got := testsupport.TerraformAttribute(dashResource, attr.name); got != attr.want {
			t.Errorf("google_monitoring_dashboard.exporter %s = %q, want %q", attr.name, got, attr.want)
		}
	}

	// Verify all 5 required alert policies exist in monitoring.tf and align with
	// deploy/alerts/prometheus-rules.yaml and metadata.yaml metric/label names.
	promRules := testsupport.ReadRepoText(t, "deploy/alerts/prometheus-rules.yaml")
	alertRuleRe := regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	for _, tc := range []struct {
		key        string
		alertRule  string
		metricHint string
	}{
		{"sending_queue_saturation", "BigQueryExporterSendingQueueHighUtilization", "otelcol_exporter_queue_size"},
		{"unquarantined_row_rejections", "BigQueryExporterUnquarantinedRowRejections", "otelcol_exporter_bigquery_rejected_rows"},
		{"quarantine_write_failures", "BigQueryExporterQuarantineWriteFailures", "otelcol_exporter_bigquery_quarantine_failed_rows"},
		{"stream_retirement_churn", "BigQueryExporterStreamRetirementChurn", "otelcol_exporter_bigquery_stream_retirements"},
		{"quota_exhausted_retries", "BigQueryExporterQuotaExhaustedRetries", "otelcol_exporter_bigquery_retries"},
	} {
		if !strings.Contains(monitoring, tc.key+" = {") {
			t.Errorf("monitoring.tf missing alert policy key %q", tc.key)
		}
		if !alertRuleRe.MatchString(tc.alertRule) {
			t.Errorf("alert_rule %q is not a valid Prometheus identifier", tc.alertRule)
		}
		if !strings.Contains(monitoring, `alert_rule = "`+tc.alertRule+`"`) && !regexp.MustCompile(`alert_rule\s+=\s+"`+tc.alertRule+`"`).MatchString(monitoring) {
			t.Errorf("monitoring.tf missing alert_rule %q", tc.alertRule)
		}
		if !strings.Contains(promRules, "alert: "+tc.alertRule) {
			t.Errorf("deploy/alerts/prometheus-rules.yaml missing matching alert %q", tc.alertRule)
		}
		if !strings.Contains(monitoring, tc.metricHint) {
			t.Errorf("monitoring.tf missing expected metric %q for %s", tc.metricHint, tc.key)
		}
	}
	if !strings.Contains(monitoring, `class=\"quota_exhausted\"`) {
		t.Error(`monitoring.tf quota_exhausted_retries must filter on class="quota_exhausted" (not reason="quota_exhausted")`)
	}
	if strings.Contains(monitoring, `reason=\"quota_exhausted\"`) {
		t.Error(`monitoring.tf must not use nonexistent label reason="quota_exhausted" on exporter_bigquery_retries`)
	}

	// Verify every PromQL query in monitoring.tf uses exact metric names (no
	// __name__=~ / __name__!~ regex selectors), references only real metrics
	// from metadata.yaml or exporterhelper, uses $${labels.*} (never
	// $${metric.labels.*}), includes $${labels.instance} on Sending queue
	// utilization, and omits proto3 zero-value xPos = 0 / yPos = 0 coordinates
	// across 8 non-overlapping 12-column mosaicLayout tiles.
	var meta struct {
		Telemetry struct {
			Metrics map[string]any `yaml:"metrics"`
		} `yaml:"telemetry"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, "metadata.yaml")), &meta); err != nil {
		t.Fatalf("unmarshaling metadata.yaml: %v", err)
	}
	if len(meta.Telemetry.Metrics) == 0 {
		t.Fatal("metadata.yaml declares no telemetry.metrics")
	}
	allowedMetrics := map[string]bool{
		"otelcol_exporter_queue_size":                   true,
		"otelcol_exporter_queue_capacity":               true,
		"otelcol_exporter_enqueue_failed_spans":         true,
		"otelcol_exporter_enqueue_failed_log_records":   true,
		"otelcol_exporter_enqueue_failed_metric_points": true,
	}
	for name := range meta.Telemetry.Metrics {
		allowedMetrics["otelcol_"+strings.ReplaceAll(name, ".", "_")] = true
	}
	for _, prob := range checkCloudMonitoringHCL(monitoring, allowedMetrics) {
		t.Errorf("monitoring.tf: %s", prob)
	}

	// Negative mutation checks proving checkCloudMonitoringHCL rejects each
	// Cloud Monitoring API / Terraform drift pitfall.
	for _, mut := range []struct {
		name   string
		mutate func(string) string
		want   string
	}{
		{
			name: "regex metric selector __name__=~ rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_queue_size{", `{__name__=~\"otelcol_exporter_queue_size\", `, 1)
			},
			want: "__name__=~",
		},
		{
			name: "regex metric selector __name__!~ rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_queue_size{", `{__name__!~\"foo\", `, 1)
			},
			want: "__name__!~",
		},
		{
			name: "unknown metric name rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_bigquery_retries_total", "otelcol_exporter_bigquery_nonexistent_total", 1)
			},
			want: "unknown metric",
		},
		{
			name: "invalid metric.labels legend rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "$${labels.signal}", "$${metric.labels.signal}", 1)
			},
			want: "metric.labels.",
		},
		{
			name: "explicit zero xPos rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "width  = 6\n          height = 4", "xPos   = 0\n          width  = 6\n          height = 4", 1)
			},
			want: "xPos = 0",
		},
		{
			name: "explicit zero yPos rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "xPos   = 6\n          width  = 6", "xPos   = 6\n          yPos   = 0\n          width  = 6", 1)
			},
			want: "yPos = 0",
		},
	} {
		mutated := mut.mutate(monitoring)
		if mutated == monitoring {
			t.Fatalf("mutation %q did not change monitoring.tf", mut.name)
		}
		probs := checkCloudMonitoringHCL(mutated, allowedMetrics)
		if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, mut.want) }) {
			t.Errorf("mutation %q produced %q, want a diagnostic containing %q", mut.name, probs, mut.want)
		}
	}

	if !regexp.MustCompile(`columns\s+=\s+12`).MatchString(monitoring) {
		t.Error("monitoring.tf dashboard mosaicLayout must use columns = 12")
	}
	if !strings.Contains(monitoring, `displayName = "BigQuery OTel Exporter (${var.dataset_id})"`) {
		t.Error("monitoring.tf dashboard displayName must include (${var.dataset_id}) for side-by-side workspaces")
	}
	for _, m := range regexp.MustCompile(`plotType\s+=\s+"([^"]+)"`).FindAllStringSubmatch(monitoring, -1) {
		if !slices.Contains([]string{"LINE", "STACKED_AREA", "STACKED_BAR"}, m[1]) {
			t.Errorf("monitoring.tf dashboard uses unsupported plotType %q", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`scale\s+=\s+"([^"]+)"`).FindAllStringSubmatch(monitoring, -1) {
		if !slices.Contains([]string{"LINEAR", "LOG10"}, m[1]) {
			t.Errorf("monitoring.tf dashboard uses unsupported yAxis scale %q", m[1])
		}
	}

	// Verify outputs.tf exports both opt-in outputs with null fallbacks.
	outputs := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	alertsOut := testsupport.TerraformBlock(outputs, `output "cloud_monitoring_alert_policy_ids"`)
	if alertsOut == "" {
		t.Fatal(`outputs.tf does not declare output "cloud_monitoring_alert_policy_ids"`)
	}
	if !strings.Contains(strings.Join(strings.Fields(alertsOut), " "), "var.enable_cloud_monitoring_alerts ? { for k, policy in google_monitoring_alert_policy.exporter : k => policy.id } : null") {
		t.Errorf("outputs.tf cloud_monitoring_alert_policy_ids does not gate on enable_cloud_monitoring_alerts with null fallback:\n%s", alertsOut)
	}
	dashOut := testsupport.TerraformBlock(outputs, `output "cloud_monitoring_dashboard_id"`)
	if dashOut == "" {
		t.Fatal(`outputs.tf does not declare output "cloud_monitoring_dashboard_id"`)
	}
	if got := testsupport.TerraformAttribute(dashOut, "value"); got != "var.enable_cloud_monitoring_dashboard ? google_monitoring_dashboard.exporter[0].id : null" {
		t.Errorf("outputs.tf cloud_monitoring_dashboard_id value = %q, want null-fallback ternary on enable_cloud_monitoring_dashboard", got)
	}

	// Verify cloud_monitoring.tftest.hcl covers defaults, opt-in alerts/dashboard,
	// PromQL/legend/zero-coord guards, and notification channel rejections.
	tfTest := testsupport.ReadRepoText(t, "deploy/terraform/tests/cloud_monitoring.tftest.hcl")
	for _, want := range []string{
		"length(google_monitoring_alert_policy.exporter) == 0",
		"length(google_monitoring_dashboard.exporter) == 0",
		"output.cloud_monitoring_alert_policy_ids == null",
		"output.cloud_monitoring_dashboard_id == null",
		"expect_failures = [var.monitoring_notification_channels]",
		"duplicate_notification_channels_rejected",
		"jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json)",
		`!strcontains(policy.conditions[0].condition_prometheus_query_language[0].query, "__name__=~")`,
		`!strcontains(ds.timeSeriesQuery.prometheusQuery, "__name__=~")`,
		`strcontains(ds.legendTemplate, "$${labels.")`,
		`!strcontains(ds.legendTemplate, "$${metric.labels.")`,
		`try(tile.xPos, 0)`,
		`(!contains(keys(tile), "xPos") || tile.xPos > 0)`,
		`"$${labels.instance}"`,
		"output.cloud_monitoring_alert_policy_ids",
		"output.cloud_monitoring_dashboard_id",
	} {
		if !strings.Contains(tfTest, want) {
			t.Errorf("deploy/terraform/tests/cloud_monitoring.tftest.hcl does not cover %s", want)
		}
	}
}

// checkCloudMonitoringHCL validates monitoring.tf's PromQL metric selectors,
// Cloud Monitoring legendTemplate syntax, and proto3-safe mosaicLayout tiles.
func checkCloudMonitoringHCL(monitoring string, allowedMetrics map[string]bool) []string {
	var probs []string
	code := terraformCode(monitoring)

	if strings.Contains(code, "__name__=~") {
		probs = append(probs, "PromQL must not use __name__=~ regex metric-name selectors (rejected by Cloud Monitoring API)")
	}
	if strings.Contains(code, "__name__!~") {
		probs = append(probs, "PromQL must not use __name__!~ regex metric-name selectors (rejected by Cloud Monitoring API)")
	}

	queryLines := regexp.MustCompile(`(?m)^\s*(?:query|prometheusQuery)\s*=\s*"(.*)"$`).FindAllStringSubmatch(code, -1)
	if len(queryLines) == 0 {
		probs = append(probs, "contains no PromQL query or prometheusQuery assignments")
	}
	metricRe := regexp.MustCompile(`\b(otelcol_[a-z0-9_]+)\b`)
	metricCount := 0
	for _, ql := range queryLines {
		matches := metricRe.FindAllStringSubmatch(ql[1], -1)
		if len(matches) == 0 {
			probs = append(probs, fmt.Sprintf("PromQL query %q references no otelcol_* metric", ql[1]))
			continue
		}
		for _, m := range matches {
			metricCount++
			base := m[1]
			for _, suffix := range []string{"_seconds_bucket", "_bucket", "_total"} {
				if trimmed, ok := strings.CutSuffix(base, suffix); ok {
					base = trimmed
					break
				}
			}
			if !allowedMetrics[base] {
				probs = append(probs, fmt.Sprintf("references unknown metric %q (base %q) not in metadata.yaml or exporterhelper allowlist", m[1], base))
			}
		}
	}
	if metricCount == 0 {
		probs = append(probs, "contains no otelcol_* PromQL metric references")
	}

	if strings.Contains(code, "metric.labels.") {
		probs = append(probs, "dashboard legendTemplate must use $${labels.*} (not $${metric.labels.*}, which evaluates empty in prometheusQuery charts)")
	}
	legends := regexp.MustCompile(`(?m)^\s*legendTemplate\s*=\s*"([^"]*)"$`).FindAllStringSubmatch(code, -1)
	if len(legends) != 17 {
		probs = append(probs, fmt.Sprintf("dashboard defines %d legendTemplate entries, want 17", len(legends)))
	}
	for _, l := range legends {
		if !strings.Contains(l[1], "$${labels.") {
			probs = append(probs, fmt.Sprintf("legendTemplate %q does not use $${labels.*}", l[1]))
		}
	}
	queueTile := testsupport.FirstCapture(`(?s)title = "Sending queue utilization"(.*?)yAxis = \{`, code)
	if !strings.Contains(queueTile, "$${labels.instance}") {
		probs = append(probs, `Sending queue utilization legendTemplate must include $${labels.instance} to disambiguate replicas`)
	}

	if regexp.MustCompile(`(?m)^\s*xPos\s*=\s*0\b`).MatchString(code) {
		probs = append(probs, "dashboard tile sets explicit xPos = 0 (omit proto3 zero coordinates to prevent Terraform plan drift)")
	}
	if regexp.MustCompile(`(?m)^\s*yPos\s*=\s*0\b`).MatchString(code) {
		probs = append(probs, "dashboard tile sets explicit yPos = 0 (omit proto3 zero coordinates to prevent Terraform plan drift)")
	}

	tileRe := regexp.MustCompile(`(?s)\{\s*(?:xPos\s*=\s*(\d+)\s*)?(?:yPos\s*=\s*(\d+)\s*)?width\s*=\s*(\d+)\s*height\s*=\s*(\d+)\s*widget\s*=\s*\{`)
	tileMatches := tileRe.FindAllStringSubmatch(code, -1)
	if len(tileMatches) != 8 {
		probs = append(probs, fmt.Sprintf("dashboard defines %d tiles, want 8", len(tileMatches)))
	}
	type rect struct{ x, y, w, h int }
	var rects []rect
	for _, m := range tileMatches {
		x, y := 0, 0
		if m[1] != "" {
			x, _ = strconv.Atoi(m[1])
		}
		if m[2] != "" {
			y, _ = strconv.Atoi(m[2])
		}
		w, _ := strconv.Atoi(m[3])
		h, _ := strconv.Atoi(m[4])
		if w <= 0 || h <= 0 || x < 0 || y < 0 || x+w > 12 {
			probs = append(probs, fmt.Sprintf("dashboard tile (%d,%d,%d,%d) exceeds 12-column mosaicLayout bounds", x, y, w, h))
		}
		cur := rect{x, y, w, h}
		for _, prev := range rects {
			if cur.x < prev.x+prev.w && prev.x < cur.x+cur.w && cur.y < prev.y+prev.h && prev.y < cur.y+cur.h {
				probs = append(probs, fmt.Sprintf("dashboard tiles %+v and %+v overlap", prev, cur))
			}
		}
		rects = append(rects, cur)
	}
	return probs
}

// deploy/README.md documents opt-in Cloud Monitoring alert policies and
// dashboard: variables and defaults, outputs, monitoring.googleapis.com API,
// Terraform IAM permissions, Managed Service for Prometheus scraping
// prerequisite, and all 5 alert policies.
func TestDeployReadmeDocumentsCloudMonitoring(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "deploy/README.md")
	section := testsupport.FirstCapture(`(?s)\n### Cloud Monitoring Alerts and Dashboard\n(.*?)(?:\n##+ |\z)`, readme)
	if section == "" {
		t.Fatal("deploy/README.md has no Cloud Monitoring Alerts and Dashboard section")
	}
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, name := range []string{
		"enable_cloud_monitoring_alerts",
		"enable_cloud_monitoring_dashboard",
		"monitoring_notification_channels",
	} {
		wantDefault := testsupport.TerraformAttribute(testsupport.TerraformBlock(vars, `variable "`+name+`"`), "default")
		if got := testsupport.FirstCapture("(?m)^\\| `"+name+"` \\| `([^`]*)` \\|", section); wantDefault == "" || got != wantDefault {
			t.Errorf("deploy/README.md gives %s default %q, want %q", name, got, wantDefault)
		}
	}
	for _, want := range []string{
		"terraform -chdir=deploy/terraform",
		"`monitoring.googleapis.com`",
		"`cloud_monitoring_alert_policy_ids`",
		"`cloud_monitoring_dashboard_id`",
		"Managed Service for Prometheus",
		"roles/monitoring.alertPolicyEditor",
		"roles/monitoring.dashboardEditor",
		"BigQueryExporterSendingQueueHighUtilization",
		"BigQueryExporterUnquarantinedRowRejections",
		"BigQueryExporterQuarantineWriteFailures",
		"BigQueryExporterStreamRetirementChurn",
		"BigQueryExporterQuotaExhaustedRetries",
		"zero resource changes",
		"project-wide GMP",
		"one workspace",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the Cloud Monitoring Alerts and Dashboard section does not mention %s", want)
		}
	}
}
