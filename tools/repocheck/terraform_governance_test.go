// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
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
	goSchemasByVersion := map[string]map[string]bq.Schema{
		"1.0.0": terraformTableSchemasForContract(t, schema.ContractV1),
		"1.1.0": terraformTableSchemasForContract(t, schema.ContractV1_1),
	}
	goSchemas := goSchemasByVersion["1.0.0"]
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
			checkTaggableColumn(t, table, goSchemasByVersion["1.1.0"][table], path)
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
		viewBlock := testsupport.TerraformBlock(governance, `resource "google_bigquery_table" "`+view.resource+`"`)
		query, ok := testsupport.TerraformHeredocAttribute(viewBlock, "query")
		if !ok || query == "" {
			t.Errorf("governance.tf %s has no view query", view.resource)
			continue
		}
		for _, schemaVersion := range []string{"1.0.0", "1.1.0"} {
			checkRedactedViewQuery(t, view.resource, view.table, query, schemaVersion, goSchemasByVersion[schemaVersion][view.table])
		}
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

// terraformTableSchemasForContract returns the exporter's schema of each table
// main.tf provisions for schema contract c.
func terraformTableSchemasForContract(t *testing.T, c schema.Contract) map[string]bq.Schema {
	t.Helper()
	return map[string]bq.Schema{
		"otel_spans":      testsupport.MustBigQuerySchema(t, schema.SpansTableSchemaForContract(c)),
		"otel_logs":       testsupport.MustBigQuerySchema(t, schema.LogsTableSchemaForContract(c)),
		"otel_metrics":    testsupport.MustBigQuerySchema(t, schema.MetricsTableSchemaForContract(c)),
		"otel_quarantine": testsupport.MustBigQuerySchema(t, schema.QuarantineTableSchemaForContract(c)),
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

// checkRedactedViewQuery fails the test unless rawQuery, rendered for
// schemaVersion, reads the table's dedup view and returns every column of the
// table for that schema contract except events, links, and object_refs (which
// it leaves out), with each tagged column and each JSON column, in records
// too, read as NULL of its type and every other column as stored. Its select
// list names no column the table does not have and has valid comma separation.
func checkRedactedViewQuery(t *testing.T, view, table, rawQuery, schemaVersion string, s bq.Schema) {
	t.Helper()
	for _, p := range redactedViewQueryProblems(view, table, rawQuery, schemaVersion, s) {
		t.Error(p)
	}
}

func redactedViewQueryProblems(view, table, rawQuery, schemaVersion string, s bq.Schema) []string {
	label := fmt.Sprintf("%s (schema_version=%s)", view, schemaVersion)
	query, evalErr := evalTerraformSchemaVersionTernary("google_bigquery_table."+view, rawQuery, schemaVersion)
	if evalErr != "" {
		return []string{evalErr}
	}

	var problems []string
	if !strings.Contains(query, "google_bigquery_table."+table+"_dedup.table_id") ||
		strings.Contains(query, "google_bigquery_table."+table+".table_id") {
		problems = append(problems, fmt.Sprintf("%s does not read %s_dedup alone:\n%s", label, table, query))
	}
	if strings.Contains(query, "*") {
		problems = append(problems, fmt.Sprintf("%s selects a wildcard, which would return a tagged or JSON column:\n%s", label, query))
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
					problems = append(problems, fmt.Sprintf("%s reads %s, which it must leave out", label, f.Name))
				}
			case f.Type == bq.JSONFieldType:
				nulled[f.Name] = "JSON"
			case tagged[path]:
				nulled[f.Name] = "STRING"
			case f.Type == bq.RecordFieldType:
				if !strings.Contains(query, ") AS "+f.Name+",") {
					problems = append(problems, fmt.Sprintf("%s does not rebuild the record %s", label, f.Name))
				}
				walk(path+".", f.Schema)
			case prefix == "":
				if !regexp.MustCompile(`(?m)^\s*` + f.Name + `,?$`).MatchString(query) {
					problems = append(problems, fmt.Sprintf("%s does not return %s as stored", label, f.Name))
				}
			default:
				if !strings.Contains(query, path+" AS "+f.Name) {
					problems = append(problems, fmt.Sprintf("%s does not return %s as stored", label, path))
				}
			}
		}
	}
	walk("", s)
	for name, typ := range nulled {
		null := regexp.MustCompile(`CAST\(NULL AS ` + typ + `\) AS ` + name + `\b`)
		mentions := regexp.MustCompile(`\b`+name+`\b`).FindAllStringIndex(query, -1)
		if nulls := null.FindAllStringIndex(query, -1); len(nulls) == 0 || len(nulls) != len(mentions) {
			problems = append(problems, fmt.Sprintf("%s mentions %s %d times, but returns it as CAST(NULL AS %s) %d times:\n%s", label, name, len(mentions), typ, len(nulls), query))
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
	fromLoc := regexp.MustCompile(`(?m)^\s*FROM\s`).FindStringIndex(query)
	if fromLoc == nil {
		problems = append(problems, fmt.Sprintf("%s has no FROM clause:\n%s", label, query))
		return problems
	}
	selectList := query[:fromLoc[0]]
	if strings.Contains(selectList, "${") {
		problems = append(problems, fmt.Sprintf("%s contains unexpanded Terraform interpolation in SELECT list:\n%s", label, selectList))
	}
	for _, word := range regexp.MustCompile(`\w+`).FindAllString(selectList, -1) {
		if !known[word] && !slices.Contains([]string{"SELECT", "STRUCT", "CAST", "NULL", "AS", "STRING", "JSON"}, word) {
			problems = append(problems, fmt.Sprintf("%s names %s, which the exporter's %s schema does not have", label, word, table))
		}
	}

	// Verify comma separation across top-level SELECT expressions so conditional
	// v1.1.0 columns cannot miss a comma or leave a trailing comma before FROM.
	var topLevelEnds []string
	depth := 0
	sawSelect := false
	for _, rawLine := range strings.Split(selectList, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if !sawSelect {
			if line != "SELECT" {
				problems = append(problems, fmt.Sprintf("%s select list must start with SELECT, got %q", label, line))
			}
			sawSelect = true
			continue
		}
		depth += strings.Count(line, "(") - strings.Count(line, ")")
		if depth < 0 {
			problems = append(problems, fmt.Sprintf("%s has unbalanced parentheses near %q", label, line))
			break
		}
		if depth == 0 {
			topLevelEnds = append(topLevelEnds, line)
		}
	}
	if depth != 0 {
		problems = append(problems, fmt.Sprintf("%s has unclosed parentheses in SELECT list", label))
	}
	for i, line := range topLevelEnds {
		isLast := i == len(topLevelEnds)-1
		if !isLast && !strings.HasSuffix(line, ",") {
			problems = append(problems, fmt.Sprintf("%s missing comma after SELECT item %q", label, line))
		}
		if isLast && strings.HasSuffix(line, ",") {
			problems = append(problems, fmt.Sprintf("%s has trailing comma before FROM on %q", label, line))
		}
	}
	return problems
}

func TestRedactedViewQuerySchemaVersionContractRejectsMutations(t *testing.T) {
	governance := testsupport.ReadRepoText(t, "deploy/terraform/governance.tf")
	schemasByVer := map[string]map[string]bq.Schema{
		"1.0.0": terraformTableSchemasForContract(t, schema.ContractV1),
		"1.1.0": terraformTableSchemasForContract(t, schema.ContractV1_1),
	}

	for _, view := range []struct {
		resource string
		table    string
		tailCol  string
	}{
		{"v_otel_spans_redacted", "otel_spans", "dropped_links_count"},
		{"v_otel_logs_redacted", "otel_logs", "insert_id"},
	} {
		viewBlock := testsupport.TerraformBlock(governance, `resource "google_bigquery_table" "`+view.resource+`"`)
		rawQuery, ok := testsupport.TerraformHeredocAttribute(viewBlock, "query")
		if !ok || rawQuery == "" {
			t.Fatalf("governance.tf %s missing query heredoc", view.resource)
		}
		orig := view.tailCol + `${var.schema_version == "1.1.0" ? ",\n  is_truncated" : ""}`
		if !strings.Contains(rawQuery, orig) {
			t.Fatalf("governance.tf %s missing expected v1.1.0 ternary %q", view.resource, orig)
		}

		cases := []struct {
			name          string
			repl          string
			schemaVersion string
			wantSub       string
		}{
			{
				name:          "omits_is_truncated_in_v1_1",
				repl:          view.tailCol,
				schemaVersion: "1.1.0",
				wantSub:       "does not return is_truncated as stored",
			},
			{
				name:          "unconditionally_projects_is_truncated_in_v1_0",
				repl:          view.tailCol + ",\n        is_truncated",
				schemaVersion: "1.0.0",
				wantSub:       "names is_truncated, which the exporter's " + view.table + " schema does not have",
			},
			{
				name:          "missing_comma_before_is_truncated_in_v1_1",
				repl:          view.tailCol + `${var.schema_version == "1.1.0" ? "\n  is_truncated" : ""}`,
				schemaVersion: "1.1.0",
				wantSub:       "missing comma after SELECT item",
			},
			{
				name:          "trailing_comma_after_is_truncated_in_v1_1",
				repl:          view.tailCol + `${var.schema_version == "1.1.0" ? ",\n  is_truncated," : ""}`,
				schemaVersion: "1.1.0",
				wantSub:       "trailing comma before FROM",
			},
			{
				name:          "unrecognized_interpolation_rejected",
				repl:          view.tailCol + `${var.schema_version == "1.2.0" ? ",\n  is_truncated" : ""}`,
				schemaVersion: "1.1.0",
				wantSub:       "unexpanded Terraform interpolation",
			},
		}

		for _, tc := range cases {
			t.Run(view.resource+"/"+tc.name, func(t *testing.T) {
				mutated := strings.Replace(rawQuery, orig, tc.repl, 1)
				if mutated == rawQuery {
					t.Fatalf("mutation %s did not alter query", tc.name)
				}
				got := redactedViewQueryProblems(view.resource, view.table, mutated, tc.schemaVersion, schemasByVer[tc.schemaVersion][view.table])
				if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
					t.Fatalf("redactedViewQueryProblems(%s) = %v, want substring %q", tc.name, got, tc.wantSub)
				}
			})
		}
	}
}

func parseTerraformStringListAttr(block, attr string) ([]string, bool) {
	code := terraformCode(block)
	code = regexp.MustCompile(`(?m)^\s*//.*\n`).ReplaceAllString(code, "")
	m := regexp.MustCompile(`(?s)\b` + regexp.QuoteMeta(attr) + `\s*=\s*\[([^\]]*)\]`).FindStringSubmatch(code)
	if m == nil {
		return nil, false
	}
	var out []string
	for _, sm := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(m[1], -1) {
		out = append(out, sm[1])
	}
	return out, true
}

func loadAutoCreatePermissionsForConfig(t *testing.T, autoCreateYAML string) []string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	content := "exporters:\n  bigquery:\n    project: test-project\n    dataset: otel\n    auto_create:\n" + autoCreateYAML
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("writing temp collector config: %v", err)
	}
	settings, err := validate.LoadExporterSettings(cfgPath, "")
	if err != nil {
		t.Fatalf("LoadExporterSettings: %v", err)
	}
	perms, err := settings.AutoCreatePermissions()
	if err != nil {
		t.Fatalf("AutoCreatePermissions: %v", err)
	}
	return perms
}

func terraformAutoCreateRoleProblems(mainTF string, allAutoCreatePerms, tvfOnlyPerms []string) []string {
	var problems []string

	writerBlock := testsupport.TerraformBlock(mainTF, `resource "google_project_iam_custom_role" "otel_collector_writer"`)
	if writerBlock == "" {
		problems = append(problems, `main.tf missing resource "google_project_iam_custom_role" "otel_collector_writer"`)
	}
	provBlock := testsupport.TerraformBlock(mainTF, `resource "google_project_iam_custom_role" "otel_collector_provisioner"`)
	if provBlock == "" {
		problems = append(problems, `main.tf missing resource "google_project_iam_custom_role" "otel_collector_provisioner"`)
	}
	provBinding := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_dataset_iam_member" "otel_collector_provisioner"`)
	if provBinding == "" {
		problems = append(problems, `main.tf missing resource "google_bigquery_dataset_iam_member" "otel_collector_provisioner"`)
	}
	jobsBlock := testsupport.TerraformBlock(mainTF, `resource "google_project_iam_custom_role" "otel_collector_jobs"`)
	if jobsBlock == "" {
		problems = append(problems, `main.tf missing resource "google_project_iam_custom_role" "otel_collector_jobs"`)
	}
	if len(problems) > 0 {
		return problems
	}

	const wantGate = "var.grant_auto_create ? 1 : 0"
	for _, gated := range []struct {
		name  string
		block string
	}{
		{"otel_collector_provisioner role", provBlock},
		{"otel_collector_provisioner dataset binding", provBinding},
		{"otel_collector_jobs role", jobsBlock},
	} {
		if got := testsupport.TerraformAttribute(gated.block, "count"); got != wantGate {
			problems = append(problems, fmt.Sprintf("main.tf %s count = %q, want %q", gated.name, got, wantGate))
		}
	}

	writerPerms, ok := parseTerraformStringListAttr(writerBlock, "permissions")
	if !ok {
		problems = append(problems, "main.tf otel_collector_writer missing permissions list")
	}
	provPerms, ok := parseTerraformStringListAttr(provBlock, "permissions")
	if !ok {
		problems = append(problems, "main.tf otel_collector_provisioner missing permissions list")
	}
	jobsPerms, ok := parseTerraformStringListAttr(jobsBlock, "permissions")
	if !ok {
		problems = append(problems, "main.tf otel_collector_jobs missing permissions list")
	}
	if len(problems) > 0 {
		return problems
	}

	requiredSet := slices.Clone(allAutoCreatePerms)
	for _, p := range tvfOnlyPerms {
		if !slices.Contains(requiredSet, p) {
			requiredSet = append(requiredSet, p)
		}
	}

	for _, p := range requiredSet {
		if slices.Contains(writerPerms, p) {
			problems = append(problems, fmt.Sprintf("otel_collector_writer must not grant opt-in auto_create permission %q", p))
		}
		if p == "bigquery.jobs.create" {
			if !slices.Contains(jobsPerms, p) {
				problems = append(problems, fmt.Sprintf("otel_collector_jobs missing required project-scoped permission %q", p))
			}
			if slices.Contains(provPerms, p) {
				problems = append(problems, fmt.Sprintf("otel_collector_provisioner must not grant project-scoped %q", p))
			}
			continue
		}
		if !slices.Contains(provPerms, p) {
			problems = append(problems, fmt.Sprintf("otel_collector_provisioner missing required auto_create permission %q", p))
		}
	}
	if slices.Contains(provPerms, "bigquery.datasets.create") || slices.Contains(jobsPerms, "bigquery.datasets.create") {
		problems = append(problems, "Terraform auto_create roles must not grant bigquery.datasets.create (module provisions dataset)")
	}
	return problems
}

// TestTerraformAutoCreateProvisionerPermissionsContract verifies that when
// grant_auto_create = true, deploy/terraform/main.tf's otel_collector_provisioner
// and otel_collector_jobs custom roles grant every BigQuery permission required
// by the exporter's dataset-scoped auto_create options (including
// auto_create.companion_tvfs: bigquery.routines.{create,get,update}) while
// keeping otel_collector_writer free of opt-in auto_create permissions.
func TestTerraformAutoCreateProvisionerPermissionsContract(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")

	allAutoCreatePerms := loadAutoCreatePermissionsForConfig(t,
		"      dataset: false\n"+
			"      tables: true\n"+
			"      companion_views: true\n"+
			"      search_indexes: true\n"+
			"      companion_tvfs: true\n",
	)
	tvfOnlyPerms := loadAutoCreatePermissionsForConfig(t,
		"      dataset: false\n"+
			"      companion_tvfs: true\n",
	)

	for _, want := range []string{
		"bigquery.routines.create",
		"bigquery.routines.get",
		"bigquery.routines.update",
		"bigquery.jobs.create",
	} {
		if !slices.Contains(tvfOnlyPerms, want) {
			t.Fatalf("AutoCreatePermissions(companion_tvfs: true) = %v, missing %q", tvfOnlyPerms, want)
		}
	}

	for _, p := range terraformAutoCreateRoleProblems(mainTF, allAutoCreatePerms, tvfOnlyPerms) {
		t.Error(p)
	}

	t.Run("rejects_missing_or_leaked_permissions", func(t *testing.T) {
		provHeader := `resource "google_project_iam_custom_role" "otel_collector_provisioner"`
		writerHeader := `resource "google_project_iam_custom_role" "otel_collector_writer"`
		jobsHeader := `resource "google_project_iam_custom_role" "otel_collector_jobs"`

		for _, dropPerm := range []string{
			"bigquery.routines.create",
			"bigquery.routines.get",
			"bigquery.routines.update",
			"bigquery.tables.create",
			"bigquery.tables.update",
			"bigquery.tables.createIndex",
		} {
			t.Run("drop_provisioner_"+dropPerm, func(t *testing.T) {
				mutated := testsupport.ReplaceTerraformBlock(mainTF, provHeader, `    "`+dropPerm+`",`+"\n", "")
				if mutated == mainTF {
					t.Fatalf("failed to remove %q from otel_collector_provisioner", dropPerm)
				}
				got := terraformAutoCreateRoleProblems(mutated, allAutoCreatePerms, tvfOnlyPerms)
				wantSub := fmt.Sprintf("otel_collector_provisioner missing required auto_create permission %q", dropPerm)
				if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
					t.Fatalf("terraformAutoCreateRoleProblems() = %v, want %q", got, wantSub)
				}
			})
		}

		t.Run("commented_routine_perm_not_counted", func(t *testing.T) {
			mutated := testsupport.ReplaceTerraformBlock(mainTF, provHeader, `    "bigquery.routines.get",`, `    # "bigquery.routines.get",`)
			if mutated == mainTF {
				t.Fatal("failed to comment out bigquery.routines.get")
			}
			got := terraformAutoCreateRoleProblems(mutated, allAutoCreatePerms, tvfOnlyPerms)
			wantSub := `otel_collector_provisioner missing required auto_create permission "bigquery.routines.get"`
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
				t.Fatalf("terraformAutoCreateRoleProblems() = %v, want %q", got, wantSub)
			}
		})

		t.Run("routine_perm_leaked_into_writer_rejected", func(t *testing.T) {
			mutated := testsupport.ReplaceTerraformBlock(mainTF, writerHeader, `"bigquery.tables.updateData",`, `"bigquery.tables.updateData",`+"\n"+`    "bigquery.routines.get",`)
			if mutated == mainTF {
				t.Fatal("failed to inject bigquery.routines.get into otel_collector_writer")
			}
			got := terraformAutoCreateRoleProblems(mutated, allAutoCreatePerms, tvfOnlyPerms)
			wantSub := `otel_collector_writer must not grant opt-in auto_create permission "bigquery.routines.get"`
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
				t.Fatalf("terraformAutoCreateRoleProblems() = %v, want %q", got, wantSub)
			}
		})

		t.Run("missing_jobs_create_rejected", func(t *testing.T) {
			mutated := testsupport.ReplaceTerraformBlock(mainTF, jobsHeader, `    "bigquery.jobs.create",`+"\n", "")
			if mutated == mainTF {
				t.Fatal("failed to remove bigquery.jobs.create from otel_collector_jobs")
			}
			got := terraformAutoCreateRoleProblems(mutated, allAutoCreatePerms, tvfOnlyPerms)
			wantSub := `otel_collector_jobs missing required project-scoped permission "bigquery.jobs.create"`
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
				t.Fatalf("terraformAutoCreateRoleProblems() = %v, want %q", got, wantSub)
			}
		})

		t.Run("ungated_provisioner_rejected", func(t *testing.T) {
			mutated := testsupport.ReplaceTerraformBlock(mainTF, provHeader, "count       = var.grant_auto_create ? 1 : 0", "count       = 1")
			if mutated == mainTF {
				t.Fatal("failed to ungate otel_collector_provisioner")
			}
			got := terraformAutoCreateRoleProblems(mutated, allAutoCreatePerms, tvfOnlyPerms)
			wantSub := "otel_collector_provisioner role count ="
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, wantSub) }) {
				t.Fatalf("terraformAutoCreateRoleProblems() = %v, want %q", got, wantSub)
			}
		})
	})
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

	schemaVerBlock := testsupport.TerraformBlock(vars, `variable "schema_version"`)
	if schemaVerBlock == "" {
		t.Fatal(`variables.tf declares no variable "schema_version"`)
	}
	for _, attr := range []struct{ name, want string }{
		{"type", "string"},
		{"default", `"1.0.0"`},
		{"nullable", "false"},
	} {
		if got := testsupport.TerraformAttribute(schemaVerBlock, attr.name); got != attr.want {
			t.Errorf(`variables.tf variable "schema_version" %s = %q, want %q`, attr.name, got, attr.want)
		}
	}
	if !strings.Contains(schemaVerBlock, `contains(["1.0.0", "1.1.0"], var.schema_version)`) {
		t.Errorf(`variables.tf variable "schema_version" validation must allow exactly ["1.0.0", "1.1.0"]; got:\n%s`, schemaVerBlock)
	}

	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for _, want := range []string{
		`otel_schema_major   = "1"`,
		`otel_schema_minor   = "0"`,
		`otel_schema_patch   = "0"`,
		`otel_schema_variant = "default"`,
		`effective_otel_schema_labels =`,
		`var.schema_version == "1.1.0"`,
		`merge(local.otel_schema_labels, { otel_schema_minor = "1" })`,
		`v1_1_is_truncated_field =`,
		`[{ name = "is_truncated", type = "BOOL", mode = "NULLABLE" }]`,
	} {
		if !strings.Contains(mainTF, want) {
			t.Errorf("deploy/terraform/main.tf missing %s", want)
		}
	}

	for _, table := range []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"} {
		block := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+table+`"`)
		if block == "" {
			t.Errorf("main.tf missing table resource %s", table)
			continue
		}
		if got := testsupport.TerraformAttribute(block, "labels"); got != "merge(var.labels, local.effective_otel_schema_labels)" {
			t.Errorf("main.tf %s labels = %q, want %q", table, got, "merge(var.labels, local.effective_otel_schema_labels)")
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
	if got := testsupport.TerraformAttribute(alertResource, "content"); !strings.Contains(got, "${each.value.runbook_url}") {
		t.Errorf("google_monitoring_alert_policy.exporter documentation.content = %q, want runbook_url included for channels that ignore documentation.links", got)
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
	// __name__ regex selectors, including whitespace or quoted variants),
	// references only real metrics from metadata.yaml or exporterhelper with
	// valid instrument-kind Prometheus suffixes, uses $${labels.*} (never
	// $${metric.labels.*}) matching every by(...) clause of its query, includes
	// $${labels.instance} on Sending queue utilization, and omits proto3
	// zero-value xPos = 0 / yPos = 0 coordinates across 8 non-overlapping
	// 12-column mosaicLayout tiles.
	var meta struct {
		Telemetry struct {
			Metrics map[string]struct {
				Unit string `yaml:"unit"`
				Sum  *struct {
					Monotonic bool `yaml:"monotonic"`
				} `yaml:"sum"`
				Gauge     any `yaml:"gauge"`
				Histogram any `yaml:"histogram"`
			} `yaml:"metrics"`
		} `yaml:"telemetry"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, "metadata.yaml")), &meta); err != nil {
		t.Fatalf("unmarshaling metadata.yaml: %v", err)
	}
	if len(meta.Telemetry.Metrics) == 0 {
		t.Fatal("metadata.yaml declares no telemetry.metrics")
	}
	allowedMetrics := map[string]monitoringMetricSpec{
		"otelcol_exporter_queue_size":                   {kind: "gauge"},
		"otelcol_exporter_queue_capacity":               {kind: "gauge"},
		"otelcol_exporter_enqueue_failed_spans":         {kind: "counter"},
		"otelcol_exporter_enqueue_failed_log_records":   {kind: "counter"},
		"otelcol_exporter_enqueue_failed_metric_points": {kind: "counter"},
	}
	for name, spec := range meta.Telemetry.Metrics {
		kind := "gauge"
		switch {
		case spec.Histogram != nil:
			kind = "histogram"
		case spec.Sum != nil && spec.Sum.Monotonic:
			kind = "counter"
		}
		allowedMetrics["otelcol_"+strings.ReplaceAll(name, ".", "_")] = monitoringMetricSpec{
			kind: kind,
			unit: spec.Unit,
		}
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
			want: "__name__",
		},
		{
			name: "regex metric selector __name__!~ rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_queue_size{", `{__name__!~\"foo\", `, 1)
			},
			want: "__name__",
		},
		{
			name: "whitespace regex metric selector __name__ =~ rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_queue_size{", `{__name__ =~ \"otelcol_exporter_queue_size\", `, 1)
			},
			want: "__name__",
		},
		{
			name: "quoted regex metric selector __name__ rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_queue_size{", `{\"__name__\"=~\"otelcol_exporter_queue_size\", `, 1)
			},
			want: "__name__",
		},
		{
			name: "unknown metric name rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_bigquery_retries_total", "otelcol_exporter_bigquery_nonexistent_total", 1)
			},
			want: "unknown metric",
		},
		{
			name: "counter suffix _total on non-monotonic gauge rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_bigquery_inflight_requests", "otelcol_exporter_bigquery_inflight_requests_total", 1)
			},
			want: "non-counter",
		},
		{
			name: "histogram suffix _seconds_bucket on counter rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "otelcol_exporter_bigquery_retries_total", "otelcol_exporter_bigquery_retries_seconds_bucket", 1)
			},
			want: "histogram suffix",
		},
		{
			name: "invalid metric.labels legend rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "$${labels.signal}", "$${metric.labels.signal}", 1)
			},
			want: "metric.labels.",
		},
		{
			name: "legend label missing from by(...) rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `legendTemplate = "$${labels.signal}"`, `legendTemplate = "$${labels.signal} $${labels.missing_label}"`, 1)
			},
			want: "not preserved by",
		},
		{
			name: "legend label missing from escaped-quote prometheusQuery rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `legendTemplate = "spans $${labels.exporter}"`, `legendTemplate = "spans $${labels.exporter} $${labels.missing_label}"`, 1)
			},
			want: "not preserved by",
		},
		{
			name: "escaped-quote prometheusQuery dropping label in post-quote or-branch by(...) rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "(sum by (exporter) (rate(otelcol_exporter_enqueue_failed_spans{", "(sum by (other) (rate(otelcol_exporter_enqueue_failed_spans{", 1)
			},
			want: "not preserved by",
		},
		{
			name: "legend label dropped from one or-branch by(...) rejected",
			mutate: func(s string) string {
				return strings.Replace(s, ") or (sum by (signal) (rate(otelcol_exporter_bigquery_acknowledged_rows[5m])))", ") or (sum by (other) (rate(otelcol_exporter_bigquery_acknowledged_rows[5m])))", 1)
			},
			want: "not preserved by",
		},
		{
			name: "multi-branch or query dropping by(...) on branch 2 rejected",
			mutate: func(s string) string {
				return strings.Replace(s, ") or (sum by (signal) (rate(otelcol_exporter_bigquery_acknowledged_rows[5m])))", ") or (sum (rate(otelcol_exporter_bigquery_acknowledged_rows[5m])))", 1)
			},
			want: "has no by(...) grouping clause",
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
		{
			name: "overlapping dashboard tiles rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "xPos   = 6\n          width  = 6\n          height = 4", "xPos   = 4\n          width  = 6\n          height = 4", 1)
			},
			want: "overlap",
		},
		{
			name: "tile exceeding 12-column mosaicLayout bounds rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "xPos   = 6\n          width  = 6\n          height = 4", "xPos   = 6\n          width  = 7\n          height = 4", 1)
			},
			want: "exceeds 12-column mosaicLayout bounds",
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
		`try(tile.xPos, 1) > 0`,
		`try(tile.yPos, 1) > 0`,
		`"$${labels.instance}"`,
		"output.cloud_monitoring_alert_policy_ids",
		"output.cloud_monitoring_dashboard_id",
	} {
		if !strings.Contains(tfTest, want) {
			t.Errorf("deploy/terraform/tests/cloud_monitoring.tftest.hcl does not cover %s", want)
		}
	}
}

type monitoringMetricSpec struct {
	kind string // "counter", "gauge", or "histogram"
	unit string
}

// checkCloudMonitoringHCL validates monitoring.tf's PromQL metric selectors,
// instrument-kind suffixes, Cloud Monitoring legendTemplate vs by(...) label
// preservation, and proto3-safe mosaicLayout tiles.
func checkCloudMonitoringHCL(monitoring string, allowedMetrics map[string]monitoringMetricSpec) []string {
	var probs []string
	code := terraformCode(monitoring)

	nameRegexSelectorRe := regexp.MustCompile(`(?:\\?"?__name__\\?"?)\s*[=!]~`)
	if loc := nameRegexSelectorRe.FindString(code); loc != "" {
		probs = append(probs, fmt.Sprintf("PromQL must not use __name__ regex metric-name selectors (%q is rejected by Cloud Monitoring API)", loc))
	}

	queryLines := regexp.MustCompile(`(?m)^\s*(?:query|prometheusQuery)\s*=\s*"((?:[^"\\]|\\.)*)"$`).FindAllStringSubmatch(code, -1)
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
			suffix := ""
			for _, candidate := range []string{"_seconds_bucket", "_bucket", "_total"} {
				if trimmed, ok := strings.CutSuffix(base, candidate); ok {
					base = trimmed
					suffix = candidate
					break
				}
			}
			spec, ok := allowedMetrics[base]
			if !ok {
				probs = append(probs, fmt.Sprintf("references unknown metric %q (base %q) not in metadata.yaml or exporterhelper allowlist", m[1], base))
				continue
			}
			switch suffix {
			case "_total":
				if spec.kind != "counter" {
					probs = append(probs, fmt.Sprintf("metric %q uses counter suffix _total on non-counter (%s) metric %q", m[1], spec.kind, base))
				}
			case "_seconds_bucket":
				if spec.kind != "histogram" || spec.unit != "s" {
					probs = append(probs, fmt.Sprintf("metric %q uses histogram suffix _seconds_bucket on %s (unit=%q) metric %q", m[1], spec.kind, spec.unit, base))
				}
			case "_bucket":
				if spec.kind != "histogram" {
					probs = append(probs, fmt.Sprintf("metric %q uses histogram suffix _bucket on non-histogram (%s) metric %q", m[1], spec.kind, base))
				}
			case "":
				if spec.kind == "histogram" {
					probs = append(probs, fmt.Sprintf("metric %q uses bare name on histogram metric %q (use _seconds_bucket/_bucket)", m[1], base))
				}
			}
		}
	}
	if metricCount == 0 {
		probs = append(probs, "contains no otelcol_* PromQL metric references")
	}

	if strings.Contains(code, "metric.labels.") {
		probs = append(probs, "dashboard legendTemplate must use $${labels.*} (not $${metric.labels.*}, which evaluates empty in prometheusQuery charts)")
	}
	legends := regexp.MustCompile(`(?m)^\s*legendTemplate\s*=\s*"((?:[^"\\]|\\.)*)"$`).FindAllStringSubmatch(code, -1)
	if len(legends) != 17 {
		probs = append(probs, fmt.Sprintf("dashboard defines %d legendTemplate entries, want 17", len(legends)))
	}
	for _, l := range legends {
		if !strings.Contains(l[1], "$${labels.") {
			probs = append(probs, fmt.Sprintf("legendTemplate %q does not use $${labels.*}", l[1]))
		}
	}
	// Cross-check every dashboard dataset's $${labels.<name>} references against
	// every top-level `or` union branch and every by (...) grouping clause in
	// its paired prometheusQuery (handling escaped quotes inside HCL strings).
	datasetRe := regexp.MustCompile(`(?s)legendTemplate\s*=\s*"((?:[^"\\]|\\.)*)".*?prometheusQuery\s*=\s*"((?:[^"\\]|\\.)*)"`)
	legendLabelRe := regexp.MustCompile(`\$\$\{labels\.([a-zA-Z0-9_]+)\}`)
	byClauseRe := regexp.MustCompile(`\bby\s*\(([^)]+)\)`)
	datasets := datasetRe.FindAllStringSubmatch(code, -1)
	if len(datasets) != len(legends) {
		probs = append(probs, fmt.Sprintf("matched %d dashboard legendTemplate/prometheusQuery pairs, want %d", len(datasets), len(legends)))
	}
	for _, ds := range datasets {
		legend, query := ds[1], ds[2]
		branches := splitTopLevelPromQLOr(query)
		for _, branch := range branches {
			byClauses := byClauseRe.FindAllStringSubmatch(branch, -1)
			if len(byClauses) == 0 {
				probs = append(probs, fmt.Sprintf("dashboard prometheusQuery branch %q has no by(...) grouping clause for legendTemplate %q", strings.TrimSpace(branch), legend))
				continue
			}
			for _, lm := range legendLabelRe.FindAllStringSubmatch(legend, -1) {
				label := lm[1]
				for _, bc := range byClauses {
					var groupLabels []string
					for _, part := range strings.Split(bc[1], ",") {
						groupLabels = append(groupLabels, strings.TrimSpace(part))
					}
					if !slices.Contains(groupLabels, label) {
						probs = append(probs, fmt.Sprintf("legendTemplate %q references $${labels.%s}, which is not preserved by grouping clause by (%s) in %q", legend, label, strings.TrimSpace(bc[1]), strings.TrimSpace(branch)))
					}
				}
			}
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

// splitTopLevelPromQLOr splits an HCL-encoded PromQL query on top-level ` or `
// union operators (depth 0 outside parentheses/braces and escaped quotes).
func splitTopLevelPromQLOr(query string) []string {
	var branches []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(query); i++ {
		if query[i] == '\\' && i+1 < len(query) {
			if query[i+1] == '"' {
				inQuote = !inQuote
			}
			i++
			continue
		}
		if inQuote {
			continue
		}
		switch query[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth > 0 {
				depth--
			}
		case ' ':
			if depth == 0 && i+4 <= len(query) && strings.EqualFold(query[i:i+4], " or ") {
				branches = append(branches, query[start:i])
				start = i + 4
				i += 3
			}
		}
	}
	branches = append(branches, query[start:])
	return branches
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
		"documentation.content",
		"project-wide GMP",
		"one workspace",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the Cloud Monitoring Alerts and Dashboard section does not mention %s", want)
		}
	}
}

// Opt-in managed GCS offload bucket provisioning is gated on
// var.create_offload_bucket (default false so existing offload_bucket users see
// zero state address changes and zero plan diff). offload_bucket.tf introduces
// local.offload_bucket_name, enforces UBLA and public_access_prevention =
// "enforced", wires optional CMEK + GCS project service agent KMS IAM gated by
// count, configures partition-aligned lifecycle Delete retention, grants
// least-privilege roles/storage.objectViewer to optional object readers, and
// rejects create_offload_bucket = true with an empty offload_bucket or a
// locations/global CMEK key.
func TestTerraformOffloadBucketContract(t *testing.T) {
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, tc := range []struct {
		name string
		typ  string
		def  string
	}{
		{"offload_bucket", "string", `""`},
		{"create_offload_bucket", "bool", "false"},
		{"offload_bucket_location", "string", `""`},
		{"offload_bucket_kms_key_name", "string", `""`},
		{"offload_bucket_retention_days", "number", "0"},
		{"offload_bucket_force_destroy", "bool", "false"},
		{"offload_object_reader_members", "list(string)", "[]"},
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

	// Verify offload_bucket regex rejects gs://, slashes, uppercase, whitespace, and short names.
	bucketVar := testsupport.TerraformBlock(vars, `variable "offload_bucket"`)
	bucketPattern := testsupport.FirstCapture(`can\(regex\("([^"]+)", var\.offload_bucket\)\)`, bucketVar)
	if bucketPattern == "" {
		t.Fatalf("offload_bucket has no regex validation:\n%s", bucketVar)
	}
	bucketRe, err := regexp.Compile(strings.ReplaceAll(bucketPattern, `\\`, `\`))
	if err != nil {
		t.Fatalf("offload_bucket regex %q failed to compile: %v", bucketPattern, err)
	}
	if !strings.Contains(bucketVar, `!strcontains(var.offload_bucket, "..")`) {
		t.Errorf("offload_bucket validation must reject consecutive dots (..):\n%s", bucketVar)
	}
	for _, valid := range []string{"a-b", "my-otel-offload-bucket", "bucket.with_dots-123"} {
		if !bucketRe.MatchString(valid) {
			t.Errorf("offload_bucket regex %q rejected valid bucket %q", bucketPattern, valid)
		}
	}
	for _, invalid := range []string{"ab", "gs://my-bucket", "my-bucket/prefix", "My-Bucket", " my-bucket", "my-bucket ", "-leading", "trailing-"} {
		if bucketRe.MatchString(invalid) {
			t.Errorf("offload_bucket regex %q accepted invalid bucket %q", bucketPattern, invalid)
		}
	}

	// Verify offload_bucket_location regex accepts multi-regions, regions, and GCS dual-regions.
	locVar := testsupport.TerraformBlock(vars, `variable "offload_bucket_location"`)
	locPattern := testsupport.FirstCapture(`can\(regex\("([^"]+)", var\.offload_bucket_location\)\)`, locVar)
	if locPattern == "" {
		t.Fatalf("offload_bucket_location has no regex validation:\n%s", locVar)
	}
	locRe, err := regexp.Compile(strings.ReplaceAll(locPattern, `\\`, `\`))
	if err != nil {
		t.Fatalf("offload_bucket_location regex %q failed to compile: %v", locPattern, err)
	}
	for _, valid := range []string{"US", "EU", "NAM4", "EUR4", "ASIA1", "EUR5", "EUR7", "EUR8", "us-central1", "europe-west4"} {
		if !locRe.MatchString(valid) {
			t.Errorf("offload_bucket_location regex %q rejected valid location %q", locPattern, valid)
		}
	}
	for _, invalid := range []string{"123", "us central1", "us/central1", "-us"} {
		if locRe.MatchString(invalid) {
			t.Errorf("offload_bucket_location regex %q accepted invalid location %q", locPattern, invalid)
		}
	}

	// Verify offload_bucket_kms_key_name format and locations/global ban.
	kmsVar := testsupport.TerraformBlock(vars, `variable "offload_bucket_kms_key_name"`)
	kmsPatterns := regexp.MustCompile(`can\(regex\(\s*"([^"]+)",\s*var\.offload_bucket_kms_key_name`).FindAllStringSubmatch(kmsVar, -1)
	if len(kmsPatterns) < 2 {
		t.Fatalf("offload_bucket_kms_key_name must have both full resource-name regex and locations/global rejection regex:\n%s", kmsVar)
	}
	kmsFormatRe, err := regexp.Compile(strings.ReplaceAll(kmsPatterns[0][1], `\\`, `\`))
	if err != nil {
		t.Fatalf("offload_bucket_kms_key_name format regex failed to compile: %v", err)
	}
	kmsGlobalRe, err := regexp.Compile(strings.ReplaceAll(kmsPatterns[1][1], `\\`, `\`))
	if err != nil {
		t.Fatalf("offload_bucket_kms_key_name global regex failed to compile: %v", err)
	}
	if !kmsFormatRe.MatchString("projects/my-proj/locations/us-central1/keyRings/otel/cryptoKeys/offload") {
		t.Error("offload_bucket_kms_key_name format regex rejected valid regional key")
	}
	if kmsFormatRe.MatchString("projects/my-proj/locations/us-central1/keyRings/otel") {
		t.Error("offload_bucket_kms_key_name format regex accepted incomplete key path")
	}
	for _, globalKey := range []string{
		"projects/my-proj/locations/global/keyRings/otel/cryptoKeys/offload",
		"projects/my-proj/locations/GLOBAL/keyRings/otel/cryptoKeys/offload",
		"projects/my-proj/locations/Global/keyRings/otel/cryptoKeys/offload",
	} {
		if !kmsGlobalRe.MatchString(globalKey) {
			t.Errorf("offload_bucket_kms_key_name global regex failed to match %q", globalKey)
		}
	}
	if kmsGlobalRe.MatchString("projects/my-proj/locations/us-central1/keyRings/otel/cryptoKeys/offload") {
		t.Error("offload_bucket_kms_key_name global regex matched regional key")
	}

	// Verify offload_bucket_retention_days non-negative whole-number validation.
	retVar := testsupport.TerraformBlock(vars, `variable "offload_bucket_retention_days"`)
	if !strings.Contains(retVar, "var.offload_bucket_retention_days >= 0 && floor(var.offload_bucket_retention_days) == var.offload_bucket_retention_days") {
		t.Errorf("offload_bucket_retention_days validation must enforce non-negative whole days:\n%s", retVar)
	}

	// Verify offload_object_reader_members IAM member regex (non-public only,
	// including banning principalSet://goog/public:all) and distinctness.
	readersVar := testsupport.TerraformBlock(vars, `variable "offload_object_reader_members"`)
	readerPatterns := regexp.MustCompile(`can\(regex\("([^"]+)", m\)\)`).FindAllStringSubmatch(readersVar, -1)
	if len(readerPatterns) < 2 {
		t.Fatalf("offload_object_reader_members must have both IAM member format regex and public principalSet rejection regex:\n%s", readersVar)
	}
	readerPattern := readerPatterns[0][1]
	readerRe, err := regexp.Compile(strings.ReplaceAll(readerPattern, `\\`, `\`))
	if err != nil {
		t.Fatalf("offload_object_reader_members regex %q failed to compile: %v", readerPattern, err)
	}
	publicPrincipalSetRe, err := regexp.Compile(strings.ReplaceAll(readerPatterns[1][1], `\\`, `\`))
	if err != nil {
		t.Fatalf("offload_object_reader_members public principalSet regex %q failed to compile: %v", readerPatterns[1][1], err)
	}
	for _, valid := range []string{
		"user:alice@example.com",
		"group:otel-readers@example.com",
		"serviceAccount:bq-conn@my-project.iam.gserviceaccount.com",
		"domain:example.com",
		"principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/alice",
		"principalSet://iam.googleapis.com/locations/global/workforcePools/pool/group/team-a",
	} {
		if !readerRe.MatchString(valid) || publicPrincipalSetRe.MatchString(valid) {
			t.Errorf("offload_object_reader_members validation rejected valid member %q", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"   ",
		"allUsers",
		"allAuthenticatedUsers",
		"principalSet://goog/public:all",
		"principalSet://goog/public:ALL",
		"alice@example.com",
		"user:",
		" user:alice@example.com",
		"user:alice@example.com ",
	} {
		if readerRe.MatchString(invalid) && !publicPrincipalSetRe.MatchString(invalid) {
			t.Errorf("offload_object_reader_members validation accepted invalid or public member %q", invalid)
		}
	}
	if !strings.Contains(strings.Join(strings.Fields(readersVar), " "), "length(distinct(var.offload_object_reader_members)) == length(var.offload_object_reader_members)") {
		t.Errorf("offload_object_reader_members validation must reject duplicates:\n%s", readersVar)
	}
	labelsVar := testsupport.TerraformBlock(vars, `variable "labels"`)
	if !strings.Contains(labelsVar, "create_offload_bucket") {
		t.Errorf("variables.tf labels description should note labels also apply to the managed GCS offload bucket when create_offload_bucket is true:\n%s", labelsVar)
	}

	// Verify offload_bucket.tf, main.tf, and outputs.tf invariants.
	offloadTF := testsupport.ReadRepoText(t, "deploy/terraform/offload_bucket.tf")
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	outputsTF := testsupport.ReadRepoText(t, "deploy/terraform/outputs.tf")
	for _, prob := range checkOffloadBucketHCL(offloadTF, mainTF, outputsTF) {
		t.Errorf("offload bucket HCL: %s", prob)
	}

	// Negative mutation tests proving checkOffloadBucketHCL rejects every
	// security, CMEK race, zero-diff, and lifecycle regression.
	for _, mut := range []struct {
		name           string
		mutateOffload  func(string) string
		mutateMain     func(string) string
		mutateOutputs  func(string) string
		wantDiagnostic string
	}{
		{
			name: "uniform_bucket_level_access disabled rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, "uniform_bucket_level_access = true", "uniform_bucket_level_access = false", 1)
			},
			wantDiagnostic: "uniform_bucket_level_access",
		},
		{
			name: "public_access_prevention weakened rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, `public_access_prevention    = "enforced"`, `public_access_prevention    = "inherited"`, 1)
			},
			wantDiagnostic: "public_access_prevention",
		},
		{
			name: "ungated gcs service account data source rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, `count = var.create_offload_bucket && local.effective_offload_kms_key_name != "" ? 1 : 0`, `count = 1`, 1)
			},
			wantDiagnostic: "gcs_account count",
		},
		{
			name: "missing depends_on offload_gcs_cmek rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, "depends_on = [google_kms_crypto_key_iam_member.offload_gcs_cmek]", "depends_on = []", 1)
			},
			wantDiagnostic: "offload_gcs_cmek",
		},
		{
			name: "main.tf collector IAM bypassing local.offload_bucket_name rejected",
			mutateMain: func(s string) string {
				return strings.Replace(s, "bucket = local.offload_bucket_name", "bucket = var.offload_bucket", 1)
			},
			wantDiagnostic: "local.offload_bucket_name",
		},
		{
			name: "missing empty offload_bucket precondition rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, `condition     = var.offload_bucket != ""`, `condition     = true`, 1)
			},
			wantDiagnostic: `var.offload_bucket !=`,
		},
		{
			name: "missing locations/global KMS precondition rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, `locations/global/keyRings/`, `locations/never/keyRings/`, 1)
			},
			wantDiagnostic: "locations/global",
		},
		{
			name: "bare max(...) without min(...) == 0 retention guard rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, "min(\n        var.spans_partition_expiration_days,\n        var.logs_partition_expiration_days,\n        var.quarantine_partition_expiration_days,\n      ) == 0\n      ? 0\n      : max(", "max(", 1)
			},
			wantDiagnostic: "effective_offload_retention_days",
		},
		{
			name: "missing + 1 UTC boundary margin on derived retention rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, "        var.quarantine_partition_expiration_days,\n      ) + 1", "        var.quarantine_partition_expiration_days,\n      )", 1)
			},
			wantDiagnostic: "+ 1",
		},
		{
			name: "accidental retention_policy block on managed offload bucket rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, "  labels                      = var.labels\n", "  labels                      = var.labels\n\n  retention_policy {\n    retention_period = 86400\n  }\n", 1)
			},
			wantDiagnostic: "retention_policy",
		},
		{
			name: "accidental versioning block on managed offload bucket rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, "  labels                      = var.labels\n", "  labels                      = var.labels\n\n  versioning {\n    enabled = true\n  }\n", 1)
			},
			wantDiagnostic: "versioning",
		},
		{
			name: "lifecycle_rule action changed from Delete rejected",
			mutateOffload: func(s string) string {
				return strings.Replace(s, `type = "Delete"`, `type = "AbortIncompleteMultipartUpload"`, 1)
			},
			wantDiagnostic: `google_storage_bucket.offload type =`,
		},
		{
			name: "offload_bucket_url output missing null fallback rejected",
			mutateOutputs: func(s string) string {
				return strings.Replace(s, "var.create_offload_bucket ? google_storage_bucket.offload[0].url : null", "google_storage_bucket.offload[0].url", 1)
			},
			wantDiagnostic: "offload_bucket_url",
		},
	} {
		o, m, out := offloadTF, mainTF, outputsTF
		if mut.mutateOffload != nil {
			o = mut.mutateOffload(o)
		}
		if mut.mutateMain != nil {
			m = mut.mutateMain(m)
		}
		if mut.mutateOutputs != nil {
			out = mut.mutateOutputs(out)
		}
		if o == offloadTF && m == mainTF && out == outputsTF {
			t.Fatalf("mutation %q made no change", mut.name)
		}
		probs := checkOffloadBucketHCL(o, m, out)
		if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, mut.wantDiagnostic) }) {
			t.Errorf("mutation %q produced %q, want diagnostic containing %q", mut.name, probs, mut.wantDiagnostic)
		}
	}

	// Verify offload_bucket.tftest.hcl covers defaults, existing bucket zero-diff,
	// hardened managed bucket, CMEK inheritance/override, lifecycle retention,
	// reader bindings, and validation/precondition rejections.
	tfTest := testsupport.ReadRepoText(t, "deploy/terraform/tests/offload_bucket.tftest.hcl")
	for _, want := range []string{
		`mock_data "google_storage_project_service_account"`,
		"length(google_storage_bucket.offload) == 0",
		"length(data.google_storage_project_service_account.gcs_account) == 0",
		"length(google_kms_crypto_key_iam_member.offload_gcs_cmek) == 0",
		"output.offload_bucket_name == null",
		"output.offload_bucket_url == null",
		"output.offload_bucket_iam == false",
		"expect_failures = [google_storage_bucket.offload]",
		"expect_failures = [var.offload_bucket]",
		"expect_failures = [var.offload_bucket_kms_key_name]",
		"expect_failures = [var.offload_object_reader_members]",
		"expect_failures = [google_storage_bucket_iam_member.offload_object_reader]",
		"google_storage_bucket.offload[0].uniform_bucket_level_access == true",
		`google_storage_bucket.offload[0].public_access_prevention == "enforced"`,
		"one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age",
		`one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete"`,
		"length(google_storage_bucket.offload[0].lifecycle_rule) == 0",
		"google_storage_bucket.offload[0].encryption[0].default_kms_key_name",
		"google_kms_crypto_key_iam_member.offload_gcs_cmek[0]",
		"google_storage_bucket_iam_member.otel_collector_offload_creator[0]",
		"google_storage_bucket_iam_member.otel_collector_offload_viewer[0]",
		"google_storage_bucket_iam_member.offload_object_reader",
		"output.offload_bucket_url == google_storage_bucket.offload[0].url",
		`"NAM4"`,
		`"principalSet://goog/public:all"`,
		"one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 91",
		"one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 121",
		"one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 181",
	} {
		if !strings.Contains(tfTest, want) {
			t.Errorf("deploy/terraform/tests/offload_bucket.tftest.hcl does not cover %s", want)
		}
	}
	if !regexp.MustCompile(`metrics_partition_expiration_days\s*=\s*365`).MatchString(tfTest) {
		t.Error("deploy/terraform/tests/offload_bucket.tftest.hcl does not cover metrics_partition_expiration_days = 365 exclusion")
	}
}

// checkOffloadBucketHCL verifies offload_bucket.tf, main.tf's collector bucket
// IAM wiring, and outputs.tf's offload bucket outputs.
func checkOffloadBucketHCL(offloadTF, mainTF, outputsTF string) []string {
	var probs []string
	code := terraformCode(offloadTF)

	headers := regexp.MustCompile(`(?m)^(?:resource|data|module) "[^"]+"(?: "[^"]+")? \{$`).FindAllString(offloadTF, -1)
	wantHeaders := []string{
		`data "google_storage_project_service_account" "gcs_account" {`,
		`resource "google_kms_crypto_key_iam_member" "offload_gcs_cmek" {`,
		`resource "google_storage_bucket" "offload" {`,
		`resource "google_storage_bucket_iam_member" "offload_object_reader" {`,
	}
	if !slices.Equal(headers, wantHeaders) {
		probs = append(probs, fmt.Sprintf("offload_bucket.tf declares %q, want exactly %q", headers, wantHeaders))
	}

	localsNorm := strings.Join(strings.Fields(terraformCode(testsupport.TerraformBlock(offloadTF, "locals"))), " ")
	for _, want := range []string{
		`offload_bucket_name = var.create_offload_bucket ? google_storage_bucket.offload[0].name : var.offload_bucket`,
		`effective_offload_location = var.offload_bucket_location != "" ? var.offload_bucket_location : var.location`,
		`effective_offload_kms_key_name = var.offload_bucket_kms_key_name != "" ? var.offload_bucket_kms_key_name : var.kms_key_name`,
		`effective_offload_retention_days = ( var.offload_bucket_retention_days > 0 ? var.offload_bucket_retention_days : ( min( var.spans_partition_expiration_days, var.logs_partition_expiration_days, var.quarantine_partition_expiration_days, ) == 0 ? 0 : max( var.spans_partition_expiration_days, var.logs_partition_expiration_days, var.quarantine_partition_expiration_days, ) + 1 ) )`,
	} {
		if !strings.Contains(localsNorm, want) {
			probs = append(probs, fmt.Sprintf("offload_bucket.tf locals missing %q", want))
		}
	}
	if strings.Contains(localsNorm, "metrics_partition_expiration_days") {
		probs = append(probs, "offload_bucket.tf effective_offload_retention_days must exclude metrics_partition_expiration_days (metrics never offload)")
	}

	cmekGate := `var.create_offload_bucket && local.effective_offload_kms_key_name != "" ? 1 : 0`
	gcsData := testsupport.TerraformBlock(offloadTF, `data "google_storage_project_service_account" "gcs_account"`)
	if got := testsupport.TerraformAttribute(gcsData, "count"); got != cmekGate {
		probs = append(probs, fmt.Sprintf("data.google_storage_project_service_account.gcs_account count = %q, want %q", got, cmekGate))
	}
	if got := testsupport.TerraformAttribute(gcsData, "project"); got != "var.project_id" {
		probs = append(probs, fmt.Sprintf("data.google_storage_project_service_account.gcs_account project = %q, want var.project_id", got))
	}

	kmsIAM := testsupport.TerraformBlock(offloadTF, `resource "google_kms_crypto_key_iam_member" "offload_gcs_cmek"`)
	for _, attr := range []struct{ name, want string }{
		{"count", cmekGate},
		{"crypto_key_id", "local.effective_offload_kms_key_name"},
		{"role", `"roles/cloudkms.cryptoKeyEncrypterDecrypter"`},
		{"member", `"serviceAccount:${data.google_storage_project_service_account.gcs_account[0].email_address}"`},
	} {
		if got := testsupport.TerraformAttribute(kmsIAM, attr.name); got != attr.want {
			probs = append(probs, fmt.Sprintf("google_kms_crypto_key_iam_member.offload_gcs_cmek %s = %q, want %q", attr.name, got, attr.want))
		}
	}

	bucketRes := testsupport.TerraformBlock(offloadTF, `resource "google_storage_bucket" "offload"`)
	for _, attr := range []struct{ name, want string }{
		{"count", "var.create_offload_bucket ? 1 : 0"},
		{"project", "var.project_id"},
		{"name", "var.offload_bucket"},
		{"location", "local.effective_offload_location"},
		{"force_destroy", "var.offload_bucket_force_destroy"},
		{"uniform_bucket_level_access", "true"},
		{"public_access_prevention", `"enforced"`},
		{"labels", "var.labels"},
		{"default_kms_key_name", "local.effective_offload_kms_key_name"},
		{"age", "local.effective_offload_retention_days"},
		{"type", `"Delete"`},
		{"depends_on", "[google_kms_crypto_key_iam_member.offload_gcs_cmek]"},
	} {
		if got := testsupport.TerraformAttribute(bucketRes, attr.name); got != attr.want {
			probs = append(probs, fmt.Sprintf("google_storage_bucket.offload %s = %q, want %q", attr.name, got, attr.want))
		}
	}
	bucketNorm := strings.Join(strings.Fields(terraformCode(bucketRes)), " ")
	for _, want := range []string{
		`dynamic "encryption" { for_each = local.effective_offload_kms_key_name == "" ? [] : [1]`,
		`dynamic "lifecycle_rule" { for_each = local.effective_offload_retention_days > 0 ? [1] : []`,
		`condition = var.offload_bucket != ""`,
		`condition = local.effective_offload_kms_key_name == "" || !can(regex("(?i)^projects/[^/\\s]+/locations/global/keyRings/", local.effective_offload_kms_key_name))`,
	} {
		if !strings.Contains(bucketNorm, want) {
			probs = append(probs, fmt.Sprintf("google_storage_bucket.offload missing %q", want))
		}
	}
	for _, forbiddenBlock := range []string{"retention_policy", "versioning"} {
		if regexp.MustCompile(`(?m)^\s*(?:dynamic\s+"` + forbiddenBlock + `"|` + forbiddenBlock + `)\s*\{`).MatchString(terraformCode(bucketRes)) {
			probs = append(probs, fmt.Sprintf("google_storage_bucket.offload must not declare a %s block", forbiddenBlock))
		}
	}

	readerRes := testsupport.TerraformBlock(offloadTF, `resource "google_storage_bucket_iam_member" "offload_object_reader"`)
	for _, attr := range []struct{ name, want string }{
		{"for_each", "toset(var.offload_object_reader_members)"},
		{"bucket", "local.offload_bucket_name"},
		{"role", `"roles/storage.objectViewer"`},
		{"member", "each.value"},
		{"condition", `var.offload_bucket != ""`},
	} {
		if got := testsupport.TerraformAttribute(readerRes, attr.name); got != attr.want {
			probs = append(probs, fmt.Sprintf("google_storage_bucket_iam_member.offload_object_reader %s = %q, want %q", attr.name, got, attr.want))
		}
	}

	if strings.Contains(code, "allUsers") || strings.Contains(code, "allAuthenticatedUsers") {
		probs = append(probs, "offload_bucket.tf must never reference public principals allUsers/allAuthenticatedUsers")
	}

	// Verify main.tf collector offload IAM resources point at local.offload_bucket_name
	// with unchanged resource addresses and least-privilege roles.
	for _, tc := range []struct{ name, role string }{
		{"otel_collector_offload_creator", `"roles/storage.objectCreator"`},
		{"otel_collector_offload_viewer", `"roles/storage.objectViewer"`},
	} {
		block := testsupport.TerraformBlock(mainTF, `resource "google_storage_bucket_iam_member" "`+tc.name+`"`)
		if block == "" {
			probs = append(probs, fmt.Sprintf("main.tf missing google_storage_bucket_iam_member.%s", tc.name))
			continue
		}
		for _, attr := range []struct{ name, want string }{
			{"count", `var.offload_bucket == "" ? 0 : 1`},
			{"bucket", "local.offload_bucket_name"},
			{"role", tc.role},
			{"member", `"serviceAccount:${google_service_account.otel_collector.email}"`},
		} {
			if got := testsupport.TerraformAttribute(block, attr.name); got != attr.want {
				probs = append(probs, fmt.Sprintf("main.tf %s %s = %q, want %q", tc.name, attr.name, got, attr.want))
			}
		}
	}

	// Verify outputs.tf preserves offload_bucket_iam and adds null-safe name/url outputs.
	for _, tc := range []struct{ name, want string }{
		{"offload_bucket_iam", `var.offload_bucket != ""`},
		{"offload_bucket_name", `var.offload_bucket != "" ? local.offload_bucket_name : null`},
		{"offload_bucket_url", "var.create_offload_bucket ? google_storage_bucket.offload[0].url : null"},
	} {
		outBlock := testsupport.TerraformBlock(outputsTF, `output "`+tc.name+`"`)
		if outBlock == "" {
			probs = append(probs, fmt.Sprintf("outputs.tf missing output %q", tc.name))
			continue
		}
		if got := testsupport.TerraformAttribute(outBlock, "value"); got != tc.want {
			probs = append(probs, fmt.Sprintf("outputs.tf %s value = %q, want %q", tc.name, got, tc.want))
		}
	}
	return probs
}

// deploy/README.md documents opt-in managed GCS offload bucket provisioning and
// IAM under the existing "GCS Offload IAM" section (preserving runbook anchors):
// variables and defaults, outputs, UBLA/PAP hardening, CMEK + locations/global
// restriction, partition-aligned lifecycle retention, reader members, and zero
// resource changes when create_offload_bucket = false.
func TestDeployReadmeDocumentsOffloadBucket(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "deploy/README.md")
	section := testsupport.FirstCapture(`(?s)\n### GCS Offload IAM\n(.*?)(?:\n##+ |\z)`, readme)
	if section == "" {
		t.Fatal("deploy/README.md has no GCS Offload IAM section")
	}
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	for _, name := range []string{
		"offload_bucket",
		"create_offload_bucket",
		"offload_bucket_location",
		"offload_bucket_kms_key_name",
		"offload_bucket_retention_days",
		"offload_bucket_force_destroy",
		"offload_object_reader_members",
	} {
		wantDefault := testsupport.TerraformAttribute(testsupport.TerraformBlock(vars, `variable "`+name+`"`), "default")
		if got := testsupport.FirstCapture("(?m)^\\| `"+name+"` \\| `([^`]*)` \\|", section); wantDefault == "" || got != wantDefault {
			t.Errorf("deploy/README.md gives %s default %q, want %q", name, got, wantDefault)
		}
	}
	for _, want := range []string{
		"terraform -chdir=deploy/terraform",
		`-var="create_offload_bucket=true"`,
		"`uniform_bucket_level_access = true`",
		"`public_access_prevention = \"enforced\"`",
		"`locations/global`",
		"`roles/cloudkms.cryptoKeyEncrypterDecrypter`",
		"`roles/storage.objectCreator`",
		"`roles/storage.objectViewer`",
		"`offload_bucket_name`",
		"`offload_bucket_url`",
		"`offload_bucket_iam`",
		"`quarantine_partition_expiration_days`",
		"principalSet://goog/public:all",
		"terraform -chdir=deploy/terraform import 'google_storage_bucket.offload[0]'",
		"terraform -chdir=deploy/terraform state rm 'google_storage_bucket.offload[0]'",
		"terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.offload_gcs_cmek[0]'",
		"does not revoke `roles/cloudkms.cryptoKeyEncrypterDecrypter` from the Cloud Storage service agent",
		"verify `terraform -chdir=deploy/terraform plan` shows zero unexpected destroys before applying",
		"non-authoritative",
		"+ 1",
		"matches_prefix",
		"ForceNew",
		"90 days",
		"soft_delete_policy",
		"dangling",
		"key version rotation",
		"zero resource changes",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the GCS Offload IAM section does not mention %s", want)
		}
	}

	sideBySide := testsupport.FirstCapture(`(?s)\n### Side-by-Side Workspaces in One GCP Project\n(.*?)(?:\n##+ |\z)`, readme)
	if !strings.Contains(sideBySide, "google_kms_crypto_key_iam_member.offload_gcs_cmek[0]") {
		t.Error("the Side-by-Side Workspaces section does not mention google_kms_crypto_key_iam_member.offload_gcs_cmek[0] alongside bq_encryptor[0]")
	}
}

// TestTerraformSchemaV1_1NoopContract verifies that:
//  1. deploy/terraform/main.tf under schema_version = "1.0.0" and "1.1.0"
//     matches schema.*TableSchemaForContract(ContractV1/ContractV1_1) and
//     internal/schema/testdata/v1.1.0_golden.json column-for-column.
//  2. deploy/terraform/tests/schema_v1_1_noop.tftest.hcl exercises genuine
//     stateful schema_version = "1.0.0" -> "1.1.0" upgrades with CLS enabled,
//     idempotent v1.1.0 re-plan, invalid schema_version rejection, and GenAI
//     v1.40+ log/trajectory view and TVF projections (without tautological
//     test-side schema concatenation).
func TestTerraformSchemaV1_1NoopContract(t *testing.T) {
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")

	type tfTopCol struct {
		name, typ, mode string
	}
	v11FieldBlock := testsupport.FirstCapture(`(?s)v1_1_is_truncated_field\s*=\s*\((.*?)\n  \)`, mainTF)
	if v11FieldBlock == "" {
		t.Fatal("main.tf missing local.v1_1_is_truncated_field")
	}
	v11FieldMatch := regexp.MustCompile(`\{\s*name\s*=\s*"(\w+)",\s*type\s*=\s*"(\w+)",\s*mode\s*=\s*"(\w+)"\s*\}`).FindStringSubmatch(v11FieldBlock)
	if v11FieldMatch == nil {
		t.Fatalf("main.tf local.v1_1_is_truncated_field missing field definition:\n%s", v11FieldBlock)
	}
	v11FieldCol := tfTopCol{name: v11FieldMatch[1], typ: v11FieldMatch[2], mode: v11FieldMatch[3]}

	extractTopCols := func(table string, v11 bool) []tfTopCol {
		t.Helper()
		block := testsupport.TerraformBlock(mainTF, `resource "google_bigquery_table" "`+table+`"`)
		if block == "" {
			t.Fatalf("main.tf missing table resource %s", table)
		}
		var cols []tfTopCol
		inlineColRE := regexp.MustCompile(`^    (?:merge\()?\{ name = "(\w+)", type = "(\w+)", mode = "(\w+)"`)
		recNameRE := regexp.MustCompile(`^      name = "(\w+)"$`)
		recTypeRE := regexp.MustCompile(`^      type = "(\w+)"$`)
		recModeRE := regexp.MustCompile(`^      mode = "(\w+)"$`)
		lines := strings.Split(block, "\n")
		for i := 0; i < len(lines); i++ {
			line := lines[i]
			if m := inlineColRE.FindStringSubmatch(line); m != nil {
				cols = append(cols, tfTopCol{name: m[1], typ: m[2], mode: m[3]})
				continue
			}
			if line == "    {" && i+3 < len(lines) {
				nm := recNameRE.FindStringSubmatch(lines[i+1])
				tm := recTypeRE.FindStringSubmatch(lines[i+2])
				mm := recModeRE.FindStringSubmatch(lines[i+3])
				if nm != nil && tm != nil && mm != nil {
					cols = append(cols, tfTopCol{name: nm[1], typ: tm[1], mode: mm[1]})
				}
			}
		}
		hasV11Concat := strings.Contains(block, "], local.v1_1_is_truncated_field))")
		if v11 && hasV11Concat {
			cols = append(cols, v11FieldCol)
		}
		return cols
	}
	normType := func(t string) string {
		switch t {
		case "STRUCT":
			return "RECORD"
		case "DOUBLE":
			return "FLOAT64"
		default:
			return t
		}
	}
	protoTopCols := func(ts *storagepb.TableSchema) []tfTopCol {
		out := make([]tfTopCol, 0, len(ts.GetFields()))
		for _, f := range ts.GetFields() {
			out = append(out, tfTopCol{
				name: f.GetName(),
				typ:  normType(f.GetType().String()),
				mode: f.GetMode().String(),
			})
		}
		return out
	}

	// Verify v1.0.0 and v1.1.0 Terraform table schemas against Go contracts.
	for _, tc := range []struct {
		table   string
		forVer  func(schema.Contract) *storagepb.TableSchema
		wantV11 bool
	}{
		{"otel_spans", schema.SpansTableSchemaForContract, true},
		{"otel_logs", schema.LogsTableSchemaForContract, true},
		{"otel_metrics", schema.MetricsTableSchemaForContract, true},
		{"otel_quarantine", schema.QuarantineTableSchemaForContract, false},
	} {
		gotV10 := extractTopCols(tc.table, false)
		wantV10 := protoTopCols(tc.forVer(schema.ContractV1))
		if !slices.Equal(gotV10, wantV10) {
			t.Errorf("main.tf %s (schema_version=1.0.0) columns = %v, want %v", tc.table, gotV10, wantV10)
		}
		gotV11 := extractTopCols(tc.table, true)
		wantV11 := protoTopCols(tc.forVer(schema.ContractV1_1))
		if !slices.Equal(gotV11, wantV11) {
			t.Errorf("main.tf %s (schema_version=1.1.0) columns = %v, want %v", tc.table, gotV11, wantV11)
		}
		if has := slices.ContainsFunc(gotV11, func(c tfTopCol) bool { return c.name == "is_truncated" }); has != tc.wantV11 {
			t.Errorf("main.tf %s (schema_version=1.1.0) has is_truncated = %v, want %v", tc.table, has, tc.wantV11)
		}
	}

	// Verify v1.1.0 Terraform table schemas against v1.1.0_golden.json.
	var goldenV11 struct {
		Tables []struct {
			Name   string `json:"name"`
			Fields []struct {
				Name string `json:"name"`
				Type string `json:"type"`
				Mode string `json:"mode"`
			} `json:"fields"`
		} `json:"tables"`
	}
	if err := json.Unmarshal([]byte(testsupport.ReadRepoText(t, "internal/schema/testdata/v1.1.0_golden.json")), &goldenV11); err != nil {
		t.Fatalf("unmarshal v1.1.0_golden.json: %v", err)
	}
	for _, tbl := range goldenV11.Tables {
		want := make([]tfTopCol, 0, len(tbl.Fields))
		for _, f := range tbl.Fields {
			want = append(want, tfTopCol{name: f.Name, typ: normType(f.Type), mode: f.Mode})
		}
		if got := extractTopCols(tbl.Name, true); !slices.Equal(got, want) {
			t.Errorf("main.tf %s (schema_version=1.1.0) drifted from v1.1.0_golden.json:\ngot:  %v\nwant: %v", tbl.Name, got, want)
		}
	}

	tfTest := testsupport.ReadRepoText(t, "deploy/terraform/tests/schema_v1_1_noop.tftest.hcl")
	if strings.Contains(tfTest, "concat(") {
		t.Error("deploy/terraform/tests/schema_v1_1_noop.tftest.hcl must assert module-rendered schema_version = \"1.1.0\" schemas rather than test-side concat(...)")
	}
	if tfHasVacuousPolicyTagsTry(tfTest) {
		t.Error("deploy/terraform/tests/schema_v1_1_noop.tftest.hcl must assert policyTags omission directly via !contains(keys(...), \"policyTags\") rather than try(..., null)")
	}
	t.Run("rejects_vacuous_try_policyTags_forms", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
			want bool
		}{
			{
				name: "single_line_try_one_policyTags",
				src: `run "x" {
  assert {
    condition = try(one([for f in jsondecode(s) : f if f.name == "is_truncated"]).policyTags, null) == null
  }
}`,
				want: true,
			},
			{
				name: "multiline_try_one_policyTags",
				src: `run "x" {
  assert {
    condition = (
      try(
        one([
          for f in jsondecode(google_bigquery_table.otel_spans.schema) : f
          if f.name == "is_truncated"
        ]).policyTags,
        null
      ) == null
    )
  }
}`,
				want: true,
			},
			{
				name: "assert_block_mixing_try_and_policyTags",
				src: `run "x" {
  assert {
    condition = try(length(a), 0) == 1 && !contains(keys(b), "policyTags")
  }
}`,
				want: true,
			},
			{
				name: "negated_can_one_policyTags",
				src: `run "x" {
  assert {
    condition = !can(one([for f in jsondecode(s) : f if f.name == "is_truncated"]).policyTags)
  }
}`,
				want: true,
			},
			{
				name: "standalone_try_outside_assert_block",
				src: `locals {
  has_policy_tags = try(
    one([for f in jsondecode(s) : f if f.name == "is_truncated"]).policyTags,
    null
  ) == null
}`,
				want: true,
			},
			{
				name: "direct_contains_keys_without_try",
				src: `run "x" {
  assert {
    condition = !contains(keys(one([for f in jsondecode(s) : f if f.name == "is_truncated"])), "policyTags")
  }
}`,
				want: false,
			},
		}
		for _, tc := range cases {
			if got := tfHasVacuousPolicyTagsTry(tc.src); got != tc.want {
				t.Errorf("%s: tfHasVacuousPolicyTagsTry() = %v, want %v", tc.name, got, tc.want)
			}
		}
	})
	for _, want := range []string{
		`!contains(keys(`,
		`mock_provider "google"`,
		`mock_resource "google_data_catalog_taxonomy"`,
		`mock_resource "google_data_catalog_policy_tag"`,
		`run "cls_v1_0_baseline_apply"`,
		`run "cls_v1_0_to_v1_1_additive_upgrade_apply"`,
		`run "cls_v1_1_noop_replan"`,
		`schema_version               = "1.0.0"`,
		`schema_version               = "1.1.0"`,
		`expect_failures = [var.schema_version]`,
		"enable_column_level_security = true",
		"google_bigquery_table.otel_spans.schema",
		"google_bigquery_table.otel_logs.schema",
		"google_bigquery_table.otel_metrics.schema",
		"google_bigquery_table.otel_quarantine.schema",
		`!strcontains(google_bigquery_table.v_otel_spans_redacted[0].view[0].query, "is_truncated")`,
		`!strcontains(google_bigquery_table.v_otel_logs_redacted[0].view[0].query, "is_truncated")`,
		`strcontains(google_bigquery_table.v_otel_spans_redacted[0].view[0].query, "dropped_links_count,\n  is_truncated\n")`,
		`strcontains(google_bigquery_table.v_otel_logs_redacted[0].view[0].query, "insert_id,\n  is_truncated\n")`,
		`"is_truncated"`,
		`"BOOL"`,
		`"NULLABLE"`,
		"policyTags",
		"output.policy_tag_id",
		`labels["otel_schema_minor"] == "1"`,
		"gen_ai_usage_cache_read_input_tokens",
		"gen_ai_usage_cache_creation_input_tokens",
		"gen_ai_input_messages",
		"gen_ai_output_messages",
		"gen_ai_system_instructions",
		"gen_ai_tool_call_id",
		"gen_ai_tool_name",
		"gen_ai_evaluation_name",
		"gen_ai_evaluation_score",
		"gen_ai.evaluation.name",
	} {
		if !strings.Contains(tfTest, want) {
			t.Errorf("deploy/terraform/tests/schema_v1_1_noop.tftest.hcl does not cover %s", want)
		}
	}
}

// tfHasVacuousPolicyTagsTry returns true if an HCL test file either passes
// policyTags inside any balanced try(...) or can(...) invocation (single- or
// multi-line) or uses try( / can( anywhere inside an assert { ... } block that
// checks policyTags.
func tfHasVacuousPolicyTagsTry(tfTest string) bool {
	code := terraformCode(tfTest)
	tryOrCanRE := regexp.MustCompile(`\b(?:try|can)\s*\(`)
	for _, loc := range tryOrCanRE.FindAllStringIndex(code, -1) {
		openIdx := loc[1] - 1
		if body, ok := tfBalancedBody(code, openIdx, '(', ')'); ok && strings.Contains(body, "policyTags") {
			return true
		}
	}
	assertRE := regexp.MustCompile(`\bassert\s*\{`)
	for _, loc := range assertRE.FindAllStringIndex(code, -1) {
		openIdx := loc[1] - 1
		if body, ok := tfBalancedBody(code, openIdx, '{', '}'); ok {
			if strings.Contains(body, "policyTags") && tryOrCanRE.MatchString(body) {
				return true
			}
		}
	}
	return false
}

// tfBalancedBody returns the slice inside the balanced open/close delimiters
// starting at openIdx, ignoring delimiters inside double-quoted HCL strings.
func tfBalancedBody(src string, openIdx int, openCh, closeCh byte) (string, bool) {
	depth := 0
	inStr := false
	escaped := false
	for i := openIdx; i < len(src); i++ {
		c := src[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		switch c {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return src[openIdx+1 : i], true
			}
		}
	}
	return "", false
}
