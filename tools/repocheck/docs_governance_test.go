// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func docsNormalizeEOL(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

func docsLines(doc string) []string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

var (
	changelogVersionHeadingRE = regexp.MustCompile(`^## \[([^\]]*)\](.*)$`)
	changelogSemverRE         = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)
	changelogDatedSuffixRE    = regexp.MustCompile(`^ - ([0-9]{4}-[0-9]{2}-[0-9]{2})$`)
)

// changelogStabilityProblems reports misleading stability wording in
// CHANGELOG.md and README.md. A release section may be added once it is
// dated the Keep a Changelog way, as in "## [0.1.0] - 2026-11-20", which is
// the heading prepare-release.yml requires before it tags; the heading may
// carry nothing after the date, so no release heading can call itself GA,
// Stable or an Alpha Release, and neither file may claim a GA or stable
// release while the component is in development.
func changelogStabilityProblems(changelog, readme string) []string {
	changelog = docsNormalizeEOL(changelog)
	readme = docsNormalizeEOL(readme)
	var problems []string
	if !regexp.MustCompile(`(?m)^## \[Unreleased\]$`).MatchString(changelog) {
		problems = append(problems, "CHANGELOG.md missing Keep a Changelog ## [Unreleased] heading")
	}
	if !regexp.MustCompile(`(?m)^## \[0\.0\.1\] - 2026-11-03$`).MatchString(changelog) {
		problems = append(problems, "CHANGELOG.md must keep ## [0.0.1] - 2026-11-03 without Alpha Release suffix")
	}
	for i, line := range docsLines(changelog) {
		m := changelogVersionHeadingRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		version, suffix := m[1], m[2]
		date := changelogDatedSuffixRE.FindStringSubmatch(suffix)
		switch {
		case version == "Unreleased":
			if suffix != "" {
				problems = append(problems, fmt.Sprintf("CHANGELOG.md line %d: %q must read exactly \"## [Unreleased]\"", i+1, line))
			}
		case !changelogSemverRE.MatchString(version):
			problems = append(problems, fmt.Sprintf("CHANGELOG.md line %d: %q does not name a semantic version", i+1, line))
		case date == nil:
			problems = append(problems, fmt.Sprintf("CHANGELOG.md line %d: %q must read \"## [%s] - YYYY-MM-DD\" with nothing after the date; a release heading carries no stability label such as GA, Stable or Alpha Release", i+1, line, version))
		default:
			if _, err := time.Parse(time.DateOnly, date[1]); err != nil {
				problems = append(problems, fmt.Sprintf("CHANGELOG.md line %d: %q has an invalid date: %v", i+1, line, err))
			}
		}
	}
	files := []struct{ name, text string }{{"CHANGELOG.md", changelog}, {"README.md", readme}}
	for _, forbidden := range []string{
		"upstream GA",
		"Alpha Release",
		"alpha semantic release",
		"v0.0.1 alpha section",
	} {
		for _, f := range files {
			if strings.Contains(f.text, forbidden) {
				problems = append(problems, fmt.Sprintf("%s contains misleading pre-tag stability phrase %q", f.name, forbidden))
			}
		}
	}
	for _, claim := range []string{"GA release", "general availability", "generally available", "stable release"} {
		for _, f := range files {
			if strings.Contains(strings.ToLower(f.text), strings.ToLower(claim)) {
				problems = append(problems, fmt.Sprintf("%s claims %q, but the component is in development and no release is GA or stable", f.name, claim))
			}
		}
	}
	return problems
}

func readmeChangelogInputs(t *testing.T) (changelog, readme string) {
	t.Helper()
	return docsNormalizeEOL(testsupport.ReadRepoText(t, "CHANGELOG.md")),
		docsNormalizeEOL(testsupport.ReadRepoText(t, "README.md"))
}

func TestChangelogPreTagStabilityWording(t *testing.T) {
	changelog, readme := readmeChangelogInputs(t)
	for _, problem := range changelogStabilityProblems(changelog, readme) {
		t.Error(problem)
	}
	t.Run("CRLF line endings pass changelog checks", func(t *testing.T) {
		crlfReadme := strings.ReplaceAll(readme, "\n", "\r\n")
		crlfChangelog := strings.ReplaceAll(changelog, "\n", "\r\n")
		for _, problem := range changelogStabilityProblems(crlfChangelog, crlfReadme) {
			t.Errorf("changelogStabilityProblems with CRLF: %s", problem)
		}
	})
}

// TestChangelogStabilityRejectsMutations cuts release sections the way the
// v0.1.0 release preparation will: a dated section passes, and a heading or
// entry that claims a stability level fails.
func TestChangelogStabilityRejectsMutations(t *testing.T) {
	changelog, readme := readmeChangelogInputs(t)
	const unreleased = "## [Unreleased]\n"
	for _, tc := range []struct {
		name, insert string
		// wantSubs is the problem the section must produce; empty marks a
		// valid section, which must produce none.
		wantSubs string
	}{
		{name: "valid: dated 0.1.0 section", insert: "\n## [0.1.0] - 2026-11-20\n\n- Pre-donation library release; component stability remains `development`, not GA.\n"},
		{name: "undated 0.1.0 heading", insert: "\n## [0.1.0]\n", wantSubs: `must read "## [0.1.0] - YYYY-MM-DD"`},
		{name: "GA label on the heading", insert: "\n## [0.1.0] - 2026-11-20 (GA)\n", wantSubs: "carries no stability label"},
		{name: "Stable label on the heading", insert: "\n## [0.1.0] - 2026-11-20 - Stable\n", wantSubs: "carries no stability label"},
		{name: "invalid date", insert: "\n## [0.1.0] - 2026-13-01\n", wantSubs: "has an invalid date"},
		{name: "not a semantic version", insert: "\n## [v0.1]\n", wantSubs: "does not name a semantic version"},
		{name: "general availability entry", insert: "\n## [0.1.0] - 2026-11-20\n\n- General availability of the exporter.\n", wantSubs: `claims "general availability"`},
		{name: "stable release entry", insert: "\n## [1.0.0] - 2026-11-20\n\n- First stable release.\n", wantSubs: `claims "stable release"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(changelog, unreleased, unreleased+tc.insert, 1)
			if mutated == changelog {
				t.Fatal("the section was not inserted")
			}
			problems := changelogStabilityProblems(mutated, readme)
			if tc.wantSubs == "" {
				for _, p := range problems {
					t.Errorf("valid section rejected: %s", p)
				}
				return
			}
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

const (
	docsSchemaRationaleRelPath = "docs/schema-rationale.md"
	docsAgentFrameworksRelPath = "docs/agent-frameworks.md"
	deployReadMeRelPath        = "deploy/README.md"
)

func docsAndDeployAlignmentProblems(schemaRationale, agentFrameworks, deployREADME, exposureYAML, changelog string) []string {
	schemaRationale = docsNormalizeEOL(schemaRationale)
	agentFrameworks = docsNormalizeEOL(agentFrameworks)
	deployREADME = docsNormalizeEOL(deployREADME)
	exposureYAML = docsNormalizeEOL(exposureYAML)
	changelog = docsNormalizeEOL(changelog)

	var problems []string
	forbiddenTrajectoryTokens := []string{
		"WITH RECURSIVE",
		"visited_span_ids",
		"hop0..hop32",
		"hop0",
		"rooted_chains",
		"emitted_ancestors",
		"recursive self-join",
		"recursive CTE",
	}
	requiredTrajectoryTokens := []string{
		"v_gen_ai_agent_trajectory",
		"topo_raw",
		"array graph",
		"resolved_topology",
	}

	for _, doc := range []struct {
		path string
		body string
	}{
		{path: docsSchemaRationaleRelPath, body: schemaRationale},
		{path: docsAgentFrameworksRelPath, body: agentFrameworks},
	} {
		normalizedBody := strings.Join(strings.Fields(doc.body), " ")
		for _, stale := range forbiddenTrajectoryTokens {
			if strings.Contains(normalizedBody, stale) {
				problems = append(problems, doc.path+" still contains stale trajectory term "+stale)
			}
		}
		for _, want := range requiredTrajectoryTokens {
			if !strings.Contains(normalizedBody, want) {
				problems = append(problems, doc.path+" is missing single-scan array graph token "+want)
			}
		}
	}

	requiredDeployTokens := []string{
		"goMemLimit",
		"startupProbe",
		"GOMEMLIMIT",
		"checksum/config",
		"seccompProfile",
		"looker_studio_template_report_id",
		"looker_studio_template_project_id",
		"looker_studio_template_dataset_id",
		"looker_studio_create_url",
		"deletion_protection = false",
		"otel_alerts",
	}
	for _, want := range requiredDeployTokens {
		if !strings.Contains(deployREADME, want) {
			problems = append(problems, deployReadMeRelPath+" is missing required parameter "+want)
		}
	}

	var exposureTemplate struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
		Body        []any  `yaml:"body"`
	}
	if err := yaml.Unmarshal([]byte(exposureYAML), &exposureTemplate); err != nil {
		problems = append(problems, ".github/ISSUE_TEMPLATE/alpha_exposure_report.yml invalid YAML: "+err.Error())
	} else {
		if strings.TrimSpace(exposureTemplate.Name) == "" {
			problems = append(problems, ".github/ISSUE_TEMPLATE/alpha_exposure_report.yml missing non-empty name")
		}
		if strings.TrimSpace(exposureTemplate.Description) == "" {
			problems = append(problems, ".github/ISSUE_TEMPLATE/alpha_exposure_report.yml missing non-empty description")
		}
		if len(exposureTemplate.Body) == 0 {
			problems = append(problems, ".github/ISSUE_TEMPLATE/alpha_exposure_report.yml missing non-empty body")
		}
	}

	if !strings.Contains(changelog, "## [0.1.0] - 2026-11-09") {
		problems = append(problems, "CHANGELOG.md missing release heading ## [0.1.0] - 2026-11-09")
	}
	if !strings.Contains(changelog, "## [0.2.0] - 2026-12-01") {
		problems = append(problems, "CHANGELOG.md missing release heading ## [0.2.0] - 2026-12-01")
	}
	return problems
}

func TestDocsAndDeployReadmeStayAlignedWithCurrentArchitecture(t *testing.T) {
	readDoc := func(rel string) string {
		t.Helper()
		return docsNormalizeEOL(testsupport.ReadRepoText(t, rel))
	}

	problems := docsAndDeployAlignmentProblems(
		readDoc(docsSchemaRationaleRelPath),
		readDoc(docsAgentFrameworksRelPath),
		readDoc(deployReadMeRelPath),
		readDoc(".github/ISSUE_TEMPLATE/alpha_exposure_report.yml"),
		readDoc("CHANGELOG.md"),
	)
	for _, p := range problems {
		t.Error(p)
	}
}

func TestDocsAndDeployAlignmentRejectsMutations(t *testing.T) {
	readDoc := func(rel string) string {
		t.Helper()
		return docsNormalizeEOL(testsupport.ReadRepoText(t, rel))
	}

	baseSchema := readDoc(docsSchemaRationaleRelPath)
	baseFrameworks := readDoc(docsAgentFrameworksRelPath)
	baseDeploy := readDoc(deployReadMeRelPath)
	baseExposure := readDoc(".github/ISSUE_TEMPLATE/alpha_exposure_report.yml")
	baseChangelog := readDoc("CHANGELOG.md")

	cases := []struct {
		name      string
		schema    string
		frame     string
		deploy    string
		exposure  string
		changelog string
		wantSubs  string
	}{
		{
			name:      "clean_baseline",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: baseChangelog,
		},
		{
			name:      "stale_with_recursive_in_schema_rationale",
			schema:    baseSchema + "\nWITH RECURSIVE trajectory\n",
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "WITH RECURSIVE",
		},
		{
			name:      "stale_wrapped_with_recursive_in_schema_rationale",
			schema:    baseSchema + "\nWITH\nRECURSIVE trajectory\n",
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "WITH RECURSIVE",
		},
		{
			name:      "stale_hop0_hop32_in_schema_rationale",
			schema:    baseSchema + "\nhop0..hop32\n",
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "hop0..hop32",
		},
		{
			name:      "stale_visited_span_ids_in_agent_frameworks",
			schema:    baseSchema,
			frame:     baseFrameworks + "\nvisited_span_ids\n",
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "visited_span_ids",
		},
		{
			name:      "missing_topo_raw_in_agent_frameworks",
			schema:    baseSchema,
			frame:     strings.ReplaceAll(baseFrameworks, "topo_raw", "removed_cte"),
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "topo_raw",
		},
		{
			name:      "missing_goMemLimit_in_deploy_readme",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    strings.ReplaceAll(baseDeploy, "goMemLimit", "memoryLimit"),
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "goMemLimit",
		},
		{
			name:      "missing_startupProbe_in_deploy_readme",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    strings.ReplaceAll(baseDeploy, "startupProbe", "probe"),
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "startupProbe",
		},
		{
			name:      "missing_GOMEMLIMIT_in_deploy_readme",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    strings.ReplaceAll(baseDeploy, "GOMEMLIMIT", "MEM"),
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "GOMEMLIMIT",
		},
		{
			name:      "missing_looker_studio_template_dataset_id_in_deploy_readme",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    strings.ReplaceAll(baseDeploy, "looker_studio_template_dataset_id", "removed_var"),
			exposure:  baseExposure,
			changelog: baseChangelog,
			wantSubs:  "looker_studio_template_dataset_id",
		},
		{
			name:      "missing_v010_heading_in_changelog",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: strings.ReplaceAll(baseChangelog, "## [0.1.0] - 2026-11-09", "## [Unreleased]"),
			wantSubs:  "CHANGELOG.md missing release heading ## [0.1.0] - 2026-11-09",
		},
		{
			name:      "missing_v020_heading_in_changelog",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  baseExposure,
			changelog: strings.ReplaceAll(baseChangelog, "## [0.2.0] - 2026-12-01", "## [Unreleased]"),
			wantSubs:  "CHANGELOG.md missing release heading ## [0.2.0] - 2026-12-01",
		},
		{
			name:      "empty_description_in_alpha_exposure_template",
			schema:    baseSchema,
			frame:     baseFrameworks,
			deploy:    baseDeploy,
			exposure:  strings.Replace(baseExposure, `description: "Report pre-donation custom OCB/standalone usage or alpha-phase production exposure to track upstream beta-promotion evidence."`, `description: ""`, 1),
			changelog: baseChangelog,
			wantSubs:  "alpha_exposure_report.yml missing non-empty description",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := docsAndDeployAlignmentProblems(tc.schema, tc.frame, tc.deploy, tc.exposure, tc.changelog)
			if tc.wantSubs == "" {
				for _, p := range problems {
					t.Errorf("valid baseline rejected: %s", p)
				}
				return
			}
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

func TestMakefileMdatagenGuard(t *testing.T) {
	makefile := docsNormalizeEOL(testsupport.ReadRepoText(t, "Makefile"))
	guardIdx := strings.Index(makefile, `if ! test -f "$$stage/documentation.md"`)
	statusIdx := strings.Index(makefile, `cat "$$stage/internal/metadata/generated_status.go"`)
	cpIdx := strings.Index(makefile, `cp "$$stage/documentation.md" documentation.md`)
	if guardIdx < 0 || statusIdx < 0 || cpIdx < 0 || guardIdx >= statusIdx || guardIdx >= cpIdx {
		t.Errorf("Makefile mdatagen target must guard both generated_status.go and documentation.md writes with test -f \"$$stage/documentation.md\" before copying either file")
	}
}

func normalizeSQLClause(s string) string {
	fields := strings.Join(strings.Fields(s), " ")
	return strings.ReplaceAll(fields, " ,", ",")
}

// dedupTieOrderingProblems validates that both the "## Deduplication" and
// "## What is not settled" sections of docs/schema-rationale.md document the
// settled v1.0.0 and v1.1.0 *_dedup ORDER BY key contracts (while leaving full
// ties arbitrary) in exact parity with the ORDER BY clauses of
// schema.{Spans,Logs,Metrics}DedupViewQuery and
// schema.{Spans,Logs,Metrics}DedupViewQueryV1_1, and accurately describe
// wall-clock receive_time_unix_nano semantics.
func dedupTieOrderingProblems(schemaRationale string) []string {
	doc := docsNormalizeEOL(schemaRationale)
	normalizedDoc := strings.Join(strings.Fields(doc), " ")
	var problems []string

	if strings.Contains(normalizedDoc, "Today a tie has no deterministic winner") {
		problems = append(problems, "docs/schema-rationale.md still contains unsettled tie-ordering placeholder \"Today a tie has no deterministic winner\"")
	}

	var wantOrderSnippets []string
	for _, view := range []struct {
		name  string
		query string
	}{
		{name: "otel_spans_dedup", query: schema.SpansDedupViewQuery},
		{name: "otel_logs_dedup", query: schema.LogsDedupViewQuery},
		{name: "otel_metrics_dedup", query: schema.MetricsDedupViewQuery},
	} {
		start, end, ok := dedupOrderByKeysSpan(view.query)
		if !ok {
			problems = append(problems, fmt.Sprintf("internal/schema %s query missing ORDER BY clause", view.name))
			continue
		}
		wantOrderBy := normalizeSQLClause(view.query[start:end])
		wantOrderSnippets = append(wantOrderSnippets, fmt.Sprintf("`%s`: `ORDER BY %s`", view.name, wantOrderBy))
	}

	for _, view := range []struct {
		name  string
		query string
	}{
		{name: "otel_spans_dedup", query: schema.SpansDedupViewQueryV1_1},
		{name: "otel_logs_dedup", query: schema.LogsDedupViewQueryV1_1},
		{name: "otel_metrics_dedup", query: schema.MetricsDedupViewQueryV1_1},
	} {
		start, end, ok := dedupOrderByKeysSpan(view.query)
		if !ok {
			problems = append(problems, fmt.Sprintf("internal/schema %s v1.1.0 query missing ORDER BY clause", view.name))
			continue
		}
		wantOrderBy := normalizeSQLClause(view.query[start:end])
		wantOrderSnippets = append(wantOrderSnippets, fmt.Sprintf("`%s` (`v1.1.0`): `ORDER BY %s`", view.name, wantOrderBy))
	}

	checkBullet := func(label, bullet string, extraRequired []string) {
		norm := strings.Join(strings.Fields(bullet), " ")
		for _, wantSnippet := range wantOrderSnippets {
			if !strings.Contains(norm, wantSnippet) {
				problems = append(problems, fmt.Sprintf("docs/schema-rationale.md %s missing %s", label, wantSnippet))
			}
		}
		for _, want := range append([]string{
			"wall-clock `time.Now().UnixNano()`",
			"payload-divergent",
			"`COALESCE(is_truncated, FALSE) ASC`",
			"`v1.1.0`",
			"`v0.5.0`",
		}, extraRequired...) {
			if !strings.Contains(norm, want) {
				problems = append(problems, fmt.Sprintf("docs/schema-rationale.md %s missing %q", label, want))
			}
		}
		for _, forbidden := range []string{
			"increases monotonically",
			"increases strictly",
		} {
			if strings.Contains(strings.ToLower(norm), forbidden) {
				problems = append(problems, fmt.Sprintf("docs/schema-rationale.md %s makes inaccurate wall-clock monotonicity claim %q", label, forbidden))
			}
		}
	}

	if start, end, ok := markdownSectionBounds(doc, "## Deduplication\n"); !ok {
		problems = append(problems, "docs/schema-rationale.md missing \"## Deduplication\" section")
	} else {
		dedupSection := markdownUnfencedText(doc[start:end])
		dedupBullet := testsupport.FirstCapture(`(?s)(?:^|\n)(- Equal ordering keys can still tie\..*?)(?:\n- |\n### |\z)`, dedupSection)
		if dedupBullet == "" {
			problems = append(problems, "docs/schema-rationale.md \"## Deduplication\" section missing tie-ordering bullet")
		} else {
			checkBullet("## Deduplication tie-ordering bullet", dedupBullet, nil)
		}
	}

	if start, end, ok := markdownSectionBounds(doc, "## What is not settled\n"); !ok {
		problems = append(problems, "docs/schema-rationale.md missing \"## What is not settled\" section")
	} else {
		unsettledSection := markdownUnfencedText(doc[start:end])
		unsettledBullet := testsupport.FirstCapture("(?s)(?:^|\\n)(- \\*\\*Settled `\\*_dedup` `ORDER BY` keys\\.\\*\\*.*?)(?:\\n- \\*\\*|\\z)", unsettledSection)
		if unsettledBullet == "" {
			problems = append(problems, "docs/schema-rationale.md missing settled \"Settled `*_dedup` `ORDER BY` keys\" bullet")
		} else {
			checkBullet("## What is not settled tie-ordering bullet", unsettledBullet, []string{"Settled in `v1.0.0`"})
		}
	}

	return problems
}

func markdownSectionBounds(doc, heading string) (start, end int, ok bool) {
	headingLine := strings.TrimSuffix(docsNormalizeEOL(heading), "\n")
	var parser dfxBlockParser
	pos := 0
	for pos <= len(doc) {
		lineEnd := strings.IndexByte(doc[pos:], '\n')
		var line string
		var nextPos int
		if lineEnd < 0 {
			line = doc[pos:]
			nextPos = len(doc) + 1
		} else {
			line = doc[pos : pos+lineEnd]
			nextPos = pos + lineEnd + 1
		}
		line = strings.TrimSuffix(line, "\r")
		step := parser.step(line)
		if step.kind == dfxEventProse && step.containerDepth == 0 {
			if !ok && line == headingLine {
				start = min(nextPos, len(doc))
				ok = true
			} else if ok && strings.HasPrefix(line, "## ") {
				return start, pos, true
			}
		}
		pos = nextPos
	}
	if !ok {
		return 0, 0, false
	}
	return start, len(doc), true
}

func markdownUnfencedSpans(text string) [][2]int {
	var spans [][2]int
	var parser dfxBlockParser
	inFence := false
	spanStart := 0
	pos := 0
	for pos <= len(text) {
		lineEnd := strings.IndexByte(text[pos:], '\n')
		var rawLine string
		var nextPos int
		if lineEnd < 0 {
			rawLine = text[pos:]
			nextPos = len(text) + 1
		} else {
			rawLine = text[pos : pos+lineEnd]
			nextPos = pos + lineEnd + 1
		}
		line := strings.TrimSuffix(rawLine, "\r")
		step := parser.step(line)
		if step.closedFence && inFence {
			inFence = false
			spanStart = pos
		}
		switch step.kind {
		case dfxEventFenceOpen:
			if !inFence && spanStart >= 0 && pos > spanStart {
				spans = append(spans, [2]int{spanStart, pos})
			}
			inFence = true
			spanStart = -1
		case dfxEventFenceClose:
			inFence = false
			spanStart = min(nextPos, len(text))
		}
		pos = nextPos
	}
	if !inFence && spanStart >= 0 && spanStart < len(text) {
		spans = append(spans, [2]int{spanStart, len(text)})
	}
	return spans
}

func markdownUnfencedText(text string) string {
	spans := markdownUnfencedSpans(text)
	if len(spans) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range spans {
		b.WriteString(text[s[0]:s[1]])
	}
	return b.String()
}

func replaceInSection(doc, heading, old, repl string) string {
	if old == "" {
		return doc
	}
	start, end, ok := markdownSectionBounds(doc, heading)
	if !ok {
		return doc
	}
	section := doc[start:end]
	for _, span := range markdownUnfencedSpans(section) {
		if idx := strings.Index(section[span[0]:span[1]], old); idx >= 0 {
			abs := start + span[0] + idx
			return doc[:abs] + repl + doc[abs+len(old):]
		}
	}
	return doc
}

func TestReplaceInSectionBoundedToSection(t *testing.T) {
	doc := strings.Join([]string{
		"## Preceding",
		"shared_token",
		"",
		"## Target",
		"```markdown",
		"## Fake heading inside backtick fence",
		"fenced_only_token",
		"fenced_then_prose_token",
		"```",
		"~~~markdown",
		"## Fake heading inside tilde fence",
		"tilde_fenced_only_token",
		"~~~",
		"target_only_token",
		"fenced_then_prose_token",
		"",
		"## Following",
		"shared_token",
		"following_only_token",
		"",
	}, "\n")
	crlfDoc := strings.ReplaceAll(doc, "\n", "\r\n")
	subsectionDoc := strings.Join([]string{
		"## Target",
		"### Subheading",
		"target_only_token",
		"",
		"## Following",
		"target_only_token",
		"",
	}, "\n")
	eofDoc := strings.Join([]string{
		"## Preceding",
		"target_only_token",
		"",
		"## Target",
		"target_only_token",
	}, "\n")
	prefixHeadingDoc := strings.Join([]string{
		"## Target Extra",
		"target_only_token",
		"",
		"## Target",
		"target_only_token",
		"",
	}, "\n")

	for _, tc := range []struct {
		name    string
		input   string
		heading string
		old     string
		repl    string
		want    string
	}{
		{
			name:    "replaces_inside_target_section_past_fenced_headings",
			input:   doc,
			heading: "## Target\n",
			old:     "target_only_token",
			repl:    "updated_token",
			want:    strings.Replace(doc, "target_only_token", "updated_token", 1),
		},
		{
			name:    "ignores_token_only_inside_backtick_fence",
			input:   doc,
			heading: "## Target\n",
			old:     "fenced_only_token",
			repl:    "corrupted_token",
			want:    doc,
		},
		{
			name:    "ignores_token_only_inside_tilde_fence",
			input:   doc,
			heading: "## Target\n",
			old:     "tilde_fenced_only_token",
			repl:    "corrupted_token",
			want:    doc,
		},
		{
			name:    "skips_fenced_occurrence_and_replaces_prose_occurrence",
			input:   doc,
			heading: "## Target\n",
			old:     "fenced_then_prose_token",
			repl:    "updated_prose_token",
			want: strings.Join([]string{
				"## Preceding",
				"shared_token",
				"",
				"## Target",
				"```markdown",
				"## Fake heading inside backtick fence",
				"fenced_only_token",
				"fenced_then_prose_token",
				"```",
				"~~~markdown",
				"## Fake heading inside tilde fence",
				"tilde_fenced_only_token",
				"~~~",
				"target_only_token",
				"updated_prose_token",
				"",
				"## Following",
				"shared_token",
				"following_only_token",
				"",
			}, "\n"),
		},
		{
			name:    "does_not_spill_into_following_section",
			input:   doc,
			heading: "## Target\n",
			old:     "following_only_token",
			repl:    "corrupted_token",
			want:    doc,
		},
		{
			name:    "ignores_shared_token_outside_target",
			input:   doc,
			heading: "## Target\n",
			old:     "shared_token",
			repl:    "corrupted_token",
			want:    doc,
		},
		{
			name:    "missing_heading_leaves_doc_unchanged",
			input:   doc,
			heading: "## Missing\n",
			old:     "shared_token",
			repl:    "corrupted_token",
			want:    doc,
		},
		{
			name:    "crlf_replaces_inside_target_past_fenced_headings",
			input:   crlfDoc,
			heading: "## Target\n",
			old:     "target_only_token",
			repl:    "updated_token",
			want:    strings.Replace(crlfDoc, "target_only_token", "updated_token", 1),
		},
		{
			name:    "crlf_ignores_token_inside_fenced_block",
			input:   crlfDoc,
			heading: "## Target\n",
			old:     "fenced_only_token",
			repl:    "corrupted_token",
			want:    crlfDoc,
		},
		{
			name:    "crlf_does_not_spill_into_following_section",
			input:   crlfDoc,
			heading: "## Target\n",
			old:     "following_only_token",
			repl:    "corrupted_token",
			want:    crlfDoc,
		},
		{
			name:    "subsection_does_not_end_target_section",
			input:   subsectionDoc,
			heading: "## Target\n",
			old:     "target_only_token",
			repl:    "updated_token",
			want:    strings.Replace(subsectionDoc, "target_only_token", "updated_token", 1),
		},
		{
			name:    "eof_section_without_trailing_newline",
			input:   eofDoc,
			heading: "## Target\n",
			old:     "target_only_token",
			repl:    "updated_token",
			want: strings.Join([]string{
				"## Preceding",
				"target_only_token",
				"",
				"## Target",
				"updated_token",
			}, "\n"),
		},
		{
			name:    "prefix_heading_does_not_match_target_heading",
			input:   prefixHeadingDoc,
			heading: "## Target\n",
			old:     "target_only_token",
			repl:    "updated_token",
			want: strings.Join([]string{
				"## Target Extra",
				"target_only_token",
				"",
				"## Target",
				"updated_token",
				"",
			}, "\n"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := replaceInSection(tc.input, tc.heading, tc.old, tc.repl)
			if got != tc.want {
				t.Errorf("replaceInSection(%q, %q, %q) =\n%s\nwant\n%s", tc.heading, tc.old, tc.repl, got, tc.want)
			}
		})
	}

	t.Run("container_aware_quoted_and_list_indented_fences", func(t *testing.T) {
		containerDoc := strings.Join([]string{
			"## Target",
			"> Example:",
			">",
			"> ```yaml",
			"> ## Fake heading inside quoted fence",
			"> quoted_fenced_only",
			"> quoted_then_prose",
			"> ```",
			">",
			"> quoted_then_prose",
			"",
			"- List item:",
			"",
			"  ```sql",
			"  ## Fake heading inside list fence",
			"  list_fenced_only",
			"  list_then_prose",
			"  ```",
			"",
			"  1. Nested ordered item:",
			"     ~~~bash",
			"     nested_list_fenced_only",
			"     ~~~",
			"  list_then_prose",
			"",
			"> ```yaml",
			"> unclosed_quoted_fenced_only",
			"after_unclosed_quoted_prose",
			"",
			"## Following",
			"quoted_fenced_only",
			"",
		}, "\n")

		// Tokens solely inside quoted, list-indented, nested-list, or unclosed-quoted
		// fences must not be touched by replaceInSection.
		for _, tok := range []string{
			"quoted_fenced_only",
			"list_fenced_only",
			"nested_list_fenced_only",
			"unclosed_quoted_fenced_only",
		} {
			if got := replaceInSection(containerDoc, "## Target\n", tok, "corrupted"); got != containerDoc {
				t.Errorf("replaceInSection unexpectedly matched fenced token %q", tok)
			}
		}

		// Tokens appearing first inside a container fence and then in prose must
		// replace only the prose occurrence.
		for _, tok := range []string{"quoted_then_prose", "list_then_prose"} {
			got := replaceInSection(containerDoc, "## Target\n", tok, "UPDATED")
			wantIdx := strings.LastIndex(containerDoc, tok)
			want := containerDoc[:wantIdx] + "UPDATED" + containerDoc[wantIdx+len(tok):]
			if got != want {
				t.Errorf("replaceInSection(%q) did not skip container fence:\ngot:\n%s\nwant:\n%s", tok, got, want)
			}
		}

		// Leaving an unclosed blockquote fence resumes unfenced prose scanning.
		gotAfter := replaceInSection(containerDoc, "## Target\n", "after_unclosed_quoted_prose", "UPDATED")
		if gotAfter != strings.Replace(containerDoc, "after_unclosed_quoted_prose", "UPDATED", 1) {
			t.Errorf("replaceInSection failed to resume prose after unclosed quoted fence:\n%s", gotAfter)
		}

		// Verify docs/migration.md's real quoted YAML fences are excluded from
		// markdownUnfencedText while keeping surrounding quoted prose.
		migration := testsupport.ReadRepoText(t, "docs/migration.md")
		unfencedMigration := markdownUnfencedText(migration)
		if strings.Contains(unfencedMigration, "old_key: 4") || strings.Contains(unfencedMigration, "new_key: 4") {
			t.Errorf("markdownUnfencedText(docs/migration.md) leaked quoted YAML fence contents")
		}
		if !strings.Contains(unfencedMigration, "`write.old_key` was renamed to `write.new_key`") {
			t.Errorf("markdownUnfencedText(docs/migration.md) dropped quoted prose outside fence")
		}
	})

	t.Run("markdown_section_bounds_handles_list_indented_fence_with_heading", func(t *testing.T) {
		// Closed list-indented fence containing a `## ` heading before prose and
		// the real `## Following` section.
		closedListDoc := strings.Join([]string{
			"## Target",
			"- Example:",
			"",
			"  ```markdown",
			"  ## Fake heading inside list fence",
			"  list_fenced_only",
			"  ```",
			"target_after_list_fence",
			"",
			"## Following",
			"following_only_token",
			"",
		}, "\n")
		start, end, ok := markdownSectionBounds(closedListDoc, "## Target\n")
		if !ok {
			t.Fatal("markdownSectionBounds(closedListDoc) returned ok=false")
		}
		sec := closedListDoc[start:end]
		if !strings.Contains(sec, "target_after_list_fence") {
			t.Errorf("markdownSectionBounds(closedListDoc) truncated before target prose:\n%s", sec)
		}
		if strings.Contains(sec, "following_only_token") {
			t.Errorf("markdownSectionBounds(closedListDoc) spilled into ## Following:\n%s", sec)
		}

		// Unclosed list-indented fence containing a `## ` heading before the real
		// top-level `## Following` heading: leaving the list container must close
		// the list-indented fence so `## Following` ends `## Target`.
		unclosedListDoc := strings.Join([]string{
			"## Target",
			"- Example:",
			"  ```markdown",
			"  ## Fake heading inside unclosed list fence",
			"  list_fenced_only",
			"## Following",
			"following_only_token",
			"",
		}, "\n")
		uStart, uEnd, uOK := markdownSectionBounds(unclosedListDoc, "## Target\n")
		if !uOK {
			t.Fatal("markdownSectionBounds(unclosedListDoc) returned ok=false")
		}
		uSec := unclosedListDoc[uStart:uEnd]
		if strings.Contains(uSec, "following_only_token") {
			t.Errorf("markdownSectionBounds(unclosedListDoc) failed to close list-indented fence at ## Following:\n%s", uSec)
		}
		if got := replaceInSection(unclosedListDoc, "## Target\n", "following_only_token", "corrupted"); got != unclosedListDoc {
			t.Errorf("replaceInSection(unclosedListDoc) spilled past ## Following:\n%s", got)
		}
	})
}

func TestDocsSchemaRationaleDedupTieOrdering(t *testing.T) {
	doc := testsupport.ReadRepoText(t, docsSchemaRationaleRelPath)
	for _, p := range dedupTieOrderingProblems(doc) {
		t.Error(p)
	}
}

func TestDocsSchemaRationaleDedupTieOrderingRejectsMutations(t *testing.T) {
	base := docsNormalizeEOL(testsupport.ReadRepoText(t, docsSchemaRationaleRelPath))
	for _, tc := range []struct {
		name     string
		mutate   func(string) string
		wantSubs string
	}{
		{
			name:   "clean_baseline",
			mutate: func(s string) string { return s },
		},
		{
			name: "reintroduces_unsettled_placeholder",
			mutate: func(s string) string {
				return s + "\nToday a tie has no deterministic winner.\n"
			},
			wantSubs: "Today a tie has no deterministic winner",
		},
		{
			name: "reintroduces_wrapped_unsettled_placeholder",
			mutate: func(s string) string {
				return s + "\nToday a tie has no\n  deterministic winner.\n"
			},
			wantSubs: "Today a tie has no deterministic winner",
		},
		{
			name: "reverts_settled_order_by_keys_heading",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"- **Settled `*_dedup` `ORDER BY` keys.**",
					"- **Deterministic `*_dedup` full-tie ordering.**")
			},
			wantSubs: "missing settled \"Settled `*_dedup` `ORDER BY` keys\" bullet",
		},
		{
			name: "drifts_spans_order_by_in_dedup_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## Deduplication\n",
					"ORDER BY end_time_unix_nano DESC, receive_time_unix_nano DESC",
					"ORDER BY receive_time_unix_nano DESC")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_spans_dedup`: `ORDER BY end_time_unix_nano DESC, receive_time_unix_nano DESC`",
		},
		{
			name: "drifts_logs_order_by_in_dedup_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## Deduplication\n",
					"ORDER BY receive_time_unix_nano DESC, receive_time DESC",
					"ORDER BY receive_time_unix_nano DESC")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`",
		},
		{
			name: "drifts_metrics_order_by_in_dedup_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## Deduplication\n",
					"`otel_metrics_dedup`: `ORDER BY receive_time_unix_nano DESC`",
					"`otel_metrics_dedup`: `ORDER BY receive_time DESC`")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_metrics_dedup`: `ORDER BY receive_time_unix_nano DESC`",
		},
		{
			name: "drops_is_truncated_in_dedup_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## Deduplication\n",
					"COALESCE(is_truncated, FALSE) ASC",
					"is_truncated DESC")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing \"`COALESCE(is_truncated, FALSE) ASC`\"",
		},
		{
			name: "drifts_spans_order_by_in_unsettled_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"ORDER BY end_time_unix_nano DESC, receive_time_unix_nano DESC",
					"ORDER BY receive_time_unix_nano DESC")
			},
			wantSubs: "## What is not settled tie-ordering bullet missing `otel_spans_dedup`: `ORDER BY end_time_unix_nano DESC, receive_time_unix_nano DESC`",
		},
		{
			name: "drifts_logs_order_by_in_unsettled_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"ORDER BY receive_time_unix_nano DESC, receive_time DESC",
					"ORDER BY receive_time_unix_nano DESC")
			},
			wantSubs: "## What is not settled tie-ordering bullet missing `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`",
		},
		{
			name: "drifts_metrics_order_by_in_unsettled_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"`otel_metrics_dedup`: `ORDER BY receive_time_unix_nano DESC`",
					"`otel_metrics_dedup`: `ORDER BY receive_time DESC`")
			},
			wantSubs: "## What is not settled tie-ordering bullet missing `otel_metrics_dedup`: `ORDER BY receive_time_unix_nano DESC`",
		},
		{
			name: "drops_is_truncated_in_unsettled_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"COALESCE(is_truncated, FALSE) ASC",
					"is_truncated DESC")
			},
			wantSubs: "## What is not settled tie-ordering bullet missing \"`COALESCE(is_truncated, FALSE) ASC`\"",
		},
		{
			name: "drifts_v1_1_spans_order_by_in_dedup_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## Deduplication\n",
					"`otel_spans_dedup` (`v1.1.0`): `ORDER BY COALESCE(is_truncated, FALSE) ASC, end_time_unix_nano DESC, receive_time_unix_nano DESC`",
					"`otel_spans_dedup` (`v1.1.0`): `ORDER BY COALESCE(is_truncated, FALSE) ASC, receive_time_unix_nano DESC`")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_spans_dedup` (`v1.1.0`): `ORDER BY COALESCE(is_truncated, FALSE) ASC, end_time_unix_nano DESC, receive_time_unix_nano DESC`",
		},
		{
			name: "drifts_v1_1_logs_order_by_in_unsettled_section",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"`otel_logs_dedup` (`v1.1.0`): `ORDER BY COALESCE(is_truncated, FALSE) ASC, receive_time_unix_nano DESC, receive_time DESC`",
					"`otel_logs_dedup` (`v1.1.0`): `ORDER BY COALESCE(is_truncated, FALSE) ASC, receive_time_unix_nano DESC`")
			},
			wantSubs: "## What is not settled tie-ordering bullet missing `otel_logs_dedup` (`v1.1.0`): `ORDER BY COALESCE(is_truncated, FALSE) ASC, receive_time_unix_nano DESC, receive_time DESC`",
		},
		{
			name: "reintroduces_false_monotonicity_claim",
			mutate: func(s string) string {
				return replaceInSection(s, "## What is not settled\n",
					"ordinarily advances across backoff retries",
					"increases strictly across backoff retries")
			},
			wantSubs: "inaccurate wall-clock monotonicity claim \"increases strictly\"",
		},
		{
			name: "ignores_fenced_headings_and_fenced_bullets_in_dedup_checks",
			mutate: func(s string) string {
				withPrefixFence := "```markdown\n## Deduplication\n- Equal ordering keys can still tie.\n```\n\n" + s
				return replaceInSection(withPrefixFence, "## Deduplication\n",
					"The promise is deliberately narrow:",
					"```markdown\n## Fake Heading Inside Dedup\n- Equal ordering keys can still tie. broken\n```\n\nThe promise is deliberately narrow:")
			},
		},
		{
			name: "rejects_placeholder_reintroduced_inside_fence",
			mutate: func(s string) string {
				return s + "\n```markdown\nToday a tie has no deterministic winner.\n```\n"
			},
			wantSubs: "still contains unsettled tie-ordering placeholder",
		},
		{
			name: "rejects_order_by_contract_satisfied_only_inside_fence",
			mutate: func(s string) string {
				drifted := replaceInSection(s, "## Deduplication\n",
					"ORDER BY receive_time_unix_nano DESC, receive_time DESC",
					"ORDER BY receive_time_unix_nano DESC")
				return replaceInSection(drifted, "## Deduplication\n",
					"The promise is deliberately narrow:",
					"```markdown\n- Equal ordering keys can still tie.\n  `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`\n```\n\nThe promise is deliberately narrow:")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`",
		},
		{
			name: "rejects_order_by_contract_satisfied_only_inside_quoted_fence",
			mutate: func(s string) string {
				drifted := replaceInSection(s, "## Deduplication\n",
					"ORDER BY receive_time_unix_nano DESC, receive_time DESC",
					"ORDER BY receive_time_unix_nano DESC")
				return replaceInSection(drifted, "## Deduplication\n",
					"The promise is deliberately narrow:",
					"> ```markdown\n> - Equal ordering keys can still tie.\n>   `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`\n> ```\n\nThe promise is deliberately narrow:")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`",
		},
		{
			name: "rejects_order_by_contract_satisfied_only_inside_list_indented_fence",
			mutate: func(s string) string {
				drifted := replaceInSection(s, "## Deduplication\n",
					"ORDER BY receive_time_unix_nano DESC, receive_time DESC",
					"ORDER BY receive_time_unix_nano DESC")
				return replaceInSection(drifted, "## Deduplication\n",
					"The promise is deliberately narrow:",
					"- Example:\n\n  ```markdown\n  - Equal ordering keys can still tie.\n    `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`\n  ```\n\nThe promise is deliberately narrow:")
			},
			wantSubs: "## Deduplication tie-ordering bullet missing `otel_logs_dedup`: `ORDER BY receive_time_unix_nano DESC, receive_time DESC`",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(base)
			if tc.wantSubs != "" && mutated == base {
				t.Fatalf("mutation %s did not modify %s", tc.name, docsSchemaRationaleRelPath)
			}
			problems := dedupTieOrderingProblems(mutated)
			if tc.wantSubs == "" {
				for _, p := range problems {
					t.Errorf("valid baseline rejected: %s", p)
				}
				return
			}
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

func companionTVFDocsProblems(readme, configInventory, schemaRationale string) []string {
	readme = docsNormalizeEOL(readme)
	configInventory = docsNormalizeEOL(configInventory)
	schemaRationale = docsNormalizeEOL(schemaRationale)
	var problems []string

	findRow := func(doc, prefix string) string {
		for _, line := range docsLines(doc) {
			if strings.HasPrefix(line, prefix) {
				return line
			}
		}
		return ""
	}

	// Scope config-inventory check to the exact auto_create.companion_tvfs row
	// so sibling rows cannot mask missing permissions or prerequisite views.
	invRow := findRow(configInventory, "| `auto_create.companion_tvfs` |")
	if invRow == "" {
		problems = append(problems, "docs/config-inventory.md missing auto_create.companion_tvfs table row")
	} else {
		for _, tok := range []string{
			"`bigquery.jobs.create`",
			"`bigquery.routines.create`",
			"`bigquery.routines.update`",
			"`v_gen_ai_spans`",
			"`v_gen_ai_metrics`",
		} {
			if !strings.Contains(invRow, tok) {
				problems = append(problems, fmt.Sprintf("docs/config-inventory.md auto_create.companion_tvfs row missing %s", tok))
			}
		}
	}

	const tvfRationaleHeading = "## Partition pruning, `allow_unprunable_views`, and bounded-window TVFs\n"
	if start, end, ok := markdownSectionBounds(schemaRationale, tvfRationaleHeading); !ok {
		problems = append(problems, docsSchemaRationaleRelPath+" missing bounded-window TVFs section")
	} else {
		norm := strings.Join(strings.Fields(schemaRationale[start:end]), " ")
		for _, tok := range []string{
			"`auto_create.companion_tvfs: true`",
			"`bigquery.jobs.create`",
			"`bigquery.routines.create`",
			"`bigquery.routines.update`",
			"`v_gen_ai_spans`",
			"`v_gen_ai_metrics`",
		} {
			if !strings.Contains(norm, tok) {
				problems = append(problems, fmt.Sprintf("%s bounded-window TVFs section missing %s", docsSchemaRationaleRelPath, tok))
			}
		}
	}

	// Scope README checks to the Configuration table row and the ## IAM table row
	// so unrelated sections cannot mask missing config or IAM documentation.
	for _, sec := range []struct {
		heading   string
		rowPrefix string
		label     string
		tokens    []string
	}{
		{
			heading:   "## Configuration\n",
			rowPrefix: "| `auto_create.companion_tvfs`",
			label:     "README.md ## Configuration auto_create.companion_tvfs row",
			tokens: []string{
				"`bigquery.jobs.create`",
				"`bigquery.routines.create`",
				"`bigquery.routines.update`",
				"`v_gen_ai_spans`",
				"`v_gen_ai_metrics`",
			},
		},
		{
			heading:   "## IAM\n",
			rowPrefix: "| Auto-create companion TVFs (`auto_create.companion_tvfs`)",
			label:     "README.md ## IAM companion TVFs row",
			tokens: []string{
				"`bigquery.jobs.create`",
				"`bigquery.routines.create`",
				"`bigquery.routines.update`",
				"`v_gen_ai_spans`",
				"`v_gen_ai_metrics`",
			},
		},
	} {
		start, end, ok := markdownSectionBounds(readme, sec.heading)
		if !ok {
			problems = append(problems, sec.label+": section not found")
			continue
		}
		row := findRow(readme[start:end], sec.rowPrefix)
		if row == "" {
			problems = append(problems, sec.label+" not found")
			continue
		}
		for _, tok := range sec.tokens {
			if !strings.Contains(row, tok) {
				problems = append(problems, fmt.Sprintf("%s missing %s", sec.label, tok))
			}
		}
	}

	return problems
}

func TestDocsCompanionTVFAlignment(t *testing.T) {
	problems := companionTVFDocsProblems(
		testsupport.ReadRepoText(t, "README.md"),
		testsupport.ReadRepoText(t, "docs/config-inventory.md"),
		testsupport.ReadRepoText(t, docsSchemaRationaleRelPath),
	)
	for _, p := range problems {
		t.Error(p)
	}
}

func TestDocsCompanionTVFAlignmentRejectsMutations(t *testing.T) {
	baseReadme := docsNormalizeEOL(testsupport.ReadRepoText(t, "README.md"))
	baseInventory := docsNormalizeEOL(testsupport.ReadRepoText(t, "docs/config-inventory.md"))
	baseRationale := docsNormalizeEOL(testsupport.ReadRepoText(t, docsSchemaRationaleRelPath))

	cases := []struct {
		name      string
		readme    string
		inventory string
		rationale string
		wantSubs  string
	}{
		{
			name:      "clean_baseline",
			readme:    baseReadme,
			inventory: baseInventory,
			rationale: baseRationale,
		},
		{
			name:      "drops_routines_create_from_config_inventory",
			readme:    baseReadme,
			inventory: strings.ReplaceAll(baseInventory, "`bigquery.routines.create`", "`bigquery.jobs.create`"),
			rationale: baseRationale,
			wantSubs:  "docs/config-inventory.md auto_create.companion_tvfs row missing `bigquery.routines.create`",
		},
		{
			name:      "drops_companion_tvfs_from_readme_iam",
			readme:    replaceInSection(baseReadme, "## IAM\n", "`auto_create.companion_tvfs`", "`auto_create.search_indexes`"),
			inventory: baseInventory,
			rationale: baseRationale,
			wantSubs:  "README.md ## IAM companion TVFs row not found",
		},
		{
			name:      "drops_companion_tvfs_from_readme_config",
			readme:    replaceInSection(baseReadme, "## Configuration\n", "`bigquery.routines.update`", "`bigquery.jobs.create`"),
			inventory: baseInventory,
			rationale: baseRationale,
			wantSubs:  "README.md ## Configuration auto_create.companion_tvfs row missing `bigquery.routines.update`",
		},
		{
			name:      "drops_companion_tvfs_from_schema_rationale",
			readme:    baseReadme,
			inventory: baseInventory,
			rationale: strings.ReplaceAll(baseRationale, "`auto_create.companion_tvfs: true`", "`auto_create.companion_views`"),
			wantSubs:  "docs/schema-rationale.md bounded-window TVFs section missing `auto_create.companion_tvfs: true`",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := companionTVFDocsProblems(tc.readme, tc.inventory, tc.rationale)
			if tc.wantSubs == "" {
				for _, p := range problems {
					t.Errorf("valid baseline rejected: %s", p)
				}
				return
			}
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}
