// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const quickstartRelPath = "docs/quickstart.md"

var (
	markdownLinkRE            = regexp.MustCompile(`!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	htmlAnchorIDRE            = regexp.MustCompile(`<a\s+(?:id|name)="([^"]+)"`)
	tfVarDeclRE               = regexp.MustCompile(`(?m)^variable\s+"([A-Za-z0-9_]+)"\s*\{`)
	tfVarUsageRE              = regexp.MustCompile(`(?:^|[\s(` + "`" + `])-var(?:=|\s+)(?:"|')?([A-Za-z0-9_]+)=`)
	helmSetUsageRE            = regexp.MustCompile(`--set(?:\s+|=)([A-Za-z0-9_.-]+)=`)
	cliGoRunCmdRE             = regexp.MustCompile(`go\s+run\s+\./(cmd/bq-[a-z-]+)\b(.*)$`)
	cliFlagTokenRE            = regexp.MustCompile(`(?:^|[\s(` + "`" + `])--?([a-z][a-z0-9-]*)(?:=|\b)`)
	cdDeployTerraform         = regexp.MustCompile(`(?m)^\s*cd\s+deploy/terraform\b`)
	validateChecksArg         = regexp.MustCompile(`-checks=([a-z,-]+)`)
	fencedCodeHeaderRE        = regexp.MustCompile("^```([A-Za-z0-9_-]*)\\s*$")
	collectorImageRefRE       = regexp.MustCompile(`ghcr\.io/googlecloudplatform/bq-otel-collector(?::([^\s` + "`" + `"'()]+))?`)
	heredocStartRE            = regexp.MustCompile(`<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)(['"]?)`)
	jsonTraceIDVarRE          = regexp.MustCompile(`"traceId"\s*:\s*"(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	jsonSpanIDVarRE           = regexp.MustCompile(`"spanId"\s*:\s*"(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	bqTraceIDParamRE          = regexp.MustCompile(`--parameter(?:=|\s+)"?trace_id:(?:(?i:STRING))?:(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)"?`)
	bqSpanIDParamRE           = regexp.MustCompile(`--parameter(?:=|\s+)"?span_id:(?:(?i:STRING))?:(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)"?`)
	bucketPreexistRE          = regexp.MustCompile(`(?i)(must\s+(already\s+)?exist|already\s+exists?|pre-?exist(?:ing)?|existing\s+[^.\n]*bucket|create\s+(?:a|the)\s+[^.\n]*bucket\s+first)`)
	trackBAutoCreateRE        = regexp.MustCompile(`(?m)^    auto_create:\n(?:      [^\n]*\n)+`)
	otlpURLVarUsageRE         = regexp.MustCompile(`\$\{?OTLP_HTTP_URL\}?/`)
	otlpURLDefaultRE          = regexp.MustCompile(`(?m)^(?:export\s+)?OTLP_HTTP_URL="?\$\{OTLP_HTTP_URL:-http://localhost:4318\}"?\s*$`)
	guardedAuthArgsRE         = regexp.MustCompile(`\$\{AUTH_ARGS\[@\]\+"\$\{AUTH_ARGS\[@\]\}"\}`)
	unguardedAuthArgsRE       = regexp.MustCompile(`(?:^|\s)"\$\{AUTH_ARGS\[@\]\}"(?:\s|$)`)
	curlDataBinaryRE          = regexp.MustCompile(`(?:^|\s)--data-binary(?:\s+|=)@-(?:\s|$)`)
	sqlStartTimeColRE         = regexp.MustCompile(`\bstart_time\b`)
	sqlTimestampColRE         = regexp.MustCompile(`\btimestamp\b`)
	sqlTraceIDPredRE          = regexp.MustCompile(`\btrace_id\s*=\s*@trace_id\b`)
	sqlSpanIDPredRE           = regexp.MustCompile(`\bspan_id\s*=\s*@span_id\b`)
	bareTFCommandRE           = regexp.MustCompile(`(?m)^\s*terraform\s+(init|apply|state)\b`)
	inlineCodeSpanRE          = regexp.MustCompile("`([^`\\n]+)`")
	bareInlineTFCommandRE     = regexp.MustCompile(`(?:^|[\s;&|])terraform\s+(?:state\s+rm\b|(?:init|apply)\s+-[A-Za-z])`)
	shellVarAssignRE          = regexp.MustCompile(`([A-Z][A-Z0-9_]*)=([^;\n]+)`)
	shellVarTokenRE           = regexp.MustCompile(`\$\{?[A-Z][A-Z0-9_]*\}?`)
	gcloudRunProxyCmdRE       = regexp.MustCompile("gcloud run services proxy [^`\\n]+--port=4318")
	hexIDRE                   = regexp.MustCompile(`^[0-9a-f]+$`)
	gkeProjectAssignRE        = regexp.MustCompile(`(?m)^\s*(?:export\s+)?GKE_PROJECT=`)
	gkeProjectUnconditionalBQ = regexp.MustCompile(`(?m)^\s*(?:export\s+)?GKE_PROJECT=["']?\$\{?BQ_PROJECT\}?["']?(?:\s*#.*)?\s*$`)
	smokeLogURLRE             = regexp.MustCompile(`"\$\{?OTLP_HTTP_URL\}?/v1/logs"`)
	smokeLogDataBinaryRE      = regexp.MustCompile(`--data-binary @- ("\$\{?OTLP_HTTP_URL\}?/v1/logs")`)
	smokeLogHeredocRE         = regexp.MustCompile(`("\$\{?OTLP_HTTP_URL\}?/v1/logs")\s+<<EOF`)
	smokeLogQueryBlockRE      = regexp.MustCompile(`(?m)^(?:#[^\n]*\n)?bq query[^\n]*\\\n[^\n]*\$LOG_TRACE_ID[^\n]*\\\n[^\n]*otel_logs_dedup[^\n]*\n`)
	smokeOTLPDefaultLineRE    = regexp.MustCompile(`(?m)^(?:export\s+)?OTLP_HTTP_URL=[^\n]*\n`)
	gkeRoleArgRE              = regexp.MustCompile(`--role(?:=|\s+)roles/iam\.workloadIdentityUser`)
	gkeProjectPoolRE          = regexp.MustCompile(`\$\{?GKE_PROJECT\}?\.svc\.id\.goog`)
	gkeProjectAssignLineRE    = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?GKE_PROJECT=[^\n]*\n`)
	bqLogSpanIDParamRE        = regexp.MustCompile(`--parameter(?:=|\s+)"?span_id:(?:(?i:STRING))?:\$\{?LOG_SPAN_ID\}?"?`)
	composeForegroundLineRE   = regexp.MustCompile(`(?m)^  [^\n]*(?:foreground|second shell)[^\n]*\n`)
	bashOnlySyntaxRE          = regexp.MustCompile(`(?:\b[A-Za-z_][A-Za-z0-9_]*=\(|\$\{[A-Za-z_][A-Za-z0-9_]*\[@\]|\[\[\s|\bset\b[^\n]*pipefail)`)
	helmThreePipelinesRE      = regexp.MustCompile(`(?i)helm(?:[^.\n]|\.\S)*(?:traces(?:[^.\n]|\.\S)*logs(?:[^.\n]|\.\S)*metrics|all\s+three\s+(?:signal\s+)?(?:pipelines?|tables?))`)
	standaloneLogsOnlyScopeRE = regexp.MustCompile(`(?i)(?:(?:standalone|docker\s+compose|compose)(?:[^.\n]|\.\S)*logs-only|logs-only(?:[^.\n]|\.\S)*(?:standalone|docker\s+compose|compose))`)
	dockerComposeUpCmdRE      = regexp.MustCompile(`(?i)\bdocker(?:\s+compose|-compose)\b[^\n]*\bup\b`)
)

type quickstartInputs struct {
	repoRoot           string
	highVolExampleYAML string
	tfVariables        map[string]bool
	helmValues         map[string]any
	helmChart          map[string]any
	cliFlags           map[string]map[string]bool
	exporterKeys       map[string]bool
}

type fencedBlock struct {
	lang          string
	body          string
	precedingText string
}

type smokeCurlCmd struct {
	command       string
	body          string
	quotedHeredoc bool
}

func loadQuickstartInputs(t *testing.T) quickstartInputs {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)

	tfFiles, err := filepath.Glob(filepath.Join(repoRoot, "deploy", "terraform", "*.tf"))
	if err != nil {
		t.Fatalf("globbing deploy/terraform/*.tf: %v", err)
	}
	if len(tfFiles) == 0 {
		t.Fatal("no Terraform .tf files found under deploy/terraform")
	}
	tfVars := map[string]bool{}
	for _, tfPath := range tfFiles {
		raw, rerr := os.ReadFile(tfPath)
		if rerr != nil {
			t.Fatalf("reading %s: %v", tfPath, rerr)
		}
		for _, m := range tfVarDeclRE.FindAllStringSubmatch(docsNormalizeEOL(string(raw)), -1) {
			tfVars[m[1]] = true
		}
	}
	if len(tfVars) == 0 {
		t.Fatal("no Terraform variables parsed from deploy/terraform/*.tf")
	}

	helmRaw := docsNormalizeEOL(testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/values.yaml"))
	helmValues := testsupport.ParseYAMLMap(t, "deploy/helm/bigquery-otel-collector/values.yaml", helmRaw)

	chartRaw := docsNormalizeEOL(testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/Chart.yaml"))
	helmChart := testsupport.ParseYAMLMap(t, "deploy/helm/bigquery-otel-collector/Chart.yaml", chartRaw)

	cliDirs := []string{
		"cmd/bq-otel-validate",
		"cmd/bq-otel-testbench",
		"cmd/bq-quarantine-replay",
	}
	cliFlags := make(map[string]map[string]bool, len(cliDirs))
	for _, dir := range cliDirs {
		flags := extractFlags(t, dir)
		if len(flags) == 0 {
			t.Fatalf("no flags extracted from %s/main.go", dir)
		}
		set := make(map[string]bool, len(flags))
		for _, f := range flags {
			set[f] = true
		}
		cliFlags[dir] = set
	}

	return quickstartInputs{
		repoRoot:           repoRoot,
		highVolExampleYAML: docsNormalizeEOL(testsupport.ReadRepoText(t, "example/otel-collector-high-volume-logs.yaml")),
		tfVariables:        tfVars,
		helmValues:         helmValues,
		helmChart:          helmChart,
		cliFlags:           cliFlags,
		exporterKeys:       exporterKeySet(),
	}
}

func expectedHelmImageTag(values, chart map[string]any) (string, error) {
	if imageMap, ok := values["image"].(map[string]any); ok {
		if tag, ok := imageMap["tag"].(string); ok && strings.TrimSpace(tag) != "" {
			return strings.TrimSpace(tag), nil
		}
	}
	if appVersion, ok := chart["appVersion"].(string); ok && strings.TrimSpace(appVersion) != "" {
		return strings.TrimSpace(appVersion), nil
	}
	return "", errors.New("Helm values.yaml image.tag and Chart.yaml appVersion are both empty")
}

// stripBlockquotePrefix strips leading Markdown blockquote markers (`>` with
// optional surrounding whitespace) and returns the number of blockquote levels
// removed along with the remaining content.
func stripBlockquotePrefix(line string) (int, string) {
	depth := 0
	s := strings.TrimLeft(line, " \t")
	for strings.HasPrefix(s, ">") {
		depth++
		s = strings.TrimPrefix(s, ">")
		s = strings.TrimPrefix(s, " ")
		s = strings.TrimLeft(s, " \t")
	}
	return depth, s
}

func extractFencedBlocks(doc string) []fencedBlock {
	var blocks []fencedBlock
	var buf strings.Builder
	var proseBuf strings.Builder
	inFence := false
	fenceBQDepth := 0
	prevWasBlank := false
	lang := ""
	for _, line := range docsLines(doc) {
		bqDepth, stripped := stripBlockquotePrefix(line)
		trimmed := strings.TrimSpace(stripped)
		if inFence && bqDepth < fenceBQDepth {
			inFence = false
			blocks = append(blocks, fencedBlock{
				lang:          lang,
				body:          buf.String(),
				precedingText: proseBuf.String(),
			})
			lang = ""
			fenceBQDepth = 0
			proseBuf.Reset()
			prevWasBlank = false
		}
		if !inFence {
			if m := fencedCodeHeaderRE.FindStringSubmatch(trimmed); m != nil {
				inFence = true
				fenceBQDepth = bqDepth
				lang = strings.ToLower(m[1])
				buf.Reset()
				continue
			}
			if trimmed == "" {
				prevWasBlank = true
				continue
			}
			if strings.HasPrefix(trimmed, "---") {
				proseBuf.Reset()
				prevWasBlank = false
				continue
			}
			if prevWasBlank {
				proseBuf.Reset()
				prevWasBlank = false
			}
			proseBuf.WriteString(line)
			proseBuf.WriteByte('\n')
			continue
		}
		if trimmed == "```" && bqDepth == fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
			blocks = append(blocks, fencedBlock{
				lang:          lang,
				body:          buf.String(),
				precedingText: proseBuf.String(),
			})
			lang = ""
			proseBuf.Reset()
			prevWasBlank = false
			continue
		}
		if fenceBQDepth > 0 {
			buf.WriteString(stripped)
		} else {
			buf.WriteString(line)
		}
		buf.WriteByte('\n')
	}
	return blocks
}

func stripFencedBlocks(doc string) string {
	var out strings.Builder
	inFence := false
	fenceBQDepth := 0
	for _, line := range docsLines(doc) {
		bqDepth, stripped := stripBlockquotePrefix(line)
		trimmed := strings.TrimSpace(stripped)
		if inFence && bqDepth < fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
		}
		if !inFence {
			if fencedCodeHeaderRE.MatchString(trimmed) {
				inFence = true
				fenceBQDepth = bqDepth
				continue
			}
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}
		if trimmed == "```" && bqDepth == fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
		}
	}
	return out.String()
}

// githubHeadingSlug computes the GitHub-flavored Markdown heading anchor for a
// heading's text, matching how GitHub renders links like #v0alpha2--v100.
func githubHeadingSlug(text string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	var b strings.Builder
	for _, r := range lower {
		switch {
		case unicode.IsLetter(r) || unicode.IsNumber(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

func collectMarkdownAnchors(doc string) map[string]bool {
	anchors := map[string]bool{}
	seenCounts := map[string]int{}
	inFence := false
	fenceBQDepth := 0
	for _, line := range docsLines(doc) {
		bqDepth, stripped := stripBlockquotePrefix(line)
		trimmed := strings.TrimSpace(stripped)
		if inFence && bqDepth < fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
		}
		if !inFence && fencedCodeHeaderRE.MatchString(trimmed) {
			inFence = true
			fenceBQDepth = bqDepth
			continue
		}
		if inFence {
			if trimmed == "```" && bqDepth == fenceBQDepth {
				inFence = false
				fenceBQDepth = 0
			}
			continue
		}
		for _, m := range htmlAnchorIDRE.FindAllStringSubmatch(line, -1) {
			anchors[m[1]] = true
		}
		lineTrimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(lineTrimmed, "#") {
			continue
		}
		heading := strings.TrimLeft(lineTrimmed, "#")
		if heading == lineTrimmed || !strings.HasPrefix(heading, " ") {
			continue
		}
		heading = strings.TrimSpace(strings.TrimRight(heading, "#"))
		base := githubHeadingSlug(heading)
		if base == "" {
			continue
		}
		n := seenCounts[base]
		seenCounts[base] = n + 1
		if n == 0 {
			anchors[base] = true
		} else {
			anchors[fmt.Sprintf("%s-%d", base, n)] = true
		}
	}
	return anchors
}

func helmValuePathExists(values map[string]any, dotted string) bool {
	cur := any(values)
	for part := range strings.SplitSeq(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		next, exists := m[part]
		if !exists {
			return false
		}
		cur = next
	}
	return true
}

func decodeQuickstartBigQuerySection(section map[string]any) (*bigqueryexporter.Config, error) {
	cfg := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	if err := confmap.NewFromStringMap(section).Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("decoding bigquery config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating bigquery config: %w", err)
	}
	if err := confmap.Validate(cfg); err != nil {
		return nil, fmt.Errorf("validating collector config: %w", err)
	}
	return cfg, nil
}

// parseSmokeCommands splits a bash smoke block into its curl commands (with
// heredoc bodies) and logical backslash-joined bq query commands.
func parseSmokeCommands(body string) (curls []smokeCurlCmd, bqQueries []string) {
	lines := docsLines(body)
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		cmd := trimmed
		for strings.HasSuffix(cmd, `\`) && i+1 < len(lines) {
			cmd = strings.TrimSpace(strings.TrimSuffix(cmd, `\`)) + " " + strings.TrimSpace(lines[i+1])
			i++
		}
		var heredoc strings.Builder
		quotedHeredoc := false
		if hm := heredocStartRE.FindStringSubmatch(cmd); hm != nil {
			quotedHeredoc = hm[1] != "" || hm[3] != ""
			delim := hm[2]
			for i+1 < len(lines) {
				i++
				if strings.TrimSpace(lines[i]) == delim {
					break
				}
				heredoc.WriteString(lines[i])
				heredoc.WriteByte('\n')
			}
		}
		switch {
		case strings.HasPrefix(cmd, "curl "):
			curls = append(curls, smokeCurlCmd{command: cmd, body: heredoc.String(), quotedHeredoc: quotedHeredoc})
		case strings.HasPrefix(cmd, "bq query "):
			bqQueries = append(bqQueries, cmd)
		}
	}
	return curls, bqQueries
}

func normalizeShellVarRef(tok string) string {
	if strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}") {
		return "$" + tok[2:len(tok)-1]
	}
	return tok
}

func validateSmokeSection(block fencedBlock) []string {
	var problems []string
	if block.lang != "bash" && bashOnlySyntaxRE.MatchString(block.body) {
		problems = append(problems, fmt.Sprintf("smoke block uses Bash-only syntax and must be fenced as bash, not %q", block.lang))
	}
	if !otlpURLDefaultRE.MatchString(block.body) {
		problems = append(problems, `smoke block must define default OTLP_HTTP_URL="${OTLP_HTTP_URL:-http://localhost:4318}"`)
	}

	// Track top-level shell variable assignments so we can verify trace IDs are
	// independently generated (not aliased to each other).
	varAssigns := map[string]string{}
	for _, line := range docsLines(block.body) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, m := range shellVarAssignRE.FindAllStringSubmatch(trimmed, -1) {
			varAssigns[m[1]] = strings.TrimSpace(m[2])
		}
	}

	curls, bqQueries := parseSmokeCommands(block.body)

	var traceCurl, logCurl *smokeCurlCmd
	for i := range curls {
		c := &curls[i]
		if !otlpURLVarUsageRE.MatchString(c.command) {
			problems = append(problems, fmt.Sprintf("smoke curl command %d must target $OTLP_HTTP_URL rather than a hardcoded endpoint: %s", i+1, c.command))
		}
		if !curlDataBinaryRE.MatchString(c.command) {
			problems = append(problems, fmt.Sprintf("smoke curl command %d must pass --data-binary @- so curl POSTs the heredoc payload: %s", i+1, c.command))
		}
		if unguardedAuthArgsRE.MatchString(c.command) {
			problems = append(problems, fmt.Sprintf("smoke curl command %d uses unguarded \"${AUTH_ARGS[@]}\" which fails under set -u on older Bash; use ${AUTH_ARGS[@]+\"${AUTH_ARGS[@]}\"}", i+1))
		} else if !guardedAuthArgsRE.MatchString(c.command) && !strings.Contains(c.command, "Authorization: Bearer") {
			problems = append(problems, fmt.Sprintf("smoke curl command %d must pass double-quoted guarded ${AUTH_ARGS[@]+\"${AUTH_ARGS[@]}\"} or Authorization header: %s", i+1, c.command))
		}
		if c.quotedHeredoc {
			problems = append(problems, fmt.Sprintf("smoke curl command %d uses a quoted heredoc delimiter, which disables $SPAN_TRACE_ID/$LOG_TRACE_ID/$NOW expansion", i+1))
		}
		if strings.TrimSpace(c.body) != "" {
			substituted := shellVarTokenRE.ReplaceAllString(c.body, "0123456789abcdef")
			var js map[string]any
			if err := json.Unmarshal([]byte(substituted), &js); err != nil {
				problems = append(problems, fmt.Sprintf("smoke curl command %d heredoc body is not valid JSON: %v", i+1, err))
			}
		}
		if strings.Contains(c.command, "/v1/traces") {
			traceCurl = c
		}
		if strings.Contains(c.command, "/v1/logs") {
			logCurl = c
		}
	}
	if traceCurl == nil {
		problems = append(problems, "smoke block missing curl POST to $OTLP_HTTP_URL/v1/traces")
	}
	if logCurl == nil {
		problems = append(problems, "smoke block missing curl POST to $OTLP_HTTP_URL/v1/logs")
	}

	var tracePostVar, logPostVar string
	var spanPostSpanVar, logPostSpanVar string
	if traceCurl != nil {
		if m := jsonTraceIDVarRE.FindStringSubmatch(traceCurl.body); m != nil {
			tracePostVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/traces payload missing shell variable for traceId")
		}
		if m := jsonSpanIDVarRE.FindStringSubmatch(traceCurl.body); m != nil {
			spanPostSpanVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/traces payload missing shell variable for spanId")
		}
	}
	if logCurl != nil {
		if m := jsonTraceIDVarRE.FindStringSubmatch(logCurl.body); m != nil {
			logPostVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/logs payload missing shell variable for traceId")
		}
		if m := jsonSpanIDVarRE.FindStringSubmatch(logCurl.body); m != nil {
			logPostSpanVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/logs payload missing shell variable for spanId")
		}
	}
	checkDistinctGenerated := func(kind, spanVar, logVar string) {
		if spanVar == "" || logVar == "" {
			return
		}
		if spanVar == logVar {
			problems = append(problems, fmt.Sprintf("smoke /v1/traces and /v1/logs payloads reuse the same %s variable %s; use distinct IDs so Track A cannot mask a broken log query", kind, spanVar))
			return
		}
		spanVarName := strings.TrimPrefix(spanVar, "$")
		logVarName := strings.TrimPrefix(logVar, "$")
		spanExpr := varAssigns[spanVarName]
		logExpr := varAssigns[logVarName]
		if !strings.Contains(spanExpr, "openssl rand") || !strings.Contains(logExpr, "openssl rand") ||
			strings.Contains(spanExpr, logVarName) || strings.Contains(logExpr, spanVarName) {
			problems = append(problems, fmt.Sprintf("smoke %s and %s must each be independently generated (got %s=%q, %s=%q)", spanVarName, logVarName, spanVarName, spanExpr, logVarName, logExpr))
		}
	}
	checkDistinctGenerated("traceId", tracePostVar, logPostVar)
	checkDistinctGenerated("spanId", spanPostSpanVar, logPostSpanVar)

	var spanQueryCount, logQueryCount int
	var spanQueryTraceVar, logQueryTraceVar string
	var spanQuerySpanVar, logQuerySpanVar string
	for _, q := range bqQueries {
		hasSpans := strings.Contains(q, "otel_spans_dedup")
		hasLogs := strings.Contains(q, "otel_logs_dedup")
		if hasSpans {
			spanQueryCount++
			if !sqlStartTimeColRE.MatchString(q) || !strings.Contains(q, "CURRENT_TIMESTAMP()") {
				problems = append(problems, "smoke otel_spans_dedup query must include a start_time partition filter window around CURRENT_TIMESTAMP()")
			}
			if !sqlTraceIDPredRE.MatchString(q) || !sqlSpanIDPredRE.MatchString(q) {
				problems = append(problems, "smoke otel_spans_dedup SQL must filter on trace_id=@trace_id and span_id=@span_id")
			}
			if m := bqTraceIDParamRE.FindStringSubmatch(q); m != nil {
				spanQueryTraceVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_spans_dedup bq query must pass a default or STRING --parameter for trace_id")
			}
			if m := bqSpanIDParamRE.FindStringSubmatch(q); m != nil {
				spanQuerySpanVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_spans_dedup bq query must pass a default or STRING --parameter for span_id")
			}
		}
		if hasLogs {
			logQueryCount++
			if !sqlTimestampColRE.MatchString(q) || !strings.Contains(q, "CURRENT_TIMESTAMP()") {
				problems = append(problems, "smoke otel_logs_dedup query must include a timestamp partition filter window around CURRENT_TIMESTAMP()")
			}
			if !sqlTraceIDPredRE.MatchString(q) || !sqlSpanIDPredRE.MatchString(q) {
				problems = append(problems, "smoke otel_logs_dedup SQL must filter on trace_id=@trace_id and span_id=@span_id")
			}
			if m := bqTraceIDParamRE.FindStringSubmatch(q); m != nil {
				logQueryTraceVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_logs_dedup bq query must pass a default or STRING --parameter for trace_id")
			}
			if m := bqSpanIDParamRE.FindStringSubmatch(q); m != nil {
				logQuerySpanVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_logs_dedup bq query must pass a default or STRING --parameter for span_id")
			}
		}
	}
	if spanQueryCount != 1 {
		problems = append(problems, fmt.Sprintf("smoke block has %d bq query commands targeting otel_spans_dedup, want 1", spanQueryCount))
	}
	if logQueryCount != 1 {
		problems = append(problems, fmt.Sprintf("smoke block has %d bq query commands targeting otel_logs_dedup, want 1", logQueryCount))
	}
	if spanQueryTraceVar != "" && logQueryTraceVar != "" && spanQueryTraceVar == logQueryTraceVar {
		problems = append(problems, fmt.Sprintf("smoke span and log bq queries reuse the same trace_id parameter %s", spanQueryTraceVar))
	}
	if spanQuerySpanVar != "" && logQuerySpanVar != "" && spanQuerySpanVar == logQuerySpanVar {
		problems = append(problems, fmt.Sprintf("smoke span and log bq queries reuse the same span_id parameter %s", spanQuerySpanVar))
	}
	if tracePostVar != "" && spanQueryTraceVar != "" && tracePostVar != spanQueryTraceVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/traces uses %s but otel_spans_dedup queries %s", tracePostVar, spanQueryTraceVar))
	}
	if spanPostSpanVar != "" && spanQuerySpanVar != "" && spanPostSpanVar != spanQuerySpanVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/traces uses %s but otel_spans_dedup queries span_id %s", spanPostSpanVar, spanQuerySpanVar))
	}
	if logPostVar != "" && logQueryTraceVar != "" && logPostVar != logQueryTraceVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/logs uses %s but otel_logs_dedup queries %s", logPostVar, logQueryTraceVar))
	}
	if logPostSpanVar != "" && logQuerySpanVar != "" && logPostSpanVar != logQuerySpanVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/logs uses %s but otel_logs_dedup queries span_id %s", logPostSpanVar, logQuerySpanVar))
	}

	if !strings.Contains(block.precedingText, "kubectl port-forward") {
		problems = append(problems, "smoke section missing kubectl port-forward guidance for Helm/GKE")
	}
	if !gcloudRunProxyCmdRE.MatchString(block.precedingText) {
		problems = append(problems, "smoke section missing gcloud run services proxy --port=4318 command for Cloud Run")
	}
	if !strings.Contains(block.precedingText, "run.services.get") && !strings.Contains(block.precedingText, "roles/run.viewer") {
		problems = append(problems, "smoke section must note Cloud Run proxy requires run.services.get (e.g. roles/run.viewer)")
	}
	if !strings.Contains(block.precedingText, "gcloud auth print-identity-token") || (!strings.Contains(block.precedingText, "roles/run.invoker") && !strings.Contains(block.precedingText, "run.routes.invoke")) {
		problems = append(problems, "smoke section missing Cloud Run caller ID token and invoker permission guidance")
	}
	if !strings.Contains(block.precedingText, "Track B") || !strings.Contains(block.precedingText, "logs-only") {
		problems = append(problems, "smoke section missing Track B logs-only skip guidance")
	} else if !standaloneLogsOnlyScopeRE.MatchString(block.precedingText) {
		problems = append(problems, "smoke section must scope Track B logs-only skip guidance to the standalone/Docker Compose config rather than Helm")
	}

	return problems
}

// findBulletContaining finds a Markdown list item starting with "- " whose full
// text (including indented continuation lines and nested blocks) contains needle.
func findBulletContaining(doc, needle string) string {
	lines := docsLines(doc)
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "- ") {
			continue
		}
		var buf strings.Builder
		buf.WriteString(lines[i])
		inFence := false
		for j := i + 1; j < len(lines); j++ {
			line := lines[j]
			trimmed := strings.TrimSpace(line)
			if inFence {
				buf.WriteByte('\n')
				buf.WriteString(line)
				if trimmed == "```" {
					inFence = false
				}
				continue
			}
			if trimmed == "" {
				// Keep blank line only if followed by indented continuation content.
				if j+1 < len(lines) && (strings.HasPrefix(lines[j+1], "  ") || strings.HasPrefix(lines[j+1], "\t")) {
					buf.WriteByte('\n')
					continue
				}
				break
			}
			if !strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "\t") {
				break
			}
			if fencedCodeHeaderRE.MatchString(trimmed) {
				inFence = true
			}
			buf.WriteByte('\n')
			buf.WriteString(line)
		}
		item := buf.String()
		if strings.Contains(item, needle) {
			return item
		}
	}
	return ""
}

// isInsideCode reports whether byte offset pos in doc lies inside a Markdown
// fenced code block (including fenced blocks inside blockquotes) or an
// inline-code backtick span on its line (e.g. both `ghcr.io/...:0.2.0.` and
// `docker pull ghcr.io/...:0.2.0.`).
func isInsideCode(doc string, pos int) bool {
	// Check whether pos is inside a fenced code block.
	inFence := false
	fenceBQDepth := 0
	lineStart := 0
	for i := 0; i < pos; i++ {
		if doc[i] == '\n' {
			bqDepth, stripped := stripBlockquotePrefix(doc[lineStart:i])
			line := strings.TrimSpace(stripped)
			if inFence && bqDepth < fenceBQDepth {
				inFence = false
				fenceBQDepth = 0
			}
			if !inFence && fencedCodeHeaderRE.MatchString(line) {
				inFence = true
				fenceBQDepth = bqDepth
			} else if inFence && line == "```" && bqDepth == fenceBQDepth {
				inFence = false
				fenceBQDepth = 0
			}
			lineStart = i + 1
		}
	}
	if inFence {
		curBQDepth, _ := stripBlockquotePrefix(doc[lineStart:pos])
		if curBQDepth >= fenceBQDepth {
			return true
		}
	}
	// Check inline-code backtick span parity on the current line.
	openTicks := 0
	for i := lineStart; i < pos; {
		if doc[i] != '`' {
			i++
			continue
		}
		j := i
		for j < pos && doc[j] == '`' {
			j++
		}
		runLen := j - i
		if openTicks == 0 {
			openTicks = runLen
		} else if runLen == openTicks {
			openTicks = 0
		}
		i = j
	}
	return openTicks > 0
}

func quickstartProblems(doc string, in quickstartInputs) []string {
	doc = docsNormalizeEOL(doc)
	var problems []string

	// 1. Relative markdown links and #anchors must resolve cleanly.
	prose := stripFencedBlocks(doc)
	anchorCache := map[string]map[string]bool{}
	linkCount := 0
	for _, m := range markdownLinkRE.FindAllStringSubmatch(prose, -1) {
		target := m[1]
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		linkCount++
		pathPart, anchor, hasAnchor := strings.Cut(target, "#")
		var resolved string
		if pathPart == "" {
			resolved = filepath.Join(in.repoRoot, filepath.FromSlash(quickstartRelPath))
		} else {
			resolved = filepath.Join(in.repoRoot, "docs", filepath.FromSlash(pathPart))
		}
		info, err := os.Stat(resolved)
		if err != nil {
			problems = append(problems, fmt.Sprintf("broken relative link %q: %v", target, err))
			continue
		}
		if hasAnchor {
			if info.IsDir() {
				problems = append(problems, fmt.Sprintf("link %q has anchor #%s on a directory", target, anchor))
				continue
			}
			anchors, ok := anchorCache[resolved]
			if !ok {
				raw, rerr := os.ReadFile(resolved)
				if rerr != nil {
					problems = append(problems, fmt.Sprintf("reading link target %q: %v", target, rerr))
					continue
				}
				anchors = collectMarkdownAnchors(string(raw))
				anchorCache[resolved] = anchors
			}
			if !anchors[anchor] {
				problems = append(problems, fmt.Sprintf("broken anchor %q in link %q", "#"+anchor, target))
			}
		}
	}
	if linkCount == 0 {
		problems = append(problems, "docs/quickstart.md contains no relative markdown links to verify")
	}

	// 2. Every container image tag occurrence in docs/quickstart.md (including NOTE
	//    callouts) must match Helm values.yaml image.tag (falling back to Chart.yaml
	//    appVersion when image.tag is empty). Trailing sentence punctuation is stripped
	//    only outside inline-code backticks so `:0.2.0.` inside backticks fails.
	wantTag, err := expectedHelmImageTag(in.helmValues, in.helmChart)
	if err != nil {
		problems = append(problems, err.Error())
	} else {
		imageMatches := collectorImageRefRE.FindAllStringSubmatchIndex(doc, -1)
		if len(imageMatches) < 2 {
			problems = append(problems, fmt.Sprintf("docs/quickstart.md references ghcr.io/googlecloudplatform/bq-otel-collector %d times, want >= 2", len(imageMatches)))
		}
		for i, loc := range imageMatches {
			gotTag := ""
			if loc[2] >= 0 && loc[3] >= 0 {
				gotTag = doc[loc[2]:loc[3]]
			}
			if !isInsideCode(doc, loc[0]) {
				gotTag = strings.TrimRight(gotTag, ".,;:")
			}
			if gotTag != wantTag {
				problems = append(problems, fmt.Sprintf("container image reference #%d has tag %q, want %q (from Helm values.yaml/Chart.yaml)", i+1, gotTag, wantTag))
			}
		}
	}

	// 3. Validate Track B YAML snippet directly and merged over example/otel-collector-high-volume-logs.yaml.
	blocks := extractFencedBlocks(doc)
	trackBFound := false
	for _, b := range blocks {
		if b.lang != "yaml" && b.lang != "yml" {
			continue
		}
		expanded := deployEnvironment.Replace(b.body)
		if idx := strings.Index(expanded, "${"); idx >= 0 {
			problems = append(problems, fmt.Sprintf("YAML snippet has unresolved placeholder near %q", expanded[idx:min(len(expanded), idx+32)]))
			continue
		}
		var parsed map[string]any
		if err := yaml.Unmarshal([]byte(expanded), &parsed); err != nil {
			problems = append(problems, fmt.Sprintf("invalid YAML snippet: %v", err))
			continue
		}
		exporters, ok := parsed["exporters"].(map[string]any)
		if !ok {
			continue
		}
		bqSection, ok := exporters["bigquery"].(map[string]any)
		if !ok {
			continue
		}
		trackBFound = true

		snippetCfg, err := decodeQuickstartBigQuerySection(bqSection)
		if err != nil {
			problems = append(problems, "Track B YAML snippet: "+err.Error())
		} else if snippetCfg.AutoCreate.Dataset || snippetCfg.AutoCreate.Tables {
			problems = append(problems, "Track B YAML snippet leaves auto_create.dataset or auto_create.tables enabled")
		}

		var baseDoc map[string]any
		if err := yaml.Unmarshal([]byte(deployEnvironment.Replace(in.highVolExampleYAML)), &baseDoc); err != nil {
			problems = append(problems, fmt.Sprintf("parsing example/otel-collector-high-volume-logs.yaml: %v", err))
		} else {
			merged := confmap.NewFromStringMap(baseDoc)
			if err := merged.Merge(confmap.NewFromStringMap(parsed)); err != nil {
				problems = append(problems, fmt.Sprintf("merging Track B YAML over high-volume example: %v", err))
			} else if sub, err := merged.Sub("exporters::bigquery"); err != nil {
				problems = append(problems, fmt.Sprintf("reading merged exporters::bigquery: %v", err))
			} else if mergedCfg, err := decodeQuickstartBigQuerySection(sub.ToStringMap()); err != nil {
				problems = append(problems, "merged Track B config: "+err.Error())
			} else if mergedCfg.AutoCreate.Dataset || mergedCfg.AutoCreate.Tables {
				problems = append(problems, fmt.Sprintf("Track B merged with example/otel-collector-high-volume-logs.yaml inherits auto_create=%+v; snippet must explicitly disable auto_create.dataset and auto_create.tables", mergedCfg.AutoCreate))
			}
		}

		if procs, ok := parsed["processors"].(map[string]any); ok {
			if batch, ok := procs["batch"].(map[string]any); ok {
				if _, hasMax := batch["send_batch_max_size"]; hasMax && snippetCfg != nil && snippetCfg.Logs.SynthesizeInsertID {
					problems = append(problems, "Track B batch processor must not set send_batch_max_size when logs.synthesize_insert_id is true")
				}
			}
		}

		if !strings.Contains(b.precedingText, "otelcol-bq --config") || !strings.Contains(b.precedingText, "values-high-volume-logs.yaml") {
			problems = append(problems, "Track B prose must explain which deployment consumes the merged config (otelcol-bq --config / values-high-volume-logs.yaml)")
		}
		if !strings.Contains(b.precedingText, "example/otel-collector-high-volume-logs.yaml") {
			problems = append(problems, "Track B prose must reference example/otel-collector-high-volume-logs.yaml for the standalone logs-only pipeline")
		}
		if !helmThreePipelinesRE.MatchString(b.precedingText) || !standaloneLogsOnlyScopeRE.MatchString(b.precedingText) {
			problems = append(problems, "Track B prose must distinguish Helm (always renders traces, logs, and metrics pipelines) from the standalone/Docker Compose logs-only config")
		}
	}
	if !trackBFound {
		problems = append(problems, "docs/quickstart.md missing Track B YAML snippet with exporters.bigquery")
	}

	// 4. Validate referenced Terraform variables (quoted, unquoted, and space-separated)
	//    against all deploy/terraform/*.tf variable declarations.
	tfVarMatches := tfVarUsageRE.FindAllStringSubmatch(doc, -1)
	if len(tfVarMatches) == 0 {
		problems = append(problems, "docs/quickstart.md references no Terraform -var flags")
	}
	for _, m := range tfVarMatches {
		if !in.tfVariables[m[1]] {
			problems = append(problems, fmt.Sprintf("unknown Terraform variable %q not defined in deploy/terraform/*.tf", m[1]))
		}
	}

	// 5. Validate Helm --set paths against deploy/helm/bigquery-otel-collector/values.yaml.
	helmSetMatches := helmSetUsageRE.FindAllStringSubmatch(doc, -1)
	if len(helmSetMatches) == 0 {
		problems = append(problems, "docs/quickstart.md references no Helm --set values")
	}
	hasHelmLocation := false
	for _, m := range helmSetMatches {
		if m[1] == "bigquery.location" {
			hasHelmLocation = true
		}
		if !helmValuePathExists(in.helmValues, m[1]) {
			problems = append(problems, fmt.Sprintf("unknown Helm value %q not defined in deploy/helm/bigquery-otel-collector/values.yaml", m[1]))
		}
	}
	if !hasHelmLocation {
		problems = append(problems, "Helm install command must pass --set bigquery.location")
	}

	// 6. Validate CLI flags referenced for bq-otel-validate, bq-otel-testbench,
	//    and bq-quarantine-replay against their real main.go definitions, plus
	//    scoped checks for terraform chdir, bq-otel-validate, and smoke blocks.
	checkedTools := map[string]int{}
	hasTFInitChdir := false
	hasTFApplyChdir := false
	validateBlockFound := false
	smokeBlockCount := 0
	for _, b := range blocks {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if cdDeployTerraform.MatchString(b.body) {
			problems = append(problems, "bash snippet uses `cd deploy/terraform`; use `terraform -chdir=deploy/terraform` so subsequent repo-root commands stay in the repo root")
		}
		if strings.Contains(b.body, "terraform -chdir=deploy/terraform init") {
			hasTFInitChdir = true
		}
		if strings.Contains(b.body, "terraform -chdir=deploy/terraform apply") {
			hasTFApplyChdir = true
		}
		if strings.Contains(b.body, "cmd/bq-otel-validate") {
			validateBlockFound = true
			validateSection := b.precedingText + "\n" + b.body
			if !strings.Contains(validateSection, "bigquery.jobs.create") {
				problems = append(problems, "bq-otel-validate section must note bigquery.jobs.create requirement for view validation")
			}
			if !strings.Contains(validateSection, "-signals=logs") {
				problems = append(problems, "bq-otel-validate section must show -signals=logs for Track B / logs-only sandboxes")
			} else if !standaloneLogsOnlyScopeRE.MatchString(validateSection) || !helmThreePipelinesRE.MatchString(validateSection) {
				problems = append(problems, "bq-otel-validate section must scope -signals=logs to standalone/Docker Compose logs-only deployments and note Helm wires traces, logs, and metrics")
			}
		}
		if strings.Contains(b.body, "curl ") && strings.Contains(b.body, "bq query ") {
			smokeBlockCount++
			problems = append(problems, validateSmokeSection(b)...)
		}

		activeTool := ""
		inContinuation := false
		for _, line := range docsLines(b.body) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				activeTool = ""
				inContinuation = false
				continue
			}
			if inContinuation && activeTool != "" {
				allowed := in.cliFlags[activeTool]
				for _, fm := range cliFlagTokenRE.FindAllStringSubmatch(trimmed, -1) {
					checkedTools[activeTool]++
					if !allowed[fm[1]] {
						problems = append(problems, fmt.Sprintf("unknown flag -%s for %s", fm[1], activeTool))
					}
				}
				inContinuation = strings.HasSuffix(trimmed, `\`)
				continue
			}
			if m := cliGoRunCmdRE.FindStringSubmatch(trimmed); m != nil {
				activeTool = m[1]
				inContinuation = strings.HasSuffix(trimmed, `\`)
				allowed, known := in.cliFlags[activeTool]
				if !known {
					problems = append(problems, fmt.Sprintf("unexpected CLI tool %q", activeTool))
					continue
				}
				for _, fm := range cliFlagTokenRE.FindAllStringSubmatch(m[2], -1) {
					checkedTools[activeTool]++
					if !allowed[fm[1]] {
						problems = append(problems, fmt.Sprintf("unknown flag -%s for %s", fm[1], activeTool))
					}
				}
				continue
			}
			if activeTool != "" && strings.HasPrefix(trimmed, "#") {
				allowed := in.cliFlags[activeTool]
				for _, fm := range cliFlagTokenRE.FindAllStringSubmatch(trimmed, -1) {
					if !allowed[fm[1]] {
						problems = append(problems, fmt.Sprintf("unknown flag -%s in %s comment", fm[1], activeTool))
					} else {
						checkedTools[activeTool]++
					}
				}
			} else if !strings.HasPrefix(trimmed, "#") {
				activeTool = ""
				inContinuation = false
			}
		}
	}
	if !hasTFInitChdir || !hasTFApplyChdir {
		problems = append(problems, "docs/quickstart.md Terraform bash block must use terraform -chdir=deploy/terraform init and apply")
	}
	if !validateBlockFound {
		problems = append(problems, "docs/quickstart.md missing bq-otel-validate bash block")
	}
	if smokeBlockCount != 1 {
		problems = append(problems, fmt.Sprintf("docs/quickstart.md has %d smoke bash blocks (curl + bq query), want 1", smokeBlockCount))
	}
	for tool := range in.cliFlags {
		if checkedTools[tool] == 0 {
			problems = append(problems, fmt.Sprintf("docs/quickstart.md references no flags for %s", tool))
		}
	}

	checksMatches := validateChecksArg.FindAllStringSubmatch(doc, -1)
	if len(checksMatches) == 0 {
		problems = append(problems, "docs/quickstart.md must document -checks=schema,iam,storage-write for auto_create without companion views")
	}
	for _, m := range checksMatches {
		if _, err := validate.ParseCategories(m[1]); err != nil {
			problems = append(problems, fmt.Sprintf("invalid bq-otel-validate -checks=%s: %v", m[1], err))
		}
	}

	// 7. Verify exporter config keys cited in prose exist in bigqueryexporter.Config.
	for _, key := range []string{
		"auto_create.dataset",
		"auto_create.tables",
		"auto_create.companion_views",
		"auto_create.allow_unprunable_views",
		"auto_create.search_indexes",
		"offload.enabled",
		"offload.bucket",
		"logs.synthesize_insert_id",
	} {
		if !in.exporterKeys[key] {
			problems = append(problems, fmt.Sprintf("exporter key %q no longer exists in bigqueryexporter.Config", key))
		}
		if !strings.Contains(doc, key) {
			problems = append(problems, fmt.Sprintf("docs/quickstart.md missing expected exporter config key %q", key))
		}
	}

	// 8. Scoped semantic checks on key walkthrough bullets (resilient to ordinary prose edits).
	if !strings.Contains(doc, "make collector-check") {
		problems = append(problems, `docs/quickstart.md missing "make collector-check" source build option`)
	}
	autoCreateBullet := findBulletContaining(prose, "auto_create.dataset")
	if autoCreateBullet == "" {
		problems = append(problems, "docs/quickstart.md missing auto_create shortcut bullet")
	} else {
		for _, perm := range []string{
			"bigquery.datasets.get",
			"bigquery.tables.get",
			"bigquery.tables.updateData",
			"bigquery.datasets.create",
			"bigquery.tables.create",
			"-checks=schema,iam,storage-write",
		} {
			if !strings.Contains(autoCreateBullet, perm) {
				problems = append(problems, fmt.Sprintf("auto_create shortcut bullet missing %q", perm))
			}
		}
	}

	offloadBullet := findBulletContaining(prose, "offload_bucket")
	if offloadBullet == "" {
		problems = append(problems, "docs/quickstart.md missing GCS offload bullet")
	} else {
		if !strings.Contains(offloadBullet, "offload.bucket") {
			problems = append(problems, "GCS offload bullet must document setting offload.bucket in the Collector YAML")
		}
		if !bucketPreexistRE.MatchString(offloadBullet) {
			problems = append(problems, "GCS offload bullet must indicate the GCS bucket must exist before running Terraform")
		}
	}

	gkeBullet := findBulletContaining(doc, "deploy/helm/bigquery-otel-collector")
	if gkeBullet == "" {
		problems = append(problems, "docs/quickstart.md missing Kubernetes / GKE Helm bullet")
	} else if !strings.Contains(gkeBullet, "(deployment-models.md#workload-identity-federation-gke)") {
		problems = append(problems, "GKE Helm bullet must link to deployment-models.md#workload-identity-federation-gke")
	}

	gkeBindingCount := 0
	for _, b := range blocks {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if !strings.Contains(b.body, "gcloud iam service-accounts add-iam-policy-binding") {
			continue
		}
		gkeBindingCount++
		problems = append(problems, validateGKEBindingFence(b)...)
	}
	if gkeBindingCount != 1 {
		problems = append(problems, fmt.Sprintf("docs/quickstart.md has %d GKE Workload Identity gcloud binding blocks, want 1", gkeBindingCount))
	}

	composeBullet := findBulletContaining(doc, "example/docker-compose.yml")
	if composeBullet == "" {
		problems = append(problems, "docs/quickstart.md missing Docker Compose bullet")
	} else {
		hasComposeUp, detached := composeUpRunsDetached(composeBullet)
		if !hasComposeUp {
			problems = append(problems, "Docker Compose bullet missing docker compose up command")
		} else if !detached && !strings.Contains(composeBullet, "foreground") && !strings.Contains(composeBullet, "second shell") {
			problems = append(problems, "Docker Compose bullet must note that compose up runs in the foreground (use a second shell or -d)")
		}
	}

	return problems
}

// logicalShellCommands joins only explicit trailing-backslash line
// continuations inside a shell fence so an accidentally broken line wrap is
// never silently stitched back onto the preceding command.
func logicalShellCommands(body string) []string {
	lines := docsLines(body)
	var out []string
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		cmd := trimmed
		for strings.HasSuffix(cmd, `\`) && i+1 < len(lines) {
			cmd = strings.TrimSpace(strings.TrimSuffix(cmd, `\`)) + " " + strings.TrimSpace(lines[i+1])
			i++
		}
		out = append(out, cmd)
	}
	return out
}

func composeUpRunsDetached(composeBullet string) (hasUp bool, detached bool) {
	for _, b := range extractFencedBlocks(composeBullet) {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		for _, cmd := range logicalShellCommands(b.body) {
			if !dockerComposeUpCmdRE.MatchString(cmd) {
				continue
			}
			fields := strings.Fields(cmd)
			upIdx := -1
			upEndedCmd := false
			for i, tok := range fields {
				if tok == "up" {
					upIdx = i
					break
				}
				if tok == "up;" {
					upIdx = i
					upEndedCmd = true
					break
				}
			}
			if upIdx < 0 {
				continue
			}
			hasUp = true
			if upEndedCmd {
				continue
			}
			for _, tok := range fields[upIdx+1:] {
				if tok == ";" || tok == "&&" || tok == "||" || strings.HasPrefix(tok, "#") {
					break
				}
				word, hadSemi := strings.CutSuffix(tok, ";")
				if word == "-d" || word == "--detach" || word == "--detach=true" {
					return true, true
				}
				if hadSemi || strings.Contains(tok, ";") {
					break
				}
			}
		}
	}
	return hasUp, false
}

func readRecordedInvocations(recDir, prefix string) ([]recordedInvocation, error) {
	var out []recordedInvocation
	for i := 1; ; i++ {
		argsPath := filepath.Join(recDir, prefix+"_"+strconv.Itoa(i)+".args")
		rawArgs, err := os.ReadFile(argsPath)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", argsPath, err)
		}
		rawArgs = bytes.TrimSuffix(rawArgs, []byte{0})
		var args []string
		if len(rawArgs) > 0 {
			for part := range bytes.SplitSeq(rawArgs, []byte{0}) {
				args = append(args, string(part))
			}
		}
		body := ""
		if rawBody, err := os.ReadFile(filepath.Join(recDir, prefix+"_"+strconv.Itoa(i)+".body")); err == nil {
			body = string(rawBody)
		}
		out = append(out, recordedInvocation{args: args, body: body})
	}
	return out, nil
}

func runGKEBindingFence(lang, script string, envVars []string) ([]recordedInvocation, error) {
	recDir, err := os.MkdirTemp("", "repocheck-gke-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(recDir) }()

	homeDir, err := os.MkdirTemp("", "repocheck-gke-home-*")
	if err != nil {
		return nil, fmt.Errorf("creating home dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(homeDir) }()

	// Define gcloud as an inline shell function (noexec-safe) recording full
	// NUL-delimited argv for every invocation.
	var wrappedScript string
	var cmd *exec.Cmd
	if lang == "sh" {
		wrappedScript = `
set -eu
gcloud() {
  _gke_n=1
  while [ -e "$GKE_REC_DIR/gcloud_${_gke_n}.args" ]; do _gke_n=$((_gke_n + 1)); done
  printf '%s\0' "$@" > "$GKE_REC_DIR/gcloud_${_gke_n}.args"
}
` + script
		cmd = exec.Command("sh", "-c", wrappedScript)
	} else {
		wrappedScript = `
set -euo pipefail
gcloud() {
  local n=1
  while [ -e "$GKE_REC_DIR/gcloud_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$GKE_REC_DIR/gcloud_${n}.args"
}
` + script
		cmd = exec.Command("bash", "--noprofile", "--norc", "-c", wrappedScript)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"GKE_REC_DIR=" + recDir,
	}
	env = append(env, envVars...)
	cmd.Env = env
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		return nil, fmt.Errorf("GKE binding script failed: %w\noutput:\n%s", runErr, string(out))
	}
	return readRecordedInvocations(recDir, "gcloud")
}

func extractCLIFlagValue(args []string, flagName string) (string, bool) {
	prefix := flagName + "="
	for i := 0; i < len(args); i++ {
		if val, ok := strings.CutPrefix(args[i], prefix); ok {
			return val, true
		}
		if args[i] == flagName && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

func validateSingleGKEBindingInvocation(calls []recordedInvocation, wantBQProject, wantPoolProject string) []string {
	var problems []string
	var bindingCalls []recordedInvocation
	for _, c := range calls {
		if len(c.args) >= 3 && c.args[0] == "iam" && c.args[1] == "service-accounts" && c.args[2] == "add-iam-policy-binding" {
			bindingCalls = append(bindingCalls, c)
		}
	}
	if len(bindingCalls) != 1 {
		return []string{fmt.Sprintf("GKE Workload Identity binding fence recorded %d gcloud iam service-accounts add-iam-policy-binding calls, want 1", len(bindingCalls))}
	}
	args := bindingCalls[0].args
	wantSASuffix := "@" + wantBQProject + ".iam.gserviceaccount.com"
	hasSA := false
	for _, a := range args[3:] {
		if !strings.HasPrefix(a, "-") && strings.HasSuffix(a, wantSASuffix) {
			hasSA = true
			break
		}
	}
	if !hasSA {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target a GCP service account in BQ_PROJECT (%s), got args %q", wantBQProject, args))
	}
	role, hasRole := extractCLIFlagValue(args[3:], "--role")
	if !hasRole || role != "roles/iam.workloadIdentityUser" {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser, got args %q", args))
	}
	member, hasMember := extractCLIFlagValue(args[3:], "--member")
	wantMemberPrefix := "serviceAccount:" + wantPoolProject + ".svc.id.goog["
	if !hasMember || !strings.Contains(member, ".svc.id.goog[") {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target a .svc.id.goog[...] member, got args %q", args))
	} else if !strings.HasPrefix(member, wantMemberPrefix) {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must use a separate cluster-project variable (GKE_PROJECT=%q) for .svc.id.goog rather than forcing BQ_PROJECT (%q), got --member=%q", wantPoolProject, wantBQProject, member))
	}
	return problems
}

func validateGKEBindingFence(b fencedBlock) []string {
	var problems []string
	if !gkeProjectAssignRE.MatchString(b.body) {
		problems = append(problems, `GKE Workload Identity binding block must define GKE_PROJECT (e.g. export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}")`)
	}
	if gkeProjectUnconditionalBQ.MatchString(b.body) {
		problems = append(problems, `GKE Workload Identity binding block must not force GKE_PROJECT="$BQ_PROJECT"; default it with "${GKE_PROJECT:-$BQ_PROJECT}" so cross-project clusters work`)
	}
	// Static line-aware check (runs on all OSes including Windows): each
	// logical command joins only explicit trailing-backslash continuations.
	var bindingCmd string
	for _, cmd := range logicalShellCommands(b.body) {
		if strings.HasPrefix(cmd, "gcloud iam service-accounts add-iam-policy-binding ") {
			bindingCmd = cmd
			break
		}
	}
	if bindingCmd == "" {
		problems = append(problems, "GKE Workload Identity binding block missing logical gcloud iam service-accounts add-iam-policy-binding command")
	} else {
		if !gkeRoleArgRE.MatchString(bindingCmd) {
			problems = append(problems, "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser")
		}
		if !strings.Contains(bindingCmd, ".svc.id.goog[") {
			problems = append(problems, "GKE Workload Identity binding command must target a .svc.id.goog[...] member")
		}
		if strings.Contains(bindingCmd, "$BQ_PROJECT.svc.id.goog") || strings.Contains(bindingCmd, "${BQ_PROJECT}.svc.id.goog") || !gkeProjectPoolRE.MatchString(bindingCmd) {
			problems = append(problems, "GKE Workload Identity binding command must use a separate cluster-project variable (GKE_PROJECT) for .svc.id.goog rather than hardcoding BQ_PROJECT")
		}
	}
	// Hermetic execution against a recording gcloud stub verifies the full
	// runtime argv of a single call across distinct-project and default-project
	// modes (catches broken line wraps and GKE_PROJECT="$BQ_PROJECT" overrides).
	shellBin := "bash"
	if b.lang == "sh" {
		shellBin = "sh"
	}
	if runtime.GOOS != "windows" {
		if _, err := exec.LookPath(shellBin); err == nil {
			const (
				sentinelBQProj  = "bq-dataset-proj-228"
				sentinelGKEProj = "gke-cluster-proj-228"
			)
			distinctCalls, err := runGKEBindingFence(b.lang, b.body, []string{
				"BQ_PROJECT=" + sentinelBQProj,
				"GKE_PROJECT=" + sentinelGKEProj,
				"GKE_NAMESPACE=otel-ns",
				"GKE_KSA=otel-ksa",
				"BQ_SA=bq-otel-sa",
			})
			if err != nil {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding fence execution (distinct GKE_PROJECT): %v", err))
			} else {
				problems = append(problems, validateSingleGKEBindingInvocation(distinctCalls, sentinelBQProj, sentinelGKEProj)...)
			}
			fallbackCalls, err := runGKEBindingFence(b.lang, b.body, []string{
				"BQ_PROJECT=" + sentinelBQProj,
				"GKE_NAMESPACE=otel-ns",
				"GKE_KSA=otel-ksa",
				"BQ_SA=bq-otel-sa",
			})
			if err != nil {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding fence execution (default GKE_PROJECT fallback): %v", err))
			} else {
				problems = append(problems, validateSingleGKEBindingInvocation(fallbackCalls, sentinelBQProj, sentinelBQProj)...)
			}
		}
	}
	return problems
}

func deployReadmeTerraformCDProblems(readme string) []string {
	var problems []string
	norm := docsNormalizeEOL(readme)
	for i, b := range extractFencedBlocks(norm) {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if cdDeployTerraform.MatchString(b.body) {
			problems = append(problems, fmt.Sprintf("deploy/README.md bash block #%d uses `cd deploy/terraform`; use `terraform -chdir=deploy/terraform`", i+1))
		}
		if bareTFCommandRE.MatchString(b.body) {
			problems = append(problems, fmt.Sprintf("deploy/README.md bash block #%d runs bare `terraform init`/`apply`/`state` without `-chdir=deploy/terraform`", i+1))
		}
	}
	// Also check inline-code commands outside fenced blocks (such as the
	// CMEK state-handoff inline `terraform state rm ...` example).
	prose := stripFencedBlocks(norm)
	for _, m := range inlineCodeSpanRE.FindAllStringSubmatch(prose, -1) {
		code := m[1]
		if cdDeployTerraform.MatchString(code) {
			problems = append(problems, fmt.Sprintf("deploy/README.md inline code %q uses `cd deploy/terraform`; use `terraform -chdir=deploy/terraform`", code))
		}
		if bareInlineTFCommandRE.MatchString(code) {
			problems = append(problems, fmt.Sprintf("deploy/README.md inline code %q runs bare `terraform` without `-chdir=deploy/terraform`", code))
		}
	}
	return problems
}

func TestExpectedHelmImageTagFallback(t *testing.T) {
	t.Run("prefers_values_image_tag", func(t *testing.T) {
		got, err := expectedHelmImageTag(
			map[string]any{"image": map[string]any{"tag": "0.2.0"}},
			map[string]any{"appVersion": "0.1.0"},
		)
		if err != nil || got != "0.2.0" {
			t.Fatalf("expectedHelmImageTag() = (%q, %v), want (%q, nil)", got, err, "0.2.0")
		}
	})
	t.Run("falls_back_to_chart_appVersion_when_tag_empty", func(t *testing.T) {
		got, err := expectedHelmImageTag(
			map[string]any{"image": map[string]any{"tag": ""}},
			map[string]any{"appVersion": "0.2.0"},
		)
		if err != nil || got != "0.2.0" {
			t.Fatalf("expectedHelmImageTag() = (%q, %v), want (%q, nil)", got, err, "0.2.0")
		}
	})
	t.Run("errors_when_both_empty", func(t *testing.T) {
		if got, err := expectedHelmImageTag(
			map[string]any{"image": map[string]any{"tag": ""}},
			map[string]any{"appVersion": ""},
		); err == nil {
			t.Fatalf("expectedHelmImageTag() = (%q, nil), want error", got)
		}
	})
}

func TestDeployReadmeUsesTerraformChdir(t *testing.T) {
	readme := docsNormalizeEOL(testsupport.ReadRepoText(t, deployReadMeRelPath))
	for _, p := range deployReadmeTerraformCDProblems(readme) {
		t.Error(p)
	}
	mutatedCD := strings.Replace(readme, "terraform -chdir=deploy/terraform init", "cd deploy/terraform\nterraform init", 1)
	if mutatedCD == readme {
		t.Fatal("cd mutation did not change deploy/README.md")
	}
	if probs := deployReadmeTerraformCDProblems(mutatedCD); len(probs) == 0 {
		t.Fatal("expected deployReadmeTerraformCDProblems to reject cd deploy/terraform")
	}
	mutatedBare := strings.Replace(readme, "terraform -chdir=deploy/terraform apply \\\n  -var=\"project_id=my-project\" \\\n  -var=\"max_staleness=15m\"", "terraform apply \\\n  -var=\"project_id=my-project\" \\\n  -var=\"max_staleness=15m\"", 1)
	if mutatedBare == readme {
		t.Fatal("bare apply mutation did not change deploy/README.md")
	}
	if probs := deployReadmeTerraformCDProblems(mutatedBare); len(probs) == 0 {
		t.Fatal("expected deployReadmeTerraformCDProblems to reject bare terraform apply")
	}
	mutatedStateRM := strings.Replace(readme, "\nterraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'", "\nterraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'", 1)
	if mutatedStateRM == readme {
		t.Fatal("bare fenced state rm mutation did not change deploy/README.md")
	}
	if probs := deployReadmeTerraformCDProblems(mutatedStateRM); len(probs) == 0 {
		t.Fatal("expected deployReadmeTerraformCDProblems to reject bare fenced terraform state rm")
	}
	mutatedInlineStateRM := strings.Replace(readme, "(`terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`", "(`terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`", 1)
	if mutatedInlineStateRM == readme {
		t.Fatal("bare inline state rm mutation did not change deploy/README.md")
	}
	if probs := deployReadmeTerraformCDProblems(mutatedInlineStateRM); len(probs) == 0 {
		t.Fatal("expected deployReadmeTerraformCDProblems to reject bare inline terraform state rm")
	}
}

type recordedInvocation struct {
	args []string
	body string
}

func runQuickstartSmokeScriptRaw(t *testing.T, lang, script string, extraEnv []string) (curls []recordedInvocation, bqs []recordedInvocation, out string, err error) {
	t.Helper()
	recDir := t.TempDir()
	homeDir := t.TempDir()

	// Define curl, bq, gcloud, and sleep as inline shell functions
	// (no executables written under t.TempDir, so noexec-mounted temp dirs work)
	// and execute with the shell declared on the fence (`bash` vs POSIX `sh`).
	var wrappedScript string
	var cmd *exec.Cmd
	if lang == "sh" {
		wrappedScript = `
set -eu
curl() {
  _smoke_n=1
  while [ -e "$SMOKE_REC_DIR/curl_${_smoke_n}.args" ]; do _smoke_n=$((_smoke_n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/curl_${_smoke_n}.args"
  cat > "$SMOKE_REC_DIR/curl_${_smoke_n}.body"
}
bq() {
  _smoke_n=1
  while [ -e "$SMOKE_REC_DIR/bq_${_smoke_n}.args" ]; do _smoke_n=$((_smoke_n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/bq_${_smoke_n}.args"
}
gcloud() {
  if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-identity-token" ]; then
    printf '%s\n' "test-oidc-token"
    return 0
  fi
  return 1
}
sleep() {
  return 0
}
` + script
		cmd = exec.Command("sh", "-c", wrappedScript)
	} else {
		wrappedScript = `
set -euo pipefail
curl() {
  local n=1
  while [ -e "$SMOKE_REC_DIR/curl_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/curl_${n}.args"
  cat > "$SMOKE_REC_DIR/curl_${n}.body"
}
bq() {
  local n=1
  while [ -e "$SMOKE_REC_DIR/bq_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/bq_${n}.args"
}
gcloud() {
  if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-identity-token" ]; then
    printf '%s\n' "test-oidc-token"
    return 0
  fi
  return 1
}
sleep() {
  return 0
}
` + script
		cmd = exec.Command("bash", "--noprofile", "--norc", "-c", wrappedScript)
	}

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"SMOKE_REC_DIR=" + recDir,
		"BQ_PROJECT=my-project",
		"BQ_DATASET=otel",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	rawOut, runErr := cmd.CombinedOutput()
	if runErr != nil {
		return nil, nil, string(rawOut), runErr
	}
	curls, rerr := readRecordedInvocations(recDir, "curl")
	if rerr != nil {
		t.Fatalf("reading curl records: %v", rerr)
	}
	bqs, rerr = readRecordedInvocations(recDir, "bq")
	if rerr != nil {
		t.Fatalf("reading bq records: %v", rerr)
	}
	return curls, bqs, string(rawOut), nil
}

func runQuickstartSmokeScript(t *testing.T, lang, script string, extraEnv []string) (curls []recordedInvocation, bqs []recordedInvocation) {
	t.Helper()
	curls, bqs, out, err := runQuickstartSmokeScriptRaw(t, lang, script, extraEnv)
	if err != nil {
		t.Fatalf("smoke script (%s) failed: %v\noutput:\n%s", lang, err, out)
	}
	return curls, bqs
}

// bqArgsHaveStringParam reports whether bq query argv contains a STRING query
// parameter for name with value wantVal, accepting both BigQuery CLI's empty
// default type (`name::val`) and explicit STRING type (`name:STRING:val`,
// case-insensitive), in either `--parameter=...` or `--parameter ...` form.
func bqArgsHaveStringParam(args []string, name, wantVal string) bool {
	matchesSpec := func(spec string) bool {
		prefix := name + ":"
		if !strings.HasPrefix(spec, prefix) {
			return false
		}
		typ, val, ok := strings.Cut(spec[len(prefix):], ":")
		if !ok {
			return false
		}
		return (typ == "" || strings.EqualFold(typ, "STRING")) && val == wantVal
	}
	for i := 0; i < len(args); i++ {
		if spec, ok := strings.CutPrefix(args[i], "--parameter="); ok {
			if matchesSpec(spec) {
				return true
			}
		} else if args[i] == "--parameter" && i+1 < len(args) {
			if matchesSpec(args[i+1]) {
				return true
			}
		}
	}
	return false
}

func assertValidAuthHeaderArgs(t *testing.T, args []string, wantHeader string) {
	t.Helper()
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-H" && args[i+1] == wantHeader {
			return
		}
	}
	t.Errorf("curl args %q missing exact -H %q pair", args, wantHeader)
}

func TestQuickstartGKEBindingExecutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("GKE binding shell execution test skipped on windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	doc := docsNormalizeEOL(testsupport.ReadRepoText(t, quickstartRelPath))
	var gkeBlock *fencedBlock
	for _, b := range extractFencedBlocks(doc) {
		if (b.lang == "bash" || b.lang == "sh") && strings.Contains(b.body, "gcloud iam service-accounts add-iam-policy-binding") {
			cp := b
			gkeBlock = &cp
			break
		}
	}
	if gkeBlock == nil {
		t.Fatal("GKE Workload Identity binding block not found in docs/quickstart.md")
	}
	if probs := validateGKEBindingFence(*gkeBlock); len(probs) != 0 {
		t.Fatalf("validateGKEBindingFence rejected checked-in block: %v", probs)
	}
}

func TestQuickstartSmokeBlockExecutesInBothModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash smoke execution test skipped on windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found in PATH")
	}

	doc := docsNormalizeEOL(testsupport.ReadRepoText(t, quickstartRelPath))
	var smokeBlock fencedBlock
	for _, b := range extractFencedBlocks(doc) {
		if (b.lang == "bash" || b.lang == "sh") && strings.Contains(b.body, "curl ") && strings.Contains(b.body, "bq query ") {
			smokeBlock = b
			break
		}
	}
	if smokeBlock.body == "" {
		t.Fatal("smoke bash block not found in docs/quickstart.md")
	}
	smokeLang := smokeBlock.lang
	smokeScript := smokeBlock.body

	extractSpanIDs := func(t *testing.T, body string) (traceID, spanID string) {
		t.Helper()
		var payload struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []struct {
						TraceID string `json:"traceId"`
						SpanID  string `json:"spanId"`
					} `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("invalid span JSON %q: %v", body, err)
		}
		if len(payload.ResourceSpans) == 0 || len(payload.ResourceSpans[0].ScopeSpans) == 0 || len(payload.ResourceSpans[0].ScopeSpans[0].Spans) == 0 {
			t.Fatalf("span JSON %q missing resourceSpans[0].scopeSpans[0].spans[0]", body)
		}
		sp := payload.ResourceSpans[0].ScopeSpans[0].Spans[0]
		if len(sp.TraceID) != 32 || !hexIDRE.MatchString(sp.TraceID) {
			t.Fatalf("unexpected span traceId %q", sp.TraceID)
		}
		if len(sp.SpanID) != 16 || !hexIDRE.MatchString(sp.SpanID) {
			t.Fatalf("unexpected span spanId %q", sp.SpanID)
		}
		return sp.TraceID, sp.SpanID
	}

	extractLogIDs := func(t *testing.T, body string) (traceID, spanID string) {
		t.Helper()
		var payload struct {
			ResourceLogs []struct {
				ScopeLogs []struct {
					LogRecords []struct {
						TraceID string `json:"traceId"`
						SpanID  string `json:"spanId"`
					} `json:"logRecords"`
				} `json:"scopeLogs"`
			} `json:"resourceLogs"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("invalid log JSON %q: %v", body, err)
		}
		if len(payload.ResourceLogs) == 0 || len(payload.ResourceLogs[0].ScopeLogs) == 0 || len(payload.ResourceLogs[0].ScopeLogs[0].LogRecords) == 0 {
			t.Fatalf("log JSON %q missing resourceLogs[0].scopeLogs[0].logRecords[0]", body)
		}
		lr := payload.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
		if len(lr.TraceID) != 32 || !hexIDRE.MatchString(lr.TraceID) {
			t.Fatalf("unexpected log traceId %q", lr.TraceID)
		}
		if len(lr.SpanID) != 16 || !hexIDRE.MatchString(lr.SpanID) {
			t.Fatalf("unexpected log spanId %q", lr.SpanID)
		}
		return lr.TraceID, lr.SpanID
	}

	assertDataBinaryStdin := func(t *testing.T, args []string) {
		t.Helper()
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--data-binary" && args[i+1] == "@-" {
				return
			}
		}
		t.Errorf("curl args %q missing --data-binary @-", args)
	}

	t.Run("localhost_default_mode", func(t *testing.T) {
		// Prove hermetic env isolation: even if parent has OTLP_HTTP_URL set,
		// localhost mode ignores it and targets http://localhost:4318.
		t.Setenv("OTLP_HTTP_URL", "https://poison.example")
		curls, bqs := runQuickstartSmokeScript(t, smokeLang, smokeScript, nil)
		if len(curls) != 2 {
			t.Fatalf("got %d curl calls, want 2", len(curls))
		}
		if len(bqs) != 2 {
			t.Fatalf("got %d bq calls, want 2", len(bqs))
		}
		for idx, c := range curls {
			assertDataBinaryStdin(t, c.args)
			for _, a := range c.args {
				if a == "" {
					t.Errorf("curl call #%d received unexpected empty argv element: %q", idx+1, c.args)
				}
				if strings.HasPrefix(a, "Authorization:") {
					t.Errorf("localhost curl call #%d unexpectedly sent Authorization header: %q", idx+1, c.args)
				}
			}
		}
		if got := curls[0].args[len(curls[0].args)-1]; got != "http://localhost:4318/v1/traces" {
			t.Errorf("curl #1 URL = %q, want http://localhost:4318/v1/traces", got)
		}
		if got := curls[1].args[len(curls[1].args)-1]; got != "http://localhost:4318/v1/logs" {
			t.Errorf("curl #2 URL = %q, want http://localhost:4318/v1/logs", got)
		}
		spanTraceID, spanID := extractSpanIDs(t, curls[0].body)
		logTraceID, logSpanID := extractLogIDs(t, curls[1].body)
		if spanTraceID == logTraceID || spanID == logSpanID {
			t.Fatalf("expected distinct span (%s/%s) and log (%s/%s) IDs", spanTraceID, spanID, logTraceID, logSpanID)
		}
		if !bqArgsHaveStringParam(bqs[0].args, "trace_id", spanTraceID) || !bqArgsHaveStringParam(bqs[0].args, "span_id", spanID) {
			t.Errorf("bq #1 args %q missing span trace_id/span_id parameters", bqs[0].args)
		}
		if !bqArgsHaveStringParam(bqs[1].args, "trace_id", logTraceID) || !bqArgsHaveStringParam(bqs[1].args, "span_id", logSpanID) {
			t.Errorf("bq #2 args %q missing log trace_id/span_id parameters", bqs[1].args)
		}
	})

	t.Run("explicit_string_type_parameters", func(t *testing.T) {
		explicitScript := smokeScript
		explicitScript = swapOnce(explicitScript, `--parameter="trace_id::$SPAN_TRACE_ID"`, `--parameter="trace_id:STRING:$SPAN_TRACE_ID"`)
		explicitScript = swapOnce(explicitScript, `--parameter="span_id::$SPAN_ID"`, `--parameter="span_id:STRING:$SPAN_ID"`)
		explicitScript = swapOnce(explicitScript, `--parameter="trace_id::$LOG_TRACE_ID"`, `--parameter="trace_id:STRING:$LOG_TRACE_ID"`)
		explicitScript = swapOnce(explicitScript, `--parameter="span_id::$LOG_SPAN_ID"`, `--parameter="span_id:STRING:$LOG_SPAN_ID"`)
		if explicitScript == smokeScript {
			t.Fatal("explicit_string_type_parameters did not mutate smoke script")
		}
		curls, bqs := runQuickstartSmokeScript(t, smokeLang, explicitScript, nil)
		if len(curls) != 2 || len(bqs) != 2 {
			t.Fatalf("got %d curls and %d bqs, want 2 each", len(curls), len(bqs))
		}
		spanTraceID, spanID := extractSpanIDs(t, curls[0].body)
		logTraceID, logSpanID := extractLogIDs(t, curls[1].body)
		if !bqArgsHaveStringParam(bqs[0].args, "trace_id", spanTraceID) || !bqArgsHaveStringParam(bqs[0].args, "span_id", spanID) {
			t.Errorf("bq #1 args %q rejected explicit STRING parameters", bqs[0].args)
		}
		if !bqArgsHaveStringParam(bqs[1].args, "trace_id", logTraceID) || !bqArgsHaveStringParam(bqs[1].args, "span_id", logSpanID) {
			t.Errorf("bq #2 args %q rejected explicit STRING parameters", bqs[1].args)
		}
		// Negative control: mismatched ID or non-STRING type must fail.
		if bqArgsHaveStringParam(bqs[0].args, "span_id", logSpanID) {
			t.Errorf("bqArgsHaveStringParam unexpectedly accepted mismatched span_id")
		}
		if bqArgsHaveStringParam([]string{"--parameter=span_id:INT64:" + spanID}, "span_id", spanID) {
			t.Errorf("bqArgsHaveStringParam unexpectedly accepted INT64 type for span_id")
		}
	})

	t.Run("sh_fenced_smoke_block_rejected", func(t *testing.T) {
		shBlock := smokeBlock
		shBlock.lang = "sh"
		probs := validateSmokeSection(shBlock)
		if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, "must be fenced as bash") }) {
			t.Fatalf("expected validateSmokeSection to reject sh-fenced Bash smoke block, got %v", probs)
		}
		// When /bin/sh is a strict POSIX shell (e.g. dash on Linux), running
		// the array-using smoke script under sh also fails at execution time.
		if _, err := exec.LookPath("sh"); err == nil {
			if err := exec.Command("sh", "-c", "a=()").Run(); err != nil {
				if _, _, _, runErr := runQuickstartSmokeScriptRaw(t, "sh", smokeScript, nil); runErr == nil {
					t.Fatal("expected sh-fenced smoke script using Bash arrays to fail under POSIX sh")
				}
			}
		}
	})

	t.Run("authenticated_cloud_run_mode", func(t *testing.T) {
		authScript := strings.Replace(smokeScript,
			`# AUTH_ARGS=(-H "Authorization: Bearer $(gcloud auth print-identity-token)")`,
			`AUTH_ARGS=(-H "Authorization: Bearer $(gcloud auth print-identity-token)")`, 1)
		if authScript == smokeScript {
			t.Fatal("failed to uncomment Cloud Run AUTH_ARGS line in smoke script")
		}
		const runURL = "https://bq-otel-collector-example.a.run.app"
		curls, bqs := runQuickstartSmokeScript(t, smokeLang, authScript, []string{"OTLP_HTTP_URL=" + runURL})
		if len(curls) != 2 || len(bqs) != 2 {
			t.Fatalf("got %d curls and %d bqs, want 2 each", len(curls), len(bqs))
		}
		if got := curls[0].args[len(curls[0].args)-1]; got != runURL+"/v1/traces" {
			t.Errorf("curl #1 URL = %q, want %s/v1/traces", got, runURL)
		}
		if got := curls[1].args[len(curls[1].args)-1]; got != runURL+"/v1/logs" {
			t.Errorf("curl #2 URL = %q, want %s/v1/logs", got, runURL)
		}
		for idx, c := range curls {
			assertDataBinaryStdin(t, c.args)
			assertValidAuthHeaderArgs(t, c.args, "Authorization: Bearer test-oidc-token")
			if slices.Contains(c.args, "Bearer") {
				t.Errorf("curl #%d split Bearer token across argv elements: %q", idx+1, c.args)
			}
		}

		// Negative control: dropping inner quotes splits the Authorization header across argv.
		brokenAuthScript := strings.ReplaceAll(authScript, `${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}`, `${AUTH_ARGS[@]+${AUTH_ARGS[@]}}`)
		if brokenAuthScript == authScript {
			t.Fatal("negative control failed to mutate AUTH_ARGS expansion")
		}
		brokenCurls, _ := runQuickstartSmokeScript(t, smokeLang, brokenAuthScript, []string{"OTLP_HTTP_URL=" + runURL})
		if len(brokenCurls) != 2 || !slices.Contains(brokenCurls[0].args, "Bearer") {
			t.Fatalf("negative control expected unquoted AUTH_ARGS to split Bearer arg, got %q", brokenCurls)
		}
	})
}

func TestQuickstartMatchesRepoContract(t *testing.T) {
	in := loadQuickstartInputs(t)
	doc := testsupport.ReadRepoText(t, quickstartRelPath)
	for _, p := range quickstartProblems(doc, in) {
		t.Error(p)
	}
	t.Run("CRLF line endings pass quickstart checks", func(t *testing.T) {
		crlf := strings.ReplaceAll(docsNormalizeEOL(doc), "\n", "\r\n")
		for _, p := range quickstartProblems(crlf, in) {
			t.Errorf("quickstartProblems with CRLF: %s", p)
		}
	})
}

func verifyQuickstartMutations(t *testing.T, base string, in quickstartInputs) {
	t.Helper()
	wantTag, err := expectedHelmImageTag(in.helmValues, in.helmChart)
	if err != nil {
		t.Fatalf("expectedHelmImageTag: %v", err)
	}
	staleTag := "0.1.0"
	if staleTag == wantTag {
		staleTag = "0.0.9"
	}
	imgRef := "ghcr.io/googlecloudplatform/bq-otel-collector:" + wantTag

	// Baseline itself must have zero problems.
	for _, p := range quickstartProblems(base, in) {
		t.Errorf("valid doc rejected: %s", p)
	}

	cases := []struct {
		name     string
		mutate   func(string) string
		inMod    func(quickstartInputs) quickstartInputs
		wantSubs string
	}{
		{
			name: "broken_relative_link",
			mutate: func(s string) string {
				return strings.Replace(s, "../SUPPORT.md", "../NO_SUCH_FILE.md", 1)
			},
			wantSubs: "broken relative link",
		},
		{
			name: "broken_markdown_anchor",
			mutate: func(s string) string {
				return strings.Replace(s, "(deployment-models.md#workload-identity-federation-gke)", "(deployment-models.md#no-such-anchor)", 1)
			},
			wantSubs: "broken anchor",
		},
		{
			name: "one_stale_image_tag_in_note",
			mutate: func(s string) string {
				return strings.Replace(s, imgRef, "ghcr.io/googlecloudplatform/bq-otel-collector:"+staleTag, 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, staleTag, wantTag),
		},
		{
			name: "inline_code_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`"+imgRef+".`", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "inline_code_command_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`docker pull "+imgRef+".`", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "inline_code_image_tag_trailing_comma",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`gcrane cp "+imgRef+", us-docker.pkg.dev/my-project/otel/bq-otel-collector:"+wantTag+"`", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+",", wantTag),
		},
		{
			name: "fenced_code_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "terraform -chdir=deploy/terraform init", "docker pull "+imgRef+".\nterraform -chdir=deploy/terraform init", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "blockquote_fenced_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "> [!NOTE]\n", "> [!NOTE]\n> ```bash\n> docker pull "+imgRef+".\n> ```\n", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "empty_helm_image_tag_falls_back_to_app_version_and_rejects_mismatch",
			mutate: func(s string) string {
				return strings.Replace(s, imgRef, "ghcr.io/googlecloudplatform/bq-otel-collector:"+staleTag, 1)
			},
			inMod: func(orig quickstartInputs) quickstartInputs {
				cp := orig
				cp.helmValues = map[string]any{
					"image":    map[string]any{"tag": ""},
					"bigquery": orig.helmValues["bigquery"],
				}
				return cp
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, staleTag, wantTag),
		},
		{
			name: "stray_cd_deploy_terraform",
			mutate: func(s string) string {
				return strings.Replace(s, "terraform -chdir=deploy/terraform init", "cd deploy/terraform\nterraform init", 1)
			},
			wantSubs: "cd deploy/terraform",
		},
		{
			name: "track_b_missing_auto_create_disable",
			mutate: func(s string) string {
				return trackBAutoCreateRE.ReplaceAllString(s, "")
			},
			wantSubs: "inherits auto_create",
		},
		{
			name: "track_b_unknown_exporter_key",
			mutate: func(s string) string {
				return strings.Replace(s, "stream_pool_size: 8", "stream_pool_count: 8", 1)
			},
			wantSubs: "Track B YAML snippet",
		},
		{
			name: "unknown_validate_flag",
			mutate: func(s string) string {
				return strings.Replace(s, `-dataset="$BQ_DATASET"`, `-dataset="$BQ_DATASET" -bogus-flag=true`, 1)
			},
			wantSubs: "unknown flag -bogus-flag for cmd/bq-otel-validate",
		},
		{
			name: "unknown_validate_flag_multiline_continuation",
			mutate: func(s string) string {
				return strings.Replace(s, `-dataset="$BQ_DATASET"`, "-dataset=\"$BQ_DATASET\" \\\n  -bogus-cont-flag=true", 1)
			},
			wantSubs: "unknown flag -bogus-cont-flag for cmd/bq-otel-validate",
		},
		{
			name: "unknown_validate_comment_flag",
			mutate: func(s string) string {
				return strings.Replace(s, "-quarantine=false", "-bogus-comment-flag=false", 1)
			},
			wantSubs: "unknown flag -bogus-comment-flag in cmd/bq-otel-validate comment",
		},
		{
			name: "invalid_validate_checks_value",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-checks=schema,iam,storage-write", "-checks=schema,unknown-check")
			},
			wantSubs: "invalid bq-otel-validate -checks=schema,unknown-check",
		},
		{
			name: "unknown_testbench_flag",
			mutate: func(s string) string {
				return strings.Replace(s, "-duration=60s", "-duration=60s -bad-bench-flag=1", 1)
			},
			wantSubs: "unknown flag -bad-bench-flag for cmd/bq-otel-testbench",
		},
		{
			name: "unknown_quarantine_replay_flag",
			mutate: func(s string) string {
				return strings.Replace(s, "-dry-run", "-dry-run -bad-replay-flag", 1)
			},
			wantSubs: "unknown flag -bad-replay-flag for cmd/bq-quarantine-replay",
		},
		{
			name: "unknown_terraform_variable_quoted",
			mutate: func(s string) string {
				return strings.Replace(s, `-var="offload_bucket=my-offload-bucket"`, `-var="nonexistent_tf_var=true"`, 1)
			},
			wantSubs: `unknown Terraform variable "nonexistent_tf_var"`,
		},
		{
			name: "unknown_terraform_variable_unquoted",
			mutate: func(s string) string {
				return strings.Replace(s, `-var="location=$BQ_LOCATION"`, `-var=nonexistent_unquoted=$BQ_LOCATION`, 1)
			},
			wantSubs: `unknown Terraform variable "nonexistent_unquoted"`,
		},
		{
			name: "unknown_terraform_variable_space_separated",
			mutate: func(s string) string {
				return strings.Replace(s, `-var="location=$BQ_LOCATION"`, `-var "nonexistent_spaced=$BQ_LOCATION"`, 1)
			},
			wantSubs: `unknown Terraform variable "nonexistent_spaced"`,
		},
		{
			name: "unknown_helm_value",
			mutate: func(s string) string {
				return strings.Replace(s, `--set bigquery.dataset="$BQ_DATASET"`, `--set bigquery.nonexistentKey="$BQ_DATASET"`, 1)
			},
			wantSubs: `unknown Helm value "bigquery.nonexistentKey"`,
		},
		{
			name: "missing_helm_location",
			mutate: func(s string) string {
				return strings.Replace(s, " \\\n    --set bigquery.location=\"$BQ_LOCATION\"", "", 1)
			},
			wantSubs: "Helm install command must pass --set bigquery.location",
		},
		{
			name: "missing_smoke_logs_query_only",
			mutate: func(s string) string {
				return smokeLogQueryBlockRE.ReplaceAllString(s, "")
			},
			wantSubs: "smoke block has 0 bq query commands targeting otel_logs_dedup, want 1",
		},
		{
			name: "smoke_log_query_copies_spans_table",
			mutate: func(s string) string {
				return strings.Replace(s,
					"SELECT COUNT(*) AS logs FROM \\`$BQ_PROJECT.$BQ_DATASET.otel_logs_dedup\\`",
					"SELECT COUNT(*) AS logs FROM \\`$BQ_PROJECT.$BQ_DATASET.otel_spans_dedup\\`", 1)
			},
			wantSubs: "smoke block has 0 bq query commands targeting otel_logs_dedup, want 1",
		},
		{
			name: "smoke_one_curl_hardcodes_localhost",
			mutate: func(s string) string {
				return smokeLogURLRE.ReplaceAllString(s, "http://localhost:4318/v1/logs")
			},
			wantSubs: "smoke curl command 2 must target $OTLP_HTTP_URL",
		},
		{
			name: "smoke_reuses_same_trace_id_for_span_and_log",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "$LOG_TRACE_ID", "$SPAN_TRACE_ID")
			},
			wantSubs: "reuse the same traceId variable",
		},
		{
			name: "smoke_log_payload_missing_span_id",
			mutate: func(s string) string {
				return strings.Replace(s, `,"spanId":"$LOG_SPAN_ID"`, "", 1)
			},
			wantSubs: "smoke /v1/logs payload missing shell variable for spanId",
		},
		{
			name: "smoke_missing_span_partition_filter",
			mutate: func(s string) string {
				return strings.Replace(s, "start_time BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND ", "", 1)
			},
			wantSubs: "smoke otel_spans_dedup query must include a start_time partition filter",
		},
		{
			name: "smoke_missing_log_partition_filter",
			mutate: func(s string) string {
				return strings.Replace(s, "timestamp BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND ", "", 1)
			},
			wantSubs: "smoke otel_logs_dedup query must include a timestamp partition filter",
		},
		{
			name: "smoke_missing_cloud_run_proxy",
			mutate: func(s string) string {
				return gcloudRunProxyCmdRE.ReplaceAllString(s, "gcloud run services describe bq-otel-collector")
			},
			wantSubs: "smoke section missing gcloud run services proxy --port=4318",
		},
		{
			name: "smoke_missing_cloud_run_proxy_viewer_iam",
			mutate: func(s string) string {
				s = strings.ReplaceAll(s, "run.services.get", "run.routes.invoke")
				s = strings.ReplaceAll(s, "roles/run.viewer", "roles/run.invoker")
				return s
			},
			wantSubs: "run.services.get",
		},
		{
			name: "smoke_log_curl_missing_data_binary",
			mutate: func(s string) string {
				return smokeLogDataBinaryRE.ReplaceAllString(s, "$1")
			},
			wantSubs: "smoke curl command 2 must pass --data-binary @-",
		},
		{
			name: "smoke_unquoted_inner_auth_args",
			mutate: func(s string) string {
				return strings.Replace(s, `${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}`, `${AUTH_ARGS[@]+${AUTH_ARGS[@]}}`, 1)
			},
			wantSubs: "must pass double-quoted guarded",
		},
		{
			name: "smoke_log_query_mismatched_span_id",
			mutate: func(s string) string {
				return bqLogSpanIDParamRE.ReplaceAllLiteralString(s, `--parameter="span_id::$SPAN_ID"`)
			},
			wantSubs: "smoke /v1/logs uses $LOG_SPAN_ID but otel_logs_dedup queries span_id $SPAN_ID",
		},
		{
			name: "smoke_span_query_wrong_parameter_type",
			mutate: func(s string) string {
				return regexp.MustCompile(`--parameter(?:=|\s+)"?span_id:(?:(?i:STRING))?:\$\{?SPAN_ID\}?"?`).ReplaceAllLiteralString(s, `--parameter="span_id:INT64:$SPAN_ID"`)
			},
			wantSubs: "smoke otel_spans_dedup bq query must pass a default or STRING --parameter for span_id",
		},
		{
			name: "smoke_log_query_missing_span_id_parameter",
			mutate: func(s string) string {
				return bqLogSpanIDParamRE.ReplaceAllLiteralString(s, "")
			},
			wantSubs: "smoke otel_logs_dedup bq query must pass a default or STRING --parameter for span_id",
		},
		{
			name: "smoke_quoted_heredoc_disables_expansion",
			mutate: func(s string) string {
				return smokeLogHeredocRE.ReplaceAllString(s, "$1 <<'EOF'")
			},
			wantSubs: "uses a quoted heredoc delimiter",
		},
		{
			name: "smoke_observed_timestamp_does_not_satisfy_partition_filter",
			mutate: func(s string) string {
				return strings.Replace(s, "WHERE timestamp BETWEEN", "WHERE observed_timestamp BETWEEN", 1)
			},
			wantSubs: "smoke otel_logs_dedup query must include a timestamp partition filter",
		},
		{
			name: "smoke_sql_missing_trace_id_predicate",
			mutate: func(s string) string {
				return strings.Replace(s, "INTERVAL 1 HOUR) AND trace_id=@trace_id AND span_id=@span_id\"\n```", "INTERVAL 1 HOUR) AND span_id=@span_id\"\n```", 1)
			},
			wantSubs: "smoke otel_logs_dedup SQL must filter on trace_id=@trace_id and span_id=@span_id",
		},
		{
			name: "smoke_log_trace_id_aliased_to_span_trace_id",
			mutate: func(s string) string {
				return strings.Replace(s, "LOG_TRACE_ID=$(openssl rand -hex 16)", "LOG_TRACE_ID=$SPAN_TRACE_ID", 1)
			},
			wantSubs: "must each be independently generated",
		},
		{
			name: "smoke_invalid_json_heredoc",
			mutate: func(s string) string {
				return strings.Replace(s, `"severityText":"INFO","body":{"stringValue":"smoke"}}]}]}]}`, `"severityText":"INFO","body":{"stringValue":"smoke"}}]}]}`, 1)
			},
			wantSubs: "heredoc body is not valid JSON",
		},
		{
			name: "smoke_missing_otlp_http_url_default",
			mutate: func(s string) string {
				return smokeOTLPDefaultLineRE.ReplaceAllString(s, "")
			},
			wantSubs: "smoke block must define default OTLP_HTTP_URL",
		},
		{
			name: "smoke_unguarded_auth_args_expansion",
			mutate: func(s string) string {
				return strings.Replace(s, `${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}`, `"${AUTH_ARGS[@]}"`, 1)
			},
			wantSubs: "uses unguarded",
		},
		{
			name: "missing_gke_workload_identity_role_in_command",
			mutate: func(s string) string {
				return gkeRoleArgRE.ReplaceAllString(s, "--role=roles/viewer")
			},
			wantSubs: "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser",
		},
		{
			name: "gke_binding_hardcodes_bq_project_pool",
			mutate: func(s string) string {
				return gkeProjectPoolRE.ReplaceAllLiteralString(s, "$BQ_PROJECT.svc.id.goog")
			},
			wantSubs: "must use a separate cluster-project variable (GKE_PROJECT)",
		},
		{
			name: "gke_binding_missing_gke_project_definition",
			mutate: func(s string) string {
				return gkeProjectAssignLineRE.ReplaceAllString(s, "")
			},
			wantSubs: "GKE Workload Identity binding block must define GKE_PROJECT",
		},
		{
			name: "gke_bullet_missing_deployment_models_link",
			mutate: func(s string) string {
				return strings.Replace(s, "(deployment-models.md#workload-identity-federation-gke)", "(../deploy/README.md#authentication)", 1)
			},
			wantSubs: "GKE Helm bullet must link to deployment-models.md#workload-identity-federation-gke",
		},
		{
			name: "gke_binding_missing_svc_id_goog_pool",
			mutate: func(s string) string {
				return strings.Replace(s, ".svc.id.goog[", ".iam.gserviceaccount.com[", 1)
			},
			wantSubs: "GKE Workload Identity binding command must target a .svc.id.goog[...] member",
		},
		{
			name: "gke_binding_broken_line_wrap_detaches_role",
			mutate: func(s string) string {
				return strings.Replace(s, `"otel-collector@$BQ_PROJECT.iam.gserviceaccount.com" \`, `"otel-collector@$BQ_PROJECT.iam.gserviceaccount.com"`, 1)
			},
			wantSubs: "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser",
		},
		{
			name: "gke_binding_forces_gke_project_to_bq_project",
			mutate: func(s string) string {
				return strings.Replace(s, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, `export GKE_PROJECT="$BQ_PROJECT"`, 1)
			},
			wantSubs: "GKE_PROJECT",
		},
		{
			name: "smoke_block_fenced_as_sh",
			mutate: func(s string) string {
				return regexp.MustCompile("(?m)^```bash\\n((?:export )?OTLP_HTTP_URL=)").ReplaceAllString(s, "```sh\n$1")
			},
			wantSubs: "must be fenced as bash",
		},
		{
			name: "track_b_drops_helm_three_pipelines_caveat",
			mutate: func(s string) string {
				return regexp.MustCompile(`Note that the Helm chart always renders [^\n]+?merged config\. `).ReplaceAllString(s, "")
			},
			wantSubs: "Track B prose must distinguish Helm",
		},
		{
			name: "track_b_drops_standalone_high_vol_example_ref",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "example/otel-collector-high-volume-logs.yaml", "example/otel-collector-config.yml")
			},
			wantSubs: "Track B prose must reference example/otel-collector-high-volume-logs.yaml",
		},
		{
			name: "validate_drops_helm_logs_only_distinction",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Track B (logs-only): add -signals=logs.\n")
			},
			wantSubs: "bq-otel-validate section must scope -signals=logs to standalone/Docker Compose logs-only",
		},
		{
			name: "smoke_drops_standalone_logs_only_scope",
			mutate: func(s string) string {
				return strings.Replace(s, "Standalone / Docker Compose Track B is logs-only", "Track B is logs-only", 1)
			},
			wantSubs: "smoke section must scope Track B logs-only skip guidance to the standalone/Docker Compose config",
		},
		{
			name: "missing_compose_foreground_note",
			mutate: func(s string) string {
				return composeForegroundLineRE.ReplaceAllString(s, "")
			},
			wantSubs: "Docker Compose bullet must note that compose up runs in the foreground",
		},
		{
			name: "missing_validate_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^#[^\n]*-signals=logs[^\n]*\n`).ReplaceAllString(s, "")
			},
			wantSubs: "bq-otel-validate section must show -signals=logs",
		},
		{
			name: "missing_offload_bucket_config_key",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "offload.bucket", "offload.target")
			},
			wantSubs: `missing expected exporter config key "offload.bucket"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(base)
			if mutated == base {
				t.Fatal("mutation did not change quickstart.md")
			}
			curIn := in
			if tc.inMod != nil {
				curIn = tc.inMod(in)
			}
			problems := quickstartProblems(mutated, curIn)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

// swapOnce toggles between two equivalent substrings (a -> b if a is present,
// otherwise b -> a) so equivalence variants keep working regardless of which
// form the checked-in document currently uses.
func swapOnce(s, a, b string) string {
	if strings.Contains(s, a) {
		return strings.Replace(s, a, b, 1)
	}
	if strings.Contains(s, b) {
		return strings.Replace(s, b, a, 1)
	}
	return s
}

func TestQuickstartRejectsMutations(t *testing.T) {
	in := loadQuickstartInputs(t)
	base := docsNormalizeEOL(testsupport.ReadRepoText(t, quickstartRelPath))
	wantTag, err := expectedHelmImageTag(in.helmValues, in.helmChart)
	if err != nil {
		t.Fatalf("expectedHelmImageTag: %v", err)
	}
	bumpedTag := "0.3.0"
	if bumpedTag == wantTag {
		bumpedTag = "0.4.0"
	}
	imgRef := "ghcr.io/googlecloudplatform/bq-otel-collector:" + wantTag

	t.Run("real_repo_doc", func(t *testing.T) {
		verifyQuickstartMutations(t, base, in)
	})

	otlpPlainAssignRE := regexp.MustCompile(`(?m)^OTLP_HTTP_URL=`)
	otlpExportAssignRE := regexp.MustCompile(`(?m)^export OTLP_HTTP_URL=`)

	variants := []struct {
		name      string
		transform func(string) string
		inMod     func(quickstartInputs) quickstartInputs
	}{
		{
			name: "variant_prose_and_comment_rewording",
			transform: func(s string) string {
				s = swapOnce(s, "(it must already exist before running Terraform)", "(use a pre-existing GCS bucket before running Terraform)")
				s = swapOnce(s, "dataset: false                # Disable auto_create when Terraform owns tables/views", "dataset: false")
				// Toggle only the NOTE occurrence so the Cloud Run inline-code
				// image reference remains available for inline-code negative
				// controls and the transform stays strictly self-inverse.
				s = swapOnce(s, "release image `"+imgRef+"` or build", "release image "+imgRef+". Or build")
				return s
			},
		},
		{
			name: "variant_start_instead_of_either_run",
			transform: func(s string) string {
				return swapOnce(s, "either run `gcloud run services proxy", "start `gcloud run services proxy")
			},
		},
		{
			name: "variant_export_and_braced_otlp_http_url",
			transform: func(s string) string {
				if otlpPlainAssignRE.MatchString(s) {
					s = otlpPlainAssignRE.ReplaceAllLiteralString(s, "export OTLP_HTTP_URL=")
				} else if otlpExportAssignRE.MatchString(s) {
					s = otlpExportAssignRE.ReplaceAllLiteralString(s, "OTLP_HTTP_URL=")
				}
				s = swapOnce(s, `"$OTLP_HTTP_URL/v1/logs"`, `"${OTLP_HTTP_URL}/v1/logs"`)
				return s
			},
		},
		{
			name: "variant_wrapped_offload_bucket_bullet",
			transform: func(s string) string {
				return swapOnce(s, ", and set `offload.bucket`", ",\n  and set `offload.bucket`")
			},
		},
		{
			name: "variant_bq_explicit_string_parameter_type",
			transform: func(s string) string {
				s = swapOnce(s, `--parameter="trace_id::$SPAN_TRACE_ID"`, `--parameter="trace_id:STRING:$SPAN_TRACE_ID"`)
				s = swapOnce(s, `--parameter="span_id::$SPAN_ID"`, `--parameter="span_id:STRING:$SPAN_ID"`)
				s = swapOnce(s, `--parameter="trace_id::$LOG_TRACE_ID"`, `--parameter="trace_id:STRING:$LOG_TRACE_ID"`)
				s = swapOnce(s, `--parameter="span_id::$LOG_SPAN_ID"`, `--parameter="span_id:STRING:$LOG_SPAN_ID"`)
				return s
			},
		},
		{
			name: "variant_gke_braced_project_and_spaced_role",
			transform: func(s string) string {
				s = swapOnce(s, "--role=roles/iam.workloadIdentityUser", "--role roles/iam.workloadIdentityUser")
				s = swapOnce(s, "$GKE_PROJECT.svc.id.goog", "${GKE_PROJECT}.svc.id.goog")
				return s
			},
		},
		{
			name: "variant_simultaneous_version_bump",
			transform: func(s string) string {
				return strings.ReplaceAll(s, imgRef, "ghcr.io/googlecloudplatform/bq-otel-collector:"+bumpedTag)
			},
			inMod: func(orig quickstartInputs) quickstartInputs {
				cp := orig
				cp.helmValues = map[string]any{
					"image":    map[string]any{"tag": bumpedTag},
					"bigquery": orig.helmValues["bigquery"],
				}
				cp.helmChart = map[string]any{
					"appVersion": bumpedTag,
				}
				return cp
			},
		},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			variantDoc := v.transform(base)
			if variantDoc == base {
				t.Fatalf("variant %s did not modify quickstart.md", v.name)
			}
			variantIn := in
			if v.inMod != nil {
				variantIn = v.inMod(in)
			}
			verifyQuickstartMutations(t, variantDoc, variantIn)
		})
	}

	t.Run("variant_compose_detached_without_foreground_note", func(t *testing.T) {
		for _, flag := range []string{"-d", "--detach"} {
			detached := strings.Replace(base, "docker compose -f example/docker-compose.yml up --build", "docker compose -f example/docker-compose.yml up "+flag+" --build", 1)
			detached = composeForegroundLineRE.ReplaceAllString(detached, "")
			if detached == base {
				t.Fatalf("detached variant (%s) did not change quickstart.md", flag)
			}
			if probs := quickstartProblems(detached, in); len(probs) != 0 {
				t.Errorf("detached compose up (%s) without foreground note unexpectedly rejected: %v", flag, probs)
			}
			// Dropping -d/--detach while still omitting the foreground note must fail.
			foreground := strings.Replace(detached, " up "+flag+" --build", " up --build", 1)
			if probs := quickstartProblems(foreground, in); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "Docker Compose bullet must note that compose up runs in the foreground")
			}) {
				t.Errorf("foreground compose up without foreground note not rejected after dropping %s: %v", flag, probs)
			}
		}
		// A later command's -d flag after a semicolon must not count as detached compose up.
		semicolonTrick := strings.Replace(base, "docker compose -f example/docker-compose.yml up --build", "docker compose -f example/docker-compose.yml up --build; echo -d", 1)
		semicolonTrick = composeForegroundLineRE.ReplaceAllString(semicolonTrick, "")
		if probs := quickstartProblems(semicolonTrick, in); !slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "Docker Compose bullet must note that compose up runs in the foreground")
		}) {
			t.Errorf("foreground compose up followed by `; echo -d` unexpectedly treated as detached: %v", probs)
		}
	})

	// Prove that adopting all equivalent doc edits at once in quickstart.md still
	// keeps every bidirectional variant active (strictly self-inverse, zero no-op
	// guard failures) AND every negative control in verifyQuickstartMutations still
	// mutates and fires cleanly.
	t.Run("all_equivalent_edits_adopted_bidirectional_variants_stay_green", func(t *testing.T) {
		bidirectional := variants[:6]
		adopted := base
		for _, v := range bidirectional {
			if roundTrip := v.transform(v.transform(base)); roundTrip != base {
				t.Fatalf("bidirectional variant %s is not self-inverse on base quickstart.md", v.name)
			}
			adopted = v.transform(adopted)
		}
		if adopted == base {
			t.Fatal("combined equivalent edits did not change quickstart.md")
		}
		for _, p := range quickstartProblems(adopted, in) {
			t.Errorf("combined equivalent doc rejected: %s", p)
		}
		for _, v := range bidirectional {
			toggled := v.transform(adopted)
			if toggled == adopted {
				t.Fatalf("bidirectional variant %s became a no-op after adopting equivalent edits", v.name)
			}
			for _, p := range quickstartProblems(toggled, in) {
				t.Errorf("toggled bidirectional variant %s rejected: %s", v.name, p)
			}
		}
		verifyQuickstartMutations(t, adopted, in)
	})
}
