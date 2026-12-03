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
	markdownLinkRE          = regexp.MustCompile(`!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	htmlAnchorIDRE          = regexp.MustCompile(`<a\s+(?:id|name)="([^"]+)"`)
	tfVarDeclRE             = regexp.MustCompile(`(?m)^variable\s+"([A-Za-z0-9_]+)"\s*\{`)
	tfVarUsageRE            = regexp.MustCompile(`(?:^|[\s(` + "`" + `])-var(?:=|\s+)(?:"|')?([A-Za-z0-9_]+)=`)
	helmSetUsageRE          = regexp.MustCompile(`--set(?:\s+|=)([A-Za-z0-9_.-]+)=`)
	cliGoRunCmdRE           = regexp.MustCompile(`go\s+run\s+\./(cmd/bq-[a-z-]+)\b(.*)$`)
	cliFlagTokenRE          = regexp.MustCompile(`(?:^|[\s(` + "`" + `])--?([a-z][a-z0-9-]*)(?:=|\b)`)
	cdDeployTerraform       = regexp.MustCompile(`(?m)^\s*cd\s+deploy/terraform\b`)
	validateChecksArg       = regexp.MustCompile(`-checks=([a-z,-]+)`)
	fencedCodeHeaderRE      = regexp.MustCompile("^```([A-Za-z0-9_-]*)\\s*$")
	collectorImageRefRE     = regexp.MustCompile(`ghcr\.io/googlecloudplatform/bq-otel-collector(?::([^\s` + "`" + `"'(),;]+))?`)
	heredocStartRE          = regexp.MustCompile(`<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)(['"]?)`)
	jsonTraceIDVarRE        = regexp.MustCompile(`"traceId"\s*:\s*"(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	jsonSpanIDVarRE         = regexp.MustCompile(`"spanId"\s*:\s*"(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	bqTraceIDParamRE        = regexp.MustCompile(`--parameter="trace_id:(?:STRING)?:(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	bqSpanIDParamRE         = regexp.MustCompile(`--parameter="span_id:(?:STRING)?:(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	bucketPreexistRE        = regexp.MustCompile(`(?i)(must\s+(already\s+)?exist|already\s+exists?|pre-?exist(?:ing)?|existing\s+[^.\n]*bucket|create\s+(?:a|the)\s+[^.\n]*bucket\s+first)`)
	trackBAutoCreateRE      = regexp.MustCompile(`(?m)^    auto_create:\n(?:      [^\n]*\n)+`)
	otlpURLVarUsageRE       = regexp.MustCompile(`\$\{?OTLP_HTTP_URL\}?/`)
	otlpURLDefaultRE        = regexp.MustCompile(`(?m)^(?:export\s+)?OTLP_HTTP_URL="?\$\{OTLP_HTTP_URL:-http://localhost:4318\}"?\s*$`)
	guardedAuthArgsRE       = regexp.MustCompile(`\$\{AUTH_ARGS\[@\]\+"\$\{AUTH_ARGS\[@\]\}"\}`)
	unguardedAuthArgsRE     = regexp.MustCompile(`(?:^|\s)"\$\{AUTH_ARGS\[@\]\}"(?:\s|$)`)
	curlDataBinaryRE        = regexp.MustCompile(`(?:^|\s)--data-binary(?:\s+|=)@-(?:\s|$)`)
	sqlStartTimeColRE       = regexp.MustCompile(`\bstart_time\b`)
	sqlTimestampColRE       = regexp.MustCompile(`\btimestamp\b`)
	sqlTraceIDPredRE        = regexp.MustCompile(`\btrace_id\s*=\s*@trace_id\b`)
	sqlSpanIDPredRE         = regexp.MustCompile(`\bspan_id\s*=\s*@span_id\b`)
	bareTFCommandRE         = regexp.MustCompile(`(?m)^\s*terraform\s+(init|apply|state)\b`)
	shellVarAssignRE        = regexp.MustCompile(`([A-Z][A-Z0-9_]*)=([^;\n]+)`)
	shellVarTokenRE         = regexp.MustCompile(`\$\{?[A-Z][A-Z0-9_]*\}?`)
	gcloudRunProxyCmdRE     = regexp.MustCompile("gcloud run services proxy [^`\\n]+--port=4318")
	hexIDRE                 = regexp.MustCompile(`^[0-9a-f]+$`)
	gkeProjectAssignRE      = regexp.MustCompile(`(?m)^\s*(?:export\s+)?GKE_PROJECT=`)
	smokeLogURLRE           = regexp.MustCompile(`"\$\{?OTLP_HTTP_URL\}?/v1/logs"`)
	smokeLogDataBinaryRE    = regexp.MustCompile(`--data-binary @- ("\$\{?OTLP_HTTP_URL\}?/v1/logs")`)
	smokeLogHeredocRE       = regexp.MustCompile(`("\$\{?OTLP_HTTP_URL\}?/v1/logs")\s+<<EOF`)
	smokeLogQueryBlockRE    = regexp.MustCompile(`(?m)^(?:#[^\n]*\n)?bq query[^\n]*\\\n[^\n]*\$LOG_TRACE_ID[^\n]*\\\n[^\n]*otel_logs_dedup[^\n]*\n`)
	smokeOTLPDefaultLineRE  = regexp.MustCompile(`(?m)^(?:export\s+)?OTLP_HTTP_URL=[^\n]*\n`)
	gkeRoleArgRE            = regexp.MustCompile(`--role(?:=|\s+)roles/iam\.workloadIdentityUser`)
	gkeProjectPoolRE        = regexp.MustCompile(`\$\{?GKE_PROJECT\}?\.svc\.id\.goog`)
	gkeProjectAssignLineRE  = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?GKE_PROJECT=[^\n]*\n`)
	bqLogSpanIDParamRE      = regexp.MustCompile(`--parameter="span_id:(?:STRING)?:\$\{?LOG_SPAN_ID\}?"`)
	composeForegroundLineRE = regexp.MustCompile(`(?m)^  [^\n]*(?:foreground|second shell)[^\n]*\n`)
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

func extractFencedBlocks(doc string) []fencedBlock {
	var blocks []fencedBlock
	var buf strings.Builder
	var proseBuf strings.Builder
	inFence := false
	prevWasBlank := false
	lang := ""
	for _, line := range docsLines(doc) {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if m := fencedCodeHeaderRE.FindStringSubmatch(trimmed); m != nil {
				inFence = true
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
		if trimmed == "```" {
			inFence = false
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
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return blocks
}

func stripFencedBlocks(doc string) string {
	var out strings.Builder
	inFence := false
	for _, line := range docsLines(doc) {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if fencedCodeHeaderRE.MatchString(trimmed) {
				inFence = true
				continue
			}
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}
		if trimmed == "```" {
			inFence = false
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
	for _, line := range docsLines(doc) {
		trimmed := strings.TrimSpace(line)
		if !inFence && fencedCodeHeaderRE.MatchString(trimmed) {
			inFence = true
			continue
		}
		if inFence {
			if trimmed == "```" {
				inFence = false
			}
			continue
		}
		for _, m := range htmlAnchorIDRE.FindAllStringSubmatch(line, -1) {
			anchors[m[1]] = true
		}
		if !strings.HasPrefix(trimmed, "#") {
			continue
		}
		heading := strings.TrimLeft(trimmed, "#")
		if heading == trimmed || !strings.HasPrefix(heading, " ") {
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

func validateSmokeSection(block fencedBlock) []string {
	var problems []string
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
				spanQueryTraceVar = m[1]
			}
			if m := bqSpanIDParamRE.FindStringSubmatch(q); m != nil {
				spanQuerySpanVar = m[1]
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
				logQueryTraceVar = m[1]
			}
			if m := bqSpanIDParamRE.FindStringSubmatch(q); m != nil {
				logQuerySpanVar = m[1]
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
// fenced code block or an inline-code backtick span on its line (e.g. both
// `ghcr.io/...:0.2.0.` and `docker pull ghcr.io/...:0.2.0.`).
func isInsideCode(doc string, pos int) bool {
	// Check whether pos is inside a fenced code block.
	inFence := false
	lineStart := 0
	for i := 0; i < pos; i++ {
		if doc[i] == '\n' {
			line := strings.TrimSpace(doc[lineStart:i])
			if !inFence && fencedCodeHeaderRE.MatchString(line) {
				inFence = true
			} else if inFence && line == "```" {
				inFence = false
			}
			lineStart = i + 1
		}
	}
	if inFence {
		return true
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
		joined := strings.Join(strings.Fields(strings.ReplaceAll(b.body, "\\\n", " ")), " ")
		if !strings.Contains(joined, "--role=roles/iam.workloadIdentityUser") && !strings.Contains(joined, "--role roles/iam.workloadIdentityUser") {
			problems = append(problems, "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser")
		}
		if !strings.Contains(joined, ".svc.id.goog[") {
			problems = append(problems, "GKE Workload Identity binding command must target a .svc.id.goog[...] member")
		}
		if strings.Contains(joined, "$BQ_PROJECT.svc.id.goog") || strings.Contains(joined, "${BQ_PROJECT}.svc.id.goog") || !gkeProjectPoolRE.MatchString(joined) {
			problems = append(problems, "GKE Workload Identity binding command must use a separate cluster-project variable (GKE_PROJECT) for .svc.id.goog rather than hardcoding BQ_PROJECT")
		}
		if !gkeProjectAssignRE.MatchString(b.body) {
			problems = append(problems, "GKE Workload Identity binding block must define GKE_PROJECT (e.g. export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\")")
		}
	}
	if gkeBindingCount != 1 {
		problems = append(problems, fmt.Sprintf("docs/quickstart.md has %d GKE Workload Identity gcloud binding blocks, want 1", gkeBindingCount))
	}

	composeBullet := findBulletContaining(doc, "example/docker-compose.yml")
	if composeBullet == "" {
		problems = append(problems, "docs/quickstart.md missing Docker Compose bullet")
	} else if !strings.Contains(composeBullet, "foreground") && !strings.Contains(composeBullet, "second shell") {
		problems = append(problems, "Docker Compose bullet must note that compose up runs in the foreground (use a second shell or -d)")
	}

	return problems
}

func deployReadmeTerraformCDProblems(readme string) []string {
	var problems []string
	for i, b := range extractFencedBlocks(docsNormalizeEOL(readme)) {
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
	mutatedStateRM := strings.Replace(readme, "terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'", "terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'", 1)
	if mutatedStateRM == readme {
		t.Fatal("bare state rm mutation did not change deploy/README.md")
	}
	if probs := deployReadmeTerraformCDProblems(mutatedStateRM); len(probs) == 0 {
		t.Fatal("expected deployReadmeTerraformCDProblems to reject bare terraform state rm")
	}
}

type recordedInvocation struct {
	args []string
	body string
}

func runQuickstartSmokeScript(t *testing.T, script string, extraEnv []string) (curls []recordedInvocation, bqs []recordedInvocation) {
	t.Helper()
	recDir := t.TempDir()
	homeDir := t.TempDir()

	// Define curl, bq, gcloud, and sleep as bash functions inside the script
	// (no executables written under t.TempDir, so noexec-mounted temp dirs work)
	// and run bash with --noprofile --norc plus a minimal hermetic environment.
	wrappedScript := `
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

	cmd := exec.Command("bash", "--noprofile", "--norc", "-c", wrappedScript)
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"SMOKE_REC_DIR=" + recDir,
		"BQ_PROJECT=my-project",
		"BQ_DATASET=otel",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("smoke script failed: %v\noutput:\n%s", err, string(out))
	}

	readRecords := func(prefix string) []recordedInvocation {
		var out []recordedInvocation
		for i := 1; ; i++ {
			argsPath := filepath.Join(recDir, prefix+"_"+strconv.Itoa(i)+".args")
			rawArgs, err := os.ReadFile(argsPath)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				t.Fatalf("reading %s: %v", argsPath, err)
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
		return out
	}

	return readRecords("curl"), readRecords("bq")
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
	var smokeScript string
	for _, b := range extractFencedBlocks(doc) {
		if (b.lang == "bash" || b.lang == "sh") && strings.Contains(b.body, "curl ") && strings.Contains(b.body, "bq query ") {
			smokeScript = b.body
			break
		}
	}
	if smokeScript == "" {
		t.Fatal("smoke bash block not found in docs/quickstart.md")
	}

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
		curls, bqs := runQuickstartSmokeScript(t, smokeScript, nil)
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
		if !slices.Contains(bqs[0].args, "--parameter=trace_id::"+spanTraceID) || !slices.Contains(bqs[0].args, "--parameter=span_id::"+spanID) {
			t.Errorf("bq #1 args %q missing span trace_id/span_id parameters", bqs[0].args)
		}
		if !slices.Contains(bqs[1].args, "--parameter=trace_id::"+logTraceID) || !slices.Contains(bqs[1].args, "--parameter=span_id::"+logSpanID) {
			t.Errorf("bq #2 args %q missing log trace_id/span_id parameters", bqs[1].args)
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
		curls, bqs := runQuickstartSmokeScript(t, authScript, []string{"OTLP_HTTP_URL=" + runURL})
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
		brokenCurls, _ := runQuickstartSmokeScript(t, brokenAuthScript, []string{"OTLP_HTTP_URL=" + runURL})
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
			name: "fenced_code_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "terraform -chdir=deploy/terraform init", "docker pull "+imgRef+".\nterraform -chdir=deploy/terraform init", 1)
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
				s = swapOnce(s, "`"+imgRef+"`", imgRef+".")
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

	// Prove that adopting all equivalent doc edits at once in quickstart.md still
	// keeps every bidirectional variant active (zero no-op guard failures) and green.
	t.Run("all_equivalent_edits_adopted_bidirectional_variants_stay_green", func(t *testing.T) {
		adopted := base
		for _, v := range variants[:4] {
			adopted = v.transform(adopted)
		}
		if adopted == base {
			t.Fatal("combined equivalent edits did not change quickstart.md")
		}
		for _, p := range quickstartProblems(adopted, in) {
			t.Errorf("combined equivalent doc rejected: %s", p)
		}
		for _, v := range variants[:4] {
			toggled := v.transform(adopted)
			if toggled == adopted {
				t.Fatalf("bidirectional variant %s became a no-op after adopting equivalent edits", v.name)
			}
			for _, p := range quickstartProblems(toggled, in) {
				t.Errorf("toggled bidirectional variant %s rejected: %s", v.name, p)
			}
		}
	})
}
