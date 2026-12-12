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

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	promAlertsRulePath      = "deploy/alerts/prometheus-rules.yaml"
	promAlertsReadmePath    = "deploy/alerts/README.md"
	promConfigInventoryPath = "docs/config-inventory.md"
	promAlertsRunbookPfx    = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/"
	promExporterFilter      = "bigquery(/.*)?"
)

type promAlertRuleFile struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name   string            `yaml:"name"`
		Labels map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Groups []promAlertRuleGroup `yaml:"groups"`
	} `yaml:"spec"`
}

type promAlertRuleGroup struct {
	Name     string          `yaml:"name"`
	Interval string          `yaml:"interval"`
	Rules    []promAlertRule `yaml:"rules"`
}

type promAlertRule struct {
	Alert       string            `yaml:"alert"`
	Record      string            `yaml:"record"`
	Expr        string            `yaml:"expr"`
	For         string            `yaml:"for"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

type promAlertHelperSpec struct {
	kind    string // "gauge" or "counter"
	pattern string
	attrs   []string
}

var (
	promAlertDurationRE       = regexp.MustCompile(`^(?:[0-9]+(?:ms|s|m|h|d|w|y))+$`)
	promAlertZeroDurRE        = regexp.MustCompile(`^(?:0+(?:ms|s|m|h|d|w|y))+$`)
	promAlertNameRE           = regexp.MustCompile(`^BigQueryExporter[A-Z][A-Za-z0-9]+$`)
	promAlertSelectorRE       = regexp.MustCompile(`\{__name__=~"([^"]*)"((?:, *[a-z_]+(?:=|=~|!=|!~)"[^"]*")*)\}`)
	promAlertMatcherRE        = regexp.MustCompile(`, *([a-z_]+)(=|=~|!=|!~)"([^"]*)"`)
	promAlertOptGroupRE       = regexp.MustCompile(`\(_[a-z]+\)\?`)
	promAlertByClauseRE       = regexp.MustCompile(`\bby *\(([a-z_, ]*)\)`)
	promAlertOnClauseRE       = regexp.MustCompile(`\bon *\(([a-z_, ]*)\)`)
	promAlertIgnoringClauseRE = regexp.MustCompile(`\bignoring *\(([a-z_, ]*)\)`)
	promAlertTmplLabelRE      = regexp.MustCompile(`\{\{ *\$labels\.([a-z_]+) *\}\}`)
	promAlertTmplBlockRE      = regexp.MustCompile(`\{\{[^{}]*\}\}`)
	promAlertOtelWordRE       = regexp.MustCompile(`\botelcol_[A-Za-z0-9_]+\b`)
	promAlertRangeTailRE      = regexp.MustCompile(`^\[([0-9]+(?:ms|s|m|h|d|w|y))\]\)`)
	promConfigKeyRowRE        = regexp.MustCompile("^\\| `([a-z0-9_.]+)` \\|")
	promDottedConfigTokenRE   = regexp.MustCompile(`[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+`)

	// Allowlisted upstream OpenTelemetry Collector exporterhelper queue metrics.
	promAlertAllowedHelperMetrics = map[string]promAlertHelperSpec{
		"otelcol_exporter_queue_size": {
			kind:    "gauge",
			pattern: "otelcol_exporter_queue_size",
			attrs:   []string{"data_type"},
		},
		"otelcol_exporter_queue_capacity": {
			kind:    "gauge",
			pattern: "otelcol_exporter_queue_capacity",
			attrs:   []string{"data_type"},
		},
		"otelcol_exporter_enqueue_failed_spans": {
			kind:    "counter",
			pattern: "otelcol_exporter_enqueue_failed_spans(_total)?",
		},
		"otelcol_exporter_enqueue_failed_log_records": {
			kind:    "counter",
			pattern: "otelcol_exporter_enqueue_failed_log_records(_total)?",
		},
		"otelcol_exporter_enqueue_failed_metric_points": {
			kind:    "counter",
			pattern: "otelcol_exporter_enqueue_failed_metric_points(_total)?",
		},
	}

	promAlertStandardTargetLabels = map[string]bool{
		"job":      true,
		"instance": true,
	}

	// Required failure-mode coverage across deploy/alerts/prometheus-rules.yaml.
	promAlertRequiredMetrics = []string{
		"otelcol_exporter_queue_size",
		"otelcol_exporter_queue_capacity",
		"otelcol_exporter_enqueue_failed_spans",
		"otelcol_exporter_enqueue_failed_log_records",
		"otelcol_exporter_enqueue_failed_metric_points",
		"otelcol_exporter_bigquery_backpressure_level",
		"otelcol_exporter_bigquery_retries",
		"otelcol_exporter_bigquery_rejected_rows",
		"otelcol_exporter_bigquery_quarantined_rows",
		"otelcol_exporter_bigquery_quarantine_failed_rows",
		"otelcol_exporter_bigquery_offload_errors",
		"otelcol_exporter_bigquery_stream_retirements",
		"otelcol_exporter_bigquery_unresolved_results",
		"otelcol_exporter_bigquery_timeouts_after_dispatch",
	}
)

func promAlertCheckBalanced(expr string) string {
	var stack []byte
	inString := false
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '(', '[', '{':
			stack = append(stack, c)
		case ')', ']', '}':
			var want byte
			switch c {
			case ')':
				want = '('
			case ']':
				want = '['
			case '}':
				want = '{'
			}
			if len(stack) == 0 || stack[len(stack)-1] != want {
				return fmt.Sprintf("unbalanced closing %q at byte %d", c, i)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if inString {
		return "unterminated double-quoted string literal"
	}
	if len(stack) > 0 {
		return fmt.Sprintf("unclosed %q in PromQL expression", stack[len(stack)-1])
	}
	return ""
}

func promAlertValidateExpr(
	alertName string,
	expr string,
	annotations map[string]string,
	md *dashMetadata,
	seenMetrics map[string]bool,
) []string {
	var problems []string
	prefix := fmt.Sprintf("%s: alert %s", promAlertsRulePath, alertName)

	if strings.TrimSpace(expr) == "" {
		return []string{prefix + ": expr must not be empty"}
	}
	if msg := promAlertCheckBalanced(expr); msg != "" {
		problems = append(problems, fmt.Sprintf("%s: %s", prefix, msg))
	}

	locs := promAlertSelectorRE.FindAllStringSubmatchIndex(expr, -1)
	if len(locs) == 0 {
		return append(problems, prefix+`: expr contains no {__name__=~"..."} metric selector`)
	}

	// Reject any bare otelcol_* identifier outside {__name__=~"..."} selectors so
	// no rule can bypass selector suffix and attribute checks.
	stripped := promAlertSelectorRE.ReplaceAllString(expr, "SEL")
	for _, bare := range promAlertOtelWordRE.FindAllString(stripped, -1) {
		problems = append(problems, fmt.Sprintf("%s: bare metric identifier %q must use a {__name__=~\"...\"} selector", prefix, bare))
	}

	allowedGroupLabels := map[string]bool{
		"job":      true,
		"instance": true,
	}
	allHelperMetrics := true

	for _, loc := range locs {
		pattern := expr[loc[2]:loc[3]]
		matchers := expr[loc[4]:loc[5]]
		baseName := strings.TrimSuffix(promAlertOptGroupRE.ReplaceAllString(pattern, ""), "_bucket")
		seenMetrics[baseName] = true

		var kind string
		var wantPattern string
		var declaredAttrs []string
		isHelperMetric := false

		switch {
		case strings.HasPrefix(baseName, testsupport.PromMetricPrefix):
			allHelperMetrics = false
			m, ok := md.Telemetry.Metrics[baseName]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: references undeclared BigQuery exporter metric %q (absent from metadata.yaml)", prefix, baseName))
				continue
			}
			kind = m.kind()
			wantPattern = m.promPattern(baseName)
			declaredAttrs = m.Attributes
			if kind == "histogram" {
				allowedGroupLabels["le"] = true
			}
		default:
			spec, ok := promAlertAllowedHelperMetrics[baseName]
			if !ok {
				allHelperMetrics = false
				problems = append(problems, fmt.Sprintf("%s: references unallowlisted metric %q", prefix, baseName))
				continue
			}
			isHelperMetric = true
			kind = spec.kind
			wantPattern = spec.pattern
			declaredAttrs = spec.attrs
		}

		if pattern != wantPattern {
			problems = append(problems, fmt.Sprintf("%s: selector pattern %q for %s must be %q", prefix, pattern, baseName, wantPattern))
		}
		for _, a := range declaredAttrs {
			allowedGroupLabels[a] = true
		}

		hasExporterScope := false
		for _, mm := range promAlertMatcherRE.FindAllStringSubmatch(matchers, -1) {
			lbl, op, val := mm[1], mm[2], mm[3]
			if lbl == "exporter" {
				if !isHelperMetric {
					problems = append(problems, fmt.Sprintf("%s: metric %s filters on undeclared attribute %q (only exporterhelper series carry exporter)", prefix, baseName, lbl))
					continue
				}
				if op == "=~" && val == promExporterFilter {
					hasExporterScope = true
				}
				continue
			}
			if promAlertStandardTargetLabels[lbl] {
				continue
			}
			if isHelperMetric {
				if !slices.Contains(declaredAttrs, lbl) {
					problems = append(problems, fmt.Sprintf("%s: helper metric %s filters on unsupported label %q", prefix, baseName, lbl))
				}
				continue
			}
			if !slices.Contains(declaredAttrs, lbl) {
				problems = append(problems, fmt.Sprintf("%s: metric %s filters on undeclared attribute %q (metadata.yaml attributes: %v)", prefix, baseName, lbl, declaredAttrs))
				continue
			}
			vals := []string{val}
			if op == "=~" || op == "!~" {
				vals = strings.Split(val, "|")
			}
			if enum := md.Attributes[lbl].Enum; len(enum) > 0 {
				for _, v := range vals {
					if !slices.Contains(enum, v) {
						problems = append(problems, fmt.Sprintf("%s: metric %s filters %s %s %q, which is not in metadata.yaml enum %v", prefix, baseName, lbl, op, v, enum))
					}
				}
			}
		}
		if isHelperMetric && !hasExporterScope {
			problems = append(problems, fmt.Sprintf("%s: shared exporterhelper metric %s must filter exporter=~%q", prefix, baseName, promExporterFilter))
		}

		before := strings.TrimRight(expr[:loc[0]], " \t\n")
		after := strings.TrimLeft(expr[loc[1]:], " \t\n")
		hasRateFn := false
		for _, fn := range []string{"rate(", "increase("} {
			if strings.HasSuffix(before, fn) {
				prefixIdx := len(before) - len(fn)
				if prefixIdx == 0 || !isPromIdentChar(before[prefixIdx-1]) {
					hasRateFn = true
					break
				}
			}
		}
		rangeMatch := promAlertRangeTailRE.FindStringSubmatch(after)
		isRated := hasRateFn && rangeMatch != nil
		if rangeMatch != nil && (!promAlertDurationRE.MatchString(rangeMatch[1]) || promAlertZeroDurRE.MatchString(rangeMatch[1])) {
			problems = append(problems, fmt.Sprintf("%s: invalid range duration [%s] on %s", prefix, rangeMatch[1], baseName))
		}

		wantRated := kind == "counter" || kind == "histogram"
		if wantRated && !isRated {
			problems = append(problems, fmt.Sprintf("%s: %s is a %s and must be wrapped in rate(...[<duration>]) or increase(...[<duration>])", prefix, baseName, kind))
		}
		if !wantRated && (hasRateFn || rangeMatch != nil) {
			problems = append(problems, fmt.Sprintf("%s: %s is a %s and must not be wrapped in rate() or increase()", prefix, baseName, kind))
		}
	}

	if allHelperMetrics {
		allowedGroupLabels["exporter"] = true
	}

	preservedLabels := map[string]bool{}
	haveFirstBy := false
	var firstByKey string
	var firstByRaw string
	hasVectorMatch := promAlertOnClauseRE.MatchString(stripped) || promAlertIgnoringClauseRE.MatchString(stripped)
	byMatches := promAlertByClauseRE.FindAllStringSubmatch(stripped, -1)
	if !hasVectorMatch && len(locs) > 1 && len(byMatches) != len(locs) {
		problems = append(problems, fmt.Sprintf("%s: multi-selector expression has %d by (...) clauses for %d metric selectors without on/ignoring vector matching", prefix, len(byMatches), len(locs)))
	}
	for _, m := range byMatches {
		var clauseLabels []string
		for _, raw := range strings.Split(m[1], ",") {
			lbl := strings.TrimSpace(raw)
			if lbl == "" {
				continue
			}
			clauseLabels = append(clauseLabels, lbl)
			preservedLabels[lbl] = true
			if !allowedGroupLabels[lbl] {
				problems = append(problems, fmt.Sprintf("%s: groups by undeclared label %q", prefix, lbl))
			}
		}
		slices.Sort(clauseLabels)
		clauseLabels = slices.Compact(clauseLabels)
		byKey := strings.Join(clauseLabels, ",")
		if !haveFirstBy {
			haveFirstBy = true
			firstByKey = byKey
			firstByRaw = m[1]
		} else if !hasVectorMatch && byKey != firstByKey {
			problems = append(problems, fmt.Sprintf("%s: inconsistent by (...) label sets (%q vs %q) without on/ignoring vector matching", prefix, firstByRaw, m[1]))
		}
	}
	for _, m := range promAlertOnClauseRE.FindAllStringSubmatch(stripped, -1) {
		for _, raw := range strings.Split(m[1], ",") {
			lbl := strings.TrimSpace(raw)
			if lbl != "" && !allowedGroupLabels[lbl] {
				problems = append(problems, fmt.Sprintf("%s: joins on undeclared label %q", prefix, lbl))
			}
		}
	}

	for _, annKey := range []string{"summary", "description"} {
		for _, m := range promAlertTmplLabelRE.FindAllStringSubmatch(annotations[annKey], -1) {
			lbl := m[1]
			if !preservedLabels[lbl] {
				problems = append(problems, fmt.Sprintf("%s: annotation %s references {{ $labels.%s }}, which is not preserved in by (...)", prefix, annKey, lbl))
			}
		}
	}

	return problems
}

func isPromIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isPromConfigTokenNeighbor(b byte) bool {
	return isPromIdentChar(b) || b == '.' || b == '/' || b == '-' || b == '$' || b == '@'
}

func promAlertParseConfigInventory(doc string) (validKeys, configRoots map[string]bool) {
	validKeys = map[string]bool{}
	configRoots = map[string]bool{}
	inKeysSection := false
	for _, line := range strings.Split(doc, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "## Keys":
			inKeysSection = true
			continue
		case strings.HasPrefix(trimmed, "## ") && inKeysSection:
			return validKeys, configRoots
		case !inKeysSection:
			continue
		}
		if m := promConfigKeyRowRE.FindStringSubmatch(trimmed); m != nil {
			key := m[1]
			validKeys[key] = true
			root, _, _ := strings.Cut(key, ".")
			configRoots[root] = true
		}
	}
	return validKeys, configRoots
}

func promAlertValidateConfigRefs(scope, text string, validKeys, configRoots map[string]bool) []string {
	var problems []string
	scrubbed := promAlertTmplBlockRE.ReplaceAllString(text, " ")
	for _, loc := range promDottedConfigTokenRE.FindAllStringIndex(scrubbed, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && isPromConfigTokenNeighbor(scrubbed[start-1]) {
			continue
		}
		if end < len(scrubbed) {
			next := scrubbed[end]
			if next == '.' {
				// Treat a trailing period as sentence punctuation unless another
				// identifier character follows (e.g. a malformed trailing segment).
				if end+1 < len(scrubbed) && isPromIdentChar(scrubbed[end+1]) {
					continue
				}
			} else if isPromConfigTokenNeighbor(next) {
				continue
			}
		}
		tok := scrubbed[start:end]
		root, _, _ := strings.Cut(tok, ".")
		if configRoots[root] && !validKeys[tok] {
			problems = append(problems, fmt.Sprintf("%s: references undeclared exporter config key %q (absent from %s)", scope, tok, promConfigInventoryPath))
		}
	}
	return problems
}

func validatePrometheusAlerts(rulesYAML, alertsReadme, metadataYAML string, repoFiles map[string]string) []string {
	var problems []string

	for _, pair := range []struct{ path, text string }{
		{promAlertsRulePath, rulesYAML},
		{promAlertsReadmePath, alertsReadme},
	} {
		if idx := dashNonASCII(pair.text); idx >= 0 {
			problems = append(problems, fmt.Sprintf("%s: byte %d is not ASCII", pair.path, idx))
		}
	}

	md, err := dashDecodeMetadata(dashFileSet{"metadata.yaml": metadataYAML})
	if err != nil {
		return append(problems, err.Error())
	}

	validConfigKeys, configRoots := promAlertParseConfigInventory(repoFiles[promConfigInventoryPath])
	if len(validConfigKeys) == 0 {
		problems = append(problems, fmt.Sprintf("%s: failed to parse exporter configuration keys", promConfigInventoryPath))
	}

	var doc promAlertRuleFile
	dec := yaml.NewDecoder(strings.NewReader(rulesYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return append(problems, fmt.Sprintf("%s: %v", promAlertsRulePath, err))
	}

	if doc.APIVersion != "monitoring.coreos.com/v1" {
		problems = append(problems, fmt.Sprintf("%s: apiVersion = %q, want \"monitoring.coreos.com/v1\"", promAlertsRulePath, doc.APIVersion))
	}
	if doc.Kind != "PrometheusRule" {
		problems = append(problems, fmt.Sprintf("%s: kind = %q, want \"PrometheusRule\"", promAlertsRulePath, doc.Kind))
	}
	if strings.TrimSpace(doc.Metadata.Name) == "" {
		problems = append(problems, fmt.Sprintf("%s: metadata.name must not be empty", promAlertsRulePath))
	}
	if len(doc.Metadata.Labels) == 0 {
		problems = append(problems, fmt.Sprintf("%s: metadata.labels must not be empty", promAlertsRulePath))
	}
	if len(doc.Spec.Groups) == 0 {
		return append(problems, fmt.Sprintf("%s: spec.groups must not be empty", promAlertsRulePath))
	}

	seenGroups := map[string]bool{}
	seenAlerts := map[string]bool{}
	seenMetrics := map[string]bool{}

	for _, g := range doc.Spec.Groups {
		if strings.TrimSpace(g.Name) == "" {
			problems = append(problems, fmt.Sprintf("%s: rule group name must not be empty", promAlertsRulePath))
		} else if seenGroups[g.Name] {
			problems = append(problems, fmt.Sprintf("%s: duplicate rule group %q", promAlertsRulePath, g.Name))
		}
		seenGroups[g.Name] = true

		if !promAlertDurationRE.MatchString(g.Interval) || promAlertZeroDurRE.MatchString(g.Interval) {
			problems = append(problems, fmt.Sprintf("%s: group %q has invalid interval %q", promAlertsRulePath, g.Name, g.Interval))
		}
		if len(g.Rules) == 0 {
			problems = append(problems, fmt.Sprintf("%s: group %q has no rules", promAlertsRulePath, g.Name))
		}

		for _, r := range g.Rules {
			if r.Record != "" {
				problems = append(problems, fmt.Sprintf("%s: group %q contains unexpected recording rule %q", promAlertsRulePath, g.Name, r.Record))
			}
			if !promAlertNameRE.MatchString(r.Alert) {
				problems = append(problems, fmt.Sprintf("%s: alert name %q must match %s", promAlertsRulePath, r.Alert, promAlertNameRE.String()))
			}
			if seenAlerts[r.Alert] {
				problems = append(problems, fmt.Sprintf("%s: duplicate alert name %q", promAlertsRulePath, r.Alert))
			}
			seenAlerts[r.Alert] = true

			if !promAlertDurationRE.MatchString(r.For) || promAlertZeroDurRE.MatchString(r.For) {
				problems = append(problems, fmt.Sprintf("%s: alert %s has invalid for duration %q", promAlertsRulePath, r.Alert, r.For))
			}
			sev := r.Labels["severity"]
			if sev != "warning" && sev != "critical" {
				problems = append(problems, fmt.Sprintf("%s: alert %s severity = %q, want \"warning\" or \"critical\"", promAlertsRulePath, r.Alert, sev))
			}
			for _, reqAnn := range []string{"summary", "description", "runbook_url"} {
				if strings.TrimSpace(r.Annotations[reqAnn]) == "" {
					problems = append(problems, fmt.Sprintf("%s: alert %s missing annotation %q", promAlertsRulePath, r.Alert, reqAnn))
				}
			}
			for _, proseAnn := range []string{"summary", "description"} {
				scope := fmt.Sprintf("%s: alert %s annotation %s", promAlertsRulePath, r.Alert, proseAnn)
				problems = append(problems, promAlertValidateConfigRefs(scope, r.Annotations[proseAnn], validConfigKeys, configRoots)...)
			}
			if runbook := r.Annotations["runbook_url"]; runbook != "" {
				target, ok := strings.CutPrefix(runbook, promAlertsRunbookPfx)
				if !ok {
					problems = append(problems, fmt.Sprintf("%s: alert %s runbook_url %q must start with %q", promAlertsRulePath, r.Alert, runbook, promAlertsRunbookPfx))
				} else {
					relFile, anchor, hasAnchor := strings.Cut(target, "#")
					content, exists := repoFiles[relFile]
					switch {
					case !exists:
						problems = append(problems, fmt.Sprintf("%s: alert %s runbook_url references missing file %q", promAlertsRulePath, r.Alert, relFile))
					case !hasAnchor || anchor == "":
						problems = append(problems, fmt.Sprintf("%s: alert %s runbook_url %q must include a #heading anchor", promAlertsRulePath, r.Alert, runbook))
					case !dashAnchors(content)[anchor]:
						problems = append(problems, fmt.Sprintf("%s: alert %s runbook_url anchor #%s not found in %s", promAlertsRulePath, r.Alert, anchor, relFile))
					}
				}
			}

			problems = append(problems, promAlertValidateExpr(r.Alert, r.Expr, r.Annotations, md, seenMetrics)...)
		}
	}

	for _, reqMetric := range promAlertRequiredMetrics {
		if !seenMetrics[reqMetric] {
			problems = append(problems, fmt.Sprintf("%s: no alert rule monitors required metric %s", promAlertsRulePath, reqMetric))
		}
	}

	// Verify deploy/alerts/README.md documents every alert name, references only valid config keys, and has valid relative links.
	for alertName := range seenAlerts {
		if !strings.Contains(alertsReadme, "`"+alertName+"`") {
			problems = append(problems, fmt.Sprintf("%s: does not document alert `%s`", promAlertsReadmePath, alertName))
		}
	}
	problems = append(problems, promAlertValidateConfigRefs(promAlertsReadmePath, alertsReadme, validConfigKeys, configRoots)...)
	linkFS := make(dashFileSet, len(repoFiles)+2)
	for k, v := range repoFiles {
		linkFS[k] = v
	}
	linkFS[promAlertsRulePath] = rulesYAML
	linkFS[promAlertsReadmePath] = alertsReadme
	problems = append(problems, dashCheckLinks(linkFS, promAlertsReadmePath)...)

	return problems
}

func loadPromAlertsRepoFiles(t *testing.T) (rulesYAML, alertsReadme, metadataYAML string, repoFiles map[string]string) {
	t.Helper()
	read := func(rel string) string {
		return testsupport.NormalizeEOL(testsupport.ReadRepoText(t, rel))
	}
	rulesYAML = read(promAlertsRulePath)
	alertsReadme = read(promAlertsReadmePath)
	metadataYAML = read("metadata.yaml")
	repoFiles = map[string]string{
		"README.md":             read("README.md"),
		"deploy/README.md":      read("deploy/README.md"),
		"metadata.yaml":         metadataYAML,
		promConfigInventoryPath: read(promConfigInventoryPath),
		path.Join("dashboards", "grafana", "collector-self-telemetry.json"):       read("dashboards/grafana/collector-self-telemetry.json"),
		path.Join("docs", "operator-guides", "load-testbench-and-sizing.md"):      read("docs/operator-guides/load-testbench-and-sizing.md"),
		path.Join("docs", "operator-guides", "quarantine-replay-and-dlq.md"):      read("docs/operator-guides/quarantine-replay-and-dlq.md"),
		path.Join("docs", "operator-guides", "schema-validation-and-backfill.md"): read("docs/operator-guides/schema-validation-and-backfill.md"),
	}
	return rulesYAML, alertsReadme, metadataYAML, repoFiles
}

func TestPrometheusAlertsConformance(t *testing.T) {
	rulesYAML, alertsReadme, metadataYAML, repoFiles := loadPromAlertsRepoFiles(t)
	for _, p := range validatePrometheusAlerts(rulesYAML, alertsReadme, metadataYAML, repoFiles) {
		t.Error(p)
	}
	t.Run("CRLF line endings pass conformance", func(t *testing.T) {
		for _, p := range validatePrometheusAlerts(
			strings.ReplaceAll(rulesYAML, "\n", "\r\n"),
			strings.ReplaceAll(alertsReadme, "\n", "\r\n"),
			strings.ReplaceAll(metadataYAML, "\n", "\r\n"),
			repoFiles,
		) {
			t.Errorf("CRLF validation failed: %s", p)
		}
	})
}

func TestPrometheusAlertsConformanceRejectsMutations(t *testing.T) {
	rulesYAML, alertsReadme, metadataYAML, repoFiles := loadPromAlertsRepoFiles(t)

	cases := []struct {
		name         string
		mutateRules  func(string) string
		mutateReadme func(string) string
		wantSubs     string
	}{
		{
			name: "unknown BigQuery exporter metric in selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"otelcol_exporter_bigquery_stream_retirements(_total)?",
					"otelcol_exporter_bigquery_stream_resets(_total)?",
					1,
				)
			},
			wantSubs: `undeclared BigQuery exporter metric "otelcol_exporter_bigquery_stream_resets"`,
		},
		{
			name: "bare metric identifier bypassing __name__ selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"} + otelcol_exporter_bigquery_bogus_metric`,
					1,
				)
			},
			wantSubs: `bare metric identifier "otelcol_exporter_bigquery_bogus_metric"`,
		},
		{
			name: "missing _total suffix pattern on counter fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"otelcol_exporter_bigquery_timeouts_after_dispatch(_total)?",
					"otelcol_exporter_bigquery_timeouts_after_dispatch",
					1,
				)
			},
			wantSubs: `selector pattern "otelcol_exporter_bigquery_timeouts_after_dispatch" for otelcol_exporter_bigquery_timeouts_after_dispatch must be "otelcol_exporter_bigquery_timeouts_after_dispatch(_total)?"`,
		},
		{
			name: "undeclared attribute on BigQuery metric fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}`,
					`{__name__=~"otelcol_exporter_bigquery_retries(_total)?", reason="quota_exhausted"}`,
					1,
				)
			},
			wantSubs: `metric otelcol_exporter_bigquery_retries filters on undeclared attribute "reason"`,
		},
		{
			name: "unknown enum value not in metadata.yaml fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`class="quota_exhausted"`,
					`class="rate_limit_exceeded"`,
					1,
				)
			},
			wantSubs: `filters class = "rate_limit_exceeded", which is not in metadata.yaml enum`,
		},
		{
			name: "shared exporterhelper queue metric without bigquery exporter filter fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}`,
					`{__name__=~"otelcol_exporter_queue_size"}`,
					1,
				)
			},
			wantSubs: `shared exporterhelper metric otelcol_exporter_queue_size must filter exporter=~"bigquery(/.*)?"`,
		},
		{
			name: "duplicate alert name fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"alert: BigQueryExporterTimeoutsAfterDispatch",
					"alert: BigQueryExporterStreamRetirementChurn",
					1,
				)
			},
			wantSubs: `duplicate alert name "BigQueryExporterStreamRetirementChurn"`,
		},
		{
			name: "missing or invalid severity label fails",
			mutateRules: func(s string) string {
				return strings.Replace(s, "severity: warning", "severity: page", 1)
			},
			wantSubs: `severity = "page", want "warning" or "critical"`,
		},
		{
			name: "zero for duration fails",
			mutateRules: func(s string) string {
				return strings.Replace(s, "for: 5m", "for: 0s", 1)
			},
			wantSubs: `invalid for duration "0s"`,
		},
		{
			name: "unbalanced PromQL parentheses fail",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					") >= 0.80",
					")) >= 0.80",
					1,
				)
			},
			wantSubs: `unbalanced closing ')'`,
		},
		{
			name: "rate() applied to gauge metric fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`rate({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "counter metric without rate() or increase() fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`rate({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m])`,
					`{__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_offload_errors is a counter and must be wrapped in rate(...[<duration>]) or increase(...[<duration>])`,
		},
		{
			name: "broken runbook_url anchor fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"README.md#stream-recovery",
					"README.md#nonexistent-heading-anchor",
					1,
				)
			},
			wantSubs: `runbook_url anchor #nonexistent-heading-anchor not found in README.md`,
		},
		{
			name: "annotation referencing label dropped by aggregation fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"High BigQuery Storage Write stream retirement churn on {{ $labels.instance }}",
					"High BigQuery Storage Write stream retirement churn on {{ $labels.instance }} ({{ $labels.reason }})",
					1,
				)
			},
			wantSubs: `annotation summary references {{ $labels.reason }}, which is not preserved in by (...)`,
		},
		{
			name: "undocumented alert in deploy/alerts/README.md fails",
			mutateReadme: func(s string) string {
				return strings.Replace(s, "`BigQueryExporterTimeoutsAfterDispatch`", "`RemovedAlert`", 1)
			},
			wantSubs: "does not document alert `BigQueryExporterTimeoutsAfterDispatch`",
		},
		{
			name: "undeclared dotted exporter config key timeout.timeout in description fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"timeout or reduce write.max_request_bytes",
					"timeout.timeout or reduce write.max_request_bytes",
					1,
				)
			},
			wantSubs: `undeclared exporter config key "timeout.timeout" (absent from docs/config-inventory.md)`,
		},
		{
			name: "inconsistent by (...) label sets across binary ratio expression fail",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"max by (job, instance, exporter, data_type)",
					"max by (job, instance, exporter)",
					1,
				)
			},
			wantSubs: "inconsistent by (...) label sets",
		},
		{
			name: "undeclared group label on exporterhelper queue metric fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"max by (job, instance, exporter, data_type)",
					"max by (job, instance, exporter, data_type, signal)",
					2,
				)
			},
			wantSubs: `groups by undeclared label "signal"`,
		},
		{
			name: "exact equality selector on __name__ fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}`,
					`{__name__="otelcol_exporter_bigquery_offload_errors(_total)?"}`,
					1,
				)
			},
			wantSubs: `expr contains no {__name__=~"..."} metric selector`,
		},
		{
			name: "sentence-final undeclared dotted config key fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"and offload.timeout.",
					"and offload.nonexistent_timeout.",
					1,
				)
			},
			wantSubs: `undeclared exporter config key "offload.nonexistent_timeout"`,
		},
		{
			name: "BigQuery self-telemetry metric filtering or grouping by exporter fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"sum by (job, instance, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}[5m])",
					"sum by (job, instance, exporter, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\", exporter=~\"bigquery(/.*)?\"}[5m])",
					1,
				)
			},
			wantSubs: `filters on undeclared attribute "exporter"`,
		},
		{
			name: "BigQuery self-telemetry metric grouping by exporter fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"sum by (job, instance, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}[5m])",
					"sum by (job, instance, exporter, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}[5m])",
					1,
				)
			},
			wantSubs: `groups by undeclared label "exporter"`,
		},
		{
			name: "binary expression operand omitting by (...) entirely fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"max by (job, instance, exporter, data_type) ({__name__=~\"otelcol_exporter_queue_capacity\"",
					"max ({__name__=~\"otelcol_exporter_queue_capacity\"",
					1,
				)
			},
			wantSubs: "multi-selector expression has 1 by (...) clauses for 2 metric selectors",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutRules := rulesYAML
			if tc.mutateRules != nil {
				mutRules = tc.mutateRules(rulesYAML)
				if mutRules == rulesYAML {
					t.Fatalf("mutation %q did not change %s", tc.name, promAlertsRulePath)
				}
			}
			mutReadme := alertsReadme
			if tc.mutateReadme != nil {
				mutReadme = tc.mutateReadme(alertsReadme)
				if mutReadme == alertsReadme {
					t.Fatalf("mutation %q did not change %s", tc.name, promAlertsReadmePath)
				}
			}
			problems := validatePrometheusAlerts(mutRules, mutReadme, metadataYAML, repoFiles)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}
