// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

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

type promAlertSelectorScope struct {
	start          int
	end            int
	baseName       string
	kind           string
	allowedLabels  map[string]bool
	nonEmptyLabels map[string]bool
	absentLabels   map[string]bool
}

type promAlertByScope struct {
	kwStart     int
	clauseText  string
	clauseStart int
	clauseEnd   int
	bodyStart   int
	bodyEnd     int
}

var (
	// PromQL duration: non-empty descending units (y, w, d, h, m, s, ms).
	promAlertDurationRE            = regexp.MustCompile(`^(?:[0-9]+y)?(?:[0-9]+w)?(?:[0-9]+d)?(?:[0-9]+h)?(?:[0-9]+m)?(?:[0-9]+s)?(?:[0-9]+ms)?$`)
	promAlertZeroDurRE             = regexp.MustCompile(`^(?:0+(?:ms|s|m|h|d|w|y))+$`)
	promAlertNameRE                = regexp.MustCompile(`^BigQueryExporter[A-Z][A-Za-z0-9]+$`)
	promAlertSelectorRE            = regexp.MustCompile(`\{__name__=~"([^"]*)"((?:, *[a-z_]+(?:=|=~|!=|!~)"[^"]*")*)\}`)
	promAlertMatcherRE             = regexp.MustCompile(`, *([a-z_]+)(=|=~|!=|!~)"([^"]*)"`)
	promAlertOptGroupRE            = regexp.MustCompile(`\(_[a-z]+\)\?`)
	promAlertByKeywordRE           = regexp.MustCompile(`(?i)\bby\s*\(`)
	promAlertOnClauseRE            = regexp.MustCompile(`(?i)\bon\s*\(([^)]*)\)`)
	promAlertIgnoringClauseRE      = regexp.MustCompile(`(?i)\bignoring\s*\(([^)]*)\)`)
	promAlertUnlessRE              = regexp.MustCompile(`(?i)\bunless\b`)
	promAlertGtZeroEndRE           = regexp.MustCompile(`>\s*0(?:\.0+)?\s*$`)
	promAlertDisallowedUnqRE       = regexp.MustCompile(`(?i)\b(?:on|ignoring)\s*\(|\b(?:group_left|group_right|or|and|vector|scalar)\b|[+\-*/%^]`)
	promAlertUnqRejectedShapeRE    = regexp.MustCompile(`^\s*(?i:sum\s+by)\s*\(\s*job\s*,\s*instance\s*,\s*reason\s*\)\s*\(\s*rate\s*\(\s*\{__name__=~"otelcol_exporter_bigquery_rejected_rows\(_total\)\?"\}\s*\[\s*5m\s*\]\s*\)\s*\)\s*>\s*0(?:\.0+)?\s*$`)
	promAlertUnqQuarantinedShapeRE = regexp.MustCompile(`^\s*(?i:sum\s+by)\s*\(\s*job\s*,\s*instance\s*,\s*reason\s*\)\s*\(\s*rate\s*\(\s*\{__name__=~"otelcol_exporter_bigquery_quarantined_rows\(_total\)\?"\}\s*\[\s*5m\s*\]\s*\)\s*\)\s*>\s*0(?:\.0+)?\s*$`)
	promAlertTmplLabelRE           = regexp.MustCompile(`\{\{-?\s*\$labels\.([a-zA-Z_][a-zA-Z0-9_]*)\s*-?\}\}`)
	promAlertTmplBlockRE           = regexp.MustCompile(`\{\{[^{}]*\}\}`)
	promAlertOtelWordRE            = regexp.MustCompile(`\botelcol_[A-Za-z0-9_]+\b`)
	promConfigKeyRowRE             = regexp.MustCompile("^\\| `([a-z0-9_.]+)` \\|")
	promDottedConfigTokenRE        = regexp.MustCompile(`[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+`)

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

	promAlertStandardTargetMetrics = map[string]bool{
		"up":                                    true,
		"scrape_duration_seconds":               true,
		"scrape_samples_post_metric_relabeling": true,
		"scrape_samples_scraped":                true,
		"scrape_series_added":                   true,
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
	var quote byte
	escaped := false
	inComment := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if inComment {
			if c == '\n' || c == '\r' {
				inComment = false
			}
			continue
		}
		if quote != 0 {
			if quote != '`' {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '#':
			inComment = true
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
	if quote != 0 {
		return fmt.Sprintf("unterminated %c-quoted string literal", quote)
	}
	if len(stack) > 0 {
		return fmt.Sprintf("unclosed %q in PromQL expression", stack[len(stack)-1])
	}
	return ""
}

func promAlertScanMask(expr string, blankStrings bool) string {
	buf := []byte(expr)
	var quote byte
	escaped := false
	inComment := false
	for i := 0; i < len(buf); i++ {
		c := buf[i]
		if inComment {
			if c == '\n' || c == '\r' {
				inComment = false
			} else {
				buf[i] = ' '
			}
			continue
		}
		if quote != 0 {
			if quote != '`' {
				if escaped {
					escaped = false
					if blankStrings {
						buf[i] = ' '
					}
					continue
				}
				if c == '\\' {
					escaped = true
					if blankStrings {
						buf[i] = ' '
					}
					continue
				}
			}
			if c == quote {
				quote = 0
				continue
			}
			if blankStrings {
				buf[i] = ' '
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '#':
			inComment = true
			buf[i] = ' '
		}
	}
	return string(buf)
}

func promAlertMaskStringsAndComments(expr string) string {
	return promAlertScanMask(expr, true)
}

func promAlertStripComments(expr string) string {
	return promAlertScanMask(expr, false)
}

func promAlertMatchForwardParen(masked string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(masked) || masked[openIdx] != '(' {
		return -1
	}
	depth := 0
	for i := openIdx; i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func promAlertMatchBackwardParen(masked string, closeIdx int) int {
	if closeIdx < 0 || closeIdx >= len(masked) || masked[closeIdx] != ')' {
		return -1
	}
	depth := 0
	for i := closeIdx; i >= 0; i-- {
		switch masked[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func promAlertStripOuterParens(expr, masked string) (string, string) {
	for {
		trimStart := 0
		for trimStart < len(masked) && (masked[trimStart] == ' ' || masked[trimStart] == '\t' || masked[trimStart] == '\n' || masked[trimStart] == '\r') {
			trimStart++
		}
		trimEnd := len(masked)
		for trimEnd > trimStart && (masked[trimEnd-1] == ' ' || masked[trimEnd-1] == '\t' || masked[trimEnd-1] == '\n' || masked[trimEnd-1] == '\r') {
			trimEnd--
		}
		expr = expr[trimStart:trimEnd]
		masked = masked[trimStart:trimEnd]
		if len(masked) < 2 || masked[0] != '(' || masked[len(masked)-1] != ')' {
			return expr, masked
		}
		if promAlertMatchForwardParen(masked, 0) != len(masked)-1 {
			return expr, masked
		}
		expr = expr[1 : len(expr)-1]
		masked = masked[1 : len(masked)-1]
	}
}

func promAlertParenDepthAt(masked string, idx int) int {
	depth := 0
	for i := 0; i < idx && i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	return depth
}

func promAlertFindByScopes(expr, masked string) []promAlertByScope {
	matches := promAlertByKeywordRE.FindAllStringIndex(masked, -1)
	scopes := make([]promAlertByScope, 0, len(matches))
	for _, m := range matches {
		kwStart := m[0]
		listOpen := m[1] - 1
		listClose := promAlertMatchForwardParen(masked, listOpen)
		if listClose < 0 {
			continue
		}
		sc := promAlertByScope{
			kwStart:     kwStart,
			clauseText:  expr[listOpen+1 : listClose],
			clauseStart: listOpen + 1,
			clauseEnd:   listClose,
			bodyStart:   -1,
			bodyEnd:     -1,
		}
		after := listClose + 1
		for after < len(masked) && (masked[after] == ' ' || masked[after] == '\t' || masked[after] == '\n' || masked[after] == '\r') {
			after++
		}
		if after < len(masked) && masked[after] == '(' {
			if bodyClose := promAlertMatchForwardParen(masked, after); bodyClose >= 0 {
				sc.bodyStart = after
				sc.bodyEnd = bodyClose + 1
			}
		} else {
			before := kwStart - 1
			for before >= 0 && (masked[before] == ' ' || masked[before] == '\t' || masked[before] == '\n' || masked[before] == '\r') {
				before--
			}
			if before >= 0 && masked[before] == ')' {
				if bodyOpen := promAlertMatchBackwardParen(masked, before); bodyOpen >= 0 {
					sc.bodyStart = bodyOpen
					sc.bodyEnd = before + 1
				}
			}
		}
		scopes = append(scopes, sc)
	}
	return scopes
}

func promAlertActiveSelectorMatches(expr, masked string) (allLocs, validLocs [][]int) {
	allLocs = promAlertSelectorRE.FindAllStringSubmatchIndex(masked, -1)
	validLocs = make([][]int, 0, len(allLocs))
	for _, loc := range allLocs {
		rawSel := expr[loc[0]:loc[1]]
		rawLoc := promAlertSelectorRE.FindStringSubmatchIndex(rawSel)
		if rawLoc == nil || rawLoc[0] != 0 || rawLoc[1] != len(rawSel) {
			continue
		}
		validLocs = append(validLocs, loc)
	}
	return allLocs, validLocs
}

func promAlertSelectorNames(expr, masked string) []string {
	_, validLocs := promAlertActiveSelectorMatches(expr, masked)
	names := make([]string, 0, len(validLocs))
	for _, loc := range validLocs {
		pattern := expr[loc[2]:loc[3]]
		names = append(names, strings.TrimSuffix(promAlertOptGroupRE.ReplaceAllString(pattern, ""), "_bucket"))
	}
	return names
}

func promAlertValidateUnquarantinedRule(r promAlertRule) []string {
	var problems []string
	prefix := fmt.Sprintf("%s: alert %s", promAlertsRulePath, r.Alert)
	if r.For != "5m" {
		problems = append(problems, fmt.Sprintf("%s: must use for: 5m (got %q)", prefix, r.For))
	}

	masked := promAlertMaskStringsAndComments(r.Expr)
	if promAlertDisallowedUnqRE.MatchString(masked) {
		problems = append(problems, fmt.Sprintf("%s: must not use vector matching, arithmetic, or set overrides in unquarantined rejection rule", prefix))
	}

	normExpr, normMasked := promAlertStripOuterParens(r.Expr, masked)
	unlessLocs := promAlertUnlessRE.FindAllStringIndex(normMasked, -1)
	if len(unlessLocs) != 1 || promAlertParenDepthAt(normMasked, unlessLocs[0][0]) != 0 {
		return append(problems, fmt.Sprintf("%s: must gate rejected_rows with a single top-level \"unless\" on quarantined_rows > 0", prefix))
	}

	lhs, lhsMasked := promAlertStripOuterParens(normExpr[:unlessLocs[0][0]], normMasked[:unlessLocs[0][0]])
	rhs, rhsMasked := promAlertStripOuterParens(normExpr[unlessLocs[0][1]:], normMasked[unlessLocs[0][1]:])

	lhsMetrics := promAlertSelectorNames(lhs, lhsMasked)
	rhsMetrics := promAlertSelectorNames(rhs, rhsMasked)

	if len(lhsMetrics) != 1 || lhsMetrics[0] != "otelcol_exporter_bigquery_rejected_rows" {
		problems = append(problems, fmt.Sprintf("%s: left side of unless must select only otelcol_exporter_bigquery_rejected_rows (got %v)", prefix, lhsMetrics))
	}
	if !promAlertGtZeroEndRE.MatchString(lhsMasked) {
		problems = append(problems, fmt.Sprintf("%s: rejected_rows branch must require > 0", prefix))
	}
	if !promAlertUnqRejectedShapeRE.MatchString(promAlertStripComments(lhs)) {
		problems = append(problems, fmt.Sprintf("%s: rejected_rows branch must match sum by (job, instance, reason) (rate({__name__=~\"otelcol_exporter_bigquery_rejected_rows(_total)?\"}[5m])) > 0", prefix))
	}

	if len(rhsMetrics) != 1 || rhsMetrics[0] != "otelcol_exporter_bigquery_quarantined_rows" {
		problems = append(problems, fmt.Sprintf("%s: right side of unless must select only otelcol_exporter_bigquery_quarantined_rows (got %v)", prefix, rhsMetrics))
	}
	if !promAlertGtZeroEndRE.MatchString(rhsMasked) {
		problems = append(problems, fmt.Sprintf("%s: quarantined_rows unless branch must require > 0", prefix))
	}
	if !promAlertUnqQuarantinedShapeRE.MatchString(promAlertStripComments(rhs)) {
		problems = append(problems, fmt.Sprintf("%s: quarantined_rows unless branch must match sum by (job, instance, reason) (rate({__name__=~\"otelcol_exporter_bigquery_quarantined_rows(_total)?\"}[5m])) > 0", prefix))
	}

	return problems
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

	masked := promAlertMaskStringsAndComments(expr)
	allLocs, validLocs := promAlertActiveSelectorMatches(expr, masked)
	if len(allLocs) == 0 {
		return append(problems, prefix+`: expr contains no {__name__=~"..."} metric selector`)
	}

	checkStrippedSelectors := func(extraSpans [][2]int) []string {
		// Reject any bare otelcol_* identifier outside validated {__name__=~"..."}
		// selectors so no rule can bypass selector suffix and attribute checks.
		// Only validated spans (plus validated info() label selectors) are stripped
		// to SEL; any remaining __name__ or brace outside comments/strings catches
		// non-canonical selectors (such as quoted metric names after label matchers
		// or escaped quotes inside matchers).
		spans := make([][2]int, 0, len(validLocs)+len(extraSpans))
		for _, loc := range validLocs {
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
		spans = append(spans, extraSpans...)
		slices.SortFunc(spans, func(a, b [2]int) int {
			if a[0] != b[0] {
				return a[0] - b[0]
			}
			return a[1] - b[1]
		})
		var strippedBuf strings.Builder
		cursor := 0
		for _, sp := range spans {
			if sp[0] < cursor {
				if sp[1] > cursor {
					cursor = sp[1]
				}
				continue
			}
			strippedBuf.WriteString(masked[cursor:sp[0]])
			strippedBuf.WriteString("SEL")
			cursor = sp[1]
		}
		strippedBuf.WriteString(masked[cursor:])
		stripped := strippedBuf.String()
		var out []string
		for _, bare := range promAlertOtelWordRE.FindAllString(stripped, -1) {
			out = append(out, fmt.Sprintf("%s: bare metric identifier %q must use a {__name__=~\"...\"} selector", prefix, bare))
		}
		if strings.Contains(stripped, "__name__") || strings.ContainsAny(stripped, "{}") {
			out = append(out, fmt.Sprintf("%s: metric selector must use the {__name__=~\"...\"} form", prefix))
		}
		return out
	}
	if len(validLocs) == 0 {
		return append(problems, checkStrippedSelectors(nil)...)
	}

	type promAlertSelectorRateCheck struct {
		start               int
		baseName            string
		kind                string
		after               string
		hasRateFn           bool
		hasAbsentFn         bool
		hasAbsentOverTimeFn bool
		hasAnyRange         bool
		hasValidRangeTail   bool
	}
	selectorScopes := make([]promAlertSelectorScope, 0, len(validLocs))
	rateChecks := make([]promAlertSelectorRateCheck, 0, len(validLocs))

	for _, loc := range validLocs {
		pattern := expr[loc[2]:loc[3]]
		matchers := expr[loc[4]:loc[5]]
		baseName := strings.TrimSuffix(promAlertOptGroupRE.ReplaceAllString(pattern, ""), "_bucket")
		seenMetrics[baseName] = true

		selAllowed := map[string]bool{
			"job":      true,
			"instance": true,
		}

		var kind string
		var wantPattern string
		var declaredAttrs []string
		isHelperMetric := false

		switch {
		case strings.HasPrefix(baseName, testsupport.PromMetricPrefix):
			m, ok := md.Telemetry.Metrics[baseName]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: references undeclared BigQuery exporter metric %q (absent from metadata.yaml)", prefix, baseName))
				selectorScopes = append(selectorScopes, promAlertSelectorScope{
					start:          loc[0],
					end:            loc[1],
					allowedLabels:  selAllowed,
					nonEmptyLabels: copyLabelSet(selAllowed),
				})
				continue
			}
			kind = m.kind()
			wantPattern = m.promPattern(baseName)
			declaredAttrs = m.Attributes
			if kind == "histogram" {
				selAllowed["le"] = true
			}
		default:
			spec, ok := promAlertAllowedHelperMetrics[baseName]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: references unallowlisted metric %q", prefix, baseName))
				selectorScopes = append(selectorScopes, promAlertSelectorScope{
					start:          loc[0],
					end:            loc[1],
					allowedLabels:  selAllowed,
					nonEmptyLabels: copyLabelSet(selAllowed),
				})
				continue
			}
			isHelperMetric = true
			kind = spec.kind
			wantPattern = spec.pattern
			declaredAttrs = spec.attrs
			selAllowed["exporter"] = true
		}

		if pattern != wantPattern {
			problems = append(problems, fmt.Sprintf("%s: selector pattern %q for %s must be %q", prefix, pattern, baseName, wantPattern))
		}
		for _, a := range declaredAttrs {
			selAllowed[a] = true
		}
		selectorScopes = append(selectorScopes, promAlertSelectorScope{
			start:          loc[0],
			end:            loc[1],
			baseName:       baseName,
			kind:           kind,
			allowedLabels:  selAllowed,
			nonEmptyLabels: copyLabelSet(selAllowed),
		})
		selIdx := len(selectorScopes) - 1

		absentLabels := map[string]bool{}
		seenAbsentEq := map[string]bool{}
		forcesEmpty := map[string]bool{}
		matchesEmpty := map[string]bool{}
		forbidsEmpty := map[string]bool{}
		hasExporterScope := false
		for _, mm := range promAlertMatcherRE.FindAllStringSubmatch(matchers, -1) {
			lbl, op := mm[1], mm[2]
			rawLit := `"` + mm[3] + `"`
			val, valOK := unquotePromStringLiteral(rawLit, rawLit)
			if !valOK {
				problems = append(problems, fmt.Sprintf("%s: metric %s invalid string literal %s in matcher %s %s", prefix, baseName, rawLit, lbl, op))
				if lbl != "__name__" && selAllowed[lbl] {
					delete(absentLabels, lbl)
					matchesEmpty[lbl] = true
				}
				continue
			}
			if lbl != "__name__" && selAllowed[lbl] {
				if op == "=" && !seenAbsentEq[lbl] {
					seenAbsentEq[lbl] = true
					if val != "" {
						absentLabels[lbl] = true
					} else {
						delete(absentLabels, lbl)
					}
				} else {
					delete(absentLabels, lbl)
				}
				switch op {
				case "=":
					if val == "" {
						forcesEmpty[lbl] = true
					} else {
						forbidsEmpty[lbl] = true
					}
				case "!=":
					if val == "" {
						forbidsEmpty[lbl] = true
					}
				case "=~", "!~":
					re, rawSyn, err := promCompileAnchoredRegex(val)
					switch {
					case err != nil:
						problems = append(problems, fmt.Sprintf("%s: metric %s invalid regex %q in matcher %s %s: %v", prefix, baseName, val, lbl, op, err))
						matchesEmpty[lbl] = true
					case op == "=~":
						if _, mx, matchOK := promSyntaxRuneBounds(rawSyn); !matchOK || mx == 0 {
							matchesEmpty[lbl] = true
							forcesEmpty[lbl] = true
						} else if re.MatchString("") {
							matchesEmpty[lbl] = true
						} else {
							forbidsEmpty[lbl] = true
						}
					default:
						if re.MatchString("") {
							forbidsEmpty[lbl] = true
						}
						if promSyntaxMatchesAll(rawSyn.Simplify(), true, true, true) {
							forcesEmpty[lbl] = true
						}
					}
				}
			}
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
		nonEmptyLabels := copyLabelSet(selAllowed)
		for lbl := range selAllowed {
			if forcesEmpty[lbl] || (matchesEmpty[lbl] && !forbidsEmpty[lbl]) {
				delete(nonEmptyLabels, lbl)
			}
		}
		selectorScopes[selIdx].nonEmptyLabels = nonEmptyLabels
		selectorScopes[selIdx].absentLabels = absentLabels

		before := strings.TrimRight(masked[:loc[0]], " \t\n\r")
		after := strings.TrimLeft(masked[loc[1]:], " \t\n\r")
		hasRateFn := hasPromFnCallPrefix(before, "rate(") || hasPromFnCallPrefix(before, "increase(")
		hasAbsentFn := hasPromFnCallPrefix(before, "absent(")
		hasAbsentOverTimeFn := hasPromFnCallPrefix(before, "absent_over_time(")
		hasAnyRange := strings.HasPrefix(after, "[")
		rangeTail, hasRangeTail := matchPromAlertRangeTail(after)
		hasValidRangeTail := hasRangeTail && isPromAlertDuration(rangeTail, false)
		if hasRangeTail && !hasValidRangeTail {
			problems = append(problems, fmt.Sprintf("%s: invalid range duration [%s] on %s", prefix, rangeTail, baseName))
		}
		if hasAbsentFn && hasAnyRange {
			problems = append(problems, fmt.Sprintf("%s: absent() on %s requires an instant vector and must not take a range selector", prefix, baseName))
		}
		if hasAbsentOverTimeFn && !hasAnyRange {
			problems = append(problems, fmt.Sprintf("%s: absent_over_time() on %s requires a range duration [...]", prefix, baseName))
		}
		rateChecks = append(rateChecks, promAlertSelectorRateCheck{
			start:               loc[0],
			baseName:            baseName,
			kind:                kind,
			after:               after,
			hasRateFn:           hasRateFn,
			hasAbsentFn:         hasAbsentFn,
			hasAbsentOverTimeFn: hasAbsentOverTimeFn,
			hasAnyRange:         hasAnyRange,
			hasValidRangeTail:   hasValidRangeTail,
		})
	}

	parser := &promAlertJoinParser{
		expr:                  expr,
		masked:                masked,
		selectors:             selectorScopes,
		visitedOnStart:        map[int]bool{},
		visitedByStart:        map[int]bool{},
		visitedSelectors:      map[int]bool{},
		ratedSelectors:        map[int]bool{},
		nonRatedRateSelectors: map[int]bool{},
		absentSelectors:       map[int]bool{},
		prefix:                prefix,
	}
	topVal := parser.parseExpr(1)
	parser.skipWS()
	problems = append(problems, checkStrippedSelectors(parser.infoLabelSelectorSpans)...)
	parsedFullExpr := !parser.failed && parser.pos == len(masked)
	if !parsedFullExpr {
		problems = append(problems, fmt.Sprintf("%s: could not parse PromQL expression for join-key validation", prefix))
	} else if topVal.hasRange {
		problems = append(problems, fmt.Sprintf("%s: expression cannot evaluate to a bare range vector", prefix))
	}
	problems = append(problems, parser.problems...)

	for _, rc := range rateChecks {
		isRated := parser.ratedSelectors[rc.start] ||
			(!parsedFullExpr && !parser.visitedSelectors[rc.start] && rc.hasRateFn && rc.hasValidRangeTail)
		isAbsent := parser.absentSelectors[rc.start] ||
			(!parsedFullExpr && !parser.visitedSelectors[rc.start] &&
				((rc.hasAbsentFn && isPromAlertAbsentCloseTail(rc.after)) ||
					(rc.hasAbsentOverTimeFn && rc.hasValidRangeTail)))
		wantRated := rc.kind == "counter" || rc.kind == "histogram"
		if wantRated && !isRated && !isAbsent && (!rc.hasAbsentOverTimeFn || rc.hasAnyRange) && (!rc.hasAbsentFn || !rc.hasAnyRange) {
			problems = append(problems, fmt.Sprintf("%s: %s is %s and must be wrapped in rate(...[<duration>]) or increase(...[<duration>])", prefix, rc.baseName, promAlertMetricKindPhrase(rc.kind)))
		}
		if !wantRated && (rc.hasRateFn || parser.nonRatedRateSelectors[rc.start]) {
			problems = append(problems, fmt.Sprintf("%s: %s is %s and must not be wrapped in rate() or increase()", prefix, rc.baseName, promAlertMetricKindPhrase(rc.kind)))
		}
	}

	preservedLabels := map[string]bool{}
	haveFirstBy := false
	var firstByKey string
	var firstByRaw string
	hasVectorMatch := promAlertOnClauseRE.MatchString(masked) || promAlertIgnoringClauseRE.MatchString(masked)
	byScopes := promAlertFindByScopes(expr, masked)
	if !hasVectorMatch && len(validLocs) > 1 && len(byScopes) != len(validLocs) {
		problems = append(problems, fmt.Sprintf("%s: multi-selector expression has %d by (...) clauses for %d metric selectors without on/ignoring vector matching", prefix, len(byScopes), len(validLocs)))
	}
	for _, sc := range byScopes {
		aggAllowed := map[string]bool{}
		if sc.bodyStart >= 0 {
			for _, sel := range selectorScopes {
				if sel.start >= sc.bodyStart && sel.end <= sc.bodyEnd {
					for k := range sel.allowedLabels {
						aggAllowed[k] = true
					}
				}
			}
			for _, sel := range parser.targetScopes {
				if sel.start >= sc.bodyStart && sel.end <= sc.bodyEnd {
					for k := range sel.allowedLabels {
						aggAllowed[k] = true
					}
				}
			}
		} else {
			problems = append(problems, fmt.Sprintf("%s: by (%s) has no aggregation operand", prefix, strings.TrimSpace(sc.clauseText)))
		}

		clauseLabels, ok := promAlertParseLabelList(expr, masked, sc.clauseStart, sc.clauseEnd)
		if !ok {
			continue
		}
		for _, lbl := range clauseLabels {
			preservedLabels[lbl] = true
			if !parser.visitedByStart[sc.kwStart] && !aggAllowed[lbl] {
				problems = append(problems, fmt.Sprintf("%s: groups by undeclared label %q", prefix, lbl))
			}
		}
		slices.Sort(clauseLabels)
		clauseLabels = slices.Compact(clauseLabels)
		byKey := strings.Join(clauseLabels, ",")
		if !haveFirstBy {
			haveFirstBy = true
			firstByKey = byKey
			firstByRaw = sc.clauseText
		} else if !hasVectorMatch && byKey != firstByKey {
			problems = append(problems, fmt.Sprintf("%s: inconsistent by (...) label sets (%q vs %q) without on/ignoring vector matching", prefix, firstByRaw, sc.clauseText))
		}
	}

	var onAllowedGroupLabels map[string]bool
	for i, sel := range selectorScopes {
		if i == 0 {
			onAllowedGroupLabels = copyLabelSet(sel.allowedLabels)
			continue
		}
		for k := range onAllowedGroupLabels {
			if !sel.allowedLabels[k] {
				delete(onAllowedGroupLabels, k)
			}
		}
	}
	for _, m := range promAlertOnClauseRE.FindAllStringSubmatchIndex(masked, -1) {
		if parser.visitedOnStart[m[0]] {
			continue
		}
		labels, ok := promAlertParseLabelList(expr, masked, m[2], m[3])
		if !ok {
			continue
		}
		for _, lbl := range labels {
			if lbl != "" && !onAllowedGroupLabels[lbl] {
				problems = append(problems, fmt.Sprintf("%s: joins on undeclared label %q", prefix, lbl))
			}
		}
	}

	annLabels := preservedLabels
	if parsedFullExpr {
		annLabels = topVal.survivingLabels
	}
	for _, annKey := range []string{"summary", "description"} {
		for _, m := range promAlertTmplLabelRE.FindAllStringSubmatch(annotations[annKey], -1) {
			lbl := m[1]
			if !annLabels[lbl] {
				if len(byScopes) > 0 && !preservedLabels[lbl] {
					problems = append(problems, fmt.Sprintf("%s: annotation %s references {{ $labels.%s }}, which is not preserved in by (...)", prefix, annKey, lbl))
				} else {
					problems = append(problems, fmt.Sprintf("%s: annotation %s references {{ $labels.%s }}, which is not preserved by the expression", prefix, annKey, lbl))
				}
			}
		}
	}

	return problems
}

type promAlertExprVal struct {
	isScalar             bool
	isString             bool
	isLabelSelector      bool
	strVal               string
	isDirectSelector     bool
	hasRange             bool
	isSubquery           bool
	modifiersInvalid     bool
	hasRatedResult       bool
	selectorStart        int
	rawSelectors         []int
	rateableSelectors    []int
	directSelectorLabels map[string]bool
	declaredLabels       map[string]bool
	survivingLabels      map[string]bool
}

type promAlertJoinParser struct {
	expr                   string
	masked                 string
	pos                    int
	selectors              []promAlertSelectorScope
	targetScopes           []promAlertSelectorScope
	infoLabelSelectorSpans [][2]int
	visitedOnStart         map[int]bool
	visitedByStart         map[int]bool
	visitedSelectors       map[int]bool
	ratedSelectors         map[int]bool
	nonRatedRateSelectors  map[int]bool
	absentSelectors        map[int]bool
	prefix                 string
	problems               []string
	failed                 bool
}

func copyLabelSet(s map[string]bool) map[string]bool {
	out := make(map[string]bool, len(s))
	for k, v := range s {
		if v {
			out[k] = true
		}
	}
	return out
}

func intersectLabelSets(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool)
	for k := range a {
		if b[k] {
			out[k] = true
		}
	}
	return out
}

func unionLabelSets(a, b map[string]bool) map[string]bool {
	out := copyLabelSet(a)
	for k, v := range b {
		if v {
			out[k] = true
		}
	}
	return out
}

func diffLabelSets(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool)
	for k := range a {
		if !b[k] {
			out[k] = true
		}
	}
	return out
}

func sliceToLabelSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		if item != "" {
			out[item] = true
		}
	}
	return out
}

func isPromAlertAggregationOp(lower string) bool {
	switch lower {
	case "sum", "min", "max", "avg", "group", "stddev", "stdvar",
		"count", "count_values", "bottomk", "topk", "quantile",
		"limitk", "limit_ratio":
		return true
	}
	return false
}

func isPromAlertLabelPreservingAggregationOp(lower string) bool {
	switch lower {
	case "topk", "bottomk", "limitk", "limit_ratio":
		return true
	}
	return false
}

func mergeRawSelectorIdxs(a, b []int) []int {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make([]int, 0, len(a)+len(b))
	seen := make(map[int]bool, len(a)+len(b))
	for _, id := range a {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range b {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func promAlertMetricKindPhrase(kind string) string {
	if kind == "updown" {
		return "an updown"
	}
	return "a " + kind
}

type promAlertArgKind uint8

const (
	promArgVector promAlertArgKind = iota + 1
	promArgMatrix
	promArgScalar
	promArgString
	promArgLabelSelector
)

type promAlertFuncSig struct {
	minArgs  int
	maxArgs  int // -1 for variadic trailing args
	params   []promAlertArgKind
	variadic promAlertArgKind
}

var (
	promSigVec1       = promAlertFuncSig{minArgs: 1, maxArgs: 1, params: []promAlertArgKind{promArgVector}}
	promSigVec0Or1    = promAlertFuncSig{minArgs: 0, maxArgs: 1, params: []promAlertArgKind{promArgVector}}
	promSigVecScalar  = promAlertFuncSig{minArgs: 2, maxArgs: 2, params: []promAlertArgKind{promArgVector, promArgScalar}}
	promSigMat1       = promAlertFuncSig{minArgs: 1, maxArgs: 1, params: []promAlertArgKind{promArgMatrix}}
	promSigMat2Scalar = promAlertFuncSig{minArgs: 3, maxArgs: 3, params: []promAlertArgKind{promArgMatrix, promArgScalar, promArgScalar}}

	// Standard PromQL functions (Prometheus v2.55 / v3.0).
	promAlertFuncSignatures = map[string]promAlertFuncSig{
		"abs":                          promSigVec1,
		"absent":                       promSigVec1,
		"absent_over_time":             promSigMat1,
		"acos":                         promSigVec1,
		"acosh":                        promSigVec1,
		"asin":                         promSigVec1,
		"asinh":                        promSigVec1,
		"atan":                         promSigVec1,
		"atanh":                        promSigVec1,
		"avg_over_time":                promSigMat1,
		"ceil":                         promSigVec1,
		"changes":                      promSigMat1,
		"clamp":                        {minArgs: 3, maxArgs: 3, params: []promAlertArgKind{promArgVector, promArgScalar, promArgScalar}},
		"clamp_max":                    promSigVecScalar,
		"clamp_min":                    promSigVecScalar,
		"cos":                          promSigVec1,
		"cosh":                         promSigVec1,
		"count_over_time":              promSigMat1,
		"day_of_month":                 promSigVec0Or1,
		"day_of_week":                  promSigVec0Or1,
		"day_of_year":                  promSigVec0Or1,
		"days_in_month":                promSigVec0Or1,
		"deg":                          promSigVec1,
		"delta":                        promSigMat1,
		"deriv":                        promSigMat1,
		"double_exponential_smoothing": promSigMat2Scalar,
		"exp":                          promSigVec1,
		"floor":                        promSigVec1,
		"histogram_avg":                promSigVec1,
		"histogram_count":              promSigVec1,
		"histogram_fraction":           {minArgs: 3, maxArgs: 3, params: []promAlertArgKind{promArgScalar, promArgScalar, promArgVector}},
		"histogram_quantile":           {minArgs: 2, maxArgs: 2, params: []promAlertArgKind{promArgScalar, promArgVector}},
		"histogram_stddev":             promSigVec1,
		"histogram_stdvar":             promSigVec1,
		"histogram_sum":                promSigVec1,
		"holt_winters":                 promSigMat2Scalar,
		"hour":                         promSigVec0Or1,
		"idelta":                       promSigMat1,
		"increase":                     promSigMat1,
		"info":                         {minArgs: 1, maxArgs: 2, params: []promAlertArgKind{promArgVector, promArgLabelSelector}},
		"irate":                        promSigMat1,
		"label_join":                   {minArgs: 3, maxArgs: -1, params: []promAlertArgKind{promArgVector, promArgString, promArgString}, variadic: promArgString},
		"label_replace":                {minArgs: 5, maxArgs: 5, params: []promAlertArgKind{promArgVector, promArgString, promArgString, promArgString, promArgString}},
		"last_over_time":               promSigMat1,
		"ln":                           promSigVec1,
		"log10":                        promSigVec1,
		"log2":                         promSigVec1,
		"mad_over_time":                promSigMat1,
		"max_over_time":                promSigMat1,
		"min_over_time":                promSigMat1,
		"minute":                       promSigVec0Or1,
		"month":                        promSigVec0Or1,
		"pi":                           {minArgs: 0, maxArgs: 0},
		"predict_linear":               {minArgs: 2, maxArgs: 2, params: []promAlertArgKind{promArgMatrix, promArgScalar}},
		"present_over_time":            promSigMat1,
		"quantile_over_time":           {minArgs: 2, maxArgs: 2, params: []promAlertArgKind{promArgScalar, promArgMatrix}},
		"rad":                          promSigVec1,
		"rate":                         promSigMat1,
		"resets":                       promSigMat1,
		"round":                        {minArgs: 1, maxArgs: 2, params: []promAlertArgKind{promArgVector, promArgScalar}},
		"scalar":                       promSigVec1,
		"sgn":                          promSigVec1,
		"sin":                          promSigVec1,
		"sinh":                         promSigVec1,
		"sort":                         promSigVec1,
		"sort_by_label":                {minArgs: 1, maxArgs: -1, params: []promAlertArgKind{promArgVector}, variadic: promArgString},
		"sort_by_label_desc":           {minArgs: 1, maxArgs: -1, params: []promAlertArgKind{promArgVector}, variadic: promArgString},
		"sort_desc":                    promSigVec1,
		"sqrt":                         promSigVec1,
		"stddev_over_time":             promSigMat1,
		"stdvar_over_time":             promSigMat1,
		"sum_over_time":                promSigMat1,
		"tan":                          promSigVec1,
		"tanh":                         promSigVec1,
		"time":                         {minArgs: 0, maxArgs: 0},
		"timestamp":                    promSigVec1,
		"vector":                       {minArgs: 1, maxArgs: 1, params: []promAlertArgKind{promArgScalar}},
		"year":                         promSigVec0Or1,
	}
)

func promArgCountDesc(sig promAlertFuncSig) string {
	if sig.maxArgs < 0 {
		return fmt.Sprintf("at least %d arguments", sig.minArgs)
	}
	if sig.minArgs == sig.maxArgs {
		if sig.minArgs == 1 {
			return "1 argument"
		}
		return fmt.Sprintf("%d arguments", sig.minArgs)
	}
	return fmt.Sprintf("%d to %d arguments", sig.minArgs, sig.maxArgs)
}

func promValidateFuncArgs(p *promAlertJoinParser, fn string, sig promAlertFuncSig, args []promAlertExprVal) bool {
	valid := true
	if len(args) < sig.minArgs || (sig.maxArgs >= 0 && len(args) > sig.maxArgs) {
		switch fn {
		case "absent":
			p.problems = append(p.problems, fmt.Sprintf("%s: absent() requires a single instant vector argument", p.prefix))
		case "absent_over_time":
			p.problems = append(p.problems, fmt.Sprintf("%s: absent_over_time() requires a single range vector or subquery argument", p.prefix))
		case "rate", "increase", "irate":
			p.problems = append(p.problems, fmt.Sprintf("%s: %s() requires a single range vector argument", p.prefix, fn))
		default:
			p.problems = append(p.problems, fmt.Sprintf("%s: function %s() expects %s, got %d", p.prefix, fn, promArgCountDesc(sig), len(args)))
		}
		valid = false
	}
	for i, a := range args {
		var want promAlertArgKind
		switch {
		case i < len(sig.params):
			want = sig.params[i]
		case sig.variadic != 0:
			want = sig.variadic
		default:
			continue
		}
		switch want {
		case promArgVector:
			if a.isScalar || a.isString || a.isLabelSelector || a.hasRange {
				valid = false
				switch {
				case fn == "absent" && len(args) == 1:
					p.problems = append(p.problems, fmt.Sprintf("%s: absent() requires a single instant vector argument", p.prefix))
				case a.hasRange:
					p.problems = append(p.problems, fmt.Sprintf("%s: function %s() cannot take a range vector argument", p.prefix, fn))
				default:
					p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be an instant vector", p.prefix, fn, i+1))
				}
			}
		case promArgMatrix:
			if !a.hasRange {
				valid = false
				switch fn {
				case "absent_over_time":
					if len(args) == 1 {
						p.problems = append(p.problems, fmt.Sprintf("%s: absent_over_time() requires a single range vector or subquery argument", p.prefix))
					} else {
						p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be a range vector", p.prefix, fn, i+1))
					}
				case "rate", "increase", "irate":
					if len(args) == 1 {
						p.problems = append(p.problems, fmt.Sprintf("%s: %s() requires a single range vector argument", p.prefix, fn))
					} else {
						p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be a range vector", p.prefix, fn, i+1))
					}
				default:
					p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be a range vector", p.prefix, fn, i+1))
				}
			}
		case promArgScalar:
			if !a.isScalar {
				valid = false
				p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be a scalar", p.prefix, fn, i+1))
			}
		case promArgString:
			if !a.isString {
				valid = false
				p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be a string", p.prefix, fn, i+1))
			}
		case promArgLabelSelector:
			if !a.isLabelSelector {
				valid = false
				p.problems = append(p.problems, fmt.Sprintf("%s: function %s() argument %d must be a label selector", p.prefix, fn, i+1))
			}
		}
	}
	return valid
}

// promCompileAnchoredRegex validates pattern on its own before anchoring it
// with ^(?s:...)$, matching Prometheus's matcher parser so unbalanced
// parentheses such as "prod)(west" cannot become valid once wrapped.
func promCompileAnchoredRegex(pattern string) (*regexp.Regexp, *syntax.Regexp, error) {
	rawSyn, err := syntax.Parse(pattern, syntax.Perl|syntax.DotNL)
	if err != nil {
		return nil, nil, err
	}
	re, err := regexp.Compile("^(?s:" + pattern + ")$")
	if err != nil {
		return nil, nil, err
	}
	return re, rawSyn, nil
}

// promTemplateRefs expands rep with the standard library to find whether it
// has literal text and which capture groups unconditionally contribute when
// non-empty, so the template grammar always matches the Go release in use.
// Other groups are marked participated-empty (0, 0) rather than unset (-1) so
// an earlier group with a duplicate name shadows named references (such as
// ${h}) while explicit numeric references (such as $2) still resolve directly.
func promTemplateRefs(re *regexp.Regexp, rep string) (hasLiteral bool, refs []int) {
	n := re.NumSubexp() + 1
	allEmpty := make([]int, 2*n)
	if len(re.ExpandString(nil, rep, "", allEmpty)) > 0 {
		return true, nil
	}
	for g := 0; g < n; g++ {
		m := slices.Clone(allEmpty)
		m[2*g], m[2*g+1] = 0, 1
		if len(re.ExpandString(nil, rep, "x", m)) > 0 {
			refs = append(refs, g)
		}
	}
	return false, refs
}

func promSyntaxRuneBounds(re *syntax.Regexp) (minRunes, maxRunes int, matchable bool) {
	switch re.Op {
	case syntax.OpNoMatch:
		return 0, 0, false
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0, 0, true
	case syntax.OpLiteral:
		return len(re.Rune), len(re.Rune), true
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return 0, 0, false
		}
		return 1, 1, true
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1, 1, true
	case syntax.OpCapture:
		return promSyntaxRuneBounds(re.Sub[0])
	case syntax.OpQuest:
		_, mx, ok := promSyntaxRuneBounds(re.Sub[0])
		if !ok {
			return 0, 0, true
		}
		return 0, mx, true
	case syntax.OpStar:
		_, mx, ok := promSyntaxRuneBounds(re.Sub[0])
		if !ok || mx == 0 {
			return 0, 0, true
		}
		return 0, -1, true
	case syntax.OpPlus:
		mn, mx, ok := promSyntaxRuneBounds(re.Sub[0])
		if !ok {
			return 0, 0, false
		}
		if mx == 0 {
			return 0, 0, true
		}
		return mn, -1, true
	case syntax.OpRepeat:
		if re.Max == 0 {
			return 0, 0, true
		}
		mn, mx, ok := promSyntaxRuneBounds(re.Sub[0])
		if !ok {
			if re.Min == 0 {
				return 0, 0, true
			}
			return 0, 0, false
		}
		outMin := 0
		if re.Min > 0 && mn > 0 {
			outMin = 1
		}
		outMax := 0
		switch {
		case mx == 0:
			outMax = 0
		case re.Max < 0 || mx < 0:
			outMax = -1
		default:
			outMax = 1
		}
		return outMin, outMax, true
	case syntax.OpConcat:
		outMin := 0
		outMax := 0
		for _, sub := range re.Sub {
			mn, mx, ok := promSyntaxRuneBounds(sub)
			if !ok {
				return 0, 0, false
			}
			if mn > 0 {
				outMin = 1
			}
			if outMax < 0 || mx < 0 {
				outMax = -1
			} else if mx > 0 {
				outMax = 1
			}
		}
		return outMin, outMax, true
	case syntax.OpAlternate:
		anyOK := false
		outMin := 1
		outMax := 0
		for _, sub := range re.Sub {
			mn, mx, ok := promSyntaxRuneBounds(sub)
			if !ok {
				continue
			}
			anyOK = true
			if mn == 0 {
				outMin = 0
			}
			if outMax < 0 || mx < 0 {
				outMax = -1
			} else if mx > outMax {
				outMax = mx
			}
		}
		if !anyOK {
			return 0, 0, false
		}
		return outMin, outMax, true
	}
	return 0, -1, true
}

func promSyntaxContainsCap(re *syntax.Regexp, targetCap int) bool {
	if re.Op == syntax.OpCapture && re.Cap == targetCap {
		return true
	}
	for _, sub := range re.Sub {
		if promSyntaxContainsCap(sub, targetCap) {
			return true
		}
	}
	return false
}

// promSyntaxCanLeaveCapEmpty reports whether an unsimplified regexp AST can
// match "" (withoutEmpty) or a non-empty string (withoutNonEmpty) while leaving
// capture group targetCap unparticipated or last captured as "".
func promSyntaxCanLeaveCapEmpty(re *syntax.Regexp, targetCap int) (withoutEmpty, withoutNonEmpty bool) {
	if !promSyntaxContainsCap(re, targetCap) {
		mn, mx, ok := promSyntaxRuneBounds(re)
		if !ok {
			return false, false
		}
		return mn == 0, mx != 0
	}
	switch re.Op {
	case syntax.OpCapture:
		if re.Cap == targetCap {
			mn, _, ok := promSyntaxRuneBounds(re.Sub[0])
			if !ok {
				return false, false
			}
			return mn == 0, false
		}
		return promSyntaxCanLeaveCapEmpty(re.Sub[0], targetCap)
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			e, ne := promSyntaxCanLeaveCapEmpty(sub, targetCap)
			withoutEmpty = withoutEmpty || e
			withoutNonEmpty = withoutNonEmpty || ne
		}
		return withoutEmpty, withoutNonEmpty
	case syntax.OpQuest:
		_, subNE := promSyntaxCanLeaveCapEmpty(re.Sub[0], targetCap)
		return true, subNE
	case syntax.OpStar:
		subE, subNE := promSyntaxCanLeaveCapEmpty(re.Sub[0], targetCap)
		_, subMax, subOK := promSyntaxRuneBounds(re.Sub[0])
		return true, subNE || (subE && subOK && subMax != 0)
	case syntax.OpPlus:
		subE, subNE := promSyntaxCanLeaveCapEmpty(re.Sub[0], targetCap)
		_, subMax, subOK := promSyntaxRuneBounds(re.Sub[0])
		if !subOK {
			return false, false
		}
		return subE, subNE || (subE && subMax != 0)
	case syntax.OpRepeat:
		if re.Max == 0 {
			return true, false
		}
		subE, subNE := promSyntaxCanLeaveCapEmpty(re.Sub[0], targetCap)
		_, subMax, subOK := promSyntaxRuneBounds(re.Sub[0])
		if !subOK {
			if re.Min == 0 {
				return true, false
			}
			return false, false
		}
		canOverwriteOnLast := re.Max != 1 && subE && subMax != 0
		if re.Min == 0 {
			return true, subNE || canOverwriteOnLast
		}
		return subE, subNE || canOverwriteOnLast
	case syntax.OpConcat:
		capIdx := -1
		otherMin := 0
		otherHasNonEmpty := false
		for i, sub := range re.Sub {
			if promSyntaxContainsCap(sub, targetCap) {
				capIdx = i
				continue
			}
			mn, mx, ok := promSyntaxRuneBounds(sub)
			if !ok {
				return false, false
			}
			if mn > 0 {
				otherMin = 1
			}
			if mx != 0 {
				otherHasNonEmpty = true
			}
		}
		if capIdx < 0 {
			return otherMin == 0, otherHasNonEmpty
		}
		capE, capNE := promSyntaxCanLeaveCapEmpty(re.Sub[capIdx], targetCap)
		return capE && otherMin == 0, capNE || (capE && otherHasNonEmpty)
	}
	return true, true
}

func promCaptureMustBeNonEmpty(rawSyn *syntax.Regexp, targetCap int, srcNonEmpty bool) bool {
	if rawSyn == nil || targetCap <= 0 {
		return false
	}
	withoutEmpty, withoutNonEmpty := promSyntaxCanLeaveCapEmpty(rawSyn, targetCap)
	if srcNonEmpty {
		return !withoutNonEmpty
	}
	return !withoutEmpty && !withoutNonEmpty
}

// promReplacementCanBeEmpty reports whether a Go regexp replacement template
// could expand to "" on a matching input (for example "", or "$1" when group 1
// is optional or can match empty).
func promReplacementCanBeEmpty(rep string, re *regexp.Regexp, rawSyn *syntax.Regexp, srcSurviving, srcIsEmptyName bool) bool {
	if srcIsEmptyName {
		if !re.MatchString("") {
			return false
		}
		return len(re.ExpandString(nil, rep, "", re.FindStringSubmatchIndex(""))) == 0
	}
	hasLiteral, refs := promTemplateRefs(re, rep)
	if hasLiteral {
		return false
	}
	for _, g := range refs {
		if g == 0 {
			if srcSurviving || !re.MatchString("") {
				return false
			}
			continue
		}
		if promCaptureMustBeNonEmpty(rawSyn, g, srcSurviving) {
			return false
		}
	}
	return true
}

func promSyntaxIsAnyRune(re *syntax.Regexp) bool {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	switch re.Op {
	case syntax.OpAnyChar:
		return true
	case syntax.OpCharClass:
		return len(re.Rune) == 2 && re.Rune[0] == 0 && re.Rune[1] == unicode.MaxRune
	}
	return false
}

func promSyntaxIsStartAnchor(op syntax.Op, atStart bool) bool {
	return op == syntax.OpEmptyMatch || (atStart && (op == syntax.OpBeginLine || op == syntax.OpBeginText))
}

func promSyntaxIsEndAnchor(op syntax.Op, atEnd bool) bool {
	return op == syntax.OpEmptyMatch || (atEnd && (op == syntax.OpEndLine || op == syntax.OpEndText))
}

func promSyntaxMatchesAll(re *syntax.Regexp, srcSurviving, atStart, atEnd bool) bool {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	switch re.Op {
	case syntax.OpStar:
		return promSyntaxIsAnyRune(re.Sub[0])
	case syntax.OpPlus:
		return srcSurviving && promSyntaxIsAnyRune(re.Sub[0])
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if promSyntaxMatchesAll(sub, srcSurviving, atStart, atEnd) {
				return true
			}
		}
		return false
	case syntax.OpConcat:
		start := 0
		for start < len(re.Sub) && promSyntaxIsStartAnchor(re.Sub[start].Op, atStart) {
			start++
		}
		end := len(re.Sub)
		for end > start && promSyntaxIsEndAnchor(re.Sub[end-1].Op, atEnd) {
			end--
		}
		var core []*syntax.Regexp
		for _, sub := range re.Sub[start:end] {
			if sub.Op != syntax.OpEmptyMatch {
				core = append(core, sub)
			}
		}
		if len(core) == 1 {
			return promSyntaxMatchesAll(core[0], srcSurviving, atStart, atEnd)
		}
		// Simplify() keeps OpPlus and rewrites x{n,} (n>=2);
		// handle multi-part forms such as (.*)(.*), ..*, and .*. here.
		minRunes := 0
		hasZeroOrMoreAny := false
		for i, sub := range core {
			first := atStart && i == 0
			last := atEnd && i == len(core)-1
			switch {
			case promSyntaxMatchesAll(sub, false, first, last):
				hasZeroOrMoreAny = true
			case srcSurviving && promSyntaxMatchesAll(sub, true, first, last):
				hasZeroOrMoreAny = true
				minRunes++
			case promSyntaxIsAnyRune(sub):
				minRunes++
			default:
				return false
			}
		}
		return hasZeroOrMoreAny && (minRunes == 0 || (srcSurviving && minRunes <= 1))
	}
	return false
}

func promRegexMatchesAllValues(reSrc string, srcInSurvivingLabels bool) bool {
	re, err := syntax.Parse(reSrc, syntax.Perl|syntax.DotNL)
	if err != nil {
		return false
	}
	return promSyntaxMatchesAll(re.Simplify(), srcInSurvivingLabels, true, true)
}

func evalPromAlertFunc(p *promAlertJoinParser, fn string, args []promAlertExprVal) promAlertExprVal {
	anyModInvalid := false
	for _, a := range args {
		if a.modifiersInvalid {
			anyModInvalid = true
		}
	}
	switch fn {
	case "vector", "day_of_month", "day_of_week", "day_of_year",
		"days_in_month", "hour", "minute", "month", "year":
		if fn != "vector" && len(args) == 1 && !args[0].isScalar && !args[0].isString {
			a := args[0]
			return promAlertExprVal{
				modifiersInvalid: anyModInvalid,
				hasRatedResult:   a.hasRatedResult,
				rawSelectors:     slices.Clone(a.rawSelectors),
				declaredLabels:   copyLabelSet(a.declaredLabels),
				survivingLabels:  copyLabelSet(a.survivingLabels),
			}
		}
		return promAlertExprVal{
			modifiersInvalid: anyModInvalid,
			declaredLabels:   map[string]bool{},
			survivingLabels:  map[string]bool{},
		}
	case "absent":
		if len(args) == 1 && args[0].isDirectSelector && !args[0].hasRange {
			return promAlertExprVal{
				modifiersInvalid: anyModInvalid,
				declaredLabels:   copyLabelSet(args[0].directSelectorLabels),
				survivingLabels:  copyLabelSet(args[0].directSelectorLabels),
			}
		}
		return promAlertExprVal{
			modifiersInvalid: anyModInvalid,
			declaredLabels:   map[string]bool{},
			survivingLabels:  map[string]bool{},
		}
	case "absent_over_time":
		if len(args) == 1 && args[0].isDirectSelector && args[0].hasRange && !args[0].isSubquery {
			return promAlertExprVal{
				modifiersInvalid: anyModInvalid,
				declaredLabels:   copyLabelSet(args[0].directSelectorLabels),
				survivingLabels:  copyLabelSet(args[0].directSelectorLabels),
			}
		}
		return promAlertExprVal{
			modifiersInvalid: anyModInvalid,
			declaredLabels:   map[string]bool{},
			survivingLabels:  map[string]bool{},
		}
	case "scalar":
		return promAlertExprVal{
			isScalar:         true,
			modifiersInvalid: anyModInvalid,
		}
	case "histogram_quantile":
		if len(args) == 2 && !args[1].isScalar && !args[1].isString {
			a := args[1]
			surviving := copyLabelSet(a.survivingLabels)
			delete(surviving, "le")
			return promAlertExprVal{
				modifiersInvalid: anyModInvalid,
				hasRatedResult:   a.hasRatedResult,
				rawSelectors:     slices.Clone(a.rawSelectors),
				declaredLabels:   copyLabelSet(a.declaredLabels),
				survivingLabels:  surviving,
			}
		}
		return promAlertExprVal{modifiersInvalid: anyModInvalid}
	case "rate", "increase", "irate":
		if len(args) == 1 && !args[0].isScalar && !args[0].isString {
			a := args[0]
			return promAlertExprVal{
				modifiersInvalid: anyModInvalid,
				hasRatedResult:   true,
				declaredLabels:   copyLabelSet(a.declaredLabels),
				survivingLabels:  copyLabelSet(a.survivingLabels),
			}
		}
		return promAlertExprVal{modifiersInvalid: anyModInvalid}
	case "label_replace":
		if len(args) != 5 {
			return promAlertExprVal{modifiersInvalid: anyModInvalid}
		}
		a := args[0]
		outDeclared := copyLabelSet(a.declaredLabels)
		outSurviving := copyLabelSet(a.survivingLabels)
		if args[1].isString && args[2].isString && args[3].isString && args[4].isString {
			dst := args[1].strVal
			rep := args[2].strVal
			src := args[3].strVal
			reSrc := args[4].strVal
			labelValid := true
			if !isPromGroupingIdent(dst) {
				p.problems = append(p.problems, fmt.Sprintf("%s: label_replace() invalid destination label %q", p.prefix, dst))
				labelValid = false
			}
			if src != "" && !isPromGroupingIdent(src) {
				p.problems = append(p.problems, fmt.Sprintf("%s: label_replace() invalid source label %q", p.prefix, src))
				labelValid = false
			}
			if labelValid {
				if re, rawSyn, err := promCompileAnchoredRegex(reSrc); err != nil {
					p.problems = append(p.problems, fmt.Sprintf("%s: label_replace() invalid regex %q: %v", p.prefix, reSrc, err))
				} else {
					if rep != "" {
						outDeclared[dst] = true
					}
					switch {
					case promReplacementCanBeEmpty(rep, re, rawSyn, a.survivingLabels[src], src == ""):
						delete(outSurviving, dst)
					case promRegexMatchesAllValues(reSrc, a.survivingLabels[src]):
						outSurviving[dst] = true
					case src == dst && re.MatchString(""):
						outSurviving[dst] = true
					// No series has an empty label name, so
					// src == "" always reads as "".
					case src == "" && re.MatchString(""):
						outSurviving[dst] = true
					}
				}
			}
		}
		return promAlertExprVal{
			modifiersInvalid:  anyModInvalid,
			hasRatedResult:    a.hasRatedResult,
			rawSelectors:      slices.Clone(a.rawSelectors),
			rateableSelectors: slices.Clone(a.rateableSelectors),
			declaredLabels:    outDeclared,
			survivingLabels:   outSurviving,
		}
	case "label_join":
		if len(args) < 3 {
			return promAlertExprVal{modifiersInvalid: anyModInvalid}
		}
		a := args[0]
		outDeclared := copyLabelSet(a.declaredLabels)
		outSurviving := copyLabelSet(a.survivingLabels)
		if args[1].isString && args[2].isString {
			dst := args[1].strVal
			sep := args[2].strVal
			if !isPromGroupingIdent(dst) {
				p.problems = append(p.problems, fmt.Sprintf("%s: label_join() invalid destination label %q", p.prefix, dst))
			} else {
				invalidSrc := false
				hasSurvivingSrc := false
				for _, srcArg := range args[3:] {
					if !srcArg.isString {
						invalidSrc = true
						continue
					}
					if !isPromGroupingIdent(srcArg.strVal) {
						p.problems = append(p.problems, fmt.Sprintf("%s: label_join() invalid source label %q", p.prefix, srcArg.strVal))
						invalidSrc = true
						continue
					}
					if a.survivingLabels[srcArg.strVal] {
						hasSurvivingSrc = true
					}
				}
				if !invalidSrc && len(args[3:]) > 0 {
					outDeclared[dst] = true
				}
				if !invalidSrc && ((len(args[3:]) >= 2 && sep != "") || hasSurvivingSrc) {
					outSurviving[dst] = true
				} else {
					delete(outSurviving, dst)
				}
			}
		}
		return promAlertExprVal{
			modifiersInvalid:  anyModInvalid,
			hasRatedResult:    a.hasRatedResult,
			rawSelectors:      slices.Clone(a.rawSelectors),
			rateableSelectors: slices.Clone(a.rateableSelectors),
			declaredLabels:    outDeclared,
			survivingLabels:   outSurviving,
		}
	case "info":
		if len(args) < 1 || args[0].isScalar || args[0].isString || args[0].isLabelSelector {
			return promAlertExprVal{modifiersInvalid: anyModInvalid}
		}
		a := args[0]
		outDeclared := copyLabelSet(a.declaredLabels)
		outSurviving := copyLabelSet(a.survivingLabels)
		if len(args) == 2 && args[1].isLabelSelector {
			outDeclared = unionLabelSets(outDeclared, args[1].declaredLabels)
			outSurviving = unionLabelSets(outSurviving, args[1].survivingLabels)
		}
		return promAlertExprVal{
			modifiersInvalid:  anyModInvalid,
			hasRatedResult:    a.hasRatedResult,
			rawSelectors:      slices.Clone(a.rawSelectors),
			rateableSelectors: slices.Clone(a.rateableSelectors),
			declaredLabels:    outDeclared,
			survivingLabels:   outSurviving,
		}
	case "sort", "sort_desc", "sort_by_label", "sort_by_label_desc":
		if len(args) < 1 || args[0].isScalar || args[0].isString || args[0].isLabelSelector {
			return promAlertExprVal{modifiersInvalid: anyModInvalid}
		}
		if fn == "sort_by_label" || fn == "sort_by_label_desc" {
			for _, lblArg := range args[1:] {
				if lblArg.isString && !isPromGroupingIdent(lblArg.strVal) {
					p.problems = append(p.problems, fmt.Sprintf("%s: %s() invalid label name %q", p.prefix, fn, lblArg.strVal))
				}
			}
		}
		a := args[0]
		return promAlertExprVal{
			modifiersInvalid:  anyModInvalid,
			hasRatedResult:    a.hasRatedResult,
			rawSelectors:      slices.Clone(a.rawSelectors),
			rateableSelectors: slices.Clone(a.rateableSelectors),
			declaredLabels:    copyLabelSet(a.declaredLabels),
			survivingLabels:   copyLabelSet(a.survivingLabels),
		}
	default:
		for _, a := range args {
			if !a.isScalar && !a.isString && !a.isLabelSelector {
				return promAlertExprVal{
					modifiersInvalid: anyModInvalid,
					hasRatedResult:   a.hasRatedResult,
					rawSelectors:     slices.Clone(a.rawSelectors),
					declaredLabels:   copyLabelSet(a.declaredLabels),
					survivingLabels:  copyLabelSet(a.survivingLabels),
				}
			}
		}
		return promAlertExprVal{
			isScalar:         true,
			modifiersInvalid: anyModInvalid,
		}
	}
}

func isPromComparisonOp(op string) bool {
	switch op {
	case "==", "!=", "<", "<=", ">", ">=":
		return true
	}
	return false
}

func combineBinaryVals(
	op string,
	lhs, rhs promAlertExprVal,
	hasBool bool,
	hasOn bool,
	onLabels []string,
	hasIgnoring bool,
	ignoringLabels []string,
	hasGroupLeft bool,
	hasGroupRight bool,
	groupExtra []string,
) promAlertExprVal {
	modInvalid := lhs.modifiersInvalid || rhs.modifiersInvalid
	ratedResult := lhs.hasRatedResult || rhs.hasRatedResult
	rawSelectors := mergeRawSelectorIdxs(lhs.rawSelectors, rhs.rawSelectors)
	var rateableSelectors []int
	switch {
	case hasBool:
		rateableSelectors = nil
	case isPromComparisonOp(op):
		if lhs.isScalar {
			rateableSelectors = slices.Clone(rhs.rateableSelectors)
		} else {
			rateableSelectors = slices.Clone(lhs.rateableSelectors)
		}
	case op == "and" || op == "unless":
		rateableSelectors = slices.Clone(lhs.rateableSelectors)
	}
	switch {
	case lhs.isScalar && rhs.isScalar:
		return promAlertExprVal{
			isScalar:         true,
			modifiersInvalid: modInvalid,
		}
	case lhs.isScalar:
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    copyLabelSet(rhs.declaredLabels),
			survivingLabels:   copyLabelSet(rhs.survivingLabels),
		}
	case rhs.isScalar:
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    copyLabelSet(lhs.declaredLabels),
			survivingLabels:   copyLabelSet(lhs.survivingLabels),
		}
	case op == "or":
		return promAlertExprVal{
			modifiersInvalid: modInvalid,
			hasRatedResult:   ratedResult,
			rawSelectors:     rawSelectors,
			declaredLabels:   intersectLabelSets(lhs.declaredLabels, rhs.declaredLabels),
			survivingLabels:  intersectLabelSets(lhs.survivingLabels, rhs.survivingLabels),
		}
	case op == "and" || op == "unless":
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    copyLabelSet(lhs.declaredLabels),
			survivingLabels:   copyLabelSet(lhs.survivingLabels),
		}
	case hasGroupLeft:
		extraSet := sliceToLabelSet(groupExtra)
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    unionLabelSets(diffLabelSets(lhs.declaredLabels, extraSet), intersectLabelSets(rhs.declaredLabels, extraSet)),
			survivingLabels:   unionLabelSets(diffLabelSets(lhs.survivingLabels, extraSet), intersectLabelSets(rhs.survivingLabels, extraSet)),
		}
	case hasGroupRight:
		extraSet := sliceToLabelSet(groupExtra)
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    unionLabelSets(diffLabelSets(rhs.declaredLabels, extraSet), intersectLabelSets(lhs.declaredLabels, extraSet)),
			survivingLabels:   unionLabelSets(diffLabelSets(rhs.survivingLabels, extraSet), intersectLabelSets(lhs.survivingLabels, extraSet)),
		}
	case hasOn:
		onSet := sliceToLabelSet(onLabels)
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    intersectLabelSets(lhs.declaredLabels, rhs.declaredLabels),
			survivingLabels:   intersectLabelSets(intersectLabelSets(lhs.survivingLabels, rhs.survivingLabels), onSet),
		}
	case hasIgnoring:
		ignSet := sliceToLabelSet(ignoringLabels)
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    intersectLabelSets(lhs.declaredLabels, rhs.declaredLabels),
			survivingLabels:   diffLabelSets(intersectLabelSets(lhs.survivingLabels, rhs.survivingLabels), ignSet),
		}
	default:
		return promAlertExprVal{
			modifiersInvalid:  modInvalid,
			hasRatedResult:    ratedResult,
			rawSelectors:      rawSelectors,
			rateableSelectors: rateableSelectors,
			declaredLabels:    intersectLabelSets(lhs.declaredLabels, rhs.declaredLabels),
			survivingLabels:   intersectLabelSets(lhs.survivingLabels, rhs.survivingLabels),
		}
	}
}

func (p *promAlertJoinParser) skipWS() {
	for p.pos < len(p.masked) {
		switch p.masked[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *promAlertJoinParser) peekByte() byte {
	p.skipWS()
	if p.pos >= len(p.masked) {
		return 0
	}
	return p.masked[p.pos]
}

func (p *promAlertJoinParser) scanWordAt(start int) (string, int) {
	i := start
	if i >= len(p.masked) {
		return "", start
	}
	b := p.masked[i]
	if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && b != '_' && b != ':' {
		return "", start
	}
	i++
	for i < len(p.masked) {
		c := p.masked[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ':' {
			i++
			continue
		}
		break
	}
	return p.masked[start:i], i
}

func (p *promAlertJoinParser) consumeKeyword(kw string) bool {
	var unused int
	return p.consumeKeywordAt(kw, &unused)
}

func (p *promAlertJoinParser) consumeKeywordAt(kw string, startOut *int) bool {
	p.skipWS()
	word, wEnd := p.scanWordAt(p.pos)
	if word == "" || !strings.EqualFold(word, kw) {
		return false
	}
	*startOut = p.pos
	p.pos = wEnd
	return true
}

func isPromWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func isPromGroupingIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '_' {
				return false
			}
			continue
		}
		if !isPromIdentChar(c) {
			return false
		}
	}
	return true
}

func unquotePromStringLiteral(rawMasked, rawOrig string) (string, bool) {
	if rawOrig == "" {
		return "", false
	}
	switch rawOrig[0] {
	case '"', '`':
		u, err := strconv.Unquote(rawOrig)
		if err != nil || !utf8.ValidString(u) {
			return "", false
		}
		return u, true
	case '\'':
		if len(rawOrig) < 2 || rawOrig[len(rawOrig)-1] != '\'' {
			return "", false
		}
		if strings.ContainsRune(rawOrig[1:len(rawOrig)-1], '\n') {
			return "", false
		}
		if len(rawMasked) >= 2 && strings.IndexByte(rawMasked[1:len(rawMasked)-1], '\'') >= 0 {
			return "", false
		}
		var b strings.Builder
		s := rawOrig[1 : len(rawOrig)-1]
		for s != "" {
			c, multibyte, tail, err := strconv.UnquoteChar(s, '\'')
			if err != nil {
				return "", false
			}
			s = tail
			if c < utf8.RuneSelf || !multibyte {
				b.WriteByte(byte(c))
			} else {
				b.WriteRune(c)
			}
		}
		u := b.String()
		if !utf8.ValidString(u) {
			return "", false
		}
		return u, true
	default:
		return "", false
	}
}

func unquotePromGroupingLabel(rawMasked, rawOrig string) (string, bool) {
	if rawOrig == "" {
		return "", false
	}
	switch rawOrig[0] {
	case '"', '\'', '`':
		u, ok := unquotePromStringLiteral(rawMasked, rawOrig)
		if !ok || u == "" {
			return "", false
		}
		return u, true
	default:
		if !isPromGroupingIdent(rawOrig) {
			return "", false
		}
		return rawOrig, true
	}
}

func promAlertParseLabelList(expr, masked string, start, end int) ([]string, bool) {
	if start < 0 || end < start || end > len(masked) || len(expr) != len(masked) {
		return nil, false
	}
	inner := masked[start:end]
	segs := strings.Split(inner, ",")
	labels := make([]string, 0, len(segs))
	offset := start
	for i, seg := range segs {
		segStart := offset
		segEnd := offset + len(seg)
		offset = segEnd + 1

		tokStart := segStart
		for tokStart < segEnd && isPromWS(masked[tokStart]) {
			tokStart++
		}
		tokEnd := segEnd
		for tokEnd > tokStart && isPromWS(masked[tokEnd-1]) {
			tokEnd--
		}
		if tokStart == tokEnd {
			// Allow empty () or a single trailing comma (e.g. by (job,)).
			if len(segs) == 1 || (i == len(segs)-1 && len(labels) > 0) {
				continue
			}
			return nil, false
		}
		lbl, ok := unquotePromGroupingLabel(masked[tokStart:tokEnd], expr[tokStart:tokEnd])
		if !ok {
			return nil, false
		}
		labels = append(labels, lbl)
	}
	return labels, true
}

func (p *promAlertJoinParser) readParenLabelList() ([]string, bool) {
	p.skipWS()
	if p.pos >= len(p.masked) || p.masked[p.pos] != '(' {
		p.failed = true
		return nil, false
	}
	openIdx := p.pos
	closeIdx := promAlertMatchForwardParen(p.masked, openIdx)
	if closeIdx < 0 {
		p.failed = true
		return nil, false
	}
	p.pos = closeIdx + 1
	labels, ok := promAlertParseLabelList(p.expr, p.masked, openIdx+1, closeIdx)
	if !ok {
		p.failed = true
		return nil, false
	}
	return labels, true
}

func (p *promAlertJoinParser) skipQuotedString() {
	if p.pos >= len(p.masked) {
		return
	}
	quote := p.masked[p.pos]
	p.pos++
	for p.pos < len(p.masked) {
		if p.masked[p.pos] == quote {
			p.pos++
			return
		}
		p.pos++
	}
	p.failed = true
}

func (p *promAlertJoinParser) skipNumber() {
	for p.pos < len(p.masked) {
		c := p.masked[p.pos]
		if !isPromIdentChar(c) && c != '.' {
			break
		}
		if (c == 'e' || c == 'E') && p.pos+1 < len(p.masked) && (p.masked[p.pos+1] == '+' || p.masked[p.pos+1] == '-') {
			p.pos += 2
			continue
		}
		p.pos++
	}
}

func isPromAlertDuration(s string, allowZero bool) bool {
	if s == "" || !promAlertDurationRE.MatchString(s) {
		return false
	}
	return allowZero || !promAlertZeroDurRE.MatchString(s)
}

func isPromAlertTimestamp(s string) bool {
	if s == "" {
		return false
	}
	if _, err := strconv.ParseInt(s, 0, 64); err == nil {
		return true
	}
	f, err := strconv.ParseFloat(s, 64)
	return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func matchPromAlertRangeTail(after string) (string, bool) {
	if !strings.HasPrefix(after, "[") {
		return "", false
	}
	closeIdx := strings.IndexByte(after, ']')
	if closeIdx < 0 {
		return "", false
	}
	if !isPromAlertAbsentCloseTail(after[closeIdx+1:]) {
		return "", false
	}
	inner := strings.TrimSpace(after[1:closeIdx])
	if !isPromAlertDuration(inner, true) {
		return "", false
	}
	return inner, true
}

func isPromAlertAbsentCloseTail(after string) bool {
	p := &promAlertJoinParser{masked: after}
	if !p.parseOffsetAndAtModifiers() {
		return false
	}
	return p.peekByte() == ')'
}

func (p *promAlertJoinParser) peekKeyword(kw string) bool {
	p.skipWS()
	word, _ := p.scanWordAt(p.pos)
	return word != "" && strings.EqualFold(word, kw)
}

func (p *promAlertJoinParser) parseAtModifier() bool {
	p.pos++
	p.skipWS()
	if word, wEnd := p.scanWordAt(p.pos); strings.EqualFold(word, "start") || strings.EqualFold(word, "end") {
		p.pos = wEnd
		if p.peekByte() != '(' {
			return false
		}
		p.pos++
		if p.peekByte() != ')' {
			return false
		}
		p.pos++
		return true
	}
	if p.pos < len(p.masked) && p.masked[p.pos] == '-' {
		p.pos++
		p.skipWS()
	}
	numStart := p.pos
	p.skipNumber()
	ts := p.masked[numStart:p.pos]
	if !isPromAlertTimestamp(ts) {
		if ts != "" {
			p.problems = append(p.problems, fmt.Sprintf("%s: invalid @ timestamp %q", p.prefix, ts))
		}
		return false
	}
	return true
}

func (p *promAlertJoinParser) parseOffsetModifier() bool {
	p.skipWS()
	if p.pos < len(p.masked) && p.masked[p.pos] == '-' {
		p.pos++
		p.skipWS()
	}
	durStart := p.pos
	for p.pos < len(p.masked) {
		c := p.masked[p.pos]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			p.pos++
			continue
		}
		break
	}
	dur := p.masked[durStart:p.pos]
	if !isPromAlertDuration(dur, true) {
		p.problems = append(p.problems, fmt.Sprintf("%s: invalid offset duration %q", p.prefix, dur))
		return false
	}
	return true
}

// parseOffsetAndAtModifiers parses at most one offset and one @ modifier in
// either order.
func (p *promAlertJoinParser) parseOffsetAndAtModifiers() bool {
	seenOffset := false
	seenAt := false
	for {
		p.skipWS()
		if p.pos >= len(p.masked) {
			return true
		}
		switch {
		case !seenAt && p.masked[p.pos] == '@':
			seenAt = true
			if !p.parseAtModifier() {
				return false
			}
		case !seenOffset && p.consumeKeyword("offset"):
			seenOffset = true
			if !p.parseOffsetModifier() {
				return false
			}
		default:
			return true
		}
	}
}

// parsePostfixModifiers parses at most one optional [...] range or subquery,
// followed by at most one offset and one @ modifier in either order.
func (p *promAlertJoinParser) parsePostfixModifiers(allowVectorRange bool) (hasRange, isSubquery, ok bool) {
	ok = true
	if p.peekByte() == '[' {
		closeIdx := strings.IndexByte(p.masked[p.pos:], ']')
		if closeIdx < 0 {
			p.failed = true
			return false, false, false
		}
		inner := strings.TrimSpace(p.masked[p.pos+1 : p.pos+closeIdx])
		if colonIdx := strings.IndexByte(inner, ':'); colonIdx >= 0 {
			isSubquery = true
			rangePart := strings.TrimSpace(inner[:colonIdx])
			stepPart := strings.TrimSpace(inner[colonIdx+1:])
			rangeOK := isPromAlertDuration(rangePart, false)
			stepOK := stepPart == "" || isPromAlertDuration(stepPart, false)
			if !rangeOK || !stepOK {
				p.problems = append(p.problems, fmt.Sprintf("%s: invalid range duration [%s]", p.prefix, inner))
				ok = false
			}
		} else {
			if !allowVectorRange {
				p.problems = append(p.problems, fmt.Sprintf("%s: ranges only allowed for vector selectors", p.prefix))
				p.failed = true
				return false, false, false
			}
			if !isPromAlertDuration(inner, false) {
				p.problems = append(p.problems, fmt.Sprintf("%s: invalid range duration [%s]", p.prefix, inner))
				ok = false
			}
		}
		hasRange = true
		p.pos += closeIdx + 1
	}

	if !allowVectorRange && !isSubquery {
		if p.peekByte() == '[' || p.peekByte() == '@' || p.peekKeyword("offset") {
			p.failed = true
			return hasRange, isSubquery, false
		}
		return hasRange, isSubquery, ok
	}

	if !p.parseOffsetAndAtModifiers() {
		p.failed = true
		return hasRange, isSubquery, false
	}
	if p.peekByte() == '[' || p.peekByte() == '@' || p.peekKeyword("offset") {
		p.failed = true
		return hasRange, isSubquery, false
	}
	return hasRange, isSubquery, ok
}

func (p *promAlertJoinParser) peekBinaryOp() (op string, prec int, rightAssoc bool, end int, ok bool) {
	p.skipWS()
	if p.pos >= len(p.masked) {
		return "", 0, false, 0, false
	}
	rest := p.masked[p.pos:]
	switch {
	case strings.HasPrefix(rest, "=="), strings.HasPrefix(rest, "!="), strings.HasPrefix(rest, "<="), strings.HasPrefix(rest, ">="):
		return rest[:2], 3, false, p.pos + 2, true
	case rest[0] == '^':
		return "^", 6, true, p.pos + 1, true
	case rest[0] == '*', rest[0] == '/', rest[0] == '%':
		return rest[:1], 5, false, p.pos + 1, true
	case rest[0] == '+', rest[0] == '-':
		return rest[:1], 4, false, p.pos + 1, true
	case rest[0] == '<', rest[0] == '>':
		return rest[:1], 3, false, p.pos + 1, true
	}
	word, wEnd := p.scanWordAt(p.pos)
	if word == "" {
		return "", 0, false, 0, false
	}
	switch strings.ToLower(word) {
	case "atan2":
		return "atan2", 5, false, wEnd, true
	case "and", "unless":
		return strings.ToLower(word), 2, false, wEnd, true
	case "or":
		return "or", 1, false, wEnd, true
	}
	return "", 0, false, 0, false
}

func (p *promAlertJoinParser) checkOnKeys(lhs, rhs promAlertExprVal, onLabels []string) {
	for _, lbl := range onLabels {
		if lbl == "" {
			continue
		}
		if !lhs.declaredLabels[lbl] || !rhs.declaredLabels[lbl] {
			p.problems = append(p.problems, fmt.Sprintf("%s: joins on undeclared label %q", p.prefix, lbl))
			continue
		}
		if !lhs.survivingLabels[lbl] || !rhs.survivingLabels[lbl] {
			p.problems = append(p.problems, fmt.Sprintf("%s: joins on label %q, which is dropped by aggregation", p.prefix, lbl))
		}
	}
}

func (p *promAlertJoinParser) parseExpr(minPrec int) promAlertExprVal {
	lhs := p.parseUnary()
	if p.failed {
		return lhs
	}
	for {
		op, prec, rightAssoc, opEnd, ok := p.peekBinaryOp()
		if !ok || prec < minPrec {
			break
		}
		p.pos = opEnd

		hasBool := p.consumeKeyword("bool")
		if hasBool && !isPromComparisonOp(op) {
			p.problems = append(p.problems, fmt.Sprintf("%s: bool modifier is only allowed on comparison operators, not %q", p.prefix, op))
			p.failed = true
			return lhs
		}
		hasOn := false
		hasIgnoring := false
		hasGroupLeft := false
		hasGroupRight := false
		var onStart int
		var onLabels []string
		var ignoringLabels []string
		var groupExtra []string

		switch {
		case p.consumeKeywordAt("on", &onStart):
			labels, ok := p.readParenLabelList()
			if !ok {
				return lhs
			}
			hasOn = true
			onLabels = labels
		case p.consumeKeyword("ignoring"):
			labels, ok := p.readParenLabelList()
			if !ok {
				return lhs
			}
			hasIgnoring = true
			ignoringLabels = labels
		}

		switch {
		case p.consumeKeyword("group_left"):
			hasGroupLeft = true
			if p.peekByte() == '(' {
				labels, ok := p.readParenLabelList()
				if !ok {
					return lhs
				}
				groupExtra = labels
			}
		case p.consumeKeyword("group_right"):
			hasGroupRight = true
			if p.peekByte() == '(' {
				labels, ok := p.readParenLabelList()
				if !ok {
					return lhs
				}
				groupExtra = labels
			}
		}

		nextMinPrec := prec + 1
		if rightAssoc {
			nextMinPrec = prec
		}
		rhs := p.parseExpr(nextMinPrec)
		if p.failed {
			return lhs
		}

		if lhs.isString || rhs.isString {
			p.problems = append(p.problems, fmt.Sprintf("%s: binary operator %q cannot take a string operand", p.prefix, op))
		}
		if lhs.hasRange || rhs.hasRange {
			p.problems = append(p.problems, fmt.Sprintf("%s: binary operator %q cannot take a range vector operand", p.prefix, op))
		}
		if (op == "and" || op == "or" || op == "unless") && (lhs.isScalar || rhs.isScalar) {
			p.problems = append(p.problems, fmt.Sprintf("%s: binary operator %q cannot take a scalar operand", p.prefix, op))
		}
		if hasOn {
			p.visitedOnStart[onStart] = true
			p.checkOnKeys(lhs, rhs, onLabels)
		}
		lhs = combineBinaryVals(op, lhs, rhs, hasBool, hasOn, onLabels, hasIgnoring, ignoringLabels, hasGroupLeft, hasGroupRight, groupExtra)
	}
	return lhs
}

func (p *promAlertJoinParser) parseUnary() promAlertExprVal {
	p.skipWS()
	if p.pos < len(p.masked) && (p.masked[p.pos] == '+' || p.masked[p.pos] == '-') {
		op := p.masked[p.pos : p.pos+1]
		p.pos++
		val := p.parseUnary()
		if val.isString {
			p.problems = append(p.problems, fmt.Sprintf("%s: unary operator %q cannot take a string operand", p.prefix, op))
		}
		if val.hasRange {
			p.problems = append(p.problems, fmt.Sprintf("%s: unary operator %q cannot take a range vector operand", p.prefix, op))
		}
		val.isDirectSelector = false
		val.directSelectorLabels = nil
		if op == "-" {
			val.rateableSelectors = nil
		}
		return val
	}
	return p.parsePrimary()
}

func (p *promAlertJoinParser) isKnownMetricSelectorAt(pos int) bool {
	for _, sel := range p.selectors {
		if sel.start == pos {
			return true
		}
	}
	return false
}

func (p *promAlertJoinParser) parseInfoLabelSelector() (promAlertExprVal, bool) {
	p.skipWS()
	if p.pos >= len(p.masked) || p.masked[p.pos] != '{' {
		p.failed = true
		return promAlertExprVal{}, false
	}
	start := p.pos
	closeIdx := strings.IndexByte(p.masked[start+1:], '}')
	if closeIdx < 0 {
		p.failed = true
		return promAlertExprVal{}, false
	}
	end := start + 1 + closeIdx + 1
	p.pos = end

	cur := start + 1
	bodyEnd := end - 1
	skipBodyWS := func() {
		for cur < bodyEnd && isPromWS(p.masked[cur]) {
			cur++
		}
	}
	declared := map[string]bool{}
	surviving := map[string]bool{}
	forcesEmpty := map[string]bool{}
	matcherCount := 0
	skipBodyWS()
	for cur < bodyEnd {
		lblStart := cur
		var lbl string
		var ok bool
		if p.masked[cur] == '"' || p.masked[cur] == '\'' || p.masked[cur] == '`' {
			quote := p.masked[cur]
			cur++
			for cur < bodyEnd && p.masked[cur] != quote {
				cur++
			}
			if cur >= bodyEnd {
				p.failed = true
				return promAlertExprVal{}, false
			}
			cur++
			lbl, ok = unquotePromGroupingLabel(p.masked[lblStart:cur], p.expr[lblStart:cur])
		} else {
			for cur < bodyEnd && !isPromWS(p.masked[cur]) && p.masked[cur] != '=' && p.masked[cur] != '!' && p.masked[cur] != ',' {
				cur++
			}
			lbl = p.expr[lblStart:cur]
			ok = isPromGroupingIdent(lbl)
		}
		if !ok {
			p.problems = append(p.problems, fmt.Sprintf("%s: info() label selector invalid label name %q", p.prefix, lbl))
		} else if lbl == "__name__" {
			p.problems = append(p.problems, fmt.Sprintf("%s: info() label selector must not match %q", p.prefix, "__name__"))
		}

		skipBodyWS()
		var op string
		switch {
		case cur+2 <= bodyEnd && (p.masked[cur:cur+2] == "=~" || p.masked[cur:cur+2] == "!~" || p.masked[cur:cur+2] == "!="):
			op = p.masked[cur : cur+2]
			cur += 2
		case cur < bodyEnd && p.masked[cur] == '=':
			op = "="
			cur++
		default:
			p.failed = true
			return promAlertExprVal{}, false
		}

		skipBodyWS()
		if cur >= bodyEnd || (p.masked[cur] != '"' && p.masked[cur] != '\'' && p.masked[cur] != '`') {
			p.failed = true
			return promAlertExprVal{}, false
		}
		valStart := cur
		quote := p.masked[cur]
		cur++
		for cur < bodyEnd && p.masked[cur] != quote {
			cur++
		}
		if cur >= bodyEnd {
			p.failed = true
			return promAlertExprVal{}, false
		}
		cur++
		val, valOK := unquotePromStringLiteral(p.masked[valStart:cur], p.expr[valStart:cur])
		if !valOK {
			p.failed = true
			return promAlertExprVal{}, false
		}
		nonEmptyMatcher := false
		emptyOnlyMatcher := false
		switch op {
		case "=":
			if val == "" {
				emptyOnlyMatcher = true
			} else {
				nonEmptyMatcher = true
			}
		case "!=":
			nonEmptyMatcher = val == ""
		case "=~", "!~":
			re, rawSyn, err := promCompileAnchoredRegex(val)
			switch {
			case err != nil:
				p.problems = append(p.problems, fmt.Sprintf("%s: info() label selector invalid regex %q: %v", p.prefix, val, err))
			case op == "=~":
				if _, mx, matchOK := promSyntaxRuneBounds(rawSyn); !matchOK || mx == 0 {
					emptyOnlyMatcher = true
				} else if !re.MatchString("") {
					nonEmptyMatcher = true
				}
			default:
				if re.MatchString("") {
					nonEmptyMatcher = true
				}
				if promSyntaxMatchesAll(rawSyn.Simplify(), true, true, true) {
					emptyOnlyMatcher = true
				}
			}
		}
		if ok && lbl != "__name__" {
			declared[lbl] = true
			if nonEmptyMatcher {
				surviving[lbl] = true
			}
			if emptyOnlyMatcher {
				forcesEmpty[lbl] = true
			}
		}
		matcherCount++

		skipBodyWS()
		if cur < bodyEnd {
			if p.masked[cur] != ',' {
				p.failed = true
				return promAlertExprVal{}, false
			}
			cur++
			skipBodyWS()
		}
	}

	for lbl := range forcesEmpty {
		delete(surviving, lbl)
	}
	if matcherCount == 0 {
		p.problems = append(p.problems, fmt.Sprintf("%s: info() data label selector must contain at least one label matcher", p.prefix))
	}
	p.infoLabelSelectorSpans = append(p.infoLabelSelectorSpans, [2]int{start, end})
	return promAlertExprVal{
		isLabelSelector: true,
		declaredLabels:  declared,
		survivingLabels: surviving,
	}, true
}

func (p *promAlertJoinParser) parseArgList() ([]promAlertExprVal, bool) {
	return p.parseFuncArgList("")
}

func (p *promAlertJoinParser) parseFuncArgList(fn string) ([]promAlertExprVal, bool) {
	if p.peekByte() != '(' {
		p.failed = true
		return nil, false
	}
	p.pos++
	if p.peekByte() == ')' {
		p.pos++
		return nil, true
	}
	var args []promAlertExprVal
	for {
		var arg promAlertExprVal
		if fn == "info" && len(args) == 1 && p.peekByte() == '{' && !p.isKnownMetricSelectorAt(p.pos) {
			var ok bool
			arg, ok = p.parseInfoLabelSelector()
			if !ok {
				return nil, false
			}
		} else {
			arg = p.parseExpr(1)
			if p.failed {
				return nil, false
			}
		}
		args = append(args, arg)
		switch p.peekByte() {
		case ',':
			p.pos++
		case ')':
			p.pos++
			return args, true
		default:
			p.failed = true
			return nil, false
		}
	}
}

func (p *promAlertJoinParser) parseAggregation(op string) promAlertExprVal {
	hasBy := false
	hasWithout := false
	byStart := -1
	var clauseLabels []string

	switch {
	case p.consumeKeywordAt("by", &byStart):
		labels, ok := p.readParenLabelList()
		if !ok {
			return promAlertExprVal{}
		}
		hasBy = true
		clauseLabels = labels
	case p.consumeKeyword("without"):
		labels, ok := p.readParenLabelList()
		if !ok {
			return promAlertExprVal{}
		}
		hasWithout = true
		clauseLabels = labels
	}

	args, ok := p.parseArgList()
	if !ok {
		return promAlertExprVal{}
	}

	if !hasBy && !hasWithout {
		switch {
		case p.consumeKeywordAt("by", &byStart):
			labels, ok := p.readParenLabelList()
			if !ok {
				return promAlertExprVal{}
			}
			hasBy = true
			clauseLabels = labels
		case p.consumeKeyword("without"):
			labels, ok := p.readParenLabelList()
			if !ok {
				return promAlertExprVal{}
			}
			hasWithout = true
			clauseLabels = labels
		}
	}
	hasRange, isSubquery, modOK := p.parsePostfixModifiers(false)
	if !modOK && p.failed {
		return promAlertExprVal{}
	}

	for _, a := range args {
		if a.hasRange {
			p.problems = append(p.problems, fmt.Sprintf("%s: aggregation %s() cannot take a range vector operand", p.prefix, op))
			break
		}
	}
	switch op {
	case "count_values":
		if len(args) != 2 || !args[0].isString || args[1].isScalar || args[1].isString {
			p.problems = append(p.problems, fmt.Sprintf("%s: aggregation %s() expects (string, instant vector) arguments", p.prefix, op))
		} else if !isPromGroupingIdent(args[0].strVal) {
			p.problems = append(p.problems, fmt.Sprintf("%s: aggregation %s() invalid label name %q", p.prefix, op, args[0].strVal))
		}
	case "topk", "bottomk", "quantile", "limitk", "limit_ratio":
		if len(args) != 2 || !args[0].isScalar || args[1].isScalar || args[1].isString {
			p.problems = append(p.problems, fmt.Sprintf("%s: aggregation %s() expects (scalar, instant vector) arguments", p.prefix, op))
		}
	default:
		if len(args) != 1 || args[0].isScalar || args[0].isString {
			p.problems = append(p.problems, fmt.Sprintf("%s: aggregation %s() expects a single instant vector argument", p.prefix, op))
		}
	}

	var inner promAlertExprVal
	foundVec := false
	for _, a := range args {
		if !a.isScalar && !a.isString {
			inner = a
			foundVec = true
		}
	}
	if !foundVec {
		return promAlertExprVal{}
	}

	if hasBy {
		p.visitedByStart[byStart] = true
		for _, lbl := range clauseLabels {
			if !inner.declaredLabels[lbl] {
				p.problems = append(p.problems, fmt.Sprintf("%s: groups by undeclared label %q", p.prefix, lbl))
				continue
			}
			if !inner.survivingLabels[lbl] {
				p.problems = append(p.problems, fmt.Sprintf("%s: groups by label %q, which is dropped by aggregation", p.prefix, lbl))
			}
		}
	}

	out := promAlertExprVal{
		hasRange:         hasRange,
		isSubquery:       isSubquery,
		modifiersInvalid: inner.modifiersInvalid || !modOK,
		hasRatedResult:   inner.hasRatedResult,
		rawSelectors:     slices.Clone(inner.rawSelectors),
		declaredLabels:   copyLabelSet(inner.declaredLabels),
	}
	switch {
	case isPromAlertLabelPreservingAggregationOp(op):
		out.survivingLabels = copyLabelSet(inner.survivingLabels)
	case hasBy:
		out.survivingLabels = intersectLabelSets(inner.survivingLabels, sliceToLabelSet(clauseLabels))
	case hasWithout:
		out.survivingLabels = diffLabelSets(inner.survivingLabels, sliceToLabelSet(clauseLabels))
	default:
		out.survivingLabels = map[string]bool{}
	}
	if op == "count_values" && len(args) == 2 && args[0].isString && isPromGroupingIdent(args[0].strVal) {
		valLabel := args[0].strVal
		out.declaredLabels[valLabel] = true
		if !hasWithout || !slices.Contains(clauseLabels, valLabel) {
			out.survivingLabels[valLabel] = true
		}
	}
	return out
}

func (p *promAlertJoinParser) parsePrimary() promAlertExprVal {
	p.skipWS()
	if p.pos >= len(p.masked) {
		p.failed = true
		return promAlertExprVal{}
	}
	b := p.masked[p.pos]
	switch {
	case b == '(':
		p.pos++
		val := p.parseExpr(1)
		if p.failed {
			return val
		}
		if p.peekByte() != ')' {
			p.failed = true
			return val
		}
		p.pos++
		hasRange, isSubquery, modOK := p.parsePostfixModifiers(false)
		if !modOK && p.failed {
			return val
		}
		if hasRange {
			if val.hasRange {
				p.problems = append(p.problems, fmt.Sprintf("%s: subquery cannot wrap a range vector", p.prefix))
			}
			if val.isScalar || val.isString {
				p.problems = append(p.problems, fmt.Sprintf("%s: subquery cannot wrap a scalar or string expression", p.prefix))
				val.isScalar = false
				val.isString = false
			}
			val.isDirectSelector = false
			val.directSelectorLabels = nil
			val.hasRange = true
			val.isSubquery = isSubquery
			if !modOK {
				val.modifiersInvalid = true
			}
		}
		return val
	case b == '{':
		for selIdx, sel := range p.selectors {
			if sel.start == p.pos {
				p.pos = sel.end
				p.visitedSelectors[sel.start] = true
				hasRange, isSubquery, modOK := p.parsePostfixModifiers(true)
				if !modOK && p.failed {
					return promAlertExprVal{}
				}
				return promAlertExprVal{
					isDirectSelector:     true,
					hasRange:             hasRange,
					isSubquery:           isSubquery,
					modifiersInvalid:     !modOK,
					selectorStart:        sel.start,
					rawSelectors:         []int{selIdx},
					rateableSelectors:    []int{selIdx},
					directSelectorLabels: copyLabelSet(sel.absentLabels),
					declaredLabels:       copyLabelSet(sel.allowedLabels),
					survivingLabels:      copyLabelSet(sel.nonEmptyLabels),
				}
			}
		}
		p.failed = true
		return promAlertExprVal{}
	case b == '"' || b == '\'' || b == '`':
		start := p.pos
		p.skipQuotedString()
		if p.failed {
			return promAlertExprVal{}
		}
		strVal, ok := unquotePromStringLiteral(p.masked[start:p.pos], p.expr[start:p.pos])
		if !ok {
			p.failed = true
			return promAlertExprVal{}
		}
		return promAlertExprVal{isString: true, strVal: strVal}
	case (b >= '0' && b <= '9') || b == '.':
		p.skipNumber()
		return promAlertExprVal{isScalar: true}
	}

	wordStart := p.pos
	word, wEnd := p.scanWordAt(p.pos)
	if word == "" {
		p.failed = true
		return promAlertExprVal{}
	}
	lower := strings.ToLower(word)
	if lower == "inf" || lower == "nan" {
		p.pos = wEnd
		return promAlertExprVal{isScalar: true}
	}
	if isPromAlertAggregationOp(lower) {
		p.pos = wEnd
		return p.parseAggregation(lower)
	}
	p.pos = wEnd
	if p.peekByte() == '(' {
		args, ok := p.parseFuncArgList(word)
		if !ok {
			return promAlertExprVal{}
		}
		hasRange, isSubquery, modOK := p.parsePostfixModifiers(false)
		if !modOK && p.failed {
			return promAlertExprVal{}
		}
		sig, knownFn := promAlertFuncSignatures[word]
		if !knownFn {
			p.problems = append(p.problems, fmt.Sprintf("%s: unknown or non-lowercase PromQL function %q", p.prefix, word))
			return promAlertExprVal{
				hasRange:         hasRange,
				isSubquery:       isSubquery,
				modifiersInvalid: !modOK,
			}
		}
		sigValid := promValidateFuncArgs(p, word, sig, args)
		if word == "absent" && sigValid && args[0].isDirectSelector && !args[0].hasRange && !args[0].modifiersInvalid && !p.failed {
			p.absentSelectors[args[0].selectorStart] = true
		}
		if word == "absent_over_time" && sigValid && args[0].isDirectSelector && args[0].hasRange && !args[0].isSubquery && !args[0].modifiersInvalid && !p.failed {
			p.absentSelectors[args[0].selectorStart] = true
		}
		if word == "rate" || word == "increase" || word == "irate" {
			for _, a := range args {
				for _, selIdx := range a.rawSelectors {
					sel := p.selectors[selIdx]
					if sel.kind != "" && sel.kind != "counter" && sel.kind != "histogram" {
						p.nonRatedRateSelectors[sel.start] = true
					}
				}
			}
			if len(args) == 1 && args[0].hasRatedResult {
				p.problems = append(p.problems, fmt.Sprintf("%s: %s() cannot wrap an already-rated expression", p.prefix, word))
			}
			if sigValid && !args[0].modifiersInvalid && !args[0].hasRatedResult && !p.failed {
				for _, selIdx := range args[0].rateableSelectors {
					sel := p.selectors[selIdx]
					if sel.kind == "counter" || sel.kind == "histogram" {
						p.ratedSelectors[sel.start] = true
					}
				}
			}
		}
		val := evalPromAlertFunc(p, word, args)
		if (val.isScalar || val.isString) && hasRange {
			p.problems = append(p.problems, fmt.Sprintf("%s: subquery cannot wrap a scalar or string expression", p.prefix))
			val.isScalar = false
			val.isString = false
		}
		if hasRange {
			val.hasRange = true
		}
		if isSubquery {
			val.isSubquery = true
		}
		if !modOK {
			val.modifiersInvalid = true
		}
		return val
	}
	if lower == "bool" {
		p.failed = true
		return promAlertExprVal{}
	}
	hasRange, isSubquery, modOK := p.parsePostfixModifiers(true)
	if !modOK && p.failed {
		return promAlertExprVal{}
	}
	if promAlertStandardTargetMetrics[word] {
		p.targetScopes = append(p.targetScopes, promAlertSelectorScope{
			start:         wordStart,
			end:           wEnd,
			allowedLabels: copyLabelSet(promAlertStandardTargetLabels),
		})
		return promAlertExprVal{
			hasRange:         hasRange,
			isSubquery:       isSubquery,
			modifiersInvalid: !modOK,
			declaredLabels:   copyLabelSet(promAlertStandardTargetLabels),
			survivingLabels:  copyLabelSet(promAlertStandardTargetLabels),
		}
	}
	return promAlertExprVal{
		hasRange:         hasRange,
		isSubquery:       isSubquery,
		modifiersInvalid: !modOK,
	}
}

func isPromIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func hasPromFnCallPrefix(before, fn string) bool {
	if !strings.HasSuffix(before, fn) {
		return false
	}
	prefixIdx := len(before) - len(fn)
	if prefixIdx == 0 {
		return true
	}
	prev := before[prefixIdx-1]
	return !isPromIdentChar(prev) && prev != ':'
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

		if !isPromAlertDuration(g.Interval, false) {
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

			if !isPromAlertDuration(r.For, false) {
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
			if r.Alert == "BigQueryExporterUnquarantinedRowRejections" {
				problems = append(problems, promAlertValidateUnquarantinedRule(r)...)
			}
		}
	}

	if !seenAlerts["BigQueryExporterUnquarantinedRowRejections"] {
		problems = append(problems, fmt.Sprintf("%s: missing required alert BigQueryExporterUnquarantinedRowRejections", promAlertsRulePath))
	}
	for _, reqMetric := range promAlertRequiredMetrics {
		if !seenMetrics[reqMetric] {
			problems = append(problems, fmt.Sprintf("%s: no alert rule monitors required metric %s", promAlertsRulePath, reqMetric))
		}
	}

	// Verify deploy/alerts/README.md documents every alert name, Helm PrometheusRule values,
	// references only valid config keys, and has valid relative links.
	for alertName := range seenAlerts {
		if !strings.Contains(alertsReadme, "`"+alertName+"`") {
			problems = append(problems, fmt.Sprintf("%s: does not document alert `%s`", promAlertsReadmePath, alertName))
		}
	}
	for _, helmKey := range []string{"prometheusRule.enabled", "prometheusRule.labels", "prometheusRule.interval"} {
		if !strings.Contains(alertsReadme, helmKey) {
			problems = append(problems, fmt.Sprintf("%s: does not document Helm value %q", promAlertsReadmePath, helmKey))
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
		path.Join("dashboards", "grafana", "collector-self-telemetry.json"):             read("dashboards/grafana/collector-self-telemetry.json"),
		path.Join("deploy", "helm", "bigquery-otel-collector", "values.yaml"):         read("deploy/helm/bigquery-otel-collector/values.yaml"),
		path.Join("docs", "operator-guides", "load-testbench-and-sizing.md"):          read("docs/operator-guides/load-testbench-and-sizing.md"),
		path.Join("docs", "operator-guides", "quarantine-replay-and-dlq.md"):          read("docs/operator-guides/quarantine-replay-and-dlq.md"),
		path.Join("docs", "operator-guides", "schema-validation-and-backfill.md"):     read("docs/operator-guides/schema-validation-and-backfill.md"),
	}
	helmPromRuleRel := path.Join("deploy", "helm", "bigquery-otel-collector", "templates", "prometheusrule.yaml")
	if raw, err := os.ReadFile(filepath.Join(testsupport.RepoRoot(t), filepath.FromSlash(helmPromRuleRel))); err == nil {
		repoFiles[helmPromRuleRel] = testsupport.NormalizeEOL(string(raw))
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
	t.Run("multiline_avg_over_time_on_backpressure_gauge_passes_conformance", func(t *testing.T) {
		mutRules := strings.Replace(
			rulesYAML,
			`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
			"avg_over_time(\n                {__name__=~\"otelcol_exporter_bigquery_backpressure_level(_ratio)?\"}[5m]\n              )",
			1,
		)
		if mutRules == rulesYAML {
			t.Fatal("mutation did not change rulesYAML")
		}
		if problems := validatePrometheusAlerts(mutRules, alertsReadme, metadataYAML, repoFiles); len(problems) != 0 {
			t.Fatalf("validatePrometheusAlerts(multiline avg_over_time on gauge) = %v, want no problems", problems)
		}
	})
	t.Run("multiline_max_over_time_on_updown_unresolved_results_passes_conformance", func(t *testing.T) {
		mutRules := strings.Replace(
			rulesYAML,
			`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
			"max_over_time(\n                {__name__=~\"otelcol_exporter_bigquery_unresolved_results\"}[5m]\n              )",
			1,
		)
		if mutRules == rulesYAML {
			t.Fatal("mutation did not change rulesYAML")
		}
		if problems := validatePrometheusAlerts(mutRules, alertsReadme, metadataYAML, repoFiles); len(problems) != 0 {
			t.Fatalf("validatePrometheusAlerts(multiline max_over_time on updown) = %v, want no problems", problems)
		}
	})
	t.Run("quota_retries_with_range_offset_and_at_passes_conformance", func(t *testing.T) {
		mutRules := strings.Replace(
			rulesYAML,
			`{__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m]`,
			`{__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ start() offset 1m`,
			1,
		)
		if mutRules == rulesYAML {
			t.Fatal("mutation did not change rulesYAML")
		}
		if problems := validatePrometheusAlerts(mutRules, alertsReadme, metadataYAML, repoFiles); len(problems) != 0 {
			t.Fatalf("validatePrometheusAlerts(range @ start() offset) = %v, want no problems", problems)
		}
	})
	subqueryCases := []struct {
		name string
		old  string
		new  string
	}{
		{
			name: "max_over_time_subquery_on_backpressure_gauge_passes_conformance",
			old:  `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
			new:  `max_over_time(avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m])`,
		},
		{
			name: "max_over_time_rate_subquery_on_retries_counter_passes_conformance",
			old:  `rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])`,
			new:  `max_over_time(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])[1h:1m])`,
		},
	}
	for _, tc := range subqueryCases {
		t.Run(tc.name, func(t *testing.T) {
			mutRules := strings.Replace(rulesYAML, tc.old, tc.new, 1)
			if mutRules == rulesYAML {
				t.Fatal("mutation did not change rulesYAML")
			}
			if problems := validatePrometheusAlerts(mutRules, alertsReadme, metadataYAML, repoFiles); len(problems) != 0 {
				t.Fatalf("validatePrometheusAlerts(%s) = %v, want no problems", tc.name, problems)
			}
		})
	}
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
			name: "multiline_increase_with_offset_applied_to_gauge_metric_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					"increase(\n                {__name__=~\"otelcol_exporter_bigquery_backpressure_level(_ratio)?\"}[5m] offset 5m\n              )",
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rate_with_at_modifier_applied_to_gauge_metric_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`rate({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m] @ start())`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "irate_applied_to_gauge_metric_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`irate({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "irate_applied_to_updown_metric_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`irate({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m])`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "increase_with_parenthesized_selector_applied_to_updown_metric_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`increase(({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m]))`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rate_with_whitespace_applied_to_updown_metric_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`rate ({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m])`,
					1,
				)
			},
			wantSubs: `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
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
			name: "quota_retries_selector_offset_before_range_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m]`,
					`{__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} offset 1h[5m]`,
					1,
				)
			},
			wantSubs: `could not parse PromQL expression`,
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
			name: "exact equality bogus selector alongside valid selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"} + {__name__="otelcol_exporter_bigquery_bogus_metric_total"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
		},
		{
			name: "space-padded __name__ selector inside multi-selector rule body fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}`,
					`{ __name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
		},
		{
			name: "Prometheus 3 quoted metric selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"} + {"otelcol_exporter_bigquery_bogus_metric_total"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
		},
		{
			name: "negated __name__ matcher or reordered __name__ selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}`,
					`{exporter=~"bigquery(/.*)?", __name__=~"otelcol_exporter_queue_capacity"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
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
		{
			name: "BigQueryExporterUnquarantinedRowRejections reverting to rate subtraction and for: 2m fails",
			mutateRules: func(s string) string {
				oldRule := `        - alert: BigQueryExporterUnquarantinedRowRejections
          expr: |-
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0
            )
            unless
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )
          for: 5m`
				revertedRule := `        - alert: BigQueryExporterUnquarantinedRowRejections
          expr: |-
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              )
              -
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              )
            ) > 0
          for: 2m`
				return strings.Replace(s, oldRule, revertedRule, 1)
			},
			wantSubs: `must gate rejected_rows with a single top-level "unless" on quarantined_rows > 0`,
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections without quarantined > 0 guard fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              )`,
					1,
				)
			},
			wantSubs: "quarantined_rows unless branch must require > 0",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections with for: 2m fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )
          for: 5m`,
					`            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )
          for: 2m`,
					1,
				)
			},
			wantSubs: `must use for: 5m (got "2m")`,
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections with > 0.5 on quarantined branch fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0.5`,
					1,
				)
			},
			wantSubs: "quarantined_rows unless branch must require > 0",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections with > 0.01 on rejected branch fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0`,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0.01`,
					1,
				)
			},
			wantSubs: "rejected_rows branch must require > 0",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections outer paren > 0 bypass fails",
			mutateRules: func(s string) string {
				oldBlock := `            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0
            )
            unless
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )`
				bypassBlock := `            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0
              unless
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              )
            ) > 0`
				return strings.Replace(s, oldBlock, bypassBlock, 1)
			},
			wantSubs: `must gate rejected_rows with a single top-level "unless" on quarantined_rows > 0`,
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections unless on(...) bypass fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"\n            unless\n",
					"\n            unless on(job, instance)\n",
					1,
				)
			},
			wantSubs: "must not use vector matching, arithmetic, or set overrides in unquarantined rejection rule",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections unless ignoring(...) bypass fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"\n            unless\n",
					"\n            unless ignoring(reason)\n",
					1,
				)
			},
			wantSubs: "must not use vector matching, arithmetic, or set overrides in unquarantined rejection rule",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections or vector(0) > 0 bypass fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              (sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) or vector(0)) > 0`,
					1,
				)
			},
			wantSubs: "must not use vector matching, arithmetic, or set overrides in unquarantined rejection rule",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections missing rejected > 0 guard fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0`,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              )`,
					1,
				)
			},
			wantSubs: "rejected_rows branch must require > 0",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections extra metric on LHS fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0`,
					`              (sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) + sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              )) > 0`,
					1,
				)
			},
			wantSubs: "left side of unless must select only otelcol_exporter_bigquery_rejected_rows",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections swapped LHS and RHS metrics fails",
			mutateRules: func(s string) string {
				oldBlock := `            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0
            )
            unless
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )`
				swappedBlock := `            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )
            unless
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0
            )`
				return strings.Replace(s, oldBlock, swappedBlock, 1)
			},
			wantSubs: "left side of unless must select only otelcol_exporter_bigquery_rejected_rows",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections spoofed unless in comment fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"\n            unless\n",
					"\n            # unless\n            -\n",
					1,
				)
			},
			wantSubs: `must gate rejected_rows with a single top-level "unless" on quarantined_rows > 0`,
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections RHS quarantine_failed_rows fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])`,
					`rate({__name__=~"otelcol_exporter_bigquery_quarantine_failed_rows(_total)?"}[5m])`,
					1,
				)
			},
			wantSubs: "right side of unless must select only otelcol_exporter_bigquery_quarantined_rows",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections extra metric on RHS fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              (sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) + sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantine_failed_rows(_total)?"}[5m])
              )) > 0`,
					1,
				)
			},
			wantSubs: "right side of unless must select only otelcol_exporter_bigquery_quarantined_rows",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections second unless operator fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )`,
					`            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )
            unless
            (
              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0
            )`,
					1,
				)
			},
			wantSubs: `must gate rejected_rows with a single top-level "unless" on quarantined_rows > 0`,
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections vector(0) addition bypass fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              (sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) + vector(0)) > 0`,
					1,
				)
			},
			wantSubs: "must not use vector matching, arithmetic, or set overrides in unquarantined rejection rule",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections * 0 arithmetic bypass fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              (sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) * 0) > 0`,
					1,
				)
			},
			wantSubs: "must not use vector matching, arithmetic, or set overrides in unquarantined rejection rule",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections [1h] window drift fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])`,
					`rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[1h])`,
					1,
				)
			},
			wantSubs: "quarantined_rows unless branch must match",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections clamp_max(...,0) > 0 fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              clamp_max(sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ), 0) > 0`,
					1,
				)
			},
			wantSubs: "quarantined_rows unless branch must match",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections max_over_time(...[1d:5m]) fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              max_over_time((sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0)[1d:5m]) > 0`,
					1,
				)
			},
			wantSubs: "quarantined_rows unless branch must match",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections topk(1,...) fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              ) > 0`,
					`              topk(1, sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              )) > 0`,
					1,
				)
			},
			wantSubs: "rejected_rows branch must match",
		},
		{
			name: "BigQueryExporterUnquarantinedRowRejections == 0 > 0 fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`              sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) > 0`,
					`              (sum by (job, instance, reason) (
                rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
              ) == 0) > 0`,
					1,
				)
			},
			wantSubs: "quarantined_rows unless branch must match",
		},
		{
			name: "missing BigQueryExporterUnquarantinedRowRejections alert fails",
			mutateRules: func(s string) string {
				return strings.Replace(s, "alert: BigQueryExporterUnquarantinedRowRejections", "alert: BigQueryExporterOtherRejectionAlert", 1)
			},
			mutateReadme: func(s string) string {
				return strings.Replace(s, "`BigQueryExporterUnquarantinedRowRejections`", "`BigQueryExporterOtherRejectionAlert`", 1)
			},
			wantSubs: "missing required alert BigQueryExporterUnquarantinedRowRejections",
		},
		{
			name: "joined rule aggregating by label only on the other metric fails",
			mutateRules: func(s string) string {
				joinedRule := `
        - alert: BigQueryExporterJoinedDistinctAttrProbe
          expr: |-
            (
              sum by (job, instance, match_type) (
                rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
              )
              / on(job, instance)
              sum by (job, instance, match_type) (
                rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
              )
            ) > 0
          for: 5m
          labels:
            severity: warning
          annotations:
            summary: "Joined probe on {{ $labels.instance }} ({{ $labels.match_type }})"
            description: "Collector {{ $labels.instance }} (job {{ $labels.job }}) joined match_type {{ $labels.match_type }}."
            runbook_url: "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/README.md#internal-telemetry"`
				return s + joinedRule
			},
			mutateReadme: func(s string) string {
				return s + "\n- `BigQueryExporterJoinedDistinctAttrProbe`\n"
			},
			wantSubs: `groups by undeclared label "match_type"`,
		},
		{
			name: "mixed helper and BigQuery rule joining on(exporter) fails",
			mutateRules: func(s string) string {
				joinedRule := `
        - alert: BigQueryExporterMixedOnExporterProbe
          expr: |-
            (
              max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
              / on(job, instance, exporter)
              sum by (job, instance) (
                rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
              )
            ) > 0
          for: 5m
          labels:
            severity: warning
          annotations:
            summary: "Joined probe on {{ $labels.instance }} ({{ $labels.exporter }})"
            description: "Collector {{ $labels.instance }} (job {{ $labels.job }}) exporter {{ $labels.exporter }}."
            runbook_url: "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/README.md#internal-telemetry"`
				return s + joinedRule
			},
			mutateReadme: func(s string) string {
				return s + "\n- `BigQueryExporterMixedOnExporterProbe`\n"
			},
			wantSubs: `joins on undeclared label "exporter"`,
		},
		{
			name: "quoted metric name after label matcher alongside canonical selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job="collector", "otelcol_exporter_bigquery_unknown"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
		},
		{
			name: "Prometheus 3 quoted __name__ after label matcher fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job="collector", "__name__"="otelcol_exporter_bigquery_unknown"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
		},
		{
			name: "escaped quote inside non-canonical selector alongside canonical selector fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					`{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {__name__=~"otelcol_exporter_bigquery_bogus", reason="a\"b"}`,
					1,
				)
			},
			wantSubs: "metric selector must use",
		},
		{
			name: "commented-out selector does not satisfy required metric coverage",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`sum by (job, instance) (
              {__name__=~"otelcol_exporter_bigquery_unresolved_results"}
            ) > 0`,
					`sum by (job, instance) (
              rate({__name__=~"otelcol_exporter_bigquery_timeouts_after_dispatch(_total)?"}[5m])
            ) > 0
            # {__name__=~"otelcol_exporter_bigquery_unresolved_results"}`,
					1,
				)
			},
			wantSubs: `no alert rule monitors required metric otelcol_exporter_bigquery_unresolved_results`,
		},
		{
			name: "commented-out selector cannot authorize undeclared grouping label",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"sum by (job, instance, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}[5m])\n            )",
					"sum by (job, instance, exporter, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}[5m])\n              # {__name__=~\"otelcol_exporter_queue_size\", exporter=~\"bigquery(/.*)?\"}\n            )",
					1,
				)
			},
			wantSubs: `groups by undeclared label "exporter"`,
		},
		{
			name: "joined rule with on(..., data_type) when LHS max by drops data_type fails",
			mutateRules: func(s string) string {
				joinedRule := `
        - alert: BigQueryExporterJoinedDroppedKeyProbe
          expr: |-
            (
              max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
              / on(job, instance, exporter, data_type)
              max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
            ) > 0
          for: 5m
          labels:
            severity: warning
          annotations:
            summary: "Joined probe on {{ $labels.instance }} ({{ $labels.exporter }})"
            description: "Collector {{ $labels.instance }} (job {{ $labels.job }}) exporter {{ $labels.exporter }}."
            runbook_url: "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/README.md#internal-telemetry"`
				return s + joinedRule
			},
			mutateReadme: func(s string) string {
				return s + "\n- `BigQueryExporterJoinedDroppedKeyProbe`\n"
			},
			wantSubs: `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "CR-terminated comment inside YAML double-quoted expr cannot hide undeclared metric",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"expr: |-\n            sum by (job, instance, class) (\n              rate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\", class=\"quota_exhausted\"}[5m])\n            ) > 0",
					`expr: "sum by (job, instance, class) (rate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\", class=\"quota_exhausted\"}[5m])) > 0 # note\r or sum by (job, instance, class) (rate({__name__=~\"otelcol_exporter_bigquery_bogus(_total)?\"}[5m])) > 0"`,
					1,
				)
			},
			wantSubs: `references undeclared BigQuery exporter metric "otelcol_exporter_bigquery_bogus"`,
		},
		{
			name: "subquery_inside_aggregation_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]`,
					1,
				)
			},
			wantSubs: `aggregation max() cannot take a range vector operand`,
		},
		{
			name: "scrape_subquery_in_binary_op_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					"sum by (job, instance) (\n              rate({__name__=~\"otelcol_exporter_bigquery_timeouts_after_dispatch(_total)?\"}[5m])\n            ) > 0",
					"sum by (job, instance) (\n              rate({__name__=~\"otelcol_exporter_bigquery_timeouts_after_dispatch(_total)?\"}[5m])\n            ) > 0 and on(job) scrape_duration_seconds[5m:]",
					1,
				)
			},
			wantSubs: `binary operator "and" cannot take a range vector operand`,
		},
		{
			name: "unary_minus_range_vector_inside_avg_over_time_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`avg_over_time(-{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])`,
					1,
				)
			},
			wantSubs: `unary operator "-" cannot take a range vector operand`,
		},
		{
			name: "uppercase_rate_function_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`rate({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m])`,
					`RATE({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m])`,
					1,
				)
			},
			wantSubs: `unknown or non-lowercase PromQL function "RATE"`,
		},
		{
			name: "quantile_over_time_missing_quantile_arg_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`quantile_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])`,
					1,
				)
			},
			wantSubs: `function quantile_over_time() expects 2 arguments, got 1`,
		},
		{
			name: "label_replace_deleting_instance_breaks_annotation_fails",
			mutateRules: func(s string) string {
				return strings.Replace(
					s,
					`{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
					`label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*")`,
					1,
				)
			},
			wantSubs: `annotation summary references {{ $labels.instance }}, which is not preserved`,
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

func TestPrometheusAlertsPerAggregationGroupLabels(t *testing.T) {
	metadataYAML := testsupport.NormalizeEOL(testsupport.ReadRepoText(t, "metadata.yaml"))
	md, err := dashDecodeMetadata(dashFileSet{"metadata.yaml": metadataYAML})
	if err != nil {
		t.Fatalf("dashDecodeMetadata: %v", err)
	}

	annotations := map[string]string{
		"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.job }})",
		"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
	}

	cases := []struct {
		name          string
		expr          string
		annotations   map[string]string
		wantSub       string
		wantAllSubs   []string
		forbidSub     string
		forbidAllSubs []string
	}{
		{
			name: "valid cross-metric join where each aggregation uses only its own attributes",
			expr: `(
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ on(job, instance) group_left()
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.match_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid postfix by where each aggregation uses only its own attributes",
			expr: `(
				sum(rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])) by (job, instance, match_type)
				/ on(job, instance) group_left()
				sum(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])) by (job, instance)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.match_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid mixed helper and BigQuery join where only helper metric groups by exporter",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance) group_left()
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.exporter }}, {{ $labels.data_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid helper metric join on exporter",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.exporter }}, {{ $labels.data_type }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid aggregation with comment inside by clause and string literal containing hash",
			expr: `sum by (job, # ignore ) comment
				instance, signal) (
				label_replace(
					rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
					'tag', '# by (bogus)', 'signal', '(.*)'
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.signal }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid aggregation with double-quoted, single-quoted paren, backtick, and escaped quotes",
			expr: `sum by (job, instance, signal) (
				label_replace(
					label_replace(
						label_replace(
							rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
							"tag1", "by (bogus) \" escaped )", "signal", "(.*)"
						),
						'tag2', ')', 'signal', '(.*)'
					),
					` + "`tag3`" + `, ` + "`by (bogus) # not comment )`" + `, ` + "`signal`" + `, ` + "`(.*)`" + `
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.signal }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name:        "rejects detached by clause with no aggregation operand",
			expr:        `rate({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m]) > 0 + by (job)`,
			annotations: annotations,
			wantSub:     "has no aggregation operand",
		},
		{
			name: "rejects prefix by using label only present on the other metric in a join",
			expr: `(
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ on(job, instance)
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "match_type"`,
		},
		{
			name: "rejects first operand grouping by label only present on second metric",
			expr: `(
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ on(job, instance)
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "class"`,
		},
		{
			name: "rejects uppercase BY using label only present on the other metric",
			expr: `(
				sum by (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])
				)
				/ ON(job, instance)
				sum BY (job, instance, match_type) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "match_type"`,
		},
		{
			name: "rejects postfix by using label only present on the other metric in a join",
			expr: `(
				sum(rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])) by (job, instance, match_type)
				/ on(job, instance)
				sum(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])) by (job, instance, match_type)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "match_type"`,
			forbidSub:   "has no aggregation operand",
		},
		{
			name: "rejects BigQuery metric grouping by exporter in mixed helper join",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance)
				sum by (job, instance, exporter) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "exporter"`,
		},
		{
			name: "rejects mixed helper and BigQuery join using on(..., exporter)",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter)
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
		},
		{
			name: "rejects mixed helper and BigQuery join using uppercase ON(..., exporter)",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ ON(job, instance, exporter)
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
		},
		{
			name:        "rejects negated __name__ matcher alongside valid selector",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} + {__name__!~"otelcol_exporter_bigquery_bogus_metric_total"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects quoted metric name after label matcher alongside canonical selector",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job="collector", "otelcol_exporter_bigquery_unknown"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects single-quoted metric name after label matcher",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job='collector', 'otelcol_exporter_bigquery_unknown'}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects backticked metric name after label matcher",
			expr:        "{__name__=~\"otelcol_exporter_bigquery_unresolved_results\"} or {job=`collector`, `otelcol_exporter_bigquery_unknown`}",
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects Prometheus 3 quoted __name__ after label matcher",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {job="collector", "__name__"="otelcol_exporter_bigquery_unknown"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects escaped quote inside non-canonical selector alongside valid selector",
			expr:        `{__name__=~"otelcol_exporter_bigquery_unresolved_results"} or {__name__=~"otelcol_exporter_bigquery_bogus", reason="a\"b"}`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name:        "rejects escaped quote inside sole selector",
			expr:        `rate({__name__=~"otelcol_exporter_bigquery_bogus", reason="a\"b"}[5m]) > 0`,
			annotations: annotations,
			wantSub:     "metric selector must use",
		},
		{
			name: "rejects comment inside selector braces",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", # comment
				class="quota_exhausted"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     "expr contains no",
		},
		{
			name: "valid join ignores commented-out selector for different metric",
			expr: `(
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
				)
				/ on(job, instance, class)
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}[5m])
				)
			) > 0
			# rate({__name__=~"otelcol_exporter_bigquery_redacted_values(_total)?"}[5m])`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.class }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid rule ignores commented-out selector in by count check",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
			) > 0
			# {__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.class }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "valid rule allows comment between rate( and selector",
			expr: `sum by (job, instance, class) (
				rate( # comment
					{__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.class }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name:        "rejects counter whose only rate( is inside a comment",
			expr:        "# rate(\n{__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m])",
			annotations: annotations,
			wantSub:     "must be wrapped in rate",
		},
		{
			name: "rejects commented-out selector from authorizing grouping label on live metric",
			expr: `(
				sum by (job, instance, exporter) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
					# {__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}
				)
				/ on(job, instance)
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "exporter"`,
		},
		{
			name: "valid rule ignores selector inside string literal",
			expr: `sum by (job, instance, signal) (
				label_replace(
					rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
					"tag", '{__name__=~"otelcol_exporter_queue_size"}', "signal", "(.*)"
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.instance }} ({{ $labels.signal }})",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
		},
		{
			name: "rejects single-quoted string selector from authorizing grouping label on live metric",
			expr: `sum by (job, instance, exporter) (
				label_replace(
					rate({__name__=~"otelcol_exporter_bigquery_offload_dedup_hits(_total)?"}[5m]),
					"tag", '{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}', "signal", "(.*)"
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "exporter"`,
		},
		{
			name: "rejects on(..., data_type) when LHS max by drops data_type",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., data_type) when RHS postfix by drops data_type",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				(max({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) by (job, instance, exporter) > 0)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., exporter) when nested outer aggregation drops exporter",
			expr: `(
				sum by (job, instance) (
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "exporter", which is dropped by aggregation`,
		},
		{
			name: "rejects on(job, instance) when operand uses bare aggregation without by",
			expr: `(
				max({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance)
				max by (job, instance) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "job", which is dropped by aggregation`,
		},
		{
			name: "valid multi-join expression where first join uses data_type and second drops to job, instance",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter, data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				) > 0
			)
			and on(job, instance)
			(
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				) > 0
			)`,
			annotations: annotations,
		},
		{
			name: "valid join preserves all input labels through topk by",
			expr: `(
				topk by (job, instance) (1, max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid join preserves all input labels through bare topk, bottomk, limitk, and limit_ratio",
			expr: `(
				topk(1, max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				bottomk(1, limitk(5, limit_ratio(0.5, max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}))))
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects on(..., data_type) when topk wraps max by that dropped data_type",
			expr: `(
				topk(1, max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., data_type) when operand uses without (data_type)",
			expr: `(
				max without (data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid histogram join retains le when not wrapped in histogram_quantile",
			expr: `(
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
				/ on(job, instance, signal, le)
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid histogram_quantile join on retained grouping labels",
			expr: `(
				histogram_quantile(0.95, sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
				/ on(job, instance, signal)
				histogram_quantile(0.50, sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects on(..., le) when sum by drops le before histogram_quantile",
			expr: `(
				histogram_quantile(0.95, sum by (job, instance, signal) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
				/ on(job, instance, signal, le)
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "le", which is dropped by aggregation`,
		},
		{
			name: "rejects on(..., le) when histogram_quantile drops le",
			expr: `(
				histogram_quantile(0.95, sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				))
				/ on(job, instance, signal, le)
				sum by (job, instance, signal, le) (
					rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m])
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "le", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when inner on(job, instance, exporter) strips data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when one or branch omits data_type",
			expr: `(
				(
					sum by (job, instance, exporter) (
						rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
					) > 0
				)
				or
				(
					(
						max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
						/
						(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)
					) > 0.80
				)
			)
			and on(job, instance, exporter, data_type)
			(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "data_type"`,
		},
		{
			name: "rejects outer on(..., data_type) when one or branch drops data_type by aggregation",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
				)
				or
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
				)
			)
			and on(job, instance, exporter, data_type)
			(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid outer on(..., data_type) when both or branches keep data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
				)
				or
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0
				)
			)
			and on(job, instance, exporter, data_type)
			(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0)`,
			annotations: annotations,
		},
		{
			name: "rejects outer on(..., data_type) when group_left(data_type) copies from RHS that dropped data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_left(data_type)
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when group_left(data_type) copies from RHS without declared data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_left(data_type)
					sum by (job, instance, exporter) (
						rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
					)
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "data_type"`,
		},
		{
			name: "rejects outer on(..., data_type) when group_right(data_type) copies from LHS that dropped data_type",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_right(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when group_right(data_type) copies from LHS without declared data_type",
			expr: `(
				(
					sum by (job, instance, exporter) (
						rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
					)
					/ on(job, instance, exporter) group_right(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "data_type"`,
		},
		{
			name: "valid outer on(..., data_type) when group_left(data_type) copies surviving data_type from RHS",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_left(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid outer on(..., data_type) when group_right(data_type) copies surviving data_type from LHS",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter) group_right(data_type)
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid rule joins on(job, instance) with bare up metric",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (up == 1)`,
			annotations: annotations,
		},
		{
			name: "rejects on(job, instance, exporter) against bare up metric",
			expr: `max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, instance, exporter) (up == 1)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
			forbidSub:   `joins on undeclared label "job"`,
		},
		{
			name:        "rejects un-rated counter after CR-terminated comment",
			expr:        "sum by (job, instance, class) (rate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m])) > 0 # note\r or sum by (job, instance, class) ({__name__=~\"otelcol_exporter_bigquery_offload_errors(_total)?\"}) > 0",
			annotations: annotations,
			wantSub:     "must be wrapped in rate",
		},
		{
			name:        "rejects dropped-key join after CR-terminated comment",
			expr:        `# note` + "\r" + `(max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) / on(job, instance, exporter, data_type) max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name:        "valid rule allows rate( after CR-terminated comment",
			expr:        "sum by (job, instance, class) (\n# note\rrate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m])\n) > 0",
			annotations: annotations,
		},
		{
			name: "rejects malformed missing RHS on join instead of silently skipping parser",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
			) > 0`,
			annotations: annotations,
			wantSub:     "could not parse PromQL expression",
		},
		{
			name: "rejects unhandled offset duration expression before dropped-key join",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset (5m))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     "could not parse PromQL expression",
		},
		{
			name: "rejects outer on(..., data_type) when inner ignoring(data_type) strips data_type",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ ignoring(data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when and LHS dropped data_type while RHS kept it",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					and on(job, instance, exporter)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				and on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects outer on(..., data_type) when unless LHS dropped data_type while RHS kept it",
			expr: `(
				(
					max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					unless on(job, instance, exporter)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				and on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid and binds tighter than or when trailing or branch omits data_type",
			expr: `max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0
			or
			sum by (job, instance, exporter) (
				rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid or followed by tighter and on(..., data_type) when leading or branch omits data_type",
			expr: `sum by (job, instance, exporter) (
				rate({__name__=~"otelcol_exporter_enqueue_failed_spans(_total)?", exporter=~"bigquery(/.*)?"}[5m])
			) > 0
			or
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"}) > 0`,
			annotations: annotations,
		},
		{
			name: "valid join handles offset, negative @ timestamp, @ start(), and bool modifier",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset 5m @ -60) > bool 0
			)
			/ on(job, instance, exporter, data_type)
			(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"} @ start()) > bool 0
			)`,
			annotations: annotations,
		},
		{
			name: "rejects dropped-key join after offset, @ timestamp, and bool modifier",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset 5m) > bool 0
			)
			/ on(job, instance, exporter, data_type)
			(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"} @ 1700000000) > bool 0
			)`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects dropped-key join through scalar-op-vector LHS",
			expr: `(
				(1 - max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid join through scalar-op-vector LHS",
			expr: `(
				(1 - max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects uppercase ON(..., data_type) when uppercase MAX BY drops data_type",
			expr: `(
				MAX BY (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ ON(job, instance, exporter, data_type)
				MAX BY (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid_scrape_samples_scraped_join_on_job_instance",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (scrape_samples_scraped > 0)`,
			annotations: annotations,
		},
		{
			name: "valid_scrape_duration_seconds_post_relabel_and_series_added_joins",
			expr: `(
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				) > 0
				and on(job, instance) (scrape_duration_seconds > 0)
			)
			and on(job, instance)
			(
				(scrape_samples_post_metric_relabeling > 0)
				and on(job, instance)
				(sum by (job, instance) (rate(scrape_series_added[5m])) >= 0)
			)`,
			annotations: annotations,
		},
		{
			name: "rejects_scrape_duration_seconds_join_on_exporter",
			expr: `max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}) > 0
			and on(job, exporter) (scrape_duration_seconds > 0)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
			forbidSub:   `joins on undeclared label "job"`,
		},
		{
			name: "rejects_unknown_bare_metric_join_on_job_instance",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (unknown_metric > 0)`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_scrape_series_aggregated_dropping_instance",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) (max by (job) (scrape_duration_seconds) > 0)`,
			annotations: annotations,
			wantSub:     `joins on label "instance", which is dropped by aggregation`,
		},
		{
			name: "rejects_or_absent_missing_pinned_equality_labels",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				or
				absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_regex_matcher_on_join_key",
			expr: `(
				absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="c", signal=~".+"})
				/ on(job, signal)
				max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "signal"`,
			forbidSub: `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_aggregated_argument",
			expr: `absent(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_duplicate_equality_matcher",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="a", job="b", signal="spans"})
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "job"`,
			forbidSub: `joins on undeclared label "signal"`,
		},
		{
			name: "valid_absent_preserves_four_unique_equality_labels",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "valid_absent_over_time_preserves_four_unique_equality_labels",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "rejects_absent_over_time_on_subquery",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})[5m:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_absent_over_rate_wrapped_selector",
			expr: `absent(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", class="unavailable"}[5m]))
			/ on(job, class)
			sum by (job, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_label_replace_wrapped_selector",
			expr: `absent(label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="c", signal="spans"}, "tag", "x", "signal", "(.*)"))
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `joins on undeclared label "job"`,
		},
		{
			name: "rejects_without_quoted_data_type_on_outer_join",
			expr: `(
				max without ("data_type") ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_ignoring_quoted_data_type_on_outer_join",
			expr: `(
				(
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ ignoring("data_type")
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "valid_by_quoted_job_instance_and_mixed_quotes",
			expr: `(
				sum by ("job", "instance") (
					rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
				/ on('job', ` + "`instance`" + `)
				sum by ('job', ` + "`instance`" + `) (
					rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects_without_escaped_hex_quoted_data_type_on_outer_join",
			expr: `(
				max without ("data\x5ftype") ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_by_quoted_undeclared_label",
			expr: `sum by ("job", "instance", "bogus") (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "bogus"`,
		},
		{
			name: "rejects_by_empty_quoted_label",
			expr: `sum by ("") (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_without_single_quoted_and_backtick_data_type",
			expr: `(
				(
					max without ('data_type') ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter, data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
				or
				(
					max without (` + "`data_type`" + `) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
					/ on(job, instance, exporter, data_type)
					max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
				)
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_absent_equality_followed_by_regex_matcher",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter="bigquery", exporter=~"bigquery(/.*)?", job="c", instance="i", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "exporter"`,
			forbidSub:   `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_equality_followed_by_not_equal_matcher",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="c", job!="d", signal="spans"})
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "job"`,
			forbidSub: `joins on undeclared label "signal"`,
		},
		{
			name: "rejects_absent_empty_equality_value",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", job="", signal="spans"})
			/ on(job, signal)
			max by (job, signal) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.job }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `joins on undeclared label "job"`,
			forbidSub: `joins on undeclared label "signal"`,
		},
		{
			name: "valid_absent_and_absent_over_time_on_counter_selectors",
			expr: `(
				absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"})
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m])
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_on_histogram_selector",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket", job="c", instance="i", signal="spans"})
			/ on(job, instance, signal)
			sum by (job, instance, signal) (rate({__name__=~"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_over_time_multiline_range",
			expr: `absent_over_time(
				{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m]
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "rejects_absent_over_time_multiline_zero_duration",
			expr: `absent_over_time(
				{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[0s]
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [0s]`,
		},
		{
			name: "rejects_absent_over_time_direct_selector_subquery",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_absent_over_time_missing_range",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent_over_time() on otelcol_exporter_queue_size requires a range duration`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_with_range_selector",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() on otelcol_exporter_queue_size requires an instant vector and must not take a range selector`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "valid_absent_parenthesized_selector",
			expr: `absent(({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "rejects_absent_unary_negated_selector",
			expr: `absent(-{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_fallback_on_clause_with_quoted_undeclared_label_after_parse_failure",
			expr: `(
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset (5m))
				/ on("job", "bogus")
				max by (job, instance, exporter) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`joins on undeclared label "bogus"`,
			},
		},
		{
			name: "rejects_absent_over_unrated_counter_comparison",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} > 0)
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
		},
		{
			name: "rejects_absent_over_time_bogus_range_duration",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[bogus])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [bogus]`,
		},
		{
			name: "rejects_absent_over_time_empty_range_duration",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration []`,
		},
		{
			name: "rejects_absent_over_time_zero_duration_with_offset",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[0s] offset 1m)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [0s]`,
		},
		{
			name: "rejects_absent_over_time_over_aggregated_instant_vector",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent_over_time() requires a single range vector or subquery argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_aggregated_subquery",
			expr: `absent(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[5m:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() requires a single instant vector argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_ranged_up_metric",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) absent(up[5m])`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() requires a single instant vector argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_time_over_instant_up_metric",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job, instance) absent_over_time(up)`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent_over_time() requires a single range vector or subquery argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_over_scalar_comparison_gt",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} > 0)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_scalar_comparison_eq",
			expr: `absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} == 1)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_scalar_mul_lhs",
			expr: `absent(2 * {__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "rejects_absent_over_time_over_range_scalar_comparison",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m] > 0)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`binary operator ">" cannot take a range vector operand`,
				`absent_over_time() requires a single range vector or subquery argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_or_absent_over_scalar_comparison",
			expr: `(
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})
				or
				absent({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} > 0)
			)
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "valid_absent_counter_with_offset_and_at_start",
			expr: `(
				absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} offset 5m)
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} @ start())
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_absent_counter_at_arithmetic_expr",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} @ 1-1)
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_by_label_dropped_by_inner_and_operator",
			expr: `sum by (job, instance, data_type) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				and on(job, instance)
				{__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"}
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by undeclared label "data_type"`,
		},
		{
			name: "rejects_by_label_dropped_by_inner_aggregation",
			expr: `max by (job, instance, data_type) (
				max by (job, instance) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `groups by label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_annotation_referencing_label_dropped_by_outer_by",
			expr: `sum by (job, instance) (
				max by (job, instance, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.data_type }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `annotation summary references {{ $labels.data_type }}, which is not preserved`,
		},
		{
			name: "rejects_absent_over_time_subquery_zero_step",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[5m:0s])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [5m:0s]`,
		},
		{
			name: "rejects_absent_over_time_subquery_zero_range",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[0s:1m])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [0s:1m]`,
		},
		{
			name: "rejects_absent_over_time_subquery_bogus_step",
			expr: `absent_over_time(max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})[5m:bogus])
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `invalid range duration [5m:bogus]`,
		},
		{
			name: "valid_absent_over_time_compound_duration_trailing_space",
			expr: `absent_over_time({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[1h30m] )
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "valid_absent_over_time_counter_compound_duration_trailing_space",
			expr: `absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[1h30m] )
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_without_single_quoted_hex_escape_data_type",
			expr: `(
				max without ('data\x5ftype') ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"})
				/ on(job, instance, exporter, data_type)
				max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})
			) > 0`,
			annotations: annotations,
			wantSub:     `joins on label "data_type", which is dropped by aggregation`,
		},
		{
			name: "rejects_by_leading_comma",
			expr: `sum by (,job) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_by_consecutive_commas",
			expr: `sum by (job,,instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name:        "rejects_colon_prefixed_absent_over_unrated_counter",
			expr:        `job:absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?"})`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
		},
		{
			name: "valid_multiline_avg_over_time_on_backpressure_gauge",
			expr: `max by (job, instance, signal, table) (
				avg_over_time(
					{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_multiline_rate_on_backpressure_gauge",
			expr: `max by (job, instance, signal, table) (
				rate(
					{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_increase_with_offset_and_at_on_backpressure_gauge",
			expr: `max by (job, instance, signal, table) (
				increase(
					{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m] offset 5m @ start()
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_bare_range_vector_in_aggregation_on_gauge",
			expr: `max by (job, instance, signal, table) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `aggregation max() cannot take a range vector operand`,
		},
		{
			name:        "rejects_bare_range_vector_at_top_level",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]`,
			annotations: map[string]string{},
			wantSub:     `expression cannot evaluate to a bare range vector`,
		},
		{
			name: "valid_multiline_max_over_time_on_updown_metric",
			expr: `sum by (job, instance) (
				max_over_time(
					{__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m]
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "rejects_irate_on_updown_metric",
			expr: `sum by (job, instance) (
				irate({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_increase_parenthesized_selector_on_updown_metric",
			expr: `sum by (job, instance) (
				increase(({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m]))
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_rate_with_space_on_updown_metric",
			expr: `sum by (job, instance) (
				rate ({__name__=~"otelcol_exporter_bigquery_unresolved_results"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_unresolved_results is an updown and must not be wrapped in rate() or increase()`,
		},
		{
			name: "valid_irate_and_offset_rate_on_counter_metrics",
			expr: `(
				sum by (job, instance) (
					irate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
				)
				+
				sum by (job, instance) (
					rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m] offset 1m)
				)
			) > 0`,
			annotations: annotations,
		},
		{
			name: "valid_deriv_and_predict_linear_on_gauge_metrics",
			expr: `(
				max by (job, instance, signal, table) (
					deriv({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
				)
				+
				max by (job, instance, signal, table) (
					predict_linear({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 300)
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_increase_parenthesized_selector_on_gauge_metric",
			expr: `max by (job, instance, signal, table) (
				increase(({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]))
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_instant_vector_func_with_range_vector_argument",
			expr: `max by (job, instance, signal, table) (
				abs({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `function abs() cannot take a range vector argument`,
		},
		{
			name: "valid_rate_with_range_offset_and_at_in_both_orders",
			expr: `(
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[1h30m] offset 1m @ 100)
				)
				+
				sum by (job, instance, class) (
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ start() offset -5m)
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_selector_offset_before_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} offset 1h[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_range_then_offset_then_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1h[1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_repeated_ranges",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m][1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_repeated_offsets",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1m offset 2m)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_repeated_at_modifiers",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ 100 @ 200)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_range_after_at_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} @ 100[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_invalid_unit_order_duration",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[1m1h])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [1m1h]`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_invalid_offset_duration",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1m1h)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid offset duration`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_loose_offset_token",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset bogus)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid offset duration`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_with_extra_argument",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m], 1)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`rate() requires a single range vector argument`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_with_trailing_non_subquery_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])[1m]
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`ranges only allowed for vector selectors`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_with_trailing_offset_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m]) offset 1m
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_absent_selector_repeated_offsets",
			expr: `absent({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"} offset 1m offset 2m)
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_call_without_range",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`rate() requires a single range vector argument`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_non_numeric_at_timestamp",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ yesterday)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_nan_at_timestamp",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ NaN)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_rate_selector_inf_at_timestamp",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ Inf)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "valid_max_over_time_subquery_on_gauge_avg_over_time",
			expr: `max by (job, instance, signal, table) (
				max_over_time(
					avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_max_over_time_subquery_over_rated_counter",
			expr: `max by (job, instance, class) (
				max_over_time(
					rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])[1h:1m]
				)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_rate_subquery_over_counter_comparison",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} > 0)[10m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_subquery_over_counter_aggregation",
			expr: `sum by (job, instance, class) (
				rate(sum by (job, instance, class) ({__name__=~"otelcol_exporter_bigquery_retries(_total)?"})[10m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_subquery_inside_aggregation",
			expr: `max by (job, instance, signal, table) (
				avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `aggregation max() cannot take a range vector operand`,
		},
		{
			name:        "rejects_subquery_at_top_level",
			expr:        `avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m]`,
			annotations: map[string]string{},
			wantSub:     `expression cannot evaluate to a bare range vector`,
		},
		{
			name: "rejects_subquery_in_binary_op",
			expr: `sum by (job, instance) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0
			and on(job) scrape_duration_seconds[5m:]`,
			annotations: annotations,
			wantSub:     `binary operator "and" cannot take a range vector operand`,
		},
		{
			name: "rejects_subquery_in_instant_vector_func",
			expr: `max by (job, instance, signal, table) (
				abs(avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m])
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `function abs() cannot take a range vector argument`,
		},
		{
			name: "rejects_rate_subquery_over_clamp_max_gauge",
			expr: `max by (job, instance, signal, table) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1)[10m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
		},
		{
			name: "rejects_rate_subquery_over_already_rated_counter",
			expr: `sum by (job, instance, class) (
				rate(rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m])[1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `rate() cannot wrap an already-rated expression`,
		},
		{
			name: "rejects_subquery_wrapping_range_vector",
			expr: `max by (job, instance, signal, table) (
				max_over_time(({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `subquery cannot wrap a range vector`,
		},
		{
			name: "rejects_unary_minus_range_vector_in_avg_over_time",
			expr: `max by (job, instance, signal, table) (
				avg_over_time(-{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `unary operator "-" cannot take a range vector operand`,
		},
		{
			name: "rejects_unary_plus_range_vector_in_avg_over_time",
			expr: `max by (job, instance, signal, table) (
				avg_over_time(+{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `unary operator "+" cannot take a range vector operand`,
		},
		{
			name: "rejects_unary_minus_subquery",
			expr: `-avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])[1h:1m] > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub: `unary operator "-" cannot take a range vector operand`,
		},
		{
			name: "rejects_uppercase_rate_function",
			expr: `sum by (job, instance, class) (
				RATE({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`unknown or non-lowercase PromQL function "RATE"`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_uppercase_avg_over_time_and_absent",
			expr: `(
				max by (job, instance) (AVG_OVER_TIME({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]))
				or
				ABSENT({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: annotations,
			wantAllSubs: []string{
				`unknown or non-lowercase PromQL function "AVG_OVER_TIME"`,
				`unknown or non-lowercase PromQL function "ABSENT"`,
			},
		},
		{
			name:        "rejects_colon_prefixed_absent_over_time_function",
			expr:        `job:absent_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m]) > 0`,
			annotations: map[string]string{},
			wantSub:     `unknown or non-lowercase PromQL function "job:absent_over_time"`,
		},
		{
			name: "rejects_unknown_over_time_function",
			expr: `max by (job, instance) (
				foo_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `unknown or non-lowercase PromQL function "foo_over_time"`,
		},
		{
			name: "rejects_quantile_over_time_missing_arg",
			expr: `max by (job, instance) (
				quantile_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantAllSubs: []string{
				`function quantile_over_time() expects 2 arguments, got 1`,
				`function quantile_over_time() argument 1 must be a scalar`,
			},
		},
		{
			name: "rejects_predict_linear_missing_arg",
			expr: `max by (job, instance) (
				predict_linear({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
			) > 0`,
			annotations: annotations,
			wantSub:     `function predict_linear() expects 2 arguments, got 1`,
		},
		{
			name: "rejects_avg_over_time_extra_arg",
			expr: `max by (job, instance) (
				avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 1)
			) > 0`,
			annotations: annotations,
			wantSub:     `function avg_over_time() expects 1 argument, got 2`,
		},
		{
			name: "rejects_predict_linear_string_scalar_arg",
			expr: `max by (job, instance) (
				predict_linear({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], "300")
			) > 0`,
			annotations: annotations,
			wantSub:     `function predict_linear() argument 2 must be a scalar`,
		},
		{
			name: "rejects_abs_string_arg",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) > abs("1")`,
			annotations: annotations,
			wantSub:     `function abs() argument 1 must be an instant vector`,
		},
		{
			name: "valid_variadic_and_optional_promql_functions",
			expr: `(
				max by (job, instance, signal, table) (
					round(clamp({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 0, 1), 0.1)
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					quantile_over_time(0.95, {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m])
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					holt_winters({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 0.5, 0.5)
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					double_exponential_smoothing({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m], 0.5, 0.5)
				)
				+ on(job, instance, signal, table)
				max by (job, instance, signal, table) (
					sort_by_label({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "job", "instance")
				)
			) > bool 0
			and on() (day_of_week() >= 0)
			and on() (vector(time()) > 0)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_duplicate_unit_duration",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [5m5m]`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_invalid_subquery_range_unit_order",
			expr: `max by (job, instance) (
				max_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[1m1h:1m])
			) > 0`,
			annotations: annotations,
			wantSub:     `invalid range duration [1m1h:1m]`,
		},
		{
			name: "rejects_invalid_subquery_step_unit_order",
			expr: `max by (job, instance) (
				max_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}[5m:1m1h])
			) > 0`,
			annotations: annotations,
			wantSub:     `invalid range duration [5m:1m1h]`,
		},
		{
			name: "rejects_mixed_offset_at_repeated_offset",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 1m @ 100 offset 2m)
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`could not parse PromQL expression`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_at_negative_start_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] @ -start())
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid @ timestamp`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "valid_offset_zero_and_at_end_modifier",
			expr: `sum by (job, instance, class) (
				rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m] offset 0s @ end())
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_double_parenthesized_selector",
			expr: `absent((({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"})))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
		},
		{
			name: "valid_absent_parenthesized_counter_selector",
			expr: `absent(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}))
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_absent_over_time_parenthesized_counter_selector",
			expr: `absent_over_time(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m]))
			/ on(job, instance, class)
			sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_rate_parenthesized_counter_range_selector",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}[5m]))
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_absent_parenthesized_range_selector",
			expr: `absent(({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"}[5m]))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantAllSubs: []string{
				`absent() requires a single instant vector argument`,
				`joins on undeclared label "job"`,
			},
		},
		{
			name: "rejects_absent_parenthesized_comparison",
			expr: `absent(({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?", job="c", instance="i", exporter="bigquery", data_type="spans"} > 0))
			/ on(job, instance, exporter, data_type)
			max by (job, instance, exporter, data_type) ({__name__=~"otelcol_exporter_queue_capacity", exporter=~"bigquery(/.*)?"})`,
			annotations: annotations,
			wantSub:     `joins on undeclared label "job"`,
		},
		{
			name: "valid_absent_over_time_counter_with_offset_and_at_start",
			expr: `(
				absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] offset 1m)
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] @ start())
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)
			or
			(
				absent_over_time(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] offset 1m))
				/ on(job, instance, class)
				sum by (job, instance, class) (rate({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}[5m]))
			)`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_replace_deleting_instance_referenced_by_annotation",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_capture_deletion_referenced_by_annotation",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "signal", "(foo)?.*") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_replacement_grouped_by_deleted_label",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `groups by label "instance", which is dropped by aggregation`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_conditional_new_label_referenced_by_annotation",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "logs") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_constant_nonempty_new_label_in_by_and_annotation",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_prefix_capture_keeps_existing_label",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "prod-$1", "instance", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_join_adds_nonempty_dst_label",
			expr: `max by (job, mytag) (
				label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "-", "job", "instance")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_join_deleting_dst_from_empty_missing_src",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "nonexistent") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_invalid_regex",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "[unclosed") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_aggregation_zero_args",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + sum()`,
			annotations: annotations,
			wantSub:     `aggregation sum() expects a single instant vector argument`,
		},
		{
			name:        "rejects_aggregation_scalar_arg",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + sum(1)`,
			annotations: annotations,
			wantSub:     `aggregation sum() expects a single instant vector argument`,
		},
		{
			name:        "rejects_aggregation_unless_scalar_branch",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) unless sum(1)`,
			annotations: annotations,
			wantSub:     `aggregation sum() expects a single instant vector argument`,
		},
		{
			name:        "rejects_topk_scalar_second_arg",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + topk(5, 1)`,
			annotations: annotations,
			wantSub:     `aggregation topk() expects (scalar, instant vector) arguments`,
		},
		{
			name:        "rejects_count_values_scalar_second_arg",
			expr:        `max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + count_values("k", 1)`,
			annotations: annotations,
			wantSub:     `aggregation count_values() expects (string, instant vector) arguments`,
		},
		{
			name:        "rejects_count_values_empty_label_name",
			expr:        `count_values("", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: annotations,
			wantSub:     `aggregation count_values() invalid label name ""`,
		},
		{
			name:        "rejects_count_values_invalid_label_name",
			expr:        `count_values("123-bad!", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: annotations,
			wantSub:     `aggregation count_values() invalid label name "123-bad!"`,
		},
		{
			name:        "rejects_max_wrapping_scalar_call",
			expr:        `max({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) + max(scalar({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}))`,
			annotations: map[string]string{},
			wantSub:     `aggregation max() expects a single instant vector argument`,
		},
		{
			name: "valid_count_values_synthesizes_label_for_by_and_annotation",
			expr: `sum by (val) (
				count_values("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }}",
				"description": "Test alert val={{ $labels.val }}",
			},
		},
		{
			name:        "rejects_label_join_too_few_args",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "dst") >= 0.80`,
			annotations: annotations,
			wantSub:     `function label_join() expects at least 3 arguments, got 2`,
		},
		{
			name:        "rejects_round_too_many_args",
			expr:        `round({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1, 2) >= 0.80`,
			annotations: annotations,
			wantSub:     `function round() expects 1 to 2 arguments, got 3`,
		},
		{
			name: "valid_optional_round_day_of_week_vector_and_pi_scalar",
			expr: `max by (job, instance, signal, table) (
				round(day_of_week({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}))
			) > pi()`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_avg_over_time_with_instant_vector",
			expr:        `avg_over_time({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `function avg_over_time() argument 1 must be a range vector`,
		},
		{
			name:        "rejects_sort_with_scalar_arg",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} > sort(1)`,
			annotations: annotations,
			wantSub:     `function sort() argument 1 must be an instant vector`,
		},
		{
			name:        "rejects_label_replace_scalar_in_string_arg",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", 1, "signal", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `function label_replace() argument 3 must be a string`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_unary_minus_string_operand",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} > -"v"`,
			annotations: annotations,
			wantSub:     `unary operator "-" cannot take a string operand`,
		},
		{
			name:        "rejects_binary_string_operand",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} > "v"`,
			annotations: annotations,
			wantSub:     `binary operator ">" cannot take a string operand`,
		},
		{
			name:        "rejects_subquery_wrapping_parenthesized_scalar",
			expr:        `max_over_time((1)[5m:1m]) > {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
			annotations: annotations,
			wantSub:     `subquery cannot wrap a scalar or string expression`,
		},
		{
			name:        "rejects_subquery_wrapping_time_scalar",
			expr:        `max_over_time(time()[5m:1m]) > {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}`,
			annotations: annotations,
			wantSub:     `subquery cannot wrap a scalar or string expression`,
		},
		{
			name: "rejects_rate_clamp_max_gauge_even_with_invalid_subquery_duration",
			expr: `max by (job, instance, signal, table) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1)[1m1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [1m1h:1m]`,
				`otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
			},
		},
		{
			name: "rejects_label_replace_optional_regex_on_declared_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(logs)?") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_declared_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_optional_regex_on_name_label",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "__name__", "(foo)?") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_empty_regex_on_empty_src_name_adds_dst",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "", "")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_anchored_match_all_on_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "^.*$")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_one_or_more_on_surviving_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.+)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_self_src_eq_dst_with_empty_match",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "mytag", "(foo)?")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_replace_braced_capture_deletion",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${1}", "signal", "logs(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_escaped_dollar_keeps_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$$", "signal", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name:        "rejects_label_replace_single_quoted_empty_replacement",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", '', "instance", ".*") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_unicode_capture_deletion",
			expr:        "label_replace({__name__=~\"otelcol_exporter_bigquery_backpressure_level(_ratio)?\"}, \"instance\", \"$\\u03b1\", \"signal\", \"(.*)\") >= 0.80",
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_unicode_suffix_capture_deletion",
			expr:        "label_replace({__name__=~\"otelcol_exporter_bigquery_backpressure_level(_ratio)?\"}, \"instance\", \"$1\\u00e9\", \"signal\", \"(.*)\") >= 0.80",
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_invalid_dst_label",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "", "v", "signal", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid destination label ""`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_join_invalid_dst_label",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "", "-", "job", "instance") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_join() invalid destination label ""`,
		},
		{
			name:        "rejects_label_join_invalid_empty_source_labels",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "-", "", "") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_join() invalid source label ""`,
		},
		{
			name: "valid_label_join_nonempty_sep_with_missing_sources",
			expr: `max by (job, mytag) (
				label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "-", "missing_a", "missing_b")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "rejects_label_join_zero_sources_deletes_dst",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "-") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_sort_by_label_zero_label_args",
			expr: `max by (job, instance, signal, table) (
				sort_by_label({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.signal }} -> {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name:        "fallback_absent_over_time_offset_after_parse_error_not_flagged_as_unrated",
			expr:        `(max by (job, instance) ({__name__=~"otelcol_exporter_queue_size", exporter=~"bigquery(/.*)?"} offset (5m))) or absent_over_time({__name__=~"otelcol_exporter_bigquery_retries(_total)?", job="c", instance="i", class="quota_exhausted"}[5m] offset 1m)`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
			forbidSub:   `must be wrapped in rate`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_label_from_or_branch",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} or vector(1), "mytag", "v", "signal", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_label_from_or_operand_of_join",
			expr: `label_replace(({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} or vector(1)) > ignoring(instance) {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_empty_regex_on_undeclared_target_label",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "namespace", "") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_end_anchor_before_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "$.*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_start_anchor_after_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".*^") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_multiline_empty_line_before_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(?m)^$.*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_anchored_and_multiline_match_all",
			expr: `(
				max by (job, mytag) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "\\A.*\\z")
				)
				+ on(job, mytag)
				max by (job, mytag) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(?m)^.*$")
				)
				+ on(job, mytag)
				max by (job, mytag) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "^$|.*")
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_char_class_all_runes_on_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "[\\s\\S]*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_label_replace_literal_alternation_on_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "logs|metrics") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_alternation_with_match_all",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "logs|.*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_match_all_before_literal_alternation",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".*|x")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_empty_braced_dollar_keeps_mytag",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "${}", "signal", ".*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_clamp_max_counter_with_invalid_subquery_duration",
			expr: `max by (job, instance, class) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}, 1)[1m1h:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantAllSubs: []string{
				`invalid range duration [1m1h:1m]`,
				`otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			},
		},
		{
			name: "rejects_label_replace_one_or_more_on_aggregated_away_src",
			expr: `label_replace(
				max by (job) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}),
				"mytag", "v", "signal", "(.+)"
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_non_empty_regex_on_empty_src",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "", "x") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_digit_star_regex_on_signal",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "[0-9]*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_dot_dot_star_on_surviving_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "..*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_multi_capture_match_all",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*)(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_self_src_eq_dst_after_overwrite",
			expr: `max by (job, mytag) (
				label_replace(
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "signal", "(logs)?.*"),
					"mytag", "v", "mytag", ""
				)
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_label_replace_start_anchor_inside_later_group",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".(^.*)") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_end_anchor_inside_earlier_group",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*$).") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_end_and_start_anchors_on_inner_boundaries",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.*$)(^.*)") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_anchors_on_outer_groups",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(^.*)(.*$)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_non_empty_plus_wildcard_concat",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(.+)(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_label_replace_min_two_dot_repeat",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", ".{2,}") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_no_dotnl_match_all",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "v", "signal", "(?-s).*") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_required_capture_preserves_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "instance", "([^:]+):[0-9]+")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_named_required_capture_preserves_instance",
			expr: `(
				max by (job, instance) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${host}", "instance", "(?P<host>[^:]+):[0-9]+")
				)
				+ on(job, instance)
				max by (job, instance) (
					label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$host", "instance", "(?P<host>[^:]+):[0-9]+")
				)
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_copy_surviving_signal_with_dot_star",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "signal", "(.*)")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_group_zero_on_surviving_signal",
			expr: `max by (job, mytag) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$0", "signal", ".*")
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_braced_non_ident_literal_keeps_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${a-b}", "signal", ".*")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_empty_src_nonmatching_regex_preserves_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "", "x")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_label_replace_required_capture_partial_regex_new_label",
			expr: `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "instance", "([^:]+):[0-9]+") >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.mytag }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.mytag }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_dot_star_on_missing_src_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "missing", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_alternation_missing_capture_group",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "instance", "([a-z]+)|.+") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_repeated_optional_capture",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "signal", "(?:(x)|[a-z])+") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_finite_repeat_optional_capture",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "signal", "([a-z]*){2}") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_finite_repeat_required_capture",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$1", "instance", "([a-z]){2}")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name:        "rejects_label_replace_leading_zero_capture",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$01", "instance", "([^:]+):[0-9]+") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_duplicate_named_group_optional_first",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${h}", "instance", "(?P<h>a?)(?P<h>b+)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_bool_comparison",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"} > bool 0)[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_counter_arithmetic",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} + 1)[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_counter_clamp_max",
			expr: `sum by (job, instance, class) (
				rate(clamp_max({__name__=~"otelcol_exporter_bigquery_retries(_total)?"}, 1)[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_counter_or_vector",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} or vector(0))[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_unary_negated_counter",
			expr: `sum by (job, instance, class) (
				rate((-{__name__=~"otelcol_exporter_bigquery_retries(_total)?"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_retries is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_unrated_rhs_counter_in_and",
			expr: `sum by (job, instance, class) (
				rate(({__name__=~"otelcol_exporter_bigquery_retries(_total)?"} and on(job, instance) {__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `otelcol_exporter_bigquery_rejected_rows is a counter and must be wrapped in rate`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_rate_subquery_over_gauge_bool_and_sum",
			expr: `max by (job, instance) (
				rate((sum by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > bool 0)[5m:1m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_count_values_without_value_label_in_annotation",
			expr: `count_values without (val) ("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }}",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.val }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_count_values_without_value_label_in_outer_by",
			expr: `sum by (val) (
				count_values without (val) ("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }}",
				"description": "Test alert val={{ $labels.val }}",
			},
			wantSub:   `groups by label "val", which is dropped by aggregation`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_count_values_without_other_label_preserves_value_label",
			expr: `count_values without (table) ("val", {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert val={{ $labels.val }} on {{ $labels.instance }}",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_set_operator_with_scalar_operand",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) > 0 and (time() > 0)`,
			annotations: annotations,
			wantSub:     `binary operator "and" cannot take a scalar operand`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_bool_modifier_on_non_comparison_operator",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} + bool 1
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "valid_info_with_label_selector",
			expr: `max by (job, instance, service_name) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~".+", env!="dev"})
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_info_empty_matching_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~".*"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.service_name }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_neq_nonempty_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="dev"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_eq_empty_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~".+", env=""}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_nre_nonempty_data_label_in_annotation",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!~"dev"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_info_single_arg",
			expr: `max by (job, instance) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_info_empty_label_selector",
			expr: `max by (job, instance) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {})
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() data label selector must contain at least one label matcher`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_with_name_matcher",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {__name__="target_info"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector must not match "__name__"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_scalar",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, 1) >= 0.80`,
			annotations: annotations,
			wantSub:     `function info() argument 2 must be a label selector`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_vector",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `function info() argument 2 must be a label selector`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_invalid_regex",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {service_name=~"[unclosed"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:          "rejects_annotation_missing_label_without_by_clause_message",
			expr:          `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "", "instance", ".*") >= 0.80`,
			annotations:   annotations,
			wantSub:       `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidAllSubs: []string{`in by (...)`, `could not parse PromQL expression`},
		},
		{
			name: "rejects_annotation_label_dropped_after_by_clause_message",
			expr: `label_replace(
				max by (job, instance) ({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}),
				"instance", "", "instance", ".*"
			) >= 0.80`,
			annotations:   annotations,
			wantSub:       `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidAllSubs: []string{`in by (...)`, `could not parse PromQL expression`},
		},
		{
			name:        "rejects_label_replace_invalid_src_label",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "tag", "v", "bad-name", ".*") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid source label "bad-name"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_sort_by_label_invalid_label_name",
			expr: `max by (job, instance) (
				sort_by_label({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "bad-name")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `sort_by_label() invalid label name "bad-name"`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_sort_by_label_desc_empty_label_name",
			expr: `max by (job, instance) (
				sort_by_label_desc({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `sort_by_label_desc() invalid label name ""`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_rate_subquery_over_single_arg_info_counter",
			expr: `sum by (job, instance, class) (
				rate(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_rate_subquery_over_two_arg_info_counter",
			expr: `sum by (job, instance, class, service_name) (
				rate(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}, {service_name=~".+"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }} {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_increase_subquery_over_two_arg_info_counter",
			expr: `sum by (job, instance, class, service_name) (
				increase(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"}, {service_name=~".+"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.service_name }} {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_irate_subquery_over_single_arg_info_counter",
			expr: `sum by (job, instance, class) (
				irate(info({__name__=~"otelcol_exporter_bigquery_retries(_total)?", class="quota_exhausted"})[5m:1m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.class }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "rejects_rate_subquery_over_info_gauge",
			expr: `max by (job, instance) (
				rate(info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"})[5m:1m])
			) > 0`,
			annotations: annotations,
			wantSub:     `otelcol_exporter_bigquery_backpressure_level is a gauge and must not be wrapped in rate() or increase()`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_empty_eq_source_label_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_empty_regex_source_label_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~""}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_star_regex_source_label_deletes_instance",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~".*"}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_join_empty_eq_source_label_deletes_instance",
			expr:        `label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""}, "instance", "", "table") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_annotation_referencing_empty_matched_selector_label",
			expr: `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""} >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.table }}",
				"description": "Collector {{ $labels.instance }} (job {{ $labels.job }})",
			},
			wantSub:   `annotation summary references {{ $labels.table }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_selector_empty_matcher_preserves_other_labels",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=""}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_nonempty_matched_source_label_preserves_instance",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~".*", table!=""}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name:        "rejects_label_replace_contradictory_empty_and_nonempty_source_label",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table="", table!=""}, "instance", "$1", "table", "(.*)") >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_unbalanced_paren_regex",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {cluster=~"prod)(west"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_info_second_arg_nre_unbalanced_paren_regex",
			expr:        `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {cluster!~"prod)(west"}) >= 0.80`,
			annotations: annotations,
			wantSub:     `info() label selector invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_label_replace_unbalanced_paren_regex",
			expr:        `label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "mytag", "$1", "instance", "prod)(west") >= 0.80`,
			annotations: annotations,
			wantSub:     `label_replace() invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name:        "rejects_metric_selector_unbalanced_paren_regex",
			expr:        `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"prod)(west"} >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid regex`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_dangling_bool_after_and",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) >= 0.80 and bool`,
			annotations: annotations,
			wantAllSubs: []string{
				`bool modifier is only allowed on comparison operators, not "and"`,
				`could not parse PromQL expression`,
			},
		},
		{
			name: "rejects_dangling_bool_after_plus",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"} + bool
			) >= 0.80`,
			annotations: annotations,
			wantAllSubs: []string{
				`bool modifier is only allowed on comparison operators, not "+"`,
				`could not parse PromQL expression`,
			},
		},
		{
			name: "rejects_dangling_bool_after_and_on",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) >= 0.80 and on(job) bool`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_bool_after_comparison_bool",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) > bool bool`,
			annotations: annotations,
			wantSub:     `could not parse PromQL expression`,
		},
		{
			name: "rejects_annotation_missing_label_with_digits",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.k8s_cluster_name }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.k8s_cluster_name }}, which is not preserved in by (...)`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "valid_annotation_preserved_label_with_digits",
			expr: `max by (job, instance, k8s_cluster_name) (
				info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {k8s_cluster_name=~".+"})
			) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.k8s_cluster_name }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_label_replace_duplicate_named_group_explicit_numeric_ref",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "$2", "instance", "(?P<h>a?)(?P<h>b+)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_label_replace_duplicate_named_group_required_first",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, "instance", "${h}", "instance", "(?P<h>a+)(?P<h>b?)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_selector_regex_escaped_close_paren",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\\)"}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_selector_regex_escaped_open_paren",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"foo\\(bar"}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_selector_regex_trailing_backslash_after_unquote",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"prod\\"}
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid regex "prod\\" in matcher table =~`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_selector_regex_hex_escape_unbalanced_parens",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\x29\x28"}
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid regex ")(" in matcher table =~`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_selector_invalid_string_literal_escape",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\("}
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `invalid string literal "\(" in matcher table =~`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_replace_selector_nre_escaped_star_allows_empty",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~".*", table!~"\\*"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "valid_label_replace_selector_re_escaped_star_keeps_non_empty",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table=~"\\*"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "valid_selector_nre_enum_attribute_preserves_label",
			expr: `sum by (job, instance, reason) (
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?", reason!~"request_permanent|offload_permanent"}[5m])
			) > 0`,
			annotations: map[string]string{
				"summary":     "Test alert for {{ $labels.reason }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
		},
		{
			name: "valid_selector_nre_target_label_preserves_instance",
			expr: `max by (job, instance) (
				{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", instance!~"canary-.*"}
			) >= 0.80`,
			annotations: annotations,
		},
		{
			name: "rejects_label_replace_selector_nre_dot_plus_forces_empty",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!~".+"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_label_join_selector_nre_dot_plus_forces_empty",
			expr: `max by (job, instance) (
				label_join({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!~".+"}, "instance", "", "table")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_annotation_selector_nre_dot_plus_forces_empty",
			expr: `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!~".+"} >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.table }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_contradictory_selector_neq_empty_and_nre_dot_star",
			expr: `{__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!="", table!~".*"} >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.table }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.table }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_contradictory_label_replace_neq_empty_and_nre_dot_plus",
			expr: `max by (job, instance) (
				label_replace({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?", table!="", table!~".+"}, "instance", "$1", "table", "(.*)")
			) >= 0.80`,
			annotations: annotations,
			wantSub:     `annotation summary references {{ $labels.instance }}, which is not preserved by the expression`,
			forbidSub:   `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_eq_empty",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env=""}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_re_empty",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env=~""}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_nre_dot_star",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env!~".*"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
		{
			name: "rejects_info_contradictory_neq_empty_and_nre_dot_plus",
			expr: `info({__name__=~"otelcol_exporter_bigquery_backpressure_level(_ratio)?"}, {env!="", env!~".+"}) >= 0.80`,
			annotations: map[string]string{
				"summary":     "Test alert on {{ $labels.env }} ({{ $labels.instance }})",
				"description": "Collector job {{ $labels.job }}",
			},
			wantSub:   `annotation summary references {{ $labels.env }}, which is not preserved by the expression`,
			forbidSub: `could not parse PromQL expression`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seenMetrics := map[string]bool{}
			problems := promAlertValidateExpr("BigQueryExporterSyntheticTest", tc.expr, tc.annotations, md, seenMetrics)
			if tc.wantSub == "" && len(tc.wantAllSubs) == 0 {
				if len(problems) != 0 {
					t.Fatalf("expected no problems, got %v", problems)
				}
				return
			}
			if tc.forbidSub != "" && slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.forbidSub) }) {
				t.Fatalf("unexpected problem containing %q in %v", tc.forbidSub, problems)
			}
			for _, sub := range tc.forbidAllSubs {
				if slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, sub) }) {
					t.Fatalf("unexpected problem containing %q in %v", sub, problems)
				}
			}
			if tc.wantSub != "" && !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSub, problems)
			}
			for _, sub := range tc.wantAllSubs {
				if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, sub) }) {
					t.Fatalf("promAlertValidateExpr(%q) = %v, want problem containing %q", tc.expr, problems, sub)
				}
			}
		})
	}
}

func TestPrometheusAlertsUnquarantinedRejectionsContract(t *testing.T) {
	lhs := `sum by (job, instance, reason) (
		rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
	) > 0`
	rhs := `sum by (job, instance, reason) (
		rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
	) > 0`

	cases := []struct {
		name    string
		expr    string
		forDur  string
		wantSub string
	}{
		{
			name:   "valid fully wrapped outer parens ((LHS) unless (RHS))",
			expr:   "((" + lhs + ") unless (" + rhs + "))",
			forDur: "5m",
		},
		{
			name:   "valid uppercase UNLESS with comments",
			expr:   "((" + lhs + " # reject\n) UNLESS (" + rhs + " # quarantine\n))",
			forDur: "5m",
		},
		{
			name: "valid unquarantined rule ignores commented-out selector on LHS and RHS",
			expr: `sum by (job, instance, reason) (
				# {__name__=~"otelcol_exporter_bigquery_offload_errors(_total)?"}
				rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[5m])
			) > 0 unless sum by (job, instance, reason) (
				# {__name__=~"otelcol_exporter_bigquery_retries(_total)?"}
				rate({__name__=~"otelcol_exporter_bigquery_quarantined_rows(_total)?"}[5m])
			) > 0`,
			forDur: "5m",
		},
		{
			name:    "rejects [1h] on LHS",
			expr:    `sum by (job, instance, reason) (rate({__name__=~"otelcol_exporter_bigquery_rejected_rows(_total)?"}[1h])) > 0 unless (` + rhs + `)`,
			forDur:  "5m",
			wantSub: "rejected_rows branch must match",
		},
		{
			name:    "rejects bare vector(0) on RHS",
			expr:    `(` + lhs + `) unless vector(0)`,
			forDur:  "5m",
			wantSub: "must not use vector matching, arithmetic, or set overrides",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := promAlertRule{
				Alert: "BigQueryExporterUnquarantinedRowRejections",
				Expr:  tc.expr,
				For:   tc.forDur,
			}
			problems := promAlertValidateUnquarantinedRule(r)
			if tc.wantSub == "" {
				if len(problems) != 0 {
					t.Fatalf("expected no problems, got %v", problems)
				}
				return
			}
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSub, problems)
			}
		})
	}
}

type helmPromAlertRuleFile struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string            `yaml:"name"`
		Namespace string            `yaml:"namespace"`
		Labels    map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Groups []promAlertRuleGroup `yaml:"groups"`
	} `yaml:"spec"`
}

func decodeHelmPromAlertRule(t *testing.T, rendered string) helmPromAlertRuleFile {
	t.Helper()
	if strings.Contains(rendered, "<no value>") {
		t.Fatalf("rendered prometheusrule.yaml contains <no value>:\n%s", rendered)
	}
	if idx := dashNonASCII(rendered); idx >= 0 {
		t.Fatalf("rendered prometheusrule.yaml has non-ASCII byte at offset %d", idx)
	}
	var doc helmPromAlertRuleFile
	dec := yaml.NewDecoder(strings.NewReader(rendered))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("strict YAML decode of rendered prometheusrule.yaml failed: %v\nrendered:\n%s", err, rendered)
	}
	return doc
}

func decodeStandalonePromAlertRule(t *testing.T) promAlertRuleFile {
	t.Helper()
	raw := testsupport.NormalizeEOL(testsupport.ReadRepoText(t, promAlertsRulePath))
	var doc promAlertRuleFile
	dec := yaml.NewDecoder(strings.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode %s: %v", promAlertsRulePath, err)
	}
	return doc
}

func TestHelmPrometheusRuleMatchesStandaloneAlerts(t *testing.T) {
	standalone := decodeStandalonePromAlertRule(t)
	_, alertsReadme, metadataYAML, repoFiles := loadPromAlertsRepoFiles(t)

	t.Run("values.yaml disables prometheusRule by default", func(t *testing.T) {
		values := helmValues(t, nil)
		prBlock, ok := values["prometheusRule"].(map[string]any)
		if !ok {
			t.Fatalf("values.yaml missing prometheusRule mapping (got %T)", values["prometheusRule"])
		}
		if enabled, ok := prBlock["enabled"].(bool); !ok || enabled {
			t.Errorf("values.yaml prometheusRule.enabled = %#v, want false", prBlock["enabled"])
		}
		if labels, ok := prBlock["labels"].(map[string]any); !ok || len(labels) != 0 {
			t.Errorf("values.yaml prometheusRule.labels = %#v, want empty map", prBlock["labels"])
		}
		if interval, ok := prBlock["interval"].(string); !ok || interval != "" {
			t.Errorf("values.yaml prometheusRule.interval = %#v, want empty string", prBlock["interval"])
		}
	})

	t.Run("default and missing/null values render empty", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			values func() map[string]any
		}{
			{
				name:   "chart defaults",
				values: func() map[string]any { return helmValues(t, nil) },
			},
			{
				name: "omitted block (reuse-values upgrade)",
				values: func() map[string]any {
					v := helmValues(t, nil)
					delete(v, "prometheusRule")
					return v
				},
			},
			{
				name: "explicit null block",
				values: func() map[string]any {
					return helmValues(t, map[string]any{"prometheusRule": nil})
				},
			},
			{
				name: "explicit null enabled",
				values: func() map[string]any {
					return helmValues(t, map[string]any{"prometheusRule": map[string]any{"enabled": nil}})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rendered, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", tc.values())
				if err != nil {
					t.Fatalf("render prometheusrule.yaml failed: %v", err)
				}
				if strings.TrimSpace(rendered) != "" {
					t.Errorf("expected empty render when disabled, got:\n%s", rendered)
				}
			})
		}
	})

	t.Run("enabled default matches deploy/alerts/prometheus-rules.yaml exactly", func(t *testing.T) {
		rendered, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", helmValues(t, map[string]any{
			"prometheusRule": map[string]any{"enabled": true},
		}))
		if err != nil {
			t.Fatalf("render prometheusrule.yaml failed: %v", err)
		}
		doc := decodeHelmPromAlertRule(t, rendered)
		if doc.APIVersion != "monitoring.coreos.com/v1" {
			t.Errorf("apiVersion = %q, want monitoring.coreos.com/v1", doc.APIVersion)
		}
		if doc.Kind != "PrometheusRule" {
			t.Errorf("kind = %q, want PrometheusRule", doc.Kind)
		}
		if doc.Metadata.Name != "bq-otel-alerts" {
			t.Errorf("metadata.name = %q, want bq-otel-alerts", doc.Metadata.Name)
		}
		if doc.Metadata.Namespace != "observability" {
			t.Errorf("metadata.namespace = %q, want observability", doc.Metadata.Namespace)
		}
		wantLabels := map[string]string{
			"app.kubernetes.io/name":      "bigquery-otel-collector",
			"app.kubernetes.io/instance":  "bq-otel",
			"app.kubernetes.io/component": "alerting",
			"role":                        "alert-rules",
		}
		if !reflect.DeepEqual(doc.Metadata.Labels, wantLabels) {
			t.Errorf("metadata.labels = %v, want %v", doc.Metadata.Labels, wantLabels)
		}
		if !reflect.DeepEqual(doc.Spec.Groups, standalone.Spec.Groups) {
			t.Errorf("rendered spec.groups diverges from %s", promAlertsRulePath)
		}

		// Re-marshal without namespace and run the full standalone alert validator.
		var standaloneShape promAlertRuleFile
		standaloneShape.APIVersion = doc.APIVersion
		standaloneShape.Kind = doc.Kind
		standaloneShape.Metadata.Name = doc.Metadata.Name
		standaloneShape.Metadata.Labels = doc.Metadata.Labels
		standaloneShape.Spec.Groups = doc.Spec.Groups
		marshaled, err := yaml.Marshal(&standaloneShape)
		if err != nil {
			t.Fatalf("marshal rendered PrometheusRule: %v", err)
		}
		if problems := validatePrometheusAlerts(string(marshaled), alertsReadme, metadataYAML, repoFiles); len(problems) != 0 {
			t.Errorf("rendered Helm PrometheusRule failed alert conformance: %v", problems)
		}
	})

	t.Run("custom labels and interval override cleanly", func(t *testing.T) {
		rendered, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", helmValues(t, map[string]any{
			"prometheusRule": map[string]any{
				"enabled":  true,
				"interval": "1m",
				"labels": map[string]any{
					"release": "kube-prometheus-stack",
					"role":    "custom-alert-rules",
				},
			},
		}))
		if err != nil {
			t.Fatalf("render prometheusrule.yaml failed: %v", err)
		}
		doc := decodeHelmPromAlertRule(t, rendered)
		wantLabels := map[string]string{
			"app.kubernetes.io/name":      "bigquery-otel-collector",
			"app.kubernetes.io/instance":  "bq-otel",
			"app.kubernetes.io/component": "alerting",
			"release":                     "kube-prometheus-stack",
			"role":                        "custom-alert-rules",
		}
		if !reflect.DeepEqual(doc.Metadata.Labels, wantLabels) {
			t.Errorf("metadata.labels = %v, want %v", doc.Metadata.Labels, wantLabels)
		}
		if len(doc.Spec.Groups) != len(standalone.Spec.Groups) {
			t.Fatalf("got %d groups, want %d", len(doc.Spec.Groups), len(standalone.Spec.Groups))
		}
		for i, g := range doc.Spec.Groups {
			if g.Interval != "1m" {
				t.Errorf("group %q interval = %q, want 1m", g.Name, g.Interval)
			}
			if g.Name != standalone.Spec.Groups[i].Name || !reflect.DeepEqual(g.Rules, standalone.Spec.Groups[i].Rules) {
				t.Errorf("group %q rules diverged from %s when interval overridden", g.Name, promAlertsRulePath)
			}
		}
	})

	t.Run("numeric release names stay YAML strings", func(t *testing.T) {
		for _, release := range []string{"123", "1e3"} {
			rendered, err := renderHelmTemplateWithReleaseAndLookupErr(t, release, "prometheusrule.yaml", helmValues(t, map[string]any{
				"prometheusRule": map[string]any{"enabled": true},
			}), nil)
			if err != nil {
				t.Fatalf("render prometheusrule.yaml for release %q failed: %v", release, err)
			}
			rawDoc := testsupport.ParseYAMLMap(t, "prometheusrule.yaml", rendered)
			if got, ok := testsupport.YAMLPath(rawDoc, "metadata", "name").(string); !ok || got != release+"-alerts" {
				t.Errorf("release %q metadata.name = %T(%v), want string(%q)", release, testsupport.YAMLPath(rawDoc, "metadata", "name"), testsupport.YAMLPath(rawDoc, "metadata", "name"), release+"-alerts")
			}
			if got, ok := testsupport.YAMLPath(rawDoc, "metadata", "labels", "app.kubernetes.io/instance").(string); !ok || got != release {
				t.Errorf("release %q instance label = %T(%v), want string(%q)", release, testsupport.YAMLPath(rawDoc, "metadata", "labels", "app.kubernetes.io/instance"), testsupport.YAMLPath(rawDoc, "metadata", "labels", "app.kubernetes.io/instance"), release)
			}
		}
	})

	t.Run("invalid prometheusRule values fail closed", func(t *testing.T) {
		cases := []struct {
			name      string
			overrides map[string]any
			wantSub   string
		}{
			{
				name:      "non-map prometheusRule",
				overrides: map[string]any{"prometheusRule": "true"},
				wantSub:   "prometheusRule must be a mapping",
			},
			{
				name:      "invalid enabled string",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": "yes"}},
				wantSub:   "prometheusRule.enabled",
			},
			{
				name:      "zero interval",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "interval": "0s"}},
				wantSub:   "prometheusRule.interval",
			},
			{
				name:      "malformed interval",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "interval": "5x"}},
				wantSub:   "prometheusRule.interval",
			},
			{
				name:      "non-map labels",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "labels": "release=prom"}},
				wantSub:   "prometheusRule.labels must be a mapping",
			},
			{
				name:      "non-scalar label value",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "labels": map[string]any{"nested": map[string]any{"a": "b"}}}},
				wantSub:   "must be a scalar string",
			},
			{
				name:      "reserved chart label override",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "labels": map[string]any{"app.kubernetes.io/name": "other"}}},
				wantSub:   "reserved chart label",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", helmValues(t, tc.overrides))
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantSub)
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
				}
			})
		}
	})
}

func TestHelmCLIPrometheusRuleValidation(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not found in PATH")
	}
	root := testsupport.RepoRoot(t)
	chartPath := filepath.Join(root, helmChartDir)
	privateKubeconfig := writeKubeconfigWithMode(t, "promrule-kubeconfig", 0o600)
	standalone := decodeStandalonePromAlertRule(t)

	runHelm := func(args ...string) (string, string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		return runHelmCLICommand(ctx, t, helmBin, cleanHelmCLIEnv(os.Environ(), privateKubeconfig), args...)
	}

	t.Run("default render omits PrometheusRule", func(t *testing.T) {
		stdout, stderr, err := runHelm("template", "bq-otel", chartPath)
		if err != nil {
			t.Fatalf("helm template default failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		for _, doc := range parseMultiDocYAML(t, "default helm template", stdout) {
			if doc["kind"] == "PrometheusRule" {
				t.Fatalf("default helm template unexpectedly rendered a PrometheusRule")
			}
		}
	})

	t.Run("enabled render matches standalone alert rules", func(t *testing.T) {
		stdout, stderr, err := runHelm("template", "bq-otel", chartPath,
			"--set", "prometheusRule.enabled=true",
			"--set", "prometheusRule.labels.release=kube-prometheus-stack",
			"--set", "prometheusRule.interval=1m",
		)
		if err != nil {
			t.Fatalf("helm template with prometheusRule.enabled=true failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		var matched []map[string]any
		for _, doc := range parseMultiDocYAML(t, "enabled helm template", stdout) {
			if doc["kind"] == "PrometheusRule" {
				matched = append(matched, doc)
			}
		}
		if len(matched) != 1 {
			t.Fatalf("rendered %d PrometheusRule documents, want 1", len(matched))
		}
		raw, err := yaml.Marshal(matched[0])
		if err != nil {
			t.Fatalf("marshal PrometheusRule doc: %v", err)
		}
		doc := decodeHelmPromAlertRule(t, string(raw))
		if doc.Metadata.Labels["release"] != "kube-prometheus-stack" {
			t.Errorf("release label = %q, want kube-prometheus-stack", doc.Metadata.Labels["release"])
		}
		if len(doc.Spec.Groups) != len(standalone.Spec.Groups) {
			t.Fatalf("got %d groups, want %d", len(doc.Spec.Groups), len(standalone.Spec.Groups))
		}
		for i, g := range doc.Spec.Groups {
			if g.Interval != "1m" {
				t.Errorf("group %q interval = %q, want 1m", g.Name, g.Interval)
			}
			if g.Name != standalone.Spec.Groups[i].Name || !reflect.DeepEqual(g.Rules, standalone.Spec.Groups[i].Rules) {
				t.Errorf("group %q rules diverged from %s", g.Name, promAlertsRulePath)
			}
		}
	})
}
