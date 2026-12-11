// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	troubleshootingDocRelPath = "docs/troubleshooting.md"
	stagedAlphaDocRelPath     = "docs/upstream/contrib-alpha-and-releases.md"
	troubleshootingContribURL = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/troubleshooting.md"
)

var (
	tsMDLinkRE        = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)
	tsMDHeadingRE     = regexp.MustCompile(`^#{1,6}\s+(.+?)\s*$`)
	tsBQMetricRE      = regexp.MustCompile(`\botelcol_exporter_bigquery_[a-z0-9_]+\b`)
	tsExporterMetRE   = regexp.MustCompile(`\botelcol_exporter_[a-z0-9_]+\b`)
	tsCLIFlagRE       = regexp.MustCompile(`^--?([a-z][a-z0-9-]*)(?:=.*)?$`)
	tsUpstreamSubKeys = map[string]bool{
		"sending_queue.enabled":                 true,
		"sending_queue.storage":                 true,
		"sending_queue.num_consumers":           true,
		"sending_queue.queue_size":              true,
		"sending_queue.sizer":                   true,
		"sending_queue.batch":                   true,
		"sending_queue.batch.min_size":          true,
		"sending_queue.batch.max_size":          true,
		"sending_queue.batch.flush_timeout":     true,
		"sending_queue.batch.sizer":             true,
		"retry_on_failure.enabled":              true,
		"retry_on_failure.initial_interval":     true,
		"retry_on_failure.randomization_factor": true,
		"retry_on_failure.multiplier":           true,
		"retry_on_failure.max_interval":         true,
		"retry_on_failure.max_elapsed_time":     true,
	}
	// Verified exporterhelper v0.166.0 queue and send metrics.
	tsAllowedExporterHelperMetrics = map[string]bool{
		"otelcol_exporter_queue_size":                   true,
		"otelcol_exporter_queue_capacity":               true,
		"otelcol_exporter_enqueue_failed_spans":         true,
		"otelcol_exporter_enqueue_failed_log_records":   true,
		"otelcol_exporter_enqueue_failed_metric_points": true,
		"otelcol_exporter_send_failed_spans":            true,
		"otelcol_exporter_send_failed_log_records":      true,
		"otelcol_exporter_send_failed_metric_points":    true,
		"otelcol_exporter_sent_spans":                   true,
		"otelcol_exporter_sent_log_records":             true,
		"otelcol_exporter_sent_metric_points":           true,
	}
)

// tsHeadingAnchors computes GitHub-style heading anchors for a Markdown document,
// skipping fenced code blocks and deduplicating repeated headings with -1, -2.
func tsHeadingAnchors(markdown string) map[string]bool {
	anchors := map[string]bool{}
	counts := map[string]int{}
	fenceLen := 0
	for _, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
			}
			continue
		}
		m := tsMDHeadingRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		base := dashSlug(m[1])
		if base == "" {
			continue
		}
		n := counts[base]
		counts[base] = n + 1
		if n == 0 {
			anchors[base] = true
		} else {
			anchors[fmt.Sprintf("%s-%d", base, n)] = true
		}
	}
	return anchors
}

// tsCodeBlock represents one fenced code block extracted from Markdown.
type tsCodeBlock struct {
	lang string
	line int
	body string
}

func tsExtractCodeBlocks(markdown string) []tsCodeBlock {
	var out []tsCodeBlock
	lines := strings.Split(docsNormalizeEOL(markdown), "\n")
	fenceLen := 0
	lang := ""
	startLine := 0
	var buf strings.Builder
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				lang = strings.ToLower(strings.TrimSpace(trimmed[runLen:]))
				if sp := strings.IndexAny(lang, " \t"); sp >= 0 {
					lang = lang[:sp]
				}
				startLine = i + 2
				buf.Reset()
			}
			continue
		}
		if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
			out = append(out, tsCodeBlock{lang: lang, line: startLine, body: buf.String()})
			fenceLen = 0
			lang = ""
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return out
}

func tsLoadMetadataMetrics(t *testing.T) map[string]bool {
	t.Helper()
	var meta struct {
		Telemetry struct {
			Metrics map[string]any `yaml:"metrics"`
		} `yaml:"telemetry"`
	}
	raw := docsNormalizeEOL(testsupport.ReadRepoText(t, "metadata.yaml"))
	require.NoError(t, yaml.Unmarshal([]byte(raw), &meta))
	out := make(map[string]bool, len(meta.Telemetry.Metrics))
	for k := range meta.Telemetry.Metrics {
		out["otelcol_"+k] = true
	}
	return out
}

func tsLoadCLIFlags(t *testing.T) map[string]map[string]bool {
	t.Helper()
	cliDirs := map[string]string{
		"bq-otel-validate":     "cmd/bq-otel-validate",
		"bq-quarantine-replay": "cmd/bq-quarantine-replay",
		"bq-otel-backfill":     "cmd/bq-otel-backfill",
	}
	out := make(map[string]map[string]bool, len(cliDirs))
	for cmdName, dir := range cliDirs {
		flags := extractFlags(t, dir)
		require.NotEmptyf(t, flags, "no flags extracted from %s/main.go", dir)
		set := make(map[string]bool, len(flags))
		for _, f := range flags {
			set[f] = true
		}
		out[cmdName] = set
	}
	return out
}

func tsLoadInventoryKeySet(t *testing.T) map[string]bool {
	t.Helper()
	inv := configInventorySinceByKey(t)
	require.NotEmpty(t, inv, "docs/config-inventory.md produced no keys")
	out := make(map[string]bool, len(inv)+len(tsUpstreamSubKeys))
	for k := range inv {
		out[k] = true
	}
	for k := range tsUpstreamSubKeys {
		out[k] = true
	}
	return out
}

func troubleshootingLinkProblems(repoRoot, docRel, markdown string) []string {
	var probs []string
	norm := docsNormalizeEOL(markdown)
	anchorCache := map[string]map[string]bool{
		docRel: tsHeadingAnchors(norm),
	}
	fenceLen := 0
	for i, line := range strings.Split(norm, "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
			}
			continue
		}
		for _, m := range tsMDLinkRE.FindAllStringSubmatch(line, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			filePart, anchor, hasAnchor := strings.Cut(target, "#")
			resolved := docRel
			if filePart != "" {
				resolved = path.Join(path.Dir(docRel), filePart)
			}
			diskPath := filepath.Join(repoRoot, filepath.FromSlash(resolved))
			if resolved != docRel {
				info, err := os.Stat(diskPath)
				if err != nil {
					probs = append(probs, fmt.Sprintf("%s:%d: broken link %q (missing %s)", docRel, i+1, target, resolved))
					continue
				}
				if hasAnchor && info.IsDir() {
					probs = append(probs, fmt.Sprintf("%s:%d: link %q has anchor #%s on directory %s", docRel, i+1, target, anchor, resolved))
					continue
				}
			}
			if !hasAnchor {
				continue
			}
			if !strings.HasSuffix(resolved, ".md") {
				probs = append(probs, fmt.Sprintf("%s:%d: link %q has anchor #%s on non-Markdown file %s", docRel, i+1, target, anchor, resolved))
				continue
			}
			anchors, ok := anchorCache[resolved]
			if !ok {
				raw, err := os.ReadFile(diskPath)
				if err != nil {
					probs = append(probs, fmt.Sprintf("%s:%d: reading %s for anchor #%s: %v", docRel, i+1, resolved, anchor, err))
					continue
				}
				anchors = tsHeadingAnchors(string(raw))
				anchorCache[resolved] = anchors
			}
			if !anchors[anchor] {
				probs = append(probs, fmt.Sprintf("%s:%d: link %q points to missing heading anchor #%s in %s", docRel, i+1, target, anchor, resolved))
			}
		}
	}
	return probs
}

func troubleshootingMetricProblems(liveBQMetrics map[string]bool, docName, markdown string) []string {
	var probs []string
	norm := docsNormalizeEOL(markdown)
	seenBQ := map[string]bool{}
	for lineIdx, line := range strings.Split(norm, "\n") {
		for _, metric := range tsBQMetricRE.FindAllString(line, -1) {
			if !liveBQMetrics[metric] {
				probs = append(probs, fmt.Sprintf("%s:%d: unknown bigquery metric %q (not in metadata.yaml)", docName, lineIdx+1, metric))
			} else {
				seenBQ[metric] = true
			}
		}
		for _, metric := range tsExporterMetRE.FindAllString(line, -1) {
			if strings.HasPrefix(metric, "otelcol_exporter_bigquery_") {
				continue
			}
			if !tsAllowedExporterHelperMetrics[metric] {
				probs = append(probs, fmt.Sprintf("%s:%d: unknown exporterhelper metric %q", docName, lineIdx+1, metric))
			}
		}
	}
	if len(seenBQ) < 10 {
		probs = append(probs, fmt.Sprintf("%s: references only %d metadata.yaml metrics, want at least 10", docName, len(seenBQ)))
	}
	return probs
}

func troubleshootingConfigKeyProblems(inventoryKeys, liveStructKeys map[string]bool, docName, markdown string) []string {
	var probs []string
	for _, err := range checkDocumentedConfigKeys(liveStructKeys, docName, markdown) {
		probs = append(probs, err.Error())
	}

	// Build full top-level key set (including scalar keys like timeout) so
	// mistakes such as timeout.timeout are caught fail-closed against
	// docs/config-inventory.md.
	topKeys := map[string]bool{}
	for k := range inventoryKeys {
		top, _, _ := strings.Cut(k, ".")
		topKeys[top] = true
	}

	fenceLen := 0
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
			}
			continue
		}
		for _, span := range inlineCodeSpanPattern.FindAllStringSubmatch(line, -1) {
			content := span[1]
			for _, idx := range dottedKeyTokenPattern.FindAllStringSubmatchIndex(content, -1) {
				tok := content[idx[2]:idx[3]]
				rest := content[idx[3]:]
				if strings.HasPrefix(rest, "/") || strings.HasPrefix(strings.TrimLeft(rest, " \t"), "(") {
					continue
				}
				top, _, _ := strings.Cut(tok, ".")
				if !topKeys[top] {
					continue
				}
				if !isValidDocumentedConfigToken(inventoryKeys, tok) {
					probs = append(probs, fmt.Sprintf("%s:%d: documented config key %q is not in docs/config-inventory.md", docName, lineIdx+1, tok))
				}
			}
		}
	}
	return probs
}

func troubleshootingCLIFlagProblems(cliFlags map[string]map[string]bool, docName, markdown string) []string {
	var probs []string
	seenCmds := map[string]bool{}

	checkCmdLine := func(lineNo int, cmdText string) {
		fields := strings.Fields(cmdText)
		for i := 0; i < len(fields); i++ {
			cmd := fields[i]
			allowed, isCLI := cliFlags[cmd]
			if !isCLI {
				continue
			}
			seenCmds[cmd] = true
			for j := i + 1; j < len(fields); j++ {
				tok := fields[j]
				if tok == "&&" || tok == "||" || tok == "|" || tok == ";" {
					i = j
					break
				}
				if !strings.HasPrefix(tok, "-") || tok == "-" {
					continue
				}
				m := tsCLIFlagRE.FindStringSubmatch(tok)
				if m == nil {
					probs = append(probs, fmt.Sprintf("%s:%d: %s has malformed flag token %q", docName, lineNo, cmd, tok))
					continue
				}
				flagName := m[1]
				if !allowed[flagName] {
					probs = append(probs, fmt.Sprintf("%s:%d: %s uses unknown flag %q", docName, lineNo, cmd, tok))
				}
			}
		}
	}

	// 1. Check shell fenced code blocks (joining backslash line continuations).
	for _, blk := range tsExtractCodeBlocks(markdown) {
		if blk.lang != "bash" && blk.lang != "sh" && blk.lang != "shell" {
			continue
		}
		rawLines := strings.Split(blk.body, "\n")
		var joined strings.Builder
		cmdStartLine := blk.line
		for idx, raw := range rawLines {
			trimmed := strings.TrimSpace(raw)
			if joined.Len() == 0 {
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				cmdStartLine = blk.line + idx
			}
			if strings.HasSuffix(trimmed, `\`) {
				joined.WriteString(strings.TrimSuffix(trimmed, `\`))
				joined.WriteByte(' ')
				continue
			}
			joined.WriteString(trimmed)
			checkCmdLine(cmdStartLine, joined.String())
			joined.Reset()
		}
		if joined.Len() > 0 {
			checkCmdLine(cmdStartLine, joined.String())
		}
	}

	// 2. Check inline code spans outside fenced code blocks.
	fenceLen := 0
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
			}
			continue
		}
		for _, span := range inlineCodeSpanPattern.FindAllStringSubmatch(line, -1) {
			checkCmdLine(lineIdx+1, span[1])
		}
	}

	for _, cmd := range []string{"bq-otel-validate", "bq-quarantine-replay", "bq-otel-backfill"} {
		if !seenCmds[cmd] {
			probs = append(probs, fmt.Sprintf("%s: missing example invocation of %s", docName, cmd))
		}
	}
	return probs
}

func troubleshootingYAMLRecipeProblems(docName, markdown string) []string {
	var probs []string
	recipeCount := 0
	factory := bigqueryexporter.NewFactory()
	for _, blk := range tsExtractCodeBlocks(markdown) {
		if blk.lang != "yaml" && blk.lang != "yml" {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(blk.body), &doc); err != nil {
			probs = append(probs, fmt.Sprintf("%s:%d: invalid YAML block: %v", docName, blk.line, err))
			continue
		}
		exporters, ok := doc["exporters"].(map[string]any)
		if !ok {
			continue
		}
		bqRaw, ok := exporters["bigquery"]
		if !ok {
			continue
		}
		bqMap, ok := bqRaw.(map[string]any)
		if !ok {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters.bigquery must be a YAML mapping", docName, blk.line))
			continue
		}
		recipeCount++
		cfg := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
		cm := confmap.NewFromStringMap(bqMap)
		if err := cm.Unmarshal(cfg); err != nil {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters.bigquery unmarshal failed: %v", docName, blk.line, err))
			continue
		}
		if err := cfg.Validate(); err != nil {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters.bigquery Validate() failed: %v", docName, blk.line, err))
		}
	}
	if recipeCount < 5 {
		probs = append(probs, fmt.Sprintf("%s: found %d exporters.bigquery YAML recipes, want at least 5", docName, recipeCount))
	}
	return probs
}

func troubleshootingCrossLinkProblems(stagedAlphaDoc string) []string {
	blocks := extractStagedContribReadmes(docsNormalizeEOL(stagedAlphaDoc))
	if len(blocks) == 0 {
		return []string{stagedAlphaDocRelPath + ": no staged exporter/bigqueryexporter/README.md block found"}
	}
	var probs []string
	for i, body := range blocks {
		if !strings.Contains(body, troubleshootingContribURL) {
			probs = append(probs, fmt.Sprintf("%s staged README #%d missing link to %s", stagedAlphaDocRelPath, i+1, troubleshootingContribURL))
		}
	}
	return probs
}

func TestTroubleshootingDocsConformance(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	doc := docsNormalizeEOL(testsupport.ReadRepoText(t, troubleshootingDocRelPath))
	stagedAlpha := docsNormalizeEOL(testsupport.ReadRepoText(t, stagedAlphaDocRelPath))

	liveBQMetrics := tsLoadMetadataMetrics(t)
	inventoryKeys := tsLoadInventoryKeySet(t)
	liveStructKeys := exporterKeySet()
	cliFlags := tsLoadCLIFlags(t)

	t.Run("relative_links_and_anchors", func(t *testing.T) {
		for _, p := range troubleshootingLinkProblems(repoRoot, troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("metrics_match_metadata_yaml", func(t *testing.T) {
		for _, p := range troubleshootingMetricProblems(liveBQMetrics, troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("config_keys_match_inventory_and_struct", func(t *testing.T) {
		for _, p := range troubleshootingConfigKeyProblems(inventoryKeys, liveStructKeys, troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("cli_flags_match_sources", func(t *testing.T) {
		for _, p := range troubleshootingCLIFlagProblems(cliFlags, troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("yaml_recipes_validate_with_real_exporter", func(t *testing.T) {
		for _, p := range troubleshootingYAMLRecipeProblems(troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("staged_contrib_readme_cross_links_troubleshooting", func(t *testing.T) {
		for _, p := range troubleshootingCrossLinkProblems(stagedAlpha) {
			t.Error(p)
		}
	})

	t.Run("crlf_normalization_passes", func(t *testing.T) {
		crlfDoc := strings.ReplaceAll(doc, "\n", "\r\n")
		crlfStaged := strings.ReplaceAll(stagedAlpha, "\n", "\r\n")
		require.Empty(t, troubleshootingLinkProblems(repoRoot, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingMetricProblems(liveBQMetrics, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingConfigKeyProblems(inventoryKeys, liveStructKeys, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingCLIFlagProblems(cliFlags, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingYAMLRecipeProblems(troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingCrossLinkProblems(crlfStaged))
	})
}

func TestTroubleshootingDocsConformanceRejectsMutations(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	baseDoc := docsNormalizeEOL(testsupport.ReadRepoText(t, troubleshootingDocRelPath))
	baseStaged := docsNormalizeEOL(testsupport.ReadRepoText(t, stagedAlphaDocRelPath))

	liveBQMetrics := tsLoadMetadataMetrics(t)
	inventoryKeys := tsLoadInventoryKeySet(t)
	liveStructKeys := exporterKeySet()
	cliFlags := tsLoadCLIFlags(t)

	allProblems := func(doc, staged string) []string {
		var probs []string
		probs = append(probs, troubleshootingLinkProblems(repoRoot, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingMetricProblems(liveBQMetrics, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingConfigKeyProblems(inventoryKeys, liveStructKeys, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingCLIFlagProblems(cliFlags, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingYAMLRecipeProblems(troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingCrossLinkProblems(staged)...)
		return probs
	}

	require.Empty(t, allProblems(baseDoc, baseStaged), "clean baseline must have zero problems")

	cases := []struct {
		name     string
		mutate   func(doc, staged string) (string, string)
		wantSubs string
	}{
		{
			name: "broken_relative_file_link",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "(migration.md)", "(does-not-exist.md)", 1), staged
			},
			wantSubs: `broken link "does-not-exist.md"`,
		},
		{
			name: "broken_heading_anchor",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "#known-limitations-and-misuse-warnings", "#no-such-section", 1), staged
			},
			wantSubs: "missing heading anchor #no-such-section",
		},
		{
			name: "bogus_bigquery_metric",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "otelcol_exporter_bigquery_stream_retirements", "otelcol_exporter_bigquery_fake_metric", 1), staged
			},
			wantSubs: `unknown bigquery metric "otelcol_exporter_bigquery_fake_metric"`,
		},
		{
			name: "bogus_exporterhelper_queue_age_metric",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "otelcol_exporter_queue_size", "otelcol_exporter_queue_oldest_age_seconds", 1), staged
			},
			wantSubs: `unknown exporterhelper metric "otelcol_exporter_queue_oldest_age_seconds"`,
		},
		{
			name: "bogus_nested_config_key_limits_max_row_bytes",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "`write.max_row_bytes`", "`limits.max_row_bytes`", 1), staged
			},
			wantSubs: `documented config key "limits.max_row_bytes"`,
		},
		{
			name: "bogus_scalar_subkey_timeout_timeout",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "`timeout`", "`timeout.timeout`", 1), staged
			},
			wantSubs: `documented config key "timeout.timeout" is not in docs/config-inventory.md`,
		},
		{
			name: "bogus_validate_cli_flag",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "-probe-timeout=15s", "-nonexistent-probe=15s", 1), staged
			},
			wantSubs: `bq-otel-validate uses unknown flag "-nonexistent-probe=15s"`,
		},
		{
			name: "bogus_quarantine_replay_cli_flag",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "-rate-limit=200", "-max-rps=200", 1), staged
			},
			wantSubs: `bq-quarantine-replay uses unknown flag "-max-rps=200"`,
		},
		{
			name: "bogus_backfill_cli_flag",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "-stream-pool-size=4", "-parallel-streams=4", 1), staged
			},
			wantSubs: `bq-otel-backfill uses unknown flag "-parallel-streams=4"`,
		},
		{
			name: "yaml_recipe_unknown_key_rejected_by_confmap",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "      compression: gzip", "      compression: gzip\n      nonexistent_knob: true", 1), staged
			},
			wantSubs: "exporters.bigquery unmarshal failed",
		},
		{
			name: "yaml_recipe_invalid_non_loopback_insecure_rejected_by_validate",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "      url: 127.0.0.1:14433", "      url: bigquerystorage.googleapis.com:443", 1), staged
			},
			wantSubs: "exporters.bigquery Validate() failed",
		},
		{
			name: "staged_contrib_readme_missing_troubleshooting_link",
			mutate: func(doc, staged string) (string, string) {
				return doc, strings.ReplaceAll(staged, troubleshootingContribURL, "https://example.invalid/removed")
			},
			wantSubs: "missing link to " + troubleshootingContribURL,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutDoc, mutStaged := tc.mutate(baseDoc, baseStaged)
			require.Truef(t, mutDoc != baseDoc || mutStaged != baseStaged, "mutation %s did not change input", tc.name)
			probs := allProblems(mutDoc, mutStaged)
			if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, probs)
			}
		})
	}
}
