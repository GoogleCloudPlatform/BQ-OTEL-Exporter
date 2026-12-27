// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	readmeDocRelPath          = "README.md"
	troubleshootingDocRelPath = "docs/troubleshooting.md"
	stagedAlphaDocRelPath     = "docs/upstream/contrib-alpha-and-releases.md"
	troubleshootingContribURL = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/troubleshooting.md"
)

var (
	tsMDLinkRE        = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)
	tsMDHeadingRE     = regexp.MustCompile(`^#{1,6}\s+(.+?)\s*$`)
	tsBQMetricRE      = regexp.MustCompile(`\botelcol_exporter_bigquery_[a-z0-9_]+\b`)
	tsExporterMetRE   = regexp.MustCompile(`\botelcol_exporter_[a-z0-9_]+\b`)
	tsCLIFlagNameRE   = regexp.MustCompile(`^--?([a-z][a-z0-9-]*)$`)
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
	// Verified exporterhelper v0.167.0 queue and send metrics.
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
	lang   string
	line   int
	indent string
	body   string
}

func tsExtractCodeBlocks(markdown string) ([]tsCodeBlock, int) {
	var out []tsCodeBlock
	lines := strings.Split(docsNormalizeEOL(markdown), "\n")
	fenceLen := 0
	lang := ""
	indent := ""
	openLine := 0
	startLine := 0
	var buf strings.Builder
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				indent = line[:len(line)-len(strings.TrimLeft(line, " \t"))]
				lang = strings.ToLower(strings.TrimSpace(trimmed[runLen:]))
				if sp := strings.IndexAny(lang, " \t"); sp >= 0 {
					lang = lang[:sp]
				}
				openLine = i + 1
				startLine = i + 2
				buf.Reset()
			}
			continue
		}
		if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
			out = append(out, tsCodeBlock{lang: lang, line: startLine, indent: indent, body: buf.String()})
			fenceLen = 0
			lang = ""
			indent = ""
			openLine = 0
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	if fenceLen != 0 {
		return out, openLine
	}
	return out, 0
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

// tsCLIFlagSpec holds the valid flag names and boolean flag names extracted
// from a CLI's main.go (and internal/cliauth when imported).
type tsCLIFlagSpec struct {
	allowed map[string]bool
	bools   map[string]bool
}

func tsExtractBoolFlagsFromFile(t *testing.T, src string) (map[string]bool, bool) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, src, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", src, err)
	}
	importsCliauth := false
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth" {
			importsCliauth = true
			break
		}
	}
	bools := map[string]bool{}
	usesCliauth := false
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if importsCliauth && sel.Sel.Name == "RegisterFlags" {
			usesCliauth = true
			return true
		}
		var nameIdx int
		switch sel.Sel.Name {
		case "Bool":
			nameIdx = 0
		case "BoolVar":
			nameIdx = 1
		default:
			return true
		}
		if len(call.Args) <= nameIdx {
			return true
		}
		lit, ok := call.Args[nameIdx].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if name, err := strconv.Unquote(lit.Value); err == nil && name != "" {
			bools[name] = true
		}
		return true
	})
	return bools, usesCliauth
}

func tsLoadCLIFlags(t *testing.T) map[string]tsCLIFlagSpec {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)
	cliDirs := map[string]string{
		"bq-otel-validate":     "cmd/bq-otel-validate",
		"bq-quarantine-replay": "cmd/bq-quarantine-replay",
		"bq-otel-backfill":     "cmd/bq-otel-backfill",
	}
	out := make(map[string]tsCLIFlagSpec, len(cliDirs))
	for cmdName, dir := range cliDirs {
		flags := extractFlags(t, dir)
		require.NotEmptyf(t, flags, "no flags extracted from %s/main.go", dir)
		set := make(map[string]bool, len(flags))
		for _, f := range flags {
			set[f] = true
		}
		src := filepath.Join(repoRoot, filepath.FromSlash(dir), "main.go")
		bools, usesCliauth := tsExtractBoolFlagsFromFile(t, src)
		if usesCliauth {
			sharedSrc := filepath.Join(repoRoot, "internal", "cliauth", "cliauth.go")
			sharedBools, _ := tsExtractBoolFlagsFromFile(t, sharedSrc)
			maps.Copy(bools, sharedBools)
		}
		out[cmdName] = tsCLIFlagSpec{allowed: set, bools: bools}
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
	openLine := 0
	for i, line := range strings.Split(norm, "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				openLine = i + 1
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
				openLine = 0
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
	if fenceLen != 0 {
		probs = append(probs, fmt.Sprintf("%s:%d: unclosed fenced code block", docRel, openLine))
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
	openLine := 0
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				openLine = lineIdx + 1
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
				openLine = 0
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
	if fenceLen != 0 {
		probs = append(probs, fmt.Sprintf("%s:%d: unclosed fenced code block", docName, openLine))
	}
	return probs
}

// tsCLIFlagMode describes how a CLI decides whether a flag participates in a
// mutual-exclusion check in main.go.
type tsCLIFlagMode int

const (
	// tsFlagPresence treats a flag as active whenever it appears on the command
	// line (flag.FlagSet.Visit / set[name]), regardless of value.
	tsFlagPresence tsCLIFlagMode = iota
	// tsFlagNonEmpty treats a string flag as active only when its final value
	// is non-empty (*flag != "").
	tsFlagNonEmpty
	// tsFlagBoolTrue treats a boolean flag as active only when its final value
	// evaluates to true (*flag).
	tsFlagBoolTrue
)

// tsCLIConflictingFlags lists flag pairs that a CLI rejects with exit status 2
// when one invocation sets both (see the flag validation in
// cmd/bq-quarantine-replay/main.go), so a documented invocation must choose
// one of each pair.
var tsCLIConflictingFlags = map[string][][2]string{
	"bq-quarantine-replay": {
		{"input", "bq-project"},
		{"input", "bq-dataset"},
		{"input", "bq-table"},
		{"input", "bq-location"},
		{"output", "otlp-endpoint"},
		{"dry-run", "otlp-endpoint"},
		{"dry-run", "checkpoint-file"},
	},
}

// tsCLIConflictFlagModes records the exact activation semantics from
// cmd/bq-quarantine-replay/main.go for every flag listed in
// tsCLIConflictingFlags.
var tsCLIConflictFlagModes = map[string]map[string]tsCLIFlagMode{
	"bq-quarantine-replay": {
		"input":           tsFlagPresence,
		"output":          tsFlagPresence,
		"bq-table":        tsFlagPresence,
		"bq-location":     tsFlagPresence,
		"bq-project":      tsFlagNonEmpty,
		"bq-dataset":      tsFlagNonEmpty,
		"otlp-endpoint":   tsFlagNonEmpty,
		"checkpoint-file": tsFlagNonEmpty,
		"dry-run":         tsFlagBoolTrue,
	},
}

// tsGoRunValueFlags lists `go run` build flags that take a separate argument
// token when written without `=`.
var tsGoRunValueFlags = map[string]bool{
	"C":             true,
	"asmflags":      true,
	"buildmode":     true,
	"compiler":      true,
	"covermode":     true,
	"coverpkg":      true,
	"exec":          true,
	"gccgoflags":    true,
	"gcflags":       true,
	"installsuffix": true,
	"ldflags":       true,
	"mod":           true,
	"modfile":       true,
	"overlay":       true,
	"p":             true,
	"pgo":           true,
	"pkgdir":        true,
	"tags":          true,
	"toolexec":      true,
}

type tsShellTok struct {
	text   string
	quoted bool
}

func tsIsShellSep(tok tsShellTok) bool {
	if tok.quoted {
		return false
	}
	return tok.text == "&&" || tok.text == "||" || tok.text == "|" ||
		tok.text == ";" || tok.text == ";;" || tok.text == "&" || tok.text == ")" ||
		tok.text == "\n"
}

var (
	tsShellRedirOpOnlyRE = regexp.MustCompile(`^(?:[0-9]*(?:<<<|<<-|<<|>>|>\|?|<>|<|<&|>&)|&>>?|&>)$`)
	tsShellRedirInlineRE = regexp.MustCompile(`^[0-9]*(?:>&(?:[0-9]+|-)|<&(?:[0-9]+|-))$`)
)

// tsShellRedirOp reports whether tok is an unquoted shell redirection token
// and, if so, whether it consumes the following token as its target. Process
// substitutions (`<(...)` / `>(...)`) and Markdown placeholders (`<project>`)
// are word tokens, not redirections.
func tsShellRedirOp(tok tsShellTok) (isRedir, consumesNext bool) {
	if tok.quoted {
		return false, false
	}
	if strings.HasPrefix(tok.text, "<(") || strings.HasPrefix(tok.text, ">(") {
		return false, false
	}
	if tsShellRedirOpOnlyRE.MatchString(tok.text) {
		return true, true
	}
	if tsShellRedirInlineRE.MatchString(tok.text) {
		return true, false
	}
	return false, false
}

func tsHasFileExt(s string) bool {
	for _, ext := range []string{".jsonl", ".json", ".txt", ".log", ".gz", ".csv", ".yaml", ".yml"} {
		if strings.HasSuffix(s, ext) {
			return true
		}
	}
	return false
}

// tsPlaceholderEnd checks whether s[i:] starts with an angle-bracket
// placeholder `<name>` ending at a placeholder boundary so `<host>:4318`,
// `<file>.json`, `-input=<path/to/file>`, `-input=</path/to/file>`,
// `-since=<2026-01-01T00:00:00+00:00>`, and `<path/to/bin>/cmd` stay intact
// while adjacent redirects like `<rows.jsonl>replayed.jsonl`,
// `<rows.jsonl>/dev/null`, and `</tmp/in.jsonl>/tmp/out.jsonl` split into
// redirect operators. Leading-slash placeholders, `+` characters, and `/tmp/`
// or `/var/` suffixes after non-filename placeholders are allowed when
// afterPrefix or inFlagValue is true.
func tsPlaceholderEnd(s string, i int, afterPrefix, inFlagValue bool) (int, bool) {
	if i+1 >= len(s) || s[i] != '<' {
		return 0, false
	}
	if s[i+1] == '/' && !afterPrefix && !inFlagValue {
		return 0, false
	}
	j := i + 1
	for j < len(s) {
		b := s[j]
		var isIdent bool
		if afterPrefix || inFlagValue {
			isIdent = !strings.ContainsRune(" \t\r\n'\"`;|&()<>", rune(b))
		} else {
			isIdent = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
				(b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-' ||
				b == '/' || b == ':' || b == '@'
		}
		if !isIdent {
			break
		}
		j++
	}
	if j == i+1 || j >= len(s) || s[j] != '>' {
		return 0, false
	}
	inner := s[i+1 : j]
	tail := s[j+1:]
	if tail == "" {
		return j, true
	}
	switch tail[0] {
	case ' ', '\t', '\n', ';', '|', '&', ')', ':', '.', '-', '_', ',', '@':
		return j, true
	case '=':
		if afterPrefix || inFlagValue {
			return j, true
		}
		return 0, false
	case '/':
		if strings.HasPrefix(tail, "/dev/") || tsHasFileExt(inner) ||
			strings.HasPrefix(inner, "/dev/") || strings.HasPrefix(inner, "/tmp/") ||
			strings.HasPrefix(inner, "/var/") {
			return 0, false
		}
		if afterPrefix || inFlagValue {
			return j, true
		}
		if strings.HasPrefix(tail, "/tmp/") || strings.HasPrefix(tail, "/var/") {
			return 0, false
		}
		return j, true
	default:
		return 0, false
	}
}

// tsStripUnquotedShellComment removes unquoted `# ...` shell comment tails up
// to the end of each line (`\n`) starting at a word boundary while preserving
// `#` inside quotes, ANSI-C `$'`, parameter expansions, command/process
// substitutions, escaped `\#`, and mid-word `#` (such as URL fragments).
func tsStripUnquotedShellComment(s string) string {
	var cache *bashLineIndex
	var out strings.Builder
	last := 0
	inSingle := false
	inDouble := false
	escaped := false
	atWordStart := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`') {
					escaped = true
				}
			case '"':
				inDouble = false
			case '`':
				i = scanBashBacktick(s, i, true, nil)
			case '$':
				if i+1 < len(s) {
					switch s[i+1] {
					case '{':
						opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: &cache}
						if endIdx, closed := scanBashParamExpansionWithOpts(s, i, true, opts, nil, nil); closed {
							i = endIdx
						} else if subIdx := tsFindUnclosedCmdSubstInParam(s, i, true, &cache); subIdx >= 0 {
							inDouble = false
							atWordStart = true
							i = subIdx + 1
						} else {
							i = endIdx
						}
					case '(':
						if i+2 < len(s) && s[i+2] == '(' {
							if endIdx, _, arithClosed, ok := scanBashDoubleParenWithCache(s, &cache, i+1, false, true, nil); ok && arithClosed {
								i = endIdx
								continue
							}
						}
						if endIdx, _, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
							i = endIdx
						} else {
							inDouble = false
							atWordStart = true
							i++
						}
					}
				}
			}
			continue
		}
		switch c {
		case '#':
			if atWordStart {
				out.WriteString(s[last:i])
				nl := strings.IndexByte(s[i:], '\n')
				if nl < 0 {
					return out.String()
				}
				last = i + nl
				i = last - 1
				continue
			}
			atWordStart = false
		case ' ', '\t', '\n', ';', '|', '&', '(', ')':
			atWordStart = true
		case '\\':
			escaped = true
			atWordStart = false
		case '\'':
			inSingle = true
			atWordStart = false
		case '"':
			inDouble = true
			atWordStart = false
		case '`':
			i = scanBashBacktick(s, i, false, nil)
			atWordStart = false
		case '$':
			atWordStart = false
			if i+1 < len(s) {
				switch s[i+1] {
				case '\'':
					if _, nextIdx, ok := parseBashAnsiCDelim(s, i+2); ok {
						i = nextIdx - 1
					}
				case '"':
					inDouble = true
					i++
				case '{':
					opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: &cache}
					i, _ = scanBashParamExpansionWithOpts(s, i, false, opts, nil, nil)
				case '(':
					if endIdx, _, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
						i = endIdx
					}
				}
			}
		case '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				if endIdx, _, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
					i = endIdx
				}
			}
			atWordStart = false
		default:
			atWordStart = false
		}
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// tsShellTokens splits a logical shell command line into words (with quote
// state), unquoted redirect operators, and unquoted shell separators (&&, ||,
// |, ;, ;;, &, )), stripping unquoted `#` comments and keeping empty quotes.
func tsShellTokens(cmdText string) []tsShellTok {
	return tsShellTokensWithCLIFlags(cmdText, nil)
}

// tsShellTokensWithCLIFlags tokenizes cmdText like tsShellTokens while also
// recognizing space-separated flag-value placeholders (such as
// `-input </path/to/file>` or `-checkpoint-file <dir>/tmp/ckpt.json`) for
// known non-boolean CLI flags in cliFlags.
func tsShellTokensWithCLIFlags(cmdText string, cliFlags map[string]tsCLIFlagSpec) []tsShellTok {
	s := tsStripUnquotedShellComment(cmdText)
	var (
		tokens     []tsShellTok
		segStart   int
		cache      *bashLineIndex
		buf        strings.Builder
		inWord     bool
		wordQuoted bool
		inSingle   bool
		inDouble   bool
		escaped    bool
		parenDepth int
	)
	flush := func() {
		if inWord {
			tokens = append(tokens, tsShellTok{text: buf.String(), quoted: wordQuoted})
			buf.Reset()
			inWord = false
			wordQuoted = false
		}
	}
	emitSep := func(sep string) {
		flush()
		tokens = append(tokens, tsShellTok{text: sep})
		segStart = len(tokens)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			if c != '\n' {
				buf.WriteByte(c)
				inWord = true
			}
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				buf.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`') {
					escaped = true
				} else {
					buf.WriteByte(c)
				}
			case '"':
				inDouble = false
			case '`':
				endIdx := scanBashBacktick(s, i, true, nil)
				buf.WriteString(s[i : endIdx+1])
				i = endIdx
			case '$':
				if i+1 < len(s) {
					switch s[i+1] {
					case '{':
						opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: &cache}
						endIdx, _ := scanBashParamExpansionWithOpts(s, i, true, opts, nil, nil)
						buf.WriteString(s[i : endIdx+1])
						i = endIdx
						continue
					case '(':
						if endIdx, _, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
							buf.WriteString(s[i : endIdx+1])
							i = endIdx
							continue
						}
						buf.WriteString(s[i:])
						i = len(s) - 1
						continue
					}
				}
				buf.WriteByte(c)
			default:
				buf.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t':
			flush()
		case '\n':
			emitSep("\n")
		case ';':
			if i+1 < len(s) && s[i+1] == ';' {
				emitSep(";;")
				i++
			} else {
				emitSep(";")
			}
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				emitSep("||")
				i++
			} else {
				emitSep("|")
			}
		case '&':
			switch {
			case i+1 < len(s) && s[i+1] == '&':
				emitSep("&&")
				i++
			case i+1 < len(s) && s[i+1] == '>':
				flush()
				if i+2 < len(s) && s[i+2] == '>' {
					tokens = append(tokens, tsShellTok{text: "&>>"})
					i += 2
				} else {
					tokens = append(tokens, tsShellTok{text: "&>"})
					i++
				}
			default:
				emitSep("&")
			}
		case '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				if endIdx, _, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
					buf.WriteString(s[i : endIdx+1])
					inWord = true
					i = endIdx
					continue
				}
			}
			if c == '<' && (!inWord || wordQuoted || !isAllASCIIDigits(buf.String())) {
				afterPrefix := false
				if inWord && buf.Len() > 0 {
					last := buf.String()[buf.Len()-1]
					afterPrefix = strings.ContainsRune("=:/@,[", rune(last))
				}
				inFlagValue := !inWord && tsInFlagValuePos(tokens[segStart:], cliFlags)
				if endIdx, ok := tsPlaceholderEnd(s, i, afterPrefix, inFlagValue); ok {
					buf.WriteString(s[i : endIdx+1])
					inWord = true
					i = endIdx
					continue
				}
			}
			if !inWord || wordQuoted || !isAllASCIIDigits(buf.String()) {
				flush()
			}
			op := matchBashRedirOp(s[i:])
			if op == "" {
				op = s[i : i+1]
			}
			buf.WriteString(op)
			inWord = true
			i += len(op) - 1
			if op == "<&" || op == ">&" {
				// Attach inline fd targets (2>&1, 2>&-)
				// when followed by a boundary so
				// adjacent redirects split cleanly.
				k := i + 1
				if k < len(s) && s[k] == '-' {
					k++
				} else {
					for k < len(s) && s[k] >= '0' && s[k] <= '9' {
						k++
					}
				}
				if k > i+1 && (k == len(s) || strings.ContainsRune(" \t\n;|&)<>", rune(s[k]))) {
					buf.WriteString(s[i+1 : k])
					i = k - 1
				}
			}
			flush()
		case '(':
			if !inWord {
				tokens = append(tokens, tsShellTok{text: "("})
			} else {
				parenDepth++
				buf.WriteByte(c)
			}
		case ')':
			if parenDepth > 0 {
				parenDepth--
				buf.WriteByte(c)
			} else {
				emitSep(")")
			}
		case '\\':
			escaped = true
			inWord = true
			wordQuoted = true
		case '\'':
			inSingle = true
			inWord = true
			wordQuoted = true
		case '"':
			inDouble = true
			inWord = true
			wordQuoted = true
		case '`':
			inWord = true
			wordQuoted = true
			endIdx := scanBashBacktick(s, i, false, nil)
			buf.WriteString(s[i : endIdx+1])
			i = endIdx
		case '$':
			inWord = true
			if i+1 < len(s) {
				switch s[i+1] {
				case '\'':
					if unescaped, nextIdx, ok := parseBashAnsiCDelim(s, i+2); ok {
						buf.WriteString(unescaped)
						wordQuoted = true
						i = nextIdx - 1
						continue
					}
				case '"':
					inDouble = true
					wordQuoted = true
					i++
					continue
				case '{':
					opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: &cache}
					endIdx, _ := scanBashParamExpansionWithOpts(s, i, false, opts, nil, nil)
					buf.WriteString(s[i : endIdx+1])
					i = endIdx
					continue
				case '(':
					if endIdx, _, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
						buf.WriteString(s[i : endIdx+1])
						i = endIdx
						continue
					}
					buf.WriteString(s[i:])
					i = len(s) - 1
					continue
				}
			}
			buf.WriteByte(c)
		default:
			buf.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return tokens
}

// tsExtractShellSubstBodies returns inner command bodies from unescaped
// `$(...)`, backtick, and `<(...)` / `>(...)` substitutions in s, skipping
// single-quoted literals and arithmetic `$((...))` expressions while still
// scanning inside `$((...))` for nested substitutions.
func tsExtractShellSubstBodies(s string) []string {
	var out []string
	var cache *bashLineIndex
	inSingle := false
	inDouble := false
	scanDollar := func(idx int) int {
		if idx+1 >= len(s) {
			return idx
		}
		switch s[idx+1] {
		case '\'':
			if !inDouble {
				if _, nextIdx, ok := parseBashAnsiCDelim(s, idx+2); ok {
					return nextIdx - 1
				}
			}
		case '"':
			if !inDouble {
				inDouble = true
				return idx + 1
			}
		case '{':
			endIdx, closed, substs := tsScanParamExpansion(s, idx, inDouble, &cache)
			out = append(out, substs...)
			if !closed {
				if subIdx := tsFindUnclosedCmdSubstInParam(s, idx, inDouble, &cache); subIdx >= 0 {
					if rest := s[subIdx+2:]; strings.TrimSpace(rest) != "" {
						out = append(out, rest)
					}
				}
			}
			return endIdx
		case '(':
			if idx+2 < len(s) && s[idx+2] == '(' {
				endIdx, innerArith, arithClosed, ok := scanBashDoubleParenWithCache(s, &cache, idx+1, false, true, nil)
				if ok && arithClosed {
					out = append(out, tsExtractShellSubstBodies(innerArith)...)
					return endIdx
				}
			}
			if endIdx, inner, ok := scanBashCmdSubstWithCache(s, &cache, idx, true, nil); ok {
				out = append(out, inner)
				return endIdx
			}
			if rest := s[idx+2:]; strings.TrimSpace(rest) != "" {
				out = append(out, rest)
			}
			return len(s) - 1
		}
		return idx
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(s) {
					i++
				}
			case '"':
				inDouble = false
			case '`':
				i = scanBashBacktick(s, i, true, func(inner string) {
					out = append(out, inner)
				})
			case '$':
				i = scanDollar(i)
			}
			continue
		}
		switch c {
		case '\\':
			if i+1 < len(s) {
				i++
			}
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			i = scanBashBacktick(s, i, false, func(inner string) {
				out = append(out, inner)
			})
		case '$':
			i = scanDollar(i)
		case '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				if endIdx, inner, ok := scanBashCmdSubstWithCache(s, &cache, i, true, nil); ok {
					out = append(out, inner)
					i = endIdx
				}
			}
		}
	}
	return out
}

// tsMatchGoRunCLI normalizes `go [-C dir] run [-C dir] [build-flags...]`
// `./cmd/<known CLI>` (and equivalent `.go` file or module-path forms) to the
// known CLI name and returns the index of the first CLI flag/argument token.
// Per Go CLI rules, `-C` / `--C` may appear at most once and only right after
// `go` or right after `run`.
func tsMatchGoRunCLI(fields []tsShellTok, start int, cliFlags map[string]tsCLIFlagSpec) (cmd string, argStart int, ok bool) {
	if start+2 >= len(fields) || fields[start].text != "go" {
		return "", 0, false
	}
	chdir := ""
	hasChdir := false
	subIdx := start + 1
	if subIdx < len(fields) && !tsIsShellSep(fields[subIdx]) {
		tok := fields[subIdx].text
		switch {
		case (tok == "-C" || tok == "--C") && subIdx+1 < len(fields) && !tsIsShellSep(fields[subIdx+1]):
			chdir = fields[subIdx+1].text
			hasChdir = true
			subIdx += 2
		case strings.HasPrefix(tok, "-C="):
			chdir = strings.TrimPrefix(tok, "-C=")
			hasChdir = true
			subIdx++
		case strings.HasPrefix(tok, "--C="):
			chdir = strings.TrimPrefix(tok, "--C=")
			hasChdir = true
			subIdx++
		}
	}
	if subIdx+1 >= len(fields) || fields[subIdx].text != "run" {
		return "", 0, false
	}
	k := subIdx + 1
	for k < len(fields) {
		if tsIsShellSep(fields[k]) {
			return "", 0, false
		}
		tok := fields[k].text
		if tok == "--" {
			k++
			break
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			flagPart, valPart, hasEq := strings.Cut(tok, "=")
			if strings.HasPrefix(flagPart, "---") || flagPart == "-" || flagPart == "--" {
				return "", 0, false
			}
			flagKey := flagPart
			if strings.HasPrefix(flagKey, "--") {
				flagKey = flagKey[1:]
			}
			flagName := strings.TrimPrefix(flagKey, "-")
			if flagName == "n" {
				if !hasEq {
					return "", 0, false
				}
				if b, err := strconv.ParseBool(valPart); err != nil || b {
					return "", 0, false
				}
				k++
				continue
			}
			if flagName == "C" {
				if k != subIdx+1 || hasChdir {
					return "", 0, false
				}
				switch {
				case hasEq:
					chdir = valPart
					hasChdir = true
				case k+1 < len(fields) && !tsIsShellSep(fields[k+1]):
					k++
					chdir = fields[k].text
					hasChdir = true
				default:
					return "", 0, false
				}
			} else if !hasEq && tsGoRunValueFlags[flagName] {
				if k+1 < len(fields) && !tsIsShellSep(fields[k+1]) {
					k++
				} else {
					return "", 0, false
				}
			}
			k++
			continue
		}
		break
	}
	if k >= len(fields) || tsIsShellSep(fields[k]) {
		return "", 0, false
	}
	pkg := fields[k].text
	const modCmdPrefix = "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/"
	modPkg := pkg
	if slash := strings.LastIndexByte(modPkg, '/'); slash >= 0 {
		if at := strings.IndexByte(modPkg[slash+1:], '@'); at >= 0 {
			modPkg = modPkg[:slash+1+at]
		}
	}
	modPkg = strings.TrimRight(modPkg, "/")
	if name, matched := strings.CutPrefix(modPkg, modCmdPrefix); matched && !strings.Contains(name, "/") {
		if _, isCLI := cliFlags[name]; isCLI {
			return name, k + 1, true
		}
		return "", 0, false
	}
	if strings.Contains(pkg, "@") {
		return "", 0, false
	}

	isGoFile := strings.HasSuffix(pkg, ".go")
	if !isGoFile && pkg != "." && pkg != ".." && !strings.HasPrefix(pkg, "./") && !strings.HasPrefix(pkg, "../") {
		return "", 0, false
	}
	if filepath.IsAbs(pkg) || (chdir != "" && filepath.IsAbs(chdir)) {
		return "", 0, false
	}
	baseDir := chdir
	if baseDir == "" {
		baseDir = "."
	}
	target := filepath.ToSlash(pkg)
	if isGoFile {
		target = path.Dir(target)
	}
	resolved := path.Clean(path.Join(filepath.ToSlash(baseDir), target))
	name, matched := strings.CutPrefix(resolved, "cmd/")
	if !matched || strings.Contains(name, "/") {
		return "", 0, false
	}
	if _, isCLI := cliFlags[name]; !isCLI {
		return "", 0, false
	}
	next := k + 1
	if isGoFile {
		for next < len(fields) && !tsIsShellSep(fields[next]) && strings.HasSuffix(fields[next].text, ".go") {
			next++
		}
	}
	return name, next, true
}

var tsTimeoutDurationRE = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)[smhd]?$`)

// tsAdvanceToCommandToken advances past leading shell control keywords/prefixes
// (`if`, `then`, `elif`, `else`, `while`, `until`, `do`, `!`, `{`, `(`),
// leading shell redirections (`< rows.jsonl`, `2>/dev/null`), environment
// assignments (`VAR=val`), and standard single-command wrappers (`command`,
// `env`, `exec`, `time`, `nohup [--]`, `timeout [--] <dur>`, and flagless
// `sudo`/`nice`) to the executable token of a single shell command segment.
// Flagged `sudo`/`nice`/`timeout` invocations are intentionally not unwrapped
// so their own option operands are never misread as exporter CLI arguments.
func tsAdvanceToCommandToken(seg []tsShellTok) (int, bool) {
	idx := 0
	for idx < len(seg) {
		w := seg[idx]
		if isRedir, consumesNext := tsShellRedirOp(w); isRedir {
			idx++
			if consumesNext {
				idx++
			}
			continue
		}
		if strings.Contains(w.text, "=") && !strings.HasPrefix(w.text, "-") {
			idx++
			continue
		}
		if !w.quoted {
			switch w.text {
			case "then", "else", "do", "if", "elif", "while", "until", "!", "{", "(":
				idx++
				continue
			}
		}
		switch w.text {
		case "nohup", "sudo", "nice":
			idx++
			if idx < len(seg) && seg[idx].text == "--" {
				idx++
			} else if idx < len(seg) && strings.HasPrefix(seg[idx].text, "-") {
				return 0, false
			}
			continue
		case "timeout":
			idx++
			if idx < len(seg) && seg[idx].text == "--" {
				idx++
			}
			if idx >= len(seg) || !tsTimeoutDurationRE.MatchString(seg[idx].text) {
				return 0, false
			}
			idx++
			continue
		case "command":
			idx++
			for idx < len(seg) {
				tok := seg[idx].text
				if tok == "--" {
					idx++
					break
				}
				if !strings.HasPrefix(tok, "-") || tok == "-" {
					break
				}
				// `command -v` and `command -V` query paths without executing.
				if strings.ContainsAny(tok[1:], "vV") {
					return 0, false
				}
				idx++
			}
			continue
		case "env":
			idx++
			for idx < len(seg) {
				tok := seg[idx].text
				if tok == "--" {
					idx++
					break
				}
				if tok == "-" {
					idx++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					if tok == "-S" || tok == "--split-string" || strings.HasPrefix(tok, "--split-string=") {
						return 0, false
					}
					switch tok {
					case "-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0":
						if idx+1 >= len(seg) {
							return 0, false
						}
						idx += 2
						continue
					}
					idx++
					continue
				}
				if strings.Contains(tok, "=") {
					idx++
					continue
				}
				break
			}
			continue
		case "exec":
			idx++
			for idx < len(seg) {
				tok := seg[idx].text
				if tok == "--" {
					idx++
					break
				}
				if tok == "-a" && idx+1 < len(seg) {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					idx++
					continue
				}
				break
			}
			continue
		case "time":
			idx++
			for idx < len(seg) {
				tok := seg[idx].text
				if tok == "--" {
					idx++
					break
				}
				if (tok == "-f" || tok == "-o") && idx+1 < len(seg) {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					idx++
					continue
				}
				break
			}
			continue
		}
		break
	}
	if idx >= len(seg) {
		return 0, false
	}
	return idx, true
}

func tsCLIFlagActive(cmd, flagName string, seen map[string]bool, lastVal map[string]string) bool {
	if !seen[flagName] {
		return false
	}
	mode, ok := tsCLIConflictFlagModes[cmd][flagName]
	if !ok {
		return true
	}
	switch mode {
	case tsFlagPresence:
		return true
	case tsFlagNonEmpty:
		return lastVal[flagName] != ""
	case tsFlagBoolTrue:
		b, err := strconv.ParseBool(lastVal[flagName])
		return err == nil && b
	default:
		return true
	}
}

// tsMatchCLICommand resolves a tokenized shell segment to one of the known
// exporter CLIs (either directly or via `go run`), returning its flag spec
// and the index of its first argument token.
func tsMatchCLICommand(seg []tsShellTok, cliFlags map[string]tsCLIFlagSpec) (cmd string, spec tsCLIFlagSpec, argStart int, ok bool) {
	idx, ok := tsAdvanceToCommandToken(seg)
	if !ok {
		return "", tsCLIFlagSpec{}, 0, false
	}
	if matchedCmd, nextIdx, matched := tsMatchGoRunCLI(seg, idx, cliFlags); matched {
		return matchedCmd, cliFlags[matchedCmd], nextIdx, true
	}
	base := seg[idx].text
	if slash := strings.LastIndexByte(base, '/'); slash >= 0 {
		base = base[slash+1:]
	}
	if s, known := cliFlags[base]; known && seg[idx].text != "cmd/"+base && !strings.HasSuffix(seg[idx].text, "/cmd/"+base) {
		return base, s, idx + 1, true
	}
	return "", tsCLIFlagSpec{}, 0, false
}

// tsInFlagValuePos reports whether the next token in seg immediately follows a
// known non-boolean CLI flag without `=` and thus occupies flag-value position.
func tsInFlagValuePos(seg []tsShellTok, cliFlags map[string]tsCLIFlagSpec) bool {
	if len(cliFlags) == 0 || len(seg) == 0 {
		return false
	}
	_, spec, argStart, ok := tsMatchCLICommand(seg, cliFlags)
	if !ok || argStart > len(seg) {
		return false
	}
	for j := argStart; j < len(seg); j++ {
		shellTok := seg[j]
		if isRedir, consumesNext := tsShellRedirOp(shellTok); isRedir {
			if consumesNext {
				if j+1 >= len(seg) {
					return false
				}
				j++
			}
			continue
		}
		tok := shellTok.text
		if tok == "--" || !strings.HasPrefix(tok, "-") || tok == "-" {
			return false
		}
		namePart, _, hasEq := strings.Cut(tok, "=")
		m := tsCLIFlagNameRE.FindStringSubmatch(namePart)
		if m == nil {
			continue
		}
		flagName := m[1]
		if !spec.allowed[flagName] || spec.bools[flagName] || hasEq {
			continue
		}
		if j+1 == len(seg) {
			return true
		}
		if nextIsRedir, _ := tsShellRedirOp(seg[j+1]); !nextIsRedir {
			j++
		}
	}
	return false
}

// tsExtractHereDocs scans a comment-stripped logical shell command line
// outside quotes, arithmetic `((...))`, and completed substitutions for
// heredoc redirections (`<<` and `<<-`, excluding here-strings `<<<`),
// returning their parsed specs in order.
func tsExtractHereDocs(cmdLine string) []bashHeredocSpec {
	var specs []bashHeredocSpec
	var cache *bashLineIndex
	inSingle := false
	inDouble := false
	escaped := false
	atCmdPos := true
	afterFor := false
	for i := 0; i < len(cmdLine); i++ {
		c := cmdLine[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(cmdLine) && (cmdLine[i+1] == '"' || cmdLine[i+1] == '\\' || cmdLine[i+1] == '$' || cmdLine[i+1] == '`') {
					escaped = true
				}
			case '"':
				inDouble = false
			case '`':
				i = scanBashBacktick(cmdLine, i, true, nil)
			case '$':
				if i+1 < len(cmdLine) {
					switch cmdLine[i+1] {
					case '{':
						opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: &cache}
						if endIdx, closed := scanBashParamExpansionWithOpts(cmdLine, i, true, opts, nil, nil); closed {
							i = endIdx
						} else if subIdx := tsFindUnclosedCmdSubstInParam(cmdLine, i, true, &cache); subIdx >= 0 {
							inDouble = false
							atCmdPos = true
							afterFor = false
							i = subIdx + 1
						} else {
							i = endIdx
						}
					case '(':
						if i+2 < len(cmdLine) && cmdLine[i+2] == '(' {
							if endIdx, _, arithClosed, ok := scanBashDoubleParenWithCache(cmdLine, &cache, i+1, false, true, nil); ok && arithClosed {
								i = endIdx
								continue
							}
						}
						if endIdx, _, ok := scanBashCmdSubstWithCache(cmdLine, &cache, i, true, nil); ok {
							i = endIdx
						} else {
							inDouble = false
							atCmdPos = true
							afterFor = false
							i++
						}
					}
				}
			}
			continue
		}
		switch c {
		case ' ', '\t':
			continue
		case '\n', ';', '|':
			atCmdPos = true
			afterFor = false
		case '&':
			if i+1 < len(cmdLine) && cmdLine[i+1] == '>' {
				i++
				if i+1 < len(cmdLine) && cmdLine[i+1] == '>' {
					i++
				}
				atCmdPos = false
				afterFor = false
				continue
			}
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				i++
			}
			atCmdPos = true
			afterFor = false
		case '(':
			if i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
				if endIdx, _, arithClosed, ok := scanBashDoubleParenWithCache(cmdLine, &cache, i, afterFor, true, nil); ok && arithClosed {
					i = endIdx
					atCmdPos = false
					afterFor = false
					continue
				}
			}
			atCmdPos = true
			afterFor = false
		case ')':
			atCmdPos = true
			afterFor = false
		case '\\':
			escaped = true
			atCmdPos = false
			afterFor = false
		case '\'':
			inSingle = true
			atCmdPos = false
			afterFor = false
		case '"':
			inDouble = true
			atCmdPos = false
			afterFor = false
		case '`':
			i = scanBashBacktick(cmdLine, i, false, nil)
			atCmdPos = false
			afterFor = false
		case '$':
			atCmdPos = false
			afterFor = false
			if i+1 < len(cmdLine) {
				switch cmdLine[i+1] {
				case '\'':
					if _, nextIdx, ok := parseBashAnsiCDelim(cmdLine, i+2); ok {
						i = nextIdx - 1
					}
				case '"':
					inDouble = true
					i++
				case '{':
					opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: &cache}
					if endIdx, closed := scanBashParamExpansionWithOpts(cmdLine, i, false, opts, nil, nil); closed {
						i = endIdx
					} else if subIdx := tsFindUnclosedCmdSubstInParam(cmdLine, i, false, &cache); subIdx >= 0 {
						atCmdPos = true
						afterFor = false
						i = subIdx + 1
					} else {
						i = endIdx
					}
				case '(':
					if i+2 < len(cmdLine) && cmdLine[i+2] == '(' {
						if endIdx, _, arithClosed, ok := scanBashDoubleParenWithCache(cmdLine, &cache, i+1, false, true, nil); ok && arithClosed {
							i = endIdx
							continue
						}
					}
					if endIdx, _, ok := scanBashCmdSubstWithCache(cmdLine, &cache, i, true, nil); ok {
						i = endIdx
					} else {
						atCmdPos = true
						afterFor = false
						i++
					}
				}
			}
		case '>':
			atCmdPos = false
			afterFor = false
			if i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
				if endIdx, _, ok := scanBashCmdSubstWithCache(cmdLine, &cache, i, true, nil); ok {
					i = endIdx
				}
			}
		case '<':
			afterFor = false
			if i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
				atCmdPos = false
				if endIdx, _, ok := scanBashCmdSubstWithCache(cmdLine, &cache, i, true, nil); ok {
					i = endIdx
				}
				continue
			}
			if i+1 < len(cmdLine) && cmdLine[i+1] == '<' {
				atCmdPos = false
				if i+2 < len(cmdLine) && cmdLine[i+2] == '<' {
					for i+1 < len(cmdLine) && cmdLine[i+1] == '<' {
						i++
					}
					continue
				}
				if spec, nextIdx, ok := parseBashHereDocSpec(cmdLine, i); ok {
					specs = append(specs, spec)
					i = nextIdx - 1
				}
			}
		default:
			if atCmdPos {
				j := i
				for j < len(cmdLine) && !strings.ContainsRune(" \t\n;|&()<>'\"`\\$", rune(cmdLine[j])) {
					j++
				}
				word := cmdLine[i:j]
				i = j - 1
				afterFor = false
				switch word {
				case "for":
					afterFor = true
					atCmdPos = false
				case "if", "then", "elif", "else", "while", "until", "do", "!", "{":
					atCmdPos = true
				default:
					if strings.Contains(word, "=") && !strings.HasPrefix(word, "-") {
						atCmdPos = true
					} else {
						atCmdPos = false
					}
				}
			}
		}
	}
	return specs
}

// tsFindUnclosedCmdSubstInParam searches a `${...}` parameter expansion
// starting at src[dollarIdx] for an unclosed `$(` command substitution and
// returns its `$` byte index, or -1 if none is found before the matching `}`.
func tsFindUnclosedCmdSubstInParam(src string, dollarIdx int, inOuterDouble bool, cache **bashLineIndex) int {
	scanInnerDouble := func(openIdx int) (closeIdx, unclosedSubst int) {
		for k := openIdx + 1; k < len(src); k++ {
			switch src[k] {
			case '\\':
				if k+1 < len(src) {
					k++
				}
			case '"':
				return k, -1
			case '`':
				k = scanBashBacktick(src, k, true, nil)
			case '$':
				if k+1 >= len(src) {
					continue
				}
				switch src[k+1] {
				case '{':
					opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: cache}
					endIdx, closed := scanBashParamExpansionWithOpts(src, k, true, opts, nil, nil)
					if !closed {
						return len(src) - 1, tsFindUnclosedCmdSubstInParam(src, k, true, cache)
					}
					if strings.Contains(src[k:endIdx+1], "$(") {
						var spanCache *bashLineIndex
						if sub := tsFindUnclosedCmdSubstInParam(src[k:endIdx+1], 0, true, &spanCache); sub >= 0 {
							return endIdx, k + sub
						}
					}
					k = endIdx
				case '(':
					if k+2 < len(src) && src[k+2] == '(' {
						if endIdx, _, arithClosed, ok := scanBashDoubleParenWithCache(src, cache, k+1, false, true, nil); ok && arithClosed {
							k = endIdx
							continue
						}
					}
					if endIdx, _, ok := scanBashCmdSubstWithCache(src, cache, k, true, nil); ok {
						k = endIdx
					} else {
						return len(src) - 1, k
					}
				}
			}
		}
		return len(src) - 1, -1
	}

	for i := dollarIdx + 2; i < len(src); i++ {
		switch src[i] {
		case '\\':
			if i+1 < len(src) {
				i++
			}
		case '\'':
			if !inOuterDouble {
				closed := false
				for i+1 < len(src) {
					i++
					if src[i] == '\'' {
						closed = true
						break
					}
				}
				if !closed {
					return -1
				}
			}
		case '"':
			closeIdx, sub := scanInnerDouble(i)
			if sub >= 0 {
				return sub
			}
			i = closeIdx
		case '`':
			i = scanBashBacktick(src, i, false, nil)
		case '$':
			if i+1 >= len(src) {
				continue
			}
			switch src[i+1] {
			case '\'':
				if !inOuterDouble {
					if _, nextIdx, ok := parseBashAnsiCDelim(src, i+2); ok {
						i = nextIdx - 1
					}
				}
			case '"':
				if !inOuterDouble {
					closeIdx, sub := scanInnerDouble(i + 1)
					if sub >= 0 {
						return sub
					}
					i = closeIdx
				}
			case '{':
				opts := bashParamScanOpts{allowSingleInDouble: true, lineCache: cache}
				endIdx, closed := scanBashParamExpansionWithOpts(src, i, inOuterDouble, opts, nil, nil)
				if !closed {
					return tsFindUnclosedCmdSubstInParam(src, i, inOuterDouble, cache)
				}
				if strings.Contains(src[i:endIdx+1], "$(") {
					var spanCache *bashLineIndex
					if sub := tsFindUnclosedCmdSubstInParam(src[i:endIdx+1], 0, inOuterDouble, &spanCache); sub >= 0 {
						return i + sub
					}
				}
				i = endIdx
			case '(':
				if i+2 < len(src) && src[i+2] == '(' {
					if endIdx, _, arithClosed, ok := scanBashDoubleParenWithCache(src, cache, i+1, false, true, nil); ok && arithClosed {
						i = endIdx
						continue
					}
				}
				if endIdx, _, ok := scanBashCmdSubstWithCache(src, cache, i, true, nil); ok {
					i = endIdx
				} else {
					return i
				}
			}
		case '}':
			return -1
		}
	}
	return -1
}

type tsHereDocSubst struct {
	byteOffset int
	body       string
}

type tsHereDocSyntaxErr struct {
	byteOffset int
	msg        string
}

type tsHereDocLineSpan struct {
	offset int
	line   int
}

func tsHereDocPhysLine(spans []tsHereDocLineSpan, fallback, offset int) int {
	lo, hi := 0, len(spans)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if spans[mid].offset <= offset {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return fallback
	}
	return spans[lo-1].line
}

// tsScanParamExpansion determines a `${...}` parameter expansion's outer extent
// and closed state via quote-aware scanning (allowSingleInDouble=true), then
// runs an inner command/backtick substitution scan with
// allowSingleInDouble=false strictly inside that bounded span whenever single
// quotes appeared inside a double-quoted or unquoted-heredoc expansion. This
// catches substitutions inside `'...'` (such as `"${v:-'$(cmd)'}"`) without
// letting single-quoted literal quotes (such as `"${raw//'"'/}"` or `${x%'"'}`)
// desynchronize outer quote tracking or produce false unclosed-expansion errors.
func tsScanParamExpansion(src string, dollarIdx int, inOuterDouble bool, cache **bashLineIndex) (endIdx int, closed bool, substs []string) {
	var sawSingle bool
	quoteOpts := bashParamScanOpts{
		allowSingleInDouble:    true,
		sawSingleInDoubleParam: &sawSingle,
		lineCache:              cache,
	}
	endIdx, closed = scanBashParamExpansionWithOpts(src, dollarIdx, inOuterDouble, quoteOpts,
		func(inner string) { substs = append(substs, inner) },
		func(inner string) { substs = append(substs, inner) },
	)
	if !inOuterDouble || !sawSingle {
		return endIdx, closed, substs
	}
	span := src[dollarIdx : endIdx+1]
	var spanCache *bashLineIndex
	litOpts := bashParamScanOpts{
		allowSingleInDouble: false,
		lineCache:           &spanCache,
	}
	var litSubsts []string
	litEnd, litClosed := scanBashParamExpansionWithOpts(span, 0, true, litOpts,
		func(inner string) { litSubsts = append(litSubsts, inner) },
		func(inner string) { litSubsts = append(litSubsts, inner) },
	)
	if litClosed && litEnd == len(span)-1 {
		return endIdx, closed, litSubsts
	}
	if len(litSubsts) == 0 {
		return endIdx, closed, substs
	}
	if len(substs) == 0 {
		return endIdx, closed, litSubsts
	}
	seen := make(map[string]int, len(substs))
	for _, sub := range substs {
		seen[sub]++
	}
	for _, sub := range litSubsts {
		if seen[sub] > 0 {
			seen[sub]--
			continue
		}
		substs = append(substs, sub)
	}
	return endIdx, closed, substs
}

// tsExtractUnquotedHereDocSubstBodies extracts command/process/parameter
// substitutions from an unquoted heredoc body without treating single or double
// quotes in the body as quote delimiters, and reports unclosed substitutions
// at their opening byte offset.
func tsExtractUnquotedHereDocSubstBodies(body string) ([]tsHereDocSubst, []tsHereDocSyntaxErr) {
	var out []tsHereDocSubst
	var syntaxErrs []tsHereDocSyntaxErr
	var cache *bashLineIndex
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\\':
			if i+1 < len(body) && (body[i+1] == '$' || body[i+1] == '`' || body[i+1] == '\\') {
				i++
			}
		case '`':
			start := i
			closeIdx, closed := findClosingRawBacktick(body, i+1)
			if !closed {
				syntaxErrs = append(syntaxErrs, tsHereDocSyntaxErr{
					byteOffset: start,
					msg:        "unclosed backtick command substitution in here-document",
				})
				return out, syntaxErrs
			}
			out = append(out, tsHereDocSubst{
				byteOffset: start,
				body:       unescapeBashBacktick(body[i+1:closeIdx], true),
			})
			i = closeIdx
		case '$':
			if i+1 >= len(body) {
				continue
			}
			start := i
			switch body[i+1] {
			case '{':
				endIdx, closed, substs := tsScanParamExpansion(body, i, true, &cache)
				for _, inner := range substs {
					out = append(out, tsHereDocSubst{byteOffset: start, body: inner})
				}
				if !closed {
					if subIdx := tsFindUnclosedCmdSubstInParam(body, i, true, &cache); subIdx >= 0 {
						syntaxErrs = append(syntaxErrs, tsHereDocSyntaxErr{
							byteOffset: subIdx,
							msg:        `unclosed command substitution "$(" in here-document`,
						})
						return out, syntaxErrs
					}
					syntaxErrs = append(syntaxErrs, tsHereDocSyntaxErr{
						byteOffset: start,
						msg:        `unclosed parameter expansion "${" in here-document`,
					})
					return out, syntaxErrs
				}
				if strings.Contains(body[i:endIdx+1], "$(") {
					var spanCache *bashLineIndex
					if subIdx := tsFindUnclosedCmdSubstInParam(body[i:endIdx+1], 0, true, &spanCache); subIdx >= 0 {
						syntaxErrs = append(syntaxErrs, tsHereDocSyntaxErr{
							byteOffset: i + subIdx,
							msg:        `unclosed command substitution "$(" in here-document`,
						})
						return out, syntaxErrs
					}
				}
				i = endIdx
			case '(':
				if i+2 < len(body) && body[i+2] == '(' {
					endIdx, innerArith, arithClosed, ok := scanBashDoubleParenWithCache(body, &cache, i+1, false, true, nil)
					if ok && arithClosed {
						for _, inner := range tsExtractShellSubstBodies(innerArith) {
							out = append(out, tsHereDocSubst{byteOffset: start, body: inner})
						}
						i = endIdx
						continue
					}
				}
				if endIdx, inner, ok := scanBashCmdSubstWithCache(body, &cache, i, true, nil); ok {
					out = append(out, tsHereDocSubst{byteOffset: start, body: inner})
					i = endIdx
				} else {
					syntaxErrs = append(syntaxErrs, tsHereDocSyntaxErr{
						byteOffset: start,
						msg:        `unclosed command substitution "$(" in here-document`,
					})
					return out, syntaxErrs
				}
			}
		}
	}
	return out, syntaxErrs
}

func troubleshootingCLIFlagProblems(cliFlags map[string]tsCLIFlagSpec, docName, markdown string) []string {
	var probs []string
	seenCmds := map[string]bool{}

	checkSegment := func(lineNo int, seg []tsShellTok) {
		cmd, spec, argStart, isCLI := tsMatchCLICommand(seg, cliFlags)
		if !isCLI {
			return
		}
		seenCmds[cmd] = true
		seen := map[string]bool{}
		lastVal := map[string]string{}
		endFlags := false
		for j := argStart; j < len(seg); j++ {
			shellTok := seg[j]
			tok := shellTok.text
			if isRedir, consumesNext := tsShellRedirOp(shellTok); isRedir {
				if consumesNext && j+1 < len(seg) {
					j++
				}
				continue
			}
			if endFlags {
				probs = append(probs, fmt.Sprintf("%s:%d: %s does not accept positional argument %q after --", docName, lineNo, cmd, tok))
				continue
			}
			if tok == "--" {
				endFlags = true
				continue
			}
			if !strings.HasPrefix(tok, "-") || tok == "-" {
				probs = append(probs, fmt.Sprintf("%s:%d: %s does not accept positional argument %q", docName, lineNo, cmd, tok))
				endFlags = true
				continue
			}
			namePart, valPart, hasEq := strings.Cut(tok, "=")
			m := tsCLIFlagNameRE.FindStringSubmatch(namePart)
			if m == nil {
				probs = append(probs, fmt.Sprintf("%s:%d: %s has malformed flag token %q", docName, lineNo, cmd, tok))
				continue
			}
			flagName := m[1]
			if !spec.allowed[flagName] {
				probs = append(probs, fmt.Sprintf("%s:%d: %s uses unknown flag %q", docName, lineNo, cmd, tok))
				continue
			}
			seen[flagName] = true
			if spec.bools[flagName] {
				if hasEq {
					if _, err := strconv.ParseBool(valPart); err != nil {
						probs = append(probs, fmt.Sprintf("%s:%d: %s has invalid boolean value %q for -%s", docName, lineNo, cmd, valPart, flagName))
					}
					lastVal[flagName] = valPart
				} else {
					lastVal[flagName] = "true"
				}
				continue
			}
			nextIsRedir := false
			if j+1 < len(seg) {
				nextIsRedir, _ = tsShellRedirOp(seg[j+1])
			}
			switch {
			case hasEq:
				lastVal[flagName] = valPart
			case j+1 < len(seg) && !nextIsRedir:
				j++
				lastVal[flagName] = seg[j].text
			default:
				probs = append(probs, fmt.Sprintf("%s:%d: %s flag -%s is missing its value", docName, lineNo, cmd, flagName))
				lastVal[flagName] = ""
			}
		}
		for _, pair := range tsCLIConflictingFlags[cmd] {
			if tsCLIFlagActive(cmd, pair[0], seen, lastVal) && tsCLIFlagActive(cmd, pair[1], seen, lastVal) {
				probs = append(probs, fmt.Sprintf("%s:%d: %s combines -%s with -%s; the CLI rejects that pair with exit status 2", docName, lineNo, cmd, pair[0], pair[1]))
			}
		}
	}

	var checkCmdLineDepth func(lineNo int, cmdText string, depth int)
	checkCmdLineDepth = func(lineNo int, cmdText string, depth int) {
		if depth >= 16 {
			probs = append(probs, fmt.Sprintf("%s:%d: shell command substitution nesting exceeds maximum depth (16)", docName, lineNo))
			return
		}
		fields := tsShellTokensWithCLIFlags(cmdText, cliFlags)
		for segStart := 0; segStart < len(fields); {
			segEnd := segStart
			for segEnd < len(fields) && !tsIsShellSep(fields[segEnd]) {
				segEnd++
			}
			if segStart < segEnd {
				checkSegment(lineNo, fields[segStart:segEnd])
			}
			segStart = segEnd + 1
		}
		for _, inner := range tsExtractShellSubstBodies(tsStripUnquotedShellComment(cmdText)) {
			checkCmdLineDepth(lineNo, inner, depth+1)
		}
	}
	checkCmdLine := func(lineNo int, cmdText string) {
		checkCmdLineDepth(lineNo, cmdText, 0)
	}

	// 1. Check shell fenced code blocks (joining backslash line continuations
	// and tracking here-document delimiters across lines).
	blocks, unclosedLine := tsExtractCodeBlocks(markdown)
	if unclosedLine > 0 {
		probs = append(probs, fmt.Sprintf("%s:%d: unclosed fenced code block", docName, unclosedLine))
	}
	type tsHereDocEntry struct {
		spec bashHeredocSpec
		line int
	}
	for _, blk := range blocks {
		if blk.lang != "bash" && blk.lang != "sh" && blk.lang != "shell" {
			continue
		}
		var rawLines []string
		if blk.body != "" {
			rawLines = strings.Split(strings.TrimSuffix(blk.body, "\n"), "\n")
		}
		var joined strings.Builder
		var heredocQueue []tsHereDocEntry
		var heredocLogicalLine string
		var pendingLineSpans []tsHereDocLineSpan
		var unquotedBody strings.Builder
		var unquotedLineSpans []tsHereDocLineSpan
		unquotedStartLine := blk.line
		cmdStartLine := blk.line
		flushUnquotedHereDoc := func() {
			if heredocLogicalLine != "" {
				base := unquotedBody.Len()
				for _, sp := range pendingLineSpans {
					unquotedLineSpans = append(unquotedLineSpans, tsHereDocLineSpan{offset: base + sp.offset, line: sp.line})
				}
				unquotedBody.WriteString(heredocLogicalLine)
				unquotedBody.WriteByte('\n')
				heredocLogicalLine = ""
			}
			pendingLineSpans = nil
			if unquotedBody.Len() > 0 {
				substs, syntaxErrs := tsExtractUnquotedHereDocSubstBodies(unquotedBody.String())
				for _, sub := range substs {
					lineNo := tsHereDocPhysLine(unquotedLineSpans, unquotedStartLine, sub.byteOffset)
					checkCmdLineDepth(lineNo, sub.body, 1)
				}
				for _, se := range syntaxErrs {
					lineNo := tsHereDocPhysLine(unquotedLineSpans, unquotedStartLine, se.byteOffset)
					probs = append(probs, fmt.Sprintf("%s:%d: %s", docName, lineNo, se.msg))
				}
				unquotedBody.Reset()
				unquotedLineSpans = nil
			}
		}
		runCmdLine := func(lineNo int, cmdLine string) {
			for _, spec := range tsExtractHereDocs(cmdLine) {
				heredocQueue = append(heredocQueue, tsHereDocEntry{spec: spec, line: lineNo})
			}
			checkCmdLine(lineNo, cmdLine)
		}
		for idx, raw := range rawLines {
			raw = strings.TrimPrefix(raw, blk.indent)
			if len(heredocQueue) > 0 {
				front := heredocQueue[0].spec
				if front.quoted {
					cmp := raw
					if front.stripTabs {
						cmp = strings.TrimLeft(cmp, "\t")
					}
					if cmp == front.delim {
						heredocQueue = heredocQueue[1:]
					}
					continue
				}
				if unquotedBody.Len() == 0 && heredocLogicalLine == "" && len(pendingLineSpans) == 0 {
					unquotedStartLine = blk.line + idx
				}
				pendingLineSpans = append(pendingLineSpans, tsHereDocLineSpan{
					offset: len(heredocLogicalLine),
					line:   blk.line + idx,
				})
				if endsWithOddBackslashes(raw) {
					heredocLogicalLine += raw[:len(raw)-1]
					continue
				}
				logicalLine := heredocLogicalLine + raw
				lineSpans := pendingLineSpans
				heredocLogicalLine = ""
				pendingLineSpans = nil
				cmp := logicalLine
				if front.stripTabs {
					cmp = strings.TrimLeft(cmp, "\t")
				}
				if cmp == front.delim {
					flushUnquotedHereDoc()
					heredocQueue = heredocQueue[1:]
					continue
				}
				base := unquotedBody.Len()
				for _, sp := range lineSpans {
					unquotedLineSpans = append(unquotedLineSpans, tsHereDocLineSpan{offset: base + sp.offset, line: sp.line})
				}
				unquotedBody.WriteString(logicalLine)
				unquotedBody.WriteByte('\n')
				continue
			}
			trimmed := strings.TrimSpace(tsStripUnquotedShellComment(raw))
			if joined.Len() == 0 {
				if trimmed == "" {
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
			runCmdLine(cmdStartLine, joined.String())
			joined.Reset()
		}
		if joined.Len() > 0 {
			runCmdLine(cmdStartLine, joined.String())
		}
		flushUnquotedHereDoc()
		for _, entry := range heredocQueue {
			probs = append(probs, fmt.Sprintf("%s:%d: unterminated here-document (expected %q)", docName, entry.line, entry.spec.delim))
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

// tsCreateTimeOnlyTableKeys returns the per-table settings that the exporter
// applies only on its auto_create.tables provisioning path (new tables, plus
// the dedup view and search index that path manages). With auto_create.tables
// off it applies none of them to an existing table, and only compares
// partitioning and clustering with it to log a startup WARN, so a recipe that
// leaves table creation off must not set them.
func tsCreateTimeOnlyTableKeys() []string {
	tableKeys := []string{"partition_expiration_days", "require_partition_filter", "kms_key_name", "labels", "max_staleness"}
	signalKeys := slices.Concat(tableKeys, []string{"partition_granularity", "clustering", "search_index"})
	var keys []string
	for _, signal := range []string{"traces", "logs", "metrics"} {
		for _, key := range signalKeys {
			keys = append(keys, signal+"."+key)
		}
	}
	for _, key := range tableKeys {
		keys = append(keys, "quarantine."+key)
	}
	return keys
}

// tsMapHasPath reports whether the decoded YAML mapping m sets the dotted key.
func tsMapHasPath(m map[string]any, dotted string) bool {
	head, rest, nested := strings.Cut(dotted, ".")
	v, ok := m[head]
	if !ok || !nested {
		return ok
	}
	child, ok := v.(map[string]any)
	return ok && tsMapHasPath(child, rest)
}

// tsRecipeScopeProblems keeps recipes exporter-only, as the guide's recipe
// note says: a block that defines receivers or service pipelines would read as
// a complete Collector configuration.
func tsRecipeScopeProblems(docName string, line int, doc map[string]any) []string {
	var probs []string
	if _, ok := doc["receivers"]; ok {
		probs = append(probs, fmt.Sprintf("%s:%d: recipe defines receivers; recipes are exporter-only snippets", docName, line))
	}
	if svc, ok := doc["service"].(map[string]any); ok {
		if _, ok := svc["pipelines"]; ok {
			probs = append(probs, fmt.Sprintf("%s:%d: recipe defines service.pipelines; recipes are exporter-only snippets", docName, line))
		}
	}
	return probs
}

func troubleshootingYAMLRecipeProblems(docName, markdown string) []string {
	var probs []string
	recipeCount := 0
	factory := bigqueryexporter.NewFactory()
	blocks, unclosedLine := tsExtractCodeBlocks(markdown)
	if unclosedLine > 0 {
		probs = append(probs, fmt.Sprintf("%s:%d: unclosed fenced code block", docName, unclosedLine))
	}
	for _, blk := range blocks {
		if blk.lang != "yaml" && blk.lang != "yml" {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(blk.body), &doc); err != nil {
			probs = append(probs, fmt.Sprintf("%s:%d: invalid YAML block: %v", docName, blk.line, err))
			continue
		}
		exportersRaw, hasExporters := doc["exporters"]
		if !hasExporters {
			continue
		}
		probs = append(probs, tsRecipeScopeProblems(docName, blk.line, doc)...)
		exporters, ok := exportersRaw.(map[string]any)
		if !ok {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters block must be a YAML mapping", docName, blk.line))
			continue
		}
		if len(exporters) == 0 {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters block must not be empty", docName, blk.line))
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(exporters)) {
			suffix, named := strings.CutPrefix(id, "bigquery/")
			if id != "bigquery" && !named {
				probs = append(probs, fmt.Sprintf("%s:%d: unexpected non-bigquery exporter key %q", docName, blk.line, id))
				continue
			}
			if named && strings.TrimSpace(suffix) == "" {
				probs = append(probs, fmt.Sprintf("%s:%d: invalid named exporter key %q", docName, blk.line, id))
				continue
			}
			bqMap, ok := exporters[id].(map[string]any)
			if !ok {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s must be a YAML mapping", docName, blk.line, id))
				continue
			}
			recipeCount++
			cfg := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
			cm := confmap.NewFromStringMap(bqMap)
			if err := cm.Unmarshal(cfg); err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s unmarshal failed: %v", docName, blk.line, id, err))
				continue
			}
			if err := cfg.Validate(); err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s Validate() failed: %v", docName, blk.line, id, err))
				continue
			}
			if err := confmap.Validate(cfg); err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s confmap.Validate() failed: %v", docName, blk.line, id, err))
				continue
			}
			if !cfg.AutoCreate.Tables {
				for _, key := range tsCreateTimeOnlyTableKeys() {
					if tsMapHasPath(bqMap, key) {
						probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s sets create-time-only %s without auto_create.tables: true; the exporter never applies it to an existing table", docName, blk.line, id, key))
					}
				}
			}
			if cfg.QueueSettings.HasValue() && cfg.QueueSettings.Get().StorageID.HasValue() {
				storageID := cfg.QueueSettings.Get().StorageID.Get().ComponentID().String()
				probs = append(probs, checkRecipeStorageExtensionWiring(docName, blk.line, id, storageID, doc)...)
			}
		}
	}
	if recipeCount < 5 {
		probs = append(probs, fmt.Sprintf("%s: found %d exporters.bigquery YAML recipes, want at least 5", docName, recipeCount))
	}
	return probs
}

func checkRecipeStorageExtensionWiring(docName string, line int, exporterID, storageID string, doc map[string]any) []string {
	var probs []string
	exts, ok := doc["extensions"].(map[string]any)
	if !ok {
		probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s references sending_queue.storage %q without a top-level extensions mapping", docName, line, exporterID, storageID))
	} else if _, exists := exts[storageID]; !exists {
		probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s references sending_queue.storage %q which is not defined under extensions", docName, line, exporterID, storageID))
	}

	svc, ok := doc["service"].(map[string]any)
	if !ok {
		probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s references sending_queue.storage %q without a service.extensions list", docName, line, exporterID, storageID))
		return probs
	}
	svcExts, ok := svc["extensions"].([]any)
	if !ok {
		probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s references sending_queue.storage %q without a service.extensions list", docName, line, exporterID, storageID))
		return probs
	}
	found := false
	for _, item := range svcExts {
		if s, isStr := item.(string); isStr && s == storageID {
			found = true
			break
		}
	}
	if !found {
		probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s references sending_queue.storage %q which is not listed in service.extensions", docName, line, exporterID, storageID))
	}
	return probs
}

var (
	// tsHTTPStatusRE matches a three-digit HTTP 3xx, 4xx, or 5xx status code in
	// prose, whatever backticks, commas, slashes, or words surround it.
	tsHTTPStatusRE = regexp.MustCompile(`\b[345][0-9]{2}\b`)
	// tsHTTPWildcardRE matches standalone 3xx, 4xx, or 5xx shorthand tokens in
	// prose without matching http_4xx / http_5xx class identifiers (underscore
	// is a word character).
	tsHTTPWildcardRE = regexp.MustCompile(`(?i)\b([345])xx\b`)
	// tsOffloadExcludingRE matches an "excluding ..." or "except ..." clause
	// and captures the run of HTTP status codes (and any `3xx` wildcard) it
	// names (3xx/4xx/5xx codes or `3xx` for slash-separated lists, 3xx/4xx
	// codes or `3xx` with at most one terminal conjunction for
	// comma/space-separated lists), keeping slash-separated and closed
	// comma/space lists distinct from trailing outer clauses (e.g.
	// `, or 500-599`, `, or 503`, `, or 5xx`, or `, or 307`) so outer items
	// are never swallowed into the exclusion while an excluded `3xx` wildcard
	// is captured and rejected rather than credited as permanent.
	tsOffloadExcludingRE = regexp.MustCompile("(?i)\\b(?:excluding|except)\\b[^0-9();|]{0,40}?(" +
		"`?\\b(?:[345][0-9]{2}|3xx)\\b`?(?:\\s*/\\s*`?\\b(?:[345][0-9]{2}|3xx)\\b`?)+" +
		"|" +
		"`?\\b(?:[34][0-9]{2}|3xx)\\b`?" +
		"(?:(?:\\s*,\\s*|\\s+)`?\\b(?:[34][0-9]{2}|3xx)\\b`?)*" +
		"(?:(?:\\s*,\\s*|\\s+)(?:or|and)\\s+`?\\b(?:[34][0-9]{2}|3xx)\\b`?)?" +
		")")
	// tsOffloadTerminalConjunctionRE matches the trailing conjunction item in a
	// comma- or space-separated excluding/except list (such as `, and 429`,
	// ` and 429`, `, or 429`, or ` or 429`) so tsAppendToPermanentOffloadExcludingClause
	// can insert new items before the conjunction where tsOffloadExcludingRE
	// still captures the entire list.
	tsOffloadTerminalConjunctionRE = regexp.MustCompile(
		"(?i)(?:\\s*,\\s*|\\s+)(?:or|and)\\s+`?\\b(?:[34][0-9]{2}|3xx)\\b`?$",
	)
	// tsOffloadHTTPClassRE matches an offload_errors HTTP class label value.
	tsOffloadHTTPClassRE = regexp.MustCompile(`(?i)\bhttp_(?:[45][0-9]{2}|[45]xx)\b`)
	// tsOffloadErrorsClauseRE scopes non-HTTP class extraction to the
	// parenthesized class list immediately following
	// otelcol_exporter_bigquery_offload_errors so unrelated metric/reason
	// tokens in the same table cell are never misread as offload classes.
	tsOffloadErrorsClauseRE = regexp.MustCompile("`?otelcol_exporter_bigquery_offload_errors`?\\s*\\(([^)]*)\\)")
)

// tsOffloadClassification is the GCS offload error classification derived from
// offload.ClassifyOffloadError across HTTP 300..599 and representative non-HTTP
// error inputs so docs checks follow the code rather than hand-maintained lists.
type tsOffloadClassification struct {
	statusPermanent map[int]bool    // permanence of each 3xx, 4xx, and 5xx status
	classPermanent  map[string]bool // permanence of each HTTP and non-HTTP offload error class
	namedPermanent  []int           // permanent statuses with their own class, such as 403
	retryable4xx    []int           // 4xx statuses that are retried, not quarantined, such as 401
	any3xxPermanent bool            // true when at least one 3xx status is permanent
	any3xxRetryable bool            // true when at least one 3xx status is retryable
	any4xxPermanent bool            // true when at least one 4xx status is permanent
	any5xxRetryable bool            // true when at least one 5xx status is retryable
}

func tsClassifyOffloadErrors() (tsOffloadClassification, []string) {
	cls := tsOffloadClassification{
		statusPermanent: map[int]bool{},
		classPermanent:  map[string]bool{},
	}
	var probs []string
	for status := 300; status <= 599; status++ {
		class, permanent := offload.ClassifyOffloadError(&offload.GCSHTTPError{StatusCode: status})
		if seen, ok := cls.classPermanent[class]; ok && seen != permanent {
			probs = append(probs, fmt.Sprintf("internal/offload classifies %s as both permanent and retryable (HTTP %d)", class, status))
		}
		cls.statusPermanent[status] = permanent
		cls.classPermanent[class] = permanent
		if status >= 300 && status < 400 {
			if permanent {
				cls.any3xxPermanent = true
			} else {
				cls.any3xxRetryable = true
			}
		}
		if permanent && status >= 400 && status < 500 {
			cls.any4xxPermanent = true
		}
		if !permanent && status >= 500 {
			cls.any5xxRetryable = true
		}
		if permanent && class == "http_"+strconv.Itoa(status) {
			cls.namedPermanent = append(cls.namedPermanent, status)
		}
		if !permanent && status >= 400 && status < 500 {
			cls.retryable4xx = append(cls.retryable4xx, status)
		}
	}

	// Produce a genuine content-type mismatch error through the exported
	// MemoryBlobStore precondition path so the expected class follows
	// internal/offload without duplicating unexported sentinels.
	memStore := offload.NewMemoryBlobStore()
	_, _ = memStore.WriteObject(context.Background(), "b", "k", "text/plain", []byte("x"))
	_, contentTypeMismatchErr := memStore.WriteObject(context.Background(), "b", "k", "application/octet-stream", []byte("x"))
	if contentTypeMismatchErr == nil {
		probs = append(probs, "internal/offload MemoryBlobStore did not return a content-type mismatch error for conflicting content types")
	}

	nonHTTPErrs := []struct {
		label string
		err   error
	}{
		{"context.Canceled", context.Canceled},
		{"context.DeadlineExceeded", context.DeadlineExceeded},
		{"ObjectMD5MismatchError", &offload.ObjectMD5MismatchError{}},
		{"ObjectSizeMismatchError", &offload.ObjectSizeMismatchError{}},
		{"content-type mismatch", contentTypeMismatchErr},
	}
	for _, sample := range nonHTTPErrs {
		if sample.err == nil {
			continue
		}
		class, permanent := offload.ClassifyOffloadError(sample.err)
		if class == "" || class == "unknown" {
			probs = append(probs, fmt.Sprintf("internal/offload classified %s as %q, want a specific non-HTTP class", sample.label, class))
			continue
		}
		if seen, ok := cls.classPermanent[class]; ok && seen != permanent {
			probs = append(probs, fmt.Sprintf("internal/offload classifies %s as both permanent and retryable (%s)", class, sample.label))
		}
		cls.classPermanent[class] = permanent
	}

	transportErr := fmt.Errorf("uploading object to GCS: %w", &url.Error{
		Op:  "Post",
		URL: "https://storage.googleapis.com/upload/storage/v1/b/test/o",
		Err: errors.New("dial tcp: lookup storage.googleapis.com: no such host"),
	})
	unknownClass, unknownPerm := offload.ClassifyOffloadError(transportErr)
	if unknownClass != "unknown" || unknownPerm {
		probs = append(probs, fmt.Sprintf("internal/offload classified transport error as (%q, permanent=%v), want (\"unknown\", permanent=false)", unknownClass, unknownPerm))
	} else {
		if seen, ok := cls.classPermanent[unknownClass]; ok && seen != unknownPerm {
			probs = append(probs, fmt.Sprintf("internal/offload classifies %s as both permanent and retryable (transport error)", unknownClass))
		}
		cls.classPermanent[unknownClass] = unknownPerm
	}
	return cls, probs
}

// classes returns the sorted offload error class labels with the given permanence.
func (c tsOffloadClassification) classes(permanent bool) []string {
	var out []string
	for class, p := range c.classPermanent {
		if p == permanent {
			out = append(out, class)
		}
	}
	slices.Sort(out)
	return out
}

// tsHTTPStatusSet returns the 3xx, 4xx, and 5xx status codes named in s.
func tsHTTPStatusSet(s string) map[int]bool {
	out := map[int]bool{}
	for _, m := range tsHTTPStatusRE.FindAllString(s, -1) {
		if n, err := strconv.Atoi(m); err == nil {
			out[n] = true
		}
	}
	return out
}

// tsHTTPWildcardSet returns the lowercased 3xx/4xx/5xx shorthand tokens named in s.
func tsHTTPWildcardSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, m := range tsHTTPWildcardRE.FindAllString(s, -1) {
		out[strings.ToLower(m)] = true
	}
	return out
}

// tsOffloadClassSet returns all offload error class labels listed inside the
// parenthesized otelcol_exporter_bigquery_offload_errors (...) clause, plus
// any stray http_* class token elsewhere in metric.
func tsOffloadClassSet(metric string) map[string]bool {
	out := map[string]bool{}
	for _, class := range tsOffloadHTTPClassRE.FindAllString(metric, -1) {
		out[strings.ToLower(class)] = true
	}
	for _, m := range tsOffloadErrorsClauseRE.FindAllStringSubmatch(metric, -1) {
		fields := strings.FieldsFunc(m[1], func(r rune) bool {
			return r == ',' || r == '/' || r == ' ' || r == '\t'
		})
		for _, raw := range fields {
			tok := strings.Trim(raw, "`\"'.,;:")
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				if strings.EqualFold(strings.TrimSpace(tok[:eq]), "class") {
					tok = strings.Trim(tok[eq+1:], "`\"'.,;:")
				}
			}
			if tok == "" {
				continue
			}
			switch strings.ToLower(tok) {
			case "and", "or", "etc":
				continue
			}
			out[tok] = true
		}
	}
	return out
}

type tsPermanentOffloadMeaning struct {
	claimed            map[int]bool
	excluded           map[int]bool
	claimedWildcards   map[string]bool
	excludedWildcards  map[string]bool
	claimedHTTPClasses map[string]bool
	hasExcluding       bool
}

// tsSplitPermanentOffloadMeaning splits the status codes, 3xx/4xx/5xx
// wildcards, and http_* class tokens in the permanent offload row's Meaning
// cell into those its excluding clauses name and all others, which the row
// claims fail permanently.
func tsSplitPermanentOffloadMeaning(meaning string) tsPermanentOffloadMeaning {
	res := tsPermanentOffloadMeaning{
		excluded:           map[int]bool{},
		excludedWildcards:  map[string]bool{},
		claimedHTTPClasses: map[string]bool{},
	}
	var outside strings.Builder
	last := 0
	for _, m := range tsOffloadExcludingRE.FindAllStringSubmatchIndex(meaning, -1) {
		res.hasExcluding = true
		outside.WriteString(meaning[last:m[2]])
		outside.WriteByte(' ')
		clause := meaning[m[2]:m[3]]
		maps.Copy(res.excluded, tsHTTPStatusSet(clause))
		maps.Copy(res.excludedWildcards, tsHTTPWildcardSet(clause))
		last = m[3]
	}
	outside.WriteString(meaning[last:])
	outsideText := outside.String()
	for _, class := range tsOffloadHTTPClassRE.FindAllString(outsideText, -1) {
		res.claimedHTTPClasses[strings.ToLower(class)] = true
	}
	res.claimed = tsHTTPStatusSet(outsideText)
	res.claimedWildcards = tsHTTPWildcardSet(outsideText)
	return res
}

// troubleshootingPermanentOffloadRowProblems checks the offload row that
// routes rows to quarantine: its classes (both HTTP and non-HTTP) and the
// statuses/wildcards it claims fail permanently must be permanent in
// internal/offload, and its excluding clause must name exactly the retried 4xx
// statuses (401, 408, 429).
func troubleshootingPermanentOffloadRowProblems(where string, cls tsOffloadClassification, metric, meaning string) []string {
	var probs []string
	listed := tsOffloadClassSet(metric)
	for _, class := range cls.classes(true) {
		if !listed[class] {
			probs = append(probs, fmt.Sprintf("%s: permanent offload row missing %s", where, class))
		}
	}
	for _, class := range slices.Sorted(maps.Keys(listed)) {
		permanent, known := cls.classPermanent[class]
		switch {
		case !known:
			probs = append(probs, fmt.Sprintf("%s: permanent offload row lists unknown offload class %s", where, class))
		case !permanent:
			if status, isHTTP := strings.CutPrefix(class, "http_"); isHTTP {
				probs = append(probs, fmt.Sprintf("%s: permanent offload row must not classify HTTP %s as permanent/quarantined (internal/offload retries class %s)", where, status, class))
			} else {
				probs = append(probs, fmt.Sprintf("%s: permanent offload row must not classify %s as permanent/quarantined (internal/offload retries class %s)", where, class, class))
			}
		}
	}

	parts := tsSplitPermanentOffloadMeaning(meaning)
	for _, status := range slices.Sorted(maps.Keys(parts.claimed)) {
		if !cls.statusPermanent[status] {
			probs = append(probs, fmt.Sprintf("%s: permanent offload row must not classify HTTP %d as permanent/quarantined (internal/offload retries it; name it only in the excluding clause)", where, status))
		}
	}
	if parts.claimedWildcards["3xx"] && cls.any3xxRetryable {
		probs = append(probs, fmt.Sprintf(
			"%s: permanent offload row must not classify all HTTP 3xx as permanent/quarantined "+
				"(internal/offload retries at least one 3xx status)",
			where,
		))
	}
	if parts.claimedWildcards["5xx"] && cls.any5xxRetryable {
		probs = append(probs, fmt.Sprintf("%s: permanent offload row must not classify HTTP 5xx as permanent/quarantined (internal/offload retries 5xx statuses)", where))
	}
	for _, class := range slices.Sorted(maps.Keys(parts.claimedHTTPClasses)) {
		if permanent, known := cls.classPermanent[class]; known && !permanent {
			probs = append(probs, fmt.Sprintf("%s: permanent offload row must not classify HTTP %s as permanent/quarantined (internal/offload retries class %s)", where, strings.TrimPrefix(class, "http_"), class))
		}
	}
	if cls.any3xxPermanent && !parts.claimedWildcards["3xx"] {
		has3xxCode := false
		for status := range parts.claimed {
			if status >= 300 && status <= 399 && cls.statusPermanent[status] {
				has3xxCode = true
				break
			}
		}
		if !has3xxCode {
			probs = append(probs, fmt.Sprintf(
				"%s: permanent offload row must mention permanent HTTP 3xx "+
					"(or a permanent 3xx status) outside its excluding clause",
				where,
			))
		}
	}
	for _, status := range cls.namedPermanent {
		if !parts.claimed[status] {
			probs = append(probs, fmt.Sprintf("%s: permanent offload row must name permanent HTTP %d outside its excluding clause", where, status))
		}
	}
	if !parts.hasExcluding {
		return append(probs, fmt.Sprintf("%s: permanent offload row must name the retryable 4xx statuses %v in an excluding clause", where, cls.retryable4xx))
	}
	for _, status := range cls.retryable4xx {
		if !parts.excluded[status] {
			probs = append(probs, fmt.Sprintf("%s: permanent offload row's excluding clause must name retryable HTTP %d", where, status))
		}
	}
	for _, status := range slices.Sorted(maps.Keys(parts.excluded)) {
		if cls.statusPermanent[status] {
			probs = append(probs, fmt.Sprintf("%s: permanent offload row's excluding clause names HTTP %d, which internal/offload classifies as permanent", where, status))
		}
	}
	if parts.excludedWildcards["3xx"] && cls.any3xxPermanent {
		probs = append(probs, fmt.Sprintf(
			"%s: permanent offload row's excluding clause names HTTP 3xx, "+
				"which internal/offload classifies as permanent",
			where,
		))
	}
	return probs
}

// troubleshootingRetryableOffloadRowProblems checks the http_401 offload row:
// it must list every retryable class (HTTP and non-HTTP), name every retried
// 4xx status plus 5xx, avoid claiming permanent 3xx/4xx statuses or 3xx/4xx
// shorthand, and say that these failures are retried rather than quarantined.
func troubleshootingRetryableOffloadRowProblems(where string, cls tsOffloadClassification, metric, meaning string) []string {
	var probs []string
	listed := tsOffloadClassSet(metric)
	for _, class := range cls.classes(false) {
		if !listed[class] {
			probs = append(probs, fmt.Sprintf("%s: retryable offload row missing %s", where, class))
		}
	}
	for _, class := range slices.Sorted(maps.Keys(listed)) {
		permanent, known := cls.classPermanent[class]
		switch {
		case !known:
			probs = append(probs, fmt.Sprintf("%s: retryable offload row lists unknown offload class %s", where, class))
		case permanent:
			probs = append(probs, fmt.Sprintf("%s: retryable offload row must not list permanent class %s", where, class))
		}
	}
	named := tsHTTPStatusSet(meaning)
	wildcards := tsHTTPWildcardSet(meaning)
	for _, status := range slices.Sorted(maps.Keys(named)) {
		if cls.statusPermanent[status] {
			probs = append(probs, fmt.Sprintf("%s: retryable offload row must not describe permanent HTTP %d as retryable", where, status))
		}
	}
	if wildcards["3xx"] && cls.any3xxPermanent {
		probs = append(probs, fmt.Sprintf(
			"%s: retryable offload row must not describe HTTP 3xx as retryable "+
				"(internal/offload classifies 3xx redirects as permanent)",
			where,
		))
	}
	if wildcards["4xx"] && cls.any4xxPermanent {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must not describe HTTP 4xx as retryable (internal/offload classifies most 4xx statuses as permanent)", where))
	}
	seenMeaningClass := map[string]bool{}
	for _, rawClass := range tsOffloadHTTPClassRE.FindAllString(meaning, -1) {
		class := strings.ToLower(rawClass)
		if seenMeaningClass[class] {
			continue
		}
		seenMeaningClass[class] = true
		if cls.classPermanent[class] {
			probs = append(probs, fmt.Sprintf("%s: retryable offload row must not describe permanent class %s as retryable", where, class))
		}
	}
	for _, status := range cls.retryable4xx {
		if !named[status] {
			probs = append(probs, fmt.Sprintf("%s: retryable offload row must name retryable HTTP %d", where, status))
		}
	}
	if cls.any5xxRetryable && !wildcards["5xx"] {
		has5xxCode := false
		for status := range named {
			if status >= 500 && status <= 599 {
				has5xxCode = true
				break
			}
		}
		if !has5xxCode {
			probs = append(probs, fmt.Sprintf("%s: retryable offload row must mention retryable HTTP 5xx", where))
		}
	}
	lower := strings.ToLower(meaning)
	if !strings.Contains(lower, "retryable") {
		probs = append(probs, fmt.Sprintf("%s: http_401 offload row must describe HTTP 401 as retryable", where))
	}
	if !strings.Contains(lower, "not") || !strings.Contains(lower, "quarantine") {
		probs = append(probs, fmt.Sprintf("%s: http_401 offload row must note that 401 is not written to quarantine", where))
	}
	if strings.Contains(lower, "failed permanently") {
		probs = append(probs, fmt.Sprintf("%s: http_401 offload row must not describe HTTP 401 as permanent", where))
	}
	if !tsMatchWithoutSentenceTrailingNarrowing(tsRetryableSpanLogScopeRE, lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must scope its retry/no-quarantine promise to span/log field uploads", where))
	}
	if tsUnconditionalOffloadRetryRE.MatchString(lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must not promise unconditional retries for all offload errors/uploads", where))
	}
	if !tsMatchWithoutSentenceTrailingNarrowing(tsRetryableQuarantineFallbackRE, lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must note that a failed quarantine upload can still increment the counter and fall back to an inline (possibly truncated) raw_payload", where))
	}
	if tsRetryableTruncatedRequiresReplayRE.MatchString(lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must not claim a possibly truncated fallback raw_payload still requires replay without noting undecodable truncation", where))
	}
	if !tsMatchWithoutSentenceTrailingNarrowing(tsRetryableTruncatedErrorMessageRE, lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must point to the raw_payload truncation note in error_message", where))
	}
	if !tsMatchWithoutSentenceTrailingNarrowing(tsRetryableTruncatedPrefixRE, lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must warn that a truncated fallback raw_payload keeps only a prefix that replay cannot decode", where))
	}
	if !tsMatchWithoutSentenceSuffixIgnoring(tsRetryableTruncatedSourceRE, tsRetryableSourceTrailingNarrowingRE, tsEvenIfWhenRE, lower) {
		probs = append(probs, fmt.Sprintf("%s: retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source", where))
	}
	return probs
}

func troubleshootingOffloadClassificationProblems(docName, markdown string) []string {
	var probs []string
	code401, perm401 := offload.ClassifyOffloadError(&offload.GCSHTTPError{StatusCode: http.StatusUnauthorized})
	if code401 != "http_401" || perm401 {
		probs = append(probs, fmt.Sprintf("internal/offload classified HTTP 401 as (%q, permanent=%v), want (\"http_401\", permanent=false)", code401, perm401))
	}
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound} {
		if _, perm := offload.ClassifyOffloadError(&offload.GCSHTTPError{StatusCode: status}); !perm {
			probs = append(probs, fmt.Sprintf("internal/offload classified HTTP %d as retryable, want permanent", status))
		}
	}
	code307, perm307 := offload.ClassifyOffloadError(&offload.GCSHTTPError{
		StatusCode: http.StatusTemporaryRedirect,
	})
	if code307 != "invalid_argument" || !perm307 {
		probs = append(probs, fmt.Sprintf(
			"internal/offload classified HTTP 307 as (%q, permanent=%v), "+
				"want (\"invalid_argument\", permanent=true)",
			code307, perm307,
		))
	}
	cls, clsProbs := tsClassifyOffloadErrors()
	probs = append(probs, clsProbs...)

	inSection := false
	foundPermanentRow := false
	foundRetryable401Row := false
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(trimmed, "|"), "|")
		if len(cells) < 3 {
			continue
		}
		col1 := strings.TrimSpace(cells[0])
		col2 := strings.TrimSpace(cells[1])
		if strings.HasPrefix(col1, "---") || col1 == "Metric / reason" {
			continue
		}
		if !strings.Contains(col1, "otelcol_exporter_bigquery_offload_errors") {
			continue
		}
		where := fmt.Sprintf("%s:%d", docName, lineIdx+1)
		switch {
		case strings.Contains(col1, `reason="offload_permanent"`) && !strings.Contains(strings.ToLower(col1), "without"):
			foundPermanentRow = true
			probs = append(probs, troubleshootingPermanentOffloadRowProblems(where, cls, col1, col2)...)
		case strings.Contains(col1, "http_401"):
			foundRetryable401Row = true
			probs = append(probs, troubleshootingRetryableOffloadRowProblems(where, cls, col1, col2)...)
		}
	}
	if !foundPermanentRow {
		probs = append(probs, fmt.Sprintf("%s: missing permanent GCS offload row in offload troubleshooting table", docName))
	}
	if !foundRetryable401Row {
		probs = append(probs, fmt.Sprintf("%s: missing retryable http_401 GCS offload row in offload troubleshooting table", docName))
	}
	return probs
}

var (
	tsRetryableSpanLogScopeRE            = regexp.MustCompile(`(?:^|[.;]\s*)for\s+span/log\s+field\s+uploads,\s*these\s+errors\s+are\s+(?:\*\*)?retryable(?:\*\*)?\s+and\s+are\s+(?:\*\*)?not(?:\*\*)?\s+written\s+to\s+` + "`?otel_quarantine`?" + `\b`)
	tsRetryableQuarantineFallbackRE      = regexp.MustCompile(`(?:^|[.;]\s*)(?:a\s+)?failed\s+quarantine\s+upload(?:\s*\([^()]*\))?\s+can\s+(?:also\s+)?(?:increment|bump)\s+this\s+counter(?:\s+without\s+triggering\s+an\s+export\s+retry)?(?:,\s*falling|\s+and\s+fall)\s+back\s+to\s+an\s+inline(?:\s*\(possibly\s+truncated\)|,?\s+possibly\s+truncated)\s+` + "`?raw_payload`?")
	tsRetryableTruncatedRequiresReplayRE = regexp.MustCompile(`(?:^|[.;]\s*)(?:[^.;]|\.[^ \t\n])*\bpossibly\s+truncated\b(?:[^.;]|\.[^ \t\n])*\bstill\s+requires?\s+replay\b`)
	tsRetryableTruncatedErrorMessageRE   = regexp.MustCompile(`(?:^|[.;]\s*)(?:[^.;]|\.[^ \t\n])*\braw_payload\s+truncated\s+to\b(?:[^.;]|\.[^ \t\n])*\berror_message\b|(?:^|[.;]\s*)(?:[^.;]|\.[^ \t\n])*\berror_message\b(?:[^.;]|\.[^ \t\n])*\braw_payload\s+truncated\s+to\b`)
	tsRetryableTruncatedPrefixRE         = regexp.MustCompile(`(?:^|[.;]\s*)(?:[^.;]|\.[^ \t\n])*\btruncat(?:ed|ion)\b(?:[^.;]|\.[^ \t\n])*\bprefix\b(?:[^.;]|\.[^ \t\n])*(?:cannot|can't|unable\s+to)\s+decode\b`)
	tsRetryableTruncatedSourceRE         = regexp.MustCompile(`(?:^|[.;]\s*)(?:(?:instead|otherwise),?\s+)?(?:(?:operators|you)\s+(?:must|should|can|may|need\s+to)\s+)?(?:recover|re-emit|reingest|fetch)\s+(?:the\s+|any\s+|those\s+)?(?:incomplete|truncated)(?:\s+(?:or\s+(?:incomplete|truncated)|fallback|quarantined))*\s+(?:records?|rows?|events?|data|payloads?)\s+from\s+(?:the\s+)?original(?:\s+telemetry)?\s+source\b`)
	tsRetryableTrailingNarrowingRE       = regexp.MustCompile(`\b(?:unless|except|excluding|but\s+not|only\s+(?:if|when|for))\b`)
	tsRetryableSourceTrailingNarrowingRE = regexp.MustCompile(`\b(?:unless|except|excluding|but\s+not|if|when|only\s+for)\b`)
	tsForWordRE                          = regexp.MustCompile(`\bfor\b`)
	tsForExampleIntroRE                  = regexp.MustCompile(`^\s+(?:example|instance)\b`)
	tsForOnlyTargetSuffixRE              = regexp.MustCompile(`^\s+(?:[^\s.;(),]+(?:\s+|,\s*))*?([^\s.;(),]+)\s+only\b`)
	tsEvenIfWhenRE                       = regexp.MustCompile(`\beven\s+(?:if|when)\b`)
	tsUnconditionalOffloadRetryRE        = regexp.MustCompile(`(?:^|[.;]\s*)(?:(?:all|every)\s+(?:gcs\s+)?offload\s+(?:errors?|uploads?)\s+(?:are|is)|these\s+errors\s+are)\s+(?:\*\*)?retryable\b`)
	tsSpanFieldsNotOffloadedRE           = regexp.MustCompile(`(?:^|[.;(]\s*|,\s*(?:and|but|while|whereas|though|although)\s+)span names,\s*status messages,?\s+and\s+span\s+event names\s+(?:are\s+never offloaded|are\s+size-rejected before offload)\b`)
	tsSpanFieldsBeforeOffloadRE          = regexp.MustCompile(`(?:^|[.;(]\s*|,\s*(?:and|but|while|whereas|though|although)\s+)span names,\s*status messages,?\s+and\s+span\s+event names\s+are\s+size-rejected before offload\b`)
	tsOffloadableFieldsRE                = regexp.MustCompile(`(?:^|[.;(]\s*|\b(?:so|and|but|while|whereas|though|although)\s+)(?:(?:large|oversized)\s+)?string/bytes attributes and log bodies(?:\s+up\s+to\s+` + "`offload\\.max_object_bytes`" + `(?:\s*\([^()]*\))?\s+move to cloud storage|\s+are\s+offloaded)\b`)
	tsMetricFieldsNotOffloadedRE         = regexp.MustCompile(`(?:^|[.;(]\s*|,\s*(?:and|but|while|whereas|though|although)\s+)metric signal fields\s+are\s+(?:never|not)\s+offloaded\b`)
	tsQuarantineMetricPayloadRefRE       = regexp.MustCompile(`(?:^|[.;(]\s*|(?:,\s*)?(?:and|but|while|whereas|though|although)\s+)quarantine\s+(?:can|may)\s+(?:still\s+)?(?:upload|offload|store)\s+(?:a|an|the)\s+(?:whole\s+)?(?:quarantined\s+)?metric point\s+(?:as|to|via)\s+(?:` + "`payload_ref`" + `|payload_ref\b)`)
)

func tsMatchWithoutSentenceTrailingNarrowing(re *regexp.Regexp, lower string) bool {
	return tsMatchWithoutSentenceSuffix(re, tsRetryableTrailingNarrowingRE, lower)
}

func tsMatchWithoutSentenceSuffix(re, suffixRE *regexp.Regexp, lower string) bool {
	return tsMatchWithoutSentenceSuffixIgnoring(re, suffixRE, nil, lower)
}

// tsHasTrailingForOnlyNarrowing detects postpositive "for <target-or-list> only"
// narrowing qualifiers (including when followed by trailing words such as
// "while retries remain" or "even if retries remain") without flagging
// exemplification phrases ("for example, ..., the only ...") or determiner
// phrases ("the only authoritative copy").
func tsHasTrailingForOnlyNarrowing(tail string) bool {
	for _, loc := range tsForWordRE.FindAllStringIndex(tail, -1) {
		rest := tail[loc[1]:]
		if tsForExampleIntroRE.MatchString(rest) {
			continue
		}
		m := tsForOnlyTargetSuffixRE.FindStringSubmatch(rest)
		if len(m) < 2 {
			continue
		}
		switch m[1] {
		case "the", "a", "an", "my", "its", "our", "your", "their", "this", "that", "which", "whose":
			continue
		}
		return true
	}
	return false
}

func tsMatchWithoutSentenceSuffixIgnoring(re, suffixRE, ignoreRE *regexp.Regexp, lower string) bool {
	for _, loc := range re.FindAllStringIndex(lower, -1) {
		tail := tsClauseTail(lower, loc[1])
		if ignoreRE != nil {
			tail = ignoreRE.ReplaceAllString(tail, ", ")
		}
		if !suffixRE.MatchString(tail) && !tsHasTrailingForOnlyNarrowing(tail) {
			return true
		}
	}
	return false
}

// tsClauseTail returns the remainder of the current semicolon- or
// sentence-delimited clause starting at s[start:], initializing inline-code
// backtick parity from s[:start] so matches ending inside or right before a
// closing backtick do not invert inCode and hide later `;` or `. ` boundaries.
func tsClauseTail(s string, start int) string {
	inCode := strings.Count(s[:start], "`")%2 == 1
	depth := 0
	tail := s[start:]
	for i := 0; i < len(tail); i++ {
		switch tail[i] {
		case '`':
			inCode = !inCode
		case '(':
			if !inCode {
				depth++
			}
		case ')':
			if !inCode && depth > 0 {
				depth--
			}
		case ';':
			if !inCode && depth == 0 {
				return tail[:i]
			}
		case '.':
			if !inCode && depth == 0 && (i+1 == len(tail) || tail[i+1] == ' ' || tail[i+1] == '\t' || tail[i+1] == '\n') {
				return tail[:i]
			}
		}
	}
	return tail
}

func tsMatchesWithoutTrailingException(re *regexp.Regexp, lower string) bool {
	return tsMatchWithoutSentenceTrailingNarrowing(re, lower)
}

func tsHasBalancedParensAndBackticks(s string) bool {
	inCode := false
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '`':
			inCode = !inCode
		case '(':
			if !inCode {
				depth++
			}
		case ')':
			if !inCode {
				depth--
				if depth < 0 {
					return false
				}
			}
		}
	}
	return !inCode && depth == 0
}

// troubleshootingOffloadEligibilityProblems verifies that the row_bytes and
// value_size offload guidance accurately scopes offload eligibility to span/log
// attributes and log bodies (not span names, status messages, or span event
// names) and qualifies that metric signal fields are never offloaded while
// quarantine can still upload a whole metric point as payload_ref.
func troubleshootingOffloadEligibilityProblems(docName, markdown string) []string {
	var probs []string
	inSection := false
	foundRowBytes := false
	foundValueSize := false
	checkRow := func(where, label, remediation string, requireBeforeOffload bool) {
		if !tsHasBalancedParensAndBackticks(remediation) {
			probs = append(probs, fmt.Sprintf("%s: %s row has unbalanced parentheses or inline code backticks", where, label))
		}
		lower := strings.ToLower(remediation)
		if strings.Contains(lower, "metric values are never offloaded") {
			probs = append(probs, fmt.Sprintf("%s: %s row must qualify metric offload (signal fields only; quarantine can still upload a metric point as payload_ref)", where, label))
		}
		for _, needle := range []string{"attributes", "log bodies", "span names", "status messages", "span event names", "payload_ref", "quarantine"} {
			if !strings.Contains(lower, needle) {
				probs = append(probs, fmt.Sprintf("%s: %s row must clarify %q in offload eligibility guidance", where, label, needle))
			}
		}
		if !tsMatchesWithoutTrailingException(tsOffloadableFieldsRE, lower) {
			probs = append(probs, fmt.Sprintf("%s: %s row must clarify that string/bytes attributes and log bodies are offload-eligible", where, label))
		}
		if !tsMatchesWithoutTrailingException(tsSpanFieldsNotOffloadedRE, lower) {
			probs = append(probs, fmt.Sprintf("%s: %s row must state that span names, status messages, and span event names are never offloaded (or size-rejected before offload)", where, label))
		}
		if requireBeforeOffload && !tsMatchesWithoutTrailingException(tsSpanFieldsBeforeOffloadRE, lower) {
			probs = append(probs, fmt.Sprintf("%s: %s row must note that non-offloadable span fields are size-rejected before offload", where, label))
		}
		if !tsMatchesWithoutTrailingException(tsMetricFieldsNotOffloadedRE, lower) {
			probs = append(probs, fmt.Sprintf("%s: %s row must state that metric signal fields are never offloaded", where, label))
		}
		if !tsMatchesWithoutTrailingException(tsQuarantineMetricPayloadRefRE, lower) {
			probs = append(probs, fmt.Sprintf("%s: %s row must note that quarantine can upload a metric point as payload_ref", where, label))
		}
	}
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(trimmed, "|"), "|")
		if len(cells) < 3 {
			continue
		}
		col1 := strings.TrimSpace(cells[0])
		col3 := strings.TrimSpace(cells[2])
		if strings.HasPrefix(col1, "---") || col1 == "Metric / reason" {
			continue
		}
		where := fmt.Sprintf("%s:%d", docName, lineIdx+1)
		switch {
		case strings.Contains(col1, `reason="row_bytes"`):
			foundRowBytes = true
			checkRow(where, `reason="row_bytes"`, col3, false)
		case strings.Contains(col1, `reason="value_size"`):
			foundValueSize = true
			checkRow(where, `reason="value_size"`, col3, true)
		}
	}
	if !foundRowBytes {
		probs = append(probs, fmt.Sprintf("%s: missing reason=\"row_bytes\" row in offload troubleshooting table", docName))
	}
	if !foundValueSize {
		probs = append(probs, fmt.Sprintf("%s: missing reason=\"value_size\" row in offload troubleshooting table", docName))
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

func troubleshootingReadmeLinkProblems(readme, troubleshootingDoc string) []string {
	var probs []string
	normReadme := docsNormalizeEOL(readme)
	anchors := tsHeadingAnchors(docsNormalizeEOL(troubleshootingDoc))

	fenceLen := 0
	openLine := 0
	inConfigOrLater := false
	topLevelLinks := 0
	operationalLinks := 0

	for i, line := range strings.Split(normReadme, "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				openLine = i + 1
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
				openLine = 0
			}
			continue
		}

		if trimmed == "## Configuration" {
			inConfigOrLater = true
		}

		for _, m := range tsMDLinkRE.FindAllStringSubmatch(line, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			filePart, anchor, hasAnchor := strings.Cut(target, "#")
			resolved := path.Clean(filePart)
			if resolved != troubleshootingDocRelPath {
				continue
			}
			if hasAnchor {
				if anchor == "" || !anchors[anchor] {
					probs = append(probs, fmt.Sprintf("%s:%d: link %q points to missing heading anchor #%s in %s", readmeDocRelPath, i+1, target, anchor, troubleshootingDocRelPath))
					continue
				}
			}
			if inConfigOrLater {
				operationalLinks++
			} else {
				topLevelLinks++
			}
		}
	}
	if fenceLen != 0 {
		probs = append(probs, fmt.Sprintf("%s:%d: unclosed fenced code block", readmeDocRelPath, openLine))
	}
	if topLevelLinks == 0 {
		probs = append(probs, fmt.Sprintf("%s: missing top-level navigation link to %s before ## Configuration", readmeDocRelPath, troubleshootingDocRelPath))
	}
	if operationalLinks == 0 {
		probs = append(probs, fmt.Sprintf("%s: missing operational/error-recovery link to %s after ## Configuration", readmeDocRelPath, troubleshootingDocRelPath))
	}
	return probs
}

var tsOffloadStatusTokenRE = regexp.MustCompile("`?\\b[45][0-9]{2}\\b`?")

func tsIsPermanentOffloadTableRow(line string) ([]string, bool) {
	parts := strings.Split(line, "|")
	if len(parts) < 4 {
		return nil, false
	}
	col1 := strings.TrimSpace(parts[1])
	if !strings.Contains(col1, "otelcol_exporter_bigquery_offload_errors") ||
		!strings.Contains(col1, `reason="offload_permanent"`) ||
		strings.Contains(strings.ToLower(col1), "without") {
		return nil, false
	}
	return parts, true
}

// tsDropStatusFromOffloadExcludingClause removes targetStatus from the
// excluding/except clause of the permanent offload row in doc, handling both
// slash-separated (`401`/`408`/`429`) and comma/word-separated (`401`, `408`,
// and `429`) exclusion wording.
func tsDropStatusFromOffloadExcludingClause(doc string, targetStatus int) string {
	want := strconv.Itoa(targetStatus)
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	inSection := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		parts, ok := tsIsPermanentOffloadTableRow(line)
		if !ok {
			continue
		}
		meaning := parts[2]
		m := tsOffloadExcludingRE.FindStringSubmatchIndex(meaning)
		if m == nil {
			return doc
		}
		listText := meaning[m[2]:m[3]]
		tokens := tsOffloadStatusTokenRE.FindAllString(listText, -1)
		var kept []string
		removed := false
		for _, tok := range tokens {
			if strings.Trim(tok, "`") == want {
				removed = true
				continue
			}
			kept = append(kept, tok)
		}
		if !removed || len(kept) == 0 {
			return doc
		}
		sep := ", "
		if strings.Contains(listText, "/") {
			sep = "/"
		}
		parts[2] = meaning[:m[2]] + strings.Join(kept, sep) + meaning[m[3]:]
		lines[i] = strings.Join(parts, "|")
		return strings.Join(lines, "\n")
	}
	return doc
}

// tsInsertIntoPermanentOffloadMeaning inserts a status or wildcard token into
// the permanent offload row's Meaning cell outside its excluding clause,
// regardless of whether the row uses comma or slash punctuation.
func tsInsertIntoPermanentOffloadMeaning(doc, insert string) string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	inSection := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		parts, ok := tsIsPermanentOffloadTableRow(line)
		if !ok {
			continue
		}
		meaning := parts[2]
		loc := tsOffloadStatusTokenRE.FindStringIndex(meaning)
		if loc == nil {
			return doc
		}
		parts[2] = meaning[:loc[1]] + ", " + insert + meaning[loc[1]:]
		lines[i] = strings.Join(parts, "|")
		return strings.Join(lines, "\n")
	}
	return doc
}

// tsSetPermanentOffloadMeaning replaces the Meaning cell of the permanent
// offload row in doc without depending on exact prose anchors.
func tsSetPermanentOffloadMeaning(doc, meaning string) string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	inSection := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		parts, ok := tsIsPermanentOffloadTableRow(line)
		if !ok {
			continue
		}
		parts[2] = " " + strings.TrimSpace(meaning) + " "
		lines[i] = strings.Join(parts, "|")
		return strings.Join(lines, "\n")
	}
	return doc
}

// tsReplacePermanentOffloadExcludingClause replaces the first excluding/except
// clause in the permanent offload row's Meaning cell.
func tsReplacePermanentOffloadExcludingClause(doc, replacement string) (string, bool) {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	inSection := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		parts, ok := tsIsPermanentOffloadTableRow(line)
		if !ok {
			continue
		}
		loc := tsOffloadExcludingRE.FindStringIndex(parts[2])
		if loc == nil {
			return doc, false
		}
		parts[2] = parts[2][:loc[0]] + replacement + parts[2][loc[1]:]
		lines[i] = strings.Join(parts, "|")
		return strings.Join(lines, "\n"), true
	}
	return doc, false
}

// tsAppendToPermanentOffloadExcludingClause appends item to the permanent
// offload row's excluding/except list using its existing punctuation style.
// For comma/space lists that end with a terminal conjunction ("and"/"or"),
// item is inserted before the conjunction so tsOffloadExcludingRE continues
// to capture the full list.
func tsAppendToPermanentOffloadExcludingClause(doc, item string) string {
	lines := strings.Split(docsNormalizeEOL(doc), "\n")
	inSection := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			inSection = strings.Contains(trimmed, "GCS Offload")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		parts, ok := tsIsPermanentOffloadTableRow(line)
		if !ok {
			continue
		}
		m := tsOffloadExcludingRE.FindStringSubmatchIndex(parts[2])
		if m == nil {
			return doc
		}
		listText := parts[2][m[2]:m[3]]
		var updated string
		switch {
		case strings.Contains(listText, "/"):
			updated = listText + "/" + item
		default:
			if conj := tsOffloadTerminalConjunctionRE.FindStringIndex(listText); conj != nil {
				updated = listText[:conj[0]] + ", " + item + listText[conj[0]:]
			} else {
				updated = listText + ", " + item
			}
		}
		parts[2] = parts[2][:m[2]] + updated + parts[2][m[3]:]
		lines[i] = strings.Join(parts, "|")
		return strings.Join(lines, "\n")
	}
	return doc
}

func TestTroubleshootingDocsConformance(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	readme := docsNormalizeEOL(testsupport.ReadRepoText(t, readmeDocRelPath))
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

	t.Run("offload_error_classification_matches_code", func(t *testing.T) {
		for _, p := range troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("offload_eligibility_wording_matches_code", func(t *testing.T) {
		for _, p := range troubleshootingOffloadEligibilityProblems(troubleshootingDocRelPath, doc) {
			t.Error(p)
		}
	})

	t.Run("staged_contrib_readme_cross_links_troubleshooting", func(t *testing.T) {
		for _, p := range troubleshootingCrossLinkProblems(stagedAlpha) {
			t.Error(p)
		}
	})

	t.Run("readme_links_to_troubleshooting", func(t *testing.T) {
		for _, p := range troubleshootingReadmeLinkProblems(readme, doc) {
			t.Error(p)
		}
	})

	t.Run("crlf_normalization_passes", func(t *testing.T) {
		crlfReadme := strings.ReplaceAll(readme, "\n", "\r\n")
		crlfDoc := strings.ReplaceAll(doc, "\n", "\r\n")
		crlfStaged := strings.ReplaceAll(stagedAlpha, "\n", "\r\n")
		require.Empty(t, troubleshootingLinkProblems(repoRoot, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingMetricProblems(liveBQMetrics, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingConfigKeyProblems(inventoryKeys, liveStructKeys, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingCLIFlagProblems(cliFlags, troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingYAMLRecipeProblems(troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingOffloadEligibilityProblems(troubleshootingDocRelPath, crlfDoc))
		require.Empty(t, troubleshootingCrossLinkProblems(crlfStaged))
		require.Empty(t, troubleshootingReadmeLinkProblems(crlfReadme, crlfDoc))
	})
}

func TestTroubleshootingDocsConformanceRejectsMutations(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	baseReadme := docsNormalizeEOL(testsupport.ReadRepoText(t, readmeDocRelPath))
	baseDoc := docsNormalizeEOL(testsupport.ReadRepoText(t, troubleshootingDocRelPath))
	baseStaged := docsNormalizeEOL(testsupport.ReadRepoText(t, stagedAlphaDocRelPath))

	liveBQMetrics := tsLoadMetadataMetrics(t)
	inventoryKeys := tsLoadInventoryKeySet(t)
	liveStructKeys := exporterKeySet()
	cliFlags := tsLoadCLIFlags(t)

	allProblems := func(doc, staged, readme string) []string {
		var probs []string
		probs = append(probs, troubleshootingLinkProblems(repoRoot, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingMetricProblems(liveBQMetrics, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingConfigKeyProblems(inventoryKeys, liveStructKeys, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingCLIFlagProblems(cliFlags, troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingYAMLRecipeProblems(troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingOffloadEligibilityProblems(troubleshootingDocRelPath, doc)...)
		probs = append(probs, troubleshootingCrossLinkProblems(staged)...)
		probs = append(probs, troubleshootingReadmeLinkProblems(readme, doc)...)
		return probs
	}

	require.Empty(t, allProblems(baseDoc, baseStaged, baseReadme), "clean baseline must have zero problems")

	cases := []struct {
		name     string
		mutate   func(doc, staged string) (string, string)
		mutateRM func(readme string) string
		wantSubs string
		alsoWant []string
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
			name: "yaml_recipe_missing_batch_sizer_rejected_by_confmap_validate",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "        sizer: items\n", "", 1), staged
			},
			wantSubs: "exporters.bigquery confmap.Validate() failed",
		},
		{
			name: "yaml_recipe_named_bigquery_exporter_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				mut := strings.Replace(doc, "  bigquery:\n", "  bigquery/logs:\n", 1)
				mut = strings.Replace(mut, "        sizer: items\n", "", 1)
				return mut, staged
			},
			wantSubs: "exporters.bigquery/logs confmap.Validate() failed",
		},
		{
			name: "yaml_recipe_non_map_exporters_block_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return doc + "\n```yaml\nexporters:\n  - bigquery\n```\n", staged
			},
			wantSubs: "exporters block must be a YAML mapping",
		},
		{
			name: "yaml_recipe_unclosed_code_fence_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return doc + "\n```yaml\nexporters:\n  bigquery:\n    project: my-project\n", staged
			},
			wantSubs: "unclosed fenced code block",
		},
		{
			name: "yaml_recipe_unexpected_non_bigquery_exporter_key_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "  bigquery:\n", "  bigqurey:\n", 1), staged
			},
			wantSubs: `unexpected non-bigquery exporter key "bigqurey"`,
		},
		{
			name: "yaml_recipe_storage_extension_missing_from_extensions_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "  file_storage:\n", "  other_storage:\n", 1), staged
			},
			wantSubs: `references sending_queue.storage "file_storage" which is not defined under extensions`,
		},
		{
			name: "yaml_recipe_storage_extension_missing_from_service_extensions_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "  extensions: [file_storage]\n", "  extensions: []\n", 1), staged
			},
			wantSubs: `references sending_queue.storage "file_storage" which is not listed in service.extensions`,
		},
		{
			name: "offload_401_misclassified_as_permanent_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "`400`, `403`, `404`", "`401`/`403`/`404`", 1), staged
			},
			wantSubs: "permanent offload row must not classify HTTP 401 as permanent/quarantined",
		},
		{
			name: "offload_401_comma_separated_in_permanent_list_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return tsInsertIntoPermanentOffloadMeaning(doc, "`401`"), staged
			},
			wantSubs: "permanent offload row must not classify HTTP 401 as permanent/quarantined",
		},
		{
			name: "offload_401_dropped_from_excluding_clause_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return tsDropStatusFromOffloadExcludingClause(doc, 401), staged
			},
			wantSubs: "permanent offload row's excluding clause must name retryable HTTP 401",
		},
		{
			name: "offload_401_comma_listed_and_dropped_from_excluding_clause_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				mut := tsInsertIntoPermanentOffloadMeaning(doc, "`401`")
				mut = tsDropStatusFromOffloadExcludingClause(mut, 401)
				return mut, staged
			},
			wantSubs: "permanent offload row must not classify HTTP 401 as permanent/quarantined",
			alsoWant: []string{"permanent offload row's excluding clause must name retryable HTTP 401"},
		},
		{
			name: "offload_5xx_shorthand_in_permanent_list_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return tsInsertIntoPermanentOffloadMeaning(doc, "`5xx`"), staged
			},
			wantSubs: "permanent offload row must not classify HTTP 5xx as permanent/quarantined",
		},
		{
			name: "offload_500_599_range_in_permanent_list_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return tsInsertIntoPermanentOffloadMeaning(doc, "`500-599`"), staged
			},
			wantSubs: "permanent offload row must not classify HTTP 500 as permanent/quarantined",
			alsoWant: []string{"permanent offload row must not classify HTTP 599 as permanent/quarantined"},
		},
		{
			name: "offload_permanent_row_drops_non_http_class_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, ", `content_type_mismatch`)", ")", 1), staged
			},
			wantSubs: "permanent offload row missing content_type_mismatch",
		},
		{
			name: "offload_permanent_row_drops_invalid_argument_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, ", `invalid_argument`", "", 1), staged
			},
			wantSubs: "permanent offload row missing invalid_argument",
		},
		{
			name: "offload_permanent_row_drops_3xx_meaning_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				meaning := "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` " +
					"excluding `401`/`408`/`429`, or object integrity mismatches) " +
					"and routes affected rows to `otel_quarantine` instead of retrying."
				return tsSetPermanentOffloadMeaning(doc, meaning), staged
			},
			wantSubs: "permanent offload row must mention permanent HTTP 3xx",
		},
		{
			name: "offload_permanent_row_excludes_307_slash_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				mut, _ := tsReplacePermanentOffloadExcludingClause(doc, "excluding `401`/`408`/`429`/`307`")
				return mut, staged
			},
			wantSubs: "permanent offload row's excluding clause names HTTP 307, which internal/offload classifies as permanent",
		},
		{
			name: "offload_permanent_row_excludes_302_comma_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				mut, _ := tsReplacePermanentOffloadExcludingClause(doc, "excluding `401`, `408`, `429`, and `302`")
				return mut, staged
			},
			wantSubs: "permanent offload row's excluding clause names HTTP 302, which internal/offload classifies as permanent",
		},
		{
			name: "offload_permanent_row_excludes_3xx_keeps_cause_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return tsAppendToPermanentOffloadExcludingClause(doc, "`3xx`"), staged
			},
			wantSubs: "permanent offload row's excluding clause names HTTP 3xx, " +
				"which internal/offload classifies as permanent",
		},
		{
			name: "offload_permanent_row_excludes_3xx_without_cause_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				meaning := "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` " +
					"excluding `401`/`408`/`429`/`3xx`, or object integrity mismatches) " +
					"and routes affected rows to `otel_quarantine` instead of retrying."
				return tsSetPermanentOffloadMeaning(doc, meaning), staged
			},
			wantSubs: "permanent offload row's excluding clause names HTTP 3xx, " +
				"which internal/offload classifies as permanent",
			alsoWant: []string{"permanent offload row must mention permanent HTTP 3xx"},
		},
		{
			name: "offload_retryable_row_drops_request_canceled_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, ", `request_canceled`", "", 1), staged
			},
			wantSubs: "retryable offload row missing request_canceled",
		},
		{
			name: "offload_retryable_row_drops_unknown_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, ", `unknown`", "", 1), staged
			},
			wantSubs: "retryable offload row missing unknown",
		},
		{
			name: "offload_row_bytes_unqualified_metric_claim_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`, though quarantine can still upload a whole quarantined metric point as `payload_ref`")
				return re.ReplaceAllString(doc, "metric values are never offloaded"), staged
			},
			wantSubs: `reason="row_bytes" row must qualify metric offload`,
			alsoWant: []string{`reason="row_bytes" row must clarify "payload_ref"`},
		},
		{
			name: "offload_row_bytes_drops_log_bodies_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "large string/bytes attributes and log bodies up to", "large string/bytes attributes up to", 1), staged
			},
			wantSubs: `reason="row_bytes" row must clarify "log bodies"`,
		},
		{
			name: "offload_row_bytes_negated_span_fields_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "span names, status messages, and span event names are never offloaded", "span names, status messages, and span event names are also offloaded", 1), staged
			},
			wantSubs: `reason="row_bytes" row must state that span names, status messages, and span event names are never offloaded`,
		},
		{
			name: "offload_row_bytes_unqualified_event_names_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "span names, status messages, and span event names are never offloaded", "span names, status messages, and event names are never offloaded", 1), staged
			},
			wantSubs: `reason="row_bytes" row must clarify "span event names"`,
			alsoWant: []string{`reason="row_bytes" row must state that span names, status messages, and span event names are never offloaded`},
		},
		{
			name: "offload_value_size_drops_span_status_message_clarification_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "span names, status messages, and span event names are size-rejected before offload", "oversized fields are rejected", 1), staged
			},
			wantSubs: `reason="value_size" row must clarify "status messages"`,
			alsoWant: []string{`reason="value_size" row must note that non-offloadable span fields are size-rejected before offload`},
		},
		{
			name: "offload_value_size_negated_span_before_offload_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"span names, status messages, and span event names are size-rejected before offload",
					"span names, status messages, and span event names are not size-rejected before offload", 1), staged
			},
			wantSubs: `reason="value_size" row must note that non-offloadable span fields are size-rejected before offload`,
		},
		{
			name: "offload_value_size_unqualified_event_names_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"span names, status messages, and span event names are size-rejected before offload",
					"span names, status messages, and event names are size-rejected before offload", 1), staged
			},
			wantSubs: `reason="value_size" row must note that non-offloadable span fields are size-rejected before offload`,
		},
		{
			name: "offload_value_size_trailing_but_only_for_root_spans_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"span names, status messages, and span event names are size-rejected before offload",
					"span names, status messages, and span event names are size-rejected before offload, but only for root spans", 1), staged
			},
			wantSubs: `reason="value_size" row must note that non-offloadable span fields are size-rejected before offload`,
		},
		{
			name: "offload_row_bytes_mutated_offloadable_attributes_phrase_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"string/bytes attributes and log bodies",
					"string/bytes span names and log bodies", 1), staged
			},
			wantSubs: `reason="row_bytes" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_row_bytes_negated_offloadable_fields_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"move to Cloud Storage",
					"never move to Cloud Storage", 1), staged
			},
			wantSubs: `reason="row_bytes" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_value_size_negated_offloadable_fields_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"oversized string/bytes attributes and log bodies are offloaded instead of rejected",
					"oversized string/bytes attributes and log bodies are not offloaded instead of rejected", 1), staged
			},
			wantSubs: `reason="value_size" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_value_size_split_clause_span_fields_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"span names, status messages, and span event names are size-rejected before offload",
					"span names and status messages are offloaded, while span event names are size-rejected before offload", 1), staged
			},
			wantSubs: `reason="value_size" row must note that non-offloadable span fields are size-rejected before offload`,
		},
		{
			name: "offload_value_size_neither_nor_span_fields_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"span names, status messages, and span event names are size-rejected before offload",
					"neither span names, status messages, nor span event names are size-rejected before offload", 1), staged
			},
			wantSubs: `reason="value_size" row must note that non-offloadable span fields are size-rejected before offload`,
		},
		{
			name: "offload_value_size_quarantine_negated_metric_object_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`)",
					"(quarantine can still upload a span, not a metric point, as `payload_ref`)", 1), staged
			},
			wantSubs: `reason="value_size" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "offload_value_size_trailing_except_for_histograms_after_quarantine_paren_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`)",
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`), except for histograms", 1), staged
			},
			wantSubs: `reason="value_size" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "offload_value_size_trailing_but_not_after_paren_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`)",
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`), but not for histograms", 1), staged
			},
			wantSubs: `reason="value_size" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "offload_value_size_paren_semicolon_before_unless_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`)",
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`; see below) unless sampled", 1), staged
			},
			wantSubs: `reason="value_size" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_value_size_unbalanced_paren_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`),",
					"(quarantine can still upload a whole quarantined metric point as `payload_ref`,", 1), staged
			},
			wantSubs: `reason="value_size" row has unbalanced parentheses or inline code backticks`,
		},
		{
			name: "offload_row_bytes_reversed_metric_signal_offload_polarity_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "metric signal fields are also offloaded into `object_refs`"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_reversed_quarantine_metric_upload_polarity_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"though quarantine can still upload a whole quarantined metric point as `payload_ref`",
					"though quarantine cannot still upload a whole quarantined metric point as `payload_ref`", 1), staged
			},
			wantSubs: `reason="row_bytes" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "offload_value_size_reversed_metric_signal_offload_polarity_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile(`metric signal fields are (?:never|not) offloaded \(quarantine can still upload a whole quarantined metric point as ` + "`payload_ref`" + `\)`)
				return re.ReplaceAllString(doc, "metric signal fields are also offloaded (quarantine can still upload a whole quarantined metric point as `payload_ref`)"), staged
			},
			wantSubs: `reason="value_size" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_value_size_reversed_quarantine_metric_upload_polarity_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile(`metric signal fields are (?:never|not) offloaded \(quarantine can still upload a whole quarantined metric point as ` + "`payload_ref`" + `\)`)
				return re.ReplaceAllString(doc, "metric signal fields are never offloaded (quarantine cannot still upload a whole quarantined metric point as `payload_ref`)"), staged
			},
			wantSubs: `reason="value_size" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "offload_value_size_leading_negation_no_oversized_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"oversized string/bytes attributes and log bodies are offloaded",
					"no oversized string/bytes attributes and log bodies are offloaded", 1), staged
			},
			wantSubs: `reason="value_size" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_value_size_leading_narrowing_some_string_bytes_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"so oversized string/bytes",
					"so some string/bytes", 1), staged
			},
			wantSubs: `reason="value_size" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_value_size_trailing_exception_instead_of_rejected_unless_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"are offloaded instead of rejected",
					"are offloaded instead of rejected unless compressed", 1), staged
			},
			wantSubs: `reason="value_size" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_value_size_that_fronted_negation_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"so oversized string/bytes attributes and log bodies are offloaded",
					"never assume that oversized string/bytes attributes and log bodies are offloaded", 1), staged
			},
			wantSubs: `reason="value_size" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_row_bytes_leading_negation_no_large_attributes_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"large string/bytes attributes and log bodies up to",
					"no large string/bytes attributes and log bodies up to", 1), staged
			},
			wantSubs: `reason="row_bytes" row must clarify that string/bytes attributes and log bodies are offload-eligible`,
		},
		{
			name: "offload_row_bytes_leading_narrowing_only_numeric_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "only numeric metric signal fields are not offloaded into `object_refs`"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_leading_narrowing_some_metric_fields_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("; metric signal fields are (?:never|not) offloaded into")
				return re.ReplaceAllString(doc, "; some metric signal fields are never offloaded into"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_comma_fronted_exception_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "except for histograms, metric signal fields are not offloaded into `object_refs`"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_trailing_exception_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "metric signal fields are not offloaded into `object_refs` except when large"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_trailing_exception_only_when_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "metric signal fields are not offloaded into `object_refs` only when small"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_comma_trailing_exception_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "metric signal fields are not offloaded into `object_refs`, except histograms"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_paren_trailing_exception_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "metric signal fields are not offloaded (except histograms) into `object_refs`"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_trailing_excluding_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile("metric signal fields are (?:never|not) offloaded into `object_refs`")
				return re.ReplaceAllString(doc, "metric signal fields are not offloaded into `object_refs`, excluding histograms"), staged
			},
			wantSubs: `reason="row_bytes" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_value_size_leading_narrowing_only_numeric_metrics_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile(`metric signal fields are (?:never|not) offloaded \(quarantine`)
				return re.ReplaceAllString(doc, "only numeric metric signal fields are not offloaded (quarantine"), staged
			},
			wantSubs: `reason="value_size" row must state that metric signal fields are never offloaded`,
		},
		{
			name: "offload_row_bytes_leading_negation_no_quarantine_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"though quarantine can still upload a whole quarantined metric point as `payload_ref`",
					"though no quarantine can still upload a whole quarantined metric point as `payload_ref`", 1), staged
			},
			wantSubs: `reason="row_bytes" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "offload_retryable_row_unscoped_retry_promise_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"For span/log field uploads, these errors are **retryable**",
					"These errors are **retryable**", 1), staged
			},
			wantSubs: "retryable offload row must scope its retry/no-quarantine promise to span/log field uploads",
		},
		{
			name: "offload_retryable_row_leading_except_for_span_log_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"For span/log field uploads, these errors",
					"Except for span/log field uploads, these errors", 1), staged
			},
			wantSubs: "retryable offload row must scope its retry/no-quarantine promise to span/log field uploads",
		},
		{
			name: "offload_retryable_row_trailing_unless_span_log_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"written to `otel_quarantine`;",
					"written to `otel_quarantine` unless retries are exhausted;", 1), staged
			},
			wantSubs: "retryable offload row must scope its retry/no-quarantine promise to span/log field uploads",
		},
		{
			name: "offload_retryable_row_unconditional_all_offload_errors_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"`retry_on_failure.max_elapsed_time` expires.",
					"`retry_on_failure.max_elapsed_time` expires. All offload errors are retryable.", 1), staged
			},
			wantSubs: "retryable offload row must not promise unconditional retries for all offload errors/uploads",
		},
		{
			name: "offload_retryable_row_inverted_not_retryable_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"For span/log field uploads, these errors are **retryable** and are **not** written to `otel_quarantine`",
					"For span/log field uploads, these errors are **not retryable** and are written to `otel_quarantine`", 1), staged
			},
			wantSubs: "retryable offload row must scope its retry/no-quarantine promise to span/log field uploads",
		},
		{
			name: "offload_retryable_row_drops_quarantine_fallback_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					" A failed quarantine upload (for example, an oversized metric point via `OffloadQuarantine`) can also increment this counter without triggering an export retry, falling back to an inline (possibly truncated) `raw_payload` in `otel_quarantine`. Complete fallback rows still require replay, but when `raw_payload` is truncated (noted in `error_message` as `raw_payload truncated to ...`), it keeps only a prefix that `bq-quarantine-replay` cannot decode; recover incomplete records from the original telemetry source.",
					"", 1), staged
			},
			wantSubs: "retryable offload row must note that a failed quarantine upload can still increment the counter",
		},
		{
			name: "offload_retryable_row_leading_no_failed_quarantine_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"A failed quarantine upload (for example",
					"No failed quarantine upload (for example", 1), staged
			},
			wantSubs: "retryable offload row must note that a failed quarantine upload can still increment the counter",
		},
		{
			name: "offload_retryable_row_drops_possibly_truncated_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"falling back to an inline (possibly truncated) `raw_payload`",
					"falling back to an inline `raw_payload`", 1), staged
			},
			wantSubs: "retryable offload row must note that a failed quarantine upload can still increment the counter",
		},
		{
			name: "offload_retryable_row_trailing_only_if_quarantine_fallback_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"`raw_payload` in `otel_quarantine`.",
					"`raw_payload` in `otel_quarantine` only if the row budget allows.", 1), staged
			},
			wantSubs: "retryable offload row must note that a failed quarantine upload can still increment the counter",
		},
		{
			name: "offload_retryable_row_inverted_quarantine_fallback_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"A failed quarantine upload (for example, an oversized metric point via `OffloadQuarantine`) can also increment this counter without triggering an export retry, falling back to an inline (possibly truncated) `raw_payload`",
					"A failed quarantine upload never falls back to an inline (possibly truncated) `raw_payload`", 1), staged
			},
			wantSubs: "retryable offload row must note that a failed quarantine upload can still increment the counter",
		},
		{
			name: "offload_retryable_row_drops_truncated_recovery_caveat_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"falling back to an inline (possibly truncated) `raw_payload` in `otel_quarantine`. Complete fallback rows still require replay, but when `raw_payload` is truncated (noted in `error_message` as `raw_payload truncated to ...`), it keeps only a prefix that `bq-quarantine-replay` cannot decode; recover incomplete records from the original telemetry source.",
					"falling back to an inline (possibly truncated) `raw_payload` in `otel_quarantine` that still requires replay.", 1), staged
			},
			wantSubs: "retryable offload row must not claim a possibly truncated fallback raw_payload still requires replay without noting undecodable truncation",
			alsoWant: []string{
				"retryable offload row must point to the raw_payload truncation note in error_message",
				"retryable offload row must warn that a truncated fallback raw_payload keeps only a prefix that replay cannot decode",
				"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source",
			},
		},
		{
			name: "offload_retryable_row_drops_error_message_truncation_note_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					" (noted in `error_message` as `raw_payload truncated to ...`)",
					"", 1), staged
			},
			wantSubs: "retryable offload row must point to the raw_payload truncation note in error_message",
		},
		{
			name: "offload_retryable_row_claims_truncated_prefix_can_decode_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"`bq-quarantine-replay` cannot decode",
					"`bq-quarantine-replay` can decode", 1), staged
			},
			wantSubs: "retryable offload row must warn that a truncated fallback raw_payload keeps only a prefix that replay cannot decode",
		},
		{
			name: "offload_retryable_row_drops_original_source_recovery_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"; recover incomplete records from the original telemetry source",
					"", 1), staged
			},
			wantSubs: "retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source",
		},
		{
			name: "offload_retryable_row_negated_do_not_recover_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"; recover incomplete records from the original telemetry source",
					"; do not recover incomplete records from the original telemetry source", 1), staged
			},
			wantSubs: "retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source",
		},
		{
			name: "offload_retryable_row_conditional_only_if_retries_remain_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"; recover incomplete records from the original telemetry source",
					"; recover incomplete records only if retries remain from the original telemetry source", 1), staged
			},
			wantSubs: "retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source",
		},
		{
			name: "offload_value_size_quarantine_can_not_upload_polarity_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				re := regexp.MustCompile(`metric signal fields are (?:never|not) offloaded \(quarantine can still upload a whole quarantined metric point as ` + "`payload_ref`" + `\)`)
				return re.ReplaceAllString(doc, "metric signal fields are never offloaded (quarantine can not upload a whole quarantined metric point as `payload_ref`)"), staged
			},
			wantSubs: `reason="value_size" row must note that quarantine can upload a metric point as payload_ref`,
		},
		{
			name: "yaml_recipe_create_time_partition_granularity_without_auto_create_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "      table: otel_logs\n", "      table: otel_logs\n      partition_granularity: HOUR\n", 1), staged
			},
			wantSubs: "exporters.bigquery sets create-time-only logs.partition_granularity without auto_create.tables: true",
		},
		{
			name: "yaml_recipe_create_time_quarantine_expiration_without_auto_create_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "      table: otel_quarantine\n", "      table: otel_quarantine\n      partition_expiration_days: 30\n", 1), staged
			},
			wantSubs: "exporters.bigquery sets create-time-only quarantine.partition_expiration_days without auto_create.tables: true",
		},
		{
			name: "yaml_recipe_with_receivers_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "```yaml\nexporters:\n", "```yaml\nreceivers:\n  otlp: {}\n\nexporters:\n", 1), staged
			},
			wantSubs: "recipe defines receivers; recipes are exporter-only snippets",
		},
		{
			name: "yaml_recipe_with_service_pipelines_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc, "  extensions: [file_storage]\n", "  extensions: [file_storage]\n  pipelines:\n    logs:\n      exporters: [bigquery]\n", 1), staged
			},
			wantSubs: "recipe defines service.pipelines; recipes are exporter-only snippets",
		},
		{
			name: "quarantine_replay_input_combined_with_bq_source_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"  -checkpoint-file=/tmp/quarantine-replay.ckpt\n",
					"  -checkpoint-file=/tmp/quarantine-replay.ckpt \\\n  -input=/tmp/quarantine.jsonl\n", 1), staged
			},
			wantSubs: "bq-quarantine-replay combines -input with -bq-project",
			alsoWant: []string{"combines -input with -bq-dataset", "combines -input with -bq-table"},
		},
		{
			name: "quarantine_replay_go_run_input_combined_with_bq_source_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				mut := strings.Replace(doc, "bq-quarantine-replay \\\n  -bq-project=my-project \\\n  -bq-dataset=otel \\\n  -bq-table=otel_quarantine \\\n  -signal=spans,logs", "go run ./cmd/bq-quarantine-replay \\\n  -bq-project=my-project \\\n  -bq-dataset=otel \\\n  -bq-table=otel_quarantine \\\n  -signal=spans,logs", 1)
				return strings.Replace(mut,
					"  -checkpoint-file=/tmp/quarantine-replay.ckpt\n",
					"  -checkpoint-file=/tmp/quarantine-replay.ckpt \\\n  -input=/tmp/quarantine.jsonl\n", 1), staged
			},
			wantSubs: "bq-quarantine-replay combines -input with -bq-project",
			alsoWant: []string{"combines -input with -bq-dataset", "combines -input with -bq-table"},
		},
		{
			name: "quarantine_replay_output_combined_with_otlp_endpoint_fails_closed",
			mutate: func(doc, staged string) (string, string) {
				return strings.Replace(doc,
					"  -otlp-endpoint=http://localhost:4318 \\\n",
					"  -otlp-endpoint=http://localhost:4318 \\\n  -output=/tmp/replayed.jsonl \\\n", 1), staged
			},
			wantSubs: "bq-quarantine-replay combines -output with -otlp-endpoint",
		},
		{
			name: "staged_contrib_readme_missing_troubleshooting_link",
			mutate: func(doc, staged string) (string, string) {
				return doc, strings.ReplaceAll(staged, troubleshootingContribURL, "https://example.invalid/removed")
			},
			wantSubs: "missing link to " + troubleshootingContribURL,
		},
		{
			name: "readme_missing_all_troubleshooting_links",
			mutateRM: func(readme string) string {
				return strings.ReplaceAll(readme, troubleshootingDocRelPath, "docs/removed.md")
			},
			wantSubs: "missing top-level navigation link to " + troubleshootingDocRelPath,
			alsoWant: []string{"missing operational/error-recovery link to " + troubleshootingDocRelPath},
		},
		{
			name: "readme_missing_top_level_troubleshooting_link",
			mutateRM: func(readme string) string {
				head, tail, ok := strings.Cut(readme, "## Configuration")
				if !ok {
					return readme
				}
				return strings.ReplaceAll(head, troubleshootingDocRelPath, "docs/removed.md") + "## Configuration" + tail
			},
			wantSubs: "missing top-level navigation link to " + troubleshootingDocRelPath,
		},
		{
			name: "readme_missing_operational_troubleshooting_link",
			mutateRM: func(readme string) string {
				head, tail, ok := strings.Cut(readme, "## Configuration")
				if !ok {
					return readme
				}
				return head + "## Configuration" + strings.ReplaceAll(tail, troubleshootingDocRelPath, "docs/removed.md")
			},
			wantSubs: "missing operational/error-recovery link to " + troubleshootingDocRelPath,
		},
		{
			name: "readme_troubleshooting_link_broken_anchor",
			mutateRM: func(readme string) string {
				return strings.Replace(readme, troubleshootingDocRelPath+"#startup-403-404-iam-cmek-and-vpc-sc-errors", troubleshootingDocRelPath+"#no-such-troubleshooting-section", 1)
			},
			wantSubs: "points to missing heading anchor #no-such-troubleshooting-section in " + troubleshootingDocRelPath,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutDoc, mutStaged := baseDoc, baseStaged
			if tc.mutate != nil {
				mutDoc, mutStaged = tc.mutate(baseDoc, baseStaged)
			}
			mutReadme := baseReadme
			if tc.mutateRM != nil {
				mutReadme = tc.mutateRM(baseReadme)
			}
			require.Truef(t, mutDoc != baseDoc || mutStaged != baseStaged || mutReadme != baseReadme, "mutation %s did not change input", tc.name)
			probs := allProblems(mutDoc, mutStaged, mutReadme)
			for _, want := range append([]string{tc.wantSubs}, tc.alsoWant...) {
				if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, want) }) {
					t.Fatalf("expected problem containing %q, got %v", want, probs)
				}
			}
		})
	}
}

func TestTroubleshootingYAMLRecipeScannerEdgeCases(t *testing.T) {
	validRecipe := "```yaml\nexporters:\n  bigquery:\n    project: my-project\n    dataset: otel\n```\n"
	fiveValid := strings.Repeat(validRecipe, 5)

	t.Run("named_bigquery_exporter_valid_passes", func(t *testing.T) {
		namedValid := "```yaml\nexporters:\n  bigquery/prod:\n    project: my-project\n    dataset: otel\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", strings.Repeat(namedValid, 5))
		require.Empty(t, probs)
	})

	t.Run("named_bigquery_exporter_unknown_key_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  bigquery/prod:\n    project: my-project\n    dataset: otel\n    unknown_key: true\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "exporters.bigquery/prod unmarshal failed")
		}), "got %v", probs)
	})

	t.Run("named_bigquery_exporter_empty_suffix_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  bigquery/:\n    project: my-project\n    dataset: otel\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, `invalid named exporter key "bigquery/"`)
		}), "got %v", probs)
	})

	t.Run("named_bigquery_exporter_non_map_value_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  bigquery/prod: true\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "exporters.bigquery/prod must be a YAML mapping")
		}), "got %v", probs)
	})

	t.Run("non_map_exporters_sequence_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  - bigquery\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "exporters block must be a YAML mapping")
		}), "got %v", probs)
	})

	t.Run("non_map_exporters_null_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "exporters block must be a YAML mapping")
		}), "got %v", probs)
	})

	t.Run("unclosed_fence_after_valid_recipes_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  bigquery:\n    project: my-project\n    unknown_key: true\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "unclosed fenced code block")
		}), "got %v", probs)
	})

	t.Run("unexpected_non_bigquery_exporter_typo_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  bigqurey:\n    project: my-project\n    dataset: otel\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, `unexpected non-bigquery exporter key "bigqurey"`)
		}), "got %v", probs)
	})

	t.Run("empty_exporters_mapping_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters: {}\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "exporters block must not be empty")
		}), "got %v", probs)
	})

	t.Run("storage_extension_missing_blocks_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nexporters:\n  bigquery:\n    project: my-project\n    dataset: otel\n    sending_queue:\n      enabled: true\n      storage: file_storage\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "without a top-level extensions mapping")
		}), "got %v", probs)
		require.Truef(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "without a service.extensions list")
		}), "got %v", probs)
	})

	createTimeRecipe := func(autoCreate string) string {
		return "```yaml\nexporters:\n  bigquery:\n    project: my-project\n    dataset: otel\n" + autoCreate +
			"    traces:\n      search_index:\n        columns: [trace_id, span_id]\n" +
			"    logs:\n      partition_granularity: HOUR\n" +
			"    quarantine:\n      enabled: true\n      partition_expiration_days: 30\n```\n"
	}

	t.Run("create_time_table_keys_without_auto_create_tables_fail_closed", func(t *testing.T) {
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", fiveValid+createTimeRecipe(""))
		for _, key := range []string{"traces.search_index", "logs.partition_granularity", "quarantine.partition_expiration_days"} {
			tsRequireProblem(t, probs, "exporters.bigquery sets create-time-only "+key+" without auto_create.tables: true")
		}
	})

	t.Run("create_time_table_keys_with_auto_create_tables_pass", func(t *testing.T) {
		require.Empty(t, troubleshootingYAMLRecipeProblems("synthetic.md", fiveValid+createTimeRecipe("    auto_create:\n      tables: true\n")))
	})

	t.Run("create_time_table_keys_are_exporter_config_keys", func(t *testing.T) {
		live := exporterKeySet()
		for _, key := range tsCreateTimeOnlyTableKeys() {
			require.Truef(t, isValidDocumentedConfigToken(live, key), "create-time-only key %q is not an exporter config key", key)
		}
	})

	t.Run("full_collector_config_recipe_fails_closed", func(t *testing.T) {
		doc := fiveValid + "```yaml\nreceivers:\n  otlp:\n    protocols:\n      grpc: {}\nexporters:\n  bigquery:\n    project: my-project\n    dataset: otel\nservice:\n  pipelines:\n    traces:\n      receivers: [otlp]\n      exporters: [bigquery]\n```\n"
		probs := troubleshootingYAMLRecipeProblems("synthetic.md", doc)
		tsRequireProblem(t, probs, "synthetic.md:32: recipe defines receivers")
		tsRequireProblem(t, probs, "synthetic.md:32: recipe defines service.pipelines")
	})
}

// tsRequireProblem fails the test unless some problem contains want.
func tsRequireProblem(t *testing.T, probs []string, want string) {
	t.Helper()
	require.Truef(t, slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, want) }),
		"want a problem containing %q, got %v", want, probs)
}

// TestTroubleshootingOffloadClassificationSeparatorAgnostic proves the offload
// table checks read status lists however they are punctuated, guard 5xx/4xx
// shorthand wildcards, and verify non-HTTP classes derived from internal/offload.
func TestTroubleshootingOffloadClassificationSeparatorAgnostic(t *testing.T) {
	type offloadRows struct {
		permanentClasses, permanentMeaning, retryableClasses, retryableMeaning string
	}
	base := offloadRows{
		permanentClasses: "`class=\"http_400\"`, `http_403`, `http_404`, `http_4xx`, " +
			"`invalid_argument`, `md5_mismatch`, `size_mismatch`, `content_type_mismatch`",
		permanentMeaning: "GCS upload failed permanently (refused `3xx` redirects recorded as " +
			"`invalid_argument`, `400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`, " +
			"or object integrity mismatches) and routes affected rows to `otel_quarantine` instead of retrying.",
		retryableClasses: "`class=\"http_401\"`, `http_408`, `http_429`, `http_5xx`, `request_canceled`, `unknown`",
		retryableMeaning: "Transient GCS offload failure (`401`, `408`, `429`, `5xx`, or timeouts). For span/log field uploads, these errors are **retryable** and are **not** written to `otel_quarantine`. A failed quarantine upload can also increment this counter and fall back to an inline (possibly truncated) `raw_payload`. Complete fallback rows still require replay, but when `raw_payload` is truncated (noted in `error_message` as `raw_payload truncated to ...`), it keeps only a prefix that `bq-quarantine-replay` cannot decode; recover incomplete records from the original telemetry source.",
	}
	section := func(r offloadRows) string {
		return "## Oversize Rows and GCS Offload Tuning\n\n" +
			"| Metric / reason | Meaning | Remediation |\n" +
			"| --- | --- | --- |\n" +
			"| `otelcol_exporter_bigquery_offload_errors` (" + r.permanentClasses + ") and `otelcol_exporter_bigquery_rejected_rows` (`reason=\"offload_permanent\"`) | " + r.permanentMeaning + " | Fix the bucket. |\n" +
			"| `otelcol_exporter_bigquery_offload_errors` (" + r.retryableClasses + ") without `reason=\"offload_permanent\"` | " + r.retryableMeaning + " | Check credentials. |\n"
	}
	const (
		permanent401  = "permanent offload row must not classify HTTP 401 as permanent/quarantined"
		permanent5xx  = "permanent offload row must not classify HTTP 5xx as permanent/quarantined"
		unexcluded401 = "permanent offload row's excluding clause must name retryable HTTP 401"
	)
	cases := []struct {
		name   string
		mutate func(r *offloadRows)
		want   []string // empty: the section must pass
	}{
		{name: "slash_separated_excluding_clause_passes", mutate: func(*offloadRows) {}},
		{name: "comma_separated_excluding_clause_passes", mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, `400`, `403`, " +
				"`404`, or other `4xx` excluding `401`, `408`, and `429`) and routes rows to `otel_quarantine`."
		}},
		{name: "plain_or_separated_except_clause_passes", mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (refused 3xx redirects, 400, 403, 404, " +
				"or any other 4xx except 401, 408, or 429) and routes rows to otel_quarantine."
		}},
		{name: "space_separated_backtick_codes_pass", mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, `400` `403` `404` " +
				"and other `4xx` excluding retryable `401` `408` `429`) and routes rows to `otel_quarantine`."
		}},
		{name: "outer_307_after_closed_comma_excluding_clause_passes", mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` " +
				"excluding `401`, `408`, and `429`, or `307`) and routes rows to `otel_quarantine`."
		}},
		{name: "slash_excluded_retryable_503_passes", mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, `400`, `403`, " +
				"`404`, other `4xx` excluding `401`/`408`/`429`/`503`) and routes rows to `otel_quarantine`."
		}},
		{name: "class_list_with_conjunction_passes", mutate: func(r *offloadRows) {
			r.permanentClasses = "`class=\"http_400\"`, `http_403`, `http_404`, `http_4xx`, " +
				"`invalid_argument`, `md5_mismatch`, `size_mismatch`, and `content_type_mismatch`"
		}},
		{
			name: "permanent_meaning_drops_3xx_fails",
			want: []string{"permanent offload row must mention permanent HTTP 3xx"},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, " +
					"other `4xx` excluding `401`/`408`/`429`) and routes rows to `otel_quarantine`."
			},
		},
		{
			name: "slash_excluded_permanent_307_fails",
			want: []string{
				"permanent offload row's excluding clause names HTTP 307, " +
					"which internal/offload classifies as permanent",
			},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, " +
					"`400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`/`307`) " +
					"and routes rows to `otel_quarantine`."
			},
		},
		{
			name: "comma_excluded_permanent_302_fails",
			want: []string{
				"permanent offload row's excluding clause names HTTP 302, " +
					"which internal/offload classifies as permanent",
			},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, " +
					"`400`, `403`, `404`, other `4xx` excluding `401`, `408`, `429`, and `302`) " +
					"and routes rows to `otel_quarantine`."
			},
		},
		{
			name: "slash_excluded_3xx_wildcard_keeps_cause_fails",
			want: []string{
				"permanent offload row's excluding clause names HTTP 3xx, " +
					"which internal/offload classifies as permanent",
			},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, " +
					"`400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`/`3xx`) " +
					"and routes rows to `otel_quarantine`."
			},
		},
		{
			name: "slash_excluded_3xx_wildcard_drops_cause_fails",
			want: []string{
				"permanent offload row's excluding clause names HTTP 3xx, " +
					"which internal/offload classifies as permanent",
				"permanent offload row must mention permanent HTTP 3xx",
			},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, " +
					"other `4xx` excluding `401`/`408`/`429`/`3xx`) and routes rows to `otel_quarantine`."
			},
		},
		{
			name: "comma_excluded_3xx_wildcard_drops_cause_fails",
			want: []string{
				"permanent offload row's excluding clause names HTTP 3xx, " +
					"which internal/offload classifies as permanent",
				"permanent offload row must mention permanent HTTP 3xx",
			},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, " +
					"other `4xx` excluding `401`, `408`, `429`, and `3xx`) " +
					"and routes rows to `otel_quarantine`."
			},
		},
		{name: "comma_separated_401_in_permanent_list_fails", want: []string{permanent401}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `401`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`) and routes rows to `otel_quarantine`."
		}},
		{name: "slash_separated_401_in_permanent_list_fails", want: []string{permanent401}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`/`401`/`403`/`404`, other `4xx` excluding `401`/`408`/`429`) and routes rows to `otel_quarantine`."
		}},
		{name: "or_separated_401_in_permanent_list_fails", want: []string{permanent401}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (400, 403, 404, or 401, or any other 4xx except 401, 408, or 429) and routes rows to otel_quarantine."
		}},
		{name: "5xx_shorthand_in_permanent_list_fails", want: []string{permanent5xx}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`, `5xx`, or object integrity mismatches) and routes rows to `otel_quarantine`."
		}},
		{name: "uppercase_5XX_slash_with_4xx_in_permanent_list_fails", want: []string{permanent5xx}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx`/`5XX` excluding `401`/`408`/`429`) and routes rows to `otel_quarantine`."
		}},
		{name: "500_to_599_range_in_permanent_list_fails", want: []string{
			"permanent offload row must not classify HTTP 500 as permanent/quarantined",
			"permanent offload row must not classify HTTP 599 as permanent/quarantined",
		}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`, or `500-599`) and routes rows to `otel_quarantine`."
		}},
		{name: "503_after_comma_excluding_clause_in_permanent_list_fails", want: []string{
			"permanent offload row must not classify HTTP 503 as permanent/quarantined",
		}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` excluding `401`, `408`, and `429`, or `503`) and routes rows to `otel_quarantine`."
		}},
		{
			name: "503_after_unclosed_comma_excluding_clause_in_permanent_list_fails",
			want: []string{
				"permanent offload row must not classify HTTP 503 as permanent/quarantined",
			},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, " +
					"`400`, `403`, `404`, other `4xx` excluding `401`, `408`, `429`, or `503`) " +
					"and routes rows to `otel_quarantine`."
			},
		},
		{
			name: "5xx_after_unclosed_comma_excluding_clause_in_permanent_list_fails",
			want: []string{permanent5xx},
			mutate: func(r *offloadRows) {
				r.permanentMeaning = "GCS upload failed permanently (refused `3xx` redirects, " +
					"`400`, `403`, `404`, other `4xx` excluding `401`, `408`, `429`, or `5xx`) " +
					"and routes rows to `otel_quarantine`."
			},
		},
		{name: "http_5xx_class_in_permanent_meaning_fails", want: []string{permanent5xx}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`, or `http_5xx`) and routes rows to `otel_quarantine`."
		}},
		{name: "401_dropped_from_excluding_clause_fails", want: []string{unexcluded401}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, other `4xx` excluding `408`/`429`) and routes rows to `otel_quarantine`."
		}},
		{name: "401_comma_listed_and_dropped_from_excluding_clause_fails", want: []string{permanent401, unexcluded401}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `401`, `403`, `404`, other `4xx` excluding `408`/`429`) and routes rows to `otel_quarantine`."
		}},
		{name: "excluding_clause_removed_fails", want: []string{"permanent offload row must name the retryable 4xx statuses [401 408 429] in an excluding clause"}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, or other `4xx`) and routes rows to `otel_quarantine`."
		}},
		{name: "429_dropped_from_comma_separated_excluding_clause_fails", want: []string{"permanent offload row's excluding clause must name retryable HTTP 429"}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `403`, `404`, or other `4xx` excluding `401`, `408`) and routes rows to `otel_quarantine`."
		}},
		{name: "permanent_403_moved_into_excluding_clause_fails", want: []string{
			"permanent offload row's excluding clause names HTTP 403, which internal/offload classifies as permanent",
			"permanent offload row must name permanent HTTP 403 outside its excluding clause",
		}, mutate: func(r *offloadRows) {
			r.permanentMeaning = "GCS upload failed permanently (`400`, `404`, other `4xx` excluding `401`/`403`/`408`/`429`) and routes rows to `otel_quarantine`."
		}},
		{name: "http_401_class_in_permanent_row_fails", want: []string{permanent401}, mutate: func(r *offloadRows) {
			r.permanentClasses += ", `http_401`"
		}},
		{name: "permanent_row_missing_http_4xx_fails", want: []string{"permanent offload row missing http_4xx"}, mutate: func(r *offloadRows) {
			r.permanentClasses = strings.Replace(r.permanentClasses, ", `http_4xx`", "", 1)
		}},
		{name: "permanent_row_missing_md5_mismatch_fails", want: []string{"permanent offload row missing md5_mismatch"}, mutate: func(r *offloadRows) {
			r.permanentClasses = strings.Replace(r.permanentClasses, ", `md5_mismatch`", "", 1)
		}},
		{name: "permanent_row_missing_size_mismatch_fails", want: []string{"permanent offload row missing size_mismatch"}, mutate: func(r *offloadRows) {
			r.permanentClasses = strings.Replace(r.permanentClasses, ", `size_mismatch`", "", 1)
		}},
		{name: "permanent_row_missing_content_type_mismatch_fails", want: []string{"permanent offload row missing content_type_mismatch"}, mutate: func(r *offloadRows) {
			r.permanentClasses = strings.Replace(r.permanentClasses, ", `content_type_mismatch`", "", 1)
		}},
		{
			name: "permanent_row_missing_invalid_argument_fails",
			want: []string{"permanent offload row missing invalid_argument"},
			mutate: func(r *offloadRows) {
				r.permanentClasses = strings.Replace(r.permanentClasses, ", `invalid_argument`", "", 1)
			},
		},
		{name: "permanent_row_lists_request_canceled_fails", want: []string{"permanent offload row must not classify request_canceled as permanent/quarantined"}, mutate: func(r *offloadRows) {
			r.permanentClasses += ", `request_canceled`"
		}},
		{name: "unknown_class_in_permanent_row_fails", want: []string{"permanent offload row lists unknown offload class http_499"}, mutate: func(r *offloadRows) {
			r.permanentClasses += ", `http_499`"
		}},
		{name: "typo_non_http_class_in_permanent_row_fails", want: []string{"permanent offload row lists unknown offload class size_mismtach", "permanent offload row missing size_mismatch"}, mutate: func(r *offloadRows) {
			r.permanentClasses = strings.Replace(r.permanentClasses, "size_mismatch", "size_mismtach", 1)
		}},
		{name: "retryable_row_lists_permanent_class_fails", want: []string{"retryable offload row must not list permanent class http_403"}, mutate: func(r *offloadRows) {
			r.retryableClasses += ", `http_403`"
		}},
		{name: "retryable_row_lists_permanent_non_http_class_fails", want: []string{"retryable offload row must not list permanent class md5_mismatch"}, mutate: func(r *offloadRows) {
			r.retryableClasses += ", `md5_mismatch`"
		}},
		{
			name: "retryable_row_lists_invalid_argument_fails",
			want: []string{"retryable offload row must not list permanent class invalid_argument"},
			mutate: func(r *offloadRows) {
				r.retryableClasses += ", `invalid_argument`"
			},
		},
		{
			name: "retryable_meaning_3xx_shorthand_fails",
			want: []string{"retryable offload row must not describe HTTP 3xx as retryable"},
			mutate: func(r *offloadRows) {
				r.retryableMeaning = strings.Replace(r.retryableMeaning, "`5xx`", "`3xx`, `5xx`", 1)
			},
		},
		{
			name: "retryable_meaning_307_fails",
			want: []string{"retryable offload row must not describe permanent HTTP 307 as retryable"},
			mutate: func(r *offloadRows) {
				r.retryableMeaning = strings.Replace(r.retryableMeaning, "`5xx`", "`307`, `5xx`", 1)
			},
		},
		{name: "http_4xx_class_in_retryable_meaning_fails", want: []string{"retryable offload row must not describe permanent class http_4xx as retryable"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "`5xx`", "`5xx`, `HTTP_4XX`", 1)
		}},
		{name: "retryable_meaning_unscoped_retry_promise_fails", want: []string{"retryable offload row must scope its retry/no-quarantine promise to span/log field uploads"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "For span/log field uploads, these errors", "These errors", 1)
		}},
		{name: "retryable_meaning_trailing_unless_on_span_log_fails", want: []string{"retryable offload row must scope its retry/no-quarantine promise to span/log field uploads"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "written to `otel_quarantine`.", "written to `otel_quarantine` unless retries are exhausted.", 1)
		}},
		{name: "retryable_meaning_unconditional_all_offload_errors_fails", want: []string{"retryable offload row must not promise unconditional retries for all offload errors/uploads"}, mutate: func(r *offloadRows) {
			r.retryableMeaning += " All offload errors are retryable."
		}},
		{name: "retryable_meaning_inverted_not_retryable_fails", want: []string{"retryable offload row must scope its retry/no-quarantine promise to span/log field uploads"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "these errors are **retryable** and are **not** written to `otel_quarantine`", "these errors are **not retryable** and are written to `otel_quarantine`", 1)
		}},
		{name: "retryable_meaning_missing_quarantine_fallback_fails", want: []string{"retryable offload row must note that a failed quarantine upload can still increment the counter"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, " A failed quarantine upload can also increment this counter and fall back to an inline (possibly truncated) `raw_payload`.", "", 1)
		}},
		{name: "retryable_meaning_trailing_only_if_on_quarantine_fallback_fails", want: []string{"retryable offload row must note that a failed quarantine upload can still increment the counter"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "an inline (possibly truncated) `raw_payload`.", "an inline (possibly truncated) `raw_payload` in `otel_quarantine` only if the row budget allows.", 1)
		}},
		{name: "retryable_meaning_inverted_quarantine_fallback_fails", want: []string{"retryable offload row must note that a failed quarantine upload can still increment the counter"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "A failed quarantine upload can also increment this counter and fall back", "A failed quarantine upload triggers an export retry instead of falling back", 1)
		}},
		{name: "retryable_meaning_missing_error_message_truncation_note_fails", want: []string{"retryable offload row must point to the raw_payload truncation note in error_message"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, " (noted in `error_message` as `raw_payload truncated to ...`)", "", 1)
		}},
		{name: "retryable_meaning_claims_truncated_prefix_can_decode_fails", want: []string{"retryable offload row must warn that a truncated fallback raw_payload keeps only a prefix that replay cannot decode"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "`bq-quarantine-replay` cannot decode", "`bq-quarantine-replay` can decode", 1)
		}},
		{name: "retryable_meaning_missing_original_source_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source", "", 1)
		}},
		{name: "retryable_meaning_trailing_unless_on_original_source_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source unless retries remain.", 1)
		}},
		{name: "retryable_meaning_plural_possibly_truncated_rows_still_require_replay_fails", want: []string{"retryable offload row must not claim a possibly truncated fallback raw_payload still requires replay without noting undecodable truncation"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "an inline (possibly truncated) `raw_payload`.", "inline (possibly truncated) `raw_payload` rows that still require replay.", 1)
		}},
		{name: "retryable_meaning_unrecoverable_does_not_satisfy_source_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source", "; unrecoverable incomplete records come from the original telemetry source", 1)
		}},
		{name: "retryable_meaning_negated_do_not_recover_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source", "; do not recover incomplete records from the original telemetry source", 1)
		}},
		{name: "retryable_meaning_negated_do_not_recover_short_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source", "; do not recover incomplete records", 1)
		}},
		{name: "retryable_meaning_conditional_only_if_before_source_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source", "; recover incomplete records only if retries remain from the original telemetry source", 1)
		}},
		{name: "retryable_meaning_conditional_only_if_short_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source", "; recover incomplete records only if retries remain", 1)
		}},
		{name: "retryable_meaning_trailing_only_if_on_original_source_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source only if retries remain.", 1)
		}},
		{name: "retryable_meaning_trailing_if_on_original_source_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source if retries remain.", 1)
		}},
		{name: "retryable_meaning_trailing_when_on_original_source_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source when GCS recovers.", 1)
		}},
		{name: "retryable_meaning_parenthetical_semicolon_before_trailing_if_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source (for example, OTLP producers; see collector docs) if retries remain.", 1)
		}},
		{name: "retryable_meaning_trailing_bare_if_on_span_log_clause_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "written to `otel_quarantine`.", "written to `otel_quarantine` if temporary.", 1)
		}},
		{name: "retryable_meaning_even_if_on_original_source_recovery_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source even if retries remain.", 1)
		}},
		{name: "retryable_meaning_even_when_on_original_source_recovery_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source even when GCS recovers.", 1)
		}},
		{name: "retryable_meaning_even_if_with_separate_if_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source even if retries remain, if GCS is down.", 1)
		}},
		{name: "retryable_meaning_even_when_with_separate_unless_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source even when retries remain unless GCS recovers.", 1)
		}},
		{name: "retryable_meaning_for_logs_only_even_if_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source for logs only, even if retries remain.", 1)
		}},
		{name: "retryable_meaning_even_if_then_for_logs_only_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source even if retries remain, for logs only.", 1)
		}},
		{name: "retryable_meaning_for_logs_only_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source for logs only.", 1)
		}},
		{name: "retryable_meaning_for_comma_list_only_even_if_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source for spans, logs, and traces only, even if retries remain.", 1)
		}},
		{name: "retryable_meaning_for_comma_list_only_no_comma_even_if_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source for spans, logs, and traces only even if retries remain.", 1)
		}},
		{name: "retryable_meaning_for_comma_list_only_trailing_while_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source for spans, logs, and traces only while retries remain.", 1)
		}},
		{name: "retryable_meaning_for_example_the_only_copy_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source (for example, OTLP producers, the only authoritative copy).", 1)
		}},
		{name: "retryable_meaning_span_log_clause_for_logs_only_fails", want: []string{"retryable offload row must scope its retry/no-quarantine promise to span/log field uploads"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "written to `otel_quarantine`.", "written to `otel_quarantine` for logs only.", 1)
		}},
		{name: "retryable_meaning_span_log_clause_for_comma_list_only_trailing_while_fails", want: []string{"retryable offload row must scope its retry/no-quarantine promise to span/log field uploads"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "written to `otel_quarantine`.", "written to `otel_quarantine` for spans, logs, and traces only while retries remain.", 1)
		}},
		{name: "retryable_meaning_seven_if_still_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source seven if retries remain.", 1)
		}},
		{name: "retryable_meaning_next_sentence_if_after_recovery_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source. If retries remain, check IAM.", 1)
		}},
		{name: "retryable_meaning_next_sentence_only_if_after_backtick_clauses_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning += " Retry only if IAM changed."
		}},
		{name: "retryable_meaning_code_span_semicolon_before_trailing_if_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source `a; b` if retries remain.", 1)
		}},
		{name: "retryable_meaning_code_span_semicolon_in_same_clause_before_period_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "from the original telemetry source.", "from the original telemetry source `a; b`. Retry only if IAM changed.", 1)
		}},
		{name: "retryable_meaning_leading_if_conditional_recovery_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records", "; if retries remain, recover incomplete records", 1)
		}},
		{name: "retryable_meaning_affirmative_operators_must_recover_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; operators must recover incomplete records from the original telemetry source.", 1)
		}},
		{name: "retryable_meaning_affirmative_you_can_recover_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; you can recover incomplete records from the original telemetry source.", 1)
		}},
		{name: "retryable_meaning_affirmative_operators_may_recover_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; operators may recover incomplete records from the original telemetry source.", 1)
		}},
		{name: "retryable_meaning_negated_you_cannot_recover_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; you cannot recover incomplete records from the original telemetry source.", 1)
		}},
		{name: "retryable_meaning_negated_you_cant_recover_fails", want: []string{"retryable offload row must direct operators to recover incomplete truncated records from the original telemetry source"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; you can't recover incomplete records from the original telemetry source.", 1)
		}},
		{name: "retryable_meaning_affirmative_reemit_truncated_rows_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; re-emit truncated rows from the original source.", 1)
		}},
		{name: "retryable_meaning_affirmative_instead_fetch_payloads_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; instead, fetch the truncated fallback payloads from the original source.", 1)
		}},
		{name: "retryable_meaning_affirmative_otherwise_reingest_events_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; otherwise, you should reingest any incomplete or truncated quarantined events from the original telemetry source.", 1)
		}},
		{name: "retryable_meaning_affirmative_need_to_recover_data_passes", mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "; recover incomplete records from the original telemetry source.", "; you need to recover those truncated or incomplete data from the original telemetry source.", 1)
		}},
		{name: "retryable_row_missing_http_429_fails", want: []string{"retryable offload row missing http_429"}, mutate: func(r *offloadRows) {
			r.retryableClasses = strings.Replace(r.retryableClasses, ", `http_429`", "", 1)
		}},
		{name: "retryable_row_missing_request_canceled_fails", want: []string{"retryable offload row missing request_canceled"}, mutate: func(r *offloadRows) {
			r.retryableClasses = strings.Replace(r.retryableClasses, ", `request_canceled`", "", 1)
		}},
		{name: "retryable_row_meaning_drops_401_fails", want: []string{"retryable offload row must name retryable HTTP 401"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "`401`, ", "", 1)
		}},
		{name: "retryable_row_meaning_drops_5xx_fails", want: []string{"retryable offload row must mention retryable HTTP 5xx"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, ", `5xx`", "", 1)
		}},
		{name: "retryable_row_meaning_names_4xx_wildcard_fails", want: []string{"retryable offload row must not describe HTTP 4xx as retryable"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "`5xx`", "`4xx`, `5xx`", 1)
		}},
		{name: "retryable_row_meaning_names_permanent_403_fails", want: []string{"retryable offload row must not describe permanent HTTP 403 as retryable"}, mutate: func(r *offloadRows) {
			r.retryableMeaning = strings.Replace(r.retryableMeaning, "`401`, ", "`401`, `403`, ", 1)
		}},
		{name: "retryable_row_without_http_401_is_missing", want: []string{"missing retryable http_401 GCS offload row"}, mutate: func(r *offloadRows) {
			r.retryableClasses = strings.Replace(r.retryableClasses, "`class=\"http_401\"`, ", "", 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := base
			tc.mutate(&rows)
			if tc.name != "slash_separated_excluding_clause_passes" {
				require.NotEqual(t, base, rows, "test case %s did not mutate fixture", tc.name)
			}
			probs := troubleshootingOffloadClassificationProblems("synthetic.md", section(rows))
			if len(tc.want) == 0 {
				require.Empty(t, probs)
				return
			}
			for _, want := range tc.want {
				tsRequireProblem(t, probs, want)
			}
		})
	}
}

func TestTroubleshootingPermanentOffloadRowPartial3xxRetryableRejected(t *testing.T) {
	cls, clsProbs := tsClassifyOffloadErrors()
	require.Empty(t, clsProbs)

	partial := cls
	partial.statusPermanent = maps.Clone(cls.statusPermanent)
	partial.statusPermanent[http.StatusMultipleChoices] = false
	partial.any3xxRetryable = true

	metric := "`otelcol_exporter_bigquery_offload_errors` (`class=\"http_400\"`, `http_403`, " +
		"`http_404`, `http_4xx`, `invalid_argument`, `md5_mismatch`, `size_mismatch`, " +
		"`content_type_mismatch`)"
	meaning := "GCS upload failed permanently (refused `3xx` redirects recorded as " +
		"`invalid_argument`, `400`, `403`, `404`, other `4xx` excluding `401`/`408`/`429`, " +
		"or object integrity mismatches) and routes affected rows to `otel_quarantine`."

	probs := troubleshootingPermanentOffloadRowProblems("synthetic.md:1", partial, metric, meaning)
	tsRequireProblem(t, probs, "permanent offload row must not classify all HTTP 3xx as permanent/quarantined")
}

// TestTroubleshootingOffloadMutationHelpersAcceptCommaAndSlashExclusions proves
// that rewording the permanent offload row's excluding clause between slash
// (`401`/`408`/`429`) and comma/word (`401`, `408`, and `429`) punctuation
// keeps both the baseline check and the mutation helpers working without
// "did not change input" no-ops.
func TestTroubleshootingOffloadMutationHelpersAcceptCommaAndSlashExclusions(t *testing.T) {
	baseDoc := docsNormalizeEOL(testsupport.ReadRepoText(t, troubleshootingDocRelPath))
	variants := []struct {
		name      string
		excluding string
	}{
		{name: "slash_separated", excluding: "excluding `401`/`408`/`429`"},
		{name: "comma_and_separated", excluding: "excluding `401`, `408`, and `429`"},
		{name: "plain_except_or_separated", excluding: "except 401, 408, or 429"},
		{name: "target_401_last_comma", excluding: "excluding `408`, `429`, and `401`"},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			reworded, replaced := tsReplacePermanentOffloadExcludingClause(baseDoc, v.excluding)
			require.Truef(t, replaced, "failed to locate excluding clause in %s", troubleshootingDocRelPath)
			require.Empty(t, troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, reworded))

			dropped := tsDropStatusFromOffloadExcludingClause(reworded, 401)
			require.NotEqual(t, reworded, dropped, "dropping 401 from %q must change input", v.excluding)
			dropProbs := troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, dropped)
			tsRequireProblem(t, dropProbs, "permanent offload row's excluding clause must name retryable HTTP 401")

			combined := tsDropStatusFromOffloadExcludingClause(tsInsertIntoPermanentOffloadMeaning(reworded, "`401`"), 401)
			require.NotEqual(t, reworded, combined, "combined 401 mutation on %q must change input", v.excluding)
			combProbs := troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, combined)
			tsRequireProblem(t, combProbs, "permanent offload row must not classify HTTP 401 as permanent/quarantined")
			tsRequireProblem(t, combProbs, "permanent offload row's excluding clause must name retryable HTTP 401")
		})
	}

	appendCases := []struct {
		name          string
		excluding     string
		wantExcluding string
	}{
		{
			name:          "append_slash_list",
			excluding:     "excluding `401`/`408`/`429`",
			wantExcluding: "excluding `401`/`408`/`429`/`3xx`",
		},
		{
			name:          "append_plain_comma_list",
			excluding:     "excluding `401`, `408`, `429`",
			wantExcluding: "excluding `401`, `408`, `429`, `3xx`",
		},
		{
			name:          "append_oxford_comma_and_list",
			excluding:     "excluding `401`, `408`, and `429`",
			wantExcluding: "excluding `401`, `408`, `3xx`, and `429`",
		},
		{
			name:          "append_oxford_comma_or_list",
			excluding:     "except 401, 408, or 429",
			wantExcluding: "except 401, 408, `3xx`, or 429",
		},
		{
			name:          "append_uppercase_conjunction_list",
			excluding:     "excluding `401`, `408`, AND `429`",
			wantExcluding: "excluding `401`, `408`, `3xx`, AND `429`",
		},
		{
			name:          "append_two_item_and_list",
			excluding:     "excluding `401` and `429`",
			wantExcluding: "excluding `401`, `3xx` and `429`",
		},
		{
			name:          "append_two_item_comma_or_list",
			excluding:     "except `401`, or `429`",
			wantExcluding: "except `401`, `3xx`, or `429`",
		},
	}
	for _, tc := range appendCases {
		t.Run(tc.name, func(t *testing.T) {
			reworded, replaced := tsReplacePermanentOffloadExcludingClause(baseDoc, tc.excluding)
			require.Truef(t, replaced, "failed to locate excluding clause in %s", troubleshootingDocRelPath)

			mutated := tsAppendToPermanentOffloadExcludingClause(reworded, "`3xx`")
			require.NotEqual(t, reworded, mutated, "appending 3xx to %q must change input", tc.excluding)
			require.Contains(t, mutated, tc.wantExcluding)

			probs := troubleshootingOffloadClassificationProblems(troubleshootingDocRelPath, mutated)
			tsRequireProblem(
				t,
				probs,
				"permanent offload row's excluding clause names HTTP 3xx, "+
					"which internal/offload classifies as permanent",
			)
		})
	}
}

// TestTroubleshootingOffloadEligibilityClauseBoundaries proves that valid
// next-sentence qualifiers (such as "Offload applies only when...") pass
// without triggering false positives across semicolon/sentence boundaries.
func TestTroubleshootingOffloadEligibilityClauseBoundaries(t *testing.T) {
	baseDoc := docsNormalizeEOL(testsupport.ReadRepoText(t, troubleshootingDocRelPath))

	t.Run("value_size_trailing_sentence_with_only_when_passes", func(t *testing.T) {
		mutDoc := strings.Replace(baseDoc,
			"truncation applies only to `raw_payload` in `otel_quarantine`).",
			"truncation applies only to `raw_payload` in `otel_quarantine`). Offload applies only when `offload.enabled` is true.", 1)
		require.NotEqual(t, baseDoc, mutDoc)
		require.Empty(t, troubleshootingOffloadEligibilityProblems(troubleshootingDocRelPath, mutDoc))
	})

	t.Run("row_bytes_trailing_sentence_with_only_when_passes", func(t *testing.T) {
		mutDoc := strings.Replace(baseDoc,
			"trim redundant attributes upstream.",
			"trim redundant attributes upstream. Offload runs only when `offload.enabled` is true.", 1)
		require.NotEqual(t, baseDoc, mutDoc)
		require.Empty(t, troubleshootingOffloadEligibilityProblems(troubleshootingDocRelPath, mutDoc))
	})
}

// TestTroubleshootingCLIFlagConflicts proves that a documented invocation
// combining flags the CLI rejects together fails the docs check in both bare
// binary and `go run` forms, shell blocks and inline code alike, while
// separate invocations, unquoted `#` comments, and inactive flag values pass.
func TestTroubleshootingCLIFlagConflicts(t *testing.T) {
	cliFlags := tsLoadCLIFlags(t)
	for cmd, pairs := range tsCLIConflictingFlags {
		for _, pair := range pairs {
			spec := cliFlags[cmd]
			require.Truef(t, spec.allowed[pair[0]] && spec.allowed[pair[1]], "%s does not define both -%s and -%s", cmd, pair[0], pair[1])
			for _, name := range pair {
				mode, ok := tsCLIConflictFlagModes[cmd][name]
				require.Truef(t, ok, "%s conflict flag -%s missing activation mode", cmd, name)
				if mode == tsFlagBoolTrue {
					require.Truef(t, spec.bools[name], "%s conflict flag -%s uses tsFlagBoolTrue but is not a bool flag", cmd, name)
				}
			}
		}
	}
	conflicts := func(doc string) []string {
		var out []string
		for _, p := range troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", doc) {
			if strings.Contains(p, " combines -") {
				out = append(out, p)
			}
		}
		return out
	}
	unknowns := func(doc string) []string {
		var out []string
		for _, p := range troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", doc) {
			if strings.Contains(p, " uses unknown flag ") {
				out = append(out, p)
			}
		}
		return out
	}
	cases := []struct {
		name string
		doc  string
		want []string // empty: no conflict may be reported
	}{
		{
			name: "input_with_bq_source_fails_closed",
			doc:  "```bash\nbq-quarantine-replay \\\n  -bq-project=my-project \\\n  -bq-dataset=otel \\\n  -input=/tmp/quarantine.jsonl\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "go_run_input_with_bq_source_fails_closed",
			doc:  "```bash\ngo run ./cmd/bq-quarantine-replay \\\n  -bq-project=my-project \\\n  -bq-dataset=otel \\\n  -input=/tmp/quarantine.jsonl\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "go_run_main_go_with_build_flags_fails_closed",
			doc:  "```bash\ngo run -tags=local ./cmd/bq-quarantine-replay/main.go -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "go_run_space_separated_build_flag_fails_closed",
			doc:  "```bash\ngo run -tags local ./cmd/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "go_run_chdir_dot_fails_closed",
			doc:  "```bash\ngo run -C ./cmd/bq-quarantine-replay . -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "go_leading_chdir_dot_conflict_fails_closed",
			doc:  "```bash\ngo -C ./cmd/bq-quarantine-replay run . -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "go_leading_chdir_root_pkg_conflict_fails_closed",
			doc:  "```bash\ngo -C . run ./cmd/bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "go_leading_chdir_equals_conflict_fails_closed",
			doc:  "```bash\ngo -C=./cmd/bq-quarantine-replay run . -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "go_build_then_run_built_binary_with_conflict_fails_closed",
			doc:  "```bash\ngo build -o bq-quarantine-replay ./cmd/bq-quarantine-replay && ./bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "then_control_keyword_conflict_fails_closed",
			doc:  "```bash\nif true; then bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; fi\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "if_bang_brace_control_prefixes_conflict_fails_closed",
			doc: "```bash\n" +
				"if bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; then true; fi\n" +
				"elif bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; then true; fi\n" +
				"if false; then true; else bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; fi\n" +
				"while bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; do bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318; done\n" +
				"until bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; do true; done\n" +
				"for x in 1; do bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project; done\n" +
				"( bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project )\n" +
				"! bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project && { bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318; }\n" +
				"```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:3: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:4: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:5: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:5: bq-quarantine-replay combines -output with -otlp-endpoint",
				"synthetic.md:6: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:7: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:8: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:9: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:9: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "env_assignment_prefix_conflict_fails_closed",
			doc:  "```bash\nGOOGLE_CLOUD_PROJECT=my-project bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "env_wrapper_unset_conflict_fails_closed",
			doc:  "```bash\nenv -u GOOGLE_APPLICATION_CREDENTIALS bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "exec_wrapper_conflict_fails_closed",
			doc:  "```bash\nexec -a replay bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "nohup_wrapper_conflict_fails_closed",
			doc:  "```bash\nnohup bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "nohup_double_dash_wrapper_conflict_fails_closed",
			doc:  "```bash\nnohup -- bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "timeout_wrapper_conflict_fails_closed",
			doc:  "```bash\ntimeout 60s bq-quarantine-replay -output=out.jsonl -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "timeout_double_dash_wrapper_conflict_fails_closed",
			doc:  "```bash\ntimeout -- 5m bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "sudo_wrapper_conflict_fails_closed",
			doc:  "```bash\nsudo bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "nice_wrapper_conflict_fails_closed",
			doc:  "```bash\nnice bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "leading_redirect_conflict_fails_closed",
			doc:  "```bash\n< rows.jsonl bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "leading_inline_redirects_conflict_fails_closed",
			doc:  "```bash\n2>/dev/null <rows.jsonl bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "case_arm_unspaced_paren_conflict_fails_closed",
			doc:  "```bash\ncase \"$action\" in\n  replay) bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project ;;\nesac\n```\n",
			want: []string{
				"synthetic.md:3: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "case_arm_no_space_after_paren_conflict_fails_closed",
			doc:  "```bash\ncase \"$action\" in\n  replay)bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318;;\nesac\n```\n",
			want: []string{
				"synthetic.md:3: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "chained_wrappers_and_redirect_with_go_run_conflict_fails_closed",
			doc:  "```bash\n2>/dev/null timeout 60s sudo nice nohup -- go run ./cmd/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "cmd_subst_paren_keeps_segment_intact_conflict_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -since=$(date) -dry-run -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -dry-run with -otlp-endpoint",
			},
		},
		{
			name: "arith_expansion_conflict_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -rate-limit=$((100+100)) -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "cmd_subst_arith_paren_conflict_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -since=$((1+2)) -dry-run -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -dry-run with -otlp-endpoint",
			},
		},
		{
			name: "process_subst_and_mid_word_paren_conflict_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -bq-project=a(b) -input=<(cat rows.jsonl)\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "leading_process_subst_redir_conflict_fails_closed",
			doc:  "```bash\n< <(cat rows.jsonl) bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "unspaced_subshell_conflict_fails_closed",
			doc:  "```bash\n(bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318)\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "nested_cmd_subst_and_spaces_conflict_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -bq-project=$( (echo my-project) ) -bq-dataset=$(gcloud config get-value project || echo my-project) -since=$(date -u +%Y-%m-%dT%H:%M:%SZ) -input=/tmp/quarantine.jsonl\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "cmd_subst_quoted_and_escaped_parens_conflict_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -bq-project=$(echo \")\") -bq-dataset=$(echo ')') -bq-table=$(echo \\)) -input=/tmp/quarantine.jsonl\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-table",
			},
		},
		{
			name: "placeholder_path_before_cli_conflict_fails_closed",
			doc:  "```bash\n<path-to>/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "placeholder_repo_bin_before_cli_conflict_fails_closed",
			doc:  "```bash\n<repo>/bin/bq-quarantine-replay -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -output with -otlp-endpoint",
			},
		},
		{
			name: "timeout_decimal_duration_conflict_fails_closed",
			doc:  "```bash\ntimeout 1.5s bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "timeout_unitless_duration_conflict_fails_closed",
			doc:  "```bash\ntimeout 30 bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "timeout_hour_duration_conflict_fails_closed",
			doc:  "```bash\ntimeout 2h bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "timeout_day_duration_conflict_fails_closed",
			doc:  "```bash\ntimeout 1d bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "redir_variants_before_cli_conflict_fails_closed",
			doc:  "```bash\n</dev/null 0</dev/null <<<\"foo\" <input.txt bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
			},
		},
		{
			name: "go_run_module_path_with_version_fails_closed",
			doc:  "```bash\ngo run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-quarantine-replay@v0.2.0 -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: []string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project",
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-dataset",
			},
		},
		{
			name: "go_run_inline_code_fails_closed",
			doc:  "Run `go run ./cmd/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-location=US` offline.\n",
			want: []string{"synthetic.md:1: bq-quarantine-replay combines -input with -bq-location"},
		},
		{
			name: "input_with_bq_table_only_fails_closed",
			doc:  "```sh\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-table=otel_quarantine\n```\n",
			want: []string{"bq-quarantine-replay combines -input with -bq-table"},
		},
		{
			name: "input_with_empty_bq_table_still_fails_closed",
			doc:  "```sh\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-table=\"\"\n```\n",
			want: []string{"bq-quarantine-replay combines -input with -bq-table"},
		},
		{
			name: "input_with_bq_location_in_inline_code_fails_closed",
			doc:  "Run `bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-location=US` offline.\n",
			want: []string{"synthetic.md:1: bq-quarantine-replay combines -input with -bq-location"},
		},
		{
			name: "output_with_otlp_endpoint_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{"bq-quarantine-replay combines -output with -otlp-endpoint"},
		},
		{
			name: "space_separated_output_and_otlp_endpoint_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -input /tmp/quarantine.jsonl -output /tmp/replayed.jsonl -otlp-endpoint http://localhost:4318\n```\n",
			want: []string{"bq-quarantine-replay combines -output with -otlp-endpoint"},
		},
		{
			name: "dry_run_with_checkpoint_file_and_otlp_endpoint_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -dry-run -checkpoint-file=/tmp/replay.ckpt -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{
				"bq-quarantine-replay combines -dry-run with -otlp-endpoint",
				"bq-quarantine-replay combines -dry-run with -checkpoint-file",
			},
		},
		{
			name: "last_value_dry_run_true_after_false_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run=false -dry-run=true -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{"bq-quarantine-replay combines -dry-run with -otlp-endpoint"},
		},
		{
			name: "empty_input_value_still_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -input=\"\" -bq-project=my-project -bq-dataset=otel\n```\n",
			want: []string{"combines -input with -bq-project", "combines -input with -bq-dataset"},
		},
		{
			name: "empty_output_value_still_conflicts_with_otlp_endpoint",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=\"\" -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{"combines -output with -otlp-endpoint"},
		},
		{
			name: "empty_bq_location_value_still_fails_closed",
			doc:  "```sh\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-location=\"\"\n```\n",
			want: []string{"combines -input with -bq-location"},
		},
		{
			name: "unquoted_mid_word_hash_is_not_a_comment",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -otlp-endpoint=http://localhost:4318/#frag -dry-run\n```\n",
			want: []string{"combines -dry-run with -otlp-endpoint"},
		},
		{
			name: "double_quoted_word_start_hash_is_not_a_comment",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -checkpoint-file \"/tmp/replay #1.ckpt\" -dry-run\n```\n",
			want: []string{"combines -dry-run with -checkpoint-file"},
		},
		{
			name: "single_quoted_word_start_hash_is_not_a_comment",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -checkpoint-file '/tmp/replay #1.ckpt' -dry-run\n```\n",
			want: []string{"combines -dry-run with -checkpoint-file"},
		},
		{
			name: "repeated_equals_flag_last_value_wins",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -otlp-endpoint=\"\" -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{"combines -output with -otlp-endpoint"},
		},
		{
			name: "space_separated_empty_value_does_not_swallow_next_flag",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -checkpoint-file '' -dry-run -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{"combines -dry-run with -otlp-endpoint"},
		},
		{
			name: "comment_ending_in_backslash_does_not_continue_line",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl  # offline replay \\\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run -otlp-endpoint=http://localhost:4318\n```\n",
			want: []string{"synthetic.md:3: bq-quarantine-replay combines -dry-run with -otlp-endpoint"},
		},
		{
			name: "unquoted_trailing_comment_is_ignored_in_go_run_form",
			doc:  "```bash\ngo run ./cmd/bq-quarantine-replay -bq-project=\"$BQ_PROJECT\" -bq-dataset=\"$BQ_DATASET\" -dry-run   # Replace -dry-run with -otlp-endpoint=http://localhost:4318 to replay\n```\n",
		},
		{
			name: "inactive_dry_run_false_does_not_conflict",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run=false -otlp-endpoint=http://localhost:4318 -checkpoint-file=/tmp/replay.ckpt\n```\n",
		},
		{
			name: "last_value_dry_run_false_overrides_earlier_dry_run_true",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run -dry-run=false -otlp-endpoint=http://localhost:4318\n```\n",
		},
		{
			name: "empty_otlp_endpoint_does_not_conflict_with_output_or_dry_run",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -otlp-endpoint=\"\" -dry-run -checkpoint-file=\"\"\n```\n",
		},
		{
			name: "space_separated_empty_otlp_endpoint_overrides_earlier_value",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -otlp-endpoint=http://localhost:4318 -otlp-endpoint ''\n```\n",
		},
		{
			name: "empty_bq_project_and_dataset_do_not_conflict_with_input",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=\"\" -bq-dataset=\n```\n",
		},
		{
			name: "double_dash_stops_flag_scanning",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -- -otlp-endpoint=http://localhost:4318\n```\n",
		},
		{
			name: "input_with_output_passes",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -signal=spans\n```\n",
		},
		{
			name: "bq_source_with_otlp_endpoint_passes",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -bq-table=otel_quarantine -otlp-endpoint=http://localhost:4318\n```\n",
		},
		{
			name: "go_run_valid_input_invocation_passes",
			doc:  "```bash\ngo run ./cmd/bq-quarantine-replay \\\n  --input=quarantine.jsonl \\\n  --signal=spans,logs \\\n  --error-code=OVERSIZE_ROW\n```\n",
		},
		{
			name: "separate_invocations_do_not_conflict",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl && go run ./cmd/bq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run\n```\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Empty(t, unknowns(tc.doc), "unexpected unknown-flag diagnostics")
			got := conflicts(tc.doc)
			if len(tc.want) == 0 {
				require.Empty(t, got)
				return
			}
			for _, want := range tc.want {
				tsRequireProblem(t, got, want)
			}
		})
	}

	t.Run("go_run_unknown_flag_fails_closed", func(t *testing.T) {
		doc := "```bash\ngo run ./cmd/bq-quarantine-replay -bq-project=my-project -bq-dataset=otel -max-rps=200\n```\n"
		tsRequireProblem(t, unknowns(doc), `bq-quarantine-replay uses unknown flag "-max-rps=200"`)
	})

	t.Run("unquoted_comment_with_unknown_flag_ignored", func(t *testing.T) {
		doc := "```bash\ngo run ./cmd/bq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run # -not-a-real-flag\n```\n"
		require.Empty(t, unknowns(doc))
		require.Empty(t, conflicts(doc))
	})

	t.Run("double_dash_rejects_positional_arg_after_terminator", func(t *testing.T) {
		doc := "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -- -otlp-endpoint=http://localhost:4318\n```\n"
		require.Empty(t, conflicts(doc))
		tsRequireProblem(t, troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", doc), `bq-quarantine-replay does not accept positional argument "-otlp-endpoint=http://localhost:4318" after --`)
	})

	t.Run("invalid_bool_value_dry_run_yes_fails_closed", func(t *testing.T) {
		doc := "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -dry-run=yes -otlp-endpoint=http://localhost:4318\n```\n"
		tsRequireProblem(t, troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", doc), `bq-quarantine-replay has invalid boolean value "yes" for -dry-run`)
	})

	t.Run("bare_value_flag_missing_argument_fails_closed", func(t *testing.T) {
		doc := "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project\n```\n"
		tsRequireProblem(t, troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", doc), `bq-quarantine-replay flag -bq-project is missing its value`)
	})

	t.Run("bare_value_flag_before_shell_redirection_missing_argument", func(t *testing.T) {
		doc := "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project > /tmp/out.jsonl\n```\n"
		tsRequireProblem(t, troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", doc), `bq-quarantine-replay flag -bq-project is missing its value`)
	})

	wantAllMissing := []string{
		"synthetic.md: missing example invocation of bq-otel-validate",
		"synthetic.md: missing example invocation of bq-quarantine-replay",
		"synthetic.md: missing example invocation of bq-otel-backfill",
	}
	wantOtherMissing := []string{
		"synthetic.md: missing example invocation of bq-otel-validate",
		"synthetic.md: missing example invocation of bq-otel-backfill",
	}
	exactCases := []struct {
		name string
		doc  string
		want []string
	}{
		{
			name: "shell_redirection_after_double_dash_is_not_positional_arg",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl -- > /tmp/out.log 2>&1\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "rw_redir_and_stdin_redir_after_valid_invocation_passes",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/q.jsonl -output=/tmp/r.jsonl <>/tmp/f </dev/null\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "positional_argument_before_double_dash_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -dry-run true\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay does not accept positional argument "true"`}, wantOtherMissing...),
		},
		{
			name: "go_build_output_binary_name_is_not_treated_as_running_cli",
			doc:  "```bash\ngo build -o bq-quarantine-replay ./cmd/bq-quarantine-replay\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_build_then_run_built_binary_unknown_flag_fails_closed",
			doc:  "```bash\ngo build -o bq-quarantine-replay ./cmd/bq-quarantine-replay && ./bq-quarantine-replay -bogus-flag=1\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-bogus-flag=1"`}, wantOtherMissing...),
		},
		{
			name: "command_v_query_is_not_treated_as_running_cli",
			doc:  "```bash\ncommand -v bq-quarantine-replay && which bq-quarantine-replay\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_leading_chdir_valid_invocation_passes",
			doc:  "```bash\ngo -C ./cmd/bq-quarantine-replay run . -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "go_duplicate_chdir_flags_are_not_matched",
			doc:  "```bash\ngo -C . run -C ./cmd/bq-quarantine-replay . -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_non_first_chdir_after_run_is_not_matched",
			doc:  "```bash\ngo run -race -C ./cmd/bq-quarantine-replay . -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_triple_dash_chdir_is_not_matched",
			doc:  "```bash\ngo run ---C=./cmd/bq-quarantine-replay . -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_triple_dash_chdir_with_explicit_pkg_is_not_matched",
			doc:  "```bash\ngo run ---C=.. ./cmd/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_run_single_dash_equals_is_not_matched",
			doc:  "```bash\ngo run -=foo ./cmd/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: wantAllMissing,
		},
		{
			name: "go_run_double_dash_equals_is_not_matched",
			doc:  "```bash\ngo run --=foo ./cmd/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project -bq-dataset=otel\n```\n",
			want: wantAllMissing,
		},
		{
			name: "direct_cli_single_dash_equals_malformed_flag_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -=x\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay has malformed flag token "-=x"`}, wantOtherMissing...),
		},
		{
			name: "direct_cli_double_dash_equals_malformed_flag_fails_closed",
			doc:  "```bash\nbq-quarantine-replay --=x\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay has malformed flag token "--=x"`}, wantOtherMissing...),
		},
		{
			name: "flagged_sudo_separate_arg_not_unwrapped",
			doc:  "```bash\nsudo -u bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: wantAllMissing,
		},
		{
			name: "flagged_sudo_equals_arg_not_unwrapped",
			doc:  "```bash\nsudo -u=/usr/local/bin/bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: wantAllMissing,
		},
		{
			name: "flagged_nice_not_unwrapped",
			doc:  "```bash\nnice -n 10 bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: wantAllMissing,
		},
		{
			name: "flagged_timeout_not_unwrapped",
			doc:  "```bash\ntimeout -s bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: wantAllMissing,
		},
		{
			name: "timeout_double_dash_without_duration_not_unwrapped",
			doc:  "```bash\ntimeout -- bq-quarantine-replay -input=/tmp/quarantine.jsonl -bq-project=my-project\n```\n",
			want: wantAllMissing,
		},
		{
			name: "cmd_subst_paren_with_valid_flags_passes",
			doc:  "```bash\nbq-quarantine-replay -bq-project=my-project -bq-dataset=otel -since=$(date -u +%Y-%m-%dT%H:%M:%SZ) -dry-run\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "cmd_subst_nested_parens_and_pipe_valid_passes",
			doc:  "```bash\nbq-quarantine-replay -bq-project=$( (echo my-project) ) -bq-dataset=$(echo otel || echo fallback) -rate-limit=$((1+2)) -dry-run\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "cmd_subst_assignment_unknown_flag_fails_closed",
			doc:  "```bash\ncount=$(gzip -dc rows.jsonl.gz | bq-quarantine-replay -max-rps=200 | wc -l)\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "cmd_subst_assignment_conflict_fails_closed",
			doc:  "```bash\nsummary=$(gzip -dc rows.jsonl.gz | bq-quarantine-replay -dry-run -otlp-endpoint=http://localhost:4318 2>&1)\n```\n",
			want: append([]string{"synthetic.md:2: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2"}, wantOtherMissing...),
		},
		{
			name: "double_quoted_cmd_subst_assignment_unknown_flag_fails_closed",
			doc:  "```bash\nsummary=\"$(bq-quarantine-replay -max-rps=200)\"\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "backtick_assignment_unknown_flag_fails_closed",
			doc:  "```bash\ncount=`gzip -dc rows.jsonl.gz | bq-quarantine-replay -max-rps=200`\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "proc_subst_inner_cli_unknown_flag_fails_closed",
			doc:  "```bash\ncat <(bq-quarantine-replay -max-rps=200)\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "nested_subshell_inside_cmd_subst_unknown_flag_fails_closed",
			doc:  "```bash\nout=$( (bq-quarantine-replay -max-rps=200) )\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "single_quoted_cmd_subst_literal_ignored",
			doc:  "```bash\necho '$(bq-quarantine-replay -max-rps=200)'\n```\n",
			want: wantAllMissing,
		},
		{
			name: "arith_expansion_nested_cmd_subst_unknown_flag_fails_closed",
			doc:  "```bash\nn=$(( $(bq-quarantine-replay -max-rps=200) + 1 ))\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "proc_subst_input_positional_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -dry-run <(gzip -dc rows.jsonl.gz)\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay does not accept positional argument "<(gzip -dc rows.jsonl.gz)"`}, wantOtherMissing...),
		},
		{
			name: "proc_subst_after_double_dash_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -dry-run -- <(gzip -dc rows.jsonl.gz)\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay does not accept positional argument "<(gzip -dc rows.jsonl.gz)" after --`}, wantOtherMissing...),
		},
		{
			name: "proc_subst_output_positional_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -dry-run >(cat)\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay does not accept positional argument ">(cat)"`}, wantOtherMissing...),
		},
		{
			name: "proc_subst_input_flag_value_passes",
			doc:  "```bash\nbq-quarantine-replay -input <(gzip -dc rows.jsonl.gz) -output=/tmp/replayed.jsonl\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "proc_subst_output_flag_value_passes",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output >(cat > /tmp/replayed.jsonl)\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "proc_subst_equals_flag_values_pass",
			doc:  "```bash\nbq-quarantine-replay -input=<(gzip -dc rows.jsonl.gz) -output=>(cat > /tmp/replayed.jsonl)\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "stdin_redir_from_proc_subst_after_cli_passes",
			doc:  "```bash\nbq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl < <(gzip -dc rows.jsonl.gz)\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "adjacent_redirects_after_cli_passes",
			doc:  "```bash\nbq-quarantine-replay <rows.jsonl>replayed.jsonl 2>&1\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "leading_adjacent_redirects_before_cli_fails_closed",
			doc:  "```bash\n<rows.jsonl>replayed.jsonl bq-quarantine-replay -max-rps=200\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "placeholder_flag_value_passes",
			doc:  "```bash\nbq-quarantine-replay -bq-project=<project> -bq-dataset=<dataset> -dry-run\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "quoted_lt_argument_not_treated_as_redirect_fails_closed",
			doc:  "```bash\nbq-quarantine-replay -dry-run \"<rows.jsonl\"\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay does not accept positional argument "<rows.jsonl"`}, wantOtherMissing...),
		},
		{
			name: "leading_spaced_herestring_before_cli_fails_closed",
			doc:  "```bash\n<<< \"$row\" bq-quarantine-replay -max-rps=200\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "leading_fd_herestring_before_cli_fails_closed",
			doc:  "```bash\n0<<< \"$row\" bq-quarantine-replay -max-rps=200\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "trailing_spaced_herestring_after_cli_passes",
			doc:  "```bash\nbq-quarantine-replay -dry-run <<< \"$row\"\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "placeholder_variants_stay_intact_valid_passes",
			doc: "```bash\n" +
				"bq-quarantine-replay -bq-project=<project>-prod -bq-dataset=<project>:<dataset> -otlp-endpoint=<collector-host>:4318 -checkpoint-file=<run-id>.json\n" +
				"bq-quarantine-replay -bq-project=my-project -bq-dataset=otel -otlp-endpoint=<host:port>\n" +
				"bq-quarantine-replay -bq-project=my-project -bq-dataset=otel -otlp-endpoint=<user@host>\n" +
				"```\n",
			want: wantOtherMissing,
		},
		{
			name: "placeholder_timestamp_and_path_flags_catch_errors",
			doc: "```bash\n" +
				"bq-quarantine-replay -since=<2026-01-01T00:00:00Z> -max-rps=200\n" +
				"bq-quarantine-replay -input=<path/to/quarantine.jsonl> -bq-project=my-project\n" +
				"GOOGLE_APPLICATION_CREDENTIALS=<path/to/key.json> bq-quarantine-replay -max-rps=200\n" +
				"<path/to/bin>/bq-quarantine-replay -max-rps=200\n" +
				"bq-quarantine-replay -dry-run -otlp-endpoint=<endpoint>\n" +
				"bq-quarantine-replay -dry-run -otlp-endpoint=<collector-host>:4318\n" +
				"bq-quarantine-replay -dry-run -checkpoint-file=<run-id>.json\n" +
				"bq-quarantine-replay -input=/tmp/q.jsonl -bq-project=<project>-prod\n" +
				"bq-quarantine-replay -input=/tmp/q.jsonl -bq-dataset=<project>:<dataset>\n" +
				"bq-quarantine-replay -dry-run -otlp-endpoint=<host:port>\n" +
				"bq-quarantine-replay -dry-run -otlp-endpoint=<user@host>\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				"synthetic.md:3: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				"synthetic.md:6: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2",
				"synthetic.md:7: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2",
				"synthetic.md:8: bq-quarantine-replay combines -dry-run with -checkpoint-file; the CLI rejects that pair with exit status 2",
				"synthetic.md:9: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
				"synthetic.md:10: bq-quarantine-replay combines -input with -bq-dataset; the CLI rejects that pair with exit status 2",
				"synthetic.md:11: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2",
				"synthetic.md:12: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2",
			}, wantOtherMissing...),
		},
		{
			name: "adjacent_path_redirects_split_cleanly_passes",
			doc: "```bash\n" +
				"bq-quarantine-replay </tmp/in.jsonl>/tmp/out.jsonl\n" +
				"bq-quarantine-replay <rows.jsonl>/dev/null\n" +
				"bq-quarantine-replay <rows.jsonl>/tmp/replayed.jsonl\n" +
				"bq-quarantine-replay <data/in.jsonl>out.jsonl\n" +
				"```\n",
			want: wantOtherMissing,
		},
		{
			name: "leading_adjacent_path_redirects_before_cli_fails_closed",
			doc: "```bash\n" +
				"</tmp/in.jsonl>/tmp/out.jsonl bq-quarantine-replay -max-rps=200\n" +
				"<rows.jsonl>/dev/null bq-quarantine-replay -max-rps=200\n" +
				"<rows.jsonl>/tmp/replayed.jsonl bq-quarantine-replay -max-rps=200\n" +
				"<data/in.jsonl>out.jsonl bq-quarantine-replay -max-rps=200\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "double_quoted_inner_quote_hash_does_not_truncate_fails_closed",
			doc:  "```bash\nout=\"$(echo \"foo #bar\"; bq-quarantine-replay -max-rps=200)\"\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "quoted_redir_and_sep_tokens_are_positional_args_fails_closed",
			doc: "```bash\n" +
				"bq-quarantine-replay -dry-run \">\"\n" +
				"bq-quarantine-replay -dry-run \"<\"\n" +
				"bq-quarantine-replay -dry-run \"2>&1\"\n" +
				"bq-quarantine-replay -dry-run \"|\"\n" +
				"bq-quarantine-replay -dry-run \";\"\n" +
				"bq-quarantine-replay -dry-run \"0\"<rows.jsonl\n" +
				"bq-quarantine-replay -dry-run \"2\">/tmp/out\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay does not accept positional argument ">"`,
				`synthetic.md:3: bq-quarantine-replay does not accept positional argument "<"`,
				`synthetic.md:4: bq-quarantine-replay does not accept positional argument "2>&1"`,
				`synthetic.md:5: bq-quarantine-replay does not accept positional argument "|"`,
				`synthetic.md:6: bq-quarantine-replay does not accept positional argument ";"`,
				`synthetic.md:7: bq-quarantine-replay does not accept positional argument "0"`,
				`synthetic.md:8: bq-quarantine-replay does not accept positional argument "2"`,
			}, wantOtherMissing...),
		},
		{
			name: "quoted_fd_prefix_before_redir_does_not_hide_command_name",
			doc:  "```bash\n\"0\"<rows.jsonl bq-quarantine-replay -max-rps=200\n```\n",
			want: wantAllMissing,
		},
		{
			name: "case_in_cmd_subst_and_param_expansions_handled_cleanly",
			doc: "```bash\n" +
				"v=$(case \"$x\" in a) bq-quarantine-replay -max-rps=200 ;; esac)\n" +
				"bq-quarantine-replay -bq-project=${BQ_PROJECT:?set project} -bq-dataset=${CODES:-a|b} -dry-run\n" +
				"bq-quarantine-replay -bq-project=$'my\\'proj 1' -bq-dataset=otel -dry-run\n" +
				"echo ${CODES:-a|b} && echo $'it\\'s $(echo ok)' && bq-quarantine-replay -max-rps=200\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "arith_expansion_command_like_expr_ignored",
			doc:  "```bash\nn=$((bq-quarantine-replay -max-rps))\n```\n",
			want: wantAllMissing,
		},
		{
			name: "double_quoted_backtick_unknown_flag_fails_closed",
			doc:  "```bash\necho \"`bq-quarantine-replay -max-rps=200`\"\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "ansi_c_single_quoted_cmd_subst_ignored",
			doc:  "```bash\necho $'it\\'s $(bq-quarantine-replay -max-rps=200)'\n```\n",
			want: wantAllMissing,
		},
		{
			name: "double_quoted_subst_flag_values_preserve_conflict_checks",
			doc: "```bash\n" +
				"bq-quarantine-replay -bq-project=\"$(echo \"my project\")\" -input=/tmp/q.jsonl\n" +
				"bq-quarantine-replay -bq-project=\"`echo \"my project\"`\" -input=/tmp/q.jsonl\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
				"synthetic.md:3: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
			}, wantOtherMissing...),
		},
		{
			name: "fd_dup_followed_by_adjacent_redir_passes",
			doc:  "```bash\nbq-quarantine-replay -dry-run 2>&1>/dev/null\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "amp_redir_consumes_target_and_catches_trailing_flag",
			doc:  "```bash\nbq-quarantine-replay -dry-run &>/tmp/replay.log -max-rps=200\n```\n",
			want: append([]string{`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`}, wantOtherMissing...),
		},
		{
			name: "at_boundary_placeholders_preserve_conflicts_and_values",
			doc: "```bash\n" +
				"bq-quarantine-replay -dry-run -otlp-endpoint=<user>@<host>:4318\n" +
				"bq-quarantine-replay -dry-run -otlp-endpoint=<sa>@<project>.iam\n" +
				"bq-quarantine-replay -dry-run -checkpoint-file <user>@<host>.json\n" +
				"bq-quarantine-replay -dry-run -checkpoint-file <sa-name>@<project-id>.iam.gserviceaccount.com\n" +
				"bq-quarantine-replay -dry-run -checkpoint-file=<dir>/tmp/ckpt.json\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:2: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2",
				"synthetic.md:3: bq-quarantine-replay combines -dry-run with -otlp-endpoint; the CLI rejects that pair with exit status 2",
				"synthetic.md:4: bq-quarantine-replay combines -dry-run with -checkpoint-file; the CLI rejects that pair with exit status 2",
				"synthetic.md:5: bq-quarantine-replay combines -dry-run with -checkpoint-file; the CLI rejects that pair with exit status 2",
				"synthetic.md:6: bq-quarantine-replay combines -dry-run with -checkpoint-file; the CLI rejects that pair with exit status 2",
			}, wantOtherMissing...),
		},
		{
			name: "comment_stripper_skips_quoted_and_subst_hashes",
			doc: "```bash\n" +
				"echo \"foo #bar\" && bq-quarantine-replay -max-rps=200\n" +
				"echo 'a #b' && bq-quarantine-replay -max-rps=200\n" +
				"echo `echo a #1` && bq-quarantine-replay -max-rps=200\n" +
				"echo $'it\\'s #b' && bq-quarantine-replay -max-rps=200\n" +
				"echo ${X:-a #foo} && bq-quarantine-replay -max-rps=200\n" +
				"echo \"foo #bar\" # bq-quarantine-replay -max-rps=200\n" +
				"echo 'a #b' # bq-quarantine-replay -max-rps=200\n" +
				"echo `echo \"#1\"` # bq-quarantine-replay -max-rps=200\n" +
				"echo $'it\\'s #b' # bq-quarantine-replay -max-rps=200\n" +
				"echo ${X:-#foo} # bq-quarantine-replay -max-rps=200\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "quoted_and_escaped_shell_keywords_do_not_unwrap_cli",
			doc: "```bash\n" +
				"\"then\" bq-quarantine-replay -max-rps=200\n" +
				"\\then bq-quarantine-replay -max-rps=200\n" +
				"\"{\" bq-quarantine-replay -max-rps=200\n" +
				"```\n",
			want: wantAllMissing,
		},
		{
			name: "subshell_valid_invocation_passes",
			doc:  "```bash\n( bq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl )\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "nohup_background_valid_invocation_passes",
			doc:  "```bash\nnohup bq-quarantine-replay -input=/tmp/quarantine.jsonl -output=/tmp/replayed.jsonl &\n```\n",
			want: wantOtherMissing,
		},
		{
			name: "slash_and_offset_placeholders_do_not_hide_next_flag",
			doc: "```bash\n" +
				"bq-quarantine-replay -input=</path/to/quarantine.jsonl> -max-rps=200\n" +
				"bq-quarantine-replay -since=<2026-01-01T00:00:00+00:00> -max-rps=200\n" +
				"bq-quarantine-replay -input </path/to/quarantine.jsonl> -max-rps=200\n" +
				"bq-quarantine-replay -since <2026-01-01T00:00:00+00:00> -max-rps=200\n" +
				"bq-quarantine-replay -checkpoint-file <dir>/tmp/ckpt.json -max-rps=200\n" +
				"bq-quarantine-replay -checkpoint-file <dir>/ckpt.json -max-rps=200\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:7: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "space_separated_placeholder_values_preserve_conflicts",
			doc: "```bash\n" +
				"bq-quarantine-replay -input </path/to/quarantine.jsonl> -bq-project=my-project\n" +
				"bq-quarantine-replay -dry-run -checkpoint-file <dir>/tmp/ckpt.json\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:2: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
				"synthetic.md:3: bq-quarantine-replay combines -dry-run with -checkpoint-file; the CLI rejects that pair with exit status 2",
			}, wantOtherMissing...),
		},
		{
			name: "quoted_heredoc_bodies_are_not_scanned_as_commands",
			doc: "```bash\n" +
				"cat <<'EOF' > /tmp/sample.sh\n" +
				"bq-quarantine-replay -max-rps=200\n" +
				"echo \"$(bq-quarantine-replay -max-rps=200)\"\n" +
				"`bq-quarantine-replay -max-rps=200`\n" +
				"# trailing \\\n" +
				"EOF\n" +
				"cat <<-\"END\"\n" +
				"\t$(bq-quarantine-replay -max-rps=200)\n" +
				"\tEND\n" +
				"cat <<\\DONE\n" +
				"bq-quarantine-replay -max-rps=200\n" +
				"DONE\n" +
				"```\n",
			want: wantAllMissing,
		},
		{
			name: "commands_opening_or_following_quoted_heredoc_are_still_checked",
			doc: "```bash\n" +
				"cat <<'EOF' | bq-quarantine-replay -max-rps=200\n" +
				"$(bq-quarantine-replay -ignored-inside=1)\n" +
				"EOF\n" +
				"bq-quarantine-replay -bad-after=1\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-bad-after=1"`,
			}, wantOtherMissing...),
		},
		{
			name: "unquoted_heredoc_skips_literal_commands_but_checks_substitutions",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"bq-quarantine-replay -literal-only=1\n" +
				"$(bq-quarantine-replay -max-rps=200)\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "cmd_subst_depth_limit_fails_closed",
			doc: "```bash\n" +
				strings.Repeat("$(echo ", 15) + "$(bq-quarantine-replay -max-rps=200)" + strings.Repeat(")", 16) + "\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:2: shell command substitution nesting exceeds maximum depth (16)",
			}, wantAllMissing...),
		},
		{
			name: "cmd_subst_at_depth_15_still_reports_bad_flag",
			doc: "```bash\n" +
				strings.Repeat("$(echo ", 14) + "$(bq-quarantine-replay -max-rps=200)" + strings.Repeat(")", 15) + "\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "bool_flag_before_adjacent_path_redirects_still_splits",
			doc:  "```bash\nbq-quarantine-replay -dry-run </tmp/in.jsonl>/tmp/out.jsonl -max-rps=200\n```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "broader_flag_value_placeholders_do_not_hide_next_flag_or_conflicts",
			doc: "```bash\n" +
				"bq-quarantine-replay -input=<~/ckpt.json> -max-rps=200\n" +
				"bq-quarantine-replay -input=<$HOME/quarantine.jsonl> -max-rps=200\n" +
				"bq-quarantine-replay -input=<*.jsonl> -max-rps=200\n" +
				"bq-quarantine-replay -input=<spans,logs> -max-rps=200\n" +
				"bq-quarantine-replay -input=<k=v> -max-rps=200\n" +
				"bq-quarantine-replay -input=<http://host/%20> -max-rps=200\n" +
				"bq-quarantine-replay -checkpoint-file <dir>=foo -max-rps=200\n" +
				"bq-quarantine-replay -input=<~/q.jsonl> -bq-project=x\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:7: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:8: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				"synthetic.md:9: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
			}, wantOtherMissing...),
		},
		{
			name: "bare_command_glob_redirect_still_splits",
			doc:  "```bash\nbq-quarantine-replay <*.jsonl>/dev/null -max-rps=200\n```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "list_indented_fence_heredoc_terminates_and_checks_following_commands",
			doc: "  1. Run:\n\n" +
				"     ```bash\n" +
				"     cat <<'EOF'\n" +
				"     bq-quarantine-replay -ignored-inside=1\n" +
				"     EOF\n" +
				"     bq-quarantine-replay -bad-after=1\n" +
				"     ```\n",
			want: append([]string{
				`synthetic.md:7: bq-quarantine-replay uses unknown flag "-bad-after=1"`,
			}, wantOtherMissing...),
		},
		{
			name: "heredoc_trailing_space_delimiter_fails_closed_as_unterminated",
			doc: "```bash\n" +
				"cat <<'EOF'\n" +
				"bq-quarantine-replay -ignored-inside=1\n" +
				"EOF \n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: unterminated here-document (expected "EOF")`,
			}, wantAllMissing...),
		},
		{
			name: "heredoc_dash_with_space_indented_terminator_fails_closed",
			doc: "```bash\n" +
				"cat <<-'EOF'\n" +
				"bq-quarantine-replay -ignored-inside=1\n" +
				"  EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: unterminated here-document (expected "EOF")`,
			}, wantAllMissing...),
		},
		{
			name: "unterminated_heredoc_fails_closed",
			doc: "```bash\n" +
				"cat <<'EOF'\n" +
				"bq-quarantine-replay -ignored-inside=1\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: unterminated here-document (expected "EOF")`,
			}, wantAllMissing...),
		},
		{
			name: "multiline_cmd_subst_inside_unquoted_heredoc_checks_all_lines",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"$(\n" +
				"bq-quarantine-replay -max-rps=200\n" +
				")\n" +
				"$(echo ok\n" +
				"bq-quarantine-replay -max-rps=200)\n" +
				"$(# comment\n" +
				"bq-quarantine-replay -max-rps=200)\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:8: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "standalone_arith_quoted_let_and_proc_subst_do_not_start_heredocs",
			doc: "```bash\n" +
				"(( 1 << 2 ))\n" +
				"let \"x=1<<2\"\n" +
				"echo ok >(cat <<'INNER')\n" +
				"bq-quarantine-replay -bad-after=1\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:5: bq-quarantine-replay uses unknown flag "-bad-after=1"`,
			}, wantOtherMissing...),
		},
		{
			name: "unquoted_let_bitshift_starts_heredoc_like_bash",
			doc: "```bash\n" +
				"let x=1<<2\n" +
				"bq-quarantine-replay -ignored-after=1\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: unterminated here-document (expected "2")`,
			}, wantAllMissing...),
		},
		{
			name: "redirect_after_flag_does_not_desync_later_flag_value_placeholder",
			doc: "```bash\n" +
				"bq-quarantine-replay -input < /tmp/in.jsonl -checkpoint-file </path/to/ckpt.json> -max-rps=200\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:2: bq-quarantine-replay flag -input is missing its value",
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "unquoted_heredoc_nesting_depth_16_fails_closed",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				strings.Repeat("$(echo ", 15) + "$(bq-quarantine-replay -max-rps=200)" + strings.Repeat(")", 16) + "\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:3: shell command substitution nesting exceeds maximum depth (16)",
			}, wantAllMissing...),
		},
		{
			name: "unquoted_heredoc_nesting_depth_15_still_reports_bad_flag",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				strings.Repeat("$(echo ", 14) + "$(bq-quarantine-replay -max-rps=200)" + strings.Repeat(")", 15) + "\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "unquoted_heredoc_unclosed_cmd_subst_fails_closed_at_opening_line",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"header\n" +
				"$(\n" +
				"bq-quarantine-replay -max-rps=200\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:4: unclosed command substitution "$(" in here-document`,
			}, wantAllMissing...),
		},
		{
			name: "unquoted_heredoc_unclosed_cmd_subst_inside_param_expansion_fails_closed",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"${var:-$(bq-quarantine-replay -max-rps=200}\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:3: unclosed command substitution "$(" in here-document`,
			}, wantAllMissing...),
		},
		{
			name: "unquoted_heredoc_unclosed_param_expansion_and_backtick_fail_closed",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"${var:-missing_close\n" +
				"EOF\n" +
				"cat <<EOF\n" +
				"`bq-quarantine-replay -max-rps=200\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:3: unclosed parameter expansion "${" in here-document`,
				`synthetic.md:6: unclosed backtick command substitution in here-document`,
			}, wantAllMissing...),
		},
		{
			name: "unquoted_heredoc_escaped_unclosed_cmd_subst_passes",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"\\$(bq-quarantine-replay -max-rps=200\n" +
				"EOF\n" +
				"```\n",
			want: wantAllMissing,
		},
		{
			name: "quoted_heredoc_unclosed_cmd_subst_ignored",
			doc: "```bash\n" +
				"cat <<'EOF'\n" +
				"$(\n" +
				"bq-quarantine-replay -max-rps=200\n" +
				"EOF\n" +
				"```\n",
			want: wantAllMissing,
		},
		{
			name: "missing_flag_value_before_adjacent_file_redirects_fails_closed",
			doc: "```bash\n" +
				"bq-quarantine-replay -input <rows.jsonl>/dev/null\n" +
				"bq-quarantine-replay -input <rows.jsonl>/tmp/out.jsonl\n" +
				"bq-quarantine-replay -input </tmp/in.jsonl>/tmp/out.jsonl\n" +
				"bq-quarantine-replay -input </tmp/in>/tmp/out\n" +
				"bq-quarantine-replay -input <rows>/dev/null\n" +
				"bq-quarantine-replay -input=<rows.jsonl>/dev/null -bq-project=my-project\n" +
				"```\n",
			want: append([]string{
				"synthetic.md:2: bq-quarantine-replay flag -input is missing its value",
				"synthetic.md:3: bq-quarantine-replay flag -input is missing its value",
				"synthetic.md:4: bq-quarantine-replay flag -input is missing its value",
				"synthetic.md:5: bq-quarantine-replay flag -input is missing its value",
				"synthetic.md:6: bq-quarantine-replay flag -input is missing its value",
				"synthetic.md:7: bq-quarantine-replay combines -input with -bq-project; the CLI rejects that pair with exit status 2",
			}, wantOtherMissing...),
		},
		{
			name: "plus_in_bare_redirect_splits_while_flag_value_plus_stays_intact",
			doc: "```bash\n" +
				"<rows+logs.jsonl> /dev/null bq-quarantine-replay -max-rps=200\n" +
				"bq-quarantine-replay -dry-run <rows+logs.jsonl> /dev/null\n" +
				"bq-quarantine-replay -since <2026-01-01T00:00:00+00:00> -dry-run\n" +
				"bq-quarantine-replay -since=<2026-01-01T00:00:00+00:00> -dry-run\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "lone_ampersand_resets_segment_for_following_cli",
			doc: "```bash\n" +
				"sleep 1 & bq-quarantine-replay -input </path/to/q.jsonl> -output=/tmp/r.jsonl\n" +
				"sleep 1 & bq-quarantine-replay -input </path/to/q.jsonl> -max-rps=200\n" +
				"sleep 1&bq-quarantine-replay -max-rps=200\n" +
				"nohup bq-quarantine-replay -input=/tmp/q.jsonl -output=/tmp/r.jsonl&\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "double_quoted_multiline_cmd_subst_queues_quoted_heredoc",
			doc: "```bash\n" +
				"payload=\"$(cat <<'JSON'\n" +
				"bq-quarantine-replay -max-rps=200\n" +
				"JSON\n" +
				")\"\n" +
				"bq-quarantine-replay -bad-after=1\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-bad-after=1"`,
			}, wantOtherMissing...),
		},
		{
			name: "double_quoted_multiline_cmd_subst_unquoted_heredoc_and_opening_line_checked",
			doc: "```bash\n" +
				"payload=\"$(cat <<JSON # <<'FAKE'\n" +
				"bq-quarantine-replay -literal-only=1\n" +
				"$(bq-quarantine-replay -max-rps=200)\n" +
				"JSON\n" +
				")\"\n" +
				"payload=\"$(cat <<'JSON' | bq-quarantine-replay -bad-pipe=1\n" +
				"bq-quarantine-replay -ignored-body=1\n" +
				"JSON\n" +
				")\"\n" +
				"payload=\"${x:-$(cat <<'JSON' | bq-quarantine-replay -bad-param-pipe=1 # <<'FAKE'\n" +
				"bq-quarantine-replay -ignored-param-body=1\n" +
				"JSON\n" +
				")}\"\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:7: bq-quarantine-replay uses unknown flag "-bad-pipe=1"`,
				`synthetic.md:11: bq-quarantine-replay uses unknown flag "-bad-param-pipe=1"`,
			}, wantOtherMissing...),
		},
		{
			name: "unquoted_heredoc_single_quoted_param_expansion_runs_cmd_subst",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"${var:-'$(bq-quarantine-replay -max-rps=200)'}\n" +
				"${var:-'`bq-quarantine-replay -bad-bt=1`'}\n" +
				"EOF\n" +
				"echo \"${var:-'$(bq-quarantine-replay -bad-dq=1)'}\"\n" +
				"echo \"${var:-'$(bq-quarantine-replay -bad-both-a=1)' $(bq-quarantine-replay -bad-both-b=2)}\"\n" +
				"echo ${var:-'$(bq-quarantine-replay -ignored-unquoted=1)'}\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:3: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:4: bq-quarantine-replay uses unknown flag "-bad-bt=1"`,
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-bad-dq=1"`,
				`synthetic.md:7: bq-quarantine-replay uses unknown flag "-bad-both-a=1"`,
				`synthetic.md:7: bq-quarantine-replay uses unknown flag "-bad-both-b=2"`,
			}, wantOtherMissing...),
		},
		{
			name: "double_quoted_param_expansion_with_single_quoted_quote_preserves_outer_extent",
			doc: "```bash\n" +
				"clean=\"${raw//'\"'/}\"; diff <(bq-quarantine-replay -max-rps=200) x\n" +
				"clean=\"${raw//'\"'/}\" # ; bq-quarantine-replay -ignored-comment=1 $(bq-quarantine-replay -ignored-comment-subst=1)\n" +
				"clean=\"${raw//'\"'/}\"; echo 'bq-quarantine-replay -ignored-single=1'\n" +
				"clean=\"${raw//'\"'/}\"; cat <<'EOF'\n" +
				"bq-quarantine-replay -ignored-quoted-heredoc=1\n" +
				"EOF\n" +
				"cat <<EOF\n" +
				"${x%'\"'}\n" +
				"${v:-'}'}\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:2: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
			}, wantOtherMissing...),
		},
		{
			name: "unquoted_heredoc_line_continuations_preserve_physical_line_numbers",
			doc: "```bash\n" +
				"cat <<EOF\n" +
				"first \\\n" +
				"continued \\\n" +
				"line\n" +
				"$(bq-quarantine-replay -max-rps=200)\n" +
				"prefix \\\n" +
				"$(bq-quarantine-replay -bad-after-cont=1)\n" +
				"another \\\n" +
				"wrap\n" +
				"$(\n" +
				"bq-quarantine-replay -never-closed=1\n" +
				"EOF\n" +
				"```\n",
			want: append([]string{
				`synthetic.md:6: bq-quarantine-replay uses unknown flag "-max-rps=200"`,
				`synthetic.md:8: bq-quarantine-replay uses unknown flag "-bad-after-cont=1"`,
				`synthetic.md:11: unclosed command substitution "$(" in here-document`,
			}, wantOtherMissing...),
		},
	}
	for _, tc := range exactCases {
		t.Run(tc.name, func(t *testing.T) {
			got := troubleshootingCLIFlagProblems(cliFlags, "synthetic.md", tc.doc)
			if !slices.Equal(got, tc.want) {
				t.Errorf("troubleshootingCLIFlagProblems(%q) = %v, want %v", tc.doc, got, tc.want)
			}
		})
	}

	t.Run("tokenizer_preserves_placeholders_and_splits_redirects", func(t *testing.T) {
		cases := []struct {
			name string
			line string
			want []tsShellTok
		}{
			{
				name: "placeholders_with_suffix_and_path",
				line: "bq-quarantine-replay -otlp-endpoint=<collector-host>:4318 -checkpoint-file=<run-id>.json -bq-project=<project>-prod -bq-dataset=<project>:<dataset>",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "-otlp-endpoint=<collector-host>:4318"},
					{text: "-checkpoint-file=<run-id>.json"},
					{text: "-bq-project=<project>-prod"},
					{text: "-bq-dataset=<project>:<dataset>"},
				},
			},
			{
				name: "adjacent_path_redirects_split",
				line: "bq-quarantine-replay </tmp/in.jsonl>/tmp/out.jsonl <rows.jsonl>/dev/null <data/in.jsonl>out.jsonl",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "<"}, {text: "/tmp/in.jsonl"}, {text: ">"}, {text: "/tmp/out.jsonl"},
					{text: "<"}, {text: "rows.jsonl"}, {text: ">"}, {text: "/dev/null"},
					{text: "<"}, {text: "data/in.jsonl"}, {text: ">"}, {text: "out.jsonl"},
				},
			},
			{
				name: "ansi_c_quoted_word_with_escaped_quote_and_space",
				line: "bq-quarantine-replay -bq-project=$'my\\'proj 1' -dry-run",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "-bq-project=my'proj 1", quoted: true},
					{text: "-dry-run"},
				},
			},
			{
				name: "at_boundary_service_account_placeholder",
				line: "gcloud auth print-access-token --impersonate-service-account=<sa-name>@<project-id>.iam.gserviceaccount.com",
				want: []tsShellTok{
					{text: "gcloud"},
					{text: "auth"},
					{text: "print-access-token"},
					{text: "--impersonate-service-account=<sa-name>@<project-id>.iam.gserviceaccount.com"},
				},
			},
			{
				name: "equals_slash_and_rfc3339_offset_placeholders",
				line: "bq-quarantine-replay -input=</path/to/quarantine.jsonl> -since=<2026-01-01T00:00:00+00:00> -max-rps=200",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "-input=</path/to/quarantine.jsonl>"},
					{text: "-since=<2026-01-01T00:00:00+00:00>"},
					{text: "-max-rps=200"},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := tsShellTokens(tc.line)
				if !slices.Equal(got, tc.want) {
					t.Errorf("tsShellTokens(%q) = %+v, want %+v", tc.line, got, tc.want)
				}
			})
		}

		cliCases := []struct {
			name string
			line string
			want []tsShellTok
		}{
			{
				name: "space_separated_flag_value_placeholders",
				line: "bq-quarantine-replay -input </path/to/quarantine.jsonl> -checkpoint-file <dir>/tmp/ckpt.json -since <2026-01-01T00:00:00+00:00> -max-rps=200",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "-input"}, {text: "</path/to/quarantine.jsonl>"},
					{text: "-checkpoint-file"}, {text: "<dir>/tmp/ckpt.json"},
					{text: "-since"}, {text: "<2026-01-01T00:00:00+00:00>"},
					{text: "-max-rps=200"},
				},
			},
			{
				name: "bool_flag_does_not_suppress_adjacent_redirects",
				line: "bq-quarantine-replay -dry-run </tmp/in.jsonl>/tmp/out.jsonl -max-rps=200",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "-dry-run"},
					{text: "<"}, {text: "/tmp/in.jsonl"}, {text: ">"}, {text: "/tmp/out.jsonl"},
					{text: "-max-rps=200"},
				},
			},
			{
				name: "value_flag_splits_adjacent_file_redirects_but_keeps_dir_placeholder",
				line: "bq-quarantine-replay -input <rows.jsonl>/dev/null -checkpoint-file <dir>/tmp/ckpt.json",
				want: []tsShellTok{
					{text: "bq-quarantine-replay"},
					{text: "-input"},
					{text: "<"}, {text: "rows.jsonl"}, {text: ">"}, {text: "/dev/null"},
					{text: "-checkpoint-file"}, {text: "<dir>/tmp/ckpt.json"},
				},
			},
			{
				name: "lone_ampersand_emits_separator_and_resets_segment",
				line: "sleep 1 & bq-quarantine-replay -input </path/to/q.jsonl>",
				want: []tsShellTok{
					{text: "sleep"}, {text: "1"}, {text: "&"},
					{text: "bq-quarantine-replay"},
					{text: "-input"}, {text: "</path/to/q.jsonl>"},
				},
			},
			{
				name: "bare_plus_redirect_splits_cleanly",
				line: "<rows+logs.jsonl> /dev/null bq-quarantine-replay -since <2026-01-01T00:00:00+00:00>",
				want: []tsShellTok{
					{text: "<"}, {text: "rows+logs.jsonl"}, {text: ">"}, {text: "/dev/null"},
					{text: "bq-quarantine-replay"},
					{text: "-since"}, {text: "<2026-01-01T00:00:00+00:00>"},
				},
			},
		}
		for _, tc := range cliCases {
			t.Run(tc.name, func(t *testing.T) {
				got := tsShellTokensWithCLIFlags(tc.line, cliFlags)
				if !slices.Equal(got, tc.want) {
					t.Errorf("tsShellTokensWithCLIFlags(%q) = %+v, want %+v", tc.line, got, tc.want)
				}
			})
		}
	})
}

func TestTroubleshootingClauseTail(t *testing.T) {
	cases := []struct {
		name  string
		input string
		start int
		want  string
	}{
		{
			name:  "closing_backtick_at_start_resets_inCode_before_semicolon",
			input: "for `otel_quarantine`; rest only if",
			start: len("for `otel_quarantine"),
			want:  "`",
		},
		{
			name:  "mid_backtick_match_closes_before_semicolon",
			input: "noted as `raw_payload truncated to ...`); rest only if",
			start: len("noted as `raw_payload truncated to"),
			want:  " ...`)",
		},
		{
			name:  "semicolon_inside_backticks_ignored_until_outer_semicolon",
			input: "see `a; b`; more",
			start: 0,
			want:  "see `a; b`",
		},
		{
			name:  "parenthetical_semicolon_ignored_until_period",
			input: "source (note; docs) if retries remain. next",
			start: len("source"),
			want:  " (note; docs) if retries remain",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tsClauseTail(tc.input, tc.start)
			if got != tc.want {
				t.Errorf("tsClauseTail(%q, %d) = %q, want %q", tc.input, tc.start, got, tc.want)
			}
		})
	}
}

func TestTroubleshootingReadmeLinkProblems(t *testing.T) {
	troubleshootingDoc := "# Troubleshooting\n\n## Startup Errors\n"

	t.Run("valid_top_level_and_operational_links_pass", func(t *testing.T) {
		readme := "# Exporter\n\nSee [guide](docs/troubleshooting.md).\n\n## Configuration\n\nSee [startup](docs/troubleshooting.md#startup-errors).\n"
		require.Empty(t, troubleshootingReadmeLinkProblems(readme, troubleshootingDoc))
	})

	t.Run("fenced_code_block_links_are_ignored", func(t *testing.T) {
		readme := "# Exporter\n\n```markdown\n[guide](docs/troubleshooting.md)\n```\n\n## Configuration\n\n```markdown\n[startup](docs/troubleshooting.md#startup-errors)\n```\n"
		probs := troubleshootingReadmeLinkProblems(readme, troubleshootingDoc)
		require.Len(t, probs, 2)
		require.Contains(t, probs[0], "missing top-level navigation link")
		require.Contains(t, probs[1], "missing operational/error-recovery link")
	})

	t.Run("broken_anchor_fails_closed", func(t *testing.T) {
		readme := "# Exporter\n\nSee [guide](docs/troubleshooting.md).\n\n## Configuration\n\nSee [missing](docs/troubleshooting.md#missing-anchor).\n"
		probs := troubleshootingReadmeLinkProblems(readme, troubleshootingDoc)
		require.NotEmpty(t, probs)
		require.True(t, slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "points to missing heading anchor #missing-anchor in docs/troubleshooting.md")
		}))
	})

	t.Run("unclosed_fence_fails_closed", func(t *testing.T) {
		readme := "# Exporter\n\nSee [guide](docs/troubleshooting.md).\n\n## Configuration\n\nSee [startup](docs/troubleshooting.md).\n\n```yaml\nexporters:\n"
		probs := troubleshootingReadmeLinkProblems(readme, troubleshootingDoc)
		require.Len(t, probs, 1)
		require.Contains(t, probs[0], "unclosed fenced code block")
	})
}
