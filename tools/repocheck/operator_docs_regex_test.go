// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	schemaValidationBackfillDocRelPath = "docs/operator-guides/schema-validation-and-backfill.md"
	helmTemplatesDirRelPath            = "deploy/helm/bigquery-otel-collector/templates"
	helmValuesRelPath                  = "deploy/helm/bigquery-otel-collector/values.yaml"
	dockerfileGoreleaserRelPath        = "Dockerfile.goreleaser"
	collectorPublishedImageRepo        = "ghcr.io/googlecloudplatform/bq-otel-collector"
	collectorEntrypointBinary          = "/otelcol-bq"
)

var (
	opDocHelmChartRefRE                = regexp.MustCompile(`(?i)deploy/helm/bigquery-otel-collector\b`)
	opDocDaemonSetWordRE               = regexp.MustCompile(`(?i)\bDaemonSets?\b`)
	opDocClauseSplitRE                 = regexp.MustCompile("(?i)(?:[,;:|]|--|\u2014|\\b(?:and|but|while|whereas|although|though|however)\\b)")
	opDocDaemonSetNegVerbClauseRE      = regexp.MustCompile(`(?i)\b(?:does\s+not|doesn't|cannot|can't|will\s+not|won't|never)\s+(?:renders?|deploys?|supports?|creates?|provides?|includes?|templates?|ships?|runs?|installs?|uses?|manages?|generates?|emits?)\b`)
	opDocDaemonSetDirectModifierTailRE = regexp.MustCompile("(?i)^\\s*(?:(?:a|an|any|the|per-pod|per-node|node-local|kubernetes|k8s|collector|sidecar|or)\\s+)*`?$")
	opDocDaemonSetDirectNegPrefixRE    = regexp.MustCompile("(?i)(?:\\b(?:rather\\s+than|instead\\s+of|not(?:\\s+as)?|no|without|excludes?|omits?|lacks?)\\b)\\s+(?:(?:a|an|any|per-pod|per-node|node-local|kubernetes|k8s|collector|sidecar|or)\\s+)*`?$")
	opDocDaemonSetPassiveNegSuffixRE   = regexp.MustCompile("(?i)^`?\\s*(?:mode\\s+|workloads?\\s+|deployments?\\s+|manifests?\\s+|templates?\\s+)?(?:is|are)\\s+(?:not\\s+(?:rendered|deployed|supported|created|provided|included|templated|shipped|run|installed|used|available)|unsupported)\\b")
	opDocHelmSlashedCommandNameRE      = regexp.MustCompile("(?i)(?:\\bcommand\\.name\\s*[:=]\\s*[\"']?/[^`\"'\\s]+|\\bcommand:[ \\t]*(?:#[^\\n]*)?\\n(?:[ \\t]*>[ \\t]*)*[ \\t]+name:\\s*[\"']?/[^`\"'\\s]+)")
	opDocBackfillRedactCaveatRE        = regexp.MustCompile("(?i)contiguous\\s+16-digit\\s+numbers\\s+without\\s+hyphen/space\\s+separators\\s+or\\s+luhn\\s+validation[^`]*\\(for\\s+example\\s+`([^`]+)`\\)")
	opDocSpanFieldsOversizeQualRE      = regexp.MustCompile("(?i)span names,\\s*status messages,?\\s+and\\s+span\\s+event names\\s+are\\s+size-rejected before offload[^;]*`limits\\.on_oversize`[^;]*`\"reject\"`[^;]*truncated in place[^;]*utf-8 rune boundaries[^;]*`is_truncated = true`[^;]*`\"truncate\"`")
	opDocRoutinesTVFOnlyQualRE         = regexp.MustCompile("(?i)`bigquery\\.routines\\.create`,\\s*`bigquery\\.routines\\.get`,\\s*and\\s*`bigquery\\.routines\\.update`\\s*\\(only needed when\\s*`auto_create\\.companion_tvfs`\\s*is enabled\\)")
	helmTemplateDaemonSetKindRE        = regexp.MustCompile(`(?m)^\s*kind:\s*DaemonSet\b`)
	helmImageRepoRE                    = regexp.MustCompile(`(?m)^\s*repository:\s*(\S+)\s*$`)
	dockerfileEntrypointRE             = regexp.MustCompile(`(?m)^\s*ENTRYPOINT\s*\[\s*"([^"]+)"\s*\]\s*$`)
)

type opDocShellSegment struct {
	style string // "single", "double", "ansi_c", or "unquoted"
	raw   string
	val   string
}

type opDocShellToken struct {
	line          int
	isSep         bool
	text          string
	segments      []opDocShellSegment
	unclosedQuote string
}

type opDocRedactPatternMatch struct {
	docRelPath    string
	line          int
	segments      []opDocShellSegment
	pattern       string
	unclosedQuote string
	missingValue  bool
}

type opDocParagraph struct {
	startLine int
	text      string
}

func unescapeBashDoubleQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\\', '"', '$', '`':
				b.WriteByte(s[i+1])
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unescapeBashUnquoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hasDoubleEscapedRE2Meta(pattern string) bool {
	return strings.Contains(pattern, `\\b`) ||
		strings.Contains(pattern, `\\d`) ||
		strings.Contains(pattern, `\\w`) ||
		strings.Contains(pattern, `\\s`)
}

func hasUnquotedSingleEscapedRE2Meta(raw string) bool {
	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			i++
			continue
		}
		j := i
		for j < len(raw) && raw[j] == '\\' {
			j++
		}
		if j < len(raw) && j-i == 1 {
			switch raw[j] {
			case 'b', 'd', 'w', 's':
				return true
			}
		}
		i = j
	}
	return false
}

func stripMarkdownBlockquotePrefix(line string, maxDepth int) (string, int) {
	rest := line
	depth := 0
	for maxDepth < 0 || depth < maxDepth {
		trimmedLeft := strings.TrimLeft(rest, " \t")
		if !strings.HasPrefix(trimmedLeft, ">") {
			break
		}
		rest = trimmedLeft[1:]
		if strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "\t") {
			rest = rest[1:]
		}
		depth++
	}
	return rest, depth
}

func extractMarkdownCodeBlocks(markdown string) ([]tsCodeBlock, int) {
	var out []tsCodeBlock
	lines := strings.Split(docsNormalizeEOL(markdown), "\n")
	fenceChar := byte(0)
	fenceLen := 0
	fenceQuoteDepth := 0
	lang := ""
	indent := ""
	openLine := 0
	unclosedLine := 0
	startLine := 0
	var buf strings.Builder

	checkOpeningFence := func(lineIdx int, line string) bool {
		unquoted, qDepth := stripMarkdownBlockquotePrefix(line, -1)
		trimmed := strings.TrimSpace(unquoted)
		if len(trimmed) < 3 || (trimmed[0] != '`' && trimmed[0] != '~') {
			return false
		}
		ch := trimmed[0]
		runLen := 0
		for runLen < len(trimmed) && trimmed[runLen] == ch {
			runLen++
		}
		if runLen < 3 {
			return false
		}
		rest := strings.TrimSpace(trimmed[runLen:])
		if ch == '`' && strings.ContainsRune(rest, '`') {
			return false
		}
		fenceChar = ch
		fenceLen = runLen
		fenceQuoteDepth = qDepth
		indent = unquoted[:len(unquoted)-len(strings.TrimLeft(unquoted, " \t"))]
		lang = strings.ToLower(rest)
		if sp := strings.IndexAny(lang, " \t"); sp >= 0 {
			lang = lang[:sp]
		}
		openLine = lineIdx + 1
		startLine = lineIdx + 2
		buf.Reset()
		return true
	}

	for i, line := range lines {
		if fenceLen == 0 {
			checkOpeningFence(i, line)
			continue
		}
		unquoted, qDepth := stripMarkdownBlockquotePrefix(line, fenceQuoteDepth)
		if qDepth < fenceQuoteDepth {
			out = append(out, tsCodeBlock{lang: lang, line: startLine, indent: indent, body: buf.String()})
			if unclosedLine == 0 {
				unclosedLine = openLine
			}
			fenceChar = 0
			fenceLen = 0
			fenceQuoteDepth = 0
			lang = ""
			indent = ""
			openLine = 0
			checkOpeningFence(i, line)
			continue
		}
		trimmed := strings.TrimSpace(unquoted)
		if len(trimmed) >= fenceLen && trimmed[0] == fenceChar {
			runLen := 0
			for runLen < len(trimmed) && trimmed[runLen] == fenceChar {
				runLen++
			}
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				out = append(out, tsCodeBlock{lang: lang, line: startLine, indent: indent, body: buf.String()})
				fenceChar = 0
				fenceLen = 0
				fenceQuoteDepth = 0
				lang = ""
				indent = ""
				openLine = 0
				continue
			}
		}
		buf.WriteString(unquoted)
		buf.WriteByte('\n')
	}
	if fenceLen != 0 {
		out = append(out, tsCodeBlock{lang: lang, line: startLine, indent: indent, body: buf.String()})
		if unclosedLine == 0 {
			unclosedLine = openLine
		}
	}
	return out, unclosedLine
}

func tokenizeShellWords(body string, baseLine int) []opDocShellToken {
	s := docsNormalizeEOL(body)
	var (
		tokens      []opDocShellToken
		segs        []opDocShellSegment
		unqRaw      strings.Builder
		inWord      bool
		wordLine    = baseLine
		line        = baseLine
		atWordStart = true
	)
	flushUnquoted := func() {
		if unqRaw.Len() == 0 {
			return
		}
		raw := unqRaw.String()
		segs = append(segs, opDocShellSegment{
			style: "unquoted",
			raw:   raw,
			val:   unescapeBashUnquoted(raw),
		})
		unqRaw.Reset()
	}
	flushWord := func(unclosed string) {
		flushUnquoted()
		if inWord {
			var full strings.Builder
			for _, seg := range segs {
				full.WriteString(seg.val)
			}
			tokens = append(tokens, opDocShellToken{
				line:          wordLine,
				text:          full.String(),
				segments:      segs,
				unclosedQuote: unclosed,
			})
			segs = nil
			inWord = false
		}
		atWordStart = true
	}
	startWord := func() {
		if !inWord {
			inWord = true
			wordLine = line
		}
		atWordStart = false
	}

	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			flushWord("")
			i++
		case c == '\n':
			flushWord("")
			tokens = append(tokens, opDocShellToken{line: line, isSep: true, text: "\n"})
			line++
			i++
		case c == '#' && atWordStart:
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == ';' || c == '|' || c == '&' || c == '(' || c == ')':
			flushWord("")
			sep := s[i : i+1]
			if i+1 < len(s) && ((c == ';' && s[i+1] == ';') || (c == '|' && s[i+1] == '|') || (c == '&' && s[i+1] == '&')) {
				sep = s[i : i+2]
				i += 2
			} else {
				i++
			}
			tokens = append(tokens, opDocShellToken{line: line, isSep: true, text: sep})
		case c == '\\':
			if i+1 < len(s) && s[i+1] == '\n' {
				line++
				i += 2
				continue
			}
			startWord()
			if i+1 < len(s) {
				unqRaw.WriteByte('\\')
				unqRaw.WriteByte(s[i+1])
				i += 2
			} else {
				unqRaw.WriteByte('\\')
				i++
			}
		case c == '\'':
			startWord()
			flushUnquoted()
			i++
			segStart := i
			closed := false
			for i < len(s) {
				if s[i] == '\'' {
					closed = true
					break
				}
				if s[i] == '\n' {
					line++
				}
				i++
			}
			raw := s[segStart:i]
			segs = append(segs, opDocShellSegment{style: "single", raw: raw, val: raw})
			if !closed {
				flushWord("'")
				return tokens
			}
			i++
		case c == '"' || (c == '$' && i+1 < len(s) && s[i+1] == '"'):
			startWord()
			flushUnquoted()
			if c == '$' {
				i++
			}
			i++
			var dqRaw strings.Builder
			closed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					if s[i+1] == '\n' {
						line++
						i += 2
						continue
					}
					dqRaw.WriteByte('\\')
					dqRaw.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					closed = true
					i++
					break
				}
				if s[i] == '\n' {
					line++
				}
				dqRaw.WriteByte(s[i])
				i++
			}
			raw := dqRaw.String()
			segs = append(segs, opDocShellSegment{style: "double", raw: raw, val: unescapeBashDoubleQuoted(raw)})
			if !closed {
				flushWord(`"`)
				return tokens
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '\'':
			startWord()
			flushUnquoted()
			val, nextIdx, ok := parseBashAnsiCDelim(s, i+2)
			if !ok {
				raw := s[i+2:]
				line += strings.Count(raw, "\n")
				segs = append(segs, opDocShellSegment{style: "ansi_c", raw: raw, val: raw})
				flushWord("$'")
				return tokens
			}
			raw := s[i+2 : nextIdx-1]
			line += strings.Count(raw, "\n")
			segs = append(segs, opDocShellSegment{style: "ansi_c", raw: raw, val: val})
			i = nextIdx
		default:
			startWord()
			unqRaw.WriteByte(c)
			i++
		}
	}
	flushWord("")
	return tokens
}

func trimShellSegmentPrefix(seg opDocShellSegment, valBytes int) opDocShellSegment {
	restVal := seg.val[valBytes:]
	var restRaw string
	switch seg.style {
	case "single":
		restRaw = seg.raw[valBytes:]
	case "double":
		produced := 0
		i := 0
		for i < len(seg.raw) && produced < valBytes {
			if seg.raw[i] == '\\' && i+1 < len(seg.raw) {
				switch seg.raw[i+1] {
				case '\\', '"', '$', '`':
					i += 2
					produced++
					continue
				}
			}
			i++
			produced++
		}
		restRaw = seg.raw[i:]
	case "ansi_c":
		if eq := strings.IndexByte(seg.raw, '='); eq >= 0 {
			restRaw = seg.raw[eq+1:]
		} else {
			restRaw = restVal
		}
	default:
		produced := 0
		i := 0
		for i < len(seg.raw) && produced < valBytes {
			if seg.raw[i] == '\\' && i+1 < len(seg.raw) {
				i += 2
				produced++
				continue
			}
			i++
			produced++
		}
		restRaw = seg.raw[i:]
	}
	return opDocShellSegment{
		style: seg.style,
		raw:   restRaw,
		val:   restVal,
	}
}

func splitRedactFlagValueSegments(tok opDocShellToken) ([]opDocShellSegment, bool) {
	if len(tok.segments) == 0 {
		return nil, false
	}
	var prefixLen int
	switch {
	case strings.HasPrefix(tok.text, "--redact-value-pattern="):
		prefixLen = len("--redact-value-pattern=")
	case strings.HasPrefix(tok.text, "-redact-value-pattern="):
		prefixLen = len("-redact-value-pattern=")
	default:
		return nil, false
	}
	remaining := prefixLen
	var out []opDocShellSegment
	for idx, seg := range tok.segments {
		if remaining == 0 {
			out = append(out, tok.segments[idx:]...)
			break
		}
		if len(seg.val) <= remaining {
			remaining -= len(seg.val)
			continue
		}
		out = append(out, trimShellSegmentPrefix(seg, remaining))
		out = append(out, tok.segments[idx+1:]...)
		break
	}
	return out, true
}

func joinSegmentValues(segs []opDocShellSegment) string {
	var b strings.Builder
	for _, seg := range segs {
		b.WriteString(seg.val)
	}
	return b.String()
}

func extractRedactPatterns(docRelPath, markdown string) ([]opDocRedactPatternMatch, int) {
	blocks, unclosedLine := extractMarkdownCodeBlocks(markdown)
	var matches []opDocRedactPatternMatch
	for _, blk := range blocks {
		switch blk.lang {
		case "bash", "sh", "shell", "zsh", "":
		default:
			continue
		}
		toks := tokenizeShellWords(blk.body, blk.line)
		for i := 0; i < len(toks); i++ {
			tok := toks[i]
			if tok.isSep {
				continue
			}
			if valSegs, ok := splitRedactFlagValueSegments(tok); ok {
				matches = append(matches, opDocRedactPatternMatch{
					docRelPath:    docRelPath,
					line:          tok.line,
					segments:      valSegs,
					pattern:       joinSegmentValues(valSegs),
					unclosedQuote: tok.unclosedQuote,
				})
				continue
			}
			if tok.text == "-redact-value-pattern" || tok.text == "--redact-value-pattern" {
				if i+1 >= len(toks) || toks[i+1].isSep {
					matches = append(matches, opDocRedactPatternMatch{
						docRelPath:   docRelPath,
						line:         tok.line,
						missingValue: true,
					})
					continue
				}
				valTok := toks[i+1]
				i++
				matches = append(matches, opDocRedactPatternMatch{
					docRelPath:    docRelPath,
					line:          valTok.line,
					segments:      valTok.segments,
					pattern:       valTok.text,
					unclosedQuote: valTok.unclosedQuote,
				})
			}
		}
	}
	return matches, unclosedLine
}

func checkSchemaValidationBackfillRedactCaveat(markdown string) []string {
	var probs []string
	var formattedPattern string
	var caveatLine int
	for _, para := range splitMarkdownParagraphs(markdown) {
		if m := opDocBackfillRedactCaveatRE.FindStringSubmatch(para.text); len(m) == 2 {
			formattedPattern = m[1]
			caveatLine = para.startLine
			break
		}
	}
	if formattedPattern == "" {
		return []string{fmt.Sprintf("%s: missing contiguous 16-digit / hyphen-space separator / Luhn validation caveat with formatted-number regex example", schemaValidationBackfillDocRelPath)}
	}
	where := fmt.Sprintf("%s:%d", schemaValidationBackfillDocRelPath, caveatLine)
	compiled, err := redact.CompilePatterns([]string{formattedPattern})
	if err != nil {
		return []string{fmt.Sprintf("%s: formatted PAN caveat example %q failed redact.CompilePatterns: %v", where, formattedPattern, err)}
	}
	if _, err := redact.New(redact.Config{
		BlockedValuePatterns: []string{formattedPattern},
		RedactLogBody:        true,
	}); err != nil {
		return []string{fmt.Sprintf("%s: formatted PAN caveat example %q rejected by redact.New: %v", where, formattedPattern, err)}
	}
	re := compiled[0]
	for _, sample := range []string{"4111-1111-1111-1111", "4111 1111 1111 1111", "4111111111111111"} {
		if !re.MatchString(sample) {
			probs = append(probs, fmt.Sprintf("%s: formatted PAN caveat example %q does not match %q", where, formattedPattern, sample))
		}
		input := "card=" + sample + " ok"
		if got := re.ReplaceAllString(input, "[REDACTED]"); got != "card=[REDACTED] ok" {
			probs = append(probs, fmt.Sprintf("%s: formatted PAN caveat example %q redaction on %q produced %q, want %q", where, formattedPattern, sample, got, "card=[REDACTED] ok"))
		}
	}
	for _, nonPAN := range []string{"order-12345", "4111-1111-1111-111", "4111-1111-1111-11119", "4111_1111_1111_1111"} {
		if re.MatchString(nonPAN) {
			probs = append(probs, fmt.Sprintf("%s: formatted PAN caveat example %q unexpectedly matched non-PAN input %q", where, formattedPattern, nonPAN))
		}
	}
	return probs
}

func checkOperatorDocsRedactPatterns(docs map[string]string) []string {
	var probs []string
	var relPaths []string
	for rel := range docs {
		relPaths = append(relPaths, rel)
	}
	slices.Sort(relPaths)

	backfillPatterns := 0
	for _, rel := range relPaths {
		found, unclosedLine := extractRedactPatterns(rel, docs[rel])
		if unclosedLine > 0 {
			probs = append(probs, fmt.Sprintf("%s:%d: unclosed Markdown code fence", rel, unclosedLine))
		}
		for _, m := range found {
			where := fmt.Sprintf("%s:%d", m.docRelPath, m.line)
			if m.missingValue {
				probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern is missing its value argument", where))
				continue
			}
			if m.unclosedQuote != "" {
				probs = append(probs, fmt.Sprintf("%s: unclosed %s quote in -redact-value-pattern", where, m.unclosedQuote))
				continue
			}
			for _, seg := range m.segments {
				switch seg.style {
				case "single":
					if hasDoubleEscapedRE2Meta(seg.raw) {
						probs = append(probs, fmt.Sprintf("%s: single-quoted -redact-value-pattern=%q double-escapes RE2 metacharacters inside bash single quotes", where, seg.raw))
					}
				case "double":
					if hasDoubleEscapedRE2Meta(seg.val) {
						probs = append(probs, fmt.Sprintf("%s: double-quoted -redact-value-pattern=%q over-escapes RE2 metacharacters (evaluates to %q)", where, seg.raw, seg.val))
					}
				case "ansi_c":
					if strings.ContainsRune(seg.val, '\b') {
						probs = append(probs, fmt.Sprintf("%s: ANSI-C quoted -redact-value-pattern=$'%s' turns \\b into ASCII backspace instead of an RE2 word boundary", where, seg.raw))
					}
					if hasDoubleEscapedRE2Meta(seg.val) {
						probs = append(probs, fmt.Sprintf("%s: ANSI-C quoted -redact-value-pattern=$'%s' over-escapes RE2 metacharacters (evaluates to %q)", where, seg.raw, seg.val))
					}
				case "unquoted":
					if hasUnquotedSingleEscapedRE2Meta(seg.raw) {
						probs = append(probs, fmt.Sprintf("%s: unquoted -redact-value-pattern=%q loses RE2 backslash escapes in shell word splitting (evaluates to %q)", where, seg.raw, seg.val))
					}
				}
			}
			compiled, err := redact.CompilePatterns([]string{m.pattern})
			if err != nil {
				probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q failed redact.CompilePatterns: %v", where, m.pattern, err))
				continue
			}
			if _, err := redact.New(redact.Config{
				BlockedValuePatterns: []string{m.pattern},
				RedactLogBody:        true,
			}); err != nil {
				probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q rejected by redact.New: %v", where, m.pattern, err))
				continue
			}
			if m.docRelPath == schemaValidationBackfillDocRelPath {
				backfillPatterns++
				re := compiled[0]
				if !re.MatchString("4111111111111111") {
					probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q does not match a 16-digit PAN (4111111111111111)", where, m.pattern))
				}
				if got := re.ReplaceAllString("card=4111111111111111 ok", "[REDACTED]"); got != "card=[REDACTED] ok" {
					probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q redaction produced %q, want %q", where, m.pattern, got, "card=[REDACTED] ok"))
				}
				for _, nonPAN := range []string{"order-12345", "411111111111111", "41111111111111119", `\b\dddd\dddd\dddd\dddd\b`} {
					if re.MatchString(nonPAN) {
						probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q unexpectedly matched non-PAN input %q", where, m.pattern, nonPAN))
					}
				}
			}
		}
	}
	if backfillDoc, ok := docs[schemaValidationBackfillDocRelPath]; ok {
		if backfillPatterns == 0 {
			probs = append(probs, fmt.Sprintf("%s: expected at least one -redact-value-pattern example", schemaValidationBackfillDocRelPath))
		}
		probs = append(probs, checkSchemaValidationBackfillRedactCaveat(backfillDoc)...)
	}
	return probs
}

func hasClosingBacktickRun(s string, from, runLen int) bool {
	for i := from; i < len(s); {
		if s[i] == '`' {
			j := i
			for j < len(s) && s[j] == '`' {
				j++
			}
			if j-i == runLen {
				return true
			}
			i = j
			continue
		}
		i++
	}
	return false
}

func splitMarkdownTableRow(line string) []string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}
	var cells []string
	var cur strings.Builder
	inTicks := 0
	endedWithUnescapedPipe := false

	for i := 0; i < len(trimmed); {
		c := trimmed[i]
		if inTicks > 0 {
			if c == '\\' && i+1 < len(trimmed) && trimmed[i+1] == '|' {
				cur.WriteByte('\\')
				cur.WriteByte('|')
				i += 2
				continue
			}
			if c == '`' {
				j := i
				for j < len(trimmed) && trimmed[j] == '`' {
					j++
				}
				if j-i == inTicks {
					inTicks = 0
				}
				cur.WriteString(trimmed[i:j])
				i = j
				continue
			}
			cur.WriteByte(c)
			i++
			continue
		}
		if c == '\\' && i+1 < len(trimmed) {
			next := trimmed[i+1]
			if next == '|' || next == '\\' || next == '`' {
				cur.WriteByte('\\')
				cur.WriteByte(next)
				i += 2
				continue
			}
		}
		if c == '`' {
			j := i
			for j < len(trimmed) && trimmed[j] == '`' {
				j++
			}
			runLen := j - i
			if hasClosingBacktickRun(trimmed, j, runLen) {
				inTicks = runLen
			}
			cur.WriteString(trimmed[i:j])
			i = j
			continue
		}
		if c == '|' {
			cells = append(cells, cur.String())
			cur.Reset()
			endedWithUnescapedPipe = (i+1 == len(trimmed))
			i++
			continue
		}
		cur.WriteByte(c)
		i++
	}
	if !endedWithUnescapedPipe {
		cells = append(cells, cur.String())
	}
	if strings.HasPrefix(trimmed, "|") && len(cells) > 0 && cells[0] == "" {
		cells = cells[1:]
	}
	return cells
}

func checkTroubleshootingDocAccuracy(markdown string) []string {
	var probs []string
	var foundIAMRow, foundValueSizeRow bool
	section := ""
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			section = trimmed
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := splitMarkdownTableRow(trimmed)
		if len(cells) < 3 {
			continue
		}
		col1 := strings.TrimSpace(cells[0])
		col3 := strings.TrimSpace(cells[2])
		where := fmt.Sprintf("%s:%d", troubleshootingDocRelPath, lineIdx+1)

		if strings.Contains(section, "Startup 403, 404, IAM") && strings.Contains(col1, "403 PermissionDenied") {
			foundIAMRow = true
			for _, want := range []string{
				"`auto_create.companion_tvfs`",
				"`bigquery.routines.create`",
				"`bigquery.routines.get`",
				"`bigquery.routines.update`",
			} {
				if !strings.Contains(col3, want) {
					probs = append(probs, fmt.Sprintf("%s: 403 IAM remediation missing %s", where, want))
				}
			}
			if !opDocRoutinesTVFOnlyQualRE.MatchString(col3) {
				probs = append(probs, fmt.Sprintf("%s: 403 IAM remediation must qualify bigquery.routines.{create,get,update} as only needed when auto_create.companion_tvfs is enabled", where))
			}
		}

		if strings.Contains(section, "GCS Offload") && strings.Contains(col1, `reason="value_size"`) {
			foundValueSizeRow = true
			lower := strings.ToLower(col3)
			if strings.Contains(lower, "strictly rejects signal rows") {
				probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row contradicts limits.on_oversize: \"truncate\" with \"strictly rejects signal rows\"", where))
			}
			if strings.Contains(lower, "truncation applies only to `raw_payload`") {
				probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row contradicts limits.on_oversize: \"truncate\" with \"truncation applies only to `raw_payload`\"", where))
			}
			if !opDocSpanFieldsOversizeQualRE.MatchString(col3) {
				probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row must qualify span names, status messages, and span event names under both limits.on_oversize \"reject\" and \"truncate\" (UTF-8 rune-boundary truncation with is_truncated = true)", where))
			}
			for _, want := range []string{
				"`limits.on_oversize`",
				"`\"reject\"`",
				"`\"truncate\"`",
				"`ContractV1_1`",
				"Terraform `schema_version = \"1.1.0\"`",
				"`is_truncated = true`",
			} {
				if !strings.Contains(col3, want) {
					probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row missing %s", where, want))
				}
			}
		}
	}
	if !foundIAMRow {
		probs = append(probs, fmt.Sprintf("%s: missing 403 PermissionDenied IAM table row", troubleshootingDocRelPath))
	}
	if !foundValueSizeRow {
		probs = append(probs, fmt.Sprintf("%s: missing reason=\"value_size\" table row", troubleshootingDocRelPath))
	}
	return probs
}

func splitMarkdownParagraphs(markdown string) []opDocParagraph {
	var paragraphs []opDocParagraph
	var cur strings.Builder
	startLine := 0
	inFence := false
	fenceChar := byte(0)
	fenceLen := 0
	fenceQuoteDepth := 0

	flush := func() {
		if cur.Len() > 0 {
			paragraphs = append(paragraphs, opDocParagraph{
				startLine: startLine,
				text:      cur.String(),
			})
			cur.Reset()
			startLine = 0
		}
	}

	for i, rawLine := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		if inFence {
			unquoted, qDepth := stripMarkdownBlockquotePrefix(rawLine, fenceQuoteDepth)
			if qDepth < fenceQuoteDepth {
				inFence = false
				fenceChar = 0
				fenceLen = 0
				fenceQuoteDepth = 0
			} else {
				trimmed := strings.TrimSpace(unquoted)
				if len(trimmed) >= fenceLen && trimmed[0] == fenceChar {
					n := 0
					for n < len(trimmed) && trimmed[n] == fenceChar {
						n++
					}
					if n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
						inFence = false
						fenceChar = 0
						fenceLen = 0
						fenceQuoteDepth = 0
					}
				}
				continue
			}
		}

		unquoted, qDepth := stripMarkdownBlockquotePrefix(rawLine, -1)
		trimmed := strings.TrimSpace(unquoted)
		if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
			ch := trimmed[0]
			n := 0
			for n < len(trimmed) && trimmed[n] == ch {
				n++
			}
			if n >= 3 && (ch != '`' || !strings.ContainsRune(trimmed[n:], '`')) {
				flush()
				inFence = true
				fenceChar = ch
				fenceLen = n
				fenceQuoteDepth = qDepth
				continue
			}
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || strings.HasPrefix(trimmed, "|") {
			flush()
			if strings.HasPrefix(trimmed, "|") {
				paragraphs = append(paragraphs, opDocParagraph{
					startLine: i + 1,
					text:      trimmed,
				})
			}
			continue
		}
		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			flush()
		}
		if cur.Len() == 0 {
			startLine = i + 1
		} else {
			cur.WriteByte(' ')
		}
		cur.WriteString(trimmed)
	}
	flush()
	return paragraphs
}

func hasSentenceAbbrevSuffix(prefix string) bool {
	lower := strings.ToLower(prefix)
	for _, abbr := range []string{"e.g.", "i.e.", "etc.", "vs.", "cf."} {
		if !strings.HasSuffix(lower, abbr) {
			continue
		}
		beforeIdx := len(lower) - len(abbr) - 1
		if beforeIdx < 0 {
			return true
		}
		b := lower[beforeIdx]
		isWord := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if !isWord {
			return true
		}
	}
	return false
}

func nextTokenStartsASCIILowercase(s string, from int) bool {
	j := from
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	for j < len(s) && (s[j] == '"' || s[j] == '\'' || s[j] == '(' || s[j] == '[') {
		j++
	}
	return j < len(s) && s[j] >= 'a' && s[j] <= 'z'
}

func splitSentencesOutsideBackticks(paragraph string) []string {
	var sentences []string
	start := 0
	inTicks := 0
	for i := 0; i < len(paragraph); {
		if paragraph[i] == '`' {
			j := i
			for j < len(paragraph) && paragraph[j] == '`' {
				j++
			}
			runLen := j - i
			switch {
			case inTicks == 0:
				inTicks = runLen
			case runLen == inTicks:
				inTicks = 0
			}
			i = j
			continue
		}
		if inTicks == 0 && (paragraph[i] == '.' || paragraph[i] == '!' || paragraph[i] == '?') {
			if paragraph[i] == '.' && hasSentenceAbbrevSuffix(paragraph[:i+1]) {
				i++
				continue
			}
			end := i
			for end+1 < len(paragraph) && (paragraph[end+1] == ')' || paragraph[end+1] == ']' || paragraph[end+1] == '"' || paragraph[end+1] == '\'') {
				end++
			}
			if end+1 == len(paragraph) || paragraph[end+1] == ' ' || paragraph[end+1] == '\t' {
				if paragraph[i] == '.' && nextTokenStartsASCIILowercase(paragraph, end+1) {
					i = end + 1
					continue
				}
				if s := strings.TrimSpace(paragraph[start : end+1]); s != "" {
					sentences = append(sentences, s)
				}
				start = end + 1
				i = end + 1
				continue
			}
		}
		i++
	}
	if s := strings.TrimSpace(paragraph[start:]); s != "" {
		sentences = append(sentences, s)
	}
	return sentences
}

func isDaemonSetOccurrenceNegated(text string, matchStart, matchEnd int) bool {
	if opDocDaemonSetPassiveNegSuffixRE.MatchString(text[matchEnd:]) {
		return true
	}
	before := text[:matchStart]
	clauseBefore := before
	if splits := opDocClauseSplitRE.FindAllStringIndex(before, -1); len(splits) > 0 {
		clauseBefore = before[splits[len(splits)-1][1]:]
	}
	if opDocDaemonSetDirectNegPrefixRE.MatchString(clauseBefore) {
		return true
	}
	if negs := opDocDaemonSetNegVerbClauseRE.FindAllStringIndex(clauseBefore, -1); len(negs) > 0 {
		tail := clauseBefore[negs[len(negs)-1][1]:]
		if opDocDaemonSetDirectModifierTailRE.MatchString(tail) {
			return true
		}
	}
	return false
}

func claimsHelmChartDaemonSet(unit string) bool {
	if !opDocHelmChartRefRE.MatchString(unit) {
		return false
	}
	locs := opDocDaemonSetWordRE.FindAllStringIndex(unit, -1)
	if len(locs) == 0 {
		return false
	}
	for _, loc := range locs {
		if !isDaemonSetOccurrenceNegated(unit, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

func checkDeploymentModelsHelmWorkloadAccuracy(markdown string, helmTemplates map[string]string, helmValues, dockerfile string) []string {
	var probs []string
	var tmplNames []string
	for rel := range helmTemplates {
		tmplNames = append(tmplNames, rel)
	}
	slices.Sort(tmplNames)
	if len(tmplNames) == 0 {
		probs = append(probs, fmt.Sprintf("%s: expected at least one Helm template YAML file", helmTemplatesDirRelPath))
	}
	for _, rel := range tmplNames {
		body := helmTemplates[rel]
		if helmTemplateDaemonSetKindRE.MatchString(body) || strings.Contains(body, "DaemonSet") {
			probs = append(probs, fmt.Sprintf("%s: unexpected DaemonSet kind in Helm template; update deployment-models test expectations", rel))
		}
	}

	imageRepo := ""
	if m := helmImageRepoRE.FindStringSubmatch(docsNormalizeEOL(helmValues)); len(m) == 2 {
		imageRepo = strings.Trim(m[1], `"'`)
	}
	if imageRepo != collectorPublishedImageRepo {
		probs = append(probs, fmt.Sprintf("%s: image.repository = %q, want %q", helmValuesRelPath, imageRepo, collectorPublishedImageRepo))
	}
	entrypoint := ""
	if m := dockerfileEntrypointRE.FindStringSubmatch(docsNormalizeEOL(dockerfile)); len(m) == 2 {
		entrypoint = m[1]
	}
	if entrypoint != collectorEntrypointBinary {
		probs = append(probs, fmt.Sprintf("%s: ENTRYPOINT = %q, want %q", dockerfileGoreleaserRelPath, entrypoint, collectorEntrypointBinary))
	}

	for _, para := range splitMarkdownParagraphs(markdown) {
		if strings.HasPrefix(para.text, "|") {
			if claimsHelmChartDaemonSet(para.text) {
				probs = append(probs, fmt.Sprintf("%s:%d: claims deploy/helm/bigquery-otel-collector/ supports or deploys a DaemonSet: %q", deploymentModelsDocRelPath, para.startLine, para.text))
			}
			continue
		}
		for _, sentence := range splitSentencesOutsideBackticks(para.text) {
			if claimsHelmChartDaemonSet(sentence) {
				probs = append(probs, fmt.Sprintf("%s:%d: claims deploy/helm/bigquery-otel-collector/ supports or deploys a DaemonSet: %q", deploymentModelsDocRelPath, para.startLine, sentence))
			}
		}
	}

	normMD := docsNormalizeEOL(markdown)
	lines := strings.Split(normMD, "\n")
	currentModel := ""
	templates := map[string]*strings.Builder{
		"Model A": {},
		"Model B": {},
	}
	collectingModel := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			collectingModel = ""
			switch {
			case strings.HasPrefix(trimmed, "## Model A:"):
				currentModel = "Model A"
			case strings.HasPrefix(trimmed, "## Model B:"):
				currentModel = "Model B"
			default:
				currentModel = ""
			}
			continue
		}
		if currentModel == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "**Template:**") {
			collectingModel = currentModel
		}
		if collectingModel != "" {
			if trimmed == "" {
				collectingModel = ""
				continue
			}
			b := templates[collectingModel]
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(trimmed)
		}
	}

	expectedCommandName := strings.TrimPrefix(collectorEntrypointBinary, "/")
	if entrypoint != "" {
		expectedCommandName = strings.TrimPrefix(entrypoint, "/")
	}
	wantImageToken := "`" + collectorPublishedImageRepo + "`"
	wantCommandToken := "`command.name: " + expectedCommandName + "`"
	for _, loc := range opDocHelmSlashedCommandNameRE.FindAllStringIndex(normMD, -1) {
		lineNum := 1 + strings.Count(normMD[:loc[0]], "\n")
		probs = append(probs, fmt.Sprintf("%s:%d: sets command.name with a leading slash (upstream chart prepends '/'); use %s", deploymentModelsDocRelPath, lineNum, wantCommandToken))
	}
	for _, model := range []string{"Model A", "Model B"} {
		tmpl := templates[model].String()
		if tmpl == "" {
			probs = append(probs, fmt.Sprintf("%s: missing **Template:** paragraph under %s", deploymentModelsDocRelPath, model))
			continue
		}
		if strings.Contains(tmpl, "`otelcol-bq` image") {
			probs = append(probs, fmt.Sprintf("%s: %s **Template:** paragraph refers to `otelcol-bq` as an image instead of %s + %s", deploymentModelsDocRelPath, model, wantImageToken, wantCommandToken))
		}
		for _, want := range []string{
			"`deploy/helm/bigquery-otel-collector/`",
			"`Deployment`",
			"`StatefulSet`",
			"`persistentQueue.enabled: true`",
			"`DaemonSet`",
			"`opentelemetry-collector`",
			wantImageToken,
			wantCommandToken,
		} {
			if !strings.Contains(tmpl, want) {
				probs = append(probs, fmt.Sprintf("%s: %s **Template:** paragraph missing %s", deploymentModelsDocRelPath, model, want))
			}
		}
	}
	return probs
}

func TestOperatorDocsRedactValuePatterns(t *testing.T) {
	t.Parallel()
	repoRoot := testsupport.RepoRoot(t)
	docsRoot := filepath.Join(repoRoot, "docs")
	docs := map[string]string{}
	err := filepath.WalkDir(docsRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		docs[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatalf("walk docs/: %v", err)
	}

	if probs := checkOperatorDocsRedactPatterns(docs); len(probs) > 0 {
		t.Fatalf("operator docs redact-value-pattern checks failed:\n%s", strings.Join(probs, "\n"))
	}

	orig := docs[schemaValidationBackfillDocRelPath]
	const origFlag = `-redact-value-pattern='\b\d{4}\d{4}\d{4}\d{4}\b'`
	for _, tc := range []struct {
		name     string
		repl     string
		wantSubs []string
	}{
		{
			name:     "double_escaped_pan_regex_fails",
			repl:     `-redact-value-pattern='\\b\\d{4}\\d{4}\\d{4}\\d{4}\\b'`,
			wantSubs: []string{"double-escapes RE2 metacharacters", "does not match a 16-digit PAN"},
		},
		{
			name:     "space_separated_single_quoted_double_escaped_fails",
			repl:     `-redact-value-pattern '\\b\\d{4}\\d{4}\\d{4}\\d{4}\\b'`,
			wantSubs: []string{"double-escapes RE2 metacharacters", "does not match a 16-digit PAN"},
		},
		{
			name:     "double_quoted_quad_escaped_fails",
			repl:     `-redact-value-pattern="\\\\b\\\\d{4}\\\\d{4}\\\\d{4}\\\\d{4}\\\\b"`,
			wantSubs: []string{"over-escapes RE2 metacharacters", "does not match a 16-digit PAN"},
		},
		{
			name:     "double_quoted_space_separated_invalid_re2_fails",
			repl:     `--redact-value-pattern "[unclosed"`,
			wantSubs: []string{"failed redact.CompilePatterns"},
		},
		{
			name:     "unquoted_single_backslash_pan_regex_fails",
			repl:     `-redact-value-pattern=\b\d{4}\d{4}\d{4}\d{4}\b`,
			wantSubs: []string{"loses RE2 backslash escapes", "does not match a 16-digit PAN"},
		},
		{
			name:     "unquoted_mixed_single_and_double_backslash_pan_regex_fails",
			repl:     `-redact-value-pattern=\b\\d{4}\\d{4}\\d{4}\\d{4}\b`,
			wantSubs: []string{"loses RE2 backslash escapes", "does not match a 16-digit PAN"},
		},
		{
			name:     "quoted_flag_prefix_before_equals_invalid_re2_fails",
			repl:     `"-redact-value-pattern"='[unclosed'`,
			wantSubs: []string{"failed redact.CompilePatterns"},
		},
		{
			name:     "escaped_equals_flag_prefix_invalid_re2_fails",
			repl:     `-redact-value-pattern\='[unclosed'`,
			wantSubs: []string{"failed redact.CompilePatterns"},
		},
		{
			name:     "unquoted_space_separated_invalid_re2_fails",
			repl:     `-redact-value-pattern [unclosed`,
			wantSubs: []string{"failed redact.CompilePatterns"},
		},
		{
			name:     "line_continuation_double_escaped_pan_fails",
			repl:     "-redact-value-pattern \\\n  '\\\\b\\\\d{4}'",
			wantSubs: []string{"double-escapes RE2 metacharacters", "does not match a 16-digit PAN"},
		},
		{
			name:     "unclosed_double_quote_fails",
			repl:     `-redact-value-pattern="[unclosed`,
			wantSubs: []string{`unclosed " quote in -redact-value-pattern`},
		},
		{
			name:     "unclosed_single_quote_fails",
			repl:     `-redact-value-pattern='[unclosed`,
			wantSubs: []string{`unclosed ' quote in -redact-value-pattern`},
		},
		{
			name:     "glued_broken_tail_after_single_quote_fails",
			repl:     `-redact-value-pattern='\b\d{4}\d{4}\d{4}\d{4}\b'[unclosed`,
			wantSubs: []string{"failed redact.CompilePatterns"},
		},
		{
			name:     "ansi_c_invalid_re2_fails_compile",
			repl:     `-redact-value-pattern=$'[unclosed'`,
			wantSubs: []string{"failed redact.CompilePatterns"},
		},
		{
			name:     "ansi_c_word_boundary_backspace_fails",
			repl:     `-redact-value-pattern=$'\b\d{4}\d{4}\d{4}\d{4}\b'`,
			wantSubs: []string{"turns \\b into ASCII backspace", "does not match a 16-digit PAN"},
		},
		{
			name:     "ansi_c_unclosed_quote_fails",
			repl:     `-redact-value-pattern=$'[unclosed`,
			wantSubs: []string{`unclosed $' quote in -redact-value-pattern`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutatedDoc := strings.Replace(orig, origFlag, tc.repl, 1)
			if mutatedDoc == orig {
				t.Fatalf("mutation %q did not match %s", origFlag, schemaValidationBackfillDocRelPath)
			}
			probs := checkOperatorDocsRedactPatterns(map[string]string{
				schemaValidationBackfillDocRelPath: mutatedDoc,
			})
			joined := strings.Join(probs, "\n")
			for _, want := range tc.wantSubs {
				if !strings.Contains(joined, want) {
					t.Fatalf("mutation %s problems = %v, want substring %q", tc.name, probs, want)
				}
			}
		})
	}

	t.Run("double_quoted_valid_pan_regex_passes", func(t *testing.T) {
		t.Parallel()
		mutatedDoc := strings.Replace(orig, origFlag, `-redact-value-pattern="\\b\\d{4}\\d{4}\\d{4}\\d{4}\\b"`, 1)
		if mutatedDoc == orig {
			t.Fatalf("mutation %q did not match %s", origFlag, schemaValidationBackfillDocRelPath)
		}
		if probs := checkOperatorDocsRedactPatterns(map[string]string{
			schemaValidationBackfillDocRelPath: mutatedDoc,
		}); len(probs) > 0 {
			t.Fatalf("valid double-quoted PAN regex unexpectedly failed: %v", probs)
		}
	})

	t.Run("other_doc_line_continuation_invalid_re2_fails", func(t *testing.T) {
		t.Parallel()
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			"docs/other.md": "```bash\nbq-otel-backfill \\\n  -redact-value-pattern \\\n  '[unclosed'\n```\n",
		})
		if !strings.Contains(strings.Join(probs, "\n"), "failed redact.CompilePatterns") {
			t.Fatalf("expected compile error for line-continued pattern, got %v", probs)
		}
	})

	t.Run("tilde_fenced_bash_block_invalid_re2_fails", func(t *testing.T) {
		t.Parallel()
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			"docs/other.md": "~~~bash\nbq-otel-backfill -redact-value-pattern='[unclosed'\n~~~\n",
		})
		if !strings.Contains(strings.Join(probs, "\n"), "failed redact.CompilePatterns") {
			t.Fatalf("expected compile error for tilde-fenced pattern, got %v", probs)
		}
	})

	t.Run("blockquote_admonition_fenced_bash_invalid_re2_fails", func(t *testing.T) {
		t.Parallel()
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			"docs/other.md": "> [!NOTE]\n> ```bash\n> bq-otel-backfill -redact-value-pattern='[unclosed'\n> ```\n",
		})
		if !strings.Contains(strings.Join(probs, "\n"), "failed redact.CompilePatterns") {
			t.Fatalf("expected compile error for blockquote-fenced pattern, got %v", probs)
		}
	})

	t.Run("blockquote_fenced_bash_double_escaped_backfill_fails", func(t *testing.T) {
		t.Parallel()
		mutatedDoc := orig + "\n> ```bash\n> bq-otel-backfill -redact-value-pattern='\\\\b\\\\d{4}'\n> ```\n"
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			schemaValidationBackfillDocRelPath: mutatedDoc,
		})
		joined := strings.Join(probs, "\n")
		for _, want := range []string{"double-escapes RE2 metacharacters", "does not match a 16-digit PAN"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("blockquote backfill problems = %v, want substring %q", probs, want)
			}
		}
	})

	t.Run("unclosed_fenced_bash_block_reports_fence_and_pattern_errors", func(t *testing.T) {
		t.Parallel()
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			"docs/other.md": "```bash\nbq-otel-backfill -redact-value-pattern='[unclosed'\n",
		})
		joined := strings.Join(probs, "\n")
		for _, want := range []string{"unclosed Markdown code fence", "failed redact.CompilePatterns"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("unclosed fence problems = %v, want substring %q", probs, want)
			}
		}
	})

	t.Run("backfill_caveat_missing_fails", func(t *testing.T) {
		t.Parallel()
		mutatedDoc := strings.Replace(orig, "Luhn validation", "checksum checks", 1)
		if mutatedDoc == orig {
			t.Fatalf("expected Luhn validation caveat in %s", schemaValidationBackfillDocRelPath)
		}
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			schemaValidationBackfillDocRelPath: mutatedDoc,
		})
		if !strings.Contains(strings.Join(probs, "\n"), "missing contiguous 16-digit") {
			t.Fatalf("expected missing caveat error, got %v", probs)
		}
	})

	t.Run("backfill_caveat_formatted_pan_missing_separators_fails", func(t *testing.T) {
		t.Parallel()
		mutatedDoc := strings.Replace(orig, `\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b`, `\b\d{4}\d{4}\d{4}\d{4}\b`, 1)
		if mutatedDoc == orig {
			t.Fatalf("expected formatted PAN caveat pattern in %s", schemaValidationBackfillDocRelPath)
		}
		probs := checkOperatorDocsRedactPatterns(map[string]string{
			schemaValidationBackfillDocRelPath: mutatedDoc,
		})
		if !strings.Contains(strings.Join(probs, "\n"), `does not match "4111-1111-1111-1111"`) {
			t.Fatalf("expected formatted PAN mismatch error, got %v", probs)
		}
	})
}

func TestTroubleshootingDocOversizeAndCompanionTVFIAM(t *testing.T) {
	t.Parallel()
	repoRoot := testsupport.RepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(troubleshootingDocRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", troubleshootingDocRelPath, err)
	}
	md := string(raw)
	if probs := checkTroubleshootingDocAccuracy(md); len(probs) > 0 {
		t.Fatalf("troubleshooting doc accuracy checks failed:\n%s", strings.Join(probs, "\n"))
	}

	cases := []struct {
		name     string
		oldText  string
		newText  string
		wantSubs string
	}{
		{
			name:     "omits_companion_tvfs",
			oldText:  "`auto_create.companion_tvfs`",
			newText:  "`auto_create.companion_views`",
			wantSubs: "missing `auto_create.companion_tvfs`",
		},
		{
			name:     "omits_routines_update",
			oldText:  "`bigquery.routines.update`",
			newText:  "`bigquery.tables.update`",
			wantSubs: "missing `bigquery.routines.update`",
		},
		{
			name:     "omits_routines_tvf_only_qualification",
			oldText:  " (only needed when `auto_create.companion_tvfs` is enabled)",
			newText:  "",
			wantSubs: "must qualify bigquery.routines.{create,get,update} as only needed when auto_create.companion_tvfs is enabled",
		},
		{
			name:     "omits_truncate_policy",
			oldText:  "`\"truncate\"`",
			newText:  "`\"reject\"`",
			wantSubs: "missing `\"truncate\"`",
		},
		{
			name:     "omits_terraform_qualifier_on_schema_version",
			oldText:  "Terraform `schema_version = \"1.1.0\"`",
			newText:  "`schema_version = \"1.1.0\"`",
			wantSubs: "missing Terraform `schema_version = \"1.1.0\"`",
		},
		{
			name:     "restores_strictly_rejects_claim",
			oldText:  "subject to `limits.on_oversize`",
			newText:  "strictly rejects signal rows instead of using `limits.on_oversize`",
			wantSubs: "contradicts limits.on_oversize",
		},
		{
			name:     "unqualified_span_fields_before_offload",
			oldText:  "span names, status messages, and span event names are size-rejected before offload under the default `limits.on_oversize` `\"reject\"` (or truncated in place at UTF-8 rune boundaries with `is_truncated = true` under `\"truncate\"`)",
			newText:  "span names, status messages, and span event names are size-rejected before offload",
			wantSubs: "must qualify span names, status messages, and span event names under both limits.on_oversize",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := strings.ReplaceAll(md, tc.oldText, tc.newText)
			if mutated == md {
				t.Fatalf("mutation %q did not match %s", tc.oldText, troubleshootingDocRelPath)
			}
			probs := checkTroubleshootingDocAccuracy(mutated)
			if !strings.Contains(strings.Join(probs, "\n"), tc.wantSubs) {
				t.Fatalf("mutation %s problems = %v, want substring %q", tc.name, probs, tc.wantSubs)
			}
		})
	}

	t.Run("allows_escaped_pipe_in_col1_inline_code", func(t *testing.T) {
		t.Parallel()
		mutated := strings.Replace(md, "`403 PermissionDenied`", "`403 PermissionDenied \\| Forbidden`", 1)
		if mutated == md {
			t.Fatalf("expected 403 PermissionDenied token in %s", troubleshootingDocRelPath)
		}
		if probs := checkTroubleshootingDocAccuracy(mutated); len(probs) > 0 {
			t.Fatalf("escaped pipe in column 1 caused false positives: %v", probs)
		}
	})

	t.Run("split_markdown_table_row_escapes_and_backticks", func(t *testing.T) {
		t.Parallel()
		got := splitMarkdownTableRow("| `a \\| b` | c \\| d | `e | f` | g\\\\| h |")
		want := []string{" `a \\| b` ", " c \\| d ", " `e | f` ", " g\\\\", " h "}
		if !slices.Equal(got, want) {
			t.Fatalf("splitMarkdownTableRow = %#v, want %#v", got, want)
		}
	})
}

func TestDeploymentModelsHelmChartWorkloadKinds(t *testing.T) {
	t.Parallel()
	repoRoot := testsupport.RepoRoot(t)
	mdBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(deploymentModelsDocRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", deploymentModelsDocRelPath, err)
	}
	valuesBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(helmValuesRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", helmValuesRelPath, err)
	}
	dockerfileBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(dockerfileGoreleaserRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", dockerfileGoreleaserRelPath, err)
	}

	tmplMatches, err := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(helmTemplatesDirRelPath), "*.yaml"))
	if err != nil {
		t.Fatalf("glob %s/*.yaml: %v", helmTemplatesDirRelPath, err)
	}
	helmTemplates := make(map[string]string, len(tmplMatches))
	for _, p := range tmplMatches {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			t.Fatalf("rel %s: %v", p, err)
		}
		helmTemplates[filepath.ToSlash(rel)] = string(raw)
	}

	md := string(mdBytes)
	vals := string(valuesBytes)
	dockerfile := string(dockerfileBytes)
	if probs := checkDeploymentModelsHelmWorkloadAccuracy(md, helmTemplates, vals, dockerfile); len(probs) > 0 {
		t.Fatalf("deployment-models Helm workload checks failed:\n%s", strings.Join(probs, "\n"))
	}

	for _, tc := range []struct {
		name     string
		oldText  string
		newText  string
		wantSubs string
	}{
		{
			name:     "rejects_helm_as_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "**Template:** `deploy/helm/bigquery-otel-collector/` with `replicaCount: 1` or as a DaemonSet. Note: `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_renders_deployment_statefulset_or_daemonset_across_backtick_dot_and_wrap",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/` renders a `Deployment`\n(default, for example with `replicaCount: 1`) or a `StatefulSet` (when\n`persistentQueue.enabled: true`).",
			newText:  "**Template:** `deploy/helm/bigquery-otel-collector/` renders a `Deployment`,\n`StatefulSet` (when `persistentQueue.enabled: true`), or\n`DaemonSet`.",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_supports_daemonset_phrasing",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "**Template:** `deploy/helm/bigquery-otel-collector/` supports\n`DaemonSet` deployments. Note: `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_stale_otelcol_bq_image_claim",
			oldText:  "configured with the\n`ghcr.io/googlecloudplatform/bq-otel-collector` image and\n`command.name: otelcol-bq`.",
			newText:  "wrapping the `otelcol-bq` image.",
			wantSubs: "refers to `otelcol-bq` as an image",
		},
		{
			name:     "rejects_leading_slash_command_name",
			oldText:  "`command.name: otelcol-bq`",
			newText:  "`command.name: /otelcol-bq`",
			wantSubs: "sets command.name with a leading slash",
		},
		{
			name:     "rejects_model_b_unqualified_helm_template",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/` deploys the gateway as a\n`Deployment` (default, with `replicaCount: N`) or a `StatefulSet` (when\n`persistentQueue.enabled: true`). Running a node-local `DaemonSet` requires a\ncustom manifest or the upstream `opentelemetry-collector` chart configured\nwith the `ghcr.io/googlecloudplatform/bq-otel-collector` image and\n`command.name: otelcol-bq`.",
			newText:  "**Template:** `deploy/helm/bigquery-otel-collector/` with `replicaCount: N`.",
			wantSubs: "Model B **Template:** paragraph missing `DaemonSet`",
		},
		{
			name:     "rejects_abbreviation_split_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` deploys workloads, e.g. `DaemonSet` and `Deployment`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_parenthesized_negation_followed_by_affirmative_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "(`deploy/helm/bigquery-otel-collector/` does not render a `DaemonSet`.) `deploy/helm/bigquery-otel-collector/` deploys a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_unrelated_no_masking_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "With no network hop, `deploy/helm/bigquery-otel-collector/` deploys a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_unrelated_does_not_clause_masking_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` does not require manual PVCs and deploys a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_cross_clause_negation_masking_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` does not deploy sidecars, only a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_passive_order_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "A node-local `DaemonSet` can be deployed with `deploy/helm/bigquery-otel-collector/`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_unlisted_verb_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` runs a `DaemonSet` on every node.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_markdown_table_row_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "| Model B | `deploy/helm/bigquery-otel-collector/` | `Deployment` or `DaemonSet` |\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_plural_daemonsets_prose_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` deploys `DaemonSets` on every node.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_plural_daemonsets_table_row_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "| Model B | `deploy/helm/bigquery-otel-collector/` | `Deployment` or `DaemonSets` |\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_etc_abbreviation_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` deploys workloads (`Deployment`, `StatefulSet`, etc. `DaemonSet` included).\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_lowercase_continuation_after_dot_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` deploys v1. or `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_etc_lowercase_or_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` deploys workloads such as `Deployment`, `StatefulSet`, etc. or `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_negated_hostnetwork_in_daemonset_mode_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` does not use `hostNetwork` in `DaemonSet` mode.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_negated_serviceaccount_when_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` does not create a `ServiceAccount` when configured as a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_negated_root_privileges_as_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "`deploy/helm/bigquery-otel-collector/` cannot run without root privileges as a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
		{
			name:     "rejects_slashed_command_name_outside_template_paragraph",
			oldText:  "## Model C: Cloud Run",
			newText:  "Set `command.name: /otelcol-bq` in `values.yaml`.\n\n## Model C: Cloud Run",
			wantSubs: "sets command.name with a leading slash",
		},
		{
			name:     "rejects_double_quoted_slashed_command_name",
			oldText:  "## Model C: Cloud Run",
			newText:  "```yaml\ncommand.name: \"/otelcol-bq\"\n```\n\n## Model C: Cloud Run",
			wantSubs: "sets command.name with a leading slash",
		},
		{
			name:     "rejects_helm_set_equals_slashed_command_name",
			oldText:  "## Model C: Cloud Run",
			newText:  "```bash\nhelm upgrade --set command.name=/otelcol-bq\n```\n\n## Model C: Cloud Run",
			wantSubs: "sets command.name with a leading slash",
		},
		{
			name:     "rejects_multiline_yaml_slashed_command_name",
			oldText:  "## Model C: Cloud Run",
			newText:  "```yaml\ncommand:\n  name: /otelcol-bq\n```\n\n## Model C: Cloud Run",
			wantSubs: "sets command.name with a leading slash",
		},
		{
			name:     "rejects_blockquote_daemonset_claim",
			oldText:  "**Template:** `deploy/helm/bigquery-otel-collector/`",
			newText:  "> `deploy/helm/bigquery-otel-collector/` deploys a `DaemonSet`.\n\n**Template:** `deploy/helm/bigquery-otel-collector/`",
			wantSubs: "supports or deploys a DaemonSet",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := strings.Replace(md, tc.oldText, tc.newText, 1)
			if mutated == md {
				t.Fatalf("mutation %s did not match %s", tc.name, deploymentModelsDocRelPath)
			}
			probs := checkDeploymentModelsHelmWorkloadAccuracy(mutated, helmTemplates, vals, dockerfile)
			if !strings.Contains(strings.Join(probs, "\n"), tc.wantSubs) {
				t.Fatalf("mutation %s problems = %v, want substring %q", tc.name, probs, tc.wantSubs)
			}
		})
	}

	t.Run("allows_explicit_clause_local_daemonset_negations", func(t *testing.T) {
		t.Parallel()
		extra := "\n\n`deploy/helm/bigquery-otel-collector/` does not render a `DaemonSet`.\n\n" +
			"`deploy/helm/bigquery-otel-collector/` never deploys a node-local `DaemonSet`.\n\n" +
			"`deploy/helm/bigquery-otel-collector/` does not support `DaemonSets`.\n\n" +
			"`deploy/helm/bigquery-otel-collector/` renders a `Deployment`, not a `DaemonSet`.\n\n" +
			"`DaemonSet` is not supported by `deploy/helm/bigquery-otel-collector/`.\n\n" +
			"(See `deploy/helm/bigquery-otel-collector/` for `Deployment` defaults.) Running a `DaemonSet` requires a custom manifest.\n\n" +
			"| Model B | `deploy/helm/bigquery-otel-collector/` | `Deployment` (not `DaemonSet`) |\n" +
			"\n> ```yaml\n> # Custom manifest alternative to deploy/helm/bigquery-otel-collector/ using a DaemonSet\n> kind: DaemonSet\n> ```\n"
		if probs := checkDeploymentModelsHelmWorkloadAccuracy(md+extra, helmTemplates, vals, dockerfile); len(probs) > 0 {
			t.Fatalf("explicit clause-local DaemonSet negations caused false positives: %v", probs)
		}
	})

	t.Run("rejects_daemonset_in_any_helm_template_file", func(t *testing.T) {
		t.Parallel()
		mutatedTemplates := make(map[string]string, len(helmTemplates)+1)
		for k, v := range helmTemplates {
			mutatedTemplates[k] = v
		}
		mutatedTemplates[helmTemplatesDirRelPath+"/daemonset.yaml"] = "apiVersion: apps/v1\nkind: DaemonSet\n"
		probs := checkDeploymentModelsHelmWorkloadAccuracy(md, mutatedTemplates, vals, dockerfile)
		if !strings.Contains(strings.Join(probs, "\n"), "daemonset.yaml: unexpected DaemonSet kind") {
			t.Fatalf("expected daemonset.yaml rejection, got %v", probs)
		}
	})
}
