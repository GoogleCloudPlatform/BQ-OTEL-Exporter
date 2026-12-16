// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testsupport // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"

import (
	"regexp"
	"strings"
)

// PromMetricPrefix is the Prometheus metric name prefix emitted by the
// BigQuery exporter's self-telemetry.
const PromMetricPrefix = "otelcol_exporter_bigquery_"

// MaskSQLComments replaces characters inside /* ... */ block comments and
// -- ... line comments with spaces while preserving newlines (\n and \r) and
// exact byte offsets. Comment-like sequences inside single-quoted,
// double-quoted, triple-quoted, or backtick-quoted SQL literals are left
// untouched.
func MaskSQLComments(sql string) string {
	buf := []byte(sql)
	n := len(sql)
	for i := 0; i < n; {
		ch := sql[i]
		if ch == '\'' || ch == '"' {
			if i+2 < n && sql[i+1] == ch && sql[i+2] == ch {
				i += 3
				for i < n {
					if sql[i] == '\\' && i+1 < n {
						i += 2
						continue
					}
					if i+2 < n && sql[i] == ch && sql[i+1] == ch && sql[i+2] == ch {
						i += 3
						break
					}
					i++
				}
				continue
			}
			i++
			for i < n && sql[i] != '\n' {
				if sql[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sql[i] == ch {
					i++
					break
				}
				i++
			}
			continue
		}
		if ch == '`' {
			i++
			for i < n && sql[i] != '\n' {
				if sql[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sql[i] == '`' {
					i++
					break
				}
				i++
			}
			continue
		}
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			for i < n && sql[i] != '\n' && sql[i] != '\r' {
				buf[i] = ' '
				i++
			}
			continue
		}
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			buf[i] = ' '
			buf[i+1] = ' '
			i += 2
			for i < n {
				if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					buf[i] = ' '
					buf[i+1] = ' '
					i += 2
					break
				}
				if sql[i] != '\n' && sql[i] != '\r' {
					buf[i] = ' '
				}
				i++
			}
			continue
		}
		i++
	}
	return string(buf)
}

// StripSQLComments masks /* ... */ block comments and -- ... line comments with
// spaces while preserving newlines and byte offsets (leaving quoted SQL
// literals intact), so tests can inspect the active SQL statement of a template.
func StripSQLComments(sql string) string {
	return MaskSQLComments(sql)
}

// Squash removes all whitespace so SQL fragments can be compared regardless of
// indentation or line breaks.
func Squash(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// FirstCapture returns the first capture group of the first match of pattern in
// text, or "" when pattern does not match or defines no capture group.
func FirstCapture(pattern, text string) string {
	m := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// TerraformBlock returns the body of the top-level Terraform block that header
// opens (for example `resource "google_bigquery_table" "otel_spans"`), or ""
// when there is none. Nested blocks are indented, so the block ends at the
// first closing brace in the first column outside heredocs and comments. If the
// opening header line leaves a /* block comment open into the body, the
// returned slice starts at that /* so downstream scanners inherit the comment
// state.
func TerraformBlock(text, header string) string {
	r, ok := terraformBlockBounds(text, header)
	if !ok {
		return ""
	}
	return text[r.bodyCommentStart:r.bodyEnd]
}

// ReplaceTerraformBlock replaces the first occurrence of old with repl inside
// the top-level Terraform block opened by header. If the block is absent or
// unclosed, text is returned unchanged.
func ReplaceTerraformBlock(text, header, old, repl string) string {
	r, ok := terraformBlockBounds(text, header)
	if !ok {
		return text
	}
	return text[:r.blockStart] + strings.Replace(text[r.blockStart:r.blockEnd], old, repl, 1) + text[r.blockEnd:]
}

func isHCLIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isHCLIdentPart(c byte) bool {
	return isHCLIdentStart(c) || (c >= '0' && c <= '9') || c == '-'
}

func isValidHCLIdentifier(s string) bool {
	if s == "" || !isHCLIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isHCLIdentPart(s[i]) {
			return false
		}
	}
	return true
}

func skipHCLInlineWSAndComments(s string, i int) (int, bool) {
	start := i
	for i < len(s) {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		break
	}
	return i, i > start
}

func trailingHCLCommentInfo(s string) (valid bool, unclosedBlockCommentOffset int) {
	i := 0
	for i < len(s) {
		switch s[i] {
		case ' ', '\t':
			i++
		case '#':
			return true, -1
		case '/':
			if i+1 >= len(s) {
				return false, -1
			}
			if s[i+1] == '/' {
				return true, -1
			}
			if s[i+1] == '*' {
				end := strings.Index(s[i+2:], "*/")
				if end < 0 {
					return true, i
				}
				i += 2 + end + 2
				continue
			}
			return false, -1
		default:
			return false, -1
		}
	}
	return true, -1
}

func isHCLTrailingWSOrComment(s string) bool {
	valid, _ := trailingHCLCommentInfo(s)
	return valid
}

func splitHCLHeaderTokens(header string) []string {
	var tokens []string
	i := 0
	for i < len(header) {
		for i < len(header) && (header[i] == ' ' || header[i] == '\t') {
			i++
		}
		if i >= len(header) {
			break
		}
		start := i
		if header[i] == '"' {
			i++
			for i < len(header) {
				if header[i] == '\\' && i+1 < len(header) {
					i += 2
					continue
				}
				if header[i] == '"' {
					i++
					break
				}
				i++
			}
		} else {
			for i < len(header) && header[i] != ' ' && header[i] != '\t' && header[i] != '"' {
				i++
			}
		}
		tokens = append(tokens, header[start:i])
	}
	return tokens
}

func matchTerraformBlockOpenLine(line, header string) (matched bool, unclosedCommentIdx int) {
	if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
		return false, -1
	}
	wantTokens := splitHCLHeaderTokens(header)
	if len(wantTokens) == 0 {
		return false, -1
	}
	i := 0
	prevQuoted := false
	for idx, tok := range wantTokens {
		if idx > 0 {
			var skipped bool
			i, skipped = skipHCLInlineWSAndComments(line, i)
			if !skipped && !prevQuoted && tok[0] != '"' {
				return false, -1
			}
		}
		if !strings.HasPrefix(line[i:], tok) {
			return false, -1
		}
		i += len(tok)
		quoted := tok[len(tok)-1] == '"'
		if !quoted && i < len(line) && isHCLIdentPart(line[i]) {
			return false, -1
		}
		prevQuoted = quoted
	}
	i, _ = skipHCLInlineWSAndComments(line, i)
	if i >= len(line) || line[i] != '{' {
		return false, -1
	}
	valid, commentOffset := trailingHCLCommentInfo(line[i+1:])
	if !valid {
		return false, -1
	}
	if commentOffset >= 0 {
		return true, i + 1 + commentOffset
	}
	return true, -1
}

type terraformBlockRange struct {
	blockStart         int
	bodyCommentStart   int
	bodyStart          int
	bodyEnd            int
	blockEnd           int
	bodyInBlockComment bool
}

func terraformBlockBounds(text, header string) (terraformBlockRange, bool) {
	var r terraformBlockRange
	var ok bool
	var heredocMarker string
	inBlockComment := false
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
		lineContentEnd := pos + len(line)

		if heredocMarker != "" {
			if strings.TrimLeft(line, " \t") == heredocMarker {
				heredocMarker = ""
			}
			pos = nextPos
			continue
		}

		if !inBlockComment {
			if !ok {
				if matched, commentIdx := matchTerraformBlockOpenLine(line, header); matched {
					r.blockStart = pos
					r.bodyStart = min(nextPos, len(text))
					if commentIdx >= 0 {
						r.bodyCommentStart = pos + commentIdx
						r.bodyInBlockComment = true
					} else {
						r.bodyCommentStart = r.bodyStart
					}
					ok = true
				}
			} else if len(line) > 0 && line[0] == '}' && isHCLTrailingWSOrComment(line[1:]) {
				r.bodyEnd = pos
				if r.bodyEnd > r.bodyStart && text[r.bodyEnd-1] == '\n' {
					r.bodyEnd--
					if r.bodyEnd > r.bodyStart && text[r.bodyEnd-1] == '\r' {
						r.bodyEnd--
					}
				}
				r.blockEnd = lineContentEnd
				return r, true
			}
		}

		var marker string
		var startsHeredoc bool
		_, inBlockComment, marker, _, startsHeredoc = scanTerraformHCLLine(line, inBlockComment)
		if startsHeredoc {
			heredocMarker = marker
		}
		pos = nextPos
	}
	return terraformBlockRange{}, false
}

func scanTerraformHCLLine(line string, inBlockComment bool) (code string, nextBlockComment bool, heredocMarker string, heredocCodeIdx int, hasHeredoc bool) {
	var buf strings.Builder
	inString := false
	escaped := false
	lastHeredocIdx := -1
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inBlockComment {
			if ch == '*' && i+1 < len(line) && line[i+1] == '/' {
				inBlockComment = false
				buf.WriteByte(' ')
				i++
			}
			continue
		}
		if inString {
			buf.WriteByte(ch)
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			buf.WriteByte(ch)
			continue
		}
		if ch == '#' || (ch == '/' && i+1 < len(line) && line[i+1] == '/') {
			break
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			inBlockComment = true
			i++
			continue
		}
		if ch == '<' && i+1 < len(line) && line[i+1] == '<' {
			lastHeredocIdx = buf.Len()
			buf.WriteString("<<")
			i++
			continue
		}
		buf.WriteByte(ch)
	}
	codeStr := buf.String()
	if inBlockComment {
		return codeStr, true, "", -1, false
	}
	if lastHeredocIdx < 0 {
		return codeStr, false, "", -1, false
	}
	trimmed := strings.TrimRight(codeStr, " \t")
	if lastHeredocIdx >= len(trimmed) {
		return codeStr, false, "", -1, false
	}
	if lastHeredocIdx > 0 && !strings.ContainsRune(" \t=([,{:>", rune(trimmed[lastHeredocIdx-1])) {
		return codeStr, false, "", -1, false
	}
	rest := strings.TrimPrefix(trimmed[lastHeredocIdx+2:], "-")
	if !isValidHCLIdentifier(rest) {
		return codeStr, false, "", -1, false
	}
	return codeStr, false, rest, lastHeredocIdx, true
}

// TerraformHeredocAttributeSpan returns the byte span [start, end) of the body
// of the first active (non-comment) heredoc attribute assignment `name = <<...`
// inside a Terraform block body. Comments (#, //, /* ... */) and unrelated
// heredocs are skipped so a commented-out or decoy assignment cannot shadow the
// active one.
func TerraformHeredocAttributeSpan(body, name string) (start, end int, ok bool) {
	return terraformHeredocAttributeSpanWithState(body, name, false)
}

func terraformHeredocAttributeSpanWithState(body, name string, inBlockComment bool) (start, end int, ok bool) {
	var skipHeredocMarker string
	var captureMarker string
	captureStart := -1
	pos := 0
	for pos <= len(body) {
		lineEnd := strings.IndexByte(body[pos:], '\n')
		var rawLine string
		var nextPos int
		if lineEnd < 0 {
			rawLine = body[pos:]
			nextPos = len(body) + 1
		} else {
			rawLine = body[pos : pos+lineEnd]
			nextPos = pos + lineEnd + 1
		}
		line := strings.TrimSuffix(rawLine, "\r")

		if captureMarker != "" {
			if strings.TrimLeft(line, " \t") == captureMarker {
				end = pos
				if end > captureStart && body[end-1] == '\n' {
					end--
					if end > captureStart && body[end-1] == '\r' {
						end--
					}
				}
				return captureStart, end, true
			}
			pos = nextPos
			continue
		}

		if skipHeredocMarker != "" {
			if strings.TrimLeft(line, " \t") == skipHeredocMarker {
				skipHeredocMarker = ""
			}
			pos = nextPos
			continue
		}

		var code string
		var marker string
		var heredocIdx int
		var startsHeredoc bool
		code, inBlockComment, marker, heredocIdx, startsHeredoc = scanTerraformHCLLine(line, inBlockComment)
		if startsHeredoc {
			lhs := strings.TrimSpace(code[:heredocIdx])
			if strings.HasSuffix(lhs, "=") && strings.TrimSpace(lhs[:len(lhs)-1]) == name {
				captureMarker = marker
				captureStart = min(nextPos, len(body))
			} else {
				skipHeredocMarker = marker
			}
		}
		pos = nextPos
	}
	return 0, 0, false
}

// TerraformHeredocAttribute returns the body of the first active (non-comment)
// heredoc attribute assignment `name = <<...` inside a Terraform block body.
func TerraformHeredocAttribute(body, name string) (string, bool) {
	start, end, ok := TerraformHeredocAttributeSpan(body, name)
	if !ok {
		return "", false
	}
	return body[start:end], true
}

// TerraformBlockHeredocSpan returns the byte span [start, end) within text of
// the first active (non-comment) heredoc attribute `name` inside the top-level
// Terraform block opened by header.
func TerraformBlockHeredocSpan(text, header, name string) (start, end int, ok bool) {
	r, ok := terraformBlockBounds(text, header)
	if !ok {
		return 0, 0, false
	}
	relStart, relEnd, ok := terraformHeredocAttributeSpanWithState(text[r.bodyStart:r.bodyEnd], name, r.bodyInBlockComment)
	if !ok {
		return 0, 0, false
	}
	return r.bodyStart + relStart, r.bodyStart + relEnd, true
}

// TerraformAttribute returns the expression of the attribute name set in a
// Terraform block body, at any depth, or "" when the body does not set it.
func TerraformAttribute(body, name string) string {
	return FirstCapture(`(?m)^\s+`+regexp.QuoteMeta(name)+`\s+=\s+(.+)$`, body)
}

// AllLogsCanonicalSeverity models the Cloud Logging LogSeverity name and
// number of an OTLP severity_number (nil for NULL) and severity_text as
// implemented by the otel_logs_as_alllogs view.
func AllLogsCanonicalSeverity(number *int64, text string) (string, int64) {
	t := strings.ToUpper(strings.TrimSpace(text))
	var n int64
	switch {
	case number != nil && *number >= 1 && *number <= 8:
		n = 100
	case number != nil && *number >= 9 && *number <= 10:
		n = 200
	case number != nil && *number >= 11 && *number <= 12:
		n = 300
	case number != nil && *number >= 13 && *number <= 16:
		n = 400
	case number != nil && *number >= 17 && *number <= 20:
		n = 500
	case number != nil && *number >= 21 && *number <= 22:
		n = 600
	case number != nil && *number == 23:
		n = 700
	case number != nil && *number == 24:
		n = 800
	default:
		switch t {
		case "TRACE", "TRACE2", "TRACE3", "TRACE4", "DEBUG", "DEBUG2", "DEBUG3", "DEBUG4":
			n = 100
		case "INFO", "INFO2":
			n = 200
		case "INFO3", "INFO4", "NOTICE":
			n = 300
		case "WARN", "WARN2", "WARN3", "WARN4", "WARNING":
			n = 400
		case "ERROR", "ERROR2", "ERROR3", "ERROR4", "ERR":
			n = 500
		case "FATAL", "FATAL2", "CRITICAL", "CRIT":
			n = 600
		case "FATAL3", "ALERT":
			n = 700
		case "FATAL4", "EMERGENCY", "EMERG":
			n = 800
		}
	}
	names := []string{"DEFAULT", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"}
	return names[n/100], n
}
