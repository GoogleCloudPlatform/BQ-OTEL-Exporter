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

var (
	sqlBlockCommentRE = regexp.MustCompile(`(?s)/\*.*?\*/`)
	sqlLineCommentRE  = regexp.MustCompile(`(?m)--.*$`)
)

// StripSQLComments removes /* ... */ block comments and -- ... line comments
// so tests can inspect the active SQL statement of a template.
func StripSQLComments(sql string) string {
	noBlocks := sqlBlockCommentRE.ReplaceAllString(sql, "")
	return sqlLineCommentRE.ReplaceAllString(noBlocks, "")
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
// first closing brace in the first column outside heredocs and comments.
func TerraformBlock(text, header string) string {
	_, bodyStart, bodyEnd, _, ok := terraformBlockBounds(text, header)
	if !ok {
		return ""
	}
	return text[bodyStart:bodyEnd]
}

// ReplaceTerraformBlock replaces the first occurrence of old with repl inside
// the top-level Terraform block opened by header. If the block is absent or
// unclosed, text is returned unchanged.
func ReplaceTerraformBlock(text, header, old, repl string) string {
	blockStart, _, _, blockEnd, ok := terraformBlockBounds(text, header)
	if !ok {
		return text
	}
	return text[:blockStart] + strings.Replace(text[blockStart:blockEnd], old, repl, 1) + text[blockEnd:]
}

func terraformBlockBounds(text, header string) (blockStart, bodyStart, bodyEnd, blockEnd int, ok bool) {
	openLine := header + " {"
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
				if line == openLine {
					blockStart = pos
					bodyStart = min(nextPos, len(text))
					ok = true
				}
			} else if line == "}" || (len(line) > 1 && line[0] == '}' && (line[1] == ' ' || line[1] == '\t' || line[1] == '#')) {
				bodyEnd = pos
				if bodyEnd > bodyStart && text[bodyEnd-1] == '\n' {
					bodyEnd--
					if bodyEnd > bodyStart && text[bodyEnd-1] == '\r' {
						bodyEnd--
					}
				}
				return blockStart, bodyStart, bodyEnd, lineContentEnd, true
			}
		}

		var marker string
		var startsHeredoc bool
		inBlockComment, marker, startsHeredoc = scanTerraformHCLLine(line, inBlockComment)
		if startsHeredoc {
			heredocMarker = marker
		}
		pos = nextPos
	}
	return 0, 0, 0, 0, false
}

func scanTerraformHCLLine(line string, inBlockComment bool) (nextBlockComment bool, heredocMarker string, hasHeredoc bool) {
	var code strings.Builder
	inString := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inBlockComment {
			if ch == '*' && i+1 < len(line) && line[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inString {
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
		code.WriteByte(ch)
	}
	if inBlockComment {
		return true, "", false
	}
	trimmed := strings.TrimRight(code.String(), " \t")
	idx := strings.LastIndex(trimmed, "<<")
	if idx < 0 {
		return false, "", false
	}
	if idx > 0 && !strings.ContainsRune(" \t=([,{:>", rune(trimmed[idx-1])) {
		return false, "", false
	}
	rest := strings.TrimPrefix(trimmed[idx+2:], "-")
	if rest == "" {
		return false, "", false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && (i == 0 || !isDigit) {
			return false, "", false
		}
	}
	return false, rest, true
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
