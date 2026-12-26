// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import "strings"

// isDiagRE2Space matches the exact ASCII character class of RE2 \s in Go's
// regexp package (space, tab, LF, FF, CR; excluding VT and Unicode spaces).
func isDiagRE2Space(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func skipDiagRE2Spaces(s string, i int) int {
	for i < len(s) && isDiagRE2Space(s[i]) {
		i++
	}
	return i
}

// matchDiagCredFileAfterCredentials matches (?:\s+file|\.file):?\s+
// immediately after "credentials" starting at credPos, returning the index
// immediately following the greedy trailing \s+ run.
func matchDiagCredFileAfterCredentials(s string, credPos int) (int, bool) {
	p := credPos + len("credentials")
	if p >= len(s) {
		return 0, false
	}
	if s[p] == '.' {
		if !strings.HasPrefix(s[p+1:], "file") {
			return 0, false
		}
		p += 5
	} else {
		wsEnd := skipDiagRE2Spaces(s, p)
		if wsEnd == p || !strings.HasPrefix(s[wsEnd:], "file") {
			return 0, false
		}
		p = wsEnd + 4
	}
	if p < len(s) && s[p] == ':' {
		p++
	}
	end := skipDiagRE2Spaces(s, p)
	if end == p {
		return 0, false
	}
	return end, true
}

func matchDiagLeadingCredFileOpAt(s string, afterVerb int) (int, bool) {
	wsEnd := skipDiagRE2Spaces(s, afterVerb)
	if wsEnd == afterVerb || !strings.HasPrefix(s[wsEnd:], "credentials") {
		return 0, false
	}
	return matchDiagCredFileAfterCredentials(s, wsEnd)
}

// findNextDiagPathOpPrefix is an allocation-free, strictly linear-time
// replacement for reDiagPathOpPrefix.FindStringIndex(s), matching
// (?:open|lstat|stat|CreateFile|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+
// with exact RE2 leftmost-greedy parity.
func findNextDiagPathOpPrefix(s string) (start, end int, ok bool) {
	const minMatchLen = len("open ")
	if len(s) < minMatchLen {
		return 0, 0, false
	}
	limit := len(s) - minMatchLen
	for i := 0; i <= limit; i++ {
		switch s[i] {
		case 'o':
			if s[i+1] == 'p' && s[i+2] == 'e' && s[i+3] == 'n' && isDiagRE2Space(s[i+4]) {
				return i, skipDiagRE2Spaces(s, i+5), true
			}
		case 's':
			if s[i+1] == 't' && s[i+2] == 'a' && s[i+3] == 't' && isDiagRE2Space(s[i+4]) {
				return i, skipDiagRE2Spaces(s, i+5), true
			}
		case 'l':
			if i+6 <= len(s) && s[i+1] == 's' && s[i+2] == 't' && s[i+3] == 'a' && s[i+4] == 't' && isDiagRE2Space(s[i+5]) {
				return i, skipDiagRE2Spaces(s, i+6), true
			}
			if strings.HasPrefix(s[i:], "loading") {
				if mEnd, matched := matchDiagLeadingCredFileOpAt(s, i+len("loading")); matched {
					return i, mEnd, true
				}
			}
		case 'C':
			if strings.HasPrefix(s[i:], "CreateFile") {
				p := i + len("CreateFile")
				if p < len(s) && isDiagRE2Space(s[p]) {
					return i, skipDiagRE2Spaces(s, p+1), true
				}
			}
		case 'c':
			if strings.HasPrefix(s[i:], "credentials") {
				if mEnd, matched := matchDiagCredFileAfterCredentials(s, i); matched {
					return i, mEnd, true
				}
			}
		case 'r':
			if strings.HasPrefix(s[i:], "reading") {
				if mEnd, matched := matchDiagLeadingCredFileOpAt(s, i+len("reading")); matched {
					return i, mEnd, true
				}
			}
		case 'p':
			if strings.HasPrefix(s[i:], "parsing") {
				if mEnd, matched := matchDiagLeadingCredFileOpAt(s, i+len("parsing")); matched {
					return i, mEnd, true
				}
			}
		}
	}
	return 0, 0, false
}

// findNextDiagCredFileQuotedValStart is an allocation-free, strictly
// linear-time replacement for cursor + m[1] from
// reDiagCredFileQuotedPlainPrefix.FindStringSubmatchIndex(raw[cursor:]) (when
// escapedJSON is false) or reDiagCredFileQuotedEscapedPrefix (when escapedJSON
// is true). Because every match contains the non-self-overlapping literal
// "credentials" and any optional leading verb cannot span an earlier
// "credentials", the earliest matching "credentials" at >= cursor always
// yields the exact RE2 leftmost match end index.
func findNextDiagCredFileQuotedValStart(raw string, cursor int, escapedJSON bool) (int, bool) {
	if cursor < 0 || cursor >= len(raw) {
		return 0, false
	}
	for pos := cursor; pos < len(raw); {
		rel := strings.Index(raw[pos:], "credentials")
		if rel < 0 {
			return 0, false
		}
		credPos := pos + rel
		if end, ok := matchDiagCredFileAfterCredentials(raw, credPos); ok {
			if escapedJSON {
				if end+1 < len(raw) && raw[end] == '\\' && raw[end+1] == '"' {
					return end + 2, true
				}
			} else if end < len(raw) && raw[end] == '"' {
				return end + 1, true
			}
		}
		pos = credPos + len("credentials")
	}
	return 0, false
}

// startsWithDiagCredFileQuotedPrefix reports whether s starts at index 0 with
// reDiagCredFileQuotedPlainPrefix (escapedJSON == false) or
// reDiagCredFileQuotedEscapedPrefix (escapedJSON == true).
func startsWithDiagCredFileQuotedPrefix(s string, escapedJSON bool) bool {
	p := 0
	switch {
	case strings.HasPrefix(s, "reading"):
		p = skipDiagRE2Spaces(s, len("reading"))
		if p == len("reading") {
			return false
		}
	case strings.HasPrefix(s, "parsing"):
		p = skipDiagRE2Spaces(s, len("parsing"))
		if p == len("parsing") {
			return false
		}
	case strings.HasPrefix(s, "loading"):
		p = skipDiagRE2Spaces(s, len("loading"))
		if p == len("loading") {
			return false
		}
	}
	if !strings.HasPrefix(s[p:], "credentials") {
		return false
	}
	end, ok := matchDiagCredFileAfterCredentials(s, p)
	if !ok {
		return false
	}
	if escapedJSON {
		return end+1 < len(s) && s[end] == '\\' && s[end+1] == '"'
	}
	return end < len(s) && s[end] == '"'
}
