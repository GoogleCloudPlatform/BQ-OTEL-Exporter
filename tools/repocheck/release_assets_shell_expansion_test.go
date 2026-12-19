// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"slices"
	"strconv"
	"strings"
)

// shellRawTokenHasLiveExpansion reports whether a raw (pre-unquote) shell token
// contains any live `$` expansion or backtick command substitution outside
// single-quoted spans and backslash escapes. Literal backticks or `$` inside
// single quotes (e.g. `'Test exit code: `%s`\n'`) return false, whereas
// concatenated segments such as `'foo'"$bar"` or “'foo'`cmd` “ return true.
func shellRawTokenHasLiveExpansion(raw string) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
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
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
				continue
			}
			if c == '`' {
				return true
			}
			if c == '$' && i+1 < len(raw) && raw[i+1] != '"' && raw[i+1] != ' ' && raw[i+1] != '\t' {
				return true
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			return true
		case '$':
			if i+1 < len(raw) && raw[i+1] != ' ' && raw[i+1] != '\t' {
				return true
			}
		}
	}
	return false
}

func isBashPureLengthParamExpr(expr string) bool {
	if expr == "" || expr[0] != '#' {
		return false
	}
	rest := expr[1:]
	if rest == "" || rest == "@" || rest == "*" {
		return true
	}
	// Positional digit (`${#1}`) or scalar variable (`${#var}`) or array
	// element/length (`${#items[@]}`, `${#items[*]}`, `${#items[0]}`).
	if rest[0] >= '0' && rest[0] <= '9' {
		for i := 1; i < len(rest); i++ {
			if rest[i] < '0' || rest[i] > '9' {
				return false
			}
		}
		return true
	}
	nameEnd := 0
	for nameEnd < len(rest) {
		c := rest[nameEnd]
		isLetter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if (nameEnd == 0 && !isLetter) || (!isLetter && !isDigit) {
			break
		}
		nameEnd++
	}
	if nameEnd == 0 {
		return false
	}
	if nameEnd == len(rest) {
		return true
	}
	if rest[nameEnd] == '[' && rest[len(rest)-1] == ']' {
		depth := 0
		for i := nameEnd; i < len(rest); i++ {
			switch rest[i] {
			case '[':
				depth++
			case ']':
				depth--
				if depth == 0 && i != len(rest)-1 {
					return false
				}
			}
		}
		return depth == 0
	}
	return false
}

func isBashSingleWordBangParamExpr(expr string) bool {
	if expr == "" || expr[0] != '!' {
		return false
	}
	rest := expr[1:]
	// Verified in GNU Bash: `${!#}` expands to the literal last positional
	// parameter (always 1 word, even if its value is `arr[@]`).
	if rest == "#" {
		return true
	}
	// `${!items[*]}` and `${!prefix_*}` join matching keys/names with IFS[0]
	// into a single word when double-quoted.
	if name, ok := strings.CutSuffix(rest, "[*]"); ok && isValidShellVarIdent(name) {
		return true
	}
	if prefix, ok := strings.CutSuffix(rest, "*"); ok && isValidShellVarIdent(prefix) {
		return true
	}
	return false
}

// shellDoubleQuotedParamCanExpandMultiWord reports whether the interior `expr`
// of a double-quoted Bash parameter expansion `"${expr}"` can expand to 0 or
// >= 2 words, recursively inspecting nested `${...}` and `$@` expansions inside
// modifiers (e.g. `"${unset_v:-"${!r@}"}"`, `"${#:+"$@"}"`). Pure length forms
// (`${#items[@]}`, `${#@}`, `${#*}`), `*`-joined forms (`${items[*]}`,
// `${!items[*]}`, `${!prefix_*}`, `${*}`), and `${!#}` always yield 1 word;
// positional `@` forms, array `[@]` targets, indirect `${!ref}` / `${!1}`,
// prefix-name `${!prefix_@}`, and nested multi-word expressions return true.
func shellDoubleQuotedParamCanExpandMultiWord(expr string) bool {
	return shellDoubleQuotedParamCanExpandMultiWordDepth(expr, 0)
}

func shellDoubleQuotedParamCanExpandMultiWordDepth(expr string, depth int) bool {
	if expr == "" {
		return false
	}
	if depth > 16 {
		return true
	}
	if expr[0] == '#' {
		if isBashPureLengthParamExpr(expr) {
			return false
		}
		// Operator-modified `$#` (e.g. `${#:+"$@"}`, `${#+"$@"}`): scan the
		// operator tail recursively below.
	}
	if expr[0] == '!' {
		if isBashSingleWordBangParamExpr(expr) {
			return false
		}
		// Indirect (`${!ref}`, `${!1}`), array keys (`${!arr[@]}`), prefix names
		// (`${!prefix_@}`), or operator-modified `!` forms can expand to multiple words.
		return true
	}
	if expr == "@" {
		return true
	}
	if len(expr) > 1 && expr[0] == '@' && strings.ContainsRune(":/#%^,@-+?=", rune(expr[1])) {
		return true
	}
	// Check whether the outer parameter target itself is an array `name[@]`.
	nameEnd := 0
	for nameEnd < len(expr) {
		c := expr[nameEnd]
		isLetter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if (nameEnd == 0 && !isLetter) || (!isLetter && !isDigit) {
			break
		}
		nameEnd++
	}
	if nameEnd > 0 && strings.HasPrefix(expr[nameEnd:], "[@]") {
		return true
	}
	// Recursively inspect any nested `${...}` or `$@` inside modifiers (e.g.
	// `${unset_v:-"${!r@}"}`, `${unset_v:-${!r@}}`, `${#:+"$@"}`, `${v:-'$@'}`),
	// while keeping nested pure lengths like `${unset_v:-"${#items[@]}"}`
	// single-word. Inside double quotes in Bash, single quotes are literal
	// characters and do NOT suppress `$@` / `${...}` expansion.
	inDouble := false
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(expr) && strings.ContainsRune(`"$\`+"`", rune(expr[i+1])) {
				escaped = true
				continue
			}
		} else {
			switch c {
			case '\\':
				escaped = true
				continue
			case '"':
				inDouble = true
				continue
			}
		}
		if c == '$' && i+1 < len(expr) {
			next := expr[i+1]
			if next == '@' {
				return true
			}
			if next == '{' {
				subDepth := 1
				j := i + 2
				pSingle, pDouble, pEsc := false, false, false
				closeIdx := -1
				for j < len(expr) {
					ch := expr[j]
					if pEsc {
						pEsc = false
						j++
						continue
					}
					if pSingle {
						if ch == '\'' {
							pSingle = false
						}
						j++
						continue
					}
					if pDouble {
						if ch == '"' {
							pDouble = false
						} else if ch == '\\' && j+1 < len(expr) && strings.ContainsRune(`"$\`+"`", rune(expr[j+1])) {
							pEsc = true
						}
						j++
						continue
					}
					switch ch {
					case '\\':
						pEsc = true
					case '\'':
						pSingle = true
					case '"':
						pDouble = true
					case '{':
						subDepth++
					case '}':
						subDepth--
						if subDepth == 0 {
							closeIdx = j
						}
					}
					if closeIdx >= 0 {
						break
					}
					j++
				}
				if closeIdx < 0 {
					return true
				}
				if shellDoubleQuotedParamCanExpandMultiWordDepth(expr[i+2:closeIdx], depth+1) {
					return true
				}
				i = closeIdx
			}
		}
	}
	return false
}

func parseBashBraceInt(s string) bool {
	if s == "" {
		return false
	}
	idx := 0
	if s[0] == '+' || s[0] == '-' {
		idx = 1
		if idx >= len(s) {
			return false
		}
	}
	for ; idx < len(s); idx++ {
		if s[idx] < '0' || s[idx] > '9' {
			return false
		}
	}
	return true
}

func isBashBraceSingleAlpha(s string) bool {
	if len(s) != 1 {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isValidBashBraceSequence(interior string) bool {
	if strings.ContainsAny(interior, `"'\\`) {
		return false
	}
	parts := strings.Split(interior, "..")
	if len(parts) != 2 && len(parts) != 3 {
		return false
	}
	if len(parts) == 3 && !parseBashBraceInt(parts[2]) {
		return false
	}
	if parseBashBraceInt(parts[0]) && parseBashBraceInt(parts[1]) {
		return true
	}
	return isBashBraceSingleAlpha(parts[0]) && isBashBraceSingleAlpha(parts[1])
}

// shellRawTokenHasBraceExpansion reports whether raw (a single shell word
// token) contains a live Bash brace expansion — an unquoted, unescaped `{...}`
// pair whose top-level interior contains an unquoted `,` (comma list, including
// nested `{a,{b,c}}` or `{"$x","$y"}`) or a valid Bash sequence (`{1..5}`,
// `{-1..2}`, `{01..05..2}`, `{a..z}`). Non-expansions such as `{rc}`, `{}`,
// `{a..1}`, `{"a,b"}`, `{"$x"}`, `{a\,b}`, `\{a,b\}`, and unclosed `{a,b`
// return false.
func shellRawTokenHasBraceExpansion(raw string) bool {
	if !strings.Contains(raw, "{") || !strings.Contains(raw, "}") {
		return false
	}
	type braceFrame struct {
		openIdx          int
		hasTopComma      bool
		hasUnquotedWS    bool
		hasChildOrNonSeq bool
	}
	var stack []braceFrame
	markTopNonSeq := func() {
		if n := len(stack); n > 0 {
			stack[n-1].hasChildOrNonSeq = true
		}
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			markTopNonSeq()
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			markTopNonSeq()
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			} else if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
			}
			markTopNonSeq()
			continue
		}
		switch c {
		case '\\':
			escaped = true
			markTopNonSeq()
		case '\'':
			inSingle = true
			markTopNonSeq()
		case '"':
			inDouble = true
			markTopNonSeq()
		case ' ', '\t', '\n':
			if n := len(stack); n > 0 {
				stack[n-1].hasUnquotedWS = true
				stack[n-1].hasChildOrNonSeq = true
			}
		case '$':
			markTopNonSeq()
			// Skip `${...}` parameter expansion braces in O(len) so they are
			// not mistaken for brace expansion.
			if i+1 < len(raw) && raw[i+1] == '{' {
				depth := 1
				j := i + 2
				pSingle, pDouble, pEsc := false, false, false
				for j < len(raw) && depth > 0 {
					ch := raw[j]
					if pEsc {
						pEsc = false
						j++
						continue
					}
					if pSingle {
						if ch == '\'' {
							pSingle = false
						}
						j++
						continue
					}
					if pDouble {
						if ch == '"' {
							pDouble = false
						} else if ch == '\\' && j+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[j+1])) {
							pEsc = true
						}
						j++
						continue
					}
					switch ch {
					case '\\':
						pEsc = true
					case '\'':
						pSingle = true
					case '"':
						pDouble = true
					case '{':
						depth++
					case '}':
						depth--
					}
					j++
				}
				i = j - 1
			}
		case '{':
			markTopNonSeq()
			stack = append(stack, braceFrame{openIdx: i})
		case ',':
			if n := len(stack); n > 0 {
				stack[n-1].hasTopComma = true
				stack[n-1].hasChildOrNonSeq = true
			}
		case '}':
			if n := len(stack); n > 0 {
				top := stack[n-1]
				stack = stack[:n-1]
				if !top.hasUnquotedWS {
					if top.hasTopComma {
						return true
					}
					if !top.hasChildOrNonSeq && isValidBashBraceSequence(raw[top.openIdx+1:i]) {
						return true
					}
				}
				if len(stack) > 0 && top.hasUnquotedWS {
					stack[len(stack)-1].hasUnquotedWS = true
				}
			}
		default:
			if n := len(stack); n > 0 {
				isSeqByte := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '+'
				if !isSeqByte {
					stack[n-1].hasChildOrNonSeq = true
				}
			}
		}
	}
	return false
}

// shellRawTokenCanExpandToIdent reports whether a raw (pre-unquote) shell token
// can expand in Bash to at least one word that is a valid Bash identifier
// (`[A-Za-z_][A-Za-z0-9_]*`), which is required for `printf '%n'` variable
// writes. Tokens with live `$` or backtick expansions, leading tilde `~`, or
// unquoted extglob `(` fail closed (true). Pure path/glob/brace tokens that
// contain a guaranteed top-level literal non-identifier byte (such as `/` or `.`
// in `reports/*.log`, `*.log`, or `reports/{a,b}.log`) or a guaranteed leading
// digit cannot expand to any valid Bash identifier and return false.
func shellRawTokenCanExpandToIdent(raw string) bool {
	if raw == "" || raw[0] == '~' || shellRawTokenHasLiveExpansion(raw) {
		return true
	}
	isIdentByte := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	inSingle := false
	inDouble := false
	escaped := false
	braceDepth := 0
	sawLeadingWildcard := false
	sawFirstGuaranteedByte := false
	checkGuaranteedByte := func(b byte) bool {
		if braceDepth > 0 {
			return true
		}
		if !isIdentByte(b) {
			return false
		}
		if !sawFirstGuaranteedByte {
			sawFirstGuaranteedByte = true
			if !sawLeadingWildcard && b >= '0' && b <= '9' {
				return false
			}
		}
		return true
	}
	skipExtglobParen := func(openIdx int) (int, bool) {
		depth := 1
		eSingle, eDouble, eEsc := false, false, false
		for j := openIdx + 1; j < len(raw); j++ {
			ch := raw[j]
			if eEsc {
				eEsc = false
				continue
			}
			if eSingle {
				if ch == '\'' {
					eSingle = false
				}
				continue
			}
			if eDouble {
				if ch == '"' {
					eDouble = false
				} else if ch == '\\' && j+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[j+1])) {
					eEsc = true
				}
				continue
			}
			switch ch {
			case '\\':
				eEsc = true
			case '\'':
				eSingle = true
			case '"':
				eDouble = true
			case '[':
				// Skip bracket class `[...]` inside extglob so `]` or `)` inside
				// `[...]` does not close the enclosing extglob prematurely.
				k := j + 1
				if k < len(raw) && (raw[k] == '!' || raw[k] == '^') {
					k++
				}
				if k < len(raw) && raw[k] == ']' {
					k++
				}
				cSingle, cDouble := false, false
				cClosed := false
				for k < len(raw) {
					cc := raw[k]
					if cSingle {
						if cc == '\'' {
							cSingle = false
						}
						k++
						continue
					}
					if cDouble {
						if cc == '"' {
							cDouble = false
							k++
							continue
						}
						if cc == '\\' && k+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[k+1])) {
							k += 2
							continue
						}
						k++
						continue
					}
					if cc == '\\' && k+1 < len(raw) {
						k += 2
						continue
					}
					if cc == '\'' {
						cSingle = true
						k++
						continue
					}
					if cc == '"' {
						cDouble = true
						k++
						continue
					}
					if cc == '[' && k+1 < len(raw) && (raw[k+1] == ':' || raw[k+1] == '.' || raw[k+1] == '=') {
						delim := raw[k+1]
						if endClass := strings.Index(raw[k+2:], string([]byte{delim, ']'})); endClass >= 0 {
							k = k + 2 + endClass + 2
							continue
						}
					}
					if cc == ']' {
						cClosed = true
						break
					}
					k++
				}
				if !cClosed || cSingle || cDouble {
					return -1, false
				}
				j = k
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					return j, true
				}
			}
		}
		return -1, false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			if !checkGuaranteedByte(c) {
				return false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			if !checkGuaranteedByte(c) {
				return false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
				continue
			}
			if !checkGuaranteedByte(c) {
				return false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			// Bare unquoted `(`: fail closed.
			return true
		case '!', '@', '+':
			// Skip balanced Bash extglob spans (`!(...)`, `@(...)`, `+(...)`) and
			// continue scanning trailing literal bytes (e.g. `.log` in
			// `@(unit|integration).log` still proves no valid Bash identifier).
			if i+1 < len(raw) && raw[i+1] == '(' {
				if !sawFirstGuaranteedByte {
					sawLeadingWildcard = true
				}
				endIdx, ok := skipExtglobParen(i + 1)
				if !ok {
					return true
				}
				i = endIdx
				continue
			}
			if !checkGuaranteedByte(c) {
				return false
			}
		case '*', '?':
			if !sawFirstGuaranteedByte {
				sawLeadingWildcard = true
			}
			if i+1 < len(raw) && raw[i+1] == '(' {
				endIdx, ok := skipExtglobParen(i + 1)
				if !ok {
					return true
				}
				i = endIdx
				continue
			}
		case '{':
			if !sawFirstGuaranteedByte {
				sawLeadingWildcard = true
			}
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			} else if !checkGuaranteedByte(c) {
				return false
			}
		case '[':
			if !sawFirstGuaranteedByte {
				sawLeadingWildcard = true
			}
			// Skip glob character class `[...]` (including leading `!`/`^`/`]`,
			// single/double quotes inside `[...]`, and POSIX `[:...:]` classes);
			// unclosed `[` fails closed.
			j := i + 1
			if j < len(raw) && (raw[j] == '!' || raw[j] == '^') {
				j++
			}
			if j < len(raw) && raw[j] == ']' {
				j++
			}
			closed := false
			bSingle, bDouble := false, false
			for j < len(raw) {
				ch := raw[j]
				if bSingle {
					if ch == '\'' {
						bSingle = false
					}
					j++
					continue
				}
				if bDouble {
					if ch == '"' {
						bDouble = false
						j++
						continue
					}
					if ch == '\\' && j+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[j+1])) {
						j += 2
						continue
					}
					j++
					continue
				}
				if ch == '\\' && j+1 < len(raw) {
					j += 2
					continue
				}
				if ch == '\'' {
					bSingle = true
					j++
					continue
				}
				if ch == '"' {
					bDouble = true
					j++
					continue
				}
				if ch == '[' && j+1 < len(raw) && (raw[j+1] == ':' || raw[j+1] == '.' || raw[j+1] == '=') {
					delim := raw[j+1]
					endClass := strings.Index(raw[j+2:], string([]byte{delim, ']'}))
					if endClass >= 0 {
						j = j + 2 + endClass + 2
						continue
					}
				}
				if ch == ']' {
					closed = true
					break
				}
				j++
			}
			if !closed || bSingle || bDouble {
				return true
			}
			i = j
		default:
			if !checkGuaranteedByte(c) {
				return false
			}
		}
	}
	return true
}

// shellRawTokenCanExpandMultiWord reports whether a raw (pre-unquote) shell
// token can expand to 0 or >= 2 shell words in Bash — shifting positional
// operand indices for builtins such as `printf '%s%n' "$@"`. Double-quoted
// scalar and length expansions (`"$rc"`, `"${#items[@]}"`, `"${items[*]}"`)
// always expand to 1 word; double-quoted `@`/`[@]` forms (`"$@"`, `"${@:2}"`,
// `"${arr[@]}"`, `"${!arr[@]}"`, `"${!prefix_@}"`), unquoted expansions/globs,
// and live Bash brace expansions (`{a,b}`, `{1..5}`) can expand to 0 or >= 2
// words.
func shellRawTokenCanExpandMultiWord(raw string) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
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
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
				continue
			}
			if c == '$' && i+1 < len(raw) {
				next := raw[i+1]
				if next == '@' {
					return true
				}
				if next == '{' {
					depth := 1
					j := i + 2
					pSingle, pDouble, pEsc := false, false, false
					closeIdx := -1
					for j < len(raw) {
						ch := raw[j]
						if pEsc {
							pEsc = false
							j++
							continue
						}
						if pSingle {
							if ch == '\'' {
								pSingle = false
							}
							j++
							continue
						}
						if pDouble {
							if ch == '"' {
								pDouble = false
							} else if ch == '\\' && j+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[j+1])) {
								pEsc = true
							}
							j++
							continue
						}
						switch ch {
						case '\\':
							pEsc = true
						case '\'':
							pSingle = true
						case '"':
							pDouble = true
						case '{':
							depth++
						case '}':
							depth--
							if depth == 0 {
								closeIdx = j
							}
						}
						if closeIdx >= 0 {
							break
						}
						j++
					}
					if closeIdx < 0 {
						return true
					}
					expr := raw[i+2 : closeIdx]
					if shellDoubleQuotedParamCanExpandMultiWord(expr) {
						return true
					}
					i = closeIdx
				}
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '$', '`', '*', '?', '[':
			return true
		case '!', '@', '+':
			if i+1 < len(raw) && raw[i+1] == '(' {
				return true
			}
		}
	}
	return shellRawTokenHasBraceExpansion(raw)
}

// isSafeDataOnlyPrintCall reports whether callee + templateArgs is a pure
// stdout-printing builtin (`echo`, or `printf` with a literal non-option format
// string and no `-v` variable-assignment flag) that is not shadowed by a
// user-defined shell function — so word-splitting its data arguments under a
// dynamic/custom IFS cannot execute commands, exit, change directories, or
// mutate shell variables.
func isSafeDataOnlyPrintCall(callee string, templateArgs []string, definedFuncs map[string]bool) bool {
	return isSafeDataOnlyPrintCallWithRaw(callee, templateArgs, nil, definedFuncs)
}

func isSafeDataOnlyPrintCallWithRaw(callee string, templateArgs, templateRawArgs []string, definedFuncs map[string]bool) bool {
	if definedFuncs[callee] {
		return false
	}
	switch callee {
	case "echo":
		return true
	case "printf":
		idx := 0
		if len(templateArgs) > 0 && templateArgs[0] == "--" {
			idx = 1
		}
		if idx >= len(templateArgs) {
			return false
		}
		fmtArg := templateArgs[idx]
		if fmtArg == "" || strings.HasPrefix(fmtArg, "-") || printfFormatHasVarWrite(fmtArg) {
			return false
		}
		if len(templateRawArgs) == len(templateArgs) && templateRawArgs[idx] != "" {
			return !shellRawTokenHasLiveExpansion(templateRawArgs[idx])
		}
		return !strings.ContainsAny(fmtArg, "$`")
	default:
		return false
	}
}

// shellRawTokenHasUnquotedPositional reports whether raw (a pre-unquote shell
// token) contains an unescaped positional parameter expansion (`$1`..`$9`,
// `$@`, `$*`, `${1}`..`${9}`, `${@}`, `${*}`) outside single and double quotes,
// so partially quoted forms like `""$1` or `”$1` are recognized as undergoing
// Bash IFS word splitting.
func shellRawTokenHasUnquotedPositional(raw string) bool {
	if raw == "" || !strings.Contains(raw, "$") {
		return false
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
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
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '$':
			if i+1 >= len(raw) {
				continue
			}
			next := raw[i+1]
			if next == '@' || next == '*' || (next >= '1' && next <= '9') {
				return true
			}
			if next == '{' && i+3 < len(raw) && raw[i+3] == '}' {
				ch := raw[i+2]
				if ch == '@' || ch == '*' || (ch >= '1' && ch <= '9') {
					return true
				}
			}
		}
	}
	return false
}

// isSafeMapfileCallbackIdent reports whether cb is a plain Bash function
// identifier safe to trace symbolically as a `mapfile`/`readarray -C` callback
// (Bash executes `-C` via `evalstring("<cb> <idx> <line>")`, so anything other
// than a plain non-dangerous identifier such as `'exit 0 #'` must fail closed).
func isSafeMapfileCallbackIdent(cb string) bool {
	if !isValidShellVarIdent(cb) {
		return false
	}
	switch cb {
	case "eval", "exec", "exit", "cd", "pushd", "popd", "return", "source",
		"trap", "unset", "read", "printf", "declare", "typeset", "local",
		"export", "readonly", "let", "mapfile", "readarray", "getopts",
		"set", "shift":
		return false
	default:
		return true
	}
}

func parseSimpleShellPositionalIndex(tok string) (int, bool) {
	var body string
	switch {
	case strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}"):
		body = tok[2 : len(tok)-1]
	case strings.HasPrefix(tok, "$"):
		body = tok[1:]
	default:
		return 0, false
	}
	if len(body) != 1 || body[0] < '1' || body[0] > '9' {
		return 0, false
	}
	return int(body[0] - '0'), true
}

func resolveShellForwardedArgsWithRawIFS(templateArgs, templateRawArgs, callerArgs, callerRawArgs []string, shiftOffset int, ifs shellIFSState) ([]string, []string, bool) {
	if len(templateArgs) == 0 {
		return nil, nil, false
	}
	var shifted []string
	var shiftedRaw []string
	if shiftOffset < len(callerArgs) {
		shifted = callerArgs[shiftOffset:]
		if len(callerRawArgs) == len(callerArgs) {
			shiftedRaw = callerRawArgs[shiftOffset:]
		}
	}
	getRaw := func(idx int) string {
		if idx >= 0 && idx < len(shiftedRaw) {
			return shiftedRaw[idx]
		}
		return ""
	}
	out := make([]string, 0, len(templateArgs))
	rawOut := make([]string, 0, len(templateArgs))
	unknownIFSSplit := false
	for i, a := range templateArgs {
		rawA := ""
		if i < len(templateRawArgs) {
			rawA = templateRawArgs[i]
		}
		unquoted := shellRawTokenHasUnquotedPositional(rawA)
		switch a {
		case "$@", "${@}":
			if unquoted {
				for _, s := range shifted {
					fields, ok := splitBashWordWithIFS(s, ifs)
					if !ok {
						unknownIFSSplit = true
						fields = strings.Fields(s)
					}
					for _, field := range fields {
						out = append(out, field)
						rawOut = append(rawOut, "")
					}
				}
			} else {
				for j, s := range shifted {
					out = append(out, s)
					rawOut = append(rawOut, getRaw(j))
				}
			}
		case "$*", "${*}":
			if unquoted {
				for _, s := range shifted {
					fields, ok := splitBashWordWithIFS(s, ifs)
					if !ok {
						unknownIFSSplit = true
						fields = strings.Fields(s)
					}
					for _, field := range fields {
						out = append(out, field)
						rawOut = append(rawOut, "")
					}
				}
			} else if len(shifted) > 0 {
				sep := " "
				if ifs.known {
					if ifs.val == "" {
						sep = ""
					} else {
						sep = ifs.val[:1]
					}
				}
				out = append(out, strings.Join(shifted, sep))
				if len(shifted) == 1 {
					rawOut = append(rawOut, getRaw(0))
				} else {
					rawOut = append(rawOut, "")
				}
			}
		default:
			if idx, ok := parseSimpleShellPositionalIndex(a); ok {
				if idx >= 1 && idx <= len(shifted) {
					if unquoted {
						fields, splitOK := splitBashWordWithIFS(shifted[idx-1], ifs)
						if !splitOK {
							unknownIFSSplit = true
							fields = strings.Fields(shifted[idx-1])
						}
						for _, field := range fields {
							out = append(out, field)
							rawOut = append(rawOut, "")
						}
					} else {
						out = append(out, shifted[idx-1])
						rawOut = append(rawOut, getRaw(idx-1))
					}
				}
			} else {
				out = append(out, a)
				rawOut = append(rawOut, rawA)
			}
		}
	}
	return out, rawOut, unknownIFSSplit
}

func resolveShellForwardedArgsWithRaw(templateArgs, templateRawArgs, callerArgs, callerRawArgs []string, shiftOffset int) ([]string, []string) {
	out, rawOut, _ := resolveShellForwardedArgsWithRawIFS(templateArgs, templateRawArgs, callerArgs, callerRawArgs, shiftOffset, defaultShellIFS)
	return out, rawOut
}

func resolveShellForwardedArgs(templateArgs, callerArgs []string, shiftOffset int) []string {
	out, _ := resolveShellForwardedArgsWithRaw(templateArgs, nil, callerArgs, nil, shiftOffset)
	return out
}

func resolveShellPositionalForwardWithRawIFS(fwd shellPositionalForward, callerArgs, callerRawArgs []string, callerIFS shellIFSState) ([]string, []string, string, []string, []string, bool) {
	effIFS := callerIFS
	if fwd.hasLocalIFS {
		effIFS = fwd.localIFS
	}
	var shifted []string
	var shiftedRaw []string
	if fwd.shiftOffset < len(callerArgs) {
		shifted = callerArgs[fwd.shiftOffset:]
		if len(callerRawArgs) == len(callerArgs) {
			shiftedRaw = callerRawArgs[fwd.shiftOffset:]
		}
	}
	getRaw := func(idx int) string {
		if idx >= 0 && idx < len(shiftedRaw) {
			return shiftedRaw[idx]
		}
		return ""
	}
	var words []string
	var rawWords []string
	unknownIFSSplit := false
	switch fwd.head {
	case "$@", "${@}":
		if fwd.unquoted {
			for _, s := range shifted {
				fields, ok := splitBashWordWithIFS(s, effIFS)
				if !ok {
					unknownIFSSplit = true
					fields = strings.Fields(s)
				}
				for _, field := range fields {
					words = append(words, field)
					rawWords = append(rawWords, "")
				}
			}
		} else {
			for j, s := range shifted {
				words = append(words, s)
				rawWords = append(rawWords, getRaw(j))
			}
		}
	case "$*", "${*}":
		if fwd.unquoted {
			for _, s := range shifted {
				fields, ok := splitBashWordWithIFS(s, effIFS)
				if !ok {
					unknownIFSSplit = true
					fields = strings.Fields(s)
				}
				for _, field := range fields {
					words = append(words, field)
					rawWords = append(rawWords, "")
				}
			}
		} else if len(shifted) > 0 {
			sep := " "
			if effIFS.known {
				if effIFS.val == "" {
					sep = ""
				} else {
					sep = effIFS.val[:1]
				}
			}
			words = append(words, strings.Join(shifted, sep))
			if len(shifted) == 1 {
				rawWords = append(rawWords, getRaw(0))
			} else {
				rawWords = append(rawWords, "")
			}
		}
	default:
		if idx, ok := parseSimpleShellPositionalIndex(fwd.head); ok && idx >= 1 && idx <= len(shifted) {
			if fwd.unquoted {
				fields, splitOK := splitBashWordWithIFS(shifted[idx-1], effIFS)
				if !splitOK {
					unknownIFSSplit = true
					fields = strings.Fields(shifted[idx-1])
				}
				for _, field := range fields {
					words = append(words, field)
					rawWords = append(rawWords, "")
				}
			} else {
				words = append(words, shifted[idx-1])
				rawWords = append(rawWords, getRaw(idx-1))
			}
		}
	}
	if len(fwd.args) > 0 {
		argWords, argRawWords, argUnknown := resolveShellForwardedArgsWithRawIFS(fwd.args, fwd.rawArgs, callerArgs, callerRawArgs, fwd.shiftOffset, effIFS)
		if argUnknown {
			unknownIFSSplit = true
		}
		words = append(words, argWords...)
		rawWords = append(rawWords, argRawWords...)
	}
	if len(words) == 0 {
		if fwd.bypassWrapper != "" {
			return nil, nil, fwd.bypassWrapper, slices.Clone(fwd.bypassPrefixWords), slices.Clone(fwd.bypassPrefixRawWords), unknownIFSSplit
		}
		return nil, nil, "", nil, nil, unknownIFSSplit
	}
	bypassWrapper := fwd.bypassWrapper
	var bypassArgs, bypassRawArgs []string
	if bypassWrapper != "" {
		if len(fwd.bypassPrefixWords) > 0 {
			bypassArgs = append(slices.Clone(fwd.bypassPrefixWords), words...)
			if len(fwd.bypassPrefixRawWords) == len(fwd.bypassPrefixWords) && len(rawWords) == len(words) {
				bypassRawArgs = append(slices.Clone(fwd.bypassPrefixRawWords), rawWords...)
			}
		} else {
			bypassArgs = words
			bypassRawArgs = rawWords
		}
	} else {
		bypassWrapper, bypassArgs, bypassRawArgs = shellWordsBypassWrapperCall(words, rawWords)
	}
	unwrapped := stripShellCommandWrappers(words)
	drop := len(words) - len(unwrapped)
	if drop < 0 || drop > len(rawWords) {
		return unwrapped, nil, bypassWrapper, bypassArgs, bypassRawArgs, unknownIFSSplit
	}
	return unwrapped, rawWords[drop:], bypassWrapper, bypassArgs, bypassRawArgs, unknownIFSSplit
}

func stripShellEvalTokens(toks []shellToken) ([]string, bool) {
	if len(toks) == 0 || toks[0].text != "eval" {
		return nil, false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return nil, false
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	return args, true
}

// extractSimpleShellVarRef extracts VAR from a whole-token simple Bash
// variable reference (`$VAR` or `${VAR}`).
func extractSimpleShellVarRef(tok string) (string, bool) {
	var name string
	switch {
	case strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}"):
		name = tok[2 : len(tok)-1]
	case strings.HasPrefix(tok, "$") && len(tok) > 1:
		name = tok[1:]
	default:
		return "", false
	}
	if name == "" {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return "", false
		}
		if !isLetter && !isDigit {
			return "", false
		}
	}
	return name, true
}

// parseStandaloneShellVarAssignments extracts `VAR=val` assignments from a
// bare-assignment command (e.g. `action=finish`, `export action=finish`,
// `declare action=finish`) so dynamic command invocations such as `"$action"`
// resolve tracked function or builtin names cleanly.
func parseStandaloneShellVarAssignments(cmd string) map[string]string {
	words := stripLeadingShellConditionKeywords(shellWords(cmd))
	for len(words) > 0 {
		prevLen := len(words)
		words = stripLeadingShellRedirections(words)
		words = stripShellCommandWrappers(words)
		if len(words) == prevLen {
			break
		}
	}
	if len(words) == 0 {
		return nil
	}
	var candWords []string
	switch words[0] {
	case "export", "declare", "typeset", "local", "readonly":
		args, ok := stripShellRedirectionArgs(words[1:])
		if !ok || shellDeclArgsIsQueryModeFor(words[0], args) {
			return nil
		}
		for _, w := range args {
			if strings.HasPrefix(w, "-") {
				continue
			}
			candWords = append(candWords, w)
		}
	default:
		args, ok := stripShellRedirectionArgs(words)
		if !ok || len(args) == 0 {
			return nil
		}
		for _, w := range args {
			if !isShellEnvAssignment(w) {
				return nil
			}
		}
		candWords = args
	}
	if len(candWords) == 0 {
		return nil
	}
	out := make(map[string]string, len(candWords))
	for _, w := range candWords {
		if !isShellEnvAssignment(w) {
			continue
		}
		eq := strings.IndexByte(w, '=')
		out[w[:eq]] = w[eq+1:]
	}
	return out
}

// hasUnexpandedLiteralSlash reports whether a shell word contains a literal `/`
// outside `${...}` parameter expansions, `$(...)` command/arithmetic
// substitutions, and backtick substitutions. Per Bash §3.7.2, a command word
// with an unexpanded literal `/` (such as `"$RUNNER_TEMP/helm"` or
// `"${RUNNER_TEMP}/helm"`) always invokes execve(2) directly, whereas
// `"${action:-./scripts/ci}"` only has `/` inside a parameter-expansion
// modifier and can expand to a shell function name.
func hasUnexpandedLiteralSlash(s string) bool {
	if !strings.Contains(s, "/") {
		return false
	}
	braceDepth := 0
	cmdSubstDepth := 0
	arithBracketDepth := 0
	inBacktick := false
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if braceDepth > 0 || cmdSubstDepth > 0 || arithBracketDepth > 0 || inBacktick {
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				switch c {
				case '\\':
					escaped = true
				case '"':
					inDouble = false
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '`':
				if endIdx, ok := findBalancedShellBacktickEnd(s, i); ok {
					i = endIdx
					continue
				}
				inBacktick = !inBacktick
			case '$':
				if i+1 < len(s) {
					switch s[i+1] {
					case '{':
						braceDepth++
						i++
					case '(':
						cmdSubstDepth++
						i++
					case '[':
						arithBracketDepth++
						i++
					}
				}
			case '(':
				if cmdSubstDepth > 0 {
					cmdSubstDepth++
				}
			case '[':
				if arithBracketDepth > 0 {
					arithBracketDepth++
				}
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
			case ')':
				if cmdSubstDepth > 0 {
					cmdSubstDepth--
				}
			case ']':
				if arithBracketDepth > 0 {
					arithBracketDepth--
				}
			}
			continue
		}
		switch c {
		case '\\':
			if i+1 < len(s) && s[i+1] == '/' {
				return true
			}
			escaped = true
		case '`':
			if endIdx, ok := findBalancedShellBacktickEnd(s, i); ok {
				i = endIdx
				continue
			}
			inBacktick = true
		case '$':
			if i+1 < len(s) {
				switch s[i+1] {
				case '{':
					braceDepth++
					i++
				case '(':
					cmdSubstDepth++
					i++
				case '[':
					arithBracketDepth++
					i++
				}
			}
		case '/':
			return true
		}
	}
	return false
}

// parseShellTrapHandler extracts the executable handler command from a
// POSIX/Bash `trap` argument list (with outer redirections already stripped).
// Query, list, reset, and ignore forms (`trap`, `trap -p`, `trap -P`,
// `trap -l`, `trap SIG`, `trap - SIG`, `trap ” SIG`, `trap 2 15`) return ("", false).
func parseShellTrapHandler(args []string) (string, bool) {
	handler, _, active := parseShellTrapHandlerWithSignals(args)
	return handler, active
}

func parseShellTrapHandlerWithSignals(args []string) (handler string, signals []string, active bool) {
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if strings.ContainsAny(a[1:], "lpP") {
			return "", nil, false
		}
		idx++
	}
	ops := args[idx:]
	if len(ops) < 2 {
		return "", nil, false
	}
	handler = ops[0]
	if handler == "" || handler == "-" {
		return "", nil, false
	}
	allDigits := true
	for i := 0; i < len(handler); i++ {
		if handler[i] < '0' || handler[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", nil, false
	}
	return handler, ops[1:], true
}

// trapHandlerRawArg extracts the raw pre-unquote source token corresponding to
// the executable handler operand in a `trap` argument list.
func trapHandlerRawArg(args, rawArgs []string) string {
	if len(rawArgs) != len(args) {
		return ""
	}
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if strings.ContainsAny(a[1:], "lpP") {
			return ""
		}
		idx++
	}
	if idx+1 >= len(args) {
		return ""
	}
	return rawArgs[idx]
}

// shellRawTokenInstallTimeExpandedVars inspects a raw pre-unquote shell token
// (such as the handler operand passed to `trap`) using Bash's single-quote,
// double-quote, and backslash rules, reporting whether `$?`/`${?}` or named
// variables `$VAR`/`${VAR}` expand at command-invocation (trap-install) time
// rather than being preserved literally for EXIT-time evaluation.
func shellRawTokenInstallTimeExpandedVars(raw string) (expandsExitStatus bool, expandedVars map[string]bool) {
	if raw == "" || !strings.Contains(raw, "$") {
		return false, nil
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	noteVar := func(name string) {
		if expandedVars == nil {
			expandedVars = map[string]bool{}
		}
		expandedVars[name] = true
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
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
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(raw) && strings.ContainsRune(`"$\`+"`", rune(raw[i+1])) {
				escaped = true
				continue
			}
		} else {
			switch c {
			case '\\':
				escaped = true
				continue
			case '\'':
				inSingle = true
				continue
			case '"':
				inDouble = true
				continue
			}
		}
		if c != '$' || i+1 >= len(raw) {
			continue
		}
		switch {
		case raw[i+1] == '?':
			expandsExitStatus = true
			i++
		case raw[i+1] == '{':
			j := i + 2
			if j < len(raw) && raw[j] == '?' {
				expandsExitStatus = true
				i = j
				continue
			}
			if j < len(raw) && (raw[j] == '#' || raw[j] == '!') {
				j++
			}
			start := j
			for j < len(raw) && isIdentCont(raw[j]) {
				j++
			}
			if j > start {
				noteVar(raw[start:j])
			}
		case isIdentStart(raw[i+1]):
			start := i + 1
			j := start + 1
			for j < len(raw) && isIdentCont(raw[j]) {
				j++
			}
			noteVar(raw[start:j])
			i = j - 1
		}
	}
	return expandsExitStatus, expandedVars
}

// isExitOnlyTrap reports whether every signal operand in signals names the
// shell EXIT pseudo-signal (`EXIT`, `SIGEXIT`, or `0`).
func isExitOnlyTrap(signals []string) bool {
	if len(signals) == 0 {
		return false
	}
	for _, sig := range signals {
		up := strings.ToUpper(strings.TrimSpace(sig))
		if up != "EXIT" && up != "SIGEXIT" && up != "0" {
			return false
		}
	}
	return true
}

// parseExitStatusCapture reports whether subBody is a pure assignment capturing
// `$?` (e.g. `status=$?`, `local rc="$?"`, `readonly status="${?}"`) with no
// other executed command, returning the captured variable name.
func parseExitStatusCapture(subBody string) (string, bool) {
	head := shellCommandHead(subBody)
	if head != "" && head != "local" && head != "declare" && head != "typeset" && head != "readonly" {
		return "", false
	}
	assigns := parseStandaloneShellVarAssignments(subBody)
	if len(assigns) != 1 {
		return "", false
	}
	for k, v := range assigns {
		if isValidShellVarIdent(k) && (v == "$?" || v == "${?}") {
			return k, true
		}
	}
	return "", false
}

// isExitWithCapturedVar reports whether subBody is `exit "$<varName>"` /
// `exit $<varName>` / `exit "${<varName>}"` (ignoring redirections).
func isExitWithCapturedVar(subBody, varName string) bool {
	if varName == "" {
		return false
	}
	toks := shellCommandTokens(subBody)
	if len(toks) == 0 || toks[0].text != "exit" {
		return false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok || len(args) != 1 {
		return false
	}
	arg := args[0]
	return arg == "$"+varName || arg == "${"+varName+"}"
}

// isValidShellVarIdent reports whether s is a valid POSIX/Bash shell variable
// identifier (`[A-Za-z_][A-Za-z0-9_]*`).
func isValidShellVarIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '_' {
				return false
			}
		} else if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func stripShellArraySubscript(s string) string {
	if idx := strings.IndexByte(s, '['); idx > 0 && strings.HasSuffix(s, "]") {
		return s[:idx]
	}
	return s
}

// extractShellArithMutatedVars extracts shell variable names mutated by
// arithmetic expressions (`(( action = 1 ))`, `(( action++ ))`, `let action=1`).
func extractShellArithMutatedVars(expr string) []string {
	var out []string
	add := func(name string) {
		name = stripShellArraySubscript(strings.TrimSpace(name))
		if isValidShellVarIdent(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	for i := 0; i < len(expr); i++ {
		if (expr[i] == '+' || expr[i] == '-') && i+1 < len(expr) && expr[i+1] == expr[i] {
			j := i + 2
			for j < len(expr) && (expr[j] == ' ' || expr[j] == '\t') {
				j++
			}
			if j < len(expr) && isIdentStart(expr[j]) {
				k := j + 1
				for k < len(expr) && isIdentCont(expr[k]) {
					k++
				}
				add(expr[j:k])
			}
			i++
			continue
		}
		if !isIdentStart(expr[i]) {
			continue
		}
		if i > 0 && isIdentCont(expr[i-1]) {
			continue
		}
		j := i + 1
		for j < len(expr) && isIdentCont(expr[j]) {
			j++
		}
		name := expr[i:j]
		k := j
		// Skip optional `[subscript]`
		if k < len(expr) && expr[k] == '[' {
			depth := 1
			k++
			for k < len(expr) && depth > 0 {
				switch expr[k] {
				case '[':
					depth++
				case ']':
					depth--
				}
				k++
			}
		}
		for k < len(expr) && (expr[k] == ' ' || expr[k] == '\t') {
			k++
		}
		if k < len(expr) {
			rest := expr[k:]
			if (strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==")) ||
				strings.HasPrefix(rest, "+=") || strings.HasPrefix(rest, "-=") ||
				strings.HasPrefix(rest, "*=") || strings.HasPrefix(rest, "/=") ||
				strings.HasPrefix(rest, "%=") || strings.HasPrefix(rest, "<<=") ||
				strings.HasPrefix(rest, ">>=") || strings.HasPrefix(rest, "&=") ||
				strings.HasPrefix(rest, "^=") || strings.HasPrefix(rest, "|=") ||
				strings.HasPrefix(rest, "++") || strings.HasPrefix(rest, "--") {
				add(name)
			}
		}
		i = j - 1
	}
	return out
}

// findBalancedShellSubshellEnd scans from openParenIdx (pointing at `(` of
// `$(...)`, `<(...)`, or `>(...)`) to its matching closing `)`, tracking
// single/double quotes, backslash escapes, nested parentheses, command-position
// keywords, and Bash `case <word> in pat) ... ;; esac` pattern-arm `)`
// delimiters so `a)` inside `$(case x in a) echo $((rc++));; esac)` does not
// close the outer `$(...)`, while non-command arguments such as
// `$(echo case x in)` never push a spurious `case` frame.
func findBalancedShellSubshellEnd(s string, openParenIdx int) (int, bool) {
	if openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return 0, false
	}
	type caseFrame struct {
		state          byte // 'W' waiting for subject + `in`, 'P' in pattern arm before `)`, 'B' in body after `)`
		depth          int
		wordsAfterCase int
		atPatternStart bool
	}
	depth := 1
	subSingle := false
	subDouble := false
	subEsc := false
	expectingCmd := true
	var caseStack []caseFrame
	wordStart := -1
	hadWordToken := false
	flushWord := func(end int) {
		var w string
		if wordStart >= 0 && wordStart < end {
			w = s[wordStart:end]
		}
		wordStart = -1
		if w == "" && !hadWordToken {
			return
		}
		hadWordToken = false
		if len(caseStack) > 0 {
			top := &caseStack[len(caseStack)-1]
			if top.depth == depth {
				switch top.state {
				case 'W':
					switch {
					case top.wordsAfterCase == 0:
						top.wordsAfterCase = 1
						expectingCmd = false
						return
					case top.wordsAfterCase == 1 && w == "in":
						top.state = 'P'
						top.atPatternStart = true
						expectingCmd = false
						return
					default:
						caseStack = caseStack[:len(caseStack)-1]
					}
				case 'P':
					if w == "esac" && top.atPatternStart {
						caseStack = caseStack[:len(caseStack)-1]
						expectingCmd = false
						return
					}
					top.atPatternStart = false
					expectingCmd = false
					return
				case 'B':
					if w == "esac" && expectingCmd {
						caseStack = caseStack[:len(caseStack)-1]
						expectingCmd = false
						return
					}
				}
			}
		}
		if w == "case" && expectingCmd {
			caseStack = append(caseStack, caseFrame{state: 'W', depth: depth})
			expectingCmd = false
			return
		}
		if expectingCmd {
			switch w {
			case "then", "do", "else", "elif", "!", "time", "coproc", "{":
				// Command-prefix keyword: next word is still in command position.
			default:
				expectingCmd = false
			}
		}
	}
	popIncompleteCaseAtDepth := func() {
		if len(caseStack) > 0 && caseStack[len(caseStack)-1].depth == depth && caseStack[len(caseStack)-1].state == 'W' {
			caseStack = caseStack[:len(caseStack)-1]
		}
	}
	for j := openParenIdx + 1; j < len(s); j++ {
		ch := s[j]
		if subEsc {
			subEsc = false
			continue
		}
		if subSingle {
			if ch == '\'' {
				subSingle = false
			}
			continue
		}
		if subDouble {
			switch ch {
			case '\\':
				subEsc = true
			case '"':
				subDouble = false
			case '`':
				if endIdx, ok := findBalancedShellBacktickEnd(s, j); ok {
					j = endIdx
				}
			case '$':
				if j+1 < len(s) && s[j+1] == '[' {
					if endIdx, ok := matchBalancedShellBracketArithEnd(s, j+1); ok {
						j = endIdx
						continue
					}
				}
				if j+1 < len(s) && s[j+1] == '(' {
					if j+2 < len(s) && s[j+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(s, j+1); ok {
							j = endIdx
							continue
						}
					}
					if endIdx, ok := findBalancedShellSubshellEnd(s, j+1); ok {
						j = endIdx
					}
				}
			}
			continue
		}
		switch ch {
		case '\\':
			hadWordToken = true
			subEsc = true
		case '\'':
			hadWordToken = true
			subSingle = true
		case '"':
			hadWordToken = true
			subDouble = true
		case '`':
			hadWordToken = true
			if endIdx, ok := findBalancedShellBacktickEnd(s, j); ok {
				j = endIdx
			}
		case ' ', '\t', '\r':
			flushWord(j)
		case '\n', '|', '&':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P' {
				expectingCmd = true
			}
		case ';':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'B' && caseStack[len(caseStack)-1].depth == depth {
				if j+1 < len(s) && (s[j+1] == ';' || s[j+1] == '&') {
					caseStack[len(caseStack)-1].state = 'P'
					caseStack[len(caseStack)-1].atPatternStart = true
					expectingCmd = false
					j++
					if j+1 < len(s) && s[j] == ';' && s[j+1] == '&' {
						j++
					}
					continue
				}
			}
			expectingCmd = true
		case '(':
			flushWord(j)
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'P' && caseStack[len(caseStack)-1].depth == depth &&
				(j == 0 || s[j-1] != '$') {
				// Optional leading `(` in POSIX/Bash case pattern `(a|b))`.
				caseStack[len(caseStack)-1].atPatternStart = false
				continue
			}
			depth++
			expectingCmd = true
		case ')':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'P' && caseStack[len(caseStack)-1].depth == depth {
				caseStack[len(caseStack)-1].state = 'B'
				caseStack[len(caseStack)-1].atPatternStart = false
				expectingCmd = true
				continue
			}
			depth--
			if depth == 0 {
				return j, true
			}
			expectingCmd = false
		default:
			hadWordToken = true
			if wordStart < 0 {
				wordStart = j
			}
		}
	}
	return 0, false
}

// stripShellCommandSubstitutions replaces subshell command substitutions
// (`$(...)` excluding balanced `$((...))` arithmetic expansions, backticks
// “ `...` “, and process substitutions `<(...)`/`>(...)`) with `0` while
// preserving single quotes, double quotes, escapes, and parent-shell `$((...))`
// arithmetic expressions (so `$(echo $((rc++)))` is not misattributed as
// mutating parent `rc`, while `$(( $(echo 1) + (rc = 0) ))` still reports `rc`).
func stripShellCommandSubstitutions(s string) string {
	if !strings.ContainsAny(s, "$`<>") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				b.WriteByte(c)
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(s) && strings.ContainsRune(`"$\`+"`", rune(s[i+1])) {
				b.WriteByte(c)
				escaped = true
				continue
			}
		} else {
			switch c {
			case '\\':
				b.WriteByte(c)
				escaped = true
				continue
			case '\'':
				b.WriteByte(c)
				inSingle = true
				continue
			case '"':
				b.WriteByte(c)
				inDouble = true
				continue
			case '<', '>':
				if i+1 < len(s) && s[i+1] == '(' {
					if endIdx, ok := findBalancedShellSubshellEnd(s, i+1); ok {
						b.WriteByte('0')
						i = endIdx
						continue
					}
				}
			}
		}
		if c == '`' {
			if endIdx, ok := findBalancedShellBacktickEnd(s, i); ok {
				b.WriteByte('0')
				i = endIdx
				continue
			}
		}
		if c == '$' && i+1 < len(s) && s[i+1] == '(' {
			// Keep balanced `$(( ... ))` arithmetic expansions in the parent
			// shell (still scanning inside them so nested `$(...)` is stripped).
			if i+2 < len(s) && s[i+2] == '(' {
				if _, isArith := matchBalancedShellArithEnd(s, i+1); isArith {
					b.WriteString("$((")
					i += 2
					continue
				}
			}
			if endIdx, ok := findBalancedShellSubshellEnd(s, i+1); ok {
				b.WriteByte('0')
				i = endIdx
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// extractShellExpansionMutatedVars scans rawBody (respecting Bash single-quote,
// double-quote, and backslash rules, and skipping subshell command
// substitutions `$(...)` / backticks) for `$(( ... ))` and `$[ ... ]`
// arithmetic expansions and `${var:=...}` / `${var=...}` parameter
// default-assignments that mutate shell variables in the current shell.
func extractShellExpansionMutatedVars(rawBody string) []string {
	if !strings.Contains(rawBody, "$") {
		return nil
	}
	rawBody = stripShellCommandSubstitutions(rawBody)
	if !strings.Contains(rawBody, "$") {
		return nil
	}
	var out []string
	add := func(name string) {
		name = stripShellArraySubscript(strings.TrimSpace(name))
		if isValidShellVarIdent(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(rawBody); i++ {
		c := rawBody[i]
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
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(rawBody) && strings.ContainsRune(`"$\`+"`", rune(rawBody[i+1])) {
				escaped = true
				continue
			}
		} else {
			switch c {
			case '\\':
				escaped = true
				continue
			case '\'':
				inSingle = true
				continue
			case '"':
				inDouble = true
				continue
			}
		}
		if c != '$' || i+1 >= len(rawBody) {
			continue
		}
		switch rawBody[i+1] {
		case '(':
			if i+2 < len(rawBody) && rawBody[i+2] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(rawBody, i+1); ok {
					inner := rawBody[i+3 : endIdx-1]
					for _, v := range extractShellArithMutatedVars(inner) {
						add(v)
					}
					i += 2
				}
			}
		case '[':
			if endIdx, ok := matchBalancedShellBracketArithEnd(rawBody, i+1); ok {
				inner := rawBody[i+2 : endIdx]
				for _, v := range extractShellArithMutatedVars(inner) {
					add(v)
				}
				i++
			}
		case '{':
			j := i + 2
			if j < len(rawBody) && isIdentStart(rawBody[j]) {
				start := j
				j++
				for j < len(rawBody) && isIdentCont(rawBody[j]) {
					j++
				}
				name := rawBody[start:j]
				// Skip optional `[subscript]`
				if j < len(rawBody) && rawBody[j] == '[' {
					depth := 1
					j++
					for j < len(rawBody) && depth > 0 {
						switch rawBody[j] {
						case '[':
							depth++
						case ']':
							depth--
						}
						j++
					}
				}
				if j < len(rawBody) && (rawBody[j] == '=' || (rawBody[j] == ':' && j+1 < len(rawBody) && rawBody[j+1] == '=')) {
					add(name)
				}
			}
		}
	}
	return out
}

// shellMutatedVarNamesFromHeadArgs returns shell variable names mutated by
// Bash builtins/keywords (`read`, `for`, `select`, `printf -v`, `mapfile`,
// `readarray`, `getopts`, `unset`, `declare`/`typeset`/`local`/`export`/`readonly`,
// `let`, `(( ... ))`, and `VAR+=...`), along with taintAll (e.g. `declare -n`
// nameref aliasing) and any `mapfile`/`readarray` `-C` callback function name.
func shellMutatedVarNamesFromHeadArgs(head string, args []string, rawBody string) (vars []string, taintAll bool, mapfileCallback string) {
	return shellMutatedVarNamesFromHeadArgsWithRaw(head, args, nil, rawBody)
}

func shellMutatedVarNamesFromHeadArgsWithRaw(head string, args, rawArgs []string, rawBody string) (vars []string, taintAll bool, mapfileCallback string) {
	add := func(raw string) {
		name := stripShellArraySubscript(strings.TrimSpace(raw))
		if isValidShellVarIdent(name) && !slices.Contains(vars, name) {
			vars = append(vars, name)
		}
	}
	switch head {
	case "read":
		idx := 0
		hasArrayFlag := false
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			flags := a[1:]
			idx++
			for fi := 0; fi < len(flags); fi++ {
				ch := flags[fi]
				switch ch {
				case 'a':
					hasArrayFlag = true
					if fi+1 < len(flags) {
						add(flags[fi+1:])
						fi = len(flags)
					} else if idx < len(args) {
						add(args[idx])
						idx++
					}
				case 'd', 'i', 'n', 'N', 'p', 't', 'u':
					if fi+1 < len(flags) {
						fi = len(flags)
					} else if idx < len(args) {
						idx++
					}
				}
			}
		}
		if idx < len(args) {
			for _, v := range args[idx:] {
				add(v)
			}
		} else if !hasArrayFlag {
			add("REPLY")
		}
	case "for", "select":
		if len(args) > 0 {
			if strings.HasPrefix(args[0], "((") {
				for _, v := range extractShellArithMutatedVars(rawBody) {
					add(v)
				}
			} else {
				add(args[0])
			}
		}
	case "printf":
		fmtIdx := len(args)
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				fmtIdx = i + 1
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				fmtIdx = i
				break
			}
			if a == "-v" && i+1 < len(args) {
				add(args[i+1])
				i++
			} else if strings.HasPrefix(a, "-v") && len(a) > 2 {
				add(a[2:])
			}
		}
		if fmtIdx < len(args) {
			fmtArg := args[fmtIdx]
			operands := args[fmtIdx+1:]
			hasAlignedRaw := len(rawArgs) == len(args)
			opIsDynamic := func(opIdx int) bool {
				if hasAlignedRaw && rawArgs[fmtIdx+1+opIdx] != "" {
					return shellRawTokenHasLiveExpansion(rawArgs[fmtIdx+1+opIdx])
				}
				return strings.ContainsAny(operands[opIdx], "$`")
			}
			opIsMultiWord := func(opIdx int) bool {
				if hasAlignedRaw && rawArgs[fmtIdx+1+opIdx] != "" {
					return shellRawTokenCanExpandMultiWord(rawArgs[fmtIdx+1+opIdx])
				}
				op := operands[opIdx]
				return op == "$@" || op == "${@}" || op == "$*" || op == "${*}" || shellRawTokenHasBraceExpansion(op)
			}
			opCanExpandToIdent := func(opIdx int) bool {
				if hasAlignedRaw && rawArgs[fmtIdx+1+opIdx] != "" {
					return shellRawTokenCanExpandToIdent(rawArgs[fmtIdx+1+opIdx])
				}
				return shellRawTokenCanExpandToIdent(operands[opIdx])
			}
			fmtIsDynamic := strings.ContainsAny(fmtArg, "$`")
			if hasAlignedRaw && rawArgs[fmtIdx] != "" {
				fmtIsDynamic = shellRawTokenHasLiveExpansion(rawArgs[fmtIdx])
			}
			switch {
			case len(operands) > 0 && fmtIsDynamic:
				// A dynamic printf format string (e.g. `fmt='%n'; printf "$fmt" rc`
				// or `fmt='%.0s%n'; printf "$fmt" {x,rc}`) can contain `%n` at
				// runtime and write to any trailing or expanded operand. Every
				// literal operand is already recorded via add(op); only taint
				// all variables when an operand is dynamic or can expand into
				// an unknown valid Bash identifier name (so path globs such as
				// `reports/*.log` or `*.log` do not false-reject).
				for opIdx, op := range operands {
					if opIsDynamic(opIdx) || (opIsMultiWord(opIdx) && opCanExpandToIdent(opIdx)) {
						taintAll = true
					}
					add(op)
				}
			case printfFormatHasVarWrite(fmtArg):
				anyMultiWord := false
				for opIdx := range operands {
					if opIsMultiWord(opIdx) {
						anyMultiWord = true
						break
					}
				}
				if anyMultiWord {
					taintAll = true
					for _, op := range operands {
						add(op)
					}
				} else {
					writeIdxs, all := printfVarWriteArgIndices(fmtArg, len(operands))
					if all {
						for opIdx, op := range operands {
							if opIsDynamic(opIdx) {
								taintAll = true
							}
							add(op)
						}
					} else {
						for _, wi := range writeIdxs {
							op := operands[wi]
							if opIsDynamic(wi) {
								taintAll = true
							}
							add(op)
						}
					}
				}
			}
		}
	case "mapfile", "readarray":
		idx := 0
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			flags := a[1:]
			idx++
			for fi := 0; fi < len(flags); fi++ {
				ch := flags[fi]
				switch ch {
				case 'C':
					if fi+1 < len(flags) {
						mapfileCallback = flags[fi+1:]
						fi = len(flags)
					} else if idx < len(args) {
						mapfileCallback = args[idx]
						idx++
					}
				case 'd', 'n', 'O', 's', 'u', 'c':
					if fi+1 < len(flags) {
						fi = len(flags)
					} else if idx < len(args) {
						idx++
					}
				}
			}
		}
		if idx < len(args) {
			add(args[idx])
		} else {
			add("MAPFILE")
		}
	case "getopts":
		add("OPTARG")
		add("OPTIND")
		if len(args) >= 2 {
			add(args[1])
		}
	case "unset":
		idx := 0
		unsetFuncOnly := false
		sawVarFlag := false
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			if strings.ContainsRune(a[1:], 'f') {
				unsetFuncOnly = true
			}
			if strings.ContainsAny(a[1:], "vn") {
				sawVarFlag = true
			}
			idx++
		}
		if !unsetFuncOnly || sawVarFlag {
			for _, a := range args[idx:] {
				add(a)
			}
		}
	case "export", "readonly":
		if shellDeclArgsIsQueryModeFor(head, args) {
			break
		}
		// Bare `export VAR` / `readonly VAR` without `=` only updates variable
		// attributes and preserves any previously assigned value in Bash.
		idx := 0
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+")) || a == "-" || a == "+" {
				break
			}
			idx++
		}
		for _, a := range args[idx:] {
			if eq := strings.IndexByte(a, '='); eq > 0 {
				name := strings.TrimSuffix(a[:eq], "+")
				add(name)
			}
		}
	case "declare", "typeset", "local":
		if shellDeclArgsIsQueryModeFor(head, args) {
			break
		}
		idx := 0
		mutatesBare := false
		for idx < len(args) {
			a := args[idx]
			if a == "--" {
				idx++
				break
			}
			if (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+")) || a == "-" || a == "+" {
				break
			}
			if strings.HasPrefix(a, "-") {
				if strings.ContainsRune(a[1:], 'n') {
					taintAll = true
				}
				if strings.ContainsAny(a[1:], "aAiluc") {
					mutatesBare = true
				}
			}
			idx++
		}
		for _, a := range args[idx:] {
			if eq := strings.IndexByte(a, '='); eq > 0 {
				name := strings.TrimSuffix(a[:eq], "+")
				add(name)
			} else if mutatesBare || head == "local" {
				add(a)
			}
		}
	case "let":
		for _, a := range args {
			for _, v := range extractShellArithMutatedVars(a) {
				add(v)
			}
		}
	default:
		if strings.HasPrefix(head, "((") || strings.HasPrefix(strings.TrimSpace(rawBody), "((") {
			for _, v := range extractShellArithMutatedVars(rawBody) {
				add(v)
			}
		} else if idx := strings.Index(head, "+="); idx > 0 {
			add(head[:idx])
		}
	}
	for _, v := range extractShellExpansionMutatedVars(rawBody) {
		add(v)
	}
	return vars, taintAll, mapfileCallback
}

// evalSimpleShellParamSubst evaluates simple Bash parameter pattern
// substitutions (`${var/pat/repl}`, `${var//pat/repl}`, `${var/#pat/repl}`,
// `${var/%pat/repl}`) against statically tracked shellVars when pat and repl
// contain no nested expansions or glob metacharacters.
// shellWordReferencedVarNames returns all shell variable identifiers referenced
// via `$VAR` or `${VAR...}` inside word so tainted variables (mutated by
// `read`, `for`, `select`, `printf -v`, `mapfile`, etc.) never slip past
// dynamic command-head checks.
func shellWordReferencedVarNames(word string) []string {
	var names []string
	add := func(name string) {
		if isValidShellVarIdent(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	isIdentStart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
	}
	isIdentCont := func(b byte) bool {
		return isIdentStart(b) || (b >= '0' && b <= '9')
	}
	for i := 0; i < len(word); i++ {
		if word[i] == '\\' && i+1 < len(word) {
			i++
			continue
		}
		if word[i] != '$' || i+1 >= len(word) {
			continue
		}
		if word[i+1] == '{' {
			j := i + 2
			if j < len(word) && (word[j] == '#' || word[j] == '!') {
				j++
			}
			start := j
			for j < len(word) && isIdentCont(word[j]) {
				j++
			}
			if j > start {
				add(word[start:j])
			}
			continue
		}
		if isIdentStart(word[i+1]) {
			start := i + 1
			j := start + 1
			for j < len(word) && isIdentCont(word[j]) {
				j++
			}
			add(word[start:j])
			i = j - 1
		}
	}
	return names
}

// extractShellParamFallbackWords extracts static fallback/alternate words from
// `${VAR:-word}`, `${VAR-word}`, `${VAR:=word}`, `${VAR=word}`, `${VAR:+word}`,
// `${VAR+word}`, and replacement words from `${VAR/pat/repl}` (including
// `//`, `/#`, `/%`) so dangerous default builtins such as `"${CMD:-exec}"`,
// `"${CMD:-exit}"`, or `"${CMD:-cd}"` are caught even when no deferred-exec
// functions exist in the script.
func extractShellParamFallbackWords(word string) []string {
	if len(word) < 5 || !strings.HasPrefix(word, "${") || !strings.HasSuffix(word, "}") {
		return nil
	}
	inner := word[2 : len(word)-1]
	i := 0
	for i < len(inner) && ((inner[i] >= 'a' && inner[i] <= 'z') || (inner[i] >= 'A' && inner[i] <= 'Z') || (inner[i] >= '0' && inner[i] <= '9') || inner[i] == '_') {
		i++
	}
	if i == 0 || i >= len(inner) {
		return nil
	}
	rest := inner[i:]
	var raw string
	switch {
	case strings.HasPrefix(rest, ":-"), strings.HasPrefix(rest, ":="), strings.HasPrefix(rest, ":+"):
		raw = rest[2:]
	case strings.HasPrefix(rest, "-"), strings.HasPrefix(rest, "="), strings.HasPrefix(rest, "+"):
		raw = rest[1:]
	case strings.HasPrefix(rest, "/"):
		sub := rest[1:]
		if len(sub) > 0 && (sub[0] == '/' || sub[0] == '#' || sub[0] == '%') {
			sub = sub[1:]
		}
		for j := 0; j < len(sub); j++ {
			if sub[j] == '\\' && j+1 < len(sub) {
				j++
				continue
			}
			if sub[j] == '/' {
				raw = strings.ReplaceAll(sub[j+1:], `\/`, "/")
				break
			}
		}
	default:
		return nil
	}
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && ((raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'')) {
		raw = raw[1 : len(raw)-1]
	}
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") {
		return extractShellParamFallbackWords(raw)
	}
	return []string{raw}
}

func evalSimpleShellParamSubst(word string, vars map[string]string, unresolved map[string]bool) (resolved string, isExternalPath bool, ok bool) {
	if len(word) < 5 || !strings.HasPrefix(word, "${") || !strings.HasSuffix(word, "}") {
		return "", false, false
	}
	inner := word[2 : len(word)-1]
	slashIdx := strings.IndexByte(inner, '/')
	if slashIdx <= 0 {
		return "", false, false
	}
	varName := inner[:slashIdx]
	if !isValidShellVarIdent(varName) || unresolved[varName] {
		return "", false, false
	}
	val, exists := vars[varName]
	if !exists {
		return "", false, false
	}
	rest := inner[slashIdx+1:]
	mode := byte(0) // 0 = first, '/' = all, '#' = prefix, '%' = suffix
	if len(rest) > 0 && (rest[0] == '/' || rest[0] == '#' || rest[0] == '%') {
		mode = rest[0]
		rest = rest[1:]
	}
	// Split pat and repl at first unescaped `/`.
	patEnd := -1
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' && i+1 < len(rest) {
			i++
			continue
		}
		if rest[i] == '/' {
			patEnd = i
			break
		}
	}
	pat := rest
	repl := ""
	if patEnd >= 0 {
		pat = rest[:patEnd]
		repl = rest[patEnd+1:]
	}
	if strings.ContainsAny(pat, "$`*?[") || strings.ContainsAny(repl, "$` \t\n") {
		return "", false, false
	}
	// Unescape `\/` in pat/repl.
	unesc := func(s string) string {
		return strings.ReplaceAll(s, `\/`, "/")
	}
	pat = unesc(pat)
	repl = unesc(repl)
	if strings.ContainsAny(val, "$`") {
		if hasUnexpandedLiteralSlash(val) && !strings.ContainsAny(val, " \t\n") && !strings.Contains(pat, "/") {
			return "", true, true
		}
		return "", false, false
	}
	if strings.ContainsAny(val, " \t\n") {
		return "", false, false
	}
	var res string
	switch mode {
	case '/':
		if pat == "" {
			res = val
		} else {
			res = strings.ReplaceAll(val, pat, repl)
		}
	case '#':
		switch {
		case pat == "":
			res = repl + val
		case strings.HasPrefix(val, pat):
			res = repl + val[len(pat):]
		default:
			res = val
		}
	case '%':
		switch {
		case pat == "":
			res = val + repl
		case strings.HasSuffix(val, pat):
			res = val[:len(val)-len(pat)] + repl
		default:
			res = val
		}
	default:
		if pat == "" {
			res = val
		} else {
			res = strings.Replace(val, pat, repl, 1)
		}
	}
	if strings.Contains(res, "/") && !strings.ContainsAny(res, " \t\n") {
		return "", true, true
	}
	if res == "" || strings.ContainsAny(res, "$` \t\n") {
		return "", false, false
	}
	return res, false, true
}

// hasMalformedShellSyntax reports whether a single active Bash line contains a
// clear control-operator syntax error (leading `&&`/`||`/`|`/`&`/`;`, empty
// command between binary/list operators such as `&& ||` or `&& ;` or `;;`
// outside `case`, or non-portable consecutive `! !` negation which fails on
// Bash 3.2 and POSIX sh).
func hasMalformedShellSyntax(line string, inCase bool) bool {
	inSingle := false
	inDouble := false
	escaped := false
	substDepth := 0
	inBacktick := false
	expectingCmd := true
	prevOp := ""
	lineHasCase := inCase

	isWS := func(b byte) bool { return b == ' ' || b == '\t' || b == '\r' }

	// Quick token check for consecutive `! !` at command head (including after `time [-p] [--]`).
	for _, sc := range splitShellSimpleCommands(line, true) {
		words := stripLeadingShellCompoundIntroducers(shellWords(sc.cmd))
		idx := 0
		for idx < len(words) && words[idx] == "time" {
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
		}
		bangCount := 0
		for idx < len(words) && words[idx] == "!" {
			bangCount++
			idx++
		}
		if bangCount >= 2 {
			return true
		}
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			expectingCmd = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			expectingCmd = false
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			expectingCmd = false
			continue
		}
		if inBacktick {
			switch c {
			case '\\':
				escaped = true
			case '`':
				inBacktick = false
			}
			expectingCmd = false
			continue
		}
		if substDepth > 0 {
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				substDepth++
			case ')':
				substDepth--
			}
			expectingCmd = false
			continue
		}
		if isWS(c) {
			continue
		}
		switch c {
		case '\\':
			escaped = true
			expectingCmd = false
		case '\'':
			inSingle = true
			expectingCmd = false
		case '"':
			inDouble = true
			expectingCmd = false
		case '`':
			inBacktick = true
			expectingCmd = false
		case '#':
			if i == 0 || isWS(line[i-1]) {
				return false
			}
			expectingCmd = false
		case '(':
			if !lineHasCase && i+1 < len(line) && line[i+1] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(line, i); ok {
					i = endIdx
					expectingCmd = false
					prevOp = ""
					continue
				}
			}
			expectingCmd = false
			prevOp = ""
		case '$', '>', '<':
			if c == '$' && i+1 < len(line) && line[i+1] == '[' {
				if endIdx, ok := matchBalancedShellBracketArithEnd(line, i+1); ok {
					i = endIdx
					expectingCmd = false
					continue
				}
			}
			if i+1 < len(line) && line[i+1] == '(' {
				if c == '$' && i+2 < len(line) && line[i+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(line, i+1); ok {
						i = endIdx
						expectingCmd = false
						continue
					}
				}
				if endIdx, ok := findBalancedShellSubshellEnd(line, i+1); ok {
					i = endIdx
					expectingCmd = false
					continue
				}
				substDepth = 1
				i++
			}
			expectingCmd = false
		case ';':
			if i+1 < len(line) && line[i+1] == ';' {
				if !lineHasCase {
					return true
				}
				i++
				if i+1 < len(line) && line[i+1] == '&' {
					i++
				}
				expectingCmd = true
				prevOp = ";;"
				continue
			}
			if i+1 < len(line) && line[i+1] == '&' {
				if !lineHasCase {
					return true
				}
				i++
				expectingCmd = true
				prevOp = ";&"
				continue
			}
			if expectingCmd {
				return true
			}
			expectingCmd = true
			prevOp = ";"
		case '|':
			if i > 0 && line[i-1] == '>' && (i+1 >= len(line) || line[i+1] != '|') {
				bs := 0
				for k := i - 2; k >= 0 && line[k] == '\\'; k-- {
					bs++
				}
				if bs%2 == 0 {
					expectingCmd = false
					continue
				}
			}
			op := "|"
			if i+1 < len(line) && line[i+1] == '|' {
				op = "||"
				i++
			} else if i+1 < len(line) && line[i+1] == '&' {
				op = "|&"
				i++
			}
			if expectingCmd {
				return true
			}
			expectingCmd = true
			prevOp = op
		case '&':
			if i > 0 && (line[i-1] == '>' || line[i-1] == '<') {
				expectingCmd = false
				continue
			}
			if i+1 < len(line) && line[i+1] == '>' {
				i++
				expectingCmd = false
				continue
			}
			op := "&"
			if i+1 < len(line) && line[i+1] == '&' {
				op = "&&"
				i++
			}
			if expectingCmd {
				return true
			}
			expectingCmd = true
			prevOp = op
		default:
			if c == 'c' && strings.HasPrefix(line[i:], "case") && (i == 0 || isWS(line[i-1]) || prevOp != "") &&
				(i+4 == len(line) || isWS(line[i+4])) {
				lineHasCase = true
			}
			expectingCmd = false
			prevOp = ""
		}
	}
	return false
}

func activeShellHasMatchingGoTest(runScript string, pred func(goTestInvocation) bool) (bool, error) {
	activeLines, err := activeBashCodeLinesWithOptions(runScript, true)
	if err != nil {
		return false, err
	}
	var cf shellControlFlowState
	dirChanged := false
	pushdDepth := 0
	goflagsSet := false
	carryOp := ""
	carryShortCircuited := false
	inPushdAndChain := false
	shellVars := map[string]string{}
	shellVarUnresolved := map[string]bool{}
	curIFS := defaultShellIFS
	funcMutatedVars := map[string][]string{}
	funcTaintsAllVars := map[string]bool{}
	funcMutatesGlobalIFS := map[string]bool{}
	funcCurIFS := map[string]shellIFSState{}
	funcHasIFS := map[string]bool{}
	funcLocalIFSStmtIdx := map[string]int{}
	funcUncondLocalIFS := map[string]bool{}
	definedFuncs := map[string]bool{}
	type shellFuncCallSite struct {
		callee             string
		args               []string
		rawArgs            []string
		shiftOffset        int
		hasLocalIFS        bool
		localIFS           shellIFSState
		stmtIdx            int
		localIFSStmtIdx    int
		loopIDs            []int
		isLocalDeclBuiltin bool
	}
	type installedTrapCall struct {
		args    []string
		rawArgs []string
	}
	execFuncs := map[string]bool{}
	dirChangeFuncs := map[string]bool{}
	exitStatusFuncs := map[string]bool{}
	exitStatusFuncVar := map[string]string{}
	funcCmdCount := map[string]int{}
	funcCapturedStatusVar := map[string]string{}
	funcPositionalForwards := map[string][]shellPositionalForward{}
	funcShiftCount := map[string]int{}
	funcHasDynamicHead := map[string]bool{}
	funcCallSites := map[string][]shellFuncCallSite{}
	funcLocalVars := map[string]map[string]string{}
	funcLocalVarUnresolved := map[string]map[string]bool{}
	funcLocalDeclared := map[string]map[string]bool{}
	funcLocalVarRefs := map[string][]string{}
	var installedTraps []installedTrapCall
	verifyingInstalledTraps := false
	recordInstalledTrap := func(args, rawArgs []string) {
		if !verifyingInstalledTraps && len(args) > 0 {
			installedTraps = append(installedTraps, installedTrapCall{
				args:    slices.Clone(args),
				rawArgs: slices.Clone(rawArgs),
			})
		}
	}

	var callCanMutateVarIFS func(fn string, args, rawArgs []string, targetVar string, callerIFS shellIFSState) bool
	// staticCanReachIFSMutator performs an O(|funcs|) argument-free reachability
	// check so recursive argument-growing helpers that never reach any global
	// IFS mutation, eval, dynamic head, or positional forwarder skip nested
	// per-frame IFS BFS probes completely.
	staticCanReachIFSMutator := func(startFn string) bool {
		if startFn == "" {
			return false
		}
		if startFn == "eval" || funcMutatesGlobalIFS[startFn] || funcTaintsAllVars[startFn] ||
			funcHasDynamicHead[startFn] || len(funcPositionalForwards[startFn]) > 0 {
			return true
		}
		if len(funcCallSites[startFn]) == 0 {
			return false
		}
		seen := map[string]bool{startFn: true}
		q := []string{startFn}
		for len(q) > 0 {
			f := q[0]
			q = q[1:]
			for _, cs := range funcCallSites[f] {
				if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
					continue
				}
				c := cs.callee
				if c == "eval" || strings.ContainsAny(c, "$`") || funcMutatesGlobalIFS[c] ||
					funcTaintsAllVars[c] || funcHasDynamicHead[c] || len(funcPositionalForwards[c]) > 0 {
					return true
				}
				if !seen[c] && len(funcCallSites[c]) > 0 {
					seen[c] = true
					q = append(q, c)
				}
			}
		}
		return false
	}
	ifsMutCache := map[string]bool{}
	calleeMutatesGlobalIFS := func(fn string, args, rawArgs []string, callerIFS shellIFSState) bool {
		if funcMutatesGlobalIFS[fn] || funcTaintsAllVars[fn] || funcHasDynamicHead[fn] {
			return true
		}
		if !staticCanReachIFSMutator(fn) {
			return false
		}
		ifsKey := "?"
		if callerIFS.known {
			ifsKey = "K:" + callerIFS.val
		}
		cacheKey := fn + "\x00" + strings.Join(args, "\x00") + "\x01" + strings.Join(rawArgs, "\x00") + "\x02" + ifsKey
		if cached, ok := ifsMutCache[cacheKey]; ok {
			return cached
		}
		res := callCanMutateVarIFS(fn, args, rawArgs, "IFS", callerIFS)
		if len(ifsMutCache) < 1024 {
			ifsMutCache[cacheKey] = res
		}
		return res
	}
	resolveEffectiveIFSForSite := func(funcName string, curArgs, curRawArgs []string, baseIFS shellIFSState, hasLocal bool, localIFS shellIFSState, siteStmtIdx, localIFSStmtIdx int, siteLoopIDs []int, allowProbe bool) shellIFSState {
		effIFS := baseIFS
		minStmt := -1
		if hasLocal {
			effIFS = localIFS
			minStmt = localIFSStmtIdx
		}
		if !effIFS.known {
			return effIFS
		}
		for _, otherCS := range funcCallSites[funcName] {
			if otherCS.isLocalDeclBuiltin && !definedFuncs[otherCS.callee] {
				continue
			}
			if hasLocal {
				if otherCS.stmtIdx <= minStmt || (otherCS.stmtIdx >= siteStmtIdx && !shareShellLoop(siteLoopIDs, otherCS.loopIDs)) {
					continue
				}
			}
			mutates := funcMutatesGlobalIFS[otherCS.callee]
			if !mutates && allowProbe {
				fArgs, fRawArgs := resolveShellForwardedArgsWithRaw(otherCS.args, otherCS.rawArgs, curArgs, curRawArgs, otherCS.shiftOffset)
				mutates = calleeMutatesGlobalIFS(otherCS.callee, fArgs, fRawArgs, effIFS)
			}
			if mutates {
				return shellIFSState{known: false}
			}
		}
		for _, otherFwd := range funcPositionalForwards[funcName] {
			if otherFwd.stmtIdx == siteStmtIdx {
				continue
			}
			if hasLocal {
				if otherFwd.stmtIdx <= minStmt || (otherFwd.stmtIdx >= siteStmtIdx && !shareShellLoop(siteLoopIDs, otherFwd.loopIDs)) {
					continue
				}
			}
			otherFwdNoLocal := otherFwd
			otherFwdNoLocal.hasLocalIFS = false
			fwdWords, fwdRawWords, bypassWrapper, bypassArgs, bypassRawArgs, unknownSplit := resolveShellPositionalForwardWithRawIFS(otherFwdNoLocal, curArgs, curRawArgs, effIFS)
			if unknownSplit {
				return shellIFSState{known: false}
			}
			if bypassWrapper != "" && definedFuncs[bypassWrapper] {
				if funcMutatesGlobalIFS[bypassWrapper] || (allowProbe && calleeMutatesGlobalIFS(bypassWrapper, bypassArgs, bypassRawArgs, effIFS)) {
					return shellIFSState{known: false}
				}
				continue
			}
			if len(fwdWords) == 0 {
				continue
			}
			fwdHead := fwdWords[0]
			fwdArgs := fwdWords[1:]
			var fwdRawArgs []string
			if len(fwdRawWords) == len(fwdWords) {
				fwdRawArgs = fwdRawWords[1:]
			}
			if fwdHead == "eval" || strings.ContainsAny(fwdHead, "$`") || (otherFwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead)) {
				return shellIFSState{known: false}
			}
			mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(fwdHead, fwdArgs, fwdRawArgs, strings.Join(fwdWords, " "))
			if taintAll || slices.Contains(mutVars, "IFS") || (bypassWrapper == "" && funcMutatesGlobalIFS[fwdHead]) {
				return shellIFSState{known: false}
			}
			if mapfileCB != "" && (!isSafeMapfileCallbackIdent(mapfileCB) || funcMutatesGlobalIFS[mapfileCB] || (allowProbe && calleeMutatesGlobalIFS(mapfileCB, nil, nil, effIFS))) {
				return shellIFSState{known: false}
			}
			if bypassWrapper == "" && allowProbe && calleeMutatesGlobalIFS(fwdHead, fwdArgs, fwdRawArgs, effIFS) {
				return shellIFSState{known: false}
			}
		}
		return effIFS
	}
	callCanMutateVarIFS = func(fn string, args, rawArgs []string, targetVar string, callerIFS shellIFSState) bool {
		if fn == "" || targetVar == "" {
			return false
		}
		if fn == "eval" {
			return true
		}
		type mutFrame struct {
			name    string
			args    []string
			rawArgs []string
			ifs     shellIFSState
		}
		const maxCallStates = 256
		visited := map[string]bool{}
		queue := []mutFrame{{name: fn, args: args, rawArgs: rawArgs, ifs: callerIFS}}
		for len(queue) > 0 {
			if len(visited) >= maxCallStates {
				return true
			}
			cur := queue[0]
			queue = queue[1:]
			ifsKey := "?"
			if cur.ifs.known {
				ifsKey = "K:" + cur.ifs.val
			}
			visitKey := cur.name + "\x00" + strings.Join(cur.args, "\x00") + "\x01" + strings.Join(cur.rawArgs, "\x00") + "\x02" + ifsKey
			if visited[visitKey] {
				continue
			}
			visited[visitKey] = true
			if funcTaintsAllVars[cur.name] || funcHasDynamicHead[cur.name] || slices.Contains(funcMutatedVars[cur.name], targetVar) {
				return true
			}
			if len(funcLocalVarRefs[cur.name]) > 0 {
				if len(funcPositionalForwards[cur.name]) > 0 {
					return true
				}
				for _, lv := range funcLocalVarRefs[cur.name] {
					for _, cs := range funcCallSites[cur.name] {
						if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
							continue
						}
						if cs.callee == "eval" || (lv != targetVar && slices.Contains(funcMutatedVars[cs.callee], lv)) || funcTaintsAllVars[cs.callee] {
							return true
						}
					}
				}
			}
			for _, fwd := range funcPositionalForwards[cur.name] {
				effIFS := resolveEffectiveIFSForSite(cur.name, cur.args, cur.rawArgs, cur.ifs, fwd.hasLocalIFS, fwd.localIFS, fwd.stmtIdx, fwd.localIFSStmtIdx, fwd.loopIDs, targetVar != "IFS")
				fwdNoLocal := fwd
				fwdNoLocal.hasLocalIFS = false
				fwdWords, fwdRawWords, bypassWrapper, bypassArgs, bypassRawArgs, unknownIFSSplit := resolveShellPositionalForwardWithRawIFS(fwdNoLocal, cur.args, cur.rawArgs, effIFS)
				if unknownIFSSplit {
					return true
				}
				if bypassWrapper != "" && definedFuncs[bypassWrapper] {
					queue = append(queue, mutFrame{name: bypassWrapper, args: bypassArgs, rawArgs: bypassRawArgs, ifs: effIFS})
					continue
				}
				if len(fwdWords) == 0 {
					continue
				}
				fwdHead := fwdWords[0]
				fwdArgs := fwdWords[1:]
				var fwdRawArgs []string
				if len(fwdRawWords) == len(fwdWords) {
					fwdRawArgs = fwdRawWords[1:]
				}
				if fwdHead == "eval" || (fwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead)) {
					return true
				}
				if strings.ContainsAny(fwdHead, "$`") {
					if !fwd.unquoted && !fwd.isMapfileCB && hasUnexpandedLiteralSlash(fwdHead) {
						continue
					}
					return true
				}
				mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(fwdHead, fwdArgs, fwdRawArgs, strings.Join(fwdWords, " "))
				if taintAll || slices.Contains(mutVars, targetVar) {
					return true
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) {
						return true
					}
					queue = append(queue, mutFrame{name: mapfileCB, ifs: effIFS})
				}
				if bypassWrapper == "" {
					queue = append(queue, mutFrame{name: fwdHead, args: fwdArgs, rawArgs: fwdRawArgs, ifs: effIFS})
				}
			}
			for _, cs := range funcCallSites[cur.name] {
				if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
					continue
				}
				if cs.callee == "eval" || strings.ContainsAny(cs.callee, "$`") {
					return true
				}
				effIFS := resolveEffectiveIFSForSite(cur.name, cur.args, cur.rawArgs, cur.ifs, cs.hasLocalIFS, cs.localIFS, cs.stmtIdx, cs.localIFSStmtIdx, cs.loopIDs, targetVar != "IFS")
				resolvedArgs, resolvedRawArgs, unknownIFSSplit := resolveShellForwardedArgsWithRawIFS(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset, effIFS)
				if unknownIFSSplit {
					if isSafeDataOnlyPrintCallWithRaw(cs.callee, cs.args, cs.rawArgs, definedFuncs) {
						continue
					}
					return true
				}
				mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(cs.callee, resolvedArgs, resolvedRawArgs, cs.callee+" "+strings.Join(resolvedArgs, " "))
				if taintAll || slices.Contains(mutVars, targetVar) {
					return true
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) {
						return true
					}
					queue = append(queue, mutFrame{name: mapfileCB, ifs: effIFS})
				}
				queue = append(queue, mutFrame{name: cs.callee, args: resolvedArgs, rawArgs: resolvedRawArgs, ifs: effIFS})
			}
		}
		return false
	}
	callCanMutateVar := func(fn string, args, rawArgs []string, targetVar string) bool {
		return callCanMutateVarIFS(fn, args, rawArgs, targetVar, curIFS)
	}

	var callReachesExecModeIFS func(fn string, args []string, rawArgs []string, depth int, allowExitStatusFunc, inExitTrap bool, callerIFS shellIFSState) bool
	callReachesExecMode := func(fn string, args []string, rawArgs []string, depth int, allowExitStatusFunc, inExitTrap bool) bool {
		return callReachesExecModeIFS(fn, args, rawArgs, depth, allowExitStatusFunc, inExitTrap, curIFS)
	}
	callReachesExec := func(fn string, args []string, depth int) bool {
		return callReachesExecModeIFS(fn, args, nil, depth, false, false, curIFS)
	}
	var evalArgsCanAbort func(evalArgs []string, callerArgs []string, shiftOffset int, depth int) bool
	var trapArgsCanAbort func(trapArgs []string, trapRawArgs []string, callerArgs []string, shiftOffset int, depth int) bool
	trapArgsCanAbort = func(trapArgs []string, trapRawArgs []string, callerArgs []string, shiftOffset int, depth int) bool {
		if depth > 16 {
			return true
		}
		if len(trapArgs) == 0 {
			return false
		}
		if len(callerArgs) > 0 || shiftOffset > 0 {
			trapArgs, trapRawArgs = resolveShellForwardedArgsWithRaw(trapArgs, trapRawArgs, callerArgs, nil, shiftOffset)
		}
		handlerRaw := trapHandlerRawArg(trapArgs, trapRawArgs)
		handler, signals, active := parseShellTrapHandlerWithSignals(trapArgs)
		if !active {
			return false
		}
		installExpandsExitStatus, installExpandedVars := shellRawTokenInstallTimeExpandedVars(handlerRaw)
		if handlerRaw == "" && len(trapRawArgs) > 0 {
			// Handler lost raw quote provenance (e.g. unquoted positional word
			// splitting); fail closed on exit-status capture preservation.
			installExpandsExitStatus = true
		}
		exitOnly := isExitOnlyTrap(signals)
		capturedStatusVar := ""
		trapIFS := curIFS
		cmdIdx := 0
		caseDepth := 0
		for _, rawLine := range strings.Split(handler, "\n") {
			for _, sub := range splitShellSimpleCommands(rawLine, true) {
				// Scan pre-strip command text (including `case $((rc = 0)) in *)`
				// subjects/patterns) before stripShellCaseArmPrefix removes them.
				for _, mv := range extractShellExpansionMutatedVars(sub.cmd) {
					if mv == capturedStatusVar {
						capturedStatusVar = ""
					}
					if mv == "IFS" {
						trapIFS = shellIFSState{known: false}
					}
				}
				subBody, enteredCase := stripShellCaseArmPrefix(sub.cmd, caseDepth > 0)
				if enteredCase {
					caseDepth++
				}
				if subBody == "" {
					continue
				}
				curIdx := cmdIdx
				cmdIdx++
				if shellCommandSetsEnvVar(subBody, "GOFLAGS") {
					return true
				}
				if exitOnly && curIdx == 0 && caseDepth == 0 && sub.prevOp == "" && !installExpandsExitStatus {
					if v, ok := parseExitStatusCapture(subBody); ok {
						capturedStatusVar = v
						continue
					}
				}
				if capturedStatusVar != "" {
					for k := range parseStandaloneShellVarAssignments(subBody) {
						if k == capturedStatusVar {
							capturedStatusVar = ""
						}
					}
				}
				inTrapPipeline := sub.prevOp == "|" || sub.nextOp == "|" || sub.prevOp == "|&" || sub.nextOp == "|&"
				subToks := shellCommandTokens(subBody)
				if len(subToks) == 0 {
					if ifsState, assignedIFS := extractStandaloneShellIFSAssign(subBody); assignedIFS {
						switch {
						case inTrapPipeline && caseDepth == 0 && trapIFS.known && ifsState.known && trapIFS.val == ifsState.val:
						case caseDepth > 0 || inTrapPipeline || sub.prevOp == "&&" || sub.prevOp == "||":
							trapIFS = shellIFSState{known: false}
						default:
							trapIFS = ifsState
						}
					}
					continue
				}
				subHead := subToks[0].text
				if shellControlKeyword(subHead) == "esac" && caseDepth > 0 {
					caseDepth--
					continue
				}
				isArithCmd := strings.HasPrefix(subHead, "((") || strings.HasPrefix(strings.TrimSpace(subBody), "((")
				var subArgs, subRawArgs []string
				argsOK := true
				if !isArithCmd {
					subArgs, subRawArgs, argsOK = stripShellRedirectionTokensWithRaw(subToks[1:])
					if !argsOK {
						return true
					}
				}
				callIFS := trapIFS
				if inlineIFS, hasInline := extractInlineLeadingShellIFS(subBody); hasInline {
					callIFS = inlineIFS
				}
				mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(subHead, subArgs, subRawArgs, subBody)
				if ifsState, assignedIFS := extractStandaloneShellIFSAssign(subBody); assignedIFS {
					switch {
					case inTrapPipeline && caseDepth == 0 && trapIFS.known && ifsState.known && trapIFS.val == ifsState.val:
					case caseDepth > 0 || inTrapPipeline || sub.prevOp == "&&" || sub.prevOp == "||":
						trapIFS = shellIFSState{known: false}
					default:
						trapIFS = ifsState
					}
				} else if subHead == "unset" && slices.Contains(mutVars, "IFS") {
					switch {
					case inTrapPipeline && caseDepth == 0 && trapIFS.known && trapIFS.val == defaultShellIFS.val:
					case caseDepth == 0 && !inTrapPipeline && sub.prevOp != "&&" && sub.prevOp != "||":
						trapIFS = defaultShellIFS
					default:
						trapIFS = shellIFSState{known: false}
					}
				} else if taintAll || slices.Contains(mutVars, "IFS") || subHead == "eval" {
					trapIFS = shellIFSState{known: false}
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) || callReachesExecModeIFS(mapfileCB, nil, nil, depth+1, false, false, callIFS) {
						return true
					}
					if capturedStatusVar != "" && callCanMutateVarIFS(mapfileCB, nil, nil, capturedStatusVar, callIFS) {
						capturedStatusVar = ""
					}
				}
				subBypass, subBypassArgs, subBypassRawArgs, subBypassOK := shellCommandBypassWrapperCall(subBody)
				if subBypass != "" && definedFuncs[subBypass] {
					if !subBypassOK {
						return true
					}
					if callReachesExecModeIFS(subBypass, subBypassArgs, subBypassRawArgs, depth+1, exitOnly && curIdx == 0, exitOnly, callIFS) {
						return true
					}
					if capturedStatusVar != "" && callCanMutateVarIFS(subBypass, subBypassArgs, subBypassRawArgs, capturedStatusVar, callIFS) {
						capturedStatusVar = ""
					}
					if calleeMutatesGlobalIFS(subBypass, subBypassArgs, subBypassRawArgs, callIFS) {
						trapIFS = shellIFSState{known: false}
					}
					continue
				}
				if capturedStatusVar != "" {
					if taintAll || slices.Contains(mutVars, capturedStatusVar) || (!isArithCmd && subBypass == "" && callCanMutateVarIFS(subHead, subArgs, subRawArgs, capturedStatusVar, callIFS)) {
						capturedStatusVar = ""
					}
				}
				if isArithCmd {
					continue
				}
				if strings.ContainsAny(subHead, "$`") {
					if hasUnexpandedLiteralSlash(subHead) {
						continue
					}
					return true
				}
				switch subHead {
				case "cd", "pushd", "popd":
					// Inside an EXIT-only trap (which runs only after `go test`
					// has already finished), changing directories cannot move
					// `go test`'s working directory. Note `cmdIdx` was already
					// incremented above, so `cd` BEFORE `status=$?` still blocks
					// `parseExitStatusCapture` and fails closed.
					if !exitOnly {
						return true
					}
				case "return", "source", ".":
					return true
				case "exit":
					preservesExitStatus := exitOnly && capturedStatusVar != "" && !installExpandedVars[capturedStatusVar] && isExitWithCapturedVar(subBody, capturedStatusVar)
					if !isExplicitNonZeroExit(subBody) && !preservesExitStatus {
						return true
					}
				case "exec":
					if isShellExecCommandReplace(subBody) {
						return true
					}
				case "eval":
					capturedStatusVar = ""
					nestedArgs, ok := stripShellEvalTokens(subToks)
					if !ok || evalArgsCanAbort(nestedArgs, nil, 0, depth+1) {
						return true
					}
				case "trap":
					if trapArgsCanAbort(subArgs, subRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(subArgs, subRawArgs)
				default:
					if subBypass == "" {
						if callReachesExecModeIFS(subHead, subArgs, subRawArgs, depth+1, exitOnly && curIdx == 0, exitOnly, callIFS) {
							return true
						}
						if calleeMutatesGlobalIFS(subHead, subArgs, subRawArgs, callIFS) {
							trapIFS = shellIFSState{known: false}
						}
					}
				}
			}
		}
		return false
	}
	evalArgsCanAbort = func(evalArgs []string, callerArgs []string, shiftOffset int, depth int) bool {
		if depth > 16 {
			return true
		}
		if len(evalArgs) == 0 {
			return false
		}
		if len(callerArgs) > 0 || shiftOffset > 0 {
			evalArgs = resolveShellForwardedArgs(evalArgs, callerArgs, shiftOffset)
		}
		joined := strings.Join(evalArgs, " ")
		if strings.ContainsAny(joined, "$`") {
			return true
		}
		caseDepth := 0
		for _, rawLine := range strings.Split(joined, "\n") {
			for _, sub := range splitShellSimpleCommands(rawLine, true) {
				subBody, enteredCase := stripShellCaseArmPrefix(sub.cmd, caseDepth > 0)
				if enteredCase {
					caseDepth++
				}
				if subBody == "" {
					continue
				}
				if shellCommandSetsEnvVar(subBody, "GOFLAGS") {
					return true
				}
				subToks := shellCommandTokens(subBody)
				if len(subToks) == 0 {
					continue
				}
				subHead := subToks[0].text
				if shellControlKeyword(subHead) == "esac" && caseDepth > 0 {
					caseDepth--
					continue
				}
				subArgs, subRawArgs, argsOK := stripShellRedirectionTokensWithRaw(subToks[1:])
				if !argsOK {
					return true
				}
				if _, _, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(subHead, subArgs, subRawArgs, subBody); mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) || callReachesExec(mapfileCB, nil, depth+1) {
						return true
					}
				}
				subBypass, subBypassArgs, subBypassRawArgs, subBypassOK := shellCommandBypassWrapperCall(subBody)
				if subBypass != "" && definedFuncs[subBypass] {
					if !subBypassOK || callReachesExecMode(subBypass, subBypassArgs, subBypassRawArgs, depth+1, false, false) {
						return true
					}
					continue
				}
				switch subHead {
				case "cd", "pushd", "popd", "return", "source", ".":
					return true
				case "exit":
					if !isExplicitNonZeroExit(subBody) || sub.prevOp == "" || sub.prevOp == ";" {
						return true
					}
				case "exec":
					if isShellExecCommandReplace(subBody) {
						return true
					}
				case "eval":
					nestedArgs, ok := stripShellEvalTokens(subToks)
					if !ok || evalArgsCanAbort(nestedArgs, nil, 0, depth+1) {
						return true
					}
				case "trap":
					if trapArgsCanAbort(subArgs, subRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(subArgs, subRawArgs)
				default:
					if subBypass == "" && callReachesExecMode(subHead, subArgs, subRawArgs, depth+1, false, false) {
						return true
					}
				}
			}
		}
		return false
	}

	evalCommandCanAbort := func(evalBody string, callerArgs []string, shiftOffset int, depth int) bool {
		evalArgs, ok := stripShellEvalTokens(shellCommandTokens(evalBody))
		if !ok {
			return true
		}
		return evalArgsCanAbort(evalArgs, callerArgs, shiftOffset, depth)
	}

	callReachesExecModeIFS = func(fn string, args []string, rawArgs []string, depth int, allowExitStatusFunc, inExitTrap bool, callerIFS shellIFSState) bool {
		if fn == "" || depth > 16 {
			return depth > 16
		}
		if fn == "eval" {
			return evalArgsCanAbort(args, nil, 0, depth+1)
		}
		type callFrame struct {
			name    string
			args    []string
			rawArgs []string
			ifs     shellIFSState
		}
		const maxCallStates = 256
		visited := map[string]bool{}
		queue := []callFrame{{name: fn, args: args, rawArgs: rawArgs, ifs: callerIFS}}
		for len(queue) > 0 {
			if len(visited) >= maxCallStates {
				return true
			}
			cur := queue[0]
			queue = queue[1:]
			ifsKey := "?"
			if cur.ifs.known {
				ifsKey = "K:" + cur.ifs.val
			}
			visitKey := cur.name + "\x00" + strings.Join(cur.args, "\x00") + "\x01" + strings.Join(cur.rawArgs, "\x00") + "\x02" + ifsKey
			if visited[visitKey] {
				continue
			}
			visited[visitKey] = true
			if execFuncs[cur.name] || funcHasDynamicHead[cur.name] {
				return true
			}
			if dirChangeFuncs[cur.name] && !inExitTrap {
				return true
			}
			if len(funcLocalVarRefs[cur.name]) > 0 {
				if len(funcPositionalForwards[cur.name]) > 0 {
					return true
				}
				for _, lv := range funcLocalVarRefs[cur.name] {
					for _, cs := range funcCallSites[cur.name] {
						if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
							continue
						}
						fArgs, fRawArgs := resolveShellForwardedArgsWithRaw(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset)
						if cs.callee == "eval" || callCanMutateVar(cs.callee, fArgs, fRawArgs, lv) {
							return true
						}
					}
				}
			}
			if exitStatusFuncs[cur.name] {
				if !allowExitStatusFunc || cur.name != fn {
					return true
				}
				if statusVar := exitStatusFuncVar[cur.name]; statusVar != "" {
					if len(funcPositionalForwards[cur.name]) > 0 {
						return true
					}
					for _, cs := range funcCallSites[cur.name] {
						if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
							continue
						}
						fArgs, fRawArgs := resolveShellForwardedArgsWithRaw(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset)
						if cs.callee == "eval" || callCanMutateVar(cs.callee, fArgs, fRawArgs, statusVar) {
							return true
						}
					}
				}
			}
			for _, fwd := range funcPositionalForwards[cur.name] {
				// Operate directly on already-unquoted positional arguments: in
				// Bash, redirections are parsed before parameter expansion, so
				// literal `>` / `2>` tokens inside `"$@"` are ALWAYS positional
				// arguments to the invoked command, never outer redirections.
				nextIFS := resolveEffectiveIFSForSite(cur.name, cur.args, cur.rawArgs, cur.ifs, fwd.hasLocalIFS, fwd.localIFS, fwd.stmtIdx, fwd.localIFSStmtIdx, fwd.loopIDs, true)
				fwdNoLocal := fwd
				fwdNoLocal.hasLocalIFS = false
				fwdWords, fwdRawWords, bypassWrapper, bypassArgs, bypassRawArgs, unknownIFSSplit := resolveShellPositionalForwardWithRawIFS(fwdNoLocal, cur.args, cur.rawArgs, nextIFS)
				if unknownIFSSplit {
					return true
				}
				if bypassWrapper != "" && definedFuncs[bypassWrapper] {
					queue = append(queue, callFrame{name: bypassWrapper, args: bypassArgs, rawArgs: bypassRawArgs, ifs: nextIFS})
					continue
				}
				if len(fwdWords) == 0 {
					continue
				}
				fwdHead := fwdWords[0]
				fwdArgs := fwdWords[1:]
				var fwdRawArgs []string
				if len(fwdRawWords) == len(fwdWords) {
					fwdRawArgs = fwdRawWords[1:]
				}
				if fwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead) {
					return true
				}
				if strings.ContainsAny(fwdHead, "$`") {
					if !fwd.unquoted && !fwd.isMapfileCB && hasUnexpandedLiteralSlash(fwdHead) {
						continue
					}
					return true
				}
				if strings.HasPrefix(fwdHead, "GOFLAGS=") {
					return true
				}
				switch fwdHead {
				case "cd", "pushd", "popd":
					if !inExitTrap {
						return true
					}
				case "return", "source", ".":
					return true
				case "export", "declare", "typeset", "local":
					for _, a := range fwdArgs {
						if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
							return true
						}
					}
				case "exit":
					if len(fwdArgs) != 1 || fwdArgs[0] == "" {
						return true
					}
					n, err := strconv.Atoi(fwdArgs[0])
					if err != nil || n < 1 || n > 255 {
						return true
					}
				case "exec":
					for i := 0; i < len(fwdArgs); i++ {
						arg := fwdArgs[i]
						if arg == "--" {
							if i+1 < len(fwdArgs) {
								return true
							}
							break
						}
						if arg == "-c" || arg == "-l" {
							continue
						}
						if arg == "-a" {
							if i+1 >= len(fwdArgs) {
								return true
							}
							i++
							continue
						}
						return true
					}
				case "eval":
					evalFwdArgs := fwdArgs
					if len(evalFwdArgs) > 0 && evalFwdArgs[0] == "--" {
						evalFwdArgs = evalFwdArgs[1:]
					}
					if evalArgsCanAbort(evalFwdArgs, nil, 0, depth+1) {
						return true
					}
				case "trap":
					if trapArgsCanAbort(fwdArgs, fwdRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(fwdArgs, fwdRawArgs)
				default:
					if bypassWrapper == "" {
						queue = append(queue, callFrame{name: fwdHead, args: fwdArgs, rawArgs: fwdRawArgs, ifs: nextIFS})
					}
				}
			}
			for _, cs := range funcCallSites[cur.name] {
				if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
					continue
				}
				if strings.ContainsAny(cs.callee, "$`") {
					return true
				}
				effIFS := resolveEffectiveIFSForSite(cur.name, cur.args, cur.rawArgs, cur.ifs, cs.hasLocalIFS, cs.localIFS, cs.stmtIdx, cs.localIFSStmtIdx, cs.loopIDs, true)
				resolvedArgs, resolvedRawArgs, unknownIFSSplit := resolveShellForwardedArgsWithRawIFS(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset, effIFS)
				if unknownIFSSplit {
					if isSafeDataOnlyPrintCallWithRaw(cs.callee, cs.args, cs.rawArgs, definedFuncs) {
						continue
					}
					return true
				}
				switch cs.callee {
				case "eval":
					if evalArgsCanAbort(resolvedArgs, nil, 0, depth+1) {
						return true
					}
					continue
				case "trap":
					if trapArgsCanAbort(resolvedArgs, resolvedRawArgs, nil, 0, depth+1) {
						return true
					}
					recordInstalledTrap(resolvedArgs, resolvedRawArgs)
					continue
				}
				queue = append(queue, callFrame{name: cs.callee, args: resolvedArgs, rawArgs: resolvedRawArgs, ifs: effIFS})
			}
		}
		return false
	}
	taintAllTrackedShellVars := func() {
		for k := range shellVars {
			shellVarUnresolved[k] = true
		}
		clear(shellVars)
	}
	type taintFrame struct {
		name    string
		args    []string
		rawArgs []string
	}
	collectTrapTaint := func(trapArgs []string) (taintAll bool, directVars []string, callees []taintFrame) {
		handler, active := parseShellTrapHandler(trapArgs)
		if !active {
			return false, nil, nil
		}
		for _, rawLine := range strings.Split(handler, "\n") {
			for _, sub := range splitShellSimpleCommands(rawLine, true) {
				subBody, _ := stripShellCaseArmPrefix(sub.cmd, false)
				if subBody == "" {
					continue
				}
				for k := range parseStandaloneShellVarAssignments(subBody) {
					directVars = append(directVars, k)
				}
				subToks := shellCommandTokens(subBody)
				if len(subToks) == 0 {
					continue
				}
				subHead := subToks[0].text
				subArgs, subRawArgs, argsOK := stripShellRedirectionTokensWithRaw(subToks[1:])
				switch {
				case !argsOK || subHead == "eval" || (strings.ContainsAny(subHead, "$`") && !hasUnexpandedLiteralSlash(subHead)):
					taintAll = true
				case subHead == "unset":
					for _, a := range subArgs {
						if !strings.HasPrefix(a, "-") && a != "" {
							directVars = append(directVars, a)
						}
					}
				case subHead != "":
					callees = append(callees, taintFrame{name: subHead, args: subArgs, rawArgs: subRawArgs})
				}
			}
		}
		return taintAll, directVars, callees
	}
	taintVarsFromQueue := func(initial []taintFrame) {
		if len(initial) == 0 {
			return
		}
		const maxCallStates = 256
		visited := map[string]bool{}
		queue := slices.Clone(initial)
		for len(queue) > 0 {
			if len(visited) >= maxCallStates {
				taintAllTrackedShellVars()
				return
			}
			cur := queue[0]
			queue = queue[1:]
			visitKey := cur.name + "\x00" + strings.Join(cur.args, "\x00") + "\x01" + strings.Join(cur.rawArgs, "\x00")
			if visited[visitKey] {
				continue
			}
			visited[visitKey] = true
			if cur.name == "trap" {
				taintAll, directVars, callees := collectTrapTaint(cur.args)
				if taintAll {
					taintAllTrackedShellVars()
				}
				for _, v := range directVars {
					shellVarUnresolved[v] = true
					delete(shellVars, v)
				}
				queue = append(queue, callees...)
				continue
			}
			for _, v := range funcMutatedVars[cur.name] {
				shellVarUnresolved[v] = true
				delete(shellVars, v)
			}
			if funcHasDynamicHead[cur.name] || funcTaintsAllVars[cur.name] {
				taintAllTrackedShellVars()
			}
			if len(funcLocalVarRefs[cur.name]) > 0 {
				if len(funcPositionalForwards[cur.name]) > 0 {
					taintAllTrackedShellVars()
				} else {
					for _, lv := range funcLocalVarRefs[cur.name] {
						for _, cs := range funcCallSites[cur.name] {
							if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
								continue
							}
							fArgs, fRawArgs := resolveShellForwardedArgsWithRaw(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset)
							if cs.callee == "eval" || callCanMutateVar(cs.callee, fArgs, fRawArgs, lv) {
								taintAllTrackedShellVars()
								break
							}
						}
					}
				}
			}
			for _, fwd := range funcPositionalForwards[cur.name] {
				effIFS := resolveEffectiveIFSForSite(cur.name, cur.args, cur.rawArgs, curIFS, fwd.hasLocalIFS, fwd.localIFS, fwd.stmtIdx, fwd.localIFSStmtIdx, fwd.loopIDs, true)
				fwdNoLocal := fwd
				fwdNoLocal.hasLocalIFS = false
				fwdWords, fwdRawWords, bypassWrapper, bypassArgs, bypassRawArgs, unknownIFSSplit := resolveShellPositionalForwardWithRawIFS(fwdNoLocal, cur.args, cur.rawArgs, effIFS)
				if unknownIFSSplit {
					taintAllTrackedShellVars()
					continue
				}
				if bypassWrapper != "" && definedFuncs[bypassWrapper] {
					queue = append(queue, taintFrame{name: bypassWrapper, args: bypassArgs, rawArgs: bypassRawArgs})
					continue
				}
				if len(fwdWords) == 0 {
					continue
				}
				fwdHead := fwdWords[0]
				fwdArgs := fwdWords[1:]
				var fwdRawArgs []string
				if len(fwdRawWords) == len(fwdWords) {
					fwdRawArgs = fwdRawWords[1:]
				}
				switch {
				case fwdHead == "eval" || (fwd.isMapfileCB && !isSafeMapfileCallbackIdent(fwdHead)):
					taintAllTrackedShellVars()
				case strings.ContainsAny(fwdHead, "$`"):
					if !fwd.unquoted && !fwd.isMapfileCB && hasUnexpandedLiteralSlash(fwdHead) {
						continue
					}
					taintAllTrackedShellVars()
				default:
					mutated, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(fwdHead, fwdArgs, fwdRawArgs, strings.Join(fwdWords, " "))
					if taintAll {
						taintAllTrackedShellVars()
					}
					for _, a := range mutated {
						shellVarUnresolved[a] = true
						delete(shellVars, a)
					}
					if mapfileCB != "" {
						if !isSafeMapfileCallbackIdent(mapfileCB) {
							taintAllTrackedShellVars()
						} else {
							queue = append(queue, taintFrame{name: mapfileCB})
						}
					}
					if bypassWrapper == "" {
						queue = append(queue, taintFrame{name: fwdHead, args: fwdArgs, rawArgs: fwdRawArgs})
					}
				}
			}
			for _, cs := range funcCallSites[cur.name] {
				if cs.isLocalDeclBuiltin && !definedFuncs[cs.callee] {
					continue
				}
				if cs.callee == "eval" || strings.ContainsAny(cs.callee, "$`") {
					taintAllTrackedShellVars()
					continue
				}
				resolvedArgs, resolvedRawArgs := resolveShellForwardedArgsWithRaw(cs.args, cs.rawArgs, cur.args, cur.rawArgs, cs.shiftOffset)
				mutated, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(cs.callee, resolvedArgs, resolvedRawArgs, cs.callee+" "+strings.Join(resolvedArgs, " "))
				if taintAll {
					taintAllTrackedShellVars()
				}
				for _, a := range mutated {
					shellVarUnresolved[a] = true
					delete(shellVars, a)
				}
				if mapfileCB != "" {
					if !isSafeMapfileCallbackIdent(mapfileCB) {
						taintAllTrackedShellVars()
					} else {
						queue = append(queue, taintFrame{name: mapfileCB})
					}
				}
				queue = append(queue, taintFrame{name: cs.callee, args: resolvedArgs, rawArgs: resolvedRawArgs})
			}
		}
	}
	taintVarsFromTrapArgs := func(trapArgs []string) {
		taintVarsFromQueue([]taintFrame{{name: "trap", args: trapArgs}})
	}
	taintVarsMutatedByCall := func(fn string, args, rawArgs []string) {
		if fn == "" {
			return
		}
		if fn == "eval" {
			taintAllTrackedShellVars()
			return
		}
		if len(funcMutatedVars) == 0 && len(funcTaintsAllVars) == 0 && len(funcPositionalForwards) == 0 && len(funcHasDynamicHead) == 0 && len(funcCallSites) == 0 {
			return
		}
		taintVarsFromQueue([]taintFrame{{name: fn, args: args, rawArgs: rawArgs}})
	}
	checkTopLevelMapfileCallback := func(mapfileCB string) bool {
		if mapfileCB == "" {
			return false
		}
		resolvedCB := mapfileCB
		if strings.ContainsAny(resolvedCB, "$`") {
			if varName, ok := extractSimpleShellVarRef(resolvedCB); ok && !shellVarUnresolved[varName] {
				if val, exists := shellVars[varName]; exists && val != "" && !strings.ContainsAny(val, "$` \t\n") {
					resolvedCB = val
				} else {
					taintAllTrackedShellVars()
					return true
				}
			} else {
				taintAllTrackedShellVars()
				return true
			}
		}
		if !isSafeMapfileCallbackIdent(resolvedCB) {
			taintAllTrackedShellVars()
			return true
		}
		taintVarsMutatedByCall(resolvedCB, nil, nil)
		return callReachesExec(resolvedCB, nil, 0)
	}

	for _, activeLine := range activeLines {
		if hasMalformedShellSyntax(activeLine, cf.caseDepth > 0) {
			return false, nil
		}
		cmds := splitShellSimpleCommands(activeLine, true)
		if len(cmds) == 0 {
			continue
		}
		shortCircuited := false
		if carryOp != "" {
			cmds[0].prevOp = carryOp
			shortCircuited = carryShortCircuited
			carryOp = ""
			carryShortCircuited = false
		}
		for _, sc := range cmds {
			if !cf.nested() && (sc.prevOp == "" || sc.prevOp == ";") {
				inPushdAndChain = false
			}
			// Scan pre-strip command text (including `case $((rc = 0)) in *)`
			// and `case "${cmd:=exec}" in *)` subjects/patterns) before
			// stripShellCaseArmPrefix removes them.
			if !cf.inSubshell() {
				for _, mv := range extractShellExpansionMutatedVars(sc.cmd) {
					if cf.inFunc() {
						if caller := cf.currentFuncName(); caller != "" {
							if !slices.Contains(funcMutatedVars[caller], mv) {
								funcMutatedVars[caller] = append(funcMutatedVars[caller], mv)
							}
							if funcCapturedStatusVar[caller] == mv {
								delete(funcCapturedStatusVar, caller)
							}
							if funcLocalDeclared[caller] != nil && funcLocalDeclared[caller][mv] {
								funcLocalVarUnresolved[caller][mv] = true
								delete(funcLocalVars[caller], mv)
							}
							if mv == "IFS" {
								funcCurIFS[caller] = shellIFSState{known: false}
								funcHasIFS[caller] = true
								funcMutatesGlobalIFS[caller] = true
							}
						}
					} else {
						shellVarUnresolved[mv] = true
						delete(shellVars, mv)
						if mv == "IFS" {
							curIFS = shellIFSState{known: false}
						}
					}
				}
			}
			body, enteredCase := stripShellCaseArmPrefix(sc.cmd, cf.caseDepth > 0)
			if enteredCase {
				cf.caseDepth++
			}
			if body == "" {
				continue
			}
			negated := isNegatedShellCommand(body)
			closeP, closeB, closeKW := cf.enterCommand(body, sc.prevOp)
			if cf.syntaxError {
				return false, nil
			}
			head := shellCommandHead(body)
			if !cf.inSubshell() {
				// Credit balanced pushd/popd when pushd starts a top-level
				// statement (standalone or leading an &&-chain like
				// `pushd tools && pwd`) and popd runs as an unconditional
				// standalone statement (not chained with &&, ||, |, or &), so
				// a failing middle command in an &&-chain can never skip popd
				// before go test runs.
				isStandalonePrev := sc.prevOp == "" || sc.prevOp == ";"
				isStandalone := isStandalonePrev && (sc.nextOp == "" || sc.nextOp == ";")
				isPushdStart := isStandalonePrev && (sc.nextOp == "" || sc.nextOp == ";" || sc.nextOp == "&&")
				if cf.inFunc() {
					switch head {
					case "cd", "pushd", "popd":
						if caller := cf.currentFuncName(); caller != "" {
							dirChangeFuncs[caller] = true
						} else {
							dirChanged = true
						}
					}
				} else {
					switch head {
					case "cd":
						dirChanged = true
					case "pushd":
						canTrack := !cf.nested() && !cf.inFuncOrSubshell() &&
							!shortCircuited && !negated && isPushdStart &&
							isSafeSimplePushd(body)
						if canTrack {
							pushdDepth++
							if sc.nextOp == "&&" {
								inPushdAndChain = true
							}
						} else {
							dirChanged = true
						}
					case "popd":
						canTrack := !cf.nested() && !cf.inFuncOrSubshell() &&
							!shortCircuited && !negated && isStandalone &&
							isSafeSimplePopd(body)
						if canTrack && pushdDepth > 0 {
							pushdDepth--
						} else {
							dirChanged = true
						}
					}
				}
				if shellCommandSetsEnvVar(body, "GOFLAGS") {
					goflagsSet = true
				}
				if cf.inFunc() {
					if caller := cf.currentFuncName(); caller != "" {
						definedFuncs[caller] = true
						// Track canonical status-preserving EXIT-trap helpers
						// (`cleanup() { status=$?; ...; exit "$status"; }`):
						// capture `<var>=$?` only when it is the very first
						// top-level command in the function, and clear it if
						// any subsequent statement mutates that variable.
						funcBodyTop := cf.ifDepth == 0 && cf.loopDepth == 0 && cf.caseDepth == 0 &&
							len(cf.blockStack) == 1 && cf.blockStack[0] == 'F'
						bodyTrim := strings.TrimSpace(body)
						isPureBraceToken := bodyTrim == "{" || bodyTrim == "}" || (isShellFunctionHeader(stripLeadingShellCompoundIntroducers(shellWords(body))) && head == "" && len(parseStandaloneShellVarAssignments(body)) == 0)
						if !isPureBraceToken {
							curFuncCmdIdx := funcCmdCount[caller]
							funcCmdCount[caller]++
							if curFuncCmdIdx == 0 && funcBodyTop && sc.prevOp == "" {
								if v, ok := parseExitStatusCapture(body); ok {
									funcCapturedStatusVar[caller] = v
								}
							} else if capVar := funcCapturedStatusVar[caller]; capVar != "" {
								if _, mutated := parseStandaloneShellVarAssignments(body)[capVar]; mutated {
									delete(funcCapturedStatusVar, caller)
								}
							}
						}
						// Non-`local` variable assignments or mutating builtins
						// (`read`, `for`, `select`, `printf -v`, `mapfile`,
						// `readarray`, `getopts`, `unset`, `declare`, `let`,
						// `(( ... ))`, `+=`) inside a function mutate outer
						// shell globals when called. Also track `local` command
						// variables (e.g. `local cmd=go; "$cmd" version`) within
						// the function while invalidating them on any mutation
						// or conditional assignment.
						ensureFuncLocalMaps := func() {
							if funcLocalVars[caller] == nil {
								funcLocalVars[caller] = map[string]string{}
							}
							if funcLocalVarUnresolved[caller] == nil {
								funcLocalVarUnresolved[caller] = map[string]bool{}
							}
							if funcLocalDeclared[caller] == nil {
								funcLocalDeclared[caller] = map[string]bool{}
							}
						}
						plainFuncAssigns := parseStandaloneShellVarAssignments(body)
						mutToks := shellCommandTokens(body)
						var mutArgs, mutRawArgs []string
						if len(mutToks) > 1 {
							if stripped, strippedRaw, ok := stripShellRedirectionTokensWithRaw(mutToks[1:]); ok {
								mutArgs = stripped
								mutRawArgs = strippedRaw
							}
						}
						mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(head, mutArgs, mutRawArgs, body)
						inPipeline := sc.prevOp == "|" || sc.nextOp == "|" || sc.prevOp == "|&" || sc.nextOp == "|&"
						bypassWrapper := shellCommandFunctionBypassWrapper(body)
						bypassesFuncs := bypassWrapper != "" && !definedFuncs[bypassWrapper]
						isShadowedDecl := !bypassesFuncs && definedFuncs[head]
						isQueryDecl := (head == "local" || head == "declare" || head == "typeset") && shellDeclArgsIsQueryModeFor(head, mutArgs)
						isGlobalDeclare := (head == "declare" || head == "typeset") && shellArgsHasFlag(mutArgs, 'g')
						isLocalDeclare := (head == "declare" || head == "typeset") && !isGlobalDeclare
						isEffectiveLocalDecl := (head == "local" || isLocalDeclare) && !isQueryDecl && !inPipeline && !isShadowedDecl
						var bareDeclaredVars []string
						if isEffectiveLocalDecl {
							bareDeclaredVars = shellDeclaredVarNames(mutArgs)
						}
						if !isEffectiveLocalDecl {
							for k := range plainFuncAssigns {
								if k == "IFS" && funcUncondLocalIFS[caller] && !isGlobalDeclare {
									continue
								}
								if !slices.Contains(funcMutatedVars[caller], k) {
									funcMutatedVars[caller] = append(funcMutatedVars[caller], k)
								}
							}
						}
						if isEffectiveLocalDecl {
							ensureFuncLocalMaps()
							localHasTransformFlag := false
							for _, a := range mutArgs {
								if a == "--" {
									break
								}
								if !strings.HasPrefix(a, "-") || a == "-" {
									break
								}
								if strings.ContainsAny(a[1:], "aAilucn") {
									localHasTransformFlag = true
								}
							}
							for k, v := range plainFuncAssigns {
								funcLocalDeclared[caller][k] = true
								if k == "IFS" && funcBodyTop && sc.prevOp != "&&" && sc.prevOp != "||" {
									funcUncondLocalIFS[caller] = true
								}
								isExternalPath := hasUnexpandedLiteralSlash(v) && !strings.ContainsAny(v, " \t\n")
								if localHasTransformFlag || !funcBodyTop || sc.prevOp == "&&" || sc.prevOp == "||" || strings.ContainsAny(v, " \t\n") || (strings.ContainsAny(v, "$`") && !isExternalPath) {
									funcLocalVarUnresolved[caller][k] = true
									delete(funcLocalVars[caller], k)
								} else {
									delete(funcLocalVarUnresolved[caller], k)
									funcLocalVars[caller][k] = v
								}
							}
							allLocalDeclVars := slices.Clone(mutVars)
							for _, d := range bareDeclaredVars {
								if !slices.Contains(allLocalDeclVars, d) {
									allLocalDeclVars = append(allLocalDeclVars, d)
								}
							}
							for _, a := range allLocalDeclVars {
								funcLocalDeclared[caller][a] = true
								if a == "IFS" && funcBodyTop && sc.prevOp != "&&" && sc.prevOp != "||" {
									funcUncondLocalIFS[caller] = true
								}
								if _, assigned := plainFuncAssigns[a]; assigned {
									continue
								}
								funcLocalVarUnresolved[caller][a] = true
								delete(funcLocalVars[caller], a)
							}
						} else if funcLocalDeclared[caller] != nil {
							for k, v := range plainFuncAssigns {
								if !funcLocalDeclared[caller][k] {
									continue
								}
								curVal, hasKnownLocal := funcLocalVars[caller][k]
								if inPipeline && hasKnownLocal && !funcLocalVarUnresolved[caller][k] && v == curVal && !strings.ContainsAny(v, "$`") {
									continue
								}
								isExternalPath := hasUnexpandedLiteralSlash(v) && !strings.ContainsAny(v, " \t\n")
								if !funcBodyTop || inPipeline || sc.prevOp == "&&" || sc.prevOp == "||" || strings.ContainsAny(v, " \t\n") || (strings.ContainsAny(v, "$`") && !isExternalPath) {
									funcLocalVarUnresolved[caller][k] = true
									delete(funcLocalVars[caller], k)
								} else {
									delete(funcLocalVarUnresolved[caller], k)
									funcLocalVars[caller][k] = v
								}
							}
							if taintAll || head == "eval" {
								for k := range funcLocalVars[caller] {
									funcLocalVarUnresolved[caller][k] = true
								}
								clear(funcLocalVars[caller])
							}
							for _, a := range mutVars {
								if !funcLocalDeclared[caller][a] {
									continue
								}
								if _, assigned := plainFuncAssigns[a]; assigned {
									continue
								}
								funcLocalVarUnresolved[caller][a] = true
								delete(funcLocalVars[caller], a)
							}
						}
						if capVar := funcCapturedStatusVar[caller]; capVar != "" && funcCmdCount[caller] > 1 {
							if taintAll || slices.Contains(mutVars, capVar) || head == "eval" {
								delete(funcCapturedStatusVar, caller)
							}
						}
						if taintAll {
							funcTaintsAllVars[caller] = true
						}
						ifsIsLocal := isEffectiveLocalDecl || funcUncondLocalIFS[caller]
						if isGlobalDeclare {
							ifsIsLocal = false
						}
						bareDeclaredIFS := isEffectiveLocalDecl && slices.Contains(bareDeclaredVars, "IFS")
						if ifsState, assignedIFS := extractStandaloneShellIFSAssign(body); assignedIFS {
							if inPipeline {
								// Pipeline stages run in child subshells (unless lastpipe), so
								// preserve an identical known parent-function IFS and otherwise
								// degrade to unknown.
								sameKnownLocalIFS := funcCurIFS[caller].known && ifsState.known && funcCurIFS[caller].val == ifsState.val
								if funcHasIFS[caller] && !sameKnownLocalIFS {
									funcCurIFS[caller] = shellIFSState{known: false}
									funcLocalIFSStmtIdx[caller] = funcCmdCount[caller]
								}
							} else {
								if !funcBodyTop || sc.prevOp == "&&" || sc.prevOp == "||" {
									ifsState = shellIFSState{known: false}
								}
								funcCurIFS[caller] = ifsState
								funcHasIFS[caller] = true
								funcLocalIFSStmtIdx[caller] = funcCmdCount[caller]
							}
							inPipelineLocalDecl := inPipeline && (head == "local" || isLocalDeclare) && !isQueryDecl && !isShadowedDecl
							if !ifsIsLocal && !inPipelineLocalDecl {
								funcMutatesGlobalIFS[caller] = true
							}
						} else if head == "unset" && slices.Contains(mutVars, "IFS") {
							if !inPipeline {
								if funcBodyTop && sc.prevOp != "&&" && sc.prevOp != "||" {
									funcCurIFS[caller] = defaultShellIFS
								} else {
									funcCurIFS[caller] = shellIFSState{known: false}
								}
								funcHasIFS[caller] = true
								funcLocalIFSStmtIdx[caller] = funcCmdCount[caller]
							}
							if !ifsIsLocal {
								funcMutatesGlobalIFS[caller] = true
							}
						} else if taintAll || slices.Contains(mutVars, "IFS") || bareDeclaredIFS || head == "eval" {
							if !inPipeline || taintAll || head == "eval" {
								funcCurIFS[caller] = shellIFSState{known: false}
								funcHasIFS[caller] = true
								funcLocalIFSStmtIdx[caller] = funcCmdCount[caller]
							}
							if !ifsIsLocal || taintAll || head == "eval" {
								funcMutatesGlobalIFS[caller] = true
							}
						}
						if !isEffectiveLocalDecl {
							for _, a := range mutVars {
								if a == "IFS" && funcUncondLocalIFS[caller] && !isGlobalDeclare {
									continue
								}
								if !slices.Contains(funcMutatedVars[caller], a) {
									funcMutatedVars[caller] = append(funcMutatedVars[caller], a)
								}
							}
						}
						if mapfileCB != "" {
							switch {
							case isShellPositionalParamForward(mapfileCB):
								fwd := shellPositionalForward{
									head:            mapfileCB,
									shiftOffset:     funcShiftCount[caller],
									isMapfileCB:     true,
									hasLocalIFS:     funcHasIFS[caller],
									localIFS:        funcCurIFS[caller],
									stmtIdx:         funcCmdCount[caller],
									localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
									loopIDs:         cf.activeLoops(),
								}
								dup := false
								for _, existing := range funcPositionalForwards[caller] {
									if existing.head == fwd.head && existing.shiftOffset == fwd.shiftOffset && existing.isMapfileCB == fwd.isMapfileCB && existing.stmtIdx == fwd.stmtIdx && len(existing.args) == 0 {
										dup = true
										break
									}
								}
								if !dup {
									funcPositionalForwards[caller] = append(funcPositionalForwards[caller], fwd)
								}
							case !isSafeMapfileCallbackIdent(mapfileCB):
								execFuncs[caller] = true
								funcTaintsAllVars[caller] = true
							default:
								funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
									callee:          mapfileCB,
									shiftOffset:     funcShiftCount[caller],
									hasLocalIFS:     funcHasIFS[caller],
									localIFS:        funcCurIFS[caller],
									stmtIdx:         funcCmdCount[caller],
									localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
									loopIDs:         cf.activeLoops(),
								})
							}
						}
					}
				} else {
					inTopPipeline := sc.prevOp == "|" || sc.nextOp == "|" || sc.prevOp == "|&" || sc.nextOp == "|&"
					plainAssigns := parseStandaloneShellVarAssignments(body)
					for k, v := range plainAssigns {
						curVal, hasKnownGlobal := shellVars[k]
						if inTopPipeline && !cf.nested() && hasKnownGlobal && !shellVarUnresolved[k] && v == curVal && !strings.ContainsAny(v, "$`") {
							continue
						}
						isExternalPath := hasUnexpandedLiteralSlash(v) && !strings.ContainsAny(v, " \t\n")
						if cf.nested() || inTopPipeline || sc.prevOp == "&&" || sc.prevOp == "||" || (strings.ContainsAny(v, "$`") && !isExternalPath) {
							shellVarUnresolved[k] = true
							delete(shellVars, k)
						} else {
							delete(shellVarUnresolved, k)
							shellVars[k] = v
						}
					}
					mutToks := shellCommandTokens(body)
					var mutArgs, mutRawArgs []string
					if len(mutToks) > 1 {
						if stripped, strippedRaw, ok := stripShellRedirectionTokensWithRaw(mutToks[1:]); ok {
							mutArgs = stripped
							mutRawArgs = strippedRaw
						}
					}
					mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(head, mutArgs, mutRawArgs, body)
					if taintAll {
						taintAllTrackedShellVars()
					}
					for _, a := range mutVars {
						if _, assignedPlain := plainAssigns[a]; assignedPlain {
							continue
						}
						shellVarUnresolved[a] = true
						delete(shellVars, a)
					}
					if checkTopLevelMapfileCallback(mapfileCB) {
						return false, nil
					}
					if ifsState, assignedIFS := extractStandaloneShellIFSAssign(body); assignedIFS {
						switch {
						case inTopPipeline && !cf.nested() && curIFS.known && ifsState.known && curIFS.val == ifsState.val:
						case cf.nested() || inTopPipeline || sc.prevOp == "&&" || sc.prevOp == "||":
							curIFS = shellIFSState{known: false}
						default:
							curIFS = ifsState
						}
					} else if head == "unset" && slices.Contains(mutVars, "IFS") {
						switch {
						case inTopPipeline && !cf.nested() && curIFS.known && curIFS.val == defaultShellIFS.val:
						case !cf.nested() && !inTopPipeline && sc.prevOp != "&&" && sc.prevOp != "||":
							curIFS = defaultShellIFS
						default:
							curIFS = shellIFSState{known: false}
						}
					} else if taintAll || slices.Contains(mutVars, "IFS") {
						curIFS = shellIFSState{known: false}
					}
				}
				// Brace-bodied functions and plain `{ ...; }` groups run in
				// the current shell, so an exit that can succeed (exit 0, bare
				// exit, exit "$rc", exit 256), an unconditional exit 1 at top
				// level (including inside a plain unguarded `{ ...; }` brace
				// group), or a non-`||` exit chained after a tracked `pushd ... &&`
				// (where pushd succeeds and `&& exit 1` / `&& if ...; then exit 1; fi`
				// terminates before `popd`/`go test`) must fail closed; guarded
				// non-zero constant fail-fast exits (1..255 after `||` including
				// `pushd tools && test -d ... || exit 1`, after `&&` outside a
				// pushd chain, inside if/loop/case or a guarded brace group
				// outside a pushd chain, inside an `|| { ... }` error handler,
				// or inside a helper function) are allowed.
				orGuarded := sc.prevOp == "||" || cf.inOrGuardedBrace()
				guardedExit := (!inPushdAndChain && (cf.inConditionalOrFunc() || sc.prevOp == "||" || sc.prevOp == "&&")) ||
					(inPushdAndChain && orGuarded)
				if head == "exit" && (!guardedExit || !isExplicitNonZeroExit(body)) {
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller != "" && funcCapturedStatusVar[caller] != "" && isExitWithCapturedVar(body, funcCapturedStatusVar[caller]) {
							exitStatusFuncs[caller] = true
							exitStatusFuncVar[caller] = funcCapturedStatusVar[caller]
						} else {
							return false, nil
						}
					} else {
						return false, nil
					}
				}
				// `exec <cmd>` replaces the current shell process and never
				// returns to subsequent commands (such as `popd` or `go test`).
				// Inside a function definition, record the function name so an
				// uncalled helper like `helper() { exec true; }` does not abort
				// top-level execution, while calling that helper (directly or
				// transitively) outside a subshell still fails closed.
				// Redirection-only `exec` (e.g. `exec 3>&1`, `exec > >(tee ci.log) 2>&1`)
				// does not replace the shell and is allowed.
				switch {
				case head == "exec" && isShellExecCommandReplace(body):
					if cf.inFunc() {
						fn := cf.currentFuncName()
						if fn == "" {
							return false, nil
						}
						execFuncs[fn] = true
					} else {
						return false, nil
					}
				case head == "source" || head == ".":
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller == "" {
							return false, nil
						}
						execFuncs[caller] = true
					} else {
						taintAllTrackedShellVars()
						return false, nil
					}
				case head == "eval":
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller == "" {
							return false, nil
						}
						evalArgs, ok := stripShellEvalTokens(shellCommandTokens(body))
						if !ok {
							execFuncs[caller] = true
						} else if len(evalArgs) > 0 {
							funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
								callee:          "eval",
								args:            evalArgs,
								shiftOffset:     funcShiftCount[caller],
								stmtIdx:         funcCmdCount[caller],
								localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
								loopIDs:         cf.activeLoops(),
							})
						}
					} else {
						taintAllTrackedShellVars()
						curIFS = shellIFSState{known: false}
						if evalCommandCanAbort(body, nil, 0, 0) {
							return false, nil
						}
					}
				case head == "trap":
					trapToks := shellCommandTokens(body)
					trapArgs, trapRawArgs, argsOK := stripShellRedirectionTokensWithRaw(trapToks[1:])
					if cf.inFunc() {
						caller := cf.currentFuncName()
						if caller == "" {
							return false, nil
						}
						if !argsOK {
							execFuncs[caller] = true
						} else if len(trapArgs) > 0 {
							funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
								callee:          "trap",
								args:            trapArgs,
								rawArgs:         trapRawArgs,
								shiftOffset:     funcShiftCount[caller],
								stmtIdx:         funcCmdCount[caller],
								localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
								loopIDs:         cf.activeLoops(),
							})
						}
					} else {
						if !argsOK || trapArgsCanAbort(trapArgs, trapRawArgs, nil, 0, 0) {
							return false, nil
						}
						recordInstalledTrap(trapArgs, trapRawArgs)
						taintVarsFromTrapArgs(trapArgs)
					}
				case head == "shift" && cf.inFunc():
					if caller := cf.currentFuncName(); caller != "" {
						isUncondInFunc := cf.ifDepth == 0 && cf.loopDepth == 0 && cf.caseDepth == 0 &&
							len(cf.blockStack) == 1 && cf.blockStack[0] == 'F' &&
							(sc.prevOp == "" || sc.prevOp == ";") && (sc.nextOp == "" || sc.nextOp == ";")
						if n, ok := parseConstantShellShift(body); isUncondInFunc && ok {
							funcShiftCount[caller] += n
						} else {
							funcHasDynamicHead[caller] = true
						}
					}
				case head == "set" && cf.inFunc():
					if caller := cf.currentFuncName(); caller != "" && shellSetMutatesPositionalParams(body) {
						funcHasDynamicHead[caller] = true
					}
				case head != "":
					isArithHead := strings.HasPrefix(head, "((") || strings.HasPrefix(strings.TrimSpace(body), "((")
					if isArithHead {
						break
					}
					cmdToks := shellCommandTokens(body)
					cmdArgs, cmdRawArgs, argsOK := stripShellRedirectionTokensWithRaw(cmdToks[1:])
					if cf.inFunc() {
						if caller := cf.currentFuncName(); caller != "" {
							switch {
							case head == "local" || ((head == "declare" || head == "typeset") && !shellArgsHasFlag(cmdArgs, 'g')):
								// Already tracked in funcLocalVars / funcCurIFS above when
								// invoking the builtin; record a guarded call site for the
								// leading function-bypassing wrapper (`builtin`/`command`)
								// when present, or for `head` itself otherwise, so a user
								// function shadowing it (defined before or after caller)
								// is followed while `command typeset` / `builtin local`
								// bypasses a shadowed `typeset`/`local` function.
								if !argsOK {
									cmdArgs = nil
									cmdRawArgs = nil
								}
								csHasIFS := funcHasIFS[caller]
								csLocalIFS := funcCurIFS[caller]
								csLocalIFSStmtIdx := funcLocalIFSStmtIdx[caller]
								if inlineIFS, hasInline := extractInlineLeadingShellIFS(body); hasInline {
									csHasIFS = true
									csLocalIFS = inlineIFS
									csLocalIFSStmtIdx = funcCmdCount[caller]
								}
								calleeName := head
								csArgs := cmdArgs
								csRawArgs := cmdRawArgs
								if bw, bwArgs, bwRawArgs, bwOK := shellCommandBypassWrapperCall(body); bw != "" {
									calleeName = bw
									if bwOK {
										csArgs = bwArgs
										csRawArgs = bwRawArgs
									} else {
										csArgs = nil
										csRawArgs = nil
									}
								}
								funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
									callee:             calleeName,
									args:               csArgs,
									rawArgs:            csRawArgs,
									shiftOffset:        funcShiftCount[caller],
									hasLocalIFS:        csHasIFS,
									localIFS:           csLocalIFS,
									stmtIdx:            funcCmdCount[caller],
									localIFSStmtIdx:    csLocalIFSStmtIdx,
									loopIDs:            cf.activeLoops(),
									isLocalDeclBuiltin: true,
								})
							case isShellPositionalParamForward(head):
								if !argsOK {
									funcHasDynamicHead[caller] = true
									break
								}
								fwdHasLocalIFS := funcHasIFS[caller]
								fwdLocalIFS := funcCurIFS[caller]
								fwdLocalIFSStmtIdx := funcLocalIFSStmtIdx[caller]
								if inlineIFS, hasInline := extractInlineLeadingShellIFS(body); hasInline {
									fwdHasLocalIFS = true
									fwdLocalIFS = inlineIFS
									fwdLocalIFSStmtIdx = funcCmdCount[caller]
								}
								fwdBypass, fwdBypassArgs, fwdBypassRawArgs, fwdBypassOK := shellCommandBypassWrapperCall(body)
								var fwdBypassPrefix, fwdBypassPrefixRaw []string
								if fwdBypass != "" && fwdBypassOK && len(fwdBypassArgs) > 1+len(cmdArgs) {
									prefixLen := len(fwdBypassArgs) - (1 + len(cmdArgs))
									fwdBypassPrefix = slices.Clone(fwdBypassArgs[:prefixLen])
									if len(fwdBypassRawArgs) == len(fwdBypassArgs) {
										fwdBypassPrefixRaw = slices.Clone(fwdBypassRawArgs[:prefixLen])
									}
								}
								fwd := shellPositionalForward{
									head:                 head,
									args:                 slices.Clone(cmdArgs),
									rawArgs:              slices.Clone(cmdRawArgs),
									shiftOffset:          funcShiftCount[caller],
									unquoted:             len(cmdToks) > 0 && shellRawTokenHasUnquotedPositional(cmdToks[0].raw),
									hasLocalIFS:          fwdHasLocalIFS,
									localIFS:             fwdLocalIFS,
									stmtIdx:              funcCmdCount[caller],
									localIFSStmtIdx:      fwdLocalIFSStmtIdx,
									loopIDs:              cf.activeLoops(),
									bypassWrapper:        fwdBypass,
									bypassPrefixWords:    fwdBypassPrefix,
									bypassPrefixRawWords: fwdBypassPrefixRaw,
								}
								dup := false
								for _, existing := range funcPositionalForwards[caller] {
									if existing.head == fwd.head && existing.shiftOffset == fwd.shiftOffset && existing.unquoted == fwd.unquoted && existing.hasLocalIFS == fwd.hasLocalIFS && existing.localIFS == fwd.localIFS && existing.stmtIdx == fwd.stmtIdx && slices.Equal(existing.args, fwd.args) && slices.Equal(existing.rawArgs, fwd.rawArgs) {
										dup = true
										break
									}
								}
								if !dup {
									funcPositionalForwards[caller] = append(funcPositionalForwards[caller], fwd)
								}
							case strings.ContainsAny(head, "$`"):
								// Explicit external-path tool calls inside helper
								// functions (e.g. `"$GOROOT/bin/go" version`,
								// `"$RUNNER_TEMP/helm" lint`) invoke execve(2)
								// directly and cannot dispatch to a shell
								// builtin or function.
								if hasUnexpandedLiteralSlash(head) {
									break
								}
								// Resolve clean `local` command variables (e.g.
								// `local cmd=go; "$cmd" version` or
								// `local cmd="$GOROOT/bin/go"; "$cmd" version`)
								// while failing closed on tainted/dynamic values
								// or dangerous builtins (`local cmd=exec`).
								if varName, ok := extractSimpleShellVarRef(head); ok && funcLocalDeclared[caller][varName] && !funcLocalVarUnresolved[caller][varName] {
									val, exists := funcLocalVars[caller][varName]
									if exists {
										if !slices.Contains(funcLocalVarRefs[caller], varName) {
											funcLocalVarRefs[caller] = append(funcLocalVarRefs[caller], varName)
										}
										if hasUnexpandedLiteralSlash(val) && !strings.ContainsAny(val, " \t\n") {
											if !strings.ContainsAny(val, "$`") || (len(cmdToks) > 0 && cmdToks[0].quoted) {
												break
											}
											funcHasDynamicHead[caller] = true
											break
										}
										if val != "" && !strings.ContainsAny(val, "$` \t\n") {
											// Unwrap Bash command wrappers (`builtin`, `command`, `time`)
											// so `local cmd=builtin; "$cmd" exit 0` and
											// `local cmd=command; "$cmd" exec true` resolve the wrapped command.
											allEff := append([]string{val}, cmdArgs...)
											unwrappedEff := stripShellCommandWrappers(allEff)
											if len(unwrappedEff) == 0 {
												break
											}
											effDrop := len(allEff) - len(unwrappedEff)
											effHead := unwrappedEff[0]
											effArgs := unwrappedEff[1:]
											var effRawArgs []string
											if effDrop <= len(cmdRawArgs) {
												effRawArgs = cmdRawArgs[effDrop:]
											}
											if strings.ContainsAny(effHead, "$`") {
												if hasUnexpandedLiteralSlash(effHead) {
													break
												}
												funcHasDynamicHead[caller] = true
												break
											}
											if strings.HasPrefix(effHead, "GOFLAGS=") {
												goflagsSet = true
												execFuncs[caller] = true
												break
											}
											resMutVars, resTaintAll, resMapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(effHead, effArgs, effRawArgs, body)
											if resTaintAll {
												funcTaintsAllVars[caller] = true
											}
											if effHead != "local" {
												for _, a := range resMutVars {
													if !slices.Contains(funcMutatedVars[caller], a) {
														funcMutatedVars[caller] = append(funcMutatedVars[caller], a)
													}
												}
											}
											if capVar := funcCapturedStatusVar[caller]; capVar != "" && funcCmdCount[caller] > 1 {
												if resTaintAll || slices.Contains(resMutVars, capVar) || effHead == "eval" {
													delete(funcCapturedStatusVar, caller)
												}
											}
											if resMapfileCB != "" {
												if !isSafeMapfileCallbackIdent(resMapfileCB) {
													execFuncs[caller] = true
													funcTaintsAllVars[caller] = true
												} else {
													funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
														callee:          resMapfileCB,
														shiftOffset:     funcShiftCount[caller],
														hasLocalIFS:     funcHasIFS[caller],
														localIFS:        funcCurIFS[caller],
														stmtIdx:         funcCmdCount[caller],
														localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
														loopIDs:         cf.activeLoops(),
													})
												}
											}
											switch effHead {
											case "cd", "pushd", "popd":
												dirChangeFuncs[caller] = true
											case "return", "source", ".":
												execFuncs[caller] = true
											case "exec":
												if len(effArgs) > 0 {
													execFuncs[caller] = true
												}
											case "exit":
												if len(effArgs) != 1 {
													execFuncs[caller] = true
													break
												}
												n, err := strconv.Atoi(effArgs[0])
												if err != nil || n < 1 || n > 255 {
													if funcCapturedStatusVar[caller] != "" && (effArgs[0] == "$"+funcCapturedStatusVar[caller] || effArgs[0] == "${"+funcCapturedStatusVar[caller]+"}") {
														exitStatusFuncs[caller] = true
														exitStatusFuncVar[caller] = funcCapturedStatusVar[caller]
													} else {
														execFuncs[caller] = true
													}
												}
											case "eval":
												if !argsOK {
													execFuncs[caller] = true
												} else if len(effArgs) > 0 {
													evalFwd := effArgs
													if evalFwd[0] == "--" {
														evalFwd = evalFwd[1:]
													}
													funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
														callee:          "eval",
														args:            evalFwd,
														shiftOffset:     funcShiftCount[caller],
														stmtIdx:         funcCmdCount[caller],
														localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
														loopIDs:         cf.activeLoops(),
													})
												}
											case "trap":
												if !argsOK {
													execFuncs[caller] = true
												} else if len(effArgs) > 0 {
													funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
														callee:          "trap",
														args:            effArgs,
														rawArgs:         effRawArgs,
														shiftOffset:     funcShiftCount[caller],
														stmtIdx:         funcCmdCount[caller],
														localIFSStmtIdx: funcLocalIFSStmtIdx[caller],
														loopIDs:         cf.activeLoops(),
													})
												}
											case "export", "declare", "typeset", "local":
												for _, a := range effArgs {
													if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
														goflagsSet = true
														execFuncs[caller] = true
													}
												}
												calleeName := effHead
												csArgs := effArgs
												csRawArgs := effRawArgs
												if bw, bwArgs, bwRawArgs, bwOK := shellCommandBypassWrapperCall(body); bw != "" {
													calleeName = bw
													if bwOK {
														csArgs = bwArgs
														csRawArgs = bwRawArgs
													} else {
														csArgs = nil
														csRawArgs = nil
													}
												} else {
													allEffRaw := append([]string{""}, cmdRawArgs...)
													if bw, bwArgs, bwRawArgs := shellWordsBypassWrapperCall(allEff, allEffRaw); bw != "" {
														calleeName = bw
														csArgs = bwArgs
														csRawArgs = bwRawArgs
													}
												}
												funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
													callee:             calleeName,
													args:               csArgs,
													rawArgs:            csRawArgs,
													shiftOffset:        funcShiftCount[caller],
													hasLocalIFS:        funcHasIFS[caller],
													localIFS:           funcCurIFS[caller],
													stmtIdx:            funcCmdCount[caller],
													localIFSStmtIdx:    funcLocalIFSStmtIdx[caller],
													loopIDs:            cf.activeLoops(),
													isLocalDeclBuiltin: true,
												})
											default:
												if !argsOK {
													effArgs = nil
													effRawArgs = nil
												}
												csHasIFS := funcHasIFS[caller]
												csLocalIFS := funcCurIFS[caller]
												csLocalIFSStmtIdx := funcLocalIFSStmtIdx[caller]
												if inlineIFS, hasInline := extractInlineLeadingShellIFS(body); hasInline {
													csHasIFS = true
													csLocalIFS = inlineIFS
													csLocalIFSStmtIdx = funcCmdCount[caller]
												}
												calleeName := effHead
												csArgs := effArgs
												csRawArgs := effRawArgs
												isBypassed := false
												if bw, bwArgs, bwRawArgs, bwOK := shellCommandBypassWrapperCall(body); bw != "" {
													calleeName = bw
													isBypassed = true
													if bwOK {
														csArgs = bwArgs
														csRawArgs = bwRawArgs
													} else {
														csArgs = nil
														csRawArgs = nil
													}
												} else {
													allEffRaw := append([]string{""}, cmdRawArgs...)
													if bw, bwArgs, bwRawArgs := shellWordsBypassWrapperCall(allEff, allEffRaw); bw != "" {
														calleeName = bw
														isBypassed = true
														csArgs = bwArgs
														csRawArgs = bwRawArgs
													}
												}
												funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
													callee:             calleeName,
													args:               csArgs,
													rawArgs:            csRawArgs,
													shiftOffset:        funcShiftCount[caller],
													hasLocalIFS:        csHasIFS,
													localIFS:           csLocalIFS,
													stmtIdx:            funcCmdCount[caller],
													localIFSStmtIdx:    csLocalIFSStmtIdx,
													loopIDs:            cf.activeLoops(),
													isLocalDeclBuiltin: isBypassed,
												})
											}
											break
										}
									}
								}
								funcHasDynamicHead[caller] = true
							default:
								if !argsOK {
									cmdArgs = nil
									cmdRawArgs = nil
								}
								csHasIFS := funcHasIFS[caller]
								csLocalIFS := funcCurIFS[caller]
								csLocalIFSStmtIdx := funcLocalIFSStmtIdx[caller]
								if inlineIFS, hasInline := extractInlineLeadingShellIFS(body); hasInline {
									csHasIFS = true
									csLocalIFS = inlineIFS
									csLocalIFSStmtIdx = funcCmdCount[caller]
								}
								calleeName := head
								csArgs := cmdArgs
								csRawArgs := cmdRawArgs
								isBypassed := false
								if bw, bwArgs, bwRawArgs, bwOK := shellCommandBypassWrapperCall(body); bw != "" {
									calleeName = bw
									isBypassed = true
									if bwOK {
										csArgs = bwArgs
										csRawArgs = bwRawArgs
									} else {
										csArgs = nil
										csRawArgs = nil
									}
								}
								funcCallSites[caller] = append(funcCallSites[caller], shellFuncCallSite{
									callee:             calleeName,
									args:               csArgs,
									rawArgs:            csRawArgs,
									shiftOffset:        funcShiftCount[caller],
									hasLocalIFS:        csHasIFS,
									localIFS:           csLocalIFS,
									stmtIdx:            funcCmdCount[caller],
									localIFSStmtIdx:    csLocalIFSStmtIdx,
									loopIDs:            cf.activeLoops(),
									isLocalDeclBuiltin: isBypassed,
								})
							}
						}
					} else {
						resolvedHead := head
						isExternalExecPath := false
						if strings.ContainsAny(head, "$`") {
							isDangerousCmdHead := func(cand string) bool {
								unwrapped := stripShellCommandWrappers(append([]string{cand}, cmdArgs...))
								if len(unwrapped) == 0 {
									return false
								}
								effCand := unwrapped[0]
								effArgs := unwrapped[1:]
								if strings.ContainsAny(effCand, "$`") && !hasUnexpandedLiteralSlash(effCand) {
									return true
								}
								if strings.HasPrefix(effCand, "GOFLAGS=") {
									return true
								}
								switch effCand {
								case "cd", "pushd", "popd", "return", "eval", "trap", "source", ".":
									return true
								case "exec":
									return len(effArgs) > 0
								case "exit":
									if !guardedExit || len(effArgs) != 1 {
										return true
									}
									n, err := strconv.Atoi(effArgs[0])
									return err != nil || n < 1 || n > 255
								case "export", "declare", "typeset", "local":
									for _, a := range effArgs {
										if strings.HasPrefix(a, "-") && strings.ContainsRune(a[1:], 'n') {
											return true
										}
										if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
											return true
										}
									}
									return false
								}
								return callReachesExec(effCand, effArgs, 0)
							}
							hasDeferredExec := len(execFuncs) > 0 || len(dirChangeFuncs) > 0 || len(funcHasDynamicHead) > 0
							if !hasDeferredExec {
								for fn := range funcPositionalForwards {
									if callReachesExec(fn, cmdArgs, 0) {
										hasDeferredExec = true
										break
									}
								}
							}
							if !hasDeferredExec {
								for fn := range funcCallSites {
									if callReachesExec(fn, cmdArgs, 0) {
										hasDeferredExec = true
										break
									}
								}
							}
							refsTaintedVar := false
							for _, vn := range shellWordReferencedVarNames(head) {
								if shellVarUnresolved[vn] {
									refsTaintedVar = true
									break
								}
							}
							switch {
							case hasUnexpandedLiteralSlash(head):
								// Per Bash §3.7.2, a command word with an
								// unexpanded literal `/` outside `${...}` / `$(...)`
								// invokes execve(2) directly and cannot call a
								// shell builtin or function (e.g. `"$RUNNER_TEMP/helm"`).
								isExternalExecPath = true
							case refsTaintedVar:
								// A command word referencing a variable mutated
								// by `read`/`for`/`select`/`printf -v`/`mapfile`/
								// `unset`/`eval`/etc. must fail closed rather
								// than being treated as an external path.
								return false, nil
							default:
								if substVal, substExt, substOK := evalSimpleShellParamSubst(head, shellVars, shellVarUnresolved); substOK {
									if substExt {
										isExternalExecPath = true
									} else {
										resolvedHead = substVal
									}
								} else if varName, ok := extractSimpleShellVarRef(head); ok && !shellVarUnresolved[varName] {
									val, exists := shellVars[varName]
									switch {
									case exists && hasUnexpandedLiteralSlash(val) && !strings.ContainsAny(val, " \t\n"):
										isExternalExecPath = true
									case exists && val != "" && !strings.ContainsAny(val, "$` \t"):
										resolvedHead = val
									case hasDeferredExec:
										return false, nil
									default:
										isExternalExecPath = true
									}
								} else if hasDeferredExec {
									return false, nil
								} else {
									for _, fb := range extractShellParamFallbackWords(head) {
										if isDangerousCmdHead(fb) {
											return false, nil
										}
									}
									// No dangerous deferred functions, tainted
									// command variables, or dangerous fallback
									// builtins exist; treat an opaque external
									// command word (such as `"${GO:-go}" version`
									// or `"${TOOL/a/b}"`) as external rather than
									// failing the whole active scan closed.
									isExternalExecPath = true
								}
							}
						}
						if !isExternalExecPath {
							effHead := resolvedHead
							effArgs := cmdArgs
							effRawArgs := cmdRawArgs
							effBypass, effBypassArgs, effBypassRawArgs, effBypassOK := shellCommandBypassWrapperCall(body)
							if resolvedHead != head {
								allEff := append([]string{resolvedHead}, cmdArgs...)
								if effBypass == "" {
									allEffRaw := append([]string{""}, cmdRawArgs...)
									effBypass, effBypassArgs, effBypassRawArgs = shellWordsBypassWrapperCall(allEff, allEffRaw)
									effBypassOK = argsOK
								}
								unwrappedEff := stripShellCommandWrappers(allEff)
								if len(unwrappedEff) == 0 {
									effHead = ""
									effArgs = nil
									effRawArgs = nil
								} else {
									effDrop := len(allEff) - len(unwrappedEff)
									effHead = unwrappedEff[0]
									effArgs = unwrappedEff[1:]
									if effDrop > 0 {
										if effDrop <= len(cmdRawArgs) {
											effRawArgs = cmdRawArgs[effDrop:]
										} else {
											effRawArgs = nil
										}
									}
								}
								if strings.ContainsAny(effHead, "$`") {
									if !hasUnexpandedLiteralSlash(effHead) {
										return false, nil
									}
									effHead = ""
								}
								if effHead != "" {
									if strings.HasPrefix(effHead, "GOFLAGS=") {
										goflagsSet = true
									}
									mutVars, taintAll, mapfileCB := shellMutatedVarNamesFromHeadArgsWithRaw(effHead, effArgs, effRawArgs, body)
									if taintAll {
										taintAllTrackedShellVars()
									}
									for _, a := range mutVars {
										shellVarUnresolved[a] = true
										delete(shellVars, a)
									}
									if checkTopLevelMapfileCallback(mapfileCB) {
										return false, nil
									}
									switch effHead {
									case "cd", "pushd", "popd", "return", "source", ".":
										return false, nil
									case "export", "declare", "typeset", "local":
										for _, a := range effArgs {
											if !strings.HasPrefix(a, "-") && strings.HasPrefix(a, "GOFLAGS=") {
												goflagsSet = true
											}
										}
									case "exit":
										if !guardedExit || len(effArgs) != 1 {
											return false, nil
										}
										n, err := strconv.Atoi(effArgs[0])
										if err != nil || n < 1 || n > 255 {
											return false, nil
										}
									case "exec":
										if len(effArgs) > 0 {
											return false, nil
										}
									case "eval":
										taintAllTrackedShellVars()
										if evalArgsCanAbort(effArgs, nil, 0, 0) {
											return false, nil
										}
									case "trap":
										if !argsOK || trapArgsCanAbort(effArgs, effRawArgs, nil, 0, 0) {
											return false, nil
										}
										recordInstalledTrap(effArgs, effRawArgs)
										taintVarsFromTrapArgs(effArgs)
									}
								}
							}
							if effHead != "" {
								dispatchHead := effHead
								dispatchArgs := effArgs
								dispatchRawArgs := effRawArgs
								dispatchArgsOK := argsOK
								if effBypass != "" {
									if definedFuncs[effBypass] {
										dispatchHead = effBypass
										dispatchArgs = effBypassArgs
										dispatchRawArgs = effBypassRawArgs
										dispatchArgsOK = effBypassOK
									} else {
										dispatchHead = ""
									}
								}
								if dispatchHead != "" {
									callIFS := curIFS
									if inlineIFS, hasInline := extractInlineLeadingShellIFS(body); hasInline {
										callIFS = inlineIFS
									}
									taintVarsMutatedByCall(dispatchHead, dispatchArgs, dispatchRawArgs)
									if !dispatchArgsOK || callReachesExecModeIFS(dispatchHead, dispatchArgs, dispatchRawArgs, 0, false, false, callIFS) {
										if !dispatchArgsOK && (execFuncs[dispatchHead] || dirChangeFuncs[dispatchHead] || len(funcPositionalForwards[dispatchHead]) > 0 || funcHasDynamicHead[dispatchHead] || len(funcCallSites[dispatchHead]) > 0) {
											return false, nil
										}
										if dispatchArgsOK {
											return false, nil
										}
									}
									if calleeMutatesGlobalIFS(dispatchHead, dispatchArgs, dispatchRawArgs, callIFS) {
										curIFS = shellIFSState{known: false}
									}
								}
							}
						}
					}
				}
			}
			if !cf.inFuncOrSubshell() && head == "return" {
				return false, nil
			}
			if !cf.nested() {
				if shortCircuited {
					enclosingFuncBeforeLeave := cf.currentFuncName()
					cf.leaveCommand(closeP, closeB, closeKW)
					if enclosingFuncBeforeLeave != "" && cf.currentFuncName() != enclosingFuncBeforeLeave {
						delete(funcLocalVars, enclosingFuncBeforeLeave)
						delete(funcLocalDeclared, enclosingFuncBeforeLeave)
						delete(funcLocalVarUnresolved, enclosingFuncBeforeLeave)
					}
					break
				}
				if head == "false" && !negated {
					if (sc.prevOp == "" || sc.prevOp == ";") && (sc.nextOp == "" || sc.nextOp == ";") {
						return false, nil
					}
					shortCircuited = true
					enclosingFuncBeforeLeave := cf.currentFuncName()
					cf.leaveCommand(closeP, closeB, closeKW)
					if enclosingFuncBeforeLeave != "" && cf.currentFuncName() != enclosingFuncBeforeLeave {
						delete(funcLocalVars, enclosingFuncBeforeLeave)
						delete(funcLocalDeclared, enclosingFuncBeforeLeave)
						delete(funcLocalVarUnresolved, enclosingFuncBeforeLeave)
					}
					continue
				}
				if !dirChanged && pushdDepth == 0 && !goflagsSet &&
					sc.prevOp != "&&" && sc.prevOp != "||" &&
					sc.nextOp != "&&" && sc.nextOp != "||" &&
					sc.nextOp != "|" && sc.nextOp != "|&" && sc.nextOp != "&" {
					if inv, ok := parseGoTestInvocation(body, false); ok && inv.disallowedFlag == "" && pred(inv) {
						verifyingInstalledTraps = true
						for _, trapCall := range installedTraps {
							if trapArgsCanAbort(trapCall.args, trapCall.rawArgs, nil, 0, 1) {
								verifyingInstalledTraps = false
								return false, nil
							}
						}
						verifyingInstalledTraps = false
						return true, nil
					}
				}
			}
			enclosingFuncBeforeLeave := cf.currentFuncName()
			cf.leaveCommand(closeP, closeB, closeKW)
			if enclosingFuncBeforeLeave != "" && cf.currentFuncName() != enclosingFuncBeforeLeave {
				delete(funcLocalVars, enclosingFuncBeforeLeave)
				delete(funcLocalDeclared, enclosingFuncBeforeLeave)
				delete(funcLocalVarUnresolved, enclosingFuncBeforeLeave)
				delete(funcCurIFS, enclosingFuncBeforeLeave)
				delete(funcHasIFS, enclosingFuncBeforeLeave)
				delete(funcLocalIFSStmtIdx, enclosingFuncBeforeLeave)
				delete(funcUncondLocalIFS, enclosingFuncBeforeLeave)
				clear(ifsMutCache)
			}
		}
		if lastOp := cmds[len(cmds)-1].nextOp; lastOp == "&&" || lastOp == "||" || lastOp == "|" || lastOp == "|&" {
			carryOp = lastOp
			carryShortCircuited = shortCircuited
		}
	}
	return false, nil
}
