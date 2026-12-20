// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// matchBalancedShellArithEnd checks whether s[start:] begins a balanced Bash
// arithmetic evaluation command `(( ... ))` (where the closing `))` matches the
// opening `((` at inner parenthesis depth 0, distinguishing `(( status = 0 ))`
// and `(( status > 0 && (status = 0) ))` from nested subshells such as
// `((cmd1); cmd2)`).
func matchBalancedShellArithEnd(s string, start int) (int, bool) {
	if start+3 >= len(s) || s[start] != '(' || s[start+1] != '(' {
		return 0, false
	}
	inSingle := false
	inDouble := false
	escaped := false
	innerDepth := 0
	for i := start + 2; i < len(s); i++ {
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
		case '(':
			innerDepth++
		case ')':
			if innerDepth > 0 {
				innerDepth--
				continue
			}
			if i+1 < len(s) && s[i+1] == ')' {
				return i + 1, true
			}
			return 0, false
		}
	}
	return 0, false
}

// findBalancedShellBacktickEnd scans from openTickIdx (pointing at an unescaped
// opening “ ` “) to its matching unescaped closing “ ` “, treating backslash-
// escaped backticks (“ \`...\` “) and other backslash escapes inside the outer
// backtick substitution as inner characters so nested backtick substitutions
// stay balanced across all shell lexers.
func findBalancedShellBacktickEnd(s string, openTickIdx int) (int, bool) {
	if openTickIdx >= len(s) || s[openTickIdx] != '`' {
		return 0, false
	}
	for j := openTickIdx + 1; j < len(s); j++ {
		if s[j] == '\\' && j+1 < len(s) {
			j++
			continue
		}
		if s[j] == '`' {
			return j, true
		}
	}
	return 0, false
}

// matchBalancedShellBracketArithEnd checks whether s[start:] begins a balanced
// legacy Bash `$[ ... ]` arithmetic expansion (where start points at `[` after
// `$`) and returns the index of the matching closing `]`.
func matchBalancedShellBracketArithEnd(s string, start int) (int, bool) {
	if start >= len(s) || s[start] != '[' {
		return 0, false
	}
	depth := 1
	inSingle := false
	inDouble := false
	escaped := false
	for i := start + 1; i < len(s); i++ {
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
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// splitShellSimpleCommands splits a single logical shell command line on
// unquoted command separators (`&&`, `||`, `;`, `|`, `&`, keeping `>&` and `<&`
// attached, keeping `&>` / `&>>` and Bash process substitutions `>(...)` /
// `<(...)` attached only when allowBashAmpersandRedirect is true) and truncates
// unquoted `#` comments.
func splitShellSimpleCommands(line string, allowBashAmpersandRedirect bool) []shellSimpleCommand {
	var cmds []shellSimpleCommand
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	procSubstDepth := 0
	prevOp := ""

	flushWithOp := func(nextOp string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			cmds = append(cmds, shellSimpleCommand{
				cmd:    s,
				prevOp: prevOp,
				nextOp: nextOp,
			})
		}
		cur.Reset()
		prevOp = nextOp
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				cur.WriteByte(c)
				escaped = true
			case '"':
				cur.WriteByte(c)
				inDouble = false
			case '`':
				if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
					cur.WriteString(line[i : endIdx+1])
					i = endIdx
					continue
				}
				cur.WriteByte(c)
			case '$':
				if allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '[' {
					if endIdx, ok := matchBalancedShellBracketArithEnd(line, i+1); ok {
						cur.WriteString(line[i : endIdx+1])
						i = endIdx
						continue
					}
				}
				if i+1 < len(line) && line[i+1] == '(' {
					if allowBashAmpersandRedirect && i+2 < len(line) && line[i+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(line, i+1); ok {
							cur.WriteString(line[i : endIdx+1])
							i = endIdx
							continue
						}
					}
					if endIdx, ok := findBalancedShellSubshellEnd(line, i+1); ok {
						cur.WriteString(line[i : endIdx+1])
						i = endIdx
						continue
					}
				}
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
			continue
		}
		if procSubstDepth > 0 {
			cur.WriteByte(c)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				procSubstDepth++
			case ')':
				procSubstDepth--
			}
			continue
		}
		switch c {
		case '\\':
			cur.WriteByte(c)
			escaped = true
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '`':
			if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
				cur.WriteString(line[i : endIdx+1])
				i = endIdx
				continue
			}
			cur.WriteByte(c)
		case '$':
			if allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '[' {
				if endIdx, ok := matchBalancedShellBracketArithEnd(line, i+1); ok {
					cur.WriteString(line[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			if allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '(' {
				if i+2 < len(line) && line[i+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(line, i+1); ok {
						cur.WriteString(line[i : endIdx+1])
						i = endIdx
						continue
					}
				}
				if endIdx, ok := findBalancedShellSubshellEnd(line, i+1); ok {
					cur.WriteString(line[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.WriteByte(c)
		case '(':
			if allowBashAmpersandRedirect && (cur.Len() == 0 || unicode.IsSpace(rune(line[i-1]))) && i+1 < len(line) && line[i+1] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(line, i); ok {
					cur.WriteString(line[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.WriteByte(c)
		case '>', '<':
			if allowBashAmpersandRedirect && (i == 0 || unicode.IsSpace(rune(line[i-1]))) && i+1 < len(line) && line[i+1] == '(' {
				cur.WriteByte(c)
				cur.WriteByte('(')
				procSubstDepth = 1
				i++
				continue
			}
			cur.WriteByte(c)
		case '@', '+', '?', '*', '!':
			if allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '(' &&
				shellPrefixHasNonKeywordCommandWord(cur.String()) {
				if endIdx, ok := findBalancedShellSubshellEnd(line, i+1); ok && endIdx > i+2 {
					cur.WriteString(line[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.WriteByte(c)
		case '#':
			if cur.Len() == 0 || unicode.IsSpace(rune(line[i-1])) {
				flushWithOp("")
				return cmds
			}
			cur.WriteByte(c)
		case ';':
			flushWithOp(";")
		case '|':
			if i > 0 && line[i-1] == '>' && (i+1 >= len(line) || line[i+1] != '|') {
				bs := 0
				for k := i - 2; k >= 0 && line[k] == '\\'; k-- {
					bs++
				}
				if bs%2 == 0 {
					cur.WriteByte(c)
					continue
				}
			}
			switch {
			case i+1 < len(line) && line[i+1] == '|':
				flushWithOp("||")
				i++
			case allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '&':
				flushWithOp("|&")
				i++
			default:
				flushWithOp("|")
			}
		case '&':
			if i > 0 && (line[i-1] == '>' || line[i-1] == '<') {
				cur.WriteByte(c)
				continue
			}
			if allowBashAmpersandRedirect && i+1 < len(line) && line[i+1] == '>' {
				cur.WriteByte(c)
				cur.WriteByte('>')
				i++
				continue
			}
			if i+1 < len(line) && line[i+1] == '&' {
				flushWithOp("&&")
				i++
			} else {
				flushWithOp("&")
			}
		default:
			cur.WriteByte(c)
		}
	}
	flushWithOp("")
	return cmds
}

type shellToken struct {
	text              string
	raw               string
	quoted            bool
	unquotedPrefixLen int
}

// shellTokens splits a single simple shell command into unquoted word tokens,
// recording both whether the token contained any shell quoting (`'`, `"`, `\`),
// the original raw source slice (`raw`), and the length of its unquoted leading
// prefix (`unquotedPrefixLen`), so redirections with quoted operands such as
// `exec >"$RUNNER_TEMP/ci.log" 2>&1` recognize the unquoted `>` operator while
// genuinely quoted `exec ">ci.log"` or `eval '>' '/dev/null; finish'` stay
// positional arguments and `trap` handlers retain pre-unquote `$?` state.
func shellTokens(cmd string) []shellToken {
	var tokens []shellToken
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	inWord := false
	wordStart := -1
	wordQuoted := false
	unquotedPrefixLen := 0
	procSubstDepth := 0
	cmdSubstDepth := 0
	arithBracketDepth := 0
	inBacktick := false
	paramDepth := 0
	paramSingle := false
	paramDouble := false
	inTestOrArith := false

	startWord := func(pos int) {
		if !inWord {
			wordStart = pos
			inWord = true
		}
	}

	keepGluedBeforeRedir := func(curText string, nextCh byte) bool {
		if wordQuoted || curText == "" {
			return false
		}
		if nextCh == '&' {
			// `&>` / `&>>` starts a new redirection token unless preceded by nothing.
			return false
		}
		// Pure ASCII-digit prefix is a Bash IO_NUMBER (`2>/dev/null`, `1>&2`).
		allDigits := true
		for k := 0; k < len(curText); k++ {
			if curText[k] < '0' || curText[k] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
		// `{varname}` prefix is a Bash varname fd redirection (`exec {fd}>/dev/null`).
		if len(curText) >= 3 && curText[0] == '{' && curText[len(curText)-1] == '}' && isValidShellVarIdent(curText[1:len(curText)-1]) {
			return true
		}
		// Strip optional leading IO_NUMBER or `{varname}` to check multi-char
		// redirection operator continuations (`>>`, `<>`, `<<`, `<<<`, `&>`, `&>>`).
		pos := 0
		if curText[0] == '{' {
			if closeIdx := strings.IndexByte(curText, '}'); closeIdx > 1 && isValidShellVarIdent(curText[1:closeIdx]) {
				pos = closeIdx + 1
			}
		} else {
			for pos < len(curText) && curText[pos] >= '0' && curText[pos] <= '9' {
				pos++
			}
		}
		opPart := curText[pos:]
		switch nextCh {
		case '>':
			return opPart == ">" || opPart == "<" || opPart == "&" || opPart == "&>"
		case '<':
			return opPart == "<" || opPart == "<<"
		}
		return false
	}

	noteQuote := func() {
		if !wordQuoted {
			unquotedPrefixLen = cur.Len()
			wordQuoted = true
		}
	}

	flush := func(end int) {
		if inWord {
			text := cur.String()
			raw := text
			if wordStart >= 0 && wordStart <= end && end <= len(cmd) {
				raw = cmd[wordStart:end]
			}
			uLen := len(text)
			if wordQuoted {
				uLen = unquotedPrefixLen
			}
			tokens = append(tokens, shellToken{text: text, raw: raw, quoted: wordQuoted, unquotedPrefixLen: uLen})
			if !wordQuoted {
				switch text {
				case "[[", "((":
					inTestOrArith = true
				case "]]", "))":
					inTestOrArith = false
				}
			}
			cur.Reset()
			inWord = false
			wordStart = -1
			wordQuoted = false
			unquotedPrefixLen = 0
		}
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			startWord(i)
			continue
		}
		if paramDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			if paramSingle {
				if c == '\'' {
					paramSingle = false
				}
				continue
			}
			if paramDouble {
				switch c {
				case '\\':
					escaped = true
				case '"':
					paramDouble = false
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '\'':
				paramSingle = true
			case '"':
				paramDouble = true
			case '$':
				if i+1 < len(cmd) && cmd[i+1] == '{' {
					cur.WriteByte('{')
					paramDepth++
					i++
				}
			case '}':
				paramDepth--
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
				if procSubstDepth > 0 || cmdSubstDepth > 0 {
					cur.WriteByte(c)
				}
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch {
			case c == '"':
				inDouble = false
				if procSubstDepth > 0 || cmdSubstDepth > 0 {
					cur.WriteByte(c)
				}
			case c == '\\' && i+1 < len(cmd) && strings.ContainsRune(`"$\`+"`", rune(cmd[i+1])):
				if procSubstDepth > 0 || cmdSubstDepth > 0 {
					cur.WriteByte(c)
				}
				escaped = true
			case c == '`':
				if endIdx, ok := findBalancedShellBacktickEnd(cmd, i); ok {
					cur.WriteString(cmd[i : endIdx+1])
					i = endIdx
					continue
				}
				cur.WriteByte(c)
			case c == '$' && i+1 < len(cmd) && cmd[i+1] == '(':
				if i+2 < len(cmd) && cmd[i+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(cmd, i+1); ok {
						cur.WriteString(cmd[i : endIdx+1])
						i = endIdx
						continue
					}
				}
				if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok {
					cur.WriteString(cmd[i : endIdx+1])
					i = endIdx
					continue
				}
				cur.WriteByte(c)
			case c == '$' && i+1 < len(cmd) && cmd[i+1] == '{':
				cur.WriteByte('$')
				cur.WriteByte('{')
				paramDepth = 1
				i++
			default:
				cur.WriteByte(c)
			}
			continue
		}
		if inBacktick {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '`':
				inBacktick = false
			}
			continue
		}
		if procSubstDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				procSubstDepth++
			case ')':
				procSubstDepth--
			}
			continue
		}
		if cmdSubstDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				cmdSubstDepth++
			case ')':
				cmdSubstDepth--
			}
			continue
		}
		if arithBracketDepth > 0 {
			cur.WriteByte(c)
			startWord(i)
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '[':
				arithBracketDepth++
			case ']':
				arithBracketDepth--
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			flush(i)
		case '\\':
			noteQuote()
			escaped = true
			startWord(i)
		case '\'':
			noteQuote()
			inSingle = true
			startWord(i)
		case '"':
			noteQuote()
			inDouble = true
			startWord(i)
		case '`':
			startWord(i)
			if endIdx, ok := findBalancedShellBacktickEnd(cmd, i); ok {
				cur.WriteString(cmd[i : endIdx+1])
				i = endIdx
				continue
			}
			inBacktick = true
			cur.WriteByte(c)
		case '&':
			if !inTestOrArith && i+1 < len(cmd) && cmd[i+1] == '>' && !strings.HasPrefix(cur.String(), "((") {
				if inWord && !keepGluedBeforeRedir(cur.String(), '&') {
					flush(i)
				}
				startWord(i)
				cur.WriteByte('&')
				cur.WriteByte('>')
				i++
				continue
			}
			startWord(i)
			cur.WriteByte(c)
		case '>', '<':
			if !inWord && (i == 0 || unicode.IsSpace(rune(cmd[i-1]))) && i+1 < len(cmd) && cmd[i+1] == '(' {
				startWord(i)
				cur.WriteByte(c)
				cur.WriteByte('(')
				procSubstDepth = 1
				i++
				continue
			}
			if !inTestOrArith && inWord && !strings.HasPrefix(cur.String(), "((") && !keepGluedBeforeRedir(cur.String(), c) {
				flush(i)
			}
			startWord(i)
			cur.WriteByte(c)
		case '$':
			if i+1 < len(cmd) && cmd[i+1] == '{' {
				startWord(i)
				cur.WriteByte('$')
				cur.WriteByte('{')
				paramDepth = 1
				i++
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				startWord(i)
				if i+2 < len(cmd) && cmd[i+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(cmd, i+1); ok {
						cur.WriteString(cmd[i : endIdx+1])
						i = endIdx
						continue
					}
				}
				if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok {
					cur.WriteString(cmd[i : endIdx+1])
					i = endIdx
					continue
				}
				cur.WriteByte('$')
				cur.WriteByte('(')
				cmdSubstDepth = 1
				i++
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '[' {
				startWord(i)
				cur.WriteByte('$')
				cur.WriteByte('[')
				arithBracketDepth = 1
				i++
				continue
			}
			startWord(i)
			cur.WriteByte(c)
		default:
			startWord(i)
			cur.WriteByte(c)
		}
	}
	flush(len(cmd))
	return tokens
}

// shellWords splits a single simple shell command into unquoted word tokens,
// keeping Bash process substitutions (`>(...)` and `<(...)`) intact as single
// word tokens so redirections such as `exec > >(tee ci.log) 2>&1` do not split
// process-substitution arguments into bogus positional commands.
func shellWords(cmd string) []string {
	toks := shellTokens(cmd)
	words := make([]string, len(toks))
	for i, t := range toks {
		words[i] = t.text
	}
	return words
}

func isShellEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func stripLeadingShellCompoundIntroducers(words []string) []string {
	out := slices.Clone(words)
	for len(out) > 0 {
		w := out[0]
		switch w {
		case "then", "do", "else", "elif", "!", "{", "(":
			out = out[1:]
			continue
		}
		// Peel a single leading subshell `(` glued to the next word (e.g.
		// `(cd`, `(if`, `(export`), without stripping arithmetic `((`.
		if strings.HasPrefix(w, "(") && !strings.HasPrefix(w, "((") && len(w) > 1 {
			out[0] = w[1:]
			continue
		}
		break
	}
	return out
}

// stripLeadingShellFunctionHeader peels a single-line function declaration
// header (e.g., `enter() {`, `enter () {`, `enter(){`, `function enter {`,
// `function enter() {`) so commands on the same line as the function header
// are still inspected by shellCommandHead and shellCommandSetsEnvVar.
func stripLeadingShellFunctionHeader(words []string) []string {
	out := stripLeadingShellCompoundIntroducers(words)
	if len(out) == 0 || !isShellFunctionHeader(out) {
		return out
	}
	if out[0] == "function" {
		out = out[1:]
		if len(out) == 0 {
			return out
		}
	}
	w0 := out[0]
	switch {
	case strings.Contains(w0, "(){"):
		_, after, _ := strings.Cut(w0, "(){")
		if after != "" {
			out[0] = after
		} else {
			out = out[1:]
		}
	case strings.Contains(w0, "()("):
		_, after, _ := strings.Cut(w0, "()(")
		if after != "" {
			out[0] = after
		} else {
			out = out[1:]
		}
	case strings.HasSuffix(w0, "()"):
		out = out[1:]
	default:
		// `function name ...` or `name () ...`
		out = out[1:]
		if len(out) > 0 {
			switch {
			case out[0] == "()":
				out = out[1:]
			case strings.HasPrefix(out[0], "(){"):
				if after := strings.TrimPrefix(out[0], "(){"); after != "" {
					out[0] = after
				} else {
					out = out[1:]
				}
			case strings.HasPrefix(out[0], "()("):
				if after := strings.TrimPrefix(out[0], "()("); after != "" {
					out[0] = after
				} else {
					out = out[1:]
				}
			}
		}
	}
	return stripLeadingShellCompoundIntroducers(out)
}

// shellCommandWrapperNextIndex returns the index of the wrapped command after a
// POSIX/Bash `command [-p] [--]` prefix, or (-1, false) when `-v` / `-V`
// lookup mode is active (in which case `command` performs a read-only lookup
// and does not execute its arguments).
func shellCommandWrapperNextIndex(words []string, start int) (int, bool) {
	j := start + 1
	for j < len(words) && strings.HasPrefix(words[j], "-") && words[j] != "--" && words[j] != "-" {
		if strings.ContainsAny(words[j][1:], "vV") {
			return -1, false
		}
		j++
	}
	if j < len(words) && words[j] == "--" {
		j++
	}
	return j, true
}

func stripShellCommandWrappers(words []string) []string {
	idx := 0
	for idx < len(words) {
		switch words[idx] {
		case "builtin":
			idx++
		case "command":
			next, ok := shellCommandWrapperNextIndex(words, idx)
			if !ok {
				return words[idx:]
			}
			idx = next
		case "time":
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
			for idx < len(words) && words[idx] == "!" {
				idx++
			}
		default:
			return words[idx:]
		}
	}
	return nil
}

func stripLeadingShellTimePrefix(words []string) []string {
	idx := 0
	for idx < len(words) {
		switch words[idx] {
		case "time":
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
		case "!":
			idx++
		default:
			return words[idx:]
		}
	}
	return nil
}

func isNegatedShellCommand(cmd string) bool {
	words := shellWords(cmd)
	negated := false
	for idx := 0; idx < len(words); {
		w := words[idx]
		switch {
		case w == "!":
			negated = !negated
			idx++
		case w == "then" || w == "do" || w == "else" || w == "elif" || w == "if" || w == "while" || w == "until" || w == "{" || w == "(":
			idx++
		case strings.HasPrefix(w, "(") && !strings.HasPrefix(w, "((") && len(w) > 1:
			words[idx] = w[1:]
		case w == "time":
			idx++
			for idx < len(words) && words[idx] == "-p" {
				idx++
			}
			if idx < len(words) && words[idx] == "--" {
				idx++
			}
		case w == "builtin":
			idx++
		case w == "command":
			next, ok := shellCommandWrapperNextIndex(words, idx)
			if !ok {
				return negated
			}
			idx = next
		default:
			if opLen, isRedir := matchShellRedirectionPrefix(w); isRedir {
				if opLen == len(w) {
					idx += 2
				} else {
					idx++
				}
				continue
			}
			if isShellEnvAssignment(w) {
				idx++
				continue
			}
			return negated
		}
	}
	return negated
}

// stripShellCaseArmPrefix handles `case <word> in` headers (including single-
// line `case "$E" in pull_request) exit 0`) and strips any leading unquoted
// `<pattern>)` prefix when inside a `case` block so the arm body is visible to
// control-flow, head, and env-var inspection.
func stripShellCaseArmPrefix(cmd string, inCase bool) (body string, enteredCase bool) {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return "", false
	}
	words := stripLeadingShellCompoundIntroducers(shellWords(s))
	if len(words) > 0 && words[0] == "case" {
		enteredCase = true
		// Locate unquoted `case <word> in` and inspect any remainder on the
		// same simple command (single-line `case "$E" in pat) cmd`).
		rest, ok := extractAfterCaseIn(s)
		if !ok || rest == "" {
			return "", true
		}
		s = rest
		inCase = true
	}
	if !inCase {
		return s, enteredCase
	}
	bodyWords := stripLeadingShellCompoundIntroducers(shellWords(s))
	if len(bodyWords) > 0 {
		switch bodyWords[0] {
		case "esac", "if", "for", "while", "until", "select", "case", "then", "do", "else", "elif", "fi", "done":
			return s, enteredCase
		}
		if shellControlKeyword(bodyWords[0]) != "" {
			return s, enteredCase
		}
	}
	// Strip leading unquoted `<pattern>)` (supporting optional leading `(` in
	// `(pat) cmd` and ignoring `$(...)`, `<(...)`, `>(...)`, `=(...)`, and `()`).
	inSingle := false
	inDouble := false
	escaped := false
	substDepth := 0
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
		case '$', '<', '>', '=':
			if i+1 < len(s) && s[i+1] == '(' {
				if c != '=' {
					if c == '$' && i+2 < len(s) && s[i+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(s, i+1); ok {
							i = endIdx
							continue
						}
					}
					if endIdx, ok := findBalancedShellSubshellEnd(s, i+1); ok {
						i = endIdx
						continue
					}
				}
				substDepth++
				i++
			}
		case '(':
			if substDepth > 0 {
				substDepth++
				continue
			}
			if i+1 < len(s) && s[i+1] == ')' {
				i++
				continue
			}
			// Optional leading `(` at start of case pattern does not enter
			// substDepth so its matching `)` closes the pattern.
			if i > 0 {
				substDepth++
			}
		case ')':
			if substDepth > 0 {
				substDepth--
				continue
			}
			return strings.TrimSpace(s[i+1:]), enteredCase
		}
	}
	return s, enteredCase
}

// extractAfterCaseIn scans an unquoted `case <word> in <rest>` command and
// returns the trimmed remainder after the `in` keyword.
func extractAfterCaseIn(cmd string) (string, bool) {
	inSingle := false
	inDouble := false
	escaped := false
	wordCount := 0
	wordStart := -1
	inToken := false
	seenCase := false

	flushToken := func(end int) (string, bool) {
		if !inToken {
			return "", false
		}
		tok := cmd[wordStart:end]
		inToken = false
		if !seenCase {
			switch tok {
			case "then", "do", "else", "elif", "!", "{", "(":
				return "", false
			case "case":
				seenCase = true
				wordCount = 1
				return "", false
			default:
				return "", false
			}
		}
		wordCount++
		if wordCount == 3 && tok == "in" {
			return strings.TrimSpace(cmd[end:]), true
		}
		return "", false
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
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
				escaped = true
			case '"':
				inDouble = false
			case '`':
				if endIdx, ok := findBalancedShellBacktickEnd(cmd, i); ok {
					i = endIdx
				}
			case '$':
				if i+1 < len(cmd) && cmd[i+1] == '[' {
					if endIdx, ok := matchBalancedShellBracketArithEnd(cmd, i+1); ok {
						i = endIdx
						continue
					}
				}
				if i+1 < len(cmd) && cmd[i+1] == '(' {
					if i+2 < len(cmd) && cmd[i+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(cmd, i+1); ok {
							i = endIdx
							continue
						}
					}
					if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok {
						i = endIdx
					}
				}
			}
			continue
		}
		switch c {
		case ' ', '\t':
			if rest, ok := flushToken(i); ok {
				return rest, true
			}
		case '\\':
			if !inToken {
				wordStart = i
				inToken = true
			}
			escaped = true
		case '\'':
			if !inToken {
				wordStart = i
				inToken = true
			}
			inSingle = true
		case '"':
			if !inToken {
				wordStart = i
				inToken = true
			}
			inDouble = true
		case '`':
			if !inToken {
				wordStart = i
				inToken = true
			}
			if endIdx, ok := findBalancedShellBacktickEnd(cmd, i); ok {
				i = endIdx
			}
		case '$':
			if !inToken {
				wordStart = i
				inToken = true
			}
			if i+1 < len(cmd) && cmd[i+1] == '[' {
				if endIdx, ok := matchBalancedShellBracketArithEnd(cmd, i+1); ok {
					i = endIdx
					continue
				}
			}
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				if i+2 < len(cmd) && cmd[i+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(cmd, i+1); ok {
						i = endIdx
						continue
					}
				}
				if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok {
					i = endIdx
					continue
				}
			}
		default:
			if !inToken {
				wordStart = i
				inToken = true
			}
		}
	}
	return flushToken(len(cmd))
}

func shellControlKeyword(word string) string {
	switch {
	case word == "if" || strings.HasPrefix(word, "if("):
		return "if"
	case word == "for" || strings.HasPrefix(word, "for("):
		return "for"
	case word == "while" || strings.HasPrefix(word, "while("):
		return "while"
	case word == "until" || strings.HasPrefix(word, "until("):
		return "until"
	case word == "select":
		return "select"
	case word == "case":
		return "case"
	case word == "fi", word == "done", word == "esac":
		return word
	default:
		return ""
	}
}

func stripLeadingShellRedirections(words []string) []string {
	idx := 0
	for idx < len(words) {
		opLen, isRedir := matchShellRedirectionPrefix(words[idx])
		if !isRedir {
			break
		}
		if opLen == len(words[idx]) {
			if idx+1 >= len(words) {
				return nil
			}
			idx += 2
			continue
		}
		idx++
	}
	return words[idx:]
}

// stripLeadingShellConditionKeywords peels leading `if`/`while`/`until`
// keywords (interleaved with compound introducers such as `!`, `elif`, `{`,
// `(`) so commands inside condition clauses remain visible to command-head and
// env-var inspection without altering shellControlFlowState.enterCommand.
func stripLeadingShellConditionKeywords(words []string) []string {
	out := stripLeadingShellFunctionHeader(words)
	for len(out) > 0 {
		next := stripLeadingShellCompoundIntroducers(out)
		if len(next) != len(out) || (len(next) > 0 && next[0] != out[0]) {
			out = next
			continue
		}
		switch out[0] {
		case "if", "while", "until":
			out = out[1:]
			continue
		}
		break
	}
	return out
}

func shellCommandWords(cmd string) []string {
	words := shellWords(cmd)
	for len(words) > 0 {
		prevLen := len(words)
		prevFirst := words[0]
		words = stripLeadingShellConditionKeywords(words)
		words = stripLeadingShellRedirections(words)
		if len(words) > 0 && isShellEnvAssignment(words[0]) {
			words = words[1:]
			continue
		}
		words = stripShellCommandWrappers(words)
		if len(words) == prevLen && (len(words) == 0 || words[0] == prevFirst) {
			break
		}
	}
	return words
}

func shellCommandTokens(cmd string) []shellToken {
	words := shellCommandWords(cmd)
	if len(words) == 0 {
		return nil
	}
	allToks := shellTokens(cmd)
	out := make([]shellToken, len(words))
	offset := len(allToks) - len(words)
	for i, w := range words {
		raw := w
		quoted := false
		uLen := len(w)
		if offset >= 0 && offset+i < len(allToks) && allToks[offset+i].text == w {
			raw = allToks[offset+i].raw
			quoted = allToks[offset+i].quoted
			uLen = allToks[offset+i].unquotedPrefixLen
		}
		out[i] = shellToken{text: w, raw: raw, quoted: quoted, unquotedPrefixLen: uLen}
	}
	return out
}

func stripShellRedirectionTokensWithRaw(toks []shellToken) ([]string, []string, bool) {
	out := make([]string, 0, len(toks))
	rawOut := make([]string, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
			if opLen == len(tok.text) {
				if i+1 >= len(toks) {
					return nil, nil, false
				}
				target := toks[i+1]
				if target.unquotedPrefixLen >= 2 && (strings.HasPrefix(target.text, ">(") || strings.HasPrefix(target.text, "<(")) && !isBalancedProcessSubstitution(target.text) {
					return nil, nil, false
				}
				i++
			} else if tok.unquotedPrefixLen > opLen && strings.HasPrefix(tok.text[opLen:], "(") {
				return nil, nil, false
			}
			continue
		}
		out = append(out, tok.text)
		rawOut = append(rawOut, tok.raw)
	}
	return out, rawOut, true
}

func stripShellRedirectionTokens(toks []shellToken) ([]string, bool) {
	out, _, ok := stripShellRedirectionTokensWithRaw(toks)
	return out, ok
}

func shellCommandHead(cmd string) string {
	words := shellCommandWords(cmd)
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// isBalancedProcessSubstitution reports whether tok is a complete Bash process
// substitution (`>(...)` or `<(...)`) whose opening parenthesis is closed by
// the final byte of tok (tracking nested parentheses and single/double quotes
// so an inner `)` such as `>(tee $(echo ci.log)` cannot satisfy the outer `>(`).
func isBalancedProcessSubstitution(tok string) bool {
	if len(tok) < 3 || (!strings.HasPrefix(tok, ">(") && !strings.HasPrefix(tok, "<(")) {
		return false
	}
	depth := 1
	inSingle := false
	inDouble := false
	escaped := false
	for i := 2; i < len(tok); i++ {
		c := tok[i]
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
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i == len(tok)-1
			}
		}
	}
	return false
}

// stripShellRedirectionArgs drops simple redirection tokens (e.g. `>/dev/null`,
// `> /dev/null`, `> >(tee ci.log)`, `2>&1`, `&>/dev/null`) from a command's
// argument list so fail-fast `exit`, `exec`, and `pushd`/`popd` inspections see
// only positional args.
func stripShellRedirectionArgs(args []string) ([]string, bool) {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if opLen, isRedir := matchShellRedirectionPrefix(tok); isRedir {
			if opLen == len(tok) {
				if i+1 >= len(args) {
					return nil, false
				}
				target := args[i+1]
				if (strings.HasPrefix(target, ">(") || strings.HasPrefix(target, "<(")) && !isBalancedProcessSubstitution(target) {
					return nil, false
				}
				i++
			} else if strings.HasPrefix(tok[opLen:], "(") {
				// Reject syntax-invalid glued forms like `>>(tee ci.log)` or
				// `2>>(tee ci.log)` rather than treating them as valid redirects.
				return nil, false
			}
			continue
		}
		out = append(out, tok)
	}
	return out, true
}

func matchShellRedirectionPrefix(tok string) (int, bool) {
	if tok == "" {
		return 0, false
	}
	// Bare Bash process substitutions `>(cmd)` / `<(cmd)` expand to filenames
	// rather than redirection operators (e.g. `exec >(tee ci.log)` tries to
	// exec the FIFO path, whereas `exec > >(tee ci.log)` redirects stdout).
	if strings.HasPrefix(tok, ">(") || strings.HasPrefix(tok, "<(") {
		return 0, false
	}
	if strings.HasPrefix(tok, "&>>") {
		return 3, true
	}
	if strings.HasPrefix(tok, "&>") {
		return 2, true
	}
	pos := 0
	if tok[0] == '{' {
		if closeIdx := strings.IndexByte(tok, '}'); closeIdx > 1 && isValidShellVarIdent(tok[1:closeIdx]) {
			pos = closeIdx + 1
		}
	} else {
		for pos < len(tok) && tok[pos] >= '0' && tok[pos] <= '9' {
			pos++
		}
	}
	rest := tok[pos:]
	for _, op := range []string{"<<-", "<<<", ">>", ">&", ">|", "<<", "<&", "<>", ">", "<"} {
		if strings.HasPrefix(rest, op) {
			return pos + len(op), true
		}
	}
	return 0, false
}

// isExplicitNonZeroExit reports whether cmd is an `exit N` invocation with an
// exact decimal constant in 1..255 (no variables, flags, or extra arguments).
// Such guards fail the CI step loudly instead of silently skipping later tests.
func isExplicitNonZeroExit(cmd string) bool {
	words := shellCommandWords(cmd)
	if len(words) == 0 || words[0] != "exit" {
		return false
	}
	args, ok := stripShellRedirectionArgs(words[1:])
	if !ok || len(args) != 1 || args[0] == "" {
		return false
	}
	for i := 0; i < len(args[0]); i++ {
		if args[0][i] < '0' || args[0][i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(args[0])
	return err == nil && n >= 1 && n <= 255
}

// isSafeSimplePushd reports whether cmd is a deterministic `pushd <dir>` (or
// `pushd -- <dir>`) that pushes exactly one literal directory onto the stack
// without rotation (`+N`/`-N`), `-n`, or shell variable/command expansion.
func isSafeSimplePushd(cmd string) bool {
	words := shellCommandWords(cmd)
	if len(words) == 0 || words[0] != "pushd" {
		return false
	}
	args, ok := stripShellRedirectionArgs(words[1:])
	if !ok {
		return false
	}
	switch len(args) {
	case 1:
		dir := args[0]
		return dir != "" && !strings.HasPrefix(dir, "+") && !strings.HasPrefix(dir, "-") && !strings.ContainsAny(dir, "$`")
	case 2:
		return args[0] == "--" && args[1] != "" && !strings.ContainsAny(args[1], "$`")
	default:
		return false
	}
}

// isSafeSimplePopd reports whether cmd is a bare `popd` (optional redirections
// only) that pops the top directory and restores the previous working directory.
func isSafeSimplePopd(cmd string) bool {
	words := shellCommandWords(cmd)
	if len(words) == 0 || words[0] != "popd" {
		return false
	}
	args, ok := stripShellRedirectionArgs(words[1:])
	return ok && len(args) == 0
}

func shellCommandSetsEnvVar(cmd, varName string) bool {
	words := shellWords(cmd)
	for len(words) > 0 {
		prevLen := len(words)
		prevFirst := words[0]
		words = stripLeadingShellConditionKeywords(words)
		words = stripLeadingShellRedirections(words)
		words = stripShellCommandWrappers(words)
		if len(words) == prevLen && (len(words) == 0 || words[0] == prevFirst) {
			break
		}
	}
	if len(words) == 0 {
		return false
	}
	prefix := varName + "="
	switch words[0] {
	case "export", "declare", "typeset", "local", "readonly":
		args, ok := stripShellRedirectionArgs(words[1:])
		if !ok {
			args = words[1:]
		}
		for _, w := range args {
			if strings.HasPrefix(w, "-") {
				continue
			}
			if strings.HasPrefix(w, prefix) {
				return true
			}
		}
		return false
	default:
		args, ok := stripShellRedirectionArgs(words)
		if !ok || len(args) == 0 {
			return false
		}
		allAssign := true
		hasTarget := false
		for _, w := range args {
			if !isShellEnvAssignment(w) {
				allAssign = false
				break
			}
			if strings.HasPrefix(w, prefix) {
				hasTarget = true
			}
		}
		return allAssign && hasTarget
	}
}

type shellControlFlowState struct {
	ifDepth         int
	loopDepth       int
	nextLoopID      int
	loopStack       []int
	caseDepth       int
	pendingFuncBody bool
	pendingFuncName string
	syntaxError     bool
	blockStack      []byte   // '{' brace group, 'G' guarded brace group, 'F' function brace body, '(' subshell, 'P' function subshell body
	funcStack       []string // active enclosing function names corresponding to 'F'/'P' entries on blockStack
}

func (s *shellControlFlowState) activeLoops() []int {
	if len(s.loopStack) == 0 {
		return nil
	}
	return slices.Clone(s.loopStack)
}

func shareShellLoop(a, b []int) bool {
	for _, id := range a {
		if slices.Contains(b, id) {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) nested() bool {
	return s.ifDepth > 0 || s.loopDepth > 0 || s.caseDepth > 0 || len(s.blockStack) > 0
}

func (s *shellControlFlowState) inSubshell() bool {
	for _, k := range s.blockStack {
		if k == '(' || k == 'P' {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) inFunc() bool {
	for _, k := range s.blockStack {
		if k == 'F' || k == 'P' {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) currentFuncName() string {
	if len(s.funcStack) == 0 {
		return ""
	}
	return s.funcStack[len(s.funcStack)-1]
}

func (s *shellControlFlowState) inFuncOrSubshell() bool {
	for _, k := range s.blockStack {
		if k == 'F' || k == 'P' || k == '(' {
			return true
		}
	}
	return false
}

func (s *shellControlFlowState) inOrGuardedBrace() bool {
	for _, k := range s.blockStack {
		if k == 'O' {
			return true
		}
	}
	return false
}

// inConditionalOrFunc reports whether the current command is inside a
// conditional control-flow structure (if/loop/case), a conditionally guarded
// brace group (`... || { ... }` or `... && { ... }`), a function, or a
// subshell — excluding plain unconditional top-level `{ ...; }` brace groups
// that execute directly in the current shell.
func (s *shellControlFlowState) inConditionalOrFunc() bool {
	if s.ifDepth > 0 || s.loopDepth > 0 || s.caseDepth > 0 {
		return true
	}
	for _, k := range s.blockStack {
		if k == 'F' || k == 'P' || k == '(' || k == 'O' || k == 'A' {
			return true
		}
	}
	return false
}

func isShellFunctionHeader(words []string) bool {
	if len(words) == 0 {
		return false
	}
	if words[0] == "function" {
		return true
	}
	if strings.HasSuffix(words[0], "()") || strings.Contains(words[0], "(){") || strings.Contains(words[0], "()(") {
		return true
	}
	return len(words) >= 2 && (words[1] == "()" || strings.HasPrefix(words[1], "(){") || strings.HasPrefix(words[1], "()("))
}

func shellFunctionHeaderName(words []string) string {
	if !isShellFunctionHeader(words) {
		return ""
	}
	out := words
	if out[0] == "function" {
		if len(out) < 2 {
			return ""
		}
		out = out[1:]
	}
	w0 := out[0]
	for _, sep := range []string{"(){", "()(", "()"} {
		if name, _, found := strings.Cut(w0, sep); found {
			return name
		}
	}
	return w0
}

func isShellStandaloneClosingBrace(cmd string) bool {
	s := strings.TrimSpace(cmd)
	if !strings.HasPrefix(s, "}") {
		return false
	}
	if len(s) == 1 {
		return true
	}
	switch s[1] {
	case ' ', '\t', '>', '<', '&':
		return true
	}
	if s[1] >= '0' && s[1] <= '9' && len(s) > 2 && (s[2] == '>' || s[2] == '<') {
		return true
	}
	return false
}

// countUnquotedShellDelimiters counts unquoted subshell parentheses (excluding
// `$(...)`, `$((...))`, `<(...)`, `>(...)`, `=(...)`, and function declaration
// `name()`) and unquoted group braces `{` (excluding `${...}` and brace
// expansion `{a,b}`) in cmd. Closing `}` is recognized only in command position
// via isShellStandaloneClosingBrace so arguments such as `echo }` never
// decrement brace depth.
// shellPrefixHasNonKeywordCommandWord reports whether prefix contains at least
// one shell word that is not a compound introducer, pipeline/negation prefix,
// or grouping opener (`if`, `elif`, `then`, `else`, `while`, `until`, `do`,
// `time`, `!`, `{`, `(`), so argument-position Bash extglobs (`printf "$fmt"
// !(*.log)`) are distinguished from negated subshells (`if !(`, `{ !(`).
func shellPrefixHasNonKeywordCommandWord(prefix string) bool {
	for _, w := range shellWords(prefix) {
		switch w {
		case "", "if", "elif", "then", "else", "while", "until", "do", "time", "!", "{", "(":
			continue
		default:
			return true
		}
	}
	return false
}

func countUnquotedShellDelimiters(cmd string, inCase bool) (openParen, closeParen, openBrace, closeBrace int) {
	if isShellStandaloneClosingBrace(cmd) {
		closeBrace = 1
	}
	inSingle := false
	inDouble := false
	escaped := false
	substDepth := 0
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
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
				escaped = true
			case '"':
				inDouble = false
			case '`':
				if endIdx, ok := findBalancedShellBacktickEnd(cmd, i); ok {
					i = endIdx
				}
			case '$':
				if i+1 < len(cmd) && cmd[i+1] == '[' {
					if endIdx, ok := matchBalancedShellBracketArithEnd(cmd, i+1); ok {
						i = endIdx
						continue
					}
				}
				if i+1 < len(cmd) && cmd[i+1] == '(' {
					if i+2 < len(cmd) && cmd[i+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(cmd, i+1); ok {
							i = endIdx
							continue
						}
					}
					if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok {
						i = endIdx
					}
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
		case '`':
			if endIdx, ok := findBalancedShellBacktickEnd(cmd, i); ok {
				i = endIdx
				continue
			}
		case '$', '<', '>', '=':
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				if c != '=' {
					if c == '$' && i+2 < len(cmd) && cmd[i+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(cmd, i+1); ok {
							i = endIdx
							continue
						}
					}
					if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok {
						i = endIdx
						continue
					}
				}
				substDepth++
				i++
			}
		case '@', '+', '?', '*', '!':
			if i+1 < len(cmd) && cmd[i+1] == '(' &&
				shellPrefixHasNonKeywordCommandWord(cmd[:i]) {
				if endIdx, ok := findBalancedShellSubshellEnd(cmd, i+1); ok && endIdx > i+2 {
					i = endIdx
					continue
				}
			}
		case '(':
			if substDepth > 0 {
				substDepth++
				continue
			}
			// Function declaration `name()` has `()` immediately closed.
			if i+1 < len(cmd) && cmd[i+1] == ')' {
				i++
				continue
			}
			// Balanced Bash arithmetic command `(( ... ))` executes in the
			// current shell, NOT a subshell.
			if !inCase && i+1 < len(cmd) && cmd[i+1] == '(' {
				if endIdx, ok := matchBalancedShellArithEnd(cmd, i); ok {
					i = endIdx
					continue
				}
			}
			if !inCase {
				openParen++
			}
		case ')':
			if substDepth > 0 {
				substDepth--
				continue
			}
			if !inCase {
				closeParen++
			}
		case '{':
			if i > 0 && cmd[i-1] == '$' {
				continue
			}
			prevBoundary := i == 0 || unicode.IsSpace(rune(cmd[i-1])) || cmd[i-1] == ')'
			nextBoundary := i+1 == len(cmd) || unicode.IsSpace(rune(cmd[i+1]))
			if prevBoundary && (nextBoundary || (i > 0 && cmd[i-1] == ')')) {
				openBrace++
			}
		}
	}
	return openParen, closeParen, openBrace, closeBrace
}

func (s *shellControlFlowState) popBlockKind(brace bool) {
	for i := len(s.blockStack) - 1; i >= 0; i-- {
		k := s.blockStack[i]
		if brace && (k == '{' || k == 'F' || k == 'O' || k == 'A') {
			s.blockStack = append(s.blockStack[:i], s.blockStack[i+1:]...)
			if k == 'F' && len(s.funcStack) > 0 {
				s.funcStack = s.funcStack[:len(s.funcStack)-1]
			}
			return
		}
		if !brace && (k == '(' || k == 'P') {
			s.blockStack = append(s.blockStack[:i], s.blockStack[i+1:]...)
			if k == 'P' && len(s.funcStack) > 0 {
				s.funcStack = s.funcStack[:len(s.funcStack)-1]
			}
			return
		}
	}
}

func (s *shellControlFlowState) enterCommand(cmd, prevOp string) (closeParen, closeBrace int, closeKW string) {
	rawWords := shellWords(cmd)
	words := stripLeadingShellCompoundIntroducers(rawWords)
	isFuncHeader := isShellFunctionHeader(words)
	funcName := shellFunctionHeaderName(words)
	kwWords := stripLeadingShellTimePrefix(stripLeadingShellFunctionHeader(rawWords))
	if len(kwWords) > 0 {
		switch shellControlKeyword(kwWords[0]) {
		case "if":
			s.ifDepth++
		case "for", "select", "while", "until":
			s.loopDepth++
			s.nextLoopID++
			s.loopStack = append(s.loopStack, s.nextLoopID)
		case "case":
			s.caseDepth++
		case "fi", "done", "esac":
			closeKW = shellControlKeyword(kwWords[0])
		}
	}
	openP, closeP, openB, closeB := countUnquotedShellDelimiters(cmd, s.caseDepth > 0)
	isFuncBody := isFuncHeader
	if s.pendingFuncBody {
		pendingName := s.pendingFuncName
		s.pendingFuncBody = false
		s.pendingFuncName = ""
		trimmed := strings.TrimLeft(cmd, " \t")
		if (openB > 0 && strings.HasPrefix(trimmed, "{")) || (openP > 0 && strings.HasPrefix(trimmed, "(")) {
			isFuncBody = true
			if funcName == "" {
				funcName = pendingName
			}
		} else if len(kwWords) == 0 || (kwWords[0] != "if" && kwWords[0] != "for" && kwWords[0] != "select" && kwWords[0] != "while" && kwWords[0] != "until" && kwWords[0] != "case" && !strings.HasPrefix(trimmed, "[[") && !strings.HasPrefix(trimmed, "((")) {
			s.syntaxError = true
		}
	}
	if isFuncHeader && openB == 0 && openP == 0 {
		s.pendingFuncBody = true
		s.pendingFuncName = funcName
	}
	for idx := range openP {
		if isFuncBody && idx == 0 {
			s.blockStack = append(s.blockStack, 'P')
			s.funcStack = append(s.funcStack, funcName)
		} else {
			s.blockStack = append(s.blockStack, '(')
		}
	}
	for idx := range openB {
		switch {
		case isFuncBody && idx == 0:
			s.blockStack = append(s.blockStack, 'F')
			s.funcStack = append(s.funcStack, funcName)
		case prevOp == "||":
			s.blockStack = append(s.blockStack, 'O')
		case prevOp == "&&":
			s.blockStack = append(s.blockStack, 'A')
		default:
			s.blockStack = append(s.blockStack, '{')
		}
	}
	return closeP, closeB, closeKW
}

func (s *shellControlFlowState) leaveCommand(closeParen, closeBrace int, closeKW string) {
	for range closeParen {
		s.popBlockKind(false)
	}
	for range closeBrace {
		s.popBlockKind(true)
	}
	switch closeKW {
	case "fi":
		if s.ifDepth > 0 {
			s.ifDepth--
		}
	case "done":
		if s.loopDepth > 0 {
			s.loopDepth--
			if len(s.loopStack) > 0 {
				s.loopStack = s.loopStack[:len(s.loopStack)-1]
			}
		}
	case "esac":
		if s.caseDepth > 0 {
			s.caseDepth--
		}
	}
}

type goTestInvocation struct {
	race           bool
	cover          bool
	hasCount       bool
	countValid     bool
	countVal       int
	hasTimeout     bool
	timeout        time.Duration
	hasRun         bool
	hasSkip        bool
	disallowedFlag string
	tags           []string
	packages       []string
	// coverProfile is the last -coverprofile value. hasCoverPkg and
	// hasOutputDir record -coverpkg and -outputdir, which change what the
	// profile measures and where it is written.
	coverProfile string
	hasCoverPkg  bool
	hasOutputDir bool
}

var goTestValueFlags = map[string]bool{
	"-C": true, "-asmflags": true, "-bench": true, "-benchtime": true,
	"-blockprofile": true, "-blockprofilerate": true, "-buildmode": true,
	"-buildvcs": true, "-compiler": true, "-count": true, "-covermode": true,
	"-coverpkg": true, "-coverprofile": true, "-cpu": true, "-cpuprofile": true,
	"-exec": true, "-fuzz": true, "-fuzzminimizetime": true, "-fuzztime": true,
	"-gccgoflags": true, "-gcflags": true, "-installsuffix": true, "-ldflags": true,
	"-list": true, "-memprofile": true, "-memprofilerate": true, "-mod": true,
	"-modfile": true, "-mutexprofile": true, "-mutexprofilefraction": true,
	"-o": true, "-outputdir": true, "-overlay": true, "-p": true,
	"-parallel": true, "-pgo": true, "-pkgdir": true, "-run": true,
	"-shuffle": true, "-skip": true, "-tags": true, "-timeout": true,
	"-toolexec": true, "-trace": true, "-vet": true,
}

func parseGoTestInvocation(cmd string, allowMakeGoTest bool) (goTestInvocation, bool) {
	words := shellWords(cmd)
	idx := 0
	hasGOFLAGS := false
	for idx < len(words) && isShellEnvAssignment(words[idx]) {
		if strings.HasPrefix(words[idx], "GOFLAGS=") {
			hasGOFLAGS = true
		}
		idx++
	}
	if idx >= len(words) {
		return goTestInvocation{}, false
	}
	var args []string
	switch {
	case words[idx] == "go" && idx+1 < len(words) && words[idx+1] == "test":
		args = words[idx+2:]
	case allowMakeGoTest && (words[idx] == "$(GOTEST)" || words[idx] == "${GOTEST}"):
		args = words[idx+1:]
	case allowMakeGoTest && (words[idx] == "$(GOCMD)" || words[idx] == "${GOCMD}") && idx+1 < len(words) && words[idx+1] == "test":
		args = words[idx+2:]
	default:
		return goTestInvocation{}, false
	}

	var inv goTestInvocation
	if hasGOFLAGS {
		inv.disallowedFlag = "GOFLAGS"
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-args" || tok == "--args" {
			inv.disallowedFlag = tok
			break
		}
		if tok == "--" {
			if i == len(args)-1 {
				break
			}
			inv.disallowedFlag = tok
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			inv.packages = append(inv.packages, tok)
			continue
		}
		norm := tok
		if strings.HasPrefix(norm, "--") {
			norm = norm[1:]
		}
		name, val, hasEq := strings.Cut(norm, "=")
		if strings.HasPrefix(name, "-test.") {
			name = "-" + strings.TrimPrefix(name, "-test.")
		}
		switch name {
		case "-n":
			if !hasEq {
				inv.disallowedFlag = name
			} else if b, err := strconv.ParseBool(val); err != nil || b {
				inv.disallowedFlag = name
			}
		case "-c":
			if !hasEq {
				inv.disallowedFlag = name
			} else if b, err := strconv.ParseBool(val); err != nil || b {
				inv.disallowedFlag = name
			}
		case "-list", "-exec", "-C":
			inv.disallowedFlag = name
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-run":
			inv.hasRun = true
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-skip":
			inv.hasSkip = true
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-race":
			if !hasEq {
				inv.race = true
			} else if b, err := strconv.ParseBool(val); err == nil {
				inv.race = b
			} else {
				inv.race = false
			}
		case "-cover":
			if !hasEq {
				inv.cover = true
			} else if b, err := strconv.ParseBool(val); err == nil {
				inv.cover = b
			} else {
				inv.cover = false
			}
		case "-count":
			if !hasEq {
				if i+1 >= len(args) {
					return goTestInvocation{}, false
				}
				i++
				val = args[i]
			}
			inv.hasCount = true
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				inv.countValid = true
				inv.countVal = n
			} else {
				inv.countValid = false
				inv.countVal = 0
			}
		case "-timeout":
			if !hasEq {
				if i+1 >= len(args) {
					return goTestInvocation{}, false
				}
				i++
				val = args[i]
			}
			d, err := time.ParseDuration(val)
			if err != nil {
				inv.hasTimeout = false
				inv.timeout = 0
				continue
			}
			inv.hasTimeout = true
			inv.timeout = d
		case "-tags":
			if !hasEq {
				if i+1 >= len(args) {
					return goTestInvocation{}, false
				}
				i++
				val = args[i]
			}
			inv.tags = strings.FieldsFunc(val, func(r rune) bool {
				return r == ',' || unicode.IsSpace(r)
			})
		case "-coverprofile":
			if !hasEq && i+1 < len(args) {
				i++
				val = args[i]
			}
			inv.coverProfile = val
		case "-coverpkg":
			inv.hasCoverPkg = true
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "-outputdir":
			inv.hasOutputDir = true
			if !hasEq && i+1 < len(args) {
				i++
			}
		default:
			if !hasEq && goTestValueFlags[name] && i+1 < len(args) {
				i++
			}
		}
	}
	return inv, true
}

// isShellExecCommandReplace reports whether an `exec` command replaces the
// current shell process (i.e. specifies a command argument rather than only
// redirections such as `exec 3>&1`).
func isShellExecCommandReplace(cmd string) bool {
	toks := shellCommandTokens(cmd)
	if len(toks) == 0 || toks[0].text != "exec" {
		return false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return i+1 < len(args)
		}
		if arg == "-c" || arg == "-l" {
			continue
		}
		if arg == "-a" {
			if i+1 >= len(args) {
				return true
			}
			i++
			continue
		}
		return true
	}
	return false
}

func isShellPositionalParamForward(head string) bool {
	switch head {
	case "$@", "$*", "$1", "${@}", "${*}", "${1}":
		return true
	default:
		return false
	}
}

func parseConstantShellShift(cmd string) (int, bool) {
	toks := shellCommandTokens(cmd)
	if len(toks) == 0 || toks[0].text != "shift" {
		return 0, false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return 0, false
	}
	if len(args) == 0 {
		return 1, true
	}
	if len(args) != 1 || args[0] == "" {
		return 0, false
	}
	for i := 0; i < len(args[0]); i++ {
		if args[0][i] < '0' || args[0][i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(args[0])
	return n, err == nil && n >= 0
}

func shellSetMutatesPositionalParams(cmd string) bool {
	toks := shellCommandTokens(cmd)
	if len(toks) == 0 || toks[0].text != "set" {
		return false
	}
	args, ok := stripShellRedirectionTokens(toks[1:])
	if !ok {
		return true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || a == "-" {
			return true
		}
		if a == "-o" || a == "+o" {
			if i+1 >= len(args) {
				return false
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") {
			continue
		}
		return true
	}
	return false
}

type shellIFSState struct {
	known bool
	val   string
}

var defaultShellIFS = shellIFSState{known: true, val: " \t\n"}

// decodeShellANSICQuoted decodes a single Bash ANSI-C quoted literal `$'...'`
// (handling common escape sequences used in `IFS=$'\n\t'` / `IFS=$':'`).
func decodeShellANSICQuoted(raw string) (string, bool) {
	if len(raw) < 3 || !strings.HasPrefix(raw, "$'") || !strings.HasSuffix(raw, "'") {
		return "", false
	}
	inner := raw[2 : len(raw)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] != '\\' || i+1 >= len(inner) {
			b.WriteByte(inner[i])
			continue
		}
		i++
		switch inner[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '\\':
			b.WriteByte('\\')
		case '\'':
			b.WriteByte('\'')
		case '"':
			b.WriteByte('"')
		default:
			return "", false
		}
	}
	return b.String(), true
}

// parseShellIFSFromRawAssign parses the RHS of a raw `IFS=<rhs>` token (e.g.
// `IFS=:`, `IFS=""`, `IFS=$'\n\t'`, `IFS=$SEP`) into a shellIFSState.
func parseShellIFSFromRawAssign(rawTok, unquotedVal string) shellIFSState {
	if eq := strings.IndexByte(rawTok, '='); eq >= 0 {
		rawRHS := rawTok[eq+1:]
		if decoded, ok := decodeShellANSICQuoted(rawRHS); ok {
			return shellIFSState{known: true, val: decoded}
		}
		// Reject unquoted or double-quoted dynamic `$` / backtick expressions
		// while accepting single-quoted literals (e.g. `IFS='$'`).
		inSingle := false
		inDouble := false
		escaped := false
		for i := 0; i < len(rawRHS); i++ {
			c := rawRHS[i]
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
				if c == '\\' && i+1 < len(rawRHS) && strings.ContainsRune(`"$\`+"`", rune(rawRHS[i+1])) {
					escaped = true
					continue
				}
				if c == '$' || c == '`' {
					return shellIFSState{known: false}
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
			case '$', '`':
				return shellIFSState{known: false}
			}
		}
		return shellIFSState{known: true, val: unquotedVal}
	}
	if strings.ContainsAny(unquotedVal, "$`") {
		return shellIFSState{known: false}
	}
	return shellIFSState{known: true, val: unquotedVal}
}

// extractStandaloneShellIFSAssign inspects a standalone variable-assignment
// command (`IFS=:`, `local IFS=:`, `export IFS=$'\n\t'`, `declare IFS=,`) and
// returns the parsed IFS state and whether IFS was assigned.
func extractStandaloneShellIFSAssign(cmd string) (shellIFSState, bool) {
	assigns := parseStandaloneShellVarAssignments(cmd)
	val, ok := assigns["IFS"]
	if !ok {
		return shellIFSState{}, false
	}
	for _, tok := range shellTokens(cmd) {
		if strings.HasPrefix(tok.text, "IFS=") {
			return parseShellIFSFromRawAssign(tok.raw, val), true
		}
	}
	return parseShellIFSFromRawAssign("", val), true
}

// extractInlineLeadingShellIFS inspects a command with leading per-command env
// assignments (e.g. `IFS=: run "exit:0"`) and returns the inline IFS override
// without treating it as a global assignment.
func extractInlineLeadingShellIFS(cmd string) (shellIFSState, bool) {
	allToks := shellTokens(cmd)
	idx := 0
	for idx < len(allToks) {
		w := allToks[idx].text
		switch w {
		case "if", "while", "until", "then", "do", "else", "elif", "!", "{", "(", "time", "-p", "--":
			idx++
			continue
		}
		if opLen, isRedir := matchShellRedirectionPrefix(w); isRedir && opLen <= allToks[idx].unquotedPrefixLen {
			if opLen == len(w) {
				idx += 2
			} else {
				idx++
			}
			continue
		}
		break
	}
	found := false
	var state shellIFSState
	for idx < len(allToks) && isShellEnvAssignment(allToks[idx].text) {
		if strings.HasPrefix(allToks[idx].text, "IFS=") {
			state = parseShellIFSFromRawAssign(allToks[idx].raw, allToks[idx].text[len("IFS="):])
			found = true
		}
		idx++
	}
	// Only return an inline per-command IFS override when a command word follows
	// the env assignment (standalone `IFS=:` is handled separately).
	if !found || idx >= len(allToks) {
		return shellIFSState{}, false
	}
	return state, true
}

// splitBashWordWithIFS splits s according to Bash §3.5.7 IFS word-splitting
// rules. Returns (nil, false) when ifs.known is false so callers fail closed
// on unquoted positional forwarders under dynamic/unknown IFS.
func splitBashWordWithIFS(s string, ifs shellIFSState) ([]string, bool) {
	if !ifs.known {
		return nil, false
	}
	if s == "" {
		return nil, true
	}
	if ifs.val == "" {
		return []string{s}, true
	}
	isIFSWS := func(b byte) bool {
		return (b == ' ' || b == '\t' || b == '\n') && strings.IndexByte(ifs.val, b) >= 0
	}
	isIFSNonWS := func(b byte) bool {
		return b != ' ' && b != '\t' && b != '\n' && strings.IndexByte(ifs.val, b) >= 0
	}
	i := 0
	for i < len(s) && isIFSWS(s[i]) {
		i++
	}
	var out []string
	for i < len(s) {
		if isIFSNonWS(s[i]) {
			out = append(out, "")
			i++
			for i < len(s) && isIFSWS(s[i]) {
				i++
			}
			continue
		}
		start := i
		for i < len(s) && !isIFSWS(s[i]) && !isIFSNonWS(s[i]) {
			i++
		}
		out = append(out, s[start:i])
		for i < len(s) && isIFSWS(s[i]) {
			i++
		}
		if i < len(s) && isIFSNonWS(s[i]) {
			i++
			for i < len(s) && isIFSWS(s[i]) {
				i++
			}
		}
	}
	return out, true
}

type shellPositionalForward struct {
	head                 string
	args                 []string
	rawArgs              []string
	shiftOffset          int
	isMapfileCB          bool
	unquoted             bool
	hasLocalIFS          bool
	localIFS             shellIFSState
	stmtIdx              int
	localIFSStmtIdx      int
	loopIDs              []int
	bypassWrapper        string
	bypassPrefixWords    []string
	bypassPrefixRawWords []string
}

// shellDeclArgsIsQueryModeFor reports whether a builtin's argument list uses a
// non-variable-assigning query/function-only option before `--` or the first
// non-option operand. In Bash:
//   - `declare`/`typeset`/`local`: `-p`, `-f`, and `-F` never create or mutate
//     shell variables (`declare -p tool=after` does not assign `tool`).
//   - `export`/`readonly`: `-p` STILL assigns operands (`export -p tool=after`
//     assigns `tool=after`), while `-f`/`-F` operate on functions only.
func shellDeclArgsIsQueryModeFor(builtinName string, args []string) bool {
	queryFlags := "pfF"
	if builtinName == "export" || builtinName == "readonly" {
		queryFlags = "fF"
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+")) || a == "-" || a == "+" {
			break
		}
		if strings.HasPrefix(a, "-") && strings.ContainsAny(a[1:], queryFlags) {
			return true
		}
	}
	return false
}

// shellDeclaredVarNames extracts all valid shell variable identifier operands
// (both `VAR=val`/`VAR+=val` and bare `VAR`) from a `local`/`declare`/`typeset`
// argument list after skipping option flags and `--`, returning nil for
// query-only modes (`-p`, `-f`, `-F`).
func shellDeclaredVarNames(args []string) []string {
	if shellDeclArgsIsQueryModeFor("declare", args) {
		return nil
	}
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
	var out []string
	for _, a := range args[idx:] {
		name := a
		if eq := strings.IndexByte(a, '='); eq > 0 {
			name = strings.TrimSuffix(a[:eq], "+")
		}
		if br := strings.IndexByte(name, '['); br > 0 {
			name = name[:br]
		}
		if isValidShellVarIdent(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// shellWordsBypassWrapperCall inspects a raw shell command word slice (with
// optional parallel rawWords, before wrapper stripping) and returns the first
// function-bypassing Bash wrapper (`"builtin"` or `"command"`, skipping leading
// condition keywords, redirections, env assignments, and `time` prefixes) along
// with ALL remaining words immediately following that wrapper (preserving flags
// such as `-p` and the wrapped command head word for passthrough shadowing
// functions like `command() { "$@"; }`).
func shellWordsBypassWrapperCall(words, rawWords []string) (wrapper string, wrapArgs, wrapRawArgs []string) {
	hasRaw := len(rawWords) == len(words)
	idx := 0
	for idx < len(words) {
		rem := words[idx:]
		prevLen := len(rem)
		prevFirst := rem[0]
		if stripped := stripLeadingShellConditionKeywords(rem); len(stripped) < len(rem) {
			idx += len(rem) - len(stripped)
			continue
		}
		if stripped := stripLeadingShellRedirections(rem); len(stripped) < len(rem) {
			idx += len(rem) - len(stripped)
			continue
		}
		if isShellEnvAssignment(rem[0]) {
			idx++
			continue
		}
		switch rem[0] {
		case "builtin", "command":
			var rArgs []string
			if hasRaw {
				rArgs = rawWords[idx+1:]
			}
			return rem[0], words[idx+1:], rArgs
		case "time":
			idx++
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				if words[idx] == "--" {
					idx++
					break
				}
				idx++
			}
			continue
		}
		if len(rem) == prevLen && rem[0] == prevFirst {
			break
		}
	}
	return "", nil, nil
}

// shellCommandBypassWrapperCall inspects cmd (before wrapper stripping) and
// returns the leading function-bypassing wrapper (`"builtin"` or `"command"`)
// together with all non-redirection tokens immediately following that wrapper
// (preserving wrapper flags and the target head word).
func shellCommandBypassWrapperCall(cmd string) (wrapper string, wrapArgs, wrapRawArgs []string, ok bool) {
	toks := shellTokens(cmd)
	if len(toks) == 0 {
		return "", nil, nil, true
	}
	words := make([]string, len(toks))
	for i, t := range toks {
		words[i] = t.text
	}
	idx := 0
	for idx < len(words) {
		rem := words[idx:]
		prevLen := len(rem)
		prevFirst := rem[0]
		if stripped := stripLeadingShellConditionKeywords(rem); len(stripped) < len(rem) {
			idx += len(rem) - len(stripped)
			continue
		}
		if stripped := stripLeadingShellRedirections(rem); len(stripped) < len(rem) {
			idx += len(rem) - len(stripped)
			continue
		}
		if isShellEnvAssignment(rem[0]) {
			idx++
			continue
		}
		switch rem[0] {
		case "builtin", "command":
			args, rawArgs, argsOK := stripShellRedirectionTokensWithRaw(toks[idx+1:])
			return rem[0], args, rawArgs, argsOK
		case "time":
			idx++
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				if words[idx] == "--" {
					idx++
					break
				}
				idx++
			}
			continue
		}
		if len(rem) == prevLen && rem[0] == prevFirst {
			break
		}
	}
	return "", nil, nil, true
}

// shellCommandFunctionBypassWrapper reports the leading function-bypassing
// wrapper (`"builtin"` or `"command"`) on cmd, or `""` if none is present.
func shellCommandFunctionBypassWrapper(cmd string) string {
	w, _, _, _ := shellCommandBypassWrapperCall(cmd)
	return w
}

// printfVarWriteArgIndices parses a Bash `printf` format string and returns
// the 0-based operand indices targeted by `%n` conversion specifiers across
// all format repetitions needed to consume numOperands arguments. Literal `%%`
// consumes 0 args; `*` width, `.*` precision, `%(...)T`, and ordinary format
// specifiers each consume 1 read-only arg; `%n` consumes 1 write-target arg.
func printfVarWriteArgIndices(fmtArg string, numOperands int) (indices []int, conservativeAll bool) {
	if numOperands <= 0 {
		return nil, false
	}
	var passSlots []bool
	for i := 0; i < len(fmtArg); i++ {
		if fmtArg[i] != '%' {
			continue
		}
		if i+1 >= len(fmtArg) {
			return nil, true
		}
		if fmtArg[i+1] == '%' {
			i++
			continue
		}
		j := i + 1
		for j < len(fmtArg) && strings.ContainsRune("-+# 0'", rune(fmtArg[j])) {
			j++
		}
		if j < len(fmtArg) && fmtArg[j] == '*' {
			passSlots = append(passSlots, false)
			j++
		} else {
			for j < len(fmtArg) && fmtArg[j] >= '0' && fmtArg[j] <= '9' {
				j++
			}
		}
		if j < len(fmtArg) && fmtArg[j] == '.' {
			j++
			if j < len(fmtArg) && fmtArg[j] == '*' {
				passSlots = append(passSlots, false)
				j++
			} else {
				for j < len(fmtArg) && fmtArg[j] >= '0' && fmtArg[j] <= '9' {
					j++
				}
			}
		}
		if j < len(fmtArg) && fmtArg[j] == '(' {
			closeIdx := strings.IndexByte(fmtArg[j+1:], ')')
			if closeIdx < 0 || j+1+closeIdx+1 >= len(fmtArg) {
				return nil, true
			}
			j = j + 1 + closeIdx + 1
			passSlots = append(passSlots, false)
			i = j
			continue
		}
		for j < len(fmtArg) && strings.ContainsRune("hljtzL", rune(fmtArg[j])) {
			j++
		}
		if j >= len(fmtArg) {
			return nil, true
		}
		passSlots = append(passSlots, fmtArg[j] == 'n')
		i = j
	}
	if len(passSlots) == 0 {
		return nil, false
	}
	for opIdx := 0; opIdx < numOperands; opIdx++ {
		if passSlots[opIdx%len(passSlots)] {
			indices = append(indices, opIdx)
		}
	}
	return indices, false
}

// printfFormatHasVarWrite reports whether a printf format string contains an
// unescaped `%...n` conversion specifier (respecting `%%` literal percents),
// which writes the output byte count into the corresponding shell variable in
// Bash/ksh/zsh/C printf rather than being a pure stdout write.
func printfFormatHasVarWrite(fmtArg string) bool {
	for i := 0; i < len(fmtArg); i++ {
		if fmtArg[i] != '%' {
			continue
		}
		if i+1 >= len(fmtArg) {
			break
		}
		if fmtArg[i+1] == '%' {
			i++
			continue
		}
		j := i + 1
		// Skip flags.
		for j < len(fmtArg) && strings.ContainsRune("-+# 0'", rune(fmtArg[j])) {
			j++
		}
		// Skip width (digits or `*`).
		if j < len(fmtArg) && fmtArg[j] == '*' {
			j++
		} else {
			for j < len(fmtArg) && fmtArg[j] >= '0' && fmtArg[j] <= '9' {
				j++
			}
		}
		// Skip precision (`.digits` or `.*`).
		if j < len(fmtArg) && fmtArg[j] == '.' {
			j++
			if j < len(fmtArg) && fmtArg[j] == '*' {
				j++
			} else {
				for j < len(fmtArg) && fmtArg[j] >= '0' && fmtArg[j] <= '9' {
					j++
				}
			}
		}
		// Skip length modifiers.
		for j < len(fmtArg) && strings.ContainsRune("hljtzL", rune(fmtArg[j])) {
			j++
		}
		if j < len(fmtArg) && fmtArg[j] == 'n' {
			return true
		}
		if j < len(fmtArg) {
			i = j
		}
	}
	return false
}

// shellArgsHasFlag reports whether a builtin argument list contains flag before
// `--` or the first non-option operand (e.g. `declare -g IFS=,`).
func shellArgsHasFlag(args []string, flag rune) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if strings.ContainsRune(a[1:], flag) {
			return true
		}
	}
	return false
}
